package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// Reason says why a request was or was not authorized.
type Reason string

// Reasons reported in logs, metrics and 403 responses.
const (
	ReasonAllowed           Reason = "allowed"
	ReasonWhoIsFailed       Reason = "whois_failed"
	ReasonNoCapability      Reason = "no_capability"
	ReasonInvalidCapability Reason = "invalid_capability"
	ReasonHostNotAllowed    Reason = "host_not_allowed"
)

// Peer is what WhoIs reports about the source of a connection.
type Peer struct {
	// Node is the name of the device.
	Node string
	// User is the login name of the owner; empty for tagged devices.
	User string
	// Tags are the ACL tags of the device.
	Tags []string
	// HasCapability reports whether the capability was granted at all.
	HasCapability bool
	// CapabilityValues are the raw JSON values granted for the capability.
	CapabilityValues [][]byte
}

// WhoIsFunc resolves a tailnet address to the peer behind it.
type WhoIsFunc func(ctx context.Context, src netip.Addr) (*Peer, error)

// Decision is the outcome of one authorization check.
type Decision struct {
	Allowed bool
	Reason  Reason
	// Peer is nil when WhoIs failed.
	Peer *Peer
	// Err carries the cause for ReasonWhoIsFailed and ReasonInvalidCapability.
	Err error
}

// Authorizer checks hosts against the capability granted to a peer.
type Authorizer struct {
	whoIs WhoIsFunc
}

// New returns an Authorizer that looks peers up with whoIs.
func New(whoIs WhoIsFunc) *Authorizer {
	return &Authorizer{whoIs: whoIs}
}

// Authorize reports whether the peer at src may reach host, which must come
// from [NormalizeHost]. Every failure to establish that it may is a denial.
func (a *Authorizer) Authorize(ctx context.Context, src netip.Addr, host string) Decision {
	peer, err := a.whoIs(ctx, src)
	if err != nil {
		return Decision{Reason: ReasonWhoIsFailed, Err: err}
	}
	if peer == nil {
		return Decision{Reason: ReasonWhoIsFailed, Err: errNoPeer}
	}
	if !peer.HasCapability {
		return Decision{Reason: ReasonNoCapability, Peer: peer}
	}
	hosts, err := ParseCapability(peer.CapabilityValues)
	if err != nil {
		return Decision{Reason: ReasonInvalidCapability, Peer: peer, Err: err}
	}
	if !hosts.Allows(host) {
		return Decision{Reason: ReasonHostNotAllowed, Peer: peer}
	}
	return Decision{Allowed: true, Reason: ReasonAllowed, Peer: peer}
}

var (
	errNoPeer       = errors.New("whois returned no peer")
	errTrailingData = errors.New("trailing data after capability value")
	errNoHosts      = errors.New(`capability value has no "hosts" array`)

	errNotObject      = errors.New("capability value is not an object")
	errUnknownField   = errors.New("capability value has an unknown field")
	errDuplicateField = errors.New(`capability value repeats "hosts"`)
	errHostNotString  = errors.New(`"hosts" has an element that is not a string`)
)

// fieldHosts is the only field of a capability value:
// {"hosts": ["a.example.com", "*.example.com"]}.
const fieldHosts = "hosts"

// ParseCapability returns the union of the hosts in every value.
//
// It is strict on purpose: a value with an unknown, misspelled or repeated
// field, a missing "hosts" array or an unsupported pattern fails the whole
// capability, including the values that are well formed. A field this
// version does not know could be a restriction, and ignoring it would grant
// more than the ACL author meant.
func ParseCapability(values [][]byte) (*HostSet, error) {
	set := &HostSet{}
	for i, raw := range values {
		hosts, err := parseRule(raw)
		if err != nil {
			return nil, fmt.Errorf("capability value %d: %w", i, err)
		}
		for _, pattern := range hosts {
			if err := set.Add(pattern); err != nil {
				return nil, fmt.Errorf("capability value %d: %w: %q", i, err, pattern)
			}
		}
	}
	return set, nil
}

// parseRule reads one capability value. The object must consist of exactly
// one "hosts" field, spelled that way, holding an array of strings.
//
// It walks the tokens itself instead of decoding into a struct: struct
// decoding matches field names without regard to case and lets a repeated
// field replace the earlier one, either of which would let a value through
// that was not checked as written.
func parseRule(raw []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil {
		return nil, err
	} else if tok != json.Delim('{') {
		return nil, errNotObject
	}

	var hosts []string
	seen := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if key != fieldHosts {
			return nil, fmt.Errorf("%w: %q", errUnknownField, key)
		}
		if seen {
			return nil, errDuplicateField
		}
		seen = true
		if hosts, err = parseHosts(dec); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailingData
	}
	if !seen {
		return nil, errNoHosts
	}
	return hosts, nil
}

// parseHosts reads the value of "hosts": an array whose elements are all
// strings.
func parseHosts(dec *json.Decoder) ([]string, error) {
	if tok, err := dec.Token(); err != nil {
		return nil, err
	} else if tok != json.Delim('[') {
		return nil, errNoHosts
	}
	hosts := []string{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		host, ok := tok.(string)
		if !ok {
			return nil, errHostNotString
		}
		hosts = append(hosts, host)
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return nil, err
	}
	return hosts, nil
}
