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
)

// rule is one value of the capability: {"hosts": ["a.example.com", "*.example.com"]}.
type rule struct {
	Hosts *[]string `json:"hosts"`
}

// ParseCapability returns the union of the hosts in every value.
//
// It is strict on purpose: a value with an unknown field, a missing "hosts"
// array or an unsupported pattern fails the whole capability. A field this
// version does not know could be a restriction, and ignoring it would grant
// more than the ACL author meant.
func ParseCapability(values [][]byte) (*HostSet, error) {
	set := &HostSet{}
	for i, raw := range values {
		r, err := parseRule(raw)
		if err != nil {
			return nil, fmt.Errorf("capability value %d: %w", i, err)
		}
		for _, pattern := range *r.Hosts {
			if err := set.Add(pattern); err != nil {
				return nil, fmt.Errorf("capability value %d: %w: %q", i, err, pattern)
			}
		}
	}
	return set, nil
}

func parseRule(raw []byte) (*rule, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r rule
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailingData
	}
	if r.Hosts == nil {
		return nil, errNoHosts
	}
	return &r, nil
}
