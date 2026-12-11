// Package authz decides whether a tailnet peer may reach an HTTPS host.
package authz

import (
	"errors"
	"net"
	"strings"
)

const (
	maxHostLen  = 253
	maxLabelLen = 63

	wildcardAll    = "*"
	wildcardPrefix = "*."
)

// ErrInvalidHost is returned for a Host that is not a plain DNS name.
var ErrInvalidHost = errors.New("invalid host")

// ErrInvalidPattern is returned for a host pattern the proxy does not understand.
var ErrInvalidPattern = errors.New("invalid host pattern")

// NormalizeHost turns the Host of a request into the form used for both the
// authorization decision and the upstream request: the port and one trailing
// dot are removed and the name is lowercased.
//
// Anything that is not a plain DNS name afterwards is rejected, so the value
// that was authorized is byte for byte the value the upstream routes on.
func NormalizeHost(hostport string) (string, error) {
	host := hostport
	if strings.Contains(hostport, ":") {
		h, _, err := net.SplitHostPort(hostport)
		if err != nil {
			return "", ErrInvalidHost
		}
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validName(host) {
		return "", ErrInvalidHost
	}
	return host, nil
}

// validName reports whether name is a lowercase DNS name: dot separated,
// non-empty labels of letters, digits, hyphens and underscores.
func validName(name string) bool {
	if name == "" || len(name) > maxHostLen {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > maxLabelLen {
		return false
	}
	for i := range len(label) {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// HostSet is the union of the host patterns granted to a peer.
type HostSet struct {
	all      bool
	exact    map[string]struct{}
	suffixes []string // each is ".example.com", from "*.example.com"
}

// Add adds one pattern. Accepted forms are an exact name, "*" (every host) and
// "*.example.com" (every name below example.com, at any depth, but not
// example.com itself). Patterns are case-insensitive.
func (s *HostSet) Add(pattern string) error {
	p := strings.ToLower(pattern)
	switch {
	case p == wildcardAll:
		s.all = true
	case strings.HasPrefix(p, wildcardPrefix):
		base := p[len(wildcardPrefix):]
		if !validName(base) {
			return ErrInvalidPattern
		}
		s.suffixes = append(s.suffixes, "."+base)
	case validName(p):
		if s.exact == nil {
			s.exact = make(map[string]struct{})
		}
		s.exact[p] = struct{}{}
	default:
		return ErrInvalidPattern
	}
	return nil
}

// Allows reports whether host, as returned by [NormalizeHost], is in the set.
func (s *HostSet) Allows(host string) bool {
	if s.all {
		return true
	}
	if _, ok := s.exact[host]; ok {
		return true
	}
	for _, suffix := range s.suffixes {
		if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}
