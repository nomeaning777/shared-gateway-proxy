package authz

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func values(vs ...string) [][]byte {
	out := make([][]byte, 0, len(vs))
	for _, v := range vs {
		out = append(out, []byte(v))
	}
	return out
}

func TestParseCapability(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		values  [][]byte
		allow   []string
		deny    []string
		wantErr bool
	}{
		{
			name:   "single",
			values: values(`{"hosts": ["immich.hoge.cc"]}`),
			allow:  []string{"immich.hoge.cc"},
			deny:   []string{"grafana.hoge.cc"},
		},
		{
			name:   "union of values",
			values: values(`{"hosts": ["immich.hoge.cc"]}`, `{"hosts": ["grafana.hoge.cc", "*.dev.hoge.cc"]}`),
			allow:  []string{"immich.hoge.cc", "grafana.hoge.cc", "a.dev.hoge.cc"},
			deny:   []string{"harbor.hoge.cc"},
		},
		{name: "wildcard", values: values(`{"hosts": ["*"]}`), allow: []string{"anything.hoge.cc"}},
		{name: "granted with no values", values: nil, deny: []string{"immich.hoge.cc"}},
		{name: "empty hosts", values: values(`{"hosts": []}`), deny: []string{"immich.hoge.cc"}},
		{name: "not json", values: values(`hosts=immich.hoge.cc`), wantErr: true},
		{name: "empty value", values: values(``), wantErr: true},
		{name: "string", values: values(`"immich.hoge.cc"`), wantErr: true},
		{name: "array", values: values(`["immich.hoge.cc"]`), wantErr: true},
		{name: "true", values: values(`true`), wantErr: true},
		{name: "null", values: values(`null`), wantErr: true},
		{name: "empty object", values: values(`{}`), wantErr: true},
		{name: "null hosts", values: values(`{"hosts": null}`), wantErr: true},
		{name: "hosts is a string", values: values(`{"hosts": "immich.hoge.cc"}`), wantErr: true},
		{name: "hosts has a number", values: values(`{"hosts": ["immich.hoge.cc", 1]}`), wantErr: true},
		{name: "unknown field", values: values(`{"hosts": ["*"], "paths": ["/public"]}`), wantErr: true},
		{name: "misspelled field", values: values(`{"host": ["immich.hoge.cc"]}`), wantErr: true},
		{name: "capitalized field", values: values(`{"Hosts": ["immich.hoge.cc"]}`), wantErr: true},
		{name: "upper case field", values: values(`{"HOSTS": ["*"]}`), wantErr: true},
		{name: "field with other case next to hosts", values: values(`{"hosts": [], "Hosts": ["*"]}`), wantErr: true},
		{name: "repeated field", values: values(`{"hosts": ["immich.hoge.cc"], "hosts": ["grafana.hoge.cc"]}`), wantErr: true},
		{name: "repeated field hiding a bad pattern", values: values(`{"hosts": ["*hoge.cc"], "hosts": ["immich.hoge.cc"]}`), wantErr: true},
		{name: "repeated field hiding a bad type", values: values(`{"hosts": "*", "hosts": ["immich.hoge.cc"]}`), wantErr: true},
		{name: "null element", values: values(`{"hosts": ["immich.hoge.cc", null]}`), wantErr: true},
		{name: "nested array", values: values(`{"hosts": [["immich.hoge.cc"]]}`), wantErr: true},
		{name: "object element", values: values(`{"hosts": [{"hosts": ["*"]}]}`), wantErr: true},
		{name: "hosts is an object", values: values(`{"hosts": {"0": "*"}}`), wantErr: true},
		{name: "empty string pattern", values: values(`{"hosts": [""]}`), wantErr: true},
		{name: "ip pattern", values: values(`{"hosts": ["10.43.1.10"]}`), wantErr: true},
		{name: "unterminated", values: values(`{"hosts": ["immich.hoge.cc"]`), wantErr: true},
		{name: "unterminated array", values: values(`{"hosts": ["immich.hoge.cc"`), wantErr: true},
		{name: "trailing garbage", values: values(`{"hosts": ["immich.hoge.cc"]}x`), wantErr: true},
		{
			name:    "capitalized field next to a valid value",
			values:  values(`{"hosts": ["immich.hoge.cc"]}`, `{"Hosts": ["grafana.hoge.cc"]}`),
			wantErr: true,
		},
		{
			name:    "repeated field next to a valid value",
			values:  values(`{"hosts": ["immich.hoge.cc"]}`, `{"hosts": ["x.hoge.cc"], "hosts": ["y.hoge.cc"]}`),
			wantErr: true,
		},
		{name: "trailing data", values: values(`{"hosts": ["immich.hoge.cc"]} {"hosts": ["*"]}`), wantErr: true},
		{name: "bad pattern", values: values(`{"hosts": ["immich.hoge.cc", "*hoge.cc"]}`), wantErr: true},
		{
			name:    "one bad value fails the whole capability",
			values:  values(`{"hosts": ["immich.hoge.cc"]}`, `{"hosts": "x"}`),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			set, err := ParseCapability(tt.values)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseCapability succeeded, want error")
				}
				if set != nil {
					t.Fatalf("ParseCapability returned a set together with an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCapability: %v", err)
			}
			for _, h := range tt.allow {
				if !set.Allows(h) {
					t.Errorf("Allows(%q) = false, want true", h)
				}
			}
			for _, h := range tt.deny {
				if set.Allows(h) {
					t.Errorf("Allows(%q) = true, want false", h)
				}
			}
		})
	}
}

func TestAuthorize(t *testing.T) {
	t.Parallel()
	errWhoIs := errors.New("peer not found")
	src := netip.MustParseAddr("100.64.0.7")

	granted := func(vs ...string) *Peer {
		return &Peer{Node: "laptop", User: "user@example.com", HasCapability: true, CapabilityValues: values(vs...)}
	}
	tests := []struct {
		name     string
		peer     *Peer
		whoIsErr error
		host     string
		allowed  bool
		reason   Reason
	}{
		{name: "allowed", peer: granted(`{"hosts": ["immich.hoge.cc"]}`), host: "immich.hoge.cc", allowed: true, reason: ReasonAllowed},
		{name: "wildcard", peer: granted(`{"hosts": ["*.hoge.cc"]}`), host: "immich.hoge.cc", allowed: true, reason: ReasonAllowed},
		{name: "other host", peer: granted(`{"hosts": ["immich.hoge.cc"]}`), host: "grafana.hoge.cc", reason: ReasonHostNotAllowed},
		{name: "no hosts", peer: granted(), host: "immich.hoge.cc", reason: ReasonHostNotAllowed},
		{name: "no capability", peer: &Peer{Node: "laptop"}, host: "immich.hoge.cc", reason: ReasonNoCapability},
		{
			// Values without the capability being granted must not count.
			name: "values without grant",
			peer: &Peer{Node: "laptop", CapabilityValues: values(`{"hosts": ["*"]}`)},
			host: "immich.hoge.cc", reason: ReasonNoCapability,
		},
		{name: "invalid capability", peer: granted(`{"hosts": "*"}`), host: "immich.hoge.cc", reason: ReasonInvalidCapability},
		{
			name: "valid and invalid values",
			peer: granted(`{"hosts": ["immich.hoge.cc"]}`, `{"hosts": ["*"], "extra": 1}`),
			host: "immich.hoge.cc", reason: ReasonInvalidCapability,
		},
		{
			// The well-formed value grants the host, but the capability
			// as a whole is void.
			name: "valid value and capitalized field",
			peer: granted(`{"hosts": ["immich.hoge.cc"]}`, `{"Hosts": ["grafana.hoge.cc"]}`),
			host: "immich.hoge.cc", reason: ReasonInvalidCapability,
		},
		{
			name: "valid value and repeated field",
			peer: granted(`{"hosts": ["immich.hoge.cc"]}`, `{"hosts": ["*bad"], "hosts": ["grafana.hoge.cc"]}`),
			host: "immich.hoge.cc", reason: ReasonInvalidCapability,
		},
		{name: "capitalized field only", peer: granted(`{"Hosts": ["*"]}`), host: "immich.hoge.cc", reason: ReasonInvalidCapability},
		{name: "whois error", whoIsErr: errWhoIs, host: "immich.hoge.cc", reason: ReasonWhoIsFailed},
		{name: "whois returns nothing", host: "immich.hoge.cc", reason: ReasonWhoIsFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := New(func(_ context.Context, got netip.Addr) (*Peer, error) {
				if got != src {
					t.Errorf("WhoIs called with %v, want %v", got, src)
				}
				return tt.peer, tt.whoIsErr
			})
			d := a.Authorize(context.Background(), src, tt.host)
			if d.Allowed != tt.allowed || d.Reason != tt.reason {
				t.Errorf("Authorize = allowed %v, reason %q; want allowed %v, reason %q",
					d.Allowed, d.Reason, tt.allowed, tt.reason)
			}
			if d.Allowed != (d.Reason == ReasonAllowed) {
				t.Errorf("Allowed %v does not agree with reason %q", d.Allowed, d.Reason)
			}
		})
	}
}
