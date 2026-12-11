package authz

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 64)
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "immich.hoge.cc", want: "immich.hoge.cc"},
		{in: "Immich.HOGE.cc", want: "immich.hoge.cc"},
		{in: "immich.hoge.cc:443", want: "immich.hoge.cc"},
		{in: "immich.hoge.cc:8443", want: "immich.hoge.cc"},
		{in: "immich.hoge.cc.", want: "immich.hoge.cc"},
		{in: "IMMICH.hoge.cc.:443", want: "immich.hoge.cc"},
		{in: "my_app-1.hoge.cc", want: "my_app-1.hoge.cc"},
		{in: "localhost", want: "localhost"},
		{in: "immich.hoge.cc:1", want: "immich.hoge.cc"},
		{in: "immich.hoge.cc:65535", want: "immich.hoge.cc"},
		{in: "1password.hoge.cc", want: "1password.hoge.cc"},
		{in: "10.43.1.10.hoge.cc", want: "10.43.1.10.hoge.cc"},
		// IP literals, and names a resolver could read as one.
		{in: "10.43.1.10", wantErr: true},
		{in: "10.43.1.10:443", wantErr: true},
		{in: "10.43.1.10.", wantErr: true},
		{in: "127.1", wantErr: true},
		{in: "2130706433", wantErr: true},
		{in: "0x7f000001", wantErr: true},
		{in: "0x7f.0.0.1", wantErr: true},
		{in: "immich.hoge.123", wantErr: true},
		{in: "immich.hoge.0x1", wantErr: true},
		// Ports that are not port numbers.
		{in: "immich.hoge.cc:", wantErr: true},
		{in: "immich.hoge.cc:0", wantErr: true},
		{in: "immich.hoge.cc:65536", wantErr: true},
		{in: "immich.hoge.cc:99999999999999999999", wantErr: true},
		{in: "immich.hoge.cc:https", wantErr: true},
		{in: "immich.hoge.cc:+443", wantErr: true},
		{in: "immich.hoge.cc:-1", wantErr: true},
		{in: "immich.hoge.cc: 443", wantErr: true},
		{in: "immich.hoge.cc:443 ", wantErr: true},
		{in: "immich.hoge.cc:4a3", wantErr: true},
		{in: "", wantErr: true},
		{in: ".", wantErr: true},
		{in: ":443", wantErr: true},
		{in: "immich.hoge.cc..", wantErr: true},
		{in: "immich..hoge.cc", wantErr: true},
		{in: ".immich.hoge.cc", wantErr: true},
		{in: "[::1]", wantErr: true},
		{in: "[::1]:443", wantErr: true},
		{in: "::1", wantErr: true},
		{in: "immich.hoge.cc:443:443", wantErr: true},
		{in: "immich.hoge.cc/path", wantErr: true},
		{in: "immich.hoge.cc@evil.example", wantErr: true},
		{in: "user@immich.hoge.cc", wantErr: true},
		{in: "immich.hoge.cc evil.example", wantErr: true},
		{in: "immich.hoge.cc\tx", wantErr: true},
		{in: "immich.hoge.cc\x00.evil.example", wantErr: true},
		{in: "immich.hoge.cc%2eevil.example", wantErr: true},
		{in: "*.hoge.cc", wantErr: true},
		{in: "ｉmmich.hoge.cc", wantErr: true},
		{in: "immich.hoge.cc,evil.example", wantErr: true},
		{in: long + ".hoge.cc", wantErr: true},
		{in: strings.Repeat("a.", 127) + "a", wantErr: true},
	}
	for _, tt := range tests {
		got, err := NormalizeHost(tt.in)
		if tt.wantErr {
			if !errors.Is(err, ErrInvalidHost) {
				t.Errorf("NormalizeHost(%q) = %q, %v; want ErrInvalidHost", tt.in, got, err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

func TestHostSet(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		patterns []string
		allow    []string
		deny     []string
	}{
		{
			name:     "exact",
			patterns: []string{"immich.hoge.cc", "Grafana.Hoge.CC"},
			allow:    []string{"immich.hoge.cc", "grafana.hoge.cc"},
			deny: []string{
				"harbor.hoge.cc", "hoge.cc", "x.immich.hoge.cc", "immich.hoge.cc.evil.example",
				"evilimmich.hoge.cc", "immich.hoge.c",
			},
		},
		{
			name:     "all",
			patterns: []string{"*"},
			allow:    []string{"immich.hoge.cc", "hoge.cc", "anything.example", "localhost"},
		},
		{
			name:     "suffix",
			patterns: []string{"*.hoge.cc"},
			allow:    []string{"immich.hoge.cc", "a.b.hoge.cc"},
			deny:     []string{"hoge.cc", "evilhoge.cc", "immich.hoge.cc.evil.example", "hoge.cc.evil.example", "cc"},
		},
		{
			name:     "union",
			patterns: []string{"*.dev.hoge.cc", "matrix.hoge.cc"},
			allow:    []string{"matrix.hoge.cc", "x.dev.hoge.cc"},
			deny:     []string{"dev.hoge.cc", "immich.hoge.cc"},
		},
		{
			name: "empty",
			deny: []string{"immich.hoge.cc", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var set HostSet
			for _, p := range tt.patterns {
				if err := set.Add(p); err != nil {
					t.Fatalf("Add(%q): %v", p, err)
				}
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

func TestHostSetRejectsUnsupportedPatterns(t *testing.T) {
	t.Parallel()
	for _, p := range []string{
		"", "*.", "**", "*.*", "*.*.hoge.cc", "immich.*.cc", "immich.hoge.*", "*hoge.cc", "im*.hoge.cc",
		"*.hoge.cc.", "immich.hoge.cc.", "immich.hoge.cc:443", "https://immich.hoge.cc", "immich.hoge.cc/",
		".hoge.cc", "?", "immich hoge.cc", "10.43.1.10", "*.1.10", "*.10", "0x7f.0.0.1",
	} {
		var set HostSet
		if err := set.Add(p); !errors.Is(err, ErrInvalidPattern) {
			t.Errorf("Add(%q) = %v, want ErrInvalidPattern", p, err)
		}
		if set.Allows("immich.hoge.cc") {
			t.Errorf("after rejected Add(%q) the set allows a host", p)
		}
	}
}
