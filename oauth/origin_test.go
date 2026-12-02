package oauth

import (
	"net/url"
	"testing"
)

// "localhost" compares by ASCII case only.
func TestValidOrigin(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"https://api.example", true},
		{"HTTPS://api.example:8443/x", true},
		{"http://localhost:8080", true},
		{"http://LOCALHOST", true},
		{"http://127.0.0.1", true},
		{"http://127.1.2.3:9000", true},
		{"http://[::1]:3000", true},
		{"http://api.example", false},
		{"http://128.0.0.1", false},
		{"http://[::ffff:127.0.0.1]", false},
		{"http://localho\u017ft", false},
		{"http://localhost.example", false},
		{"ftp://api.example", false},
		{"https://", false},
		{"urn:example:api", false},
		{"api.example", false},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.raw)
		if err != nil {
			t.Fatalf("%s: %v", tt.raw, err)
		}
		if got := validOrigin(u); got != tt.want {
			t.Errorf("validOrigin(%s): got %v, want %v", tt.raw, got, tt.want)
		}
	}
}

// The pairs are Credential Placement's Unit row 48, for default_allow_redirect.
func TestOriginOf(t *testing.T) {
	tests := []struct {
		a, b string
		same bool
	}{
		{"https://a.example/x", "https://a.example:443/y", true},
		{"http://a.example/x", "http://a.example:80/y", true},
		{"https://A.Example/x", "HTTPS://a.example/y", true},
		{"https://a.example/x", "http://a.example/x", false},
		{"https://a.example/x", "https://b.example/x", false},
		{"https://a.example/x", "https://a.example:8443/x", false},
		{"https://github.com/x", "https://g\u0130thub.com/x", false},           // U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE
		{"https://keycard.example/x", "https://\u212aeycard.example/x", false}, // U+212A KELVIN SIGN
	}
	for _, tt := range tests {
		a, _ := url.Parse(tt.a)
		b, _ := url.Parse(tt.b)
		if got := originOf(a) == originOf(b); got != tt.same {
			t.Errorf("same origin %s, %s: got %v, want %v", tt.a, tt.b, got, tt.same)
		}
	}
}
