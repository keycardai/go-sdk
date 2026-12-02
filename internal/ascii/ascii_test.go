package ascii

import "testing"

// Only ASCII letters fold. strings.EqualFold matches the non-ASCII cases
// below; EqualFold must not.
func TestEqualFold(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"Bearer", "bearer", true},
		{"BEARER", "bearer", true},
		{"Keycard-API-Key", "keycard-api-key", true},
		{"Bearer", "Bearer ", false},
		{"Bearer", "Beare", false},
		{"Basic", "Baſic", false},                     // U+017F LATIN SMALL LETTER LONG S
		{"Keycard-API-Key", "Keycard-API-Key", false}, // U+212A KELVIN SIGN
		{"localhost", "localhoſt", false},
		{"@", "`", false}, // 0x40 and 0x60 differ by the case bit but are not letters
		{"[", "{", false},
	} {
		if got := EqualFold(tc.a, tc.b); got != tc.want {
			t.Errorf("EqualFold(%q, %q): got %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// Only ASCII letters lowercase. strings.ToLower maps the non-ASCII letters
// below to ASCII; ToLower must keep them.
func TestToLower(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{"github.com", "github.com"},
		{"GitHub.COM", "github.com"},
		{"HTTPS", "https"},
		{"g\u0130thub.com", "g\u0130thub.com"},           // U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE
		{"\u212aeycard.example", "\u212aeycard.example"}, // U+212A KELVIN SIGN
		{"G\u0130THUB.com", "g\u0130thub.com"},
		{"@[`{", "@[`{"}, // 0x40 and 0x60 differ by the case bit but are not letters
	} {
		if got := ToLower(tc.in); got != tc.want {
			t.Errorf("ToLower(%q): got %q, want %q", tc.in, got, tc.want)
		}
	}
}
