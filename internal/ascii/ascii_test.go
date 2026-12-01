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
