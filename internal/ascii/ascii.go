// Package ascii compares protocol strings by ASCII rules.
package ascii

// EqualFold reports whether a and b are equal when ASCII letters compare
// without case. Every other byte must match exactly, so "ſ" does not match "s".
// Token types, header names and hostnames compare this way.
func EqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
