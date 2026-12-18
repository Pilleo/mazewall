package otelwire

import "testing"

func TestFormatAbstractUnixPreservesEmbeddedNUL(t *testing.T) {
	raw := []byte{'a', 'b', 0, 'c', 0x7f, '\n'}
	got := formatAbstractUnix(raw)
	want := `@ab\x00c\x7f\x0a`
	if got != want {
		t.Fatalf("formatAbstractUnix = %q, want %q", got, want)
	}

	if empty := formatAbstractUnix(nil); empty != "@" {
		t.Fatalf("formatAbstractUnix empty slice = %q, want \"@\"", empty)
	}
}
