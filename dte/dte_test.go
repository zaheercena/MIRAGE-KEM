package dte

import (
	"testing"
)

func TestTokenRoundTrip(t *testing.T) {
	cases := [][]string{
		{"DIRECTIVE:", "NODE_OMEGA", "EXECUTED", "AT_0200_UTC"},
		{"OVERRIDE:", "AUTHORIZED"},
		nil,
		{"PAYLOAD:", "ROUTED", "CONFIRMED", "VAULT_09"},
	}
	for _, tokens := range cases {
		seed, err := EncodeTokens(tokens)
		if err != nil {
			t.Fatalf("EncodeTokens(%v): %v", tokens, err)
		}
		got := DecodeTokens(seed)
		if len(got) != len(tokens) {
			t.Fatalf("round trip %v -> %v", tokens, got)
		}
		for i := range tokens {
			if got[i] != tokens[i] {
				t.Fatalf("round trip %v -> %v", tokens, got)
			}
		}
	}
}

func TestDecodeIsDeterministic(t *testing.T) {
	m := New()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	a := m.Decode(seed)
	b := m.Decode(seed)
	if a != b {
		t.Fatalf("Decode not deterministic: %q vs %q", a, b)
	}
	if a == "" {
		t.Fatal("Decode returned empty string")
	}
}

func TestDecodeTotalAndVaried(t *testing.T) {
	m := New()
	seen := make(map[string]bool)
	for i := 0; i < 200; i++ {
		var seed [32]byte
		seed[0] = byte(i)
		seed[7] = byte(i * 7)
		seed[31] = byte(i * 13)
		out := m.Decode(seed)
		if out == "" {
			t.Fatal("Decode must be total (never empty)")
		}
		seen[out] = true
	}
	if len(seen) < 10 {
		t.Fatalf("expected varied decoys, got only %d distinct", len(seen))
	}
}
