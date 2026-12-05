package kem

import (
	"crypto/rand"
	"testing"
)

func randPoly(t *testing.T) Poly {
	t.Helper()
	var p Poly
	for i := 0; i < N; i++ {
		p[i] = int64(randInt(t)) % Q
	}
	return p
}

func randInt(t *testing.T) int {
	t.Helper()
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return int(b[0])<<8 | int(b[1])
}

// TestRingArithmetic sanity-checks the ring identities.
func TestRingArithmetic(t *testing.T) {
	a := randPoly(t)
	b := randPoly(t)
	c := randPoly(t)

	// (a*b)*c == a*(b*c)
	if mul(mul(a, b), c) != mul(a, mul(b, c)) {
		t.Fatal("multiplication not associative")
	}
	// a*b == b*a
	if mul(a, b) != mul(b, a) {
		t.Fatal("multiplication not commutative")
	}
	// a*(b+c) == a*b + a*c
	if mul(a, add(b, c)) != add(mul(a, b), mul(a, c)) {
		t.Fatal("distributivity failed")
	}
}

// TestNegacyclic checks x * x^(n-1) = x^n = -1.
func TestNegacyclic(t *testing.T) {
	var x, xn1 Poly
	x[1] = 1
	xn1[N-1] = 1
	got := mul(x, xn1)
	if got[0] != Q-1 { // -1 mod Q
		t.Fatalf("x*x^(n-1) constant coeff = %d, want %d", got[0], Q-1)
	}
}

// TestMulIdentity checks multiplication by the multiplicative identity 1.
func TestMulIdentity(t *testing.T) {
	a := randPoly(t)
	var one Poly
	one[0] = 1
	if mul(a, one) != a {
		t.Fatal("a*1 != a")
	}
}
