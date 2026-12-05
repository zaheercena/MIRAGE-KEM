// Package kem implements the ring-arithmetic core of MIRAGE-KEM, a
// Module-LWE key-encapsulation mechanism over the cyclotomic ring
//
//	R_q = Z_q[x] / (x^n + 1),  n = 256, q = 3329.
//
// The ring is the same one used by NIST FIPS 203 (ML-KEM/Kyber). No integer
// factorisation, modular exponentiation with a composite modulus, or discrete
// logarithm is involved anywhere: the modulus q is a small public prime and the
// security rests entirely on the Shortest Vector Problem in module lattices, for
// which neither Shor's algorithm nor any known polynomial-time classical
// algorithm gives an advantage.
//
// Multiplication here is the simple, obviously-correct schoolbook negacyclic
// convolution (O(n^2)). For n = 256 this is fast enough for a reference
// implementation and keeps the arithmetic auditable. A Number Theoretic
// Transform (O(n log n)) is the standard optimisation used by production ML-KEM
// and is deliberately left out rather than shipped unverified.
package kem

import "crypto/sha3"

// Ring parameters. n must be a power of two so that x^n+1 is the irreducible
// 2n-th cyclotomic polynomial, and q must be prime.
const (
	N   = 256  // ring dimension (power of two)
	Q   = 3329 // prime modulus
	K   = 3    // module rank (ML-KEM-768 security level)
	Eta = 2    // centred-binomial noise parameter
)

// Poly is an element of R_q = Z_q[x]/(x^N + 1). Every coefficient is kept
// fully reduced in [0, Q).
type Poly [N]int64

// modQ reduces x into [0, Q).
func modQ(x int64) int64 {
	r := x % Q
	if r < 0 {
		r += Q
	}
	return r
}

// add returns a+b in R_q.
func add(a, b Poly) Poly {
	var r Poly
	for i := 0; i < N; i++ {
		r[i] = modQ(a[i] + b[i])
	}
	return r
}

// sub returns a-b in R_q.
func sub(a, b Poly) Poly {
	var r Poly
	for i := 0; i < N; i++ {
		r[i] = modQ(a[i] - b[i])
	}
	return r
}

// mul multiplies a and b in R_q using negacyclic (schoolbook) convolution:
// x^N = -1, so a product that overflows index N-1 wraps around with a sign
// flip.
func mul(a, b Poly) Poly {
	var r Poly
	for i := 0; i < N; i++ {
		ai := a[i]
		if ai == 0 {
			continue
		}
		for j := 0; j < N; j++ {
			if b[j] == 0 {
				continue
			}
			idx := i + j
			prod := ai * b[j]
			if idx < N {
				r[idx] = modQ(r[idx] + prod)
			} else {
				r[idx-N] = modQ(r[idx-N] - prod)
			}
		}
	}
	return r
}

// cbd samples a polynomial from the centred binomial distribution CBD_eta using
// SHAKE-256(seed || nonce) as the entropy source. Each coefficient is the
// difference of two sums of eta bits, giving small-magnitude noise in
// [-eta, eta]. The nonce byte provides domain separation so one seed yields many
// independent noise polynomials.
func cbd(seed []byte, nonce byte) Poly {
	h := sha3.NewSHAKE256()
	h.Write(seed)
	h.Write([]byte{nonce})
	var buf [N]byte
	h.Read(buf[:])
	var p Poly
	for i := 0; i < N; i++ {
		b := buf[i]
		a := int64((b & 1) + ((b >> 1) & 1))
		c := int64(((b >> 2) & 1) + ((b >> 3) & 1))
		p[i] = modQ(a - c)
	}
	return p
}
