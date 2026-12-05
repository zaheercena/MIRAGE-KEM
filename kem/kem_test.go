package kem

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func TestKeyEncapsDecapsRoundTrip(t *testing.T) {
	pk, sk, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	for trial := 0; trial < 20; trial++ {
		var m [32]byte
		if _, err := randRead(m[:]); err != nil {
			t.Fatal(err)
		}
		ct := Encaps(pk, m)
		got, ok := Decaps(sk, ct)
		if !ok {
			t.Fatalf("trial %d: valid decapsulation rejected", trial)
		}
		if got != m {
			t.Fatalf("trial %d: recovered seed mismatch", trial)
		}
	}
}

func TestWrongKeyImplicitRejection(t *testing.T) {
	pk, _, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	randRead(m[:])
	ct := Encaps(pk, m)

	_, wrongSK, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := Decaps(wrongSK, ct); ok {
		t.Fatal("wrong key must not authenticate")
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	pk, sk, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	randRead(m[:])
	ct := Encaps(pk, m)
	ct.V[0] = (ct.V[0] + 1) % Q
	if _, ok := Decaps(sk, ct); ok {
		t.Fatal("tampered ciphertext must not authenticate")
	}
}

func TestDeterministicEncaps(t *testing.T) {
	pk, _, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	randRead(m[:])
	a := serializeCiphertext(Encaps(pk, m))
	b := serializeCiphertext(Encaps(pk, m))
	if !bytes.Equal(a, b) {
		t.Fatal("Encaps must be deterministic in (m, pk)")
	}
}

func TestKeyMarshalRoundTrip(t *testing.T) {
	pk, sk, err := KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	pkb, _ := pk.MarshalBinary()
	var pk2 PublicKey
	if err := pk2.UnmarshalBinary(pkb); err != nil {
		t.Fatal(err)
	}
	skb, _ := sk.MarshalBinary()
	var sk2 SecretKey
	if err := sk2.UnmarshalBinary(skb); err != nil {
		t.Fatal(err)
	}
	var m [32]byte
	randRead(m[:])
	ct := Encaps(pk, m)
	if _, ok := Decaps(sk2, ct); !ok {
		t.Fatal("decapsulation with unmarshalled key failed")
	}
	if _, ok := Decaps(sk, Encaps(pk2, m)); !ok {
		t.Fatal("encapsulation with unmarshalled public key failed")
	}
}

// randRead fills b from crypto/rand.
func randRead(b []byte) (int, error) {
	return io.ReadFull(rand.Reader, b)
}
