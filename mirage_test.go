package mirage_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/zaheercena/MIRAGE-KEM"
)

func mustKeyGen(t *testing.T) (mirage.PublicKey, mirage.SecretKey) {
	t.Helper()
	pk, sk, err := mirage.KeyGen(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	pk, sk := mustKeyGen(t)

	cases := map[string][]byte{
		"empty":      {},
		"text":       []byte("REAL INTEL: Operation Starlight begins at 0200 UTC."),
		"binary":     {0x00, 0xff, 0x10, 0x00, 0xde, 0xad, 0xbe, 0xef},
		"large-1MiB": make([]byte, 1<<20),
	}
	// fill large case with pseudo-random data
	rand.Read(cases["large-1MiB"])

	for name, plaintext := range cases {
		ct, err := mirage.Encrypt(pk, plaintext)
		if err != nil {
			t.Fatalf("%s: encrypt: %v", name, err)
		}
		got, ok := mirage.Decrypt(sk, ct)
		if !ok {
			t.Fatalf("%s: legitimate decryption rejected", name)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("%s: round trip mismatch (got %d bytes, want %d)", name, len(got), len(plaintext))
		}
	}
}

func TestWrongKeyYieldsDecoy(t *testing.T) {
	pk, _ := mustKeyGen(t)
	_, wrongSK := mustKeyGen(t)

	plaintext := []byte("the real secret")
	ct, err := mirage.Encrypt(pk, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := mirage.Decrypt(wrongSK, ct)
	if ok {
		t.Fatal("wrong key must not authenticate")
	}
	if bytes.Equal(got, plaintext) {
		t.Fatal("wrong key must not reveal the plaintext")
	}
	if len(got) == 0 {
		t.Fatal("wrong key should yield a non-empty decoy")
	}
	// Deterministic decoy: same wrong key, same output.
	again, _ := mirage.Decrypt(wrongSK, ct)
	if !bytes.Equal(got, again) {
		t.Fatal("decoy must be deterministic for a given wrong key")
	}
}

func TestCiphertextMarshalRoundTrip(t *testing.T) {
	pk, sk := mustKeyGen(t)
	plaintext := []byte("marshal me, any bytes allowed")
	ct, err := mirage.Encrypt(pk, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ct.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var ct2 mirage.Ciphertext
	if err := ct2.UnmarshalBinary(enc); err != nil {
		t.Fatal(err)
	}
	got, ok := mirage.Decrypt(sk, &ct2)
	if !ok || !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip after marshal failed (ok=%v)", ok)
	}
}

func TestDecryptNilCiphertext(t *testing.T) {
	_, sk := mustKeyGen(t)
	got, ok := mirage.Decrypt(sk, nil)
	if ok || len(got) == 0 {
		t.Fatal("nil ciphertext must yield a decoy and false")
	}
}

func TestDeterministicKeys(t *testing.T) {
	seed := make([]byte, 32)
	rand.Read(seed)
	pk1, sk1, err := mirage.KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	pk2, sk2, err := mirage.KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	ct1, _ := mirage.Encrypt(pk1, []byte("x"))
	ct2, _ := mirage.Encrypt(pk2, []byte("x"))
	d1, ok1 := mirage.Decrypt(sk1, ct1)
	d2, ok2 := mirage.Decrypt(sk2, ct2)
	if !ok1 || !ok2 || !bytes.Equal(d1, d2) || d1[0] != 'x' {
		t.Fatal("deterministic keys should behave identically")
	}
}
