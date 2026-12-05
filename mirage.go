// Package mirage is the high-level API of MIRAGE-KEM: a post-quantum,
// honey-encryption KEM-DEM that can encrypt and decrypt ANY kind of data
// (arbitrary bytes, text, files, binary blobs).
//
// Construction (KEM-DEM):
//
//   - The KEM is the Module-LWE mechanism in the kem subpackage. It
//     encapsulates a fresh random 256-bit seed m into a lattice ciphertext.
//   - The DEM is a SHAKE-256 stream cipher keyed by K = H(m, H(pk)). The
//     plaintext is XORed with the keystream, so messages of any length and any
//     byte distribution are supported.
//   - The DTE (dte subpackage) provides the honey property: if decapsulation
//     fails (wrong key or tampered ciphertext) the Fujisaki-Okamoto implicit
//     rejection yields a pseudorandom seed that the DTE renders as a plausible
//     decoy command string instead of obvious garbage.
//
// A legitimate decryptor recovers the exact original bytes. Anyone else — human
// or automated/AI — gets a deterministic, syntactically valid decoy and no
// reliable signal that the decryption failed.
package mirage

import (
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"io"

	"github.com/zaheercena/MIRAGE-KEM/dte"
	"github.com/zaheercena/MIRAGE-KEM/kem"
)

// PublicKey and SecretKey alias the underlying Module-LWE key types so callers
// only need to import this package.
type (
	PublicKey     = kem.PublicKey
	SecretKey     = kem.SecretKey
	KEMCiphertext = kem.Ciphertext
)

// Ciphertext is a full MIRAGE-KEM ciphertext: the lattice part that carries the
// seed, the DEM nonce, and the XOR-masked body.
type Ciphertext struct {
	KEM   kem.Ciphertext
	Nonce [16]byte
	Body  []byte
}

// ErrBadCiphertext is returned for structurally invalid ciphertexts.
var ErrBadCiphertext = errors.New("mirage: malformed ciphertext")

var model = dte.New()

// KeyGen returns a fresh keypair. Pass nil for cryptographic randomness, or a
// 32-byte seed for deterministic, reproducible keys (tests / KATs).
func KeyGen(seed []byte) (PublicKey, SecretKey, error) {
	return kem.KeyGen(seed)
}

// demKey derives the 32-byte DEM key from the seed m and the public-key hash.
func demKey(m [32]byte, pkHash [32]byte) [32]byte {
	h := sha3.NewSHAKE256()
	h.Write([]byte("MIRAGE-KEM-DEM"))
	h.Write(m[:])
	h.Write(pkHash[:])
	var k [32]byte
	h.Read(k[:])
	return k
}

// keystream XORs src with the SHAKE-256 keystream derived from k and nonce.
func keystream(k [32]byte, nonce [16]byte, src []byte) []byte {
	out := make([]byte, len(src))
	h := sha3.NewSHAKE256()
	h.Write(k[:])
	h.Write(nonce[:])
	var block [64]byte
	for off := 0; off < len(src); off += len(block) {
		n := len(src) - off
		if n > len(block) {
			n = len(block)
		}
		h.Read(block[:])
		for i := 0; i < n; i++ {
			out[off+i] = src[off+i] ^ block[i]
		}
	}
	return out
}

// Encrypt encrypts arbitrary plaintext bytes under pk. The result can be
// decrypted only with the matching secret key; every other key deterministically
// yields a decoy.
func Encrypt(pk PublicKey, plaintext []byte) (*Ciphertext, error) {
	var m [32]byte
	if _, err := io.ReadFull(rand.Reader, m[:]); err != nil {
		return nil, err
	}
	pkHash := kem.HashPublicKey(pk)
	k := demKey(m, pkHash)

	ct := &Ciphertext{KEM: kem.Encaps(pk, m)}
	if _, err := io.ReadFull(rand.Reader, ct.Nonce[:]); err != nil {
		return nil, err
	}
	ct.Body = keystream(k, ct.Nonce, plaintext)
	return ct, nil
}

// Decrypt decrypts a ciphertext under sk. The boolean is true only for the
// legitimate key. On any failure it returns a deterministic decoy string (as
// bytes) and false — the honey-encryption behaviour.
func Decrypt(sk SecretKey, ct *Ciphertext) (plaintext []byte, ok bool) {
	if ct == nil {
		return []byte("DIRECTIVE: NODE_ALPHA STATUS_NOMINAL"), false
	}
	m, valid := kem.Decaps(sk, ct.KEM)
	if !valid {
		return []byte(model.Decode(m)), false
	}
	k := demKey(m, sk.PKHash)
	return keystream(k, ct.Nonce, ct.Body), true
}

// DecryptString is a convenience wrapper that returns the decoy as a string and
// reports validity, mirroring Decrypt.
func DecryptString(sk SecretKey, ct *Ciphertext) (string, bool) {
	b, ok := Decrypt(sk, ct)
	return string(b), ok
}

// MarshalBinary serialises the ciphertext as nonce || body || kem-part.
func (ct *Ciphertext) MarshalBinary() ([]byte, error) {
	kemPart, err := ct.KEM.MarshalBinary()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 16+len(ct.Body)+len(kemPart))
	buf = append(buf, ct.Nonce[:]...)
	buf = append(buf, kemPart...) // fixed length, used to delimit
	buf = append(buf, ct.Body...)
	return buf, nil
}

// UnmarshalBinary decodes a ciphertext produced by MarshalBinary.
func (ct *Ciphertext) UnmarshalBinary(data []byte) error {
	const kemLen = (kem.K + 1) * kem.N * 2
	if len(data) < 16+kemLen {
		return ErrBadCiphertext
	}
	copy(ct.Nonce[:], data[:16])
	if err := ct.KEM.UnmarshalBinary(data[16 : 16+kemLen]); err != nil {
		return err
	}
	body := make([]byte, len(data)-(16+kemLen))
	copy(body, data[16+kemLen:])
	ct.Body = body
	return nil
}
