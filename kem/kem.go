package kem

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
)

// PublicKey is the Module-LWE public key: the NTT-free ring vector t = A·s + e
// together with the seed rho that deterministically expands to the public
// matrix A.
type PublicKey struct {
	T   [K]Poly
	Rho [32]byte
}

// SecretKey is the Module-LWE secret key: the short vector s plus everything
// needed for the Fujisaki-Okamoto transform (the public key, its hash, and the
// implicit-rejection trapdoor z).
type SecretKey struct {
	S      [K]Poly
	PK     PublicKey
	PKHash [32]byte
	Z      [32]byte
}

// Ciphertext is the Module-LWE ciphertext pair (u, v) in R_q^K × R_q.
type Ciphertext struct {
	U [K]Poly
	V Poly
}

// ErrInvalidSeed is returned when a caller-supplied seed has the wrong length.
var ErrInvalidSeed = errors.New("kem: seed must be 32 bytes")

// expandA deterministically expands the 32-byte seed rho into the K×K public
// matrix A over R_q, matching the Parse(SHAKE128(rho)) step of the spec.
func expandA(rho [32]byte) [K][K]Poly {
	var A [K][K]Poly
	for i := 0; i < K; i++ {
		for j := 0; j < K; j++ {
			h := sha3.NewSHAKE256()
			h.Write(rho[:])
			h.Write([]byte{byte(i), byte(j)})
			var buf [2 * N]byte
			h.Read(buf[:])
			for c := 0; c < N; c++ {
				v := binary.LittleEndian.Uint16(buf[2*c : 2*c+2])
				A[i][j][c] = int64(v) % Q
			}
		}
	}
	return A
}

// hashPublicKey computes H(pk) used throughout the FO transform.
func hashPublicKey(pk PublicKey) [32]byte {
	h := sha256.New()
	h.Write(pk.Rho[:])
	var tmp [8]byte
	for i := 0; i < K; i++ {
		for c := 0; c < N; c++ {
			binary.LittleEndian.PutUint64(tmp[:], uint64(pk.T[i][c]))
			h.Write(tmp[:])
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashPublicKey exposes H(pk) for callers building higher-level KEM-DEM
// constructions on top of this package.
func HashPublicKey(pk PublicKey) [32]byte { return hashPublicKey(pk) }

// KeyGen produces a Module-LWE keypair. If seed is nil, 32 bytes are drawn from
// crypto/rand; otherwise the supplied 32-byte seed deterministically drives
// key generation (useful for reproducible tests and known-answer vectors).
func KeyGen(seed []byte) (PublicKey, SecretKey, error) {
	var s [32]byte
	if seed == nil {
		if _, err := io.ReadFull(rand.Reader, s[:]); err != nil {
			return PublicKey{}, SecretKey{}, err
		}
	} else {
		if len(seed) != 32 {
			return PublicKey{}, SecretKey{}, ErrInvalidSeed
		}
		copy(s[:], seed)
	}

	g := sha256.Sum256(append([]byte("MIRAGE-KEM"), s[:]...))
	var rho, sigma [32]byte
	copy(rho[:], g[:16])
	copy(sigma[:], g[16:])

	zh := sha256.New()
	zh.Write([]byte("TRAPDOOR_Z"))
	zh.Write(s[:])
	var z [32]byte
	copy(z[:], zh.Sum(nil))

	A := expandA(rho)

	var sk SecretKey
	for i := 0; i < K; i++ {
		sk.S[i] = cbd(sigma[:], byte(i))
	}
	var e [K]Poly
	for i := 0; i < K; i++ {
		e[i] = cbd(sigma[:], byte(K+i))
	}

	var pk PublicKey
	pk.Rho = rho
	for i := 0; i < K; i++ {
		acc := e[i]
		for j := 0; j < K; j++ {
			acc = add(acc, mul(A[i][j], sk.S[j]))
		}
		pk.T[i] = acc
	}

	sk.PK = pk
	sk.PKHash = hashPublicKey(pk)
	sk.Z = z
	return pk, sk, nil
}

// encapsCoins derives the deterministic randomness r, e1, e2 from a message
// seed m and the public-key hash, exactly as the FO transform requires so that
// re-encryption during decapsulation is reproducible.
func encapsCoins(m [32]byte, pkHash [32]byte) (r, e1 [K]Poly, e2 Poly) {
	h := sha256.New()
	h.Write(m[:])
	h.Write(pkHash[:])
	var coins [32]byte
	copy(coins[:], h.Sum(nil))
	for i := 0; i < K; i++ {
		r[i] = cbd(coins[:], byte(i))
		e1[i] = cbd(coins[:], byte(K+i))
	}
	e2 = cbd(coins[:], byte(2*K))
	return r, e1, e2
}

// encodeMessage maps a 256-bit seed bijectively onto the coefficient set
// {0, ⌊q/2⌋}. Bit i of m becomes coefficient i.
func encodeMessage(m [32]byte) Poly {
	var p Poly
	half := int64(Q / 2)
	for c := 0; c < N; c++ {
		bit := (m[c/8] >> (7 - (c % 8))) & 1
		p[c] = modQ(int64(bit) * half)
	}
	return p
}

// decodeMessage rounds noisy coefficients back to {0, ⌊q/2⌋} and repacks bits.
// The accumulated LWE noise is small relative to q/4, so correct keys recover m
// exactly; a wrong key yields an essentially uniform m'.
func decodeMessage(noisy Poly) [32]byte {
	var m [32]byte
	q4 := int64(Q / 4)
	q34 := int64(3 * (Q / 4))
	for c := 0; c < N; c++ {
		v := modQ(noisy[c])
		if v > q4 && v < q34 {
			m[c/8] |= 1 << (7 - (c % 8))
		}
	}
	return m
}

// Encaps encapsulates the 256-bit seed m under pk, returning the lattice
// ciphertext (u, v). It is deterministic in (m, pk) by design (FO).
func Encaps(pk PublicKey, m [32]byte) Ciphertext {
	pkHash := hashPublicKey(pk)
	r, e1, e2 := encapsCoins(m, pkHash)
	A := expandA(pk.Rho)

	// u = A^T · r + e1
	var u [K]Poly
	for i := 0; i < K; i++ {
		acc := e1[i]
		for j := 0; j < K; j++ {
			acc = add(acc, mul(A[j][i], r[j]))
		}
		u[i] = acc
	}

	// v = t^T · r + e2 + encode(m)
	vAcc := e2
	for i := 0; i < K; i++ {
		vAcc = add(vAcc, mul(pk.T[i], r[i]))
	}
	v := add(vAcc, encodeMessage(m))
	return Ciphertext{U: u, V: v}
}

// Decaps decapsulates a ciphertext under sk. It returns the recovered seed and
// a validity flag. On any inconsistency (wrong key, tampered ciphertext) the
// Fujisaki-Okamoto implicit rejection kicks in: the returned seed is
// H(z ‖ c), a pseudorandom value that the DTE layer turns into a plausible
// decoy, and ok is false. The validity check is constant time.
func Decaps(sk SecretKey, ct Ciphertext) (m [32]byte, ok bool) {
	// noisy = v - s^T · u
	su := Poly{}
	for i := 0; i < K; i++ {
		su = add(su, mul(sk.S[i], ct.U[i]))
	}
	noisy := sub(ct.V, su)
	mPrime := decodeMessage(noisy)

	// Re-encrypt and compare in constant time.
	ctCheck := Encaps(sk.PK, mPrime)
	ctBytes := serializeCiphertext(ct)
	checkBytes := serializeCiphertext(ctCheck)
	valid := subtle.ConstantTimeCompare(ctBytes, checkBytes) // 1 if equal, 0 otherwise

	// Implicit rejection trapdoor seed.
	th := sha256.New()
	th.Write(sk.Z[:])
	th.Write(ctBytes)
	var mTrap [32]byte
	copy(mTrap[:], th.Sum(nil))

	var out [32]byte
	for i := 0; i < 32; i++ {
		out[i] = byte(subtle.ConstantTimeSelect(valid, int(mPrime[i]), int(mTrap[i])))
	}
	return out, valid == 1
}

// serializeCiphertext produces a deterministic byte encoding of a ciphertext:
// K polynomials of 2-byte little-endian coefficients for u, then v.
func serializeCiphertext(ct Ciphertext) []byte {
	buf := make([]byte, (K+1)*N*2)
	off := 0
	put := func(p Poly) {
		for c := 0; c < N; c++ {
			binary.LittleEndian.PutUint16(buf[off:off+2], uint16(p[c]))
			off += 2
		}
	}
	for i := 0; i < K; i++ {
		put(ct.U[i])
	}
	put(ct.V)
	return buf
}

// MarshalBinary encodes the ciphertext compactly (2 bytes per coefficient).
func (ct Ciphertext) MarshalBinary() ([]byte, error) {
	return serializeCiphertext(ct), nil
}

// UnmarshalBinary decodes a ciphertext produced by MarshalBinary.
func (ct *Ciphertext) UnmarshalBinary(data []byte) error {
	if len(data) != (K+1)*N*2 {
		return errors.New("kem: bad ciphertext length")
	}
	off := 0
	get := func() Poly {
		var p Poly
		for c := 0; c < N; c++ {
			p[c] = int64(binary.LittleEndian.Uint16(data[off : off+2]))
			off += 2
		}
		return p
	}
	for i := 0; i < K; i++ {
		ct.U[i] = get()
	}
	ct.V = get()
	return nil
}

// MarshalBinary encodes the public key: rho followed by K polynomials of 2-byte
// little-endian coefficients.
func (pk PublicKey) MarshalBinary() ([]byte, error) {
	buf := make([]byte, 32+K*N*2)
	copy(buf[:32], pk.Rho[:])
	off := 32
	for i := 0; i < K; i++ {
		for c := 0; c < N; c++ {
			binary.LittleEndian.PutUint16(buf[off:off+2], uint16(pk.T[i][c]))
			off += 2
		}
	}
	return buf, nil
}

// UnmarshalBinary decodes a public key.
func (pk *PublicKey) UnmarshalBinary(data []byte) error {
	if len(data) != 32+K*N*2 {
		return errors.New("kem: bad public key length")
	}
	copy(pk.Rho[:], data[:32])
	off := 32
	for i := 0; i < K; i++ {
		for c := 0; c < N; c++ {
			pk.T[i][c] = int64(binary.LittleEndian.Uint16(data[off : off+2]))
			off += 2
		}
	}
	return nil
}

// MarshalBinary encodes the secret key as s, the public key, the pk hash, and z.
func (sk SecretKey) MarshalBinary() ([]byte, error) {
	pkb, err := sk.PK.MarshalBinary()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 0, K*N*2+len(pkb)+64)
	for i := 0; i < K; i++ {
		for c := 0; c < N; c++ {
			var t [2]byte
			binary.LittleEndian.PutUint16(t[:], uint16(sk.S[i][c]))
			buf = append(buf, t[:]...)
		}
	}
	buf = append(buf, pkb...)
	buf = append(buf, sk.PKHash[:]...)
	buf = append(buf, sk.Z[:]...)
	return buf, nil
}

// UnmarshalBinary decodes a secret key.
func (sk *SecretKey) UnmarshalBinary(data []byte) error {
	need := K*N*2 + 32 + K*N*2 + 64
	if len(data) != need {
		return errors.New("kem: bad secret key length")
	}
	off := 0
	for i := 0; i < K; i++ {
		for c := 0; c < N; c++ {
			sk.S[i][c] = int64(binary.LittleEndian.Uint16(data[off : off+2]))
			off += 2
		}
	}
	if err := sk.PK.UnmarshalBinary(data[off : off+32+K*N*2]); err != nil {
		return err
	}
	off += 32 + K*N*2
	copy(sk.PKHash[:], data[off:off+32])
	off += 32
	copy(sk.Z[:], data[off:off+32])
	return nil
}
