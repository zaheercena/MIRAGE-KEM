# MIRAGE-KEM

**M**odule-Lattice **I**mplicit-**R**ejection & **A**dversarial **G**rammar **E**ncapsulation — a post-quantum, honey-encryption key-encapsulation mechanism written in Go.

MIRAGE-KEM encrypts and decrypts **any kind of information** (text, files, images, arbitrary binary). Its distinguishing property is the *honey* behaviour: decrypting with the **wrong key** (or a tampered ciphertext) does not return an obvious blob of high-entropy garbage. Instead it deterministically returns a syntactically valid, plausible-looking decoy string. There is no "decryption failed" signal for an automated analyst — human or AI — to latch onto.

> **Status: research / educational reference implementation.** Not audited, not standardised, and not production-hardened. The "resists AI/LLM cryptanalysis" property is a *design goal* of the honey-encryption layer, not a proven security guarantee. Do not use it to protect real secrets. See [Disclaimer](#disclaimer).

---

## Contents

- [How it works](#how-it-works)
- [Install](#install)
- [Quick start (verified walkthrough)](#quick-start-verified-walkthrough)
- [CLI usage](#cli-usage)
- [Library usage](#library-usage)
- [Package layout](#package-layout)
- [Security notes](#security-notes)
- [Testing](#testing)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## How it works

MIRAGE-KEM is a **KEM-DEM** construction with a honey-encryption twist.

1. **KEM (Module-LWE).** The core is a Module-LWE key-encapsulation mechanism over the cyclotomic ring

   ```
   R_q = Z_q[x] / (x^256 + 1),   q = 3329,  module rank k = 3
   ```

   — the same ring and parameters as NIST FIPS 203 (ML-KEM/Kyber), giving roughly the ML-KEM-768 security level against classical and quantum adversaries. Security rests on the Shortest Vector Problem in module lattices. **No integer factorisation, no RSA/ECC, no discrete log** is involved, so Shor-style factoring gives an attacker nothing to grab onto.

   Encapsulation embeds a fresh random 256-bit seed `m` into a lattice ciphertext `(u, v)` and uses the **Fujisaki-Okamoto (FO) transform** for IND-CCA2 security: decapsulation re-encrypts and compares in constant time.

2. **DEM (SHAKE-256 stream cipher).** The seed `m` and the public-key hash derive a symmetric key `K`; the plaintext (of any length and any byte distribution) is XORed with the SHAKE-256 keystream. This is what lets MIRAGE-KEM encrypt *any* information, not just short tokens.

3. **DTE (honey decoy).** On a failed decapsulation, the FO implicit rejection produces a pseudorandom trapdoor seed `H(z ‖ c)`. The **Distribution-Transforming Encoder** (`dte` package) maps *any* 256-bit seed — valid or trapdoor — to a coherent command-line string via a word-level Markov model. The map is **total** (no failure branch) and **deterministic** (same wrong key ⇒ same decoy), so a wrong key yields a stable, plausible false "plaintext".

```
                 ┌─────────── legitimate key ───────────┐
 plaintext ──► DEM XOR ◄── K = H(m, H(pk)) ──► Decaps ──┤──► exact plaintext  (ok = true)
                 └── wrong key / tamper ──► H(z‖c) ──► DTE ──► decoy string (ok = false)
```

---

## Install

Requires **Go 1.24+** (uses the standard-library `crypto/sha3`). No external dependencies.

**Repository:** <https://github.com/zaheercena/MIRAGE-KEM>

Clone it and build the CLI:

```sh
git clone https://github.com/zaheercena/MIRAGE-KEM
cd MIRAGE-KEM
make build          # produces ./bin/mirage
```

Install the library directly with:

```sh
go get github.com/zaheercena/MIRAGE-KEM
```

---

## Quick start (verified walkthrough)

A complete, copy-paste session that encrypts the word `Kryptos` and decrypts it
back. Run it from the repository root (after `make build`):

Single Command RUN
```sh
./bin/mirage keygen -pub public.key -sec
 secret.key && ./bin/mirage encrypt -pub p
ublic.key -in kryptos.txt -out kryptos.mir
age && ./bin/mirage decrypt -sec secret.ke
y -in kryptos.mirage -out kryptos.out && c
at kryptos.out
```

Expected output:

```
wrote public.key (1568 bytes) and secret.key (3168 bytes)
encrypted 7 bytes -> kryptos.mirage (2071 bytes)
decrypted 7 bytes -> kryptos.out (authentic)
Kryptos is a sculpture by the American artist Jim Sanborn located on the grounds of the Central Intelligence Agency (CIA) headquarters, the George Bush Center for Intelligence in Langley, Virginia

https://en.wikipedia.org/wiki/Kryptos
```


Normal Commands 

```sh
# 1. Generate a keypair
./bin/mirage keygen -pub public.key -sec secret.key

# 2. Make a file containing the word
printf 'Kryptos' > kryptos.txt

# 3. Encrypt it
./bin/mirage encrypt -pub public.key -in kryptos.txt -out kryptos.mirage

# 4. Decrypt it back with the matching secret key
./bin/mirage decrypt -sec secret.key -in kryptos.mirage -out kryptos.out

# 5. See the result
cat kryptos.out        # -> Kryptos
```

Expected output:

```
wrote public.key (1568 bytes) and secret.key (3168 bytes)
encrypted 7 bytes -> kryptos.mirage (2071 bytes)
decrypted 7 bytes -> kryptos.out (authentic)
Kryptos
```

### See the honey/decoy behaviour

Decrypt the same file with a **different** (wrong) secret key. Instead of an error
or garbage, you get a deterministic, plausible decoy:

```sh
./bin/mirage keygen -pub other_pub.key -sec wrong.key
./bin/mirage decrypt -sec wrong.key -in kryptos.mirage -out decoy.txt
cat decoy.txt          # -> e.g. "DIRECTIVE confirmed REF_AE149318"
```

The wrong key never reveals `Kryptos`; it always yields a stable decoy string.

> **Tip:** keep `secret.key` private and share `public.key` so others can encrypt
> messages to you. `.gitignore` already excludes `*.key`, `*.ct`, `*.mirage`, etc.,
> so key material is not committed by accident.

---

## CLI usage

Build the binary once (`make build`), then run `./bin/mirage` — or use
`go run ./cmd/mirage` in place of `./bin/mirage` in any command below.

```sh
# 1. Generate a keypair
./bin/mirage keygen -pub public.key -sec secret.key

# 2. Encrypt any file (text, image, archive, ...)
./bin/mirage encrypt -pub public.key -in message.bin -out message.mirage

# 3. Decrypt with the correct secret key -> original bytes
./bin/mirage decrypt -sec secret.key -in message.mirage -out message.bin

# Decrypt with the WRONG secret key -> a deterministic decoy, no error
./bin/mirage decrypt -sec wrong.key   -in message.mirage -out decoy.txt
```

Example:

```
$ ./bin/mirage encrypt -pub public.key -in msg.txt -out msg.mirage
encrypted 52 bytes -> msg.mirage (2116 bytes)

$ ./bin/mirage decrypt -sec secret.key -in msg.mirage -out out.txt
decrypted 52 bytes -> out.txt (authentic)

$ ./bin/mirage decrypt -sec wrong.key -in msg.mirage -out decoy.txt
key did not authenticate; wrote 32-byte decoy -> decoy.txt
```

Add `-seed <64 hex chars>` to `keygen` for deterministic, reproducible **keys**
(useful for tests and known-answer comparisons). Note that encryption itself still
uses fresh randomness, so ciphertexts differ between runs even with the same keys.

---

## Library usage

```go
package main

import (
    "fmt"
    "github.com/zaheercena/MIRAGE-KEM"
)

func main() {
    pk, sk, _ := mirage.KeyGen(nil) // nil => crypto/rand

    // Encrypt ANY bytes.
    ct, _ := mirage.Encrypt(pk, []byte("REAL INTEL: begins at 0200 UTC."))

    // Legitimate decrypt: exact bytes, ok == true.
    pt, ok := mirage.Decrypt(sk, ct)
    fmt.Println(ok, string(pt))

    // Wrong key: deterministic decoy, ok == false.
    _, wrongSk, _ := mirage.KeyGen(nil)
    decoy, ok := mirage.Decrypt(wrongSk, ct)
    fmt.Println(ok, string(decoy)) // e.g. "DIRECTIVE confirmed REF_AE149318"
}
```

Ciphertexts, public keys, and secret keys implement `encoding.BinaryMarshaler` /
`BinaryUnmarshaler` for storage and transport.

---

## Package layout

| Path          | Purpose                                                        |
|---------------|----------------------------------------------------------------|
| `.`           | `mirage` — high-level `KeyGen` / `Encrypt` / `Decrypt` (KEM-DEM) |
| `kem/`        | Module-LWE core: ring arithmetic, keygen, encaps/decaps, FO    |
| `dte/`        | Branchless Markov Distribution-Transforming Encoder (honey)    |
| `cmd/mirage/` | Command-line interface                                         |

---

## Security notes

- **Post-quantum.** Underlying hardness is Module-LWE (SVP in module lattices). There is no composite modulus to factor and no group to take discrete logs in.
- **IND-CCA2.** The FO transform with implicit rejection (constant-time ciphertext comparison via `crypto/subtle`) is intended to stop chosen-ciphertext probing.
- **Honey / anti-oracle.** Failed decryptions return deterministic, low-perplexity decoys rather than a distinguishable failure, removing the entropy/perplexity "stopping criterion" an automated solver would otherwise use.
- **Ring multiplication** is the simple, auditable schoolbook negacyclic convolution (O(n²)). Production ML-KEM uses an NTT (O(n log n)); that optimisation is intentionally omitted here rather than shipped unverified.
- **No magic header.** The DTE is a total function with no structural branch that leaks whether a decryption succeeded.

### Known limitations

- Not constant-time throughout (the schoolbook multiply and the DTE are not constant-time); only the FO comparison is.
- The decoy Markov corpus is tiny, so decoys are repetitive. A real deployment would use a domain-trained generative model as the DTE.
- Key and ciphertext sizes are large (reference, un-compressed).
- **Unaudited. Do not use for real secrets.**

---

## Testing

### Automated tests

```sh
make test            # go test ./...
go test -race ./...  # with the race detector
go test -v ./...     # verbose, per-test output
```

The suite covers ring identities, Module-LWE keygen/encaps/decaps round-trips,
wrong-key implicit rejection, tamper rejection, key/ciphertext marshalling, the
DTE token codec and decoy totality/determinism, and end-to-end "encrypt any bytes"
round-trips (empty, text, binary, 1 MiB).

### Manual end-to-end test

Build the CLI and run the [Quick start walkthrough](#quick-start-verified-walkthrough)
above — it encrypts `Kryptos` and decrypts it back to `Kryptos`, then shows a wrong
key producing a decoy.

### Test vectors / deterministic keys

Pass `-seed <64 hex chars>` to `keygen` for reproducible keys, which makes runs
repeatable for debugging or known-answer comparisons:

```sh
./bin/mirage keygen -seed 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  -pub public.key -sec secret.key
```

---

## Disclaimer

This is an independent research and educational project. It is **not** a substitute
for a vetted, audited cryptographic library (e.g. Go's `crypto/mlkem`). The
"misleads AI" behaviour is a honey-encryption design property, not a formal
security proof, and the accompanying manuscript/claims have not been peer-reviewed.
Use at your own risk.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Zaheer Ahmad (BraneIQ).