// Command example is a minimal end-to-end demonstration of the MIRAGE-KEM
// library: it generates a keypair, encrypts the word "Kryptos", decrypts it
// with the correct key, and shows the decoy produced by a wrong key.
//
// Run it from the repository root with:
//
//	go run ./examples/encrypt
package main

import (
	"fmt"

	"github.com/zaheercena/MIRAGE-KEM"
)

func main() {
	pk, sk, err := mirage.KeyGen(nil)
	if err != nil {
		panic(err)
	}

	ct, err := mirage.Encrypt(pk, []byte("Kryptos"))
	if err != nil {
		panic(err)
	}

	pt, ok := mirage.Decrypt(sk, ct)
	fmt.Printf("correct key -> ok=%v plaintext=%q\n", ok, string(pt))

	_, wrongSk, _ := mirage.KeyGen(nil)
	decoy, ok := mirage.Decrypt(wrongSk, ct)
	fmt.Printf("wrong key   -> ok=%v decoy=%q\n", ok, string(decoy))
}
