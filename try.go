package main

import (
	"fmt"
	"github.com/zaheercena/mirage-kem"
)

func main() {
	pk, sk, _ := mirage.KeyGen(nil)
	ct, _ := mirage.Encrypt(pk, []byte("Kryptos"))
	pt, ok := mirage.Decrypt(sk, ct)
	fmt.Println(ok, string(pt)) // true Kryptos
}

