package main

import (
	"crypto/mlkem"
	"encoding/base64"

	kmshpke "github.com/salrashid123/kms-hpke"

	"flag"
	"fmt"
	"os"
)

const (
	rawPublicKey768  = "../certs/pub-ml-kem-768-public.pem"
	rawPublicKey1024 = "../certs/pub-ml-kem-1024-public.pem"

	rawPrivateKey768  = "../certs/priv-ml-kem-768-private.pem"
	rawPrivateKey1024 = "../erts/priv-ml-kem-1024-private.pem"
)

func main() {
	flag.Parse()

	pubBytes, err := os.ReadFile(rawPublicKey768)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubBytes))

	puk, puoid, err := kmshpke.GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubBytes)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Public OID %v\n", &puoid)

	fmt.Println()
	ek, err := mlkem.NewEncapsulationKey768(puk)
	if err != nil {
		panic(err)
	}

	senderSharedSecret, ciphertext := ek.Encapsulate()

	privBytes, err := os.ReadFile(rawPrivateKey768)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(privBytes))

	prk, proid, err := kmshpke.GetDeCapsulationKeyFromPrivateKeyInfoPEM(privBytes)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Private OID %v\n", &proid)

	dk, err := mlkem.NewDecapsulationKey768(prk)
	if err != nil {
		panic(err)
	}

	recoveredSharedSecret, err := dk.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println()
	fmt.Printf("senderSharedSecret %s\n", base64.StdEncoding.EncodeToString(senderSharedSecret))
	fmt.Printf("recoverdSharedSecret %s\n", base64.StdEncoding.EncodeToString(recoveredSharedSecret))

}
