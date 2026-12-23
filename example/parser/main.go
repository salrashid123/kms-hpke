package main

import (
	"crypto/hpke"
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

	// read the public key in PEM format and print it out

	pubBytes, err := os.ReadFile(rawPublicKey768)
	if err != nil {
		panic(err)
	}
	fmt.Printf("PEM Public key from file \n%s\n", string(pubBytes))

	// extract the encapsulationKey raw bytes from the PEM key
	puk, puoid, err := kmshpke.GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubBytes)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Public OID %v\n", &puoid)

	fmt.Println()

	// create a encapsulationKey object from the raw key bytes
	ek, err := mlkem.NewEncapsulationKey768(puk)
	if err != nil {
		panic(err)
	}

	// now, just to test the inverse, convert the encapsulationkey back into PEM format
	recoveredPubBytes, err := kmshpke.GetSubjectPublicKeyInfoPEMFromEncapsulationKey(ek.Bytes(), kmshpke.MLKEM768_OID)
	if err != nil {
		panic(err)
	}

	// compare the regenerated key with what we originally extracted from the file; these should be identical
	fmt.Printf("Recovered Key \n%s\n", string(recoveredPubBytes))

	senderSharedSecret, ciphertext := ek.Encapsulate()

	privBytes, err := os.ReadFile(rawPrivateKey768)
	if err != nil {
		panic(err)
	}
	fmt.Printf("PEM Private key from file \n%s\n", string(privBytes))

	// now extract the raw decapsulation key bytes from the raw private seed:
	prk, proid, err := kmshpke.GetDeCapsulationKeyFromPrivateKeyInfoPEM(privBytes)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Private OID %v\n", &proid)

	// create a decapsulation key for this given the bytes
	dk, err := mlkem.NewDecapsulationKey768(prk)
	if err != nil {
		panic(err)
	}

	// now, just to test the inverse, convert the encapsulationkey back into PEM format
	recoveredPrivBytes, err := kmshpke.GetPrivateKeyInfoPEMFromDecapsulationKey(dk.Bytes(), kmshpke.MLKEM768_OID)
	if err != nil {
		panic(err)
	}

	// compare the regenerated key with what we originally extracted from the file; these should be identical
	fmt.Printf("Recovered Private Key Key \n%s\n", string(recoveredPrivBytes))

	recoveredSharedSecret, err := dk.Decapsulate(ciphertext)
	if err != nil {
		panic(err)
	}
	fmt.Println()
	fmt.Printf("senderSharedSecret %s\n", base64.StdEncoding.EncodeToString(senderSharedSecret))
	fmt.Printf("recoverdSharedSecret %s\n", base64.StdEncoding.EncodeToString(recoveredSharedSecret))

	/// now do hpke encryption/decryption

	k, h, a := hpke.MLKEM768(), hpke.HKDFSHA256(), hpke.AES256GCM()

	pk, err := k.NewPublicKey(puk)
	if err != nil {
		panic(err)
	}
	ct, err := hpke.Seal(pk, h, a, []byte("ctx"), []byte("secret"))
	if err != nil {
		panic(err)
	}

	pdk, err := k.NewPrivateKey(prk)
	if err != nil {
		panic(err)
	}
	pt, err := hpke.Open(pdk, h, a, []byte("ctx"), ct)
	if err != nil {
		panic(err)
	}

	fmt.Printf("decrypting using standard hpke: %s\n", string(pt))
}
