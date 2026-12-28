package main

import (
	"context"
	"crypto/hpke"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"log"

	"flag"
	"fmt"
	"os"

	kms "cloud.google.com/go/kms/apiv1"

	kmshpke "github.com/salrashid123/kms-hpke"
	"github.com/salrashid123/kms-hpke/gcpkms"
)

var (
	// mlkem768
	// kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	// publicKey = flag.String("publicKey", "../certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key")

	// xwing
	kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "../certs/pub-ml-kem-768-xwing-public-gcpkms.pem", "Public Key")
)

func main() {
	flag.Parse()

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		panic(err)
	}
	defer kmsclient.Close()

	// or get it from the PEM
	var pukixFile kmshpke.SubjectPublicKeyInfo
	pubPEMblock, rest := pem.Decode([]byte(pubPEMBytes))
	if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukixFile); err != nil {
		fmt.Printf("error unmarshaling publicKey PEM to asn1: %v", err)
		return

	} else if len(rest) != 0 {
		fmt.Printf("trailing data found during pemDecode")
		return
	}

	var ct []byte
	var dataToEncrypt = []byte("some data to encrpt with hpke")
	info := []byte("example")

	// for mlkem768
	// kem, kdf, aead := hpke.MLKEM768(), hpke.HKDFSHA256(), hpke.AES256GCM()

	// use crypto/hpke to encrypt xwing
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()

	// if you want, you can get the hpke.PublciKey from kms direct but its preferable to read it from a file
	// publicKey, err := gcpkms.NewPublicKey(nil, *kmsURI, kmsclient, kmspb.PublicKey_XWING_RAW_BYTES)
	// if err != nil {
	// 	log.Fatalf("error getting public key from KMS: %v", err)
	// }

	publicKey, err := kem.NewPublicKey(pukixFile.PublicKey.Bytes)
	if err != nil {
		log.Fatalf("error getting public key: %v", err)
	}
	ct, err = hpke.Seal(publicKey, kdf, aead, info, dataToEncrypt)
	if err != nil {
		log.Fatalf("error encrypting: %v", err)
	}

	fmt.Printf("CipherText %s\n", base64.StdEncoding.EncodeToString(ct))
	fmt.Println()
	recoveredplaintext, err := gcpkms.Open(*kmsURI, kmsclient, kem, kdf, aead, info, ct)
	if err != nil {
		log.Fatalf("error decrypting: %v", err)
	}

	fmt.Printf("PlainText: %s\n", string(recoveredplaintext))

	// Test with sender, recipient and AAD

	aad := []byte("myaad")

	enc, sender, err := hpke.NewSender(publicKey, kdf, aead, info)
	if err != nil {
		log.Fatalf("error creating sender: %v", err)
	}

	ciphertext, err := sender.Seal(aad, dataToEncrypt)
	if err != nil {
		log.Fatalf("error sealing with sender: %v", err)
	}

	rdec, err := gcpkms.NewRecipient(enc, *kmsURI, kmsclient, kem, kdf, aead, info)
	if err != nil {
		log.Fatalf("error getting recipient: %v", err)
	}

	dec, err := rdec.Open(aad, ciphertext)
	if err != nil {
		log.Fatalf("error opening with recipient: %v", err)
	}
	fmt.Printf("PlainText as recipient: %s\n", string(dec))
}
