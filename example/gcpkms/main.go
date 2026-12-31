package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"

	"flag"
	"fmt"
	"os"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/salrashid123/kms-hpke/gcpkms"
)

var (
	kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "../certs/pub-ml-kem-768-public-gcpkms.pem", "Public Key")
)

func main() {
	flag.Parse()

	ctx := context.Background()

	//os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/path/to/sa.json")

	// first encrypt with the public key and construct an hpke.PublicKey

	// 1.  if you have the MLKEM public PEM key
	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubPEMBytes))

	// 1a:  parse the private key directly using upstream go
	//    requires go 1.28+
	//       go version go1.28-devel_e4ef5a29 Wed Dec 23 13:30:34 2026 -0800 linux/amd64

	// block, _ := pem.Decode(pubPEMBytes)
	// pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	// if err != nil {
	// 	panic(err)
	// }
	// encapsulator, ok := pub.(crypto.Encapsulator)
	// if !ok {
	// 	fmt.Printf("public key of type %T does not implement crypto.Encapsulator", pub)
	// 	return
	// }
	// hpkePub, err := hpke.NewMLKEMPublicKey(encapsulator)
	// if err != nil {
	// 	panic(err)
	// }

	// 1b: read the public key using gcpkms.NewPublicKey
	//    this returns hpke.PublicKey
	hpkePub, err := gcpkms.NewPublicKey(pubPEMBytes, "", nil, hpke.MLKEM768())
	if err != nil {
		panic(err)
	}

	// 1c:  you can also get an hpke.PublicKey via the KMS uri
	kmsclient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		panic(err)
	}
	defer kmsclient.Close()
	// hpkePub, err := gcpkms.NewPublicKey(nil, *kmsURI, kmsclient, hpke.MLKEM768())
	// if err != nil {
	// 	panic(err)
	// }

	// 1c. Finally, if you have the raw bytes for the encoded encapsulation key
	//    ek, err := mlkem.NewEncapsulationKey768([]byte("encap_key_bytes"))
	//    hpkePub, err := hpke.NewMLKEMPublicKey(ek)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := gcpkms.NewDecapsulator(*kmsURI, kmsclient, hpke.MLKEM768())
	if err != nil {
		panic(err)
	}

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	if err != nil {
		panic(err)
	}

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))

	/// *************************

	fmt.Println()

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	if err != nil {
		panic(err)
	}
	sciphertext, err := sender.Seal(info, []byte("secret message"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	if err != nil {
		panic(err)
	}
	cplaintext, err := recipient.Open(info, sciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))

}
