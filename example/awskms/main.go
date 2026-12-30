package main

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"log"

	"flag"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/kms-hpke/awskms"
)

var (
	kmsURI    = flag.String("kmsURI", "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "../certs/pub-ml-kem-768-public-awskms.pem", "Public Key")
)

func main() {
	flag.Parse()

	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		log.Fatalf("unable to load SDK config, %v", err)
	}

	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(*publicKey)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(pubPEMBytes))

	hpkePub, err := awskms.NewPublicKey(pubPEMBytes, "", nil, hpke.MLKEM768())
	if err != nil {
		panic(err)
	}

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("encrypted secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := awskms.NewDecapsulator(*kmsURI, kmsClient, hpke.MLKEM768())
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

	fmt.Printf("decrypted: %s\n", string(recoveredplaintext))

	/// *************************

	fmt.Println()

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)
	if err != nil {
		panic(err)
	}

	aad := []byte("myaad")

	sciphertext, err := sender.Seal(aad, []byte("secret message"))
	if err != nil {
		panic(err)
	}
	fmt.Printf("encrpted secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	if err != nil {
		panic(err)
	}
	cplaintext, err := recipient.Open(aad, sciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("decrypted with open: %s\n", string(cplaintext))

}
