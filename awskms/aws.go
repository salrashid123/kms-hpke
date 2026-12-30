package awskms

import (
	"context"
	"crypto"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	kmshpke "github.com/salrashid123/kms-hpke"
)

type KMSDecapsulator struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.Client
	encapsulator crypto.Encapsulator
}

// NewDecapsulator returns crypto.Decapsulator which can be used to Open() a KEM ciphertext
//
// You must provide the  KMS URI and an initialized  KMS Client
func NewDecapsulator(kmsURI string, kmsClient *kms.Client, kem hpke.KEM) (crypto.Decapsulator, error) {
	var pukix kmshpke.SubjectPublicKeyInfo

	switch kem.ID() {
	case hpke.MLKEM768().ID(), hpke.MLKEM1024().ID():
	default:
		return nil, fmt.Errorf("kms-hpke: error unsupported KEMID %v", kem.ID())
	}

	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke:  error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke:  error unmarshalling subjectPublcKeyInfo %v", err)
		}
	} else {
		return nil, fmt.Errorf("kms-hpke:  both kmeUIR and kmsClient must be specified")
	}

	var e crypto.Encapsulator
	var err error
	if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM768_OID) {
		if kem.ID() != hpke.MLKEM768().ID() {
			return nil, fmt.Errorf("kms-hpke: kem id from public key is not MLKEM768")
		}
		e, err = mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
		}

	} else if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM1024_OID) {
		if kem.ID() != hpke.MLKEM1024().ID() {
			return nil, fmt.Errorf("kms-hpke: kem id from public key is not MLKEM1024")
		}
		e, err = mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pukix.Algorithm.Algorithm)
	}

	return &KMSDecapsulator{
		kMSURI:       kmsURI,
		kMSClient:    kmsClient,
		encapsulator: e,
	}, nil
}

func (k *KMSDecapsulator) Encapsulator() crypto.Encapsulator {
	return k.encapsulator
}

func (k *KMSDecapsulator) Decapsulate(kemCipherText []byte) ([]byte, error) {
	if k.kMSURI == "" || k.kMSClient == nil {
		return nil, fmt.Errorf("kms-hpke: KMSURI and KMS Client must be set for Decapsulate")
	}
	ctx := context.Background()
	resp, err := k.kMSClient.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      &k.kMSURI,
		SharedSecretCiphertextBlob: kemCipherText,
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}
	return resp.SharedSecret, nil
}

// NewPublicKey returns hpke.PublicKey which can be used to generate a KEM CipherText and SharedSecret
//
//	You must *either* provide the PEM format of an ML-KEM Public Key OR KMSURI and KMS CLient.
func NewPublicKey(publicKey []byte, kmsURI string, kmsClient *kms.Client, kem hpke.KEM) (hpke.PublicKey, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	switch kem.ID() {
	case hpke.MLKEM768().ID(), hpke.MLKEM1024().ID():
	default:
		return nil, fmt.Errorf("kms-hpke: error unsupported KEMID %v", kem.ID())
	}

	if publicKey != nil {
		pubPEMblock, rest := pem.Decode(publicKey)
		if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error decoding provided as PEM")
		}

		if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukix); err != nil {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling public PEM to asn1: %w", err)
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("kms-hpke: error unmarshaling publicKey PEM; rest not null")
		}
	} else if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()

		pk, err := kmsClient.GetPublicKey(ctx, &kms.GetPublicKeyInput{
			KeyId: &kmsURI,
		})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		_, err = asn1.Unmarshal(pk.PublicKey, &pukix)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error unmarshalling subjectPublcKeyInfo %v", err)
		}

	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM768_OID) {
		if kem.ID() != hpke.MLKEM768().ID() {
			return nil, fmt.Errorf("kms-hpke: kem id from public key is not MLKEM768")
		}
		encapKey, err := mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting encapsulation key %v", err)
		}
		return hpke.NewMLKEMPublicKey(encapKey)

	} else if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM1024_OID) {
		if kem.ID() != hpke.MLKEM1024().ID() {
			return nil, fmt.Errorf("kms-hpke: kem id from public key is not MLKEM1024")
		}
		encapKey, err := mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting encapsulation key %v", err)
		}
		return hpke.NewMLKEMPublicKey(encapKey)
	} else {
		return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pukix.Algorithm.Algorithm)
	}
}
