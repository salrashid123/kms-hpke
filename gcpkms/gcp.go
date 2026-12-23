package gcpkms

import (
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/hpke"

	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"hash/crc32"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"golang.org/x/crypto/curve25519"
	"google.golang.org/protobuf/types/known/wrapperspb"

	kmshpke "github.com/salrashid123/kms-hpke"
)

type KMSDecapsulator struct {
	crypto.Decapsulator
	kMSURI       string // needed to sign
	kMSClient    *kms.KeyManagementClient
	encapsulator crypto.Encapsulator
}

// NewDecapsulator returns crypto.Decapsulator which can be used to Open() a KEM ciphertext
//
// You must provide the  KMS URI and an initialized  KMS Client
func NewDecapsulator(kmsURI string, kmsClient *kms.KeyManagementClient) (crypto.Decapsulator, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
	if kmsURI != "" && kmsClient != nil {
		ctx := context.Background()
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_768:
			alg = kmshpke.MLKEM768_OID
		case kmspb.CryptoKeyVersion_ML_KEM_1024:
			alg = kmshpke.MLKEM1024_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	var e crypto.Encapsulator
	var err error
	if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM768_OID) {
		e, err = mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
		}

	} else if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM1024_OID) {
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

	crc32c := func(data []byte) uint32 {
		t := crc32.MakeTable(crc32.Castagnoli)
		return crc32.Checksum(data, t)
	}
	ciphertextCRC32C := crc32c(kemCipherText)

	resp, err := k.kMSClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:             k.kMSURI,
		Ciphertext:       kemCipherText,
		CiphertextCrc32C: wrapperspb.Int64(int64(ciphertextCRC32C)),
	})
	if err != nil {
		return nil, fmt.Errorf("kms-hpke: error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}

// NewPublicKey returns hpke.PublicKey which can be used to generate a KEM CipherText and SharedSecret
//
//	You must *either* provide the PEM format of an ML-KEM Public Key OR KMSURI and KMS CLient.
func NewPublicKey(publicKey []byte, kmsURI string, kmsClient *kms.KeyManagementClient) (hpke.PublicKey, error) {
	var pukix kmshpke.SubjectPublicKeyInfo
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
		pk, err := kmsClient.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
			Name:            kmsURI,
			PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting KMS Public Key %v", err)
		}
		var alg asn1.ObjectIdentifier
		switch pk.Algorithm {
		case kmspb.CryptoKeyVersion_ML_KEM_768:
			alg = kmshpke.MLKEM768_OID
		case kmspb.CryptoKeyVersion_ML_KEM_1024:
			alg = kmshpke.MLKEM1024_OID
		default:
			return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pk.Algorithm)
		}

		pukix = kmshpke.SubjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm: alg,
			},
			PublicKey: asn1.BitString{
				Bytes:     pk.PublicKey.Data,
				BitLength: len(pk.PublicKey.Data) * 8,
			},
		}
	} else {
		return nil, fmt.Errorf("kms-hpke: both public and private key cannot be nil")
	}

	if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM768_OID) {
		encapKey, err := mlkem.NewEncapsulationKey768(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting encapsulation key %v", err)
		}
		return hpke.NewMLKEMPublicKey(encapKey)

	} else if pukix.Algorithm.Algorithm.Equal(kmshpke.MLKEM1024_OID) {
		encapKey, err := mlkem.NewEncapsulationKey1024(pukix.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("kms-hpke: error getting encapsulation key %v", err)
		}
		return hpke.NewMLKEMPublicKey(encapKey)
	} else {
		return nil, fmt.Errorf("kms-hpke: error unsupported algorithm %s", pukix.Algorithm.Algorithm)
	}
}

// function which directly opens a ciphertext
func Open(kmsURI string, kmsClient *kms.KeyManagementClient, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info, ciphertext []byte) ([]byte, error) {

	var encSize int
	switch kem.ID() {
	case hpke.MLKEM768().ID():
		encSize = mlkem.CiphertextSize768
	case hpke.MLKEM1024().ID():
		encSize = mlkem.CiphertextSize1024
	case hpke.MLKEM768X25519().ID():
		encSize = mlkem.CiphertextSize768 + curve25519.PointSize
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(ciphertext) < encSize {
		return nil, fmt.Errorf("ciphertext too short, expected %d", encSize)
	}

	enc, ctPart := ciphertext[:encSize], ciphertext[encSize:]

	ctx := context.Background()

	crc32c := func(data []byte) uint32 {
		t := crc32.MakeTable(crc32.Castagnoli)
		return crc32.Checksum(data, t)
	}
	ciphertextCRC32C := crc32c(enc)
	resp, err := kmsClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:             kmsURI,
		Ciphertext:       enc,
		CiphertextCrc32C: wrapperspb.Int64(int64(ciphertextCRC32C)),
	})
	if err != nil {
		return nil, err
	}
	ctxFromSS, err := kmshpke.KeyScheduleBase(kem, kdf, aead, resp.SharedSecret, info)
	if err != nil {
		return nil, err
	}

	openedFromSS, err := ctxFromSS.Open(nil, ctPart)
	if err != nil {
		return nil, err
	}
	return openedFromSS, nil
}

type rcontext struct {
	suiteID []byte

	export func(string, uint16) ([]byte, error)

	aead      cipher.AEAD
	baseNonce []byte
	// seqNum starts at zero and is incremented for each Seal/Open call.
	// 64 bits are enough not to overflow for 500 years at 1ns per operation.
	seqNum uint64
}

// Recipient is a receiving HPKE context. It is instantiated with a specific KEM
// decapsulation key (i.e. the secret key), and it is stateful, incrementing the
// nonce counter for each successful [Recipient.Open] call.
type Recipient struct {
	*rcontext
}

// function which directly opens a ciphertext with a recipient context and AAD
func NewRecipient(enc []byte, kmsURI string, kmsClient *kms.KeyManagementClient, kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, info []byte) (*kmshpke.KeyContext, error) {
	var encSize int
	switch kem.ID() {
	case hpke.MLKEM768().ID():
		encSize = mlkem.CiphertextSize768
	case hpke.MLKEM1024().ID():
		encSize = mlkem.CiphertextSize1024
	case hpke.MLKEM768X25519().ID():
		encSize = mlkem.CiphertextSize768 + curve25519.PointSize
	default:
		return nil, fmt.Errorf("Unsupported KEM %d", kem.ID())
	}

	if len(enc) != encSize {
		return nil, fmt.Errorf("enc too short, expected %d, got %d", encSize, len(enc))
	}

	ctx := context.Background()
	crc32c := func(data []byte) uint32 {
		t := crc32.MakeTable(crc32.Castagnoli)
		return crc32.Checksum(data, t)
	}
	ciphertextCRC32C := crc32c(enc)
	resp, err := kmsClient.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:             kmsURI,
		Ciphertext:       enc,
		CiphertextCrc32C: wrapperspb.Int64(int64(ciphertextCRC32C)),
	})
	if err != nil {
		return nil, err
	}

	return kmshpke.KeyScheduleBase(kem, kdf, aead, resp.SharedSecret, info)
}
