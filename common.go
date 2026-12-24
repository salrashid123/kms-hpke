package kmshpke

import (
	"bytes"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

// note:  this coversion utility will get deprecated once go.1.28 is released
//  see https://gist.github.com/salrashid123/4144224e18280ccec14e7d736a205295

var (
	MLKEM512_OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	MLKEM768_OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	MLKEM1024_OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	XWING_OID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62253, 25722}
	seedOnlyPrefix = []byte{0x80, 0x40}
)

const (
	MLKEM512  = "ML-KEM-512"
	MLKEM768  = "ML-KEM-768"
	MLKEM1024 = "ML-KEM-1024"
	XWING     = "X-WING"
)

//	PrivateKeyInfo ::= SEQUENCE {
//	  version                   Version,
//	  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
//	  privateKey                PrivateKey,
//	  attributes           [0]  IMPLICIT Attributes OPTIONAL }
//
// Version ::= INTEGER
// PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
// PrivateKey ::= OCTET STRING
// Attributes ::= SET OF Attribute
type PrivateKeyInfo struct {
	Version             int
	PrivateKeyAlgorithm pkix.AlgorithmIdentifier
	PrivateKey          []byte      `asn1:""`                            // The actual key data, an OCTET STRING
	Attributes          []Attribute `asn1:"optional,tag:0,implicit,set"` // Optional attributes
}

//	Attribute ::= SEQUENCE {
//	  attrType OBJECT IDENTIFIER,
//	  attrValues SET OF AttributeValue }
//
// AttributeValue ::= ANY
type Attribute struct {
	Type asn1.ObjectIdentifier
	// This should be a SET OF ANY, but Go's asn1 parser can't handle slices of
	// RawValues. Use value() to get an AnySet of the value.
	RawValue []asn1.RawValue `asn1:"set"`
}

//	SubjectPublicKeyInfo  ::=  SEQUENCE  {
//	     algorithm            AlgorithmIdentifier,
//	     subjectPublicKey     BIT STRING  }
type SubjectPublicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

const ()

// given a PEM bytes, this returns MLKEM encapsulation bytes and the OID associated with this key type
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error) {

	pubPEMblock, rest := pem.Decode(in)
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("trailing data found during pemDecode")
	}

	var si SubjectPublicKeyInfo

	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &si); err != nil {
		return nil, nil, fmt.Errorf("error unmarshaling publicKey PEM to asn1: %v", err)

	} else if len(rest) != 0 {
		return nil, nil, fmt.Errorf("error unmarshaling public PEM; rest not null")
	}

	if si.Algorithm.Algorithm.Equal(MLKEM768_OID) {
		if len(si.PublicKey.Bytes) != mlkem.EncapsulationKeySize768 {
			return nil, nil, fmt.Errorf("keysize mismatch, expected ML-KEM-768 key of size %d, got %d", mlkem.EncapsulationKeySize768, len(si.PublicKey.Bytes))
		}
		ek, err := mlkem.NewEncapsulationKey768(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating encapsulation key %v", err)
		}
		return ek.Bytes(), MLKEM768_OID, nil
	} else if si.Algorithm.Algorithm.Equal(MLKEM1024_OID) {
		if len(si.PublicKey.Bytes) != mlkem.EncapsulationKeySize1024 {
			return nil, nil, fmt.Errorf("keysize mismatch, expected ML-KEM-768 key of size %d, got %d", mlkem.EncapsulationKeySize768, len(si.PublicKey.Bytes))
		}
		ek, err := mlkem.NewEncapsulationKey1024(si.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating encapsulation key %v", err)
		}
		return ek.Bytes(), MLKEM1024_OID, nil
	} else {
		return nil, nil, fmt.Errorf("error unsupported algorithm %s", si.Algorithm.Algorithm.String())
	}
}

// given an encapsulation key bytes and oid, return the bytes for a subjectPublicKey PEM
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error) {
	if keyoid.Equal(MLKEM768_OID) {
		if len(in) != mlkem.EncapsulationKeySize768 {
			return nil, fmt.Errorf("keysize mismatch, expected ML-KEM-768 key of size %d, got %d", mlkem.EncapsulationKeySize768, len(in))
		}
	} else if keyoid.Equal(MLKEM1024_OID) {
		if len(in) != mlkem.EncapsulationKeySize1024 {
			return nil, fmt.Errorf("keysize mismatch, expected ML-KEM-1024 key of size %d, got %d", mlkem.EncapsulationKeySize1024, len(in))
		}
	} else {
		return nil, fmt.Errorf("error unsupported algorithm %s", keyoid.String())
	}
	publicKey := SubjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: keyoid,
		},
		PublicKey: asn1.BitString{
			BitLength: len(in) * 8,
			Bytes:     in,
		},
	}
	ppkb, err := asn1.Marshal(publicKey)
	if err != nil {
		return nil, fmt.Errorf("error marshalling key %v", err)
	}
	publicKeyBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: ppkb,
	}
	return pem.EncodeToMemory(publicKeyBlock), nil
}

// Parses a PEM formatted MLKEM Private key.  The private key PEM **must** be either `seed-only` or `bare-seed` encoding
//
//	see https://github.com/salrashid123/pqc_scratchpad/tree/90f6bbb670adc412f3c5c83b977489c94d967998#ml-kem-format
func GetDeCapsulationKeyFromPrivateKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error) {

	privPEMblock, rest := pem.Decode(in)
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("trailing data found during pemDecode")
	}

	var si PrivateKeyInfo

	if rest, err := asn1.Unmarshal(privPEMblock.Bytes, &si); err != nil {
		return nil, nil, fmt.Errorf("error unmarshaling privateKey PEM to asn1: %v", err)

	} else if len(rest) != 0 {
		return nil, nil, fmt.Errorf("error unmarshaling privateKey PEM; rest not null")
	}

	// see https://github.com/salrashid123/pqc_scratchpad/tree/90f6bbb670adc412f3c5c83b977489c94d967998#ml-kem-format
	//   https://github.com/openssl/openssl/blob/ba90c491254fd3cee8a2f791fc191dcff27036c1/providers/implementations/encode_decode/ml_kem_codecs.c#L52C34-L52C38
	//   prefix seed-only: 0x8040  so remove first two bytes
	// static const ML_COMMON_PKCS8_FMT ml_kem_768_p8fmt[NUM_PKCS8_FORMATS] = {
	// 	{ "seed-priv",  0x09aa, 0, 0x308209a6, 0x0440, 6, 0x40, 0x04820960, 0x4a, 0x0960, 0,      0,     },
	// 	{ "priv-only",  0x0964, 0, 0x04820960, 0,      0, 0,    0,          0x04, 0x0960, 0,      0,     },
	// 	{ "oqskeypair", 0x0e04, 0, 0x04820e00, 0,      0, 0,    0,          0x04, 0x0960, 0x0964, 0x04a0 },
	// 	{ "seed-only",  0x0042, 2, 0x8040,     0,      2, 0x40, 0,          0,    0,      0,      0,     },
	// 	{ "bare-priv",  0x0960, 4, 0,          0,      0, 0,    0,          0,    0x0960, 0,      0,     },
	// 	{ "bare-seed",  0x0040, 4, 0,          0,      0, 0x40, 0,          0,    0,      0,      0,     },
	// };

	// if the key was generated with the openssl default of 'seed-only', then remove the prefix to get the bare-seed
	// eg  openssl genpkey  -algorithm mlkem768 -provparam ml-kem.output_formats=seed-only -out priv-ml-kem-768-private.pem
	if bytes.Equal(si.PrivateKey[:2], seedOnlyPrefix) {
		si.PrivateKey = si.PrivateKey[2:]
	}

	if si.PrivateKeyAlgorithm.Algorithm.Equal(MLKEM768_OID) {
		if len(si.PrivateKey) != mlkem.SeedSize {
			return nil, nil, fmt.Errorf("keysize mismatch, expected ML-KEM-768 seed of size %d, got %d", mlkem.SeedSize, len(si.PrivateKey))
		}
		dk, err := mlkem.NewDecapsulationKey768(si.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating decapsulationKey key %v", err)
		}
		return dk.Bytes(), MLKEM768_OID, nil
	} else if si.PrivateKeyAlgorithm.Algorithm.Equal(MLKEM1024_OID) {
		if len(si.PrivateKey) != mlkem.SeedSize {
			return nil, nil, fmt.Errorf("keysize mismatch, expected ML-KEM-1024 seed of size %d, got %d", mlkem.SeedSize, len(si.PrivateKey))
		}
		dk, err := mlkem.NewDecapsulationKey1024(si.PrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating encapsulation key %v", err)
		}
		return dk.Bytes(), MLKEM1024_OID, nil
	} else {
		return nil, nil, fmt.Errorf("error unsupported algorithm %s", si.PrivateKeyAlgorithm.Algorithm.String())
	}
}

// given an Decapsulation key bytes and oid, return the bytes for a PrivateKey "seed-only" PEM (for openssl default compatilibty)
func GetPrivateKeyInfoPEMFromDecapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error) {
	if keyoid.Equal(MLKEM768_OID) || keyoid.Equal(MLKEM1024_OID) {
		if len(in) != mlkem.SeedSize {
			return nil, fmt.Errorf("keysize mismatch, expected ML-KEM key of size %d, got %d", mlkem.SeedSize, len(in))
		}
	} else {
		return nil, fmt.Errorf("error unsupported algorithm %s", keyoid.String())
	}

	prKey := PrivateKeyInfo{
		Version: 0,
		PrivateKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: keyoid,
		},
		PrivateKey: append(seedOnlyPrefix, in...),
	}
	ppkb, err := asn1.Marshal(prKey)
	if err != nil {
		return nil, fmt.Errorf("error marshalling key %v", err)
	}
	privateKeyBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: ppkb,
	}
	return pem.EncodeToMemory(privateKeyBlock), nil
}
