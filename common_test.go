package kmshpke

import (
	"bytes"
	"crypto/mlkem"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	rawPublicKey768  = "./example/certs/pub-ml-kem-768-public.pem"
	rawPublicKey1024 = "./example/certs/pub-ml-kem-1024-public.pem"

	rawPrivateKey768  = "./example/certs/priv-ml-kem-768-private.pem"
	rawPrivateKey1024 = "./example/certs/priv-ml-kem-1024-private.pem"
)

var ()

func TestSubjectPublicKeyInfo(t *testing.T) {

	tests := []struct {
		name    string
		keyfile string
		oid     asn1.ObjectIdentifier
	}{
		{"pub-ml-kem-768-public", rawPublicKey768, MLKEM768_OID},
		{"pub-ml-kem-1024-public", rawPublicKey1024, MLKEM1024_OID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			pubBytes, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			k, oid, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubBytes)
			require.NoError(t, err)

			require.Equal(t, oid, tc.oid)

			b, err := GetSubjectPublicKeyInfoPEMFromEncapsulationKey(k, tc.oid)
			require.NoError(t, err)

			require.Equal(t, bytes.TrimSpace(pubBytes), bytes.TrimSpace(b))

		})
	}
}

func TestPrivateKeyInfo(t *testing.T) {

	tests := []struct {
		name    string
		keyfile string
		oid     asn1.ObjectIdentifier
	}{
		{"priv-ml-kem-768-private", rawPrivateKey768, MLKEM768_OID},
		{"priv-ml-kem-1024-private", rawPrivateKey1024, MLKEM1024_OID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			privBytes, err := os.ReadFile(tc.keyfile)
			require.NoError(t, err)

			k, oid, err := GetDeCapsulationKeyFromPrivateKeyInfoPEM(privBytes)
			require.NoError(t, err)

			require.Equal(t, oid, tc.oid)

			b, err := GetPrivateKeyInfoPEMFromDecapsulationKey(k, tc.oid)
			require.NoError(t, err)

			require.Equal(t, bytes.TrimSpace(privBytes), bytes.TrimSpace(b))
		})
	}
}

func TestEndToEnd(t *testing.T) {

	tests := []struct {
		name           string
		publicKeyfile  string
		privateKeyfile string
		oid            asn1.ObjectIdentifier
	}{
		{"ml-kem-768-private", rawPublicKey768, rawPrivateKey768, MLKEM768_OID},
		{"ml-kem-1024-private", rawPublicKey1024, rawPrivateKey1024, MLKEM1024_OID},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			pubBytes, err := os.ReadFile(tc.publicKeyfile)
			require.NoError(t, err)

			privBytes, err := os.ReadFile(tc.privateKeyfile)
			require.NoError(t, err)

			puk, puoid, err := GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(pubBytes)
			require.NoError(t, err)

			prk, proid, err := GetDeCapsulationKeyFromPrivateKeyInfoPEM(privBytes)
			require.NoError(t, err)

			require.Equal(t, puoid, tc.oid)
			require.Equal(t, proid, tc.oid)

			if tc.oid.Equal(MLKEM768_OID) {
				ek, err := mlkem.NewEncapsulationKey768(puk)
				require.NoError(t, err)

				senderSharedSecret, ciphertext := ek.Encapsulate()

				dk, err := mlkem.NewDecapsulationKey768(prk)
				require.NoError(t, err)

				recoveredSharedSecret, err := dk.Decapsulate(ciphertext)
				require.NoError(t, err)

				require.Equal(t, senderSharedSecret, recoveredSharedSecret)

			} else if tc.oid.Equal(MLKEM1024_OID) {
				ek, err := mlkem.NewEncapsulationKey1024(puk)
				require.NoError(t, err)

				senderSharedSecret, ciphertext := ek.Encapsulate()

				dk, err := mlkem.NewDecapsulationKey1024(prk)
				require.NoError(t, err)

				recoveredSharedSecret, err := dk.Decapsulate(ciphertext)
				require.NoError(t, err)

				require.Equal(t, senderSharedSecret, recoveredSharedSecret)
			}
		})
	}
}
