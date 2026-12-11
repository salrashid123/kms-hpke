package kmshpke

import (
	"bytes"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	gcpkmsPublicKey768  = "./example/certs/pub-ml-kem-768-public-gcpkms.pem"
	gcpkmsPublicKey1024 = "./example/certs/pub-ml-kem-1024-public-gcpkms.pem"
)

var ()

func TestSubjectPublicKeyInfo(t *testing.T) {

	tests := []struct {
		name    string
		keyfile string
		oid     asn1.ObjectIdentifier
	}{
		{"pub-ml-kem-768-bare-seed", gcpkmsPublicKey768, MLKEM768_OID},
		{"pub-ml-kem-1024-bare-seed", gcpkmsPublicKey1024, MLKEM1024_OID},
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
