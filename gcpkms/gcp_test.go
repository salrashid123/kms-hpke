package gcpkms

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/go-openapi/testify/v2/require"
	kmshpke "github.com/salrashid123/kms-hpke"
)

const (
	gcpkmsKeyURI768    = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	gcpkmsPublicKey768 = "../example/certs/pub-ml-kem-768-public-gcpkms.pem"

	gcpkmsKeyURI1024    = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_2/cryptoKeyVersions/1"
	gcpkmsPublicKey1024 = "../example/certs/pub-ml-kem-1024-public-gcpkms.pem"

	gcpkmsKeyURIXWING    = "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1"
	gcpkmsPublicKeyXWING = "../example/certs/pub-ml-kem-768-xwing-public-gcpkms.pem"
)

func TestGCPKMS768(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(pubPEMBytes, gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulator(gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS768SenderRecipient(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey768)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(pubPEMBytes, gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")
	aad := []byte("my-aad")

	plaintext := []byte("secret payload")

	enc, sender, err := hpke.NewSender(encapKey, kdf, aead, info)
	require.NoError(t, err)

	sciphertext, err := sender.Seal(aad, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulator(gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)
	require.NoError(t, err)

	recoveredplaintext, err := recipient.Open(aad, sciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS768RemotePublic(t *testing.T) {

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(nil, gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulator(gcpkmsKeyURI768, kmsclient, hpke.MLKEM768())
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS1024(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKey1024)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(pubPEMBytes, gcpkmsKeyURI768, kmsclient, hpke.MLKEM1024())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulator(gcpkmsKeyURI1024, kmsclient, hpke.MLKEM1024())
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMS1024RemotePublic(t *testing.T) {

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(nil, gcpkmsKeyURI1024, kmsclient, hpke.MLKEM1024())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	decapKey, err := NewDecapsulator(gcpkmsKeyURI1024, kmsclient, hpke.MLKEM1024())
	require.NoError(t, err)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)
	require.NoError(t, err)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMSXWING(t *testing.T) {

	ctx := context.Background()

	pubPEMBytes, err := os.ReadFile(gcpkmsPublicKeyXWING)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(pubPEMBytes, "", nil, hpke.MLKEM768X25519())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")
	plaintext := []byte("secret payload")

	ct, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	recoveredplaintext, err := Open(gcpkmsKeyURIXWING, kmsclient, hpke.MLKEM768X25519(), kdf, aead, info, ct)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestGCPKMSXWINGRemotePublic(t *testing.T) {

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	encapKey, err := NewPublicKey(nil, gcpkmsKeyURIXWING, kmsclient, hpke.MLKEM768X25519())
	require.NoError(t, err)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")
	plaintext := []byte("secret payload")

	ct, err := hpke.Seal(encapKey, kdf, aead, info, plaintext)
	require.NoError(t, err)

	recoveredplaintext, err := Open(gcpkmsKeyURIXWING, kmsclient, hpke.MLKEM768X25519(), kdf, aead, info, ct)
	require.NoError(t, err)

	require.True(t, bytes.Equal(recoveredplaintext, plaintext))
}

func TestDirect(t *testing.T) {
	// Define the combinations
	tests := []struct {
		name    string
		keyFile string
		keyURI  string
		kem     hpke.KEM
		kdf     hpke.KDF
		aead    hpke.AEAD
	}{
		{name: "mlkem768_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()},
		{name: "mlkem768_hkdfsha512_aesgcm256", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA512(), aead: hpke.AES256GCM()},
		{name: "mlkem768_hkdfsha256_aesgcm128", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()},
		{name: "mlkem768_hkdfsha256_chachapoly1305", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.ChaCha20Poly1305()},
		{name: "mlkem1024_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKey1024, keyURI: gcpkmsKeyURI1024, kem: hpke.MLKEM1024(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()},
		{name: "xwing768_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKeyXWING, keyURI: gcpkmsKeyURIXWING, kem: hpke.MLKEM768X25519(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()},
	}

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			pubPEMBytes, err := os.ReadFile(tc.keyFile)
			require.NoError(t, err)

			pubPEMblock, rest := pem.Decode([]byte(pubPEMBytes))
			require.Zero(t, len(rest))

			var pukixFile kmshpke.SubjectPublicKeyInfo

			rest, err = asn1.Unmarshal(pubPEMblock.Bytes, &pukixFile)
			require.NoError(t, err)
			require.Zero(t, len(rest))

			var dataToEncrypt = []byte("some data to encrpt with hpke")
			info := []byte("example")

			kem, kdf, aead := tc.kem, tc.kdf, tc.aead

			publicKey, err := kem.NewPublicKey(pukixFile.PublicKey.Bytes)
			require.NoError(t, err)

			ct, err := hpke.Seal(publicKey, kdf, aead, info, dataToEncrypt)
			require.NoError(t, err)

			recoveredplaintext, err := Open(tc.keyURI, kmsclient, kem, kdf, aead, info, ct)
			require.NoError(t, err)

			require.True(t, bytes.Equal(recoveredplaintext, dataToEncrypt))
		})
	}
}

func TestDirectWithAAD(t *testing.T) {
	// Define the combinations
	tests := []struct {
		name    string
		keyFile string
		keyURI  string
		kem     hpke.KEM
		kdf     hpke.KDF
		aead    hpke.AEAD
		aad     string
	}{
		{name: "mlkem768_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM(), aad: "myaad"},
		{name: "mlkem768_hkdfsha512_aesgcm256", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA512(), aead: hpke.AES256GCM(), aad: "myaad"},
		{name: "mlkem768_hkdfsha256_aesgcm128", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM(), aad: "myaad"},
		{name: "mlkem768_hkdfsha256_chachapoly1305", keyFile: gcpkmsPublicKey768, keyURI: gcpkmsKeyURI768, kem: hpke.MLKEM768(), kdf: hpke.HKDFSHA256(), aead: hpke.ChaCha20Poly1305()},
		{name: "mlkem1024_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKey1024, keyURI: gcpkmsKeyURI1024, kem: hpke.MLKEM1024(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM(), aad: "myaad"},
		{name: "xwing768_hkdfsha256_aesgcm256", keyFile: gcpkmsPublicKeyXWING, keyURI: gcpkmsKeyURIXWING, kem: hpke.MLKEM768X25519(), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM(), aad: "myaad"},
	}

	ctx := context.Background()

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err := os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)

	defer kmsclient.Close()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			pubPEMBytes, err := os.ReadFile(tc.keyFile)
			require.NoError(t, err)

			pubPEMblock, rest := pem.Decode([]byte(pubPEMBytes))
			require.Zero(t, len(rest))

			var pukixFile kmshpke.SubjectPublicKeyInfo

			rest, err = asn1.Unmarshal(pubPEMblock.Bytes, &pukixFile)
			require.NoError(t, err)
			require.Zero(t, len(rest))

			var dataToEncrypt = []byte("some data to encrpt with hpke")
			info := []byte("example")

			kem, kdf, aead := tc.kem, tc.kdf, tc.aead

			publicKey, err := kem.NewPublicKey(pukixFile.PublicKey.Bytes)
			require.NoError(t, err)

			enc, sender, err := hpke.NewSender(publicKey, kdf, aead, info)
			require.NoError(t, err)

			ciphertext, err := sender.Seal([]byte(tc.aad), dataToEncrypt)
			require.NoError(t, err)

			rdec, err := NewRecipient(enc, tc.keyURI, kmsclient, kem, kdf, aead, info)
			require.NoError(t, err)

			dec, err := rdec.Open([]byte(tc.aad), ciphertext)
			require.NoError(t, err)

			require.True(t, bytes.Equal(dec, dataToEncrypt))

		})
	}
}
