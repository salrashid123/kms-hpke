package kmshpke

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	xrawPublicKey768  = "./example/certs/pub-ml-kem-768-public.pem"
	xrawPublicKey1024 = "./example/certs/pub-ml-kem-1024-public.pem"

	xrawPrivateKey768  = "./example/certs/priv-ml-kem-768-private.pem"
	xrawPrivateKey1024 = "./example/certs/priv-ml-kem-1024-private.pem"
)

func TestKeySchedule(t *testing.T) {

	// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.2
	// ML-KEM-768, HKDF-SHA256, AES-128-GCM

	// sequence number: 0
	// pt: 34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739
	// aad: 436f756e742d30
	// nonce: 5974495634213151b309dfd3
	// ct: 4b7dd443eecc37d978fb2e41808d8b3025e0afdefb57b96be0b2ee1c1e437a6a676e379812eac544f55e463d07b20cbe88225ba97736c48ba39bdd96bcd783b43a67eedb77bcd612820b

	secret, err := hex.DecodeString("750477fb7421ec8e787e4505a99278b0c8aa15b9783453e90939cf1527617dac")
	require.NoError(t, err)
	info, err := hex.DecodeString("34663634363532303666366532303631323034373732363536333639363136653230353537323665")
	require.NoError(t, err)

	aad, err := hex.DecodeString("436f756e742d30")
	require.NoError(t, err)

	ctPart, err := hex.DecodeString("4b7dd443eecc37d978fb2e41808d8b3025e0afdefb57b96be0b2ee1c1e437a6a676e379812eac544f55e463d07b20cbe88225ba97736c48ba39bdd96bcd783b43a67eedb77bcd612820b")
	require.NoError(t, err)

	plainText, err := hex.DecodeString("34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739")
	require.NoError(t, err)
	kem, kdf, aead := hpke.MLKEM768(), hpke.HKDFSHA256(), hpke.AES128GCM()
	ctxFromSS, err := KeyScheduleBase(kem, kdf, aead, secret, info)
	require.NoError(t, err)
	openedFromSS, err := ctxFromSS.Open(aad, ctPart)
	require.NoError(t, err)

	require.True(t, bytes.Equal(plainText, openedFromSS))
}
