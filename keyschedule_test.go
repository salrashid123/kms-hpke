package kmshpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	// Common info, plaintext, AADs, and exporter context used across all Appendix A
	// test vectors in https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A
	draftHPKEPQInfoHex          = "34663634363532303666366532303631323034373732363536333639363136653230353537323665"
	draftHPKEPQPlaintextHex     = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739"
	draftHPKEPQExportContextHex = "70736575646f72616e646f6d30"
	draftHPKEPQExportLen        = 32

	draftHPKEPQAAD0Hex = "436f756e742d30" // "Count-0"
	draftHPKEPQAAD1Hex = "436f756e742d31" // "Count-1"
	draftHPKEPQAAD2Hex = "436f756e742d32" // "Count-2"

	// Recipient private keys (skRm) from draft-ietf-hpke-pq Appendix A.2, A.3, and A.5.
	draftMLKEM768SkRmHex  = "80008d036609972cf761d7e2d3b831e48d3e941cda94fbf9bae09bca87373f9bb7411f58fd3324ba1d0daa5a7b42768c5b53e1df29c28d4f5428a8233a905089"
	draftMLKEM1024SkRmHex = "73a9ffe155d39edcc023b11171ad6cf541ff85eff68c33b521ba25cbb1b7079bf848b63f5b8ca53f809255b51f1bef24b342d706a77cb460981e16b2ce737552"
	draftXWingSkRmHex     = "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// TestKeySchedule verifies KeyScheduleBase against the official IETF draft-ietf-hpke-pq
// Appendix A test vectors: https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A
//
// All Go crypto/hpke-supported suites from Appendix A are covered:
//   - A.2:  ML-KEM-768, HKDF-SHA256, AES-128-GCM
//   - A.3:  ML-KEM-1024, HKDF-SHA384, AES-256-GCM
//   - A.4:  MLKEM768-P256, HKDF-SHA256, AES-128-GCM
//   - A.5:  MLKEM768-X25519 (X-Wing), HKDF-SHA256, ChaCha20Poly1305
//   - A.6:  MLKEM1024-P384, HKDF-SHA384, AES-256-GCM
//   - A.7:  DHKEM(P-256), SHAKE128, AES-128-GCM
//   - A.8:  DHKEM(P-384), SHAKE256, AES-256-GCM
//   - A.11: MLKEM768-P256, SHAKE128, AES-256-GCM
//   - A.12: MLKEM768-X25519 (X-Wing), SHAKE256, ChaCha20Poly1305
//
// (Appendix A.1 uses ML-KEM-512 and A.9/A.10/A.13 use TurboSHAKE128/TurboSHAKE256,
// which are not supported by Go's crypto/hpke.)
func TestKeySchedule(t *testing.T) {
	type encryptionVector struct {
		aad   string
		nonce string
		ct    string
	}

	tests := []struct {
		name           string
		kem            hpke.KEM
		kdf            hpke.KDF
		aead           hpke.AEAD
		sharedSecret   string
		baseNonce      string
		exporterSecret string
		exportedValue  string
		encryptions    []encryptionVector
	}{
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.2
			name:           "Appendix_A.2_ML-KEM-768_HKDF-SHA256_AES-128-GCM",
			kem:            hpke.MLKEM768(),
			kdf:            hpke.HKDFSHA256(),
			aead:           hpke.AES128GCM(),
			sharedSecret:   "750477fb7421ec8e787e4505a99278b0c8aa15b9783453e90939cf1527617dac",
			baseNonce:      "5974495634213151b309dfd3",
			exporterSecret: "abafcbaa704ff2bcd964ec7a3ad23cc66ff02f0df43576d744a4c2cf1f51e581",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "5974495634213151b309dfd3",
					ct:    "4b7dd443eecc37d978fb2e41808d8b3025e0afdefb57b96be0b2ee1c1e437a6a676e379812eac544f55e463d07b20cbe88225ba97736c48ba39bdd96bcd783b43a67eedb77bcd612820b",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "5974495634213151b309dfd2",
					ct:    "86e2d78ff8f07fc10e651796c0b51516200dfa224b35a99b460c9147eda0a42266cffa5763709ad8ff6ac0db08ac9a33ce4e8eab643380ea55fcd1d272dc8ecbed98d3b8e60a53805187",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "5974495634213151b309dfd1",
					ct:    "0908bf6f5163b23a220d8217ad53ec21dc8dbeb10d0ef86fb116c0c4a29a56a88b49b596ac7b90483b2bc64bdeb23006973992aaab358e825259acd3b56b80eafa635abc230911af016c",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.3
			name:           "Appendix_A.3_ML-KEM-1024_HKDF-SHA384_AES-256-GCM",
			kem:            hpke.MLKEM1024(),
			kdf:            hpke.HKDFSHA384(),
			aead:           hpke.AES256GCM(),
			sharedSecret:   "ef4fb9e654c1f7cfe66da7f2d0ed39429067dfdf3b65723ae941221177f55552",
			baseNonce:      "75437389e6da148fdcaa309d",
			exporterSecret: "2bb8e6404f0df42e403505b7888d04bcdccf4cc33a93d90cdcde8b3604b5278a38aa272e5ae8aa4a0a8ed96eb4ee86f7",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "75437389e6da148fdcaa309d",
					ct:    "9d16979cb9ac997886c0ec51ed2c049d7ec53b369467026157ef061af23695b996e1893afd2173c310546859e82eea9c16e0a1363bc994f2ff708e5d60089c1b233f38ce6a7fbd176744",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "75437389e6da148fdcaa309c",
					ct:    "36ac3e4d4b5709eb863f6cd257f046b2f36077a010952a9e2811494adc95667674880e672d9cf1fa4e9e55245d22ca553c86a60cce2714108ba52865dc4addd1025c69b3206598f78903",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "75437389e6da148fdcaa309f",
					ct:    "4e9c9424c210f9cc0d2dd090bb44a022de0b52d3e475d6c4371104f2da02e4a5bc40e993d71f13e36d0b94a730e62198bd73195d688e68ca37dc4fc1cf6f0796e701ca7752204ba806be",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.4
			name:           "Appendix_A.4_MLKEM768-P256_HKDF-SHA256_AES-128-GCM",
			kem:            hpke.MLKEM768P256(),
			kdf:            hpke.HKDFSHA256(),
			aead:           hpke.AES128GCM(),
			sharedSecret:   "556ec9c8df352a315ec7fa6d72848b7f277a5f7181169a107d97b444d7bfa6ce",
			baseNonce:      "109dad0a50896f30a4cb478c",
			exporterSecret: "3dc613f4c647d912c18ffc90bc95025efa214264f6c1741587d044cb5a1f3e26",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "109dad0a50896f30a4cb478c",
					ct:    "c55b375ecf13081a2448aefca58ca81ba771e04bc7299f9152aded351c76ac05cdc985a1609335f1399855f528adb21f48dfcc841fd7ef1c38bc64d9bdcd9c18c68d6d7a6c247429677d",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "109dad0a50896f30a4cb478d",
					ct:    "d3ef453d4ae5192c86d339c1f3ddd5e487c1553018da29de16e08b82bb4c0b82f606118ae9e11967d1cf572f27f64c4c29cdb4c70bee123664981a62169a3ed664f50229e8ec7726d1d9",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "109dad0a50896f30a4cb478e",
					ct:    "fec739822bc47a13b041e2e45720a5401b084bced934678f462fcd47c0494f1f5bacf0cd3417fb208e80b3ca1c5946000f84dd359434dcda5efc36bcc3a3872e569a95149ae749273e27",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.5
			name:           "Appendix_A.5_XWING_HKDF-SHA256_ChaCha20Poly1305",
			kem:            hpke.MLKEM768X25519(),
			kdf:            hpke.HKDFSHA256(),
			aead:           hpke.ChaCha20Poly1305(),
			sharedSecret:   "e059d39125d1f09a7232413a13ec5cb18a37417675442c962700d59da46d105a",
			baseNonce:      "b55542ef5c7fc75d075bbfde",
			exporterSecret: "2838515658ae0c04e99391c0bad9a45613254bad20f7cdd80a70b25f71fec22d",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "b55542ef5c7fc75d075bbfde",
					ct:    "a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84ded66d43aee6393524db",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "b55542ef5c7fc75d075bbfdf",
					ct:    "9a38169c711afe09f0e470779b137ab236a2559faf61d55e417eaf06d48fe62364643e95ca68382a281c04c67bd88f311939955a14f5f8c64344e4c103e1d94f3084f122671fc7c0cd7e",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "b55542ef5c7fc75d075bbfdc",
					ct:    "0f2a23afb6d94feccf5e151cc5cac46e686325dbf34def1394d157448c420376cee6d3c8aa4f3862edcc16fb4c3a9ef8a7ca1054d13fd9b1cfc4a5a47198ffb3b97372295c894dded976",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.6
			name:           "Appendix_A.6_MLKEM1024-P384_HKDF-SHA384_AES-256-GCM",
			kem:            hpke.MLKEM1024P384(),
			kdf:            hpke.HKDFSHA384(),
			aead:           hpke.AES256GCM(),
			sharedSecret:   "226311ca7023793ede9bd9503137298e036add770ea5a6c46efbd17e2c1a0855",
			baseNonce:      "b0dc993388b766c96e7a8267",
			exporterSecret: "5b92680d4c918985d6184e85b2696079047c2ecc21c19f58ed7bbbbed68a203720120ce34ae2dc8aac2e992b484f3738",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "b0dc993388b766c96e7a8267",
					ct:    "1af5c6176d191f913bb9a39ae6af2c5847d5effca2d794242de5464ef287bfd6d5f6735bab1b42b3d29a6b131a91b180b04dbf6afc395bdc35f2b8558db9c62ce54c81872b42d222459a",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "b0dc993388b766c96e7a8266",
					ct:    "9e34298676cbe51af56ba3dbf356292f35189305f123b59f1fb4825f4d1746d84f4440ed957cd610b6aa0208956c9664a8297751377c909160df88bd33908f962593333727f83766f42b",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "b0dc993388b766c96e7a8265",
					ct:    "c2e427b4fc917ad8fa5cc2c2d63802a287be09d75e3c220bdd802a2365d087043058b6bbd64a966d51326646cc58ef6e0e5a4057f2082f305d96d9017482d292b21ac25ab2bb500f2c9f",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.7
			name:          "Appendix_A.7_DHKEM-P256_SHAKE128_AES-128-GCM",
			kem:           hpke.DHKEM(ecdh.P256()),
			kdf:           hpke.SHAKE128(),
			aead:          hpke.AES128GCM(),
			sharedSecret:  "aa92abe0c252ce7357b0c3eb6b31f8e5934bcbdcd5d1291dd0ca238aa678244f",
			baseNonce:     "66429e34404232db6ac64888",
			exportedValue: "33367f44b8561d2be9a67535926bc2f52949267b70f4a76d9294c69056196ee5",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "66429e34404232db6ac64888",
					ct:    "b6bbe209cf13d2e491651b4e01a70421cb63f509c4f54b468338ebdc9cbe09e5342145c1c367b1ead479b804823ba1ea640df5f9f7bebfeae4cf596f786dc4c80acc4ce56e4ef72e53a2",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "66429e34404232db6ac64889",
					ct:    "fd31b952b731aad4f43597b0cc6ba2c3a3e56f78abc201b86bed80798c5cb874d14dbac6f33c8700d0a629e1267c76ed6f101b1326c3acdb125c7eb6ead45a3148b86766d2ced80e2da0",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "66429e34404232db6ac6488a",
					ct:    "d0c5f0d1fc43c8644600dcfd667d7cbd899c6c68f1862efab6e8fd6f2559b2e486a4993a3f83edc83c17c795709ec0192d58593983ba2c47999cee42c78e61c07baf68824e9cd83b51a7",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.8
			name:          "Appendix_A.8_DHKEM-P384_SHAKE256_AES-256-GCM",
			kem:           hpke.DHKEM(ecdh.P384()),
			kdf:           hpke.SHAKE256(),
			aead:          hpke.AES256GCM(),
			sharedSecret:  "f609b68f1e65f077d9cca41ad41d45dd66284adfb8341b9ebdd0ff39c90917a1af423d5b70d6a917ebf469e093023850",
			baseNonce:     "77459442b645123943d74d7b",
			exportedValue: "a28eac67f1c7d8e0a7d10da1c3e65c7e7e7b6e788fdcd33aa3eed6f6037631a0",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "77459442b645123943d74d7b",
					ct:    "3c7922016241555d76d87b725f17058f9c309cb3b793b3d8b503cd99a6174130aa6fc6792f94345bfd5e8ec4cfc3641bf6a672b5285598e49dab91ebd71c38d703d4e41c0c6cd23b8cf7",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "77459442b645123943d74d7a",
					ct:    "a1745c52e73ed7c7c05cd4d712094dc5c3ec84d316a82ec0e338b64dd11742f42f7b2b391cd0d3397d451ed48c32b5d1b5392db62c6a2c9f829ed9f937ed64452fc5e5c108c09899910c",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "77459442b645123943d74d79",
					ct:    "a70388a907779a2b59fd6f041541925127745559e2da6b2ab7ac9a49132bb027f1918a3ba93c7b01b0028cab840213f8d1c023c57665770db8ea535c8a58b6035f07acb658b3b8ae611e",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.11
			name:          "Appendix_A.11_MLKEM768-P256_SHAKE128_AES-256-GCM",
			kem:           hpke.MLKEM768P256(),
			kdf:           hpke.SHAKE128(),
			aead:          hpke.AES256GCM(),
			sharedSecret:  "9d2253e13a56e77df4cc2093d56c935ba16802a1068bd4c4f7915df4c8e931c3",
			baseNonce:     "daff3625a20bd400bb9d37ff",
			exportedValue: "69273dbcb0c70786d49f4a568737f67724cacaa1f80e1bef50bb369b017dfd8c",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "daff3625a20bd400bb9d37ff",
					ct:    "94b83d53eea6d673f998c65f4810c8401818bd5e9e86d24b77294ebed80e3c2a31451c6ce6b09bb316f04dcc6d24d099812917f5f9f57b70f0f5adb7577088e4db256f5bb78d887a4d14",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "daff3625a20bd400bb9d37fe",
					ct:    "ef1538d8819bc60387f2de35c375a8470846802bccdf17fb53114c26b01d4ea7eab73132f0d9a621d85644bc3030c2b963b0b11a804662de51873c65edb06f9e343862b70d2cc85121b3",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "daff3625a20bd400bb9d37fd",
					ct:    "d97f92a34f96c0fb9fb351f212994f7aa4f21e73601f1eea9d97ed46acbbe41fa6ab4be8b4e5f2a3f60870dcb2c3dd8b28ddc472fbb64697ffe9bc6d3774da3873cd51f1fd4189a91d63",
				},
			},
		},
		{
			// https://hpkewg.github.io/hpke-pq/draft-ietf-hpke-pq.html#appendix-A.12
			name:          "Appendix_A.12_XWING_SHAKE256_ChaCha20Poly1305",
			kem:           hpke.MLKEM768X25519(),
			kdf:           hpke.SHAKE256(),
			aead:          hpke.ChaCha20Poly1305(),
			sharedSecret:  "c3b302f7ad7e13ab4713facdd0d8058507133e966519acca3af01ab2d5c96549",
			baseNonce:     "df9df51376022d86761ae77c",
			exportedValue: "941099dcecdd679acb7ff4e090cbd9b6626c9a510d93779cb812249e4d9060ec",
			encryptions: []encryptionVector{
				{
					aad:   draftHPKEPQAAD0Hex,
					nonce: "df9df51376022d86761ae77c",
					ct:    "b6fc2a492f5c22a6ce272b8cec7bb643f3ce657fbd58eff2d689666bd7c67fd1fc9d8626b56be90dba0277a794220f8cbce54dfcfa07572c7c88266a9608ea257a8fbbebacd960d7804e",
				},
				{
					aad:   draftHPKEPQAAD1Hex,
					nonce: "df9df51376022d86761ae77d",
					ct:    "b63342e59afd93e0de52d81474f3a6d58f828e065235608172c6e766debfe0b943d3549dd920b55cab0cb6b3e4fe9d4dd543636255f7434463cfeca6a55cb1b336db1a4ff89659bcc62a",
				},
				{
					aad:   draftHPKEPQAAD2Hex,
					nonce: "df9df51376022d86761ae77e",
					ct:    "4d8804e072fefaade1b3a50a6bc7f68168c914044cc42a59b71599e5d3d11314bde545bef1094f97bf35ff95753d8ebddebaf3a372bdfe1604dc00b7905263683c81c3adab0b181271b3",
				},
			},
		},
	}

	info := mustDecodeHex(t, draftHPKEPQInfoHex)
	plainText := mustDecodeHex(t, draftHPKEPQPlaintextHex)
	exportCtx := mustDecodeHex(t, draftHPKEPQExportContextHex)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			secret := mustDecodeHex(t, tc.sharedSecret)
			wantBaseNonce := mustDecodeHex(t, tc.baseNonce)

			ctxFromSS, err := KeyScheduleBase(tc.kem, tc.kdf, tc.aead, secret, info)
			require.NoError(t, err)
			require.Equal(t, wantBaseNonce, ctxFromSS.baseNonce)

			if tc.exporterSecret != "" {
				require.Equal(t, mustDecodeHex(t, tc.exporterSecret), ctxFromSS.exporterSecret)
			}
			if tc.exportedValue != "" {
				require.NotNil(t, ctxFromSS.export)
				gotExport, err := ctxFromSS.export(string(exportCtx), draftHPKEPQExportLen)
				require.NoError(t, err)
				require.Equal(t, mustDecodeHex(t, tc.exportedValue), gotExport)
			}

			for i, enc := range tc.encryptions {
				aad := mustDecodeHex(t, enc.aad)
				ctPart := mustDecodeHex(t, enc.ct)
				wantNonce := mustDecodeHex(t, enc.nonce)

				require.Equal(t, wantNonce, ctxFromSS.computeNonce(), "seq %d nonce mismatch", i)

				openedFromSS, err := ctxFromSS.Open(aad, ctPart)
				require.NoError(t, err, "seq %d open failed", i)
				require.Equal(t, plainText, openedFromSS, "seq %d plaintext mismatch", i)
			}
		})
	}
}

// decapFromSkRm decapsulates enc using the raw KEM recipient private key seed (skRm)
// to obtain the shared secret independently of crypto/hpke, mirroring a KMS Decapsulate call.
func decapFromSkRm(t *testing.T, kem hpke.KEM, skRm, enc []byte) []byte {
	t.Helper()
	switch kem.ID() {
	case hpke.MLKEM768().ID():
		dk, err := mlkem.NewDecapsulationKey768(skRm)
		require.NoError(t, err)
		ss, err := dk.Decapsulate(enc)
		require.NoError(t, err)
		return ss
	case hpke.MLKEM1024().ID():
		dk, err := mlkem.NewDecapsulationKey1024(skRm)
		require.NoError(t, err)
		ss, err := dk.Decapsulate(enc)
		require.NoError(t, err)
		return ss
	case hpke.MLKEM768X25519().ID():
		// Expand 32-byte X-Wing seed via SHAKE256 into ML-KEM-768 seed (64B) || X25519 scalar (32B).
		s := sha3.NewSHAKE256()
		s.Write(skRm)
		seedPQ := make([]byte, mlkem.SeedSize)
		_, err := s.Read(seedPQ)
		require.NoError(t, err)
		dk768, err := mlkem.NewDecapsulationKey768(seedPQ)
		require.NoError(t, err)

		seedT := make([]byte, 32)
		_, err = s.Read(seedT)
		require.NoError(t, err)
		skT, err := ecdh.X25519().NewPrivateKey(seedT)
		require.NoError(t, err)

		require.Len(t, enc, mlkem.CiphertextSize768+32)
		ctPQ, ctT := enc[:mlkem.CiphertextSize768], enc[mlkem.CiphertextSize768:]
		ssPQ, err := dk768.Decapsulate(ctPQ)
		require.NoError(t, err)

		peerPub, err := ecdh.X25519().NewPublicKey(ctT)
		require.NoError(t, err)
		ssT, err := skT.ECDH(peerPub)
		require.NoError(t, err)

		// X-Wing Combiner: SHA3-256(ssPQ || ssT || ctT || pkT || XWingLabel)
		h := sha3.New256()
		h.Write(ssPQ)
		h.Write(ssT)
		h.Write(ctT)
		h.Write(skT.PublicKey().Bytes())
		h.Write([]byte(`\./` + `/^\`))
		return h.Sum(nil)
	default:
		t.Fatalf("unsupported KEM ID 0x%04x", kem.ID())
		return nil
	}
}

// TestKeyScheduleCombinations tests the full matrix of requested KEM, KDF, and AEAD
// combinations against Go's standard library crypto/hpke using the recipient private keys
// (skRm), info, AADs, and plaintext from draft-ietf-hpke-pq Appendix A.2, A.3, and A.5:
//   - KEMs:  ML-KEM-768, ML-KEM-1024, X-Wing (MLKEM768-X25519)
//   - KDFs:  HKDF-SHA256, SHAKE128, SHAKE256
//   - AEADs: AES-128-GCM, AES-256-GCM
//
// Because draft-ietf-hpke-pq Appendix A only publishes a subset of ciphersuite tuples,
// this test cross-verifies every remaining combination directly against crypto/hpke.
func TestKeyScheduleCombinations(t *testing.T) {
	kems := []struct {
		name    string
		kem     hpke.KEM
		skRmHex string
		encSize int
	}{
		{name: "ML-KEM-768", kem: hpke.MLKEM768(), skRmHex: draftMLKEM768SkRmHex, encSize: mlkem.CiphertextSize768},
		{name: "ML-KEM-1024", kem: hpke.MLKEM1024(), skRmHex: draftMLKEM1024SkRmHex, encSize: mlkem.CiphertextSize1024},
		{name: "XWING", kem: hpke.MLKEM768X25519(), skRmHex: draftXWingSkRmHex, encSize: mlkem.CiphertextSize768 + 32},
	}

	kdfs := []struct {
		name string
		kdf  hpke.KDF
	}{
		{name: "HKDF-SHA256", kdf: hpke.HKDFSHA256()},
		{name: "SHAKE128", kdf: hpke.SHAKE128()},
		{name: "SHAKE256", kdf: hpke.SHAKE256()},
	}

	aeads := []struct {
		name string
		aead hpke.AEAD
	}{
		{name: "AES-128-GCM", aead: hpke.AES128GCM()},
		{name: "AES-256-GCM", aead: hpke.AES256GCM()},
	}

	info := mustDecodeHex(t, draftHPKEPQInfoHex)
	plainText := mustDecodeHex(t, draftHPKEPQPlaintextHex)
	aads := [][]byte{
		mustDecodeHex(t, draftHPKEPQAAD0Hex),
		mustDecodeHex(t, draftHPKEPQAAD1Hex),
		mustDecodeHex(t, draftHPKEPQAAD2Hex),
	}

	for _, kemTC := range kems {
		skRm := mustDecodeHex(t, kemTC.skRmHex)
		privKey, err := kemTC.kem.NewPrivateKey(skRm)
		require.NoError(t, err)
		pubKey := privKey.PublicKey()

		for _, kdfTC := range kdfs {
			for _, aeadTC := range aeads {
				name := kemTC.name + "_" + kdfTC.name + "_" + aeadTC.name
				t.Run(name, func(t *testing.T) {
					// 1. Multi-message context interoperability with crypto/hpke.NewSender
					enc, sender, err := hpke.NewSender(pubKey, kdfTC.kdf, aeadTC.aead, info)
					require.NoError(t, err)
					require.Len(t, enc, kemTC.encSize)

					sharedSecret := decapFromSkRm(t, kemTC.kem, skRm, enc)

					ctxFromSS, err := KeyScheduleBase(kemTC.kem, kdfTC.kdf, aeadTC.aead, sharedSecret, info)
					require.NoError(t, err)

					recipient, err := hpke.NewRecipient(enc, privKey, kdfTC.kdf, aeadTC.aead, info)
					require.NoError(t, err)

					for i, aad := range aads {
						ctPart, err := sender.Seal(aad, plainText)
						require.NoError(t, err, "seq %d seal failed", i)

						// Failed Open must return an error and NOT advance seq (RFC 9180 Section 5.2).
						_, err = ctxFromSS.Open([]byte("wrong-aad"), ctPart)
						require.Error(t, err, "seq %d expected error on wrong AAD", i)

						openedFromSS, err := ctxFromSS.Open(aad, ctPart)
						require.NoError(t, err, "seq %d open failed", i)
						require.Equal(t, plainText, openedFromSS, "seq %d plaintext mismatch", i)

						openedStdlib, err := recipient.Open(aad, ctPart)
						require.NoError(t, err, "seq %d stdlib recipient open failed", i)
						require.Equal(t, openedStdlib, openedFromSS, "seq %d stdlib/manual mismatch", i)
					}

					// 2. Single-shot interoperability with crypto/hpke.Seal (as used by gcpkms.Open)
					fullCT, err := hpke.Seal(pubKey, kdfTC.kdf, aeadTC.aead, info, plainText)
					require.NoError(t, err)
					require.Greater(t, len(fullCT), kemTC.encSize)

					oneShotEnc, oneShotCT := fullCT[:kemTC.encSize], fullCT[kemTC.encSize:]
					oneShotSS := decapFromSkRm(t, kemTC.kem, skRm, oneShotEnc)

					oneShotCtx, err := KeyScheduleBase(kemTC.kem, kdfTC.kdf, aeadTC.aead, oneShotSS, info)
					require.NoError(t, err)

					openedOneShot, err := oneShotCtx.Open(nil, oneShotCT)
					require.NoError(t, err)
					require.Equal(t, plainText, openedOneShot)
				})
			}
		}
	}
}
