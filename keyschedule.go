package kmshpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

func hpkeSuiteID(kemID, kdfID, aeadID uint16) []byte {
	id := make([]byte, 0, 10)
	id = append(id, "HPKE"...)
	id = binary.BigEndian.AppendUint16(id, kemID)
	id = binary.BigEndian.AppendUint16(id, kdfID)
	id = binary.BigEndian.AppendUint16(id, aeadID)
	return id
}

// Context holds the HPKE symmetric state derived from KeyScheduleBase.
type keyContext struct {
	suiteID        []byte
	aead           cipher.AEAD
	baseNonce      []byte
	exporterSecret []byte
	seq            uint64
	exhausted      bool
	export         func(string, uint16) ([]byte, error)
}

const (
	modeBase byte = 0x00
)

// performs manual HPKE given a sharedsecret.  The shared secret is intended to be from a KMS decapsulation() call
//
//		normally, you should not need to use this function; its only added here to account for the lack of XWING support
//		  https://github.com/golang/go/issues/78591
//	 most of this code is from https://github.com/FiloSottile/hpke
func KeyScheduleBase(kem hpke.KEM, kdf hpke.KDF, aead hpke.AEAD, sharedSecret, info []byte) (*keyContext, error) {
	sid := hpkeSuiteID(kem.ID(), kdf.ID(), aead.ID())

	k, err := newHPKEKDF(kdf.ID())
	if err != nil {
		return nil, fmt.Errorf("Unsupported KDF %d", kdf.ID())
	}

	a, err := newAEAD(aead.ID())
	if err != nil {
		return nil, fmt.Errorf("Unsupported KDF %d", kdf.ID())
	}

	if k.oneStage() {
		secrets := make([]byte, 0, 2+2+len(sharedSecret))
		secrets = bEAppendUint16(secrets, 0) // empty psk
		secrets = bEAppendUint16(secrets, uint16(len(sharedSecret)))
		secrets = append(secrets, sharedSecret...)

		ksContext := make([]byte, 0, 1+2+2+len(info))
		ksContext = append(ksContext, 0)         // mode 0
		ksContext = bEAppendUint16(ksContext, 0) // empty psk_id
		ksContext = bEAppendUint16(ksContext, uint16(len(info)))
		ksContext = append(ksContext, info...)

		secret, err := k.labeledDerive(sid, secrets, "secret", ksContext,
			uint16(a.keySize()+a.nonceSize()+k.size()))
		if err != nil {
			return nil, err
		}
		key := secret[:a.keySize()]
		baseNonce := secret[a.keySize() : a.keySize()+a.nonceSize()]
		expSecret := secret[a.keySize()+a.nonceSize():]

		aeade, err := a.aead(key)
		if err != nil {
			return nil, err
		}
		export := func(exporterContext string, length uint16) ([]byte, error) {
			return k.labeledDerive(sid, expSecret, "sec", []byte(exporterContext), length)
		}

		return &keyContext{
			aead:      aeade,
			suiteID:   sid,
			export:    export,
			baseNonce: baseNonce,
		}, nil
	}

	pskIDHash, err := k.labeledExtract(sid, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, err
	}

	infoHash, err := k.labeledExtract(sid, nil, "info_hash", info)
	if err != nil {
		return nil, err
	}

	// key_schedule_context = mode (1B) || psk_id_hash (Nh) || info_hash (Nh)
	ksContext := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	ksContext = append(ksContext, modeBase)
	ksContext = append(ksContext, pskIDHash...)
	ksContext = append(ksContext, infoHash...)

	//secret, err := labeledExtract(sid, kdf, sharedSecret, "secret", nil)
	secret, err := k.labeledExtract(sid, sharedSecret, "secret", nil)
	if err != nil {
		return nil, err
	}

	key, err := k.labeledExpand(sid, secret, "key", ksContext, uint16(a.keySize()))
	if err != nil {
		return nil, err
	}

	baseNonce, err := k.labeledExpand(sid, secret, "base_nonce", ksContext, uint16(a.nonceSize()))
	if err != nil {
		return nil, err
	}

	exporterSecret, err := k.labeledExpand(sid, secret, "exp", ksContext, uint16(k.size()))
	if err != nil {
		return nil, err
	}

	var aeade cipher.AEAD

	switch aead.ID() {
	case hpke.AES128GCM().ID(), hpke.AES256GCM().ID():
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aeade, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
	case hpke.ChaCha20Poly1305().ID():
		aeade, err = chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("Unsupported aead ID %d", aead.ID())
	}

	return &keyContext{
		suiteID:        sid,
		aead:           aeade,
		baseNonce:      baseNonce,
		exporterSecret: exporterSecret,
	}, nil
}

func (c *keyContext) computeNonce() []byte {
	nonce := make([]byte, c.aead.NonceSize())
	// I2OSP(seq, Nn) puts the 64-bit big-endian counter in the final 8 bytes.
	binary.BigEndian.PutUint64(nonce[c.aead.NonceSize()-8:], c.seq)
	for i := range nonce {
		nonce[i] ^= c.baseNonce[i]
	}
	return nonce
}

func (c *keyContext) incrementSeq() {
	if c.seq == math.MaxUint64 {
		c.exhausted = true
		return
	}
	c.seq++
}

// Open decrypts ciphertext with optional associated data and increments seq
// only on success (RFC 9180 Section 5.2).
func (c *keyContext) Open(aad, ciphertext []byte) ([]byte, error) {
	if c.exhausted {
		return nil, errors.New("hpke: sequence number overflow")
	}
	pt, err := c.aead.Open(nil, c.computeNonce(), ciphertext, aad)
	if err != nil {
		return nil, err
	}
	c.incrementSeq()
	return pt, nil
}

type hpkeKDF interface {
	ID() uint16
	oneStage() bool
	size() int // Nh
	labeledDerive(suiteID, inputKey []byte, label string, context []byte, length uint16) ([]byte, error)
	labeledExtract(suiteID, salt []byte, label string, inputKey []byte) ([]byte, error)
	labeledExpand(suiteID, randomKey []byte, label string, info []byte, length uint16) ([]byte, error)
}

// NewKDF returns the KDF implementation for the given KDF ID.
//
// Applications are encouraged to use specific implementations like [HKDFSHA256]
// instead, unless runtime agility is required.
func newHPKEKDF(id uint16) (hpkeKDF, error) {
	switch id {
	case 0x0001: // HKDF-SHA256
		return hKDFSHA256(), nil
	case 0x0002: // HKDF-SHA384
		return hKDFSHA384(), nil
	case 0x0003: // HKDF-SHA512
		return hKDFSHA512(), nil
	case 0x0010: // SHAKE128
		return sHAKE128(), nil
	case 0x0011: // SHAKE256
		return sHAKE256(), nil
	default:
		return nil, fmt.Errorf("unsupported KDF %04x", id)
	}
}

// HKDFSHA256 returns an HKDF-SHA256 KDF implementation.
func hKDFSHA256() hpkeKDF { return hkdfSHA256 }

// HKDFSHA384 returns an HKDF-SHA384 KDF implementation.
func hKDFSHA384() hpkeKDF { return hkdfSHA384 }

// HKDFSHA512 returns an HKDF-SHA512 KDF implementation.
func hKDFSHA512() hpkeKDF { return hkdfSHA512 }

type hkdfKDF struct {
	hash func() hash.Hash
	id   uint16
	nH   int
}

var hkdfSHA256 = &hkdfKDF{hash: sha256.New, id: 0x0001, nH: sha256.Size}
var hkdfSHA384 = &hkdfKDF{hash: sha512.New384, id: 0x0002, nH: sha512.Size384}
var hkdfSHA512 = &hkdfKDF{hash: sha512.New, id: 0x0003, nH: sha512.Size}

func (kdf *hkdfKDF) ID() uint16 {
	return kdf.id
}

func (kdf *hkdfKDF) size() int {
	return kdf.nH
}

func (kdf *hkdfKDF) oneStage() bool {
	return false
}

func (kdf *hkdfKDF) labeledDerive(_, _ []byte, _ string, _ []byte, _ uint16) ([]byte, error) {
	return nil, errors.New("hpke: internal error: labeledDerive called on two-stage KDF")
}

func (kdf *hkdfKDF) labeledExtract(suiteID []byte, salt []byte, label string, inputKey []byte) ([]byte, error) {
	labeledIKM := make([]byte, 0, 7+len(suiteID)+len(label)+len(inputKey))
	labeledIKM = append(labeledIKM, []byte("HPKE-v1")...)
	labeledIKM = append(labeledIKM, suiteID...)
	labeledIKM = append(labeledIKM, label...)
	labeledIKM = append(labeledIKM, inputKey...)
	return hkdf.Extract(kdf.hash, labeledIKM, salt)
}

func bEAppendUint16(b []byte, v uint16) []byte {
	return append(b,
		byte(v>>8),
		byte(v),
	)
}

func (kdf *hkdfKDF) labeledExpand(suiteID []byte, randomKey []byte, label string, info []byte, length uint16) ([]byte, error) {
	labeledInfo := make([]byte, 0, 2+7+len(suiteID)+len(label)+len(info))
	labeledInfo = bEAppendUint16(labeledInfo, length)
	labeledInfo = append(labeledInfo, []byte("HPKE-v1")...)
	labeledInfo = append(labeledInfo, suiteID...)
	labeledInfo = append(labeledInfo, label...)
	labeledInfo = append(labeledInfo, info...)
	return hkdf.Expand(kdf.hash, randomKey, string(labeledInfo), int(length))
}

// SHAKE128 returns a SHAKE128 KDF implementation.
func sHAKE128() hpkeKDF {
	return shake128KDF
}

// SHAKE256 returns a SHAKE256 KDF implementation.
func sHAKE256() hpkeKDF {
	return shake256KDF
}

type shakeKDF struct {
	hash func() *sha3.SHAKE
	id   uint16
	nH   int
}

var shake128KDF = &shakeKDF{hash: sha3.NewSHAKE128, id: 0x0010, nH: 32}
var shake256KDF = &shakeKDF{hash: sha3.NewSHAKE256, id: 0x0011, nH: 64}

func (kdf *shakeKDF) ID() uint16 {
	return kdf.id
}

func (kdf *shakeKDF) size() int {
	return kdf.nH
}

func (kdf *shakeKDF) oneStage() bool {
	return true
}

func (kdf *shakeKDF) labeledDerive(suiteID, inputKey []byte, label string, context []byte, length uint16) ([]byte, error) {
	H := kdf.hash()
	H.Write(inputKey)
	H.Write([]byte("HPKE-v1"))
	H.Write(suiteID)
	H.Write([]byte{byte(len(label) >> 8), byte(len(label))})
	H.Write([]byte(label))
	H.Write([]byte{byte(length >> 8), byte(length)})
	H.Write(context)
	out := make([]byte, length)
	H.Read(out)
	return out, nil
}

func (kdf *shakeKDF) labeledExtract(_, _ []byte, _ string, _ []byte) ([]byte, error) {
	return nil, errors.New("hpke: internal error: labeledExtract called on one-stage KDF")
}

func (kdf *shakeKDF) labeledExpand(_, _ []byte, _ string, _ []byte, _ uint16) ([]byte, error) {
	return nil, errors.New("hpke: internal error: labeledExpand called on one-stage KDF")
}

type AEAD interface {
	ID() uint16
	keySize() int
	nonceSize() int
	aead(key []byte) (cipher.AEAD, error)
}

// NewAEAD returns the AEAD implementation for the given AEAD ID.
//
// Applications are encouraged to use specific implementations like [AES128GCM]
// or [ChaCha20Poly1305] instead, unless runtime agility is required.
func newAEAD(id uint16) (AEAD, error) {
	switch id {
	case 0x0001: // AES-128-GCM
		return aES128GCM(), nil
	case 0x0002: // AES-256-GCM
		return aES256GCM(), nil
	case 0x0003: // ChaCha20Poly1305
		return chaCha20Poly1305(), nil
	case 0xFFFF: // Export-only
		return exportOnly(), nil
	default:
		return nil, fmt.Errorf("unsupported AEAD %04x", id)
	}
}

// AES128GCM returns an AES-128-GCM AEAD implementation.
func aES128GCM() AEAD { return aes128GCM }

// AES256GCM returns an AES-256-GCM AEAD implementation.
func aES256GCM() AEAD { return aes256GCM }

// ChaCha20Poly1305 returns a ChaCha20Poly1305 AEAD implementation.
func chaCha20Poly1305() AEAD { return chacha20poly1305AEAD }

// ExportOnly returns a placeholder AEAD implementation that cannot encrypt or
// decrypt, but only export secrets with [Sender.Export] or [Recipient.Export].
//
// When this is used, [Sender.Seal] and [Recipient.Open] return errors.
func exportOnly() AEAD { return exportOnlyAEAD{} }

type aead struct {
	nK  int
	nN  int
	new func([]byte) (cipher.AEAD, error)
	id  uint16
}

var aes128GCM = &aead{
	nK:  128 / 8,
	nN:  96 / 8,
	new: newAESGCM,
	id:  0x0001,
}

var aes256GCM = &aead{
	nK:  256 / 8,
	nN:  96 / 8,
	new: newAESGCM,
	id:  0x0002,
}

var chacha20poly1305AEAD = &aead{
	nK:  chacha20poly1305.KeySize,
	nN:  chacha20poly1305.NonceSize,
	new: chacha20poly1305.New,
	id:  0x0003,
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (a *aead) ID() uint16 {
	return a.id
}

func (a *aead) aead(key []byte) (cipher.AEAD, error) {
	if len(key) != a.nK {
		return nil, errors.New("invalid key size")
	}
	return a.new(key)
}

func (a *aead) keySize() int {
	return a.nK
}

func (a *aead) nonceSize() int {
	return a.nN
}

type exportOnlyAEAD struct{}

func (exportOnlyAEAD) ID() uint16 {
	return 0xFFFF
}

func (exportOnlyAEAD) aead(key []byte) (cipher.AEAD, error) {
	return nil, nil
}

func (exportOnlyAEAD) keySize() int {
	return 0
}

func (exportOnlyAEAD) nonceSize() int {
	return 0
}
