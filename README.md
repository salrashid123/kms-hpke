## Post Quantum Cryptography crypto/hpke Encryption wrapper for GCP and AWS KMS

This is a simple go library and which adds KMS based PQC key support for `crypto/hpke` (`Hybrid Public Key Encryption (HPKE)`)

You can use this to perform basic Hybrid Encryption (HPKE) where the encapsulation protocol utilizes a Post Quantum algorithm like `ML-KEM` and  `X-WING*`

It uses the standard `go1.26+` [crypto/mlkem](https://pkg.go.dev/crypto/mlkem@go1.26.0) library formatted for to be compatible with [crypto/hpke](https://pkg.go.dev/crypto/hpke@go1.26.0). 

This library supports various cloud providers KMS where the private key is held in the KMS

* [Google Cloud KMS](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms)
* [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html)

>> NOTE: this library is note supported by Google

Currently supports

* `ML-KEM-768`
* `ML-KEM-1024`
* TODO `X-WING` (see [issues/78591](https://github.com/golang/go/issues/78591) and section below `XWING Hybrid KEM`

---

* [Usage](#usage)
* [GCP KMS](#gcp-kms)
* [AWS KMS](#aws-kms)
* [XWING Hybrid KEM](#xwing-hybrid-kem)
* [PEM Key Conversion](#pem-key-conversion)

---

Also see:

* [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography)
* Key Encapsulation [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
* [Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)](https://datatracker.ietf.org/doc/draft-ietf-lamps-kyber-certificates/08/)
* [Post-Quantum Cryptography (PQC) scratchpad](https://github.com/salrashid123/pqc_scratchpad)
* [Python Cyptography HPKE encryption using Post Quantum Cryptography (ML-KEM)](https://github.com/salrashid123/python_kms_hpke)

---

![images/key_exchange.png](images/key_exchange.png)

## Usage

The basic usage to encapsulate (encrypt) and decapsulate (decrypt) using a KMS.

To encrypt, you need to provide the raw encapsulation public key bytes or the PEM format of the public key:

```golang
import (
	kms "cloud.google.com/go/kms/apiv1"
	"github.com/salrashid123/kms-hpke/gcpkms"
)

func main() {

	ctx := context.Background()

	publicKey := "pub-ml-kem-768-public-gcpkms.pem"
	kmsURI :=  "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"

	// first step is to get the hpke.PublicKey from the kem public

	// 1. if you have the raw bytes for the encoded encapsulation key
	//ek, err := mlkem.NewEncapsulationKey768([]byte("foo"))
	//hpkePub, err := hpke.NewMLKEMPublicKey(ek)

	// 2. if its provided to you in PEM Public KEM key file
	//    create an hpke.PublicKey extracted from the subjectPublicKeyInfo

	pubPEMBytes, err := os.ReadFile(publicKey)
	hpkePub, err := gcpkms.NewPublicKey(pubPEMBytes, "", nil)	

	// 3. if you want, you can recall the hpke.PublicKey using the KMS API
	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()	
	//hpkePub, err := gcpkms.NewPublicKey(nil, kmsURI, kmsclient)

	// encrypt
	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	// decrypt
	decapKey, err := gcpkms.NewDecapsulator(kmsURI, kmsclient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
}
```

## GCP KMS

This library also support encapsulation using [GCP KMS MLKEM](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms).

To use this mode, first create a kms key

```bash
gcloud kms keyrings create kem_kr --location=global

gcloud kms keys create kem_key_1 \
    --keyring kem_kr \
    --location global \
    --purpose "key-encapsulation" \
    --default-algorithm ml-kem-768 \
    --protection-level "software"


gcloud kms keys versions get-public-key 1 \
    --key kem_key_1 \
    --keyring kem_kr \
    --location global  \
    --output-file /tmp/kem_pub.nist \
    --public-key-format nist-pqc
```

The extract the public key into PEM format:

```bash
$ openssl --version
  OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026)

#### for ML-KEM-768  "MIIEsjALBglghkgBZQMEBAIDggShAA=="
#### for ML-KEM-1024 "MIIGMjALBglghkgBZQMEBAMDggYhAA=="
$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } | openssl asn1parse -inform DER -in -
    0:d=0  hl=4 l=1202 cons: SEQUENCE          
    4:d=1  hl=2 l=  11 cons: SEQUENCE          
    6:d=2  hl=2 l=   9 prim: OBJECT            :ML-KEM-768
   17:d=1  hl=4 l=1185 prim: BIT STRING        

$ { echo -n "MIIEsjALBglghkgBZQMEBAIDggShAA==" | base64 -d ; cat /tmp/kem_pub.nist; } \
   | openssl pkey -inform DER -pubin -pubout -out certs/pub-ml-kem-768-public-gcpkms.pem
```

The full example would be

```golang
	pubPEMBytes, err := os.ReadFile(publicKey)

	kmsclient, err := kms.NewKeyManagementClient(context.Background())
	defer kmsclient.Close()

	// Encrypt
	hpkePub, err := gcpkms.NewPublicKey(pubPEMBytes, "", nil)
	// or retrieve the KMS public key via API
	//hpkePub, err := gcpkms.NewPublicKey(nil, kmsURI, kmsclient)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	// Decrypt
	decapKey, err := gcpkms.NewDecapsulator(kmsURI, kmsclient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
```

If you want to use a `Sender/Recipient`:

```golang
	pubPEMBytes, err := os.ReadFile("pub-ml-kem-768-public-gcpkms.pem")

	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()

	hpkePub, err := gcpkms.NewPublicKey(pubPEMBytes, "", nil)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()

	info := []byte("my-app-context")

	enc, sender, err := hpke.NewSender(hpkePub, kdf, aead, info)

	sciphertext, err := sender.Seal(info, []byte("secret message"))

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(sciphertext))

	recipient, err := hpke.NewRecipient(enc, hpkePriv, kdf, aead, info)

	cplaintext, err := recipient.Open(info, sciphertext)

	fmt.Printf("Decapsulated: %s\n", string(cplaintext))
```

the KMS URI is `projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1 `

As an example, 

```bash
cd example/gcpkms/
go run main.go \
   --kmsURI="projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1" \
   --publicKey=../certs/pub-ml-kem-768-public-gcpkms.pem
```

## AWS KMS

This library also support encapsulation using [AWS KMS MLKEM](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html) 

To use this mode, first create a kms key and specify the `--kmsURI` as the _fully qualified arn_

for example, if the key is described as 

```bash
export AWS_ACCESS_KEY_ID=AKIAU-redacted
export AWS_SECRET_ACCESS_KEY=TJ-Doredacted
export AWS_REGION="us-east-2"

### for ML-KEM-768
$ aws kms describe-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
{
    "KeyMetadata": {
        "AWSAccountId": "2917388redacted",
        "KeyId": "44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7",
        "CreationDate": "2026-12-03T16:14:19.401000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_768"
    }
}

### for ML-KEM-1024
$ aws kms describe-key --region=us-east-2 --key-id="090b4b6d-d369-49db-b489-9a92877e0b29"
{
    "KeyMetadata": {
        "AWSAccountId": "2917388redacted",
        "KeyId": "090b4b6d-d369-49db-b489-9a92877e0b29",
        "Arn": "arn:aws:kms:us-east-2:291738redacted:key/090b4b6d-d369-49db-b489-9a92877e0b29",
        "CreationDate": "2026-12-11T19:09:30.186000-05:00",
        "Enabled": true,
        "Description": "",
        "KeyUsage": "ENCAPSULATE_DECAPSULATE",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "ML_KEM_1024"
    }
}

### to acquire the public PEM formatted key:
# aws kms get-public-key --region=us-east-2 --key-id="44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"  --output text --query PublicKey > /tmp/PublicKey.b64
# openssl enc -d -base64 -A -in /tmp/PublicKey.b64 -out /tmp/PublicKey.der
# openssl pkey -inform DER -pubin -in /tmp/PublicKey.der -outform PEM -out certs/pub-mlkem-768-public-awskms.pem
```

As an example, 

```golang
import (

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awskms "github.com/salrashid123/kms-hpke/awskms"
)


func main() {

	kmsURI :=  "arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
	publicKey := "pub-ml-kem-768-public-awskms.pem"

	cfg, err := config.LoadDefaultConfig(context.TODO())
	kmsClient := kms.NewFromConfig(cfg)

	pubPEMBytes, err := os.ReadFile(publicKey)

	fmt.Println(string(pubPEMBytes))

	hpkePub, err := awskms.NewPublicKey(pubPEMBytes, "", nil)

	kdf := hpke.HKDFSHA256()
	aead := hpke.AES256GCM()
	info := []byte("my-app-context")

	plaintext := []byte("secret payload")
	ciphertext, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)

	fmt.Printf("Encapsulated secret %s\n", base64.StdEncoding.EncodeToString(ciphertext))

	decapKey, err := awskms.NewDecapsulator(kmsURI, kmsClient)

	hpkePriv, err := hpke.NewMLKEMPrivateKey(decapKey)

	recoveredplaintext, err := hpke.Open(hpkePriv, kdf, aead, info, ciphertext)

	fmt.Printf("Decapsulated: %s\n", string(recoveredplaintext))
}
```

the ARN is `"arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" `

As an example,

```bash
cd example/awskms/
go run main.go \
   --kmsURI="arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7" \
   --publicKey=../certs/pub-ml-kem-768-public-awskms.pem
```

---

## XWING Hybrid KEM

Currently, `crypto/hpke` does not support offloading XWING type keys ([issues/78591](https://github.com/golang/go/issues/78591)).

So if you really want to use xwing with this library until upstream support is provided, you can manaully extract the `XWING` shared secret using KMS and run a key schedule.

For example, 

```golang
import (
	kms "cloud.google.com/go/kms/apiv1"

	kmshpke "github.com/salrashid123/kms-hpke"
	"github.com/salrashid123/kms-hpke/gcpkms"
)

var (
	// xwing
	kmsURI    = flag.String("kmsURI", "projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_3/cryptoKeyVersions/1", "PrivateKey Key on KMS")
	publicKey = flag.String("publicKey", "../certs/pub-ml-kem-768-xwing-public-gcpkms.pem", "Public Key")
)

func main() {
	pubPEMBytes, err := os.ReadFile(*publicKey)
	kmsclient, err := kms.NewKeyManagementClient(ctx)
	defer kmsclient.Close()

	var pukixFile kmshpke.SubjectPublicKeyInfo
	pubPEMblock, rest := pem.Decode([]byte(pubPEMBytes))


	_, err := asn1.Unmarshal(pubPEMblock.Bytes, &pukixFile)

	var ct []byte
	var dataToEncrypt = []byte("some data to encrpt with hpke")
	info := []byte("example")

	// encrypt using a set of KEM, KDF, AEAD
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	{
		publicKey, err := kem.NewPublicKey(pukixFile.PublicKey.Bytes)

		ct, err = hpke.Seal(publicKey, kdf, aead, info, dataToEncrypt)
	}

	fmt.Printf("CipherText %s\n", base64.StdEncoding.EncodeToString(ct))

	// now decrypt using the same KEM, KDF, AEAD but now use gcpkms.Open()

	recoveredplaintext, err := gcpkms.Open(*kmsURI, kmsclient, kem, kdf, aead, info, ct)
	fmt.Printf("PlainText: %s\n", string(recoveredplaintext))

	// with sender and AAD recipient

	// aad := []byte("myaad")

	// enc, sender, err := hpke.NewSender(publicKey, kdf, aead, info)
	// if err != nil {
	// 	log.Fatalf("error creating sender: %v", err)
	// }

	// ciphertext, err := sender.Seal(aad, dataToEncrypt)
	// if err != nil {
	// 	log.Fatalf("error sealing with sender: %v", err)
	// }

	// dec, err := gcpkms.OpenWithAAD(enc, *kmsURI, kmsclient, kem, kdf, aead, info, ciphertext, aad)
	// if err != nil {
	// 	log.Fatalf("error opening with recipient: %v", err)
	// }

	// fmt.Printf("PlainText as recipient: %s\n", string(dec))

}
```


## PEM Key Conversion

The base interface allows for encapsulation/decapsulation and if you wanted a utility to convert the public key between PEM and go formats.  

It doens't make sense for KMS based private keys but I've left the conversion utitites here as an example for non-KMS private keys

- `GetEncapsulationKeyFromSubjectPublicKeyInfoPEM`:  converts a PEM bytes of `SubjectPublicKeyInfo` struct to the raw encapsulation key bytes

```golang
func GetEncapsulationKeyFromSubjectPublicKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error)
```

- `GetSubjectPublicKeyInfoPEMFromEncapsulationKey`:  converts encapsulation key bytes to  `SubjectPublicKeyInfo`  PEM bytes

```golang
func GetSubjectPublicKeyInfoPEMFromEncapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error)
```

- `GetDeCapsulationKeyFromPrivateKeyInfoPEM`: converts a PEM bytes of a `PrivateKeyInfo` into a decapsulation key.  The private key PEM **must** be either **seed-only** or **bare-seed**

```golang
func GetDeCapsulationKeyFromPrivateKeyInfoPEM(in []byte) ([]byte, asn1.ObjectIdentifier, error)
```

- `GetPrivateKeyInfoPEMFromDecapsulationKey`:  converts decapsulation key bytes to  `PublicKeyInfo`  PEM bytes in **seed-only** format

```golang
func GetPrivateKeyInfoPEMFromDecapsulationKey(in []byte, keyoid asn1.ObjectIdentifier) ([]byte, error)
```

```asn1
SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm         AlgorithmIdentifier,
    subjectPublicKey  BIT STRING 
}

AlgorithmIdentifier ::= SEQUENCE {
    algorithm         OBJECT IDENTIFIER,
    parameters        ANY DEFINED BY algorithm OPTIONAL
}

PrivateKeyInfo ::= SEQUENCE {
  version                   Version,
  privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
  privateKey                PrivateKey,
  attributes                [0] IMPLICIT Attributes OPTIONAL
}

Version ::= INTEGER
PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
PrivateKey ::= OCTET STRING
Attributes ::= SET OF Attribute
```

See:

* [Openssl Key Formats](https://github.com/salrashid123/pqc_scratchpad/tree/90f6bbb670adc412f3c5c83b977489c94d967998#openssl-key-formats)

To generate a `seed-only` key with openssl:

```bash
openssl genpkey  -algorithm mlkem768    -provparam ml-kem.output_formats=seed-only    -out priv-ml-kem-768-private.pem 
openssl pkey  -in priv-ml-kem-768-private.pem  -pubout -out pub-ml-kem-768-public.pem

openssl genpkey  -algorithm mlkem1024    -provparam ml-kem.output_formats=seed-only    -out priv-ml-kem-1024-private.pem 
openssl pkey  -in priv-ml-kem-1024-private.pem  -pubout -out pub-ml-kem-1024-public.pem 
```
