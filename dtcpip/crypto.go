// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"crypto/aes"
	"crypto/cipher"
)

// DTCP curve parameters (not named by OpenSSL).
var (
	dtcpP = func() *big.Int { v,_ := new(big.Int).SetString("94A8E16AAD4F50EFE29B9D5C0C0B6D481B27DE53",16); return v }()
	dtcpA = func() *big.Int { v,_ := new(big.Int).SetString("94A8E16AAD4F50EFE29B9D5C0C0B6D481B27DE50",16); return v }()
	dtcpB = func() *big.Int { v,_ := new(big.Int).SetString("04FD918E5B0C4513FA3EF3033FE08F07C3B08C76D",16); return v }()
	dtcpN = func() *big.Int { v,_ := new(big.Int).SetString("02278C8AD247A46B5C53DE4CC9A0072488F028A3",16); return v }()
	dtcpGx = func() *big.Int { v,_ := new(big.Int).SetString("078668913DEAB22759E587EB393D7DA46CE24B196",16); return v }()
	dtcpGy = func() *big.Int { v,_ := new(big.Int).SetString("4D2BA996A7E3D9AF4D266AFE00443B95D6870606",16); return v }()
)

// DTCP_CURVE is the elliptic curve used by DTCP-IP.
var DTCP_CURVE = &elliptic.CurveParams{
	Name:    "DTCP",
	P:       dtcpP,
	N:       dtcpN,
	B:       dtcpB,
	Gx:      dtcpGx,
	Gy:      dtcpGy,
	BitSize: 160,
}

// Authority (DTLA) public keys used to sign device certificates and SRMs.
// Tests may replace via SetAuthorityKeys.
var authorityKeys = [][]byte{
	mustHexBytes("6e6e94c45dbedd467e42b789cce95cd19abcc2cc35d26bc0dff1dfeb2857088e052c5d9b2b339ad5"),
	mustHexBytes("23b8461648aa748babae9d9bd905c7ab40ea8efa743f1b3bb1fc17fbb952ad4f84f1f39a886a59b7"),
}

func SetAuthorityKeys(keys [][]byte) { authorityKeys = keys }

func AuthorityKeys() [][]byte {
	out := make([][]byte, len(authorityKeys))
	copy(out, authorityKeys)
	return out
}

func mustHex(s string) *big.Int {
	// helper for big.Int from hex
	b, err := hexDecode(s)
	if err != nil {
		panic(err)
	}
	return new(big.Int).SetBytes(b)
}

func mustHexBytes(s string) []byte {
	b, err := hexDecode(s)
	if err != nil {
		panic(err)
	}
	return b
}

// avoid import cycle: use encoding/hex via local helper
func hexDecode(s string) ([]byte, error) {
	// minimal hex decode
	if len(s)%2 != 0 {
		return nil, errors.New("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		v, err := hexVal(s[i])
		if err != nil {
			return nil, err
		}
		v2, err := hexVal(s[i+1])
		if err != nil {
			return nil, err
		}
		out[i/2] = v<<4 | v2
	}
	return out, nil
}

func hexVal(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, fmt.Errorf("invalid hex char %c", c)
}

// verifyAuthoritySignature verifies data/signature using DTLA public keys.
func verifyAuthoritySignature(data, signature []byte) error {
	if len(signature) != 40 {
		return NewDTCPError("invalid signature length")
	}
	r := new(big.Int).SetBytes(signature[:20])
	s := new(big.Int).SetBytes(signature[20:])
	for _, keyBytes := range authorityKeys {
		pub, err := parsePublicKey(keyBytes)
		if err != nil {
			continue
		}
		if ecdsa.Verify(pub, sha1Sum(data), r, s) {
			return nil
		}
	}
	return NewDTCPError("Could not verify the DTLA signature.")
}

func parsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	if len(b) != 40 {
		return nil, errors.New("invalid public key length")
	}
	x := new(big.Int).SetBytes(b[:20])
	y := new(big.Int).SetBytes(b[20:])
	if !DTCP_CURVE.IsOnCurve(x, y) {
		return nil, errors.New("point not on curve")
	}
	return &ecdsa.PublicKey{Curve: DTCP_CURVE, X: x, Y: y}, nil
}

func sha1Sum(data []byte) []byte {
	h := sha1.Sum(data)
	return h[:]
}

// VerifyCertificate verifies an 88-byte baseline certificate and returns its public key.
func VerifyCertificate(certificate []byte) (*ecdsa.PublicKey, error) {
	if len(certificate) != 88 || certificate[0] != 1 || int(certificate[1])>>4 > 1 {
		return nil, NewDTCPError("The device certificate must be an 88-byte DTCP baseline certificate.")
	}
	if err := verifyAuthoritySignature(certificate[:48], certificate[48:]); err != nil {
		return nil, err
	}
	pub, err := parsePublicKey(certificate[8:48])
	if err != nil {
		return nil, NewDTCPError("The device certificate contains an invalid public key.")
	}
	return pub, nil
}

// DeviceIDOf extracts the 5-byte device ID.
func DeviceIDOf(certificate []byte) int {
	return int(new(big.Int).SetBytes(certificate[3:8]).Int64())
}

// Actually device id as int (big). Provide int64? Python returns int. Use int (platform). For 5 bytes fits.
func init() {
	// ensure DeviceIDOf uses int; redefine below not needed
}

// DeviceCredentials holds certificate and private key.
type DeviceCredentials struct {
	Certificate []byte
	PrivateKey  []byte
}

// Validate checks certificate signature and key match.
func (d *DeviceCredentials) Validate() error {
	pub, err := VerifyCertificate(d.Certificate)
	if err != nil {
		return err
	}
	if len(d.PrivateKey) != 20 {
		return errors.New("The device private key must be 20 bytes.")
	}
	priv := new(big.Int).SetBytes(d.PrivateKey)
	// ensure within range
	sk := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: DTCP_CURVE},
		D:         priv,
	}
	sk.PublicKey.X, sk.PublicKey.Y = DTCP_CURVE.ScalarBaseMult(priv.Bytes())
	if sk.PublicKey.X.Cmp(pub.X) != 0 || sk.PublicKey.Y.Cmp(pub.Y) != 0 {
		return errors.New("The device private key does not match the certificate.")
	}
	_ = pub
	return nil
}

// MaxSRMGeneration returns max SRM generation from certificate.
func (d *DeviceCredentials) MaxSRMGeneration() int {
	return int(d.Certificate[1]) >> 4
}

// DeriveContentKey derives AES content key and IV.
func DeriveContentKey(exchangeKey []byte, encryptionMode int, nonce []byte) ([]byte, []byte, error) {
	if len(exchangeKey) != 12 || len(nonce) != 8 {
		return nil, nil, NewDTCPError("The exchange key must be 12 bytes and the content nonce must be 8 bytes.")
	}
	constants := map[int][]byte{
		0x2: mustHexBytes("de665adec0156112cf2628eb"),
		0x4: mustHexBytes("45b146a0611a501ac32bfad4"),
		0x6: mustHexBytes("e6ed3e3078ff0e5b3a273ccb"),
		0x8: mustHexBytes("7c0d87c76c195662f98c14e6"),
		0xA: mustHexBytes("28b522c7cdb22d490ef8e3d4"),
		0xC: mustHexBytes("a3806f971635c1796deaed24"),
	}
	constant, ok := constants[encryptionMode]
	if !ok {
		return nil, nil, NewDTCPError(fmt.Sprintf("Unsupported content encryption mode (E-EMI: 0x%x).", encryptionMode))
	}
	ivConstant := mustHexBytes("95dc3a449028eb3c")

	// material = exchangeKey + constant + nonce (12+12+8=32)
	material := make([]byte, 0, 32)
	material = append(material, exchangeKey...)
	material = append(material, constant...)
	material = append(material, nonce...)

	// first 16 bytes key for AES ECB, encrypt material[16:] (16 bytes)
	block, err := aes.NewCipher(material[:16])
	if err != nil {
		return nil, nil, err
	}
	enc := make([]byte, 16)
	block.Encrypt(enc, material[16:])
	contentKey := make([]byte, 16)
	for i := 0; i < 16; i++ {
		contentKey[i] = enc[i] ^ material[16+i]
	}

	// IV: encrypt ivConstant+nonce with contentKey
	block2, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, nil, err
	}
	iv := make([]byte, 16)
	block2.Encrypt(iv, append(ivConstant, nonce...)) // 8+8=16
	_ = cipher.NewCBCEncrypter
	return contentKey, iv, nil
}

// ECDH shared secret helper: scalar mult point, return last 12 bytes (auth key).
func ECDHSharedSecret(priv *ecdsa.PrivateKey, peerX, peerY *big.Int) []byte {
	x, _ := DTCP_CURVE.ScalarMult(peerX, peerY, priv.D.Bytes())
	// x coordinate bytes, take last 12
	xb := x.Bytes()
	// pad to 20? big.Int.Bytes no leading zeros; DTCP point x is 20 bytes
	if len(xb) < 20 {
		pad := make([]byte, 20-len(xb))
		xb = append(pad, xb...)
	}
	if len(xb) > 12 {
		xb = xb[len(xb)-12:]
	}
	return xb
}

// helper to parse VerifyingKey bytes into ecdsa.PublicKey
func PublicKeyFromBytes(b []byte) (*ecdsa.PublicKey, error) {
	return parsePublicKey(b)
}

// sha1 is imported via crypto/sha1; ensure usage
var _ = sha1.Size

// binary helpers
var _ = binary.BigEndian
