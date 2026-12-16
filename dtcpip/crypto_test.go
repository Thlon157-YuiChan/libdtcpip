// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha1"
	"testing"
)

func TestCurveSignVerify(t *testing.T) {
	key, err := ecdsa.GenerateKey(DTCP_CURVE, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	h := sha1.Sum(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(&key.PublicKey, h[:], r, s) {
		t.Fatal("verify failed")
	}
}

func TestDeriveContentKeyKnown(t *testing.T) {
	ek := make([]byte, 12)
	nonce := make([]byte, 8)
	ck, iv, err := DeriveContentKey(ek, 0x6, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(ck) != 16 || len(iv) != 16 {
		t.Fatal("bad lengths")
	}
}

func TestVerifyCertificateInvalid(t *testing.T) {
	if _, err := VerifyCertificate(make([]byte, 88)); err == nil {
		t.Fatal("expected error")
	}
}
