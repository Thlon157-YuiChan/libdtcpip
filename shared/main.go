//go:build cshared

// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/Thlon157-YuiChan/libdtcpip/dtcpip"
)

//export LibDTCPIPVersion
func LibDTCPIPVersion() *C.char {
	return C.CString("libdtcpip 0.1.0")
}

//export DTCPIPDeriveContentKey
func DTCPIPDeriveContentKey(exchangeKey *C.uchar, exchangeKeyLen C.int, encryptionMode C.int, nonce *C.uchar, nonceLen C.int, outKey *C.uchar, outIV *C.uchar) C.int {
	ek := C.GoBytes(unsafe.Pointer(exchangeKey), exchangeKeyLen)
	n := C.GoBytes(unsafe.Pointer(nonce), nonceLen)
	ck, iv, err := dtcpip.DeriveContentKey(ek, int(encryptionMode), n)
	if err != nil {
		return -1
	}
	if len(ck) > 0 && outKey != nil {
		copy((*[16]byte)(unsafe.Pointer(outKey))[:], ck)
	}
	if len(iv) > 0 && outIV != nil {
		copy((*[16]byte)(unsafe.Pointer(outIV))[:], iv)
	}
	return 0
}

//export DTCPIPVerifyCertificate
func DTCPIPVerifyCertificate(cert *C.uchar, certLen C.int, deviceID *C.int) C.int {
	b := C.GoBytes(unsafe.Pointer(cert), certLen)
	pub, err := dtcpip.VerifyCertificate(b)
	if err != nil {
		return -1
	}
	_ = pub
	if deviceID != nil {
		*deviceID = C.int(dtcpip.DeviceIDOf(b))
	}
	return 0
}

//export DTCPIPParseSRM
func DTCPIPParseSRM(data *C.uchar, dataLen C.int, version *C.int, generation *C.int) C.int {
	b := C.GoBytes(unsafe.Pointer(data), dataLen)
	srm, err := dtcpip.ParseSRM(b)
	if err != nil {
		return -1
	}
	if version != nil {
		*version = C.int(srm.Version)
	}
	if generation != nil {
		*generation = C.int(srm.Generation)
	}
	return 0
}

//export DTCPIPDecryptPacket
func DTCPIPDecryptPacket(wire *C.uchar, wireLen C.int, exchangeKey *C.uchar, keyLen C.int, out *C.uchar, outLen *C.int) C.int {
	b := C.GoBytes(unsafe.Pointer(wire), wireLen)
	ek := C.GoBytes(unsafe.Pointer(exchangeKey), keyLen)
	pkt := dtcpip.ProtectedPacket{WireBytes: b}
	ct, err := dtcpip.DecryptPacket(pkt, ek)
	if err != nil {
		return -1
	}
	if out != nil && outLen != nil && int(*outLen) >= len(ct) {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), int(*outLen)), ct)
	}
	if outLen != nil {
		*outLen = C.int(len(ct))
	}
	return 0
}

//export DTCPIPCheckSRMDevice
func DTCPIPCheckSRMDevice(srmData *C.uchar, srmLen C.int, cert *C.uchar, certLen C.int) C.int {
	b := C.GoBytes(unsafe.Pointer(srmData), srmLen)
	srm, err := dtcpip.ParseSRM(b)
	if err != nil {
		return -1
	}
	if err := srm.CheckDevice(C.GoBytes(unsafe.Pointer(cert), certLen)); err != nil {
		return -2
	}
	return 0
}

func main() {}
