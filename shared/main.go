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
	if len(ck) > 0 {
		copy((*[16]byte)(unsafe.Pointer(outKey))[:], ck)
	}
	if len(iv) > 0 {
		copy((*[16]byte)(unsafe.Pointer(outIV))[:], iv)
	}
	return 0
}

func main() {}
