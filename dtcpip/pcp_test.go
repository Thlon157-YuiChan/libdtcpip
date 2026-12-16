// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"bytes"
	"testing"
)

func TestReadPacketsRoundtrip(t *testing.T) {
	// Build one packet: header 14 bytes + 16 bytes body
	hdr := make([]byte, PCPHeaderSize)
	hdr[0] = 0 // packet type 0
	// content length 5
	hdr[10] = 0
	hdr[11] = 0
	hdr[12] = 0
	hdr[13] = 5
	body := make([]byte, 16)
	var buf bytes.Buffer
	buf.Write(hdr)
	buf.Write(body)
	var count int
	err := ReadPackets(&buf, func(p ProtectedPacket) error {
		count++
		if p.ContentLength() != 5 {
			t.Fatalf("content length %d", p.ContentLength())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count %d", count)
	}
}
