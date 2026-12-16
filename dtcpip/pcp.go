// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	PCPHeaderSize    = 14
	pcpBlockSize     = 16
	maxContentLength = 128 * 1024 * 1024
)

// ProtectedPacket holds wire bytes including 14-byte header and encrypted data.
type ProtectedPacket struct {
	WireBytes []byte
}

func (p ProtectedPacket) PacketType() int       { return int(p.WireBytes[0]) >> 6 }
func (p ProtectedPacket) CipherAlgorithm() int  { return int(p.WireBytes[0]>>4) & 0x3 }
func (p ProtectedPacket) EncryptionMode() int   { return int(p.WireBytes[0]) & 0x0F }
func (p ProtectedPacket) ExchangeKeyLabel() int { return int(p.WireBytes[1]) }
func (p ProtectedPacket) Nonce() []byte {
	return append([]byte(nil), p.WireBytes[2:10]...)
}
func (p ProtectedPacket) ContentLength() int {
	return int(binary.BigEndian.Uint32(p.WireBytes[10:14]))
}

// ReadPackets reads PCPs from an io.Reader, calling yield for each.
// Returns nil on clean end at packet boundary.
func ReadPackets(r io.Reader, yield func(ProtectedPacket) error) error {
	for {
		header := make([]byte, PCPHeaderSize)
		n, err := io.ReadFull(r, header)
		if err == io.EOF {
			// clean end only if no bytes read
			if n == 0 {
				return nil
			}
			return NewDTCPError(fmt.Sprintf("protected packet header truncated (%d / %d bytes)", n, PCPHeaderSize))
		}
		if err == io.ErrUnexpectedEOF {
			return NewDTCPError(fmt.Sprintf("protected packet header truncated (%d / %d bytes)", n, PCPHeaderSize))
		}
		if err != nil {
			return NewDTCPError(fmt.Sprintf("read error: %v", err))
		}
		if int(header[0])>>6 != 0 {
			return NewDTCPError("Received a packet that is not a DTCP-IP PCP.")
		}
		contentLength := int(binary.BigEndian.Uint32(header[10:14]))
		if contentLength > maxContentLength {
			return NewDTCPError(fmt.Sprintf("content length exceeds limit (%d)", contentLength))
		}
		encryptedLength := (contentLength + pcpBlockSize - 1) / pcpBlockSize * pcpBlockSize
		body := make([]byte, encryptedLength)
		nb, err := io.ReadFull(r, body)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return NewDTCPError(fmt.Sprintf("protected packet truncated (%d / %d bytes)", nb, encryptedLength))
		}
		if err != nil {
			return NewDTCPError(fmt.Sprintf("read error: %v", err))
		}
		wire := append([]byte(nil), header...)
		wire = append(wire, body...)
		if err := yield(ProtectedPacket{WireBytes: wire}); err != nil {
			return err
		}
	}
}

// DecryptPacket decrypts a PCP. E-EMI 0x0 (cleartext) recordings carry their
// content in the clear after the PCP header and need no decryption.
func DecryptPacket(packet ProtectedPacket, exchangeKey []byte) ([]byte, error) {
	if packet.EncryptionMode() == 0 && packet.CipherAlgorithm() == 0 {
		cl := packet.ContentLength()
		if cl < 0 || cl > len(packet.WireBytes)-PCPHeaderSize {
			return nil, NewDTCPError("invalid cleartext content length")
		}
		return append([]byte(nil), packet.WireBytes[PCPHeaderSize:PCPHeaderSize+cl]...), nil
	}
	contentKey, iv, err := DeriveContentKey(exchangeKey, packet.EncryptionMode(), packet.Nonce())
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, err
	}
	mode := cipher.NewCBCDecrypter(block, iv)
	ct := packet.WireBytes[PCPHeaderSize:]
	pt := make([]byte, len(ct))
	mode.CryptBlocks(pt, ct)
	return append([]byte(nil), pt[:packet.ContentLength()]...), nil
}
