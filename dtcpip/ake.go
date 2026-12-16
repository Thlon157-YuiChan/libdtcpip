// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"syscall"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"math/big"
	"net"
	"time"
)

const (
	CHALLENGE = 0x01
	RESPONSE  = 0x02
	EXCHANGE_KEY = 0x03
	SRM_UPDATE   = 0x04
	RTT_SETUP    = 0x11
	RTT_TEST     = 0x12
	RTT_READY    = 0x91
	RTT_VERIFY   = 0x92
	MV_INITIATE  = 0xA0
	MV_EXCHANGE_KEY = 0x21
	MV_FINALIZE     = 0x22
	MV_COMPLETE     = 0x23
	MV_CANCEL       = 0x28

	CONTROL  = 0x0
	ACCEPTED = 0x9
	REJECTED = 0xA

	frameHeaderSize = 11
)

// ControlFrame is a DTCP-IP control frame.
type ControlFrame struct {
	Header  []byte // 11 bytes
	Payload []byte
}

func (f ControlFrame) CtypeResponse() int { return int(f.Header[3]) & 0x0F }
func (f ControlFrame) Command() int       { return int(f.Header[5]) }
func (f ControlFrame) Status() int       { return int(f.Header[10]) & 0x0F }
func (f ControlFrame) IsAccepted() bool {
	return f.CtypeResponse() == ACCEPTED && f.Status() == 0
}

// Request creates a request control frame.
func NewControlFrameRequest(command int, payload []byte, procedure, exchangeKey, role, label int) ControlFrame {
	hdr := []byte{0x01, 0, 0, CONTROL, 0x00, byte(command), byte(procedure), byte(exchangeKey), byte(role), byte(label), 0x0F}
	return ControlFrame{Header: hdr, Payload: append([]byte(nil), payload...)}
}

func (f ControlFrame) Accepted(payload ...[]byte) ControlFrame {
	var p []byte
	if len(payload) > 0 {
		p = payload[0]
	}
	hdr := append([]byte(nil), f.Header...)
	hdr[3] = (hdr[3] & 0xF0) | ACCEPTED
	hdr[10] &= 0xF0
	return ControlFrame{Header: hdr, Payload: append([]byte(nil), p...)}
}

func (f ControlFrame) Send(conn net.Conn) error {
	hdr := append([]byte(nil), f.Header...)
	length := len(f.Payload) + frameHeaderSize - 3
	hdr[1] = byte(length >> 8)
	hdr[2] = byte(length)
	buf := append(hdr, f.Payload...)
	_, err := conn.Write(buf)
	return err
}

func ReceiveControlFrame(conn net.Conn, allowRejected bool) (ControlFrame, error) {
	header := make([]byte, 3)
	if _, err := readFull(conn, header); err != nil {
		return ControlFrame{}, NewDTCPError("The peer closed the TCP connection during DTCP-IP control exchange.")
	}
	length := int(header[1])<<8 | int(header[2])
	if header[0] != 0x01 || length < frameHeaderSize-3 {
		return ControlFrame{}, NewDTCPError("Invalid DTCP control frame header.")
	}
	rest := make([]byte, length)
	if _, err := readFull(conn, rest); err != nil {
		return ControlFrame{}, NewDTCPError("The peer closed the TCP connection during DTCP-IP control exchange.")
	}
	data := append(header, rest...)
	frame := ControlFrame{Header: append([]byte(nil), data[:frameHeaderSize]...), Payload: append([]byte(nil), data[frameHeaderSize:]...)}
	isRejected := frame.CtypeResponse() != CONTROL && !frame.IsAccepted()
	if isRejected && !allowRejected {
		return frame, NewDTCPError(fmt.Sprintf("peer rejected request (command: 0x%02x)", frame.Command()))
	}
	return frame, nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// ExchangeKey holds value and label.
type ExchangeKey struct {
	Value []byte
	Label int
}

// AuthenticationResult holds result.
type AuthenticationResult struct {
	ExchangeKey    ExchangeKey
	SRM            SRM
	PeerCertificate []byte
}

// SRMUpdateCallback type.
type SRMUpdateCallback func(SRM) error

// EventCallback type for ake (opaque).
type AkeEventCallback func(any)

// OpenAKEConnection opens TCP with TTL 3.
func OpenAKEConnection(host string, port int, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	dialer.Control = func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 3)
		})
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

// setTTL uses syscall; implemented in platform file? We'll do via golang.org/x/sys if available. Fallback: ignore.
// Authenticate performs sink-side authentication.
func Authenticate(conn net.Conn, credentials DeviceCredentials, srm SRM, isMove bool, transferID, host string, port int, timeout time.Duration, onSRMUpdate SRMUpdateCallback, onEvent AkeEventCallback) (AuthenticationResult, error) {
	conn.SetDeadline(time.Now().Add(timeout))

	if onEvent != nil {
		onEvent(map[string]any{"type": "authentication_started", "host": host, "port": port, "is_move": isMove})
	}

	// Move initiation
	if isMove {
		req := NewControlFrameRequest(MV_INITIATE, nil, 0, 0, 0, 0)
		if err := req.Send(conn); err != nil {
			return AuthenticationResult{}, err
		}
		resp, err := ReceiveControlFrame(conn, true)
		if err != nil {
			return AuthenticationResult{}, err
		}
		if resp.Command() == MV_INITIATE && resp.CtypeResponse() == REJECTED {
			return AuthenticationResult{}, &MoveInitiationRejectedError{DTCPError: DTCPError{PyDTCPIPError{Msg: "source refused Move initiation"}}}
		}
		if resp.Command() != MV_INITIATE || !resp.IsAccepted() {
			return AuthenticationResult{}, NewDTCPError("unexpected response to Move initiation")
		}
	}

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return AuthenticationResult{}, err
	}
	ephemeral, err := ecdsa.GenerateKey(DTCP_CURVE, rand.Reader)
	if err != nil {
		return AuthenticationResult{}, err
	}
	sk := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: DTCP_CURVE}}
	sk.D = new(big.Int).SetBytes(credentials.PrivateKey)
	sk.PublicKey.X, sk.PublicKey.Y = DTCP_CURVE.ScalarBaseMult(sk.D.Bytes())

	// send CHALLENGE
	req := NewControlFrameRequest(CHALLENGE, append(append([]byte{}, nonce...), credentials.Certificate...), 0x04, 0x08, 0x01, 0)
	if err := req.Send(conn); err != nil {
		return AuthenticationResult{}, err
	}
	frame, err := ReceiveControlFrame(conn, false)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if frame.Command() != CHALLENGE || !frame.IsAccepted() {
		return AuthenticationResult{}, NewDTCPError("source did not accept CHALLENGE")
	}
	// receive source CHALLENGE
	frame, err = ReceiveControlFrame(conn, false)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if frame.Command() != CHALLENGE || frame.CtypeResponse() != CONTROL || len(frame.Payload) != 104 {
		return AuthenticationResult{}, NewDTCPError("invalid CHALLENGE from source")
	}
	peerNonce := append([]byte(nil), frame.Payload[:16]...)
	peerCert := append([]byte(nil), frame.Payload[16:]...)
	peerPub, err := VerifyCertificate(peerCert)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if err := srm.CheckDevice(peerCert); err != nil {
		return AuthenticationResult{}, err
	}
	if err := frame.Accepted().Send(conn); err != nil {
		return AuthenticationResult{}, err
	}
	if onEvent != nil {
		onEvent(map[string]any{"type": "peer_certificate_verified", "device_id": DeviceIDOf(peerCert)})
	}

	// receive RESPONSE
	frame, err = ReceiveControlFrame(conn, false)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if frame.Command() != RESPONSE || frame.CtypeResponse() != CONTROL || len(frame.Payload) != 83 {
		return AuthenticationResult{}, NewDTCPError("invalid RESPONSE from source")
	}
	// verify signature
	rInt := new(big.Int).SetBytes(frame.Payload[43:63])
	sInt := new(big.Int).SetBytes(frame.Payload[63:83])
	hash := sha1.Sum(append(append([]byte{}, nonce...), frame.Payload[:43]...))
	if !ecdsa.Verify(peerPub, hash[:], rInt, sInt) {
		return AuthenticationResult{}, NewDTCPError("could not verify source RESPONSE signature")
	}
	peerSRMVersion := int(frame.Payload[40])<<8 | int(frame.Payload[41])
	peerSRMGen := int(frame.Payload[42]) & 0x0F
	peerMaxGen := int(peerCert[1]) >> 4
	if peerSRMGen > peerMaxGen {
		return AuthenticationResult{}, NewDTCPError("source reported SRM generation beyond limit")
	}
	// ECDH
	peerX := new(big.Int).SetBytes(frame.Payload[:20])
	peerY := new(big.Int).SetBytes(frame.Payload[20:40])
	agreementX, _ := DTCP_CURVE.ScalarMult(peerX, peerY, ephemeral.D.Bytes())
	authKeyFull := agreementX.Bytes()
	if len(authKeyFull) < 20 {
		pad := make([]byte, 20-len(authKeyFull))
		authKeyFull = append(pad, authKeyFull...)
	}
	authKey := make([]byte, 12)
	copy(authKey, authKeyFull[len(authKeyFull)-12:])
	// accept
	if err := frame.Accepted().Send(conn); err != nil {
		return AuthenticationResult{}, err
	}

	// send our RESPONSE
	ephPub := elliptic.Marshal(DTCP_CURVE, ephemeral.PublicKey.X, ephemeral.PublicKey.Y)
	// ephPub is 41 bytes (04 + 20 + 20); need 40 bytes (x||y) without prefix
	ephPub40 := ephPub[1:]
	responseData := append([]byte{}, ephPub40...)
	responseData = append(responseData, byte(srm.Version>>8), byte(srm.Version))
	responseData = append(responseData, byte(srm.Generation))
	// sign
	sigHash := sha1.Sum(append(append([]byte{}, peerNonce...), responseData...))
	r, s, err := ecdsa.Sign(rand.Reader, sk, sigHash[:])
	if err != nil {
		return AuthenticationResult{}, err
	}
	rBytes := padBigInt(r, 20)
	sBytes := padBigInt(s, 20)
	sig := append(rBytes, sBytes...)
	outPayload := append(append([]byte{}, responseData...), sig...)
	req = NewControlFrameRequest(RESPONSE, outPayload, 0x04, 0x08, 0x01, 0)
	if err := req.Send(conn); err != nil {
		return AuthenticationResult{}, err
	}
	frame, err = ReceiveControlFrame(conn, false)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if frame.Command() != RESPONSE || !frame.IsAccepted() {
		return AuthenticationResult{}, NewDTCPError("source did not accept RESPONSE")
	}

	// SRM receive logic
	shouldReceiveSRM := peerSRMVersion > srm.Version || (credentials.MaxSRMGeneration() > 0 && peerSRMVersion == srm.Version && peerSRMGen > srm.Generation)

	exchangeKey := ExchangeKey{}
	rttMacBaseBytes := sha1Sum(append(append([]byte{}, authKey...), authKey...))
	rttMacBaseInt := new(big.Int).SetBytes(rttMacBaseBytes)
	var expectedRTT []byte
	var rttTestResponse []byte
	var rttVerifyResponse []byte
	var receivedRTTTest []byte

	for exchangeKey.Value == nil || shouldReceiveSRM {
		frame, err = ReceiveControlFrame(conn, false)
		if err != nil {
			return AuthenticationResult{}, err
		}
		// if response (not control) handle RTT_READY
		if frame.CtypeResponse() != CONTROL {
			if frame.Command() == RTT_READY {
				continue
			}
			return AuthenticationResult{}, NewDTCPError("unexpected response during authentication")
		}

		switch frame.Command() {
		case RTT_READY:
			if err := frame.Accepted().Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
			// send RTT_READY request
			rr := NewControlFrameRequest(RTT_READY, nil, 0x04, 0x08, 0x01, 0)
			if err := rr.Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
		case RTT_SETUP:
			if len(frame.Payload) != 2 {
				return AuthenticationResult{}, NewDTCPError("invalid proximity check counter length")
			}
			counter := int(frame.Payload[0])<<8 | int(frame.Payload[1])
			mod := new(big.Int).Exp(big.NewInt(2), big.NewInt(160), nil)
			sum := new(big.Int).Add(rttMacBaseInt, big.NewInt(int64(counter)))
			sum.Mod(sum, mod)
			sumBytes := padBigIntBytes(sum, 20)
			digest2 := sha1.Sum(sumBytes)
			expectedRTT = append([]byte(nil), digest2[:10]...)
			rttTestResponse = append([]byte(nil), digest2[10:]...)
			sum2 := new(big.Int).Add(rttMacBaseInt, big.NewInt(int64(counter)+1))
			sum2.Mod(sum2, mod)
			digest3 := sha1.Sum(padBigIntBytes(sum2, 20))
			rttVerifyResponse = append([]byte(nil), digest3[:10]...)
			if err := frame.Accepted(frame.Payload).Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
		case RTT_TEST:
			if expectedRTT == nil || len(frame.Payload) != 10 {
				return AuthenticationResult{}, NewDTCPError("proximity measurement invalid")
			}
			receivedRTTTest = append([]byte(nil), frame.Payload...)
			if err := frame.Accepted(rttTestResponse).Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
		case RTT_VERIFY:
			if expectedRTT == nil || string(receivedRTTTest) != string(expectedRTT) {
				return AuthenticationResult{}, NewDTCPError("could not verify proximity measurement")
			}
			if err := frame.Accepted(rttVerifyResponse).Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
			if onEvent != nil {
				onEvent(map[string]any{"type": "proximity_check_responded"})
			}
		case func() int {
			if isMove {
				return MV_EXCHANGE_KEY
			}
			return EXCHANGE_KEY
		}():
			if len(frame.Payload) != 14 {
				return AuthenticationResult{}, NewDTCPError("invalid exchange key length")
			}
			var keyMask []byte
			if isMove {
				keyMask = sha1Sum(append(append([]byte{}, authKey...), authKey...))[8:]
			} else {
				keyMask = append([]byte(nil), authKey...)
			}
			val := make([]byte, 12)
			for i := 0; i < 12; i++ {
				val[i] = keyMask[i] ^ frame.Payload[2+i]
			}
			exchangeKey = ExchangeKey{Value: val, Label: int(frame.Payload[0])}
			if err := frame.Accepted().Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
			// send newer local SRM if newer
			isLocalNewer := srm.Version > peerSRMVersion || (srm.Version == peerSRMVersion && peerSRMGen < (int(peerCert[1])>>4) && srm.Generation > peerSRMGen)
			if isLocalNewer {
				sendLength := len(srm.Data)
				if srm.Generation > (int(peerCert[1])>>4) {
					// first part
					if len(srm.Data) >= 6 {
						n := 4 + int(srm.Data[4])<<8 | int(srm.Data[5])
						_ = n
					}
					sendLength = 4
					if len(srm.Data) >= 6 {
						sendLength = 4 + int(srm.Data[4])<<8 | int(srm.Data[5])
					}
				}
				if sendLength > len(srm.Data) {
					sendLength = len(srm.Data)
				}
				srmReq := NewControlFrameRequest(SRM_UPDATE, srm.Data[:sendLength], 0x04, 0, 0x01, 0)
				if err := srmReq.Send(conn); err != nil {
					return AuthenticationResult{}, err
				}
				acc, err := ReceiveControlFrame(conn, false)
				if err != nil {
					return AuthenticationResult{}, err
				}
				if acc.Command() != SRM_UPDATE || !acc.IsAccepted() {
					return AuthenticationResult{}, NewDTCPError("source did not accept SRM update")
				}
				if onEvent != nil {
					onEvent(map[string]any{"type": "srm_sent", "version": srm.Version})
				}
			}
		case SRM_UPDATE:
			receivedSRM, err := ParseSRM(frame.Payload)
			if err != nil {
				return AuthenticationResult{}, err
			}
			if receivedSRM.IsNewerThan(srm) {
				srm = receivedSRM
				if onSRMUpdate != nil {
					if err := onSRMUpdate(srm); err != nil {
						return AuthenticationResult{}, err
					}
				}
				if onEvent != nil {
					onEvent(map[string]any{"type": "srm_received", "version": srm.Version, "generation": srm.Generation})
				}
			}
			if err := srm.CheckDevice(peerCert); err != nil {
				return AuthenticationResult{}, err
			}
			if err := srm.CheckDevice(credentials.Certificate); err != nil {
				return AuthenticationResult{}, err
			}
			if err := frame.Accepted().Send(conn); err != nil {
				return AuthenticationResult{}, err
			}
			shouldReceiveSRM = false
		default:
			return AuthenticationResult{}, NewDTCPError(fmt.Sprintf("unsupported authentication command 0x%02x", frame.Command()))
		}
	}

	if onEvent != nil {
		onEvent(map[string]any{"type": "authentication_completed", "exchange_key_label": exchangeKey.Label})
	}
	return AuthenticationResult{ExchangeKey: exchangeKey, SRM: srm, PeerCertificate: peerCert}, nil
}

func padBigInt(v *big.Int, n int) []byte {
	b := v.Bytes()
	if len(b) >= n {
		return b[len(b)-n:]
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

func padBigIntBytes(v *big.Int, n int) []byte {
	b := v.Bytes()
	if len(b) >= n {
		// left pad? big.Int.Bytes has no leading zeros; if longer truncate? shouldn't
		out := make([]byte, n)
		copy(out, b[len(b)-n:])
		return out
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

func intToBytes20(v int64) []byte {
	out := make([]byte, 20)
	// big-endian
	for i := 19; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

var _ = elliptic.Marshal
