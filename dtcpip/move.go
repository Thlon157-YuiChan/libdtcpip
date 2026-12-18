// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const MoveEncryptionMode = 0x6

type MoveControlConnector func() (net.Conn, error)

type moveRejectedError struct {
	status int
}

func (e *moveRejectedError) Error() string {
	return fmt.Sprintf("move command rejected status 0x%x", e.status)
}

type MoveTransaction struct {
	Host        string
	Port        int
	ExchangeKey ExchangeKey
	TransferID  string

	State               string
	HasReceivedAll      bool
	WrittenBytes        int

	nonce               []byte
	isFinalizeUnknown   bool

	timeout             time.Duration
	connection          net.Conn
	connect             MoveControlConnector
	onEvent             func(any)
	reconnectWithoutAuth bool
}

func NewMoveTransaction(host string, port int, ex ExchangeKey, transferID string, timeout time.Duration, conn net.Conn, connect MoveControlConnector, onEvent func(any), reconnectWithoutAuth bool) *MoveTransaction {
	nonce := make([]byte, 8)
	rand.Read(nonce)
	return &MoveTransaction{
		Host: host, Port: port, ExchangeKey: ex, TransferID: transferID,
		State: "receiving", HasReceivedAll: false, WrittenBytes: 0,
		nonce: nonce, timeout: timeout, connection: conn, connect: connect,
		onEvent: onEvent, reconnectWithoutAuth: reconnectWithoutAuth,
	}
}

func MoveTransactionFromResumeState(rs MoveResumeState, transferID string, timeout time.Duration, connect MoveControlConnector, onEvent func(any)) *MoveTransaction {
	ex := ExchangeKey{Value: append([]byte(nil), rs.ExchangeKey...), Label: rs.ExchangeKeyLabel}
	mt := &MoveTransaction{
		Host: rs.Host, Port: rs.Port, ExchangeKey: ex, TransferID: transferID,
		State: rs.State, HasReceivedAll: true, WrittenBytes: rs.WrittenBytes,
		nonce: append([]byte(nil), rs.Nonce...), timeout: timeout, connection: nil, connect: connect,
		onEvent: onEvent, reconnectWithoutAuth: rs.ReconnectWithoutAuthentication,
		isFinalizeUnknown: rs.State == "finalizing",
	}
	return mt
}

func (mt *MoveTransaction) Decrypt(packet ProtectedPacket) ([]byte, error) {
	if mt.State != "receiving" {
		return nil, NewDTCPError("This Move is no longer receiving data.")
	}
	if packet.EncryptionMode() != MoveEncryptionMode {
		return nil, NewDTCPError(fmt.Sprintf("source did not use Move encryption mode (E-EMI: 0x%x)", packet.EncryptionMode()))
	}
	if packet.ExchangeKeyLabel() != mt.ExchangeKey.Label {
		return nil, NewDTCPError("source encrypted data with a different exchange key")
	}
	return DecryptPacket(packet, mt.ExchangeKey.Value)
}

func (mt *MoveTransaction) ResumeState() (MoveResumeState, error) {
	if !mt.HasReceivedAll {
		return MoveResumeState{}, NewDTCPError("receive complete recording before obtaining resume state")
	}
	if mt.State == "completed" || mt.State == "cancelled" || mt.State == "rejected" {
		return MoveResumeState{}, NewDTCPError("completed/cancelled/rejected Moves have no resume state")
	}
	state := "finalizing"
	if mt.State == "finalized" {
		state = "finalized"
	}
	return MoveResumeState{
		Host: mt.Host, Port: mt.Port,
		ExchangeKey: append([]byte(nil), mt.ExchangeKey.Value...),
		ExchangeKeyLabel: mt.ExchangeKey.Label,
		Nonce: append([]byte(nil), mt.nonce...),
		State: state, WrittenBytes: mt.WrittenBytes,
		ReconnectWithoutAuthentication: mt.reconnectWithoutAuth,
	}, nil
}

func (mt *MoveTransaction) Finalize() error {
	if mt.State != "receiving" && mt.State != "finalizing" {
		return NewDTCPError("Move is not in a state that can be finalized")
	}
	if !mt.HasReceivedAll {
		return NewDTCPError("receive complete recording before finalizing")
	}
	baseBytes := sha1.Sum(append(append([]byte{}, mt.ExchangeKey.Value...), mt.ExchangeKey.Value...))
	base := new(big.Int).SetBytes(baseBytes[:])
	mod := new(big.Int).Exp(big.NewInt(2), big.NewInt(160), nil)
	sum := new(big.Int).Add(base, new(big.Int).SetBytes(mt.nonce))
	sum.Mod(sum, mod)
	digest := sha1.Sum(padBigIntBytes(sum, 20))
	prefix := append([]byte{byte(mt.ExchangeKey.Label)}, mt.nonce...)

	mt.State = "finalizing"
	if mt.onEvent != nil {
		mt.onEvent(map[string]any{"type": "move_finalize_requested"})
	}
	resp, err := mt.exchangeWithReconnect(MV_FINALIZE, append(append([]byte{}, prefix...), digest[:10]...), 0)
	if err != nil {
		var rej *moveRejectedError
		if errors.As(err, &rej) {
			mt.State = "rejected"
			if mt.isFinalizeUnknown {
				return &MoveCommitmentRejectedError{DTCPError: DTCPError{PyDTCPIPError{Msg: "source rejected finalize retry; may be committed"}}, MayBeCommitted: true}
			}
			return &MoveCommitmentRejectedError{DTCPError: DTCPError{PyDTCPIPError{Msg: fmt.Sprintf("source rejected Move finalize (status 0x%x)", rej.status)}}, MayBeCommitted: false}
		}
		mt.isFinalizeUnknown = true
		return err
	}
	if len(resp) < len(prefix)+10 {
		return NewDTCPError("invalid finalize response")
	}
	if !bytesEqual(resp, append(append([]byte{}, prefix...), digest[10:]...)) {
		return NewDTCPError("could not verify Move finalize response MAC")
	}
	mt.State = "finalized"
	if mt.onEvent != nil {
		mt.onEvent(map[string]any{"type": "move_finalized"})
	}
	return nil
}

func (mt *MoveTransaction) Complete() error {
	if mt.State != "finalized" {
		return NewDTCPError("receive finalize response before notifying completion")
	}
	_, err := mt.exchangeWithReconnect(MV_COMPLETE, []byte{byte(mt.ExchangeKey.Label)}, 0)
	if err != nil {
		var rej *moveRejectedError
		if errors.As(err, &rej) {
			// treat as complete
		} else {
			return err
		}
	}
	mt.State = "completed"
	if mt.onEvent != nil {
		mt.onEvent(map[string]any{"type": "move_completed"})
	}
	mt.Close()
	return nil
}

func (mt *MoveTransaction) Cancel() error {
	if mt.State != "receiving" {
		return NewDTCPError("Move cannot be cancelled after finalization starts")
	}
	if mt.onEvent != nil {
		mt.onEvent(map[string]any{"type": "move_cancel_requested"})
	}
	_, err := mt.exchange(MV_CANCEL, []byte{byte(mt.ExchangeKey.Label)}, 1, true)
	if err != nil {
		return err
	}
	mt.State = "cancelled"
	if mt.onEvent != nil {
		mt.onEvent(map[string]any{"type": "move_cancelled"})
	}
	mt.Close()
	return nil
}

func (mt *MoveTransaction) Close() {
	if mt.connection != nil {
		mt.connection.Close()
		mt.connection = nil
	}
}

func (mt *MoveTransaction) exchangeWithReconnect(command int, payload []byte, role int) ([]byte, error) {
	delays := []time.Duration{time.Second, 4 * time.Second}
	attempt := 0
	for {
		resp, err := mt.exchange(command, payload, role, false)
		if err == nil {
			return resp, nil
		}
		var rej *moveRejectedError
		if errors.As(err, &rej) {
			return nil, err
		}
		if mt.connect == nil || attempt >= len(delays) {
			return nil, err
		}
		if command == MV_FINALIZE {
			mt.isFinalizeUnknown = true
		}
		time.Sleep(delays[attempt])
		attempt++
	}
}

func (mt *MoveTransaction) exchange(command int, payload []byte, role int, allowRejected bool) ([]byte, error) {
	// timeout
	// handle connection
	if mt.connection != nil {
		// check EOF
		// best effort: try peek not available; just use
	}
	if mt.connection == nil {
		if mt.connect != nil {
			c, err := mt.connect()
			if err != nil {
				return nil, err
			}
			mt.connection = c
		} else {
			c, err := OpenAKEConnection(mt.Host, mt.Port, mt.timeout)
			if err != nil {
				return nil, err
			}
			mt.connection = c
		}
	}
	conn := mt.connection
	conn.SetDeadline(time.Now().Add(mt.timeout))
	req := NewControlFrameRequest(command, payload, 0, 0, role, 0)
	if err := req.Send(conn); err != nil {
		mt.connection = nil
		conn.Close()
		return nil, err
	}
	resp, err := ReceiveControlFrame(conn, true)
	if err != nil {
		mt.connection = nil
		conn.Close()
		return nil, err
	}
	if resp.Command() != command {
		mt.connection = nil
		conn.Close()
		return nil, NewDTCPError("source responded with different command")
	}
	if !resp.IsAccepted() && !allowRejected {
		return nil, &moveRejectedError{status: resp.Status()}
	}
	// if allowRejected false but rejected, return rejected error
	if !resp.IsAccepted() {
		return nil, &moveRejectedError{status: resp.Status()}
	}
	return append([]byte(nil), resp.Payload...), nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

