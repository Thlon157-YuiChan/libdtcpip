// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import "errors"

// Base error types. They wrap underlying causes via %w where applicable.
var (
	ErrDTCPIP = errors.New("libdtcpip: base error")
)

// PyDTCPIPError is the base for all library errors.
type PyDTCPIPError struct{ Msg string }

func (e *PyDTCPIPError) Error() string { return e.Msg }

// DLNAError represents DLNA/HTTP processing failures.
type DLNAError struct {
	PyDTCPIPError
	HTTPStatus       int
	UPnPErrorCode    int
	DiagnosticHeaders map[string]string
}

// DTCPError represents DTCP-IP authentication/packet/Move failures.
type DTCPError struct{ PyDTCPIPError }

// MoveInitiationRejectedError: source rejected Move initiation.
type MoveInitiationRejectedError struct{ DTCPError }

// MoveCommitmentRejectedError: source rejected finalize.
type MoveCommitmentRejectedError struct {
	DTCPError
	MayBeCommitted bool
}

// Helper constructors
func NewPyDTCPIPError(msg string) *PyDTCPIPError { return &PyDTCPIPError{Msg: msg} }
func NewDTCPError(msg string) *DTCPError         { return &DTCPError{PyDTCPIPError{Msg: msg}} }
func NewDLNAError(msg string) *DLNAError        { return &DLNAError{PyDTCPIPError: PyDTCPIPError{Msg: msg}} }

// Is helpers
func IsDTCPError(err error) bool {
	var e *DTCPError
	return errors.As(err, &e)
}
