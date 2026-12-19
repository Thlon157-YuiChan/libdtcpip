// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import "fmt"

// TimeRange for media requests.
type TimeRange struct {
	StartMs int
	EndMs   *int
}

func (t TimeRange) ToHeader() string {
	startSec, startFrac := t.StartMs/1000, t.StartMs%1000
	start := fmt.Sprintf("npt=%d.%03d-", startSec, startFrac)
	if t.EndMs == nil {
		return start
	}
	endSec, endFrac := *t.EndMs/1000, *t.EndMs%1000
	return fmt.Sprintf("%s%d.%03d", start, endSec, endFrac)
}

// MediaInfo from HTTP response.
type MediaInfo struct {
	URL             string
	Host            string
	Port            int
	ContentType     string
	ContentFormat   *string
	ContentFeatures *string
	ContentLength   *int
	TimeRange       *string
	Headers         map[string]string
}

// MoveResumeState for resuming Move.
type MoveResumeState struct {
	Host                          string
	Port                          int
	ExchangeKey                   []byte
	ExchangeKeyLabel               int
	Nonce                         []byte
	State                         string // finalizing/finalized
	WrittenBytes                  int
	ReconnectWithoutAuthentication bool
}

// Resource minimal for client.
type Resource struct {
	URL           string
	CleartextSize *int
	DTCPHost      string
	DTCP1Port     string
	ContentFormat string
	IsDTCP        bool
}

func (r Resource) URLValue() string { return r.URL }

// Sink interface.
type Sink interface {
	Write(chunk []byte) error
	Persist() error
	Commit() error
	Discard() error
}


// Recording minimal for receiver.
type Recording struct {
	ID          string
	Title       string
	Resources   []Resource
	SourceXML   string
}
