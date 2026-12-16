// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"errors"
	"fmt"
)

// SRM represents a verified System Renewability Message.
type SRM struct {
	Data           []byte
	Version        int
	Generation     int
	RevokedRanges  [][2]int
}

// EmptySRM returns version 0 empty SRM.
func EmptySRM() SRM { return SRM{Data: []byte{}, Version: 0, Generation: 0} }

// Parse verifies and parses SRM data.
func ParseSRM(data []byte) (SRM, error) {
	if len(data) < 46 || len(data) > 1024 || data[0] > 1 || data[1] != 0 {
		return SRM{}, NewDTCPError("Invalid SRM header.")
	}
	position := 4
	generation := -1
	var revoked [][2]int
	for position < len(data) {
		generation++
		if generation > int(data[0]) || position+2 > len(data) {
			return SRM{}, NewDTCPError("Invalid SRM generation count or length.")
		}
		size := int(data[position])<<8 | int(data[position+1])
		end := position + size
		maxSize := 124
		if generation != 0 {
			maxSize = 978
		}
		if size < 42 || size > maxSize || end > len(data) {
			return SRM{}, NewDTCPError("Invalid SRM revocation list and signature length.")
		}
		sigStart := end - 40
		if err := verifyAuthoritySignature(data[:sigStart], data[sigStart:end]); err != nil {
			return SRM{}, err
		}
		position += 2
		for position < sigStart {
			header := data[position]
			position++
			entryType := header >> 5
			count := int(header & 0x1F)
			if entryType != 0 && entryType != 1 {
				return SRM{}, NewDTCPError("Unsupported revocation list format.")
			}
			width := 5
			if entryType == 1 {
				width = 7
			}
			if position+count*width > sigStart {
				return SRM{}, NewDTCPError("The revoked device ID list is truncated.")
			}
			for i := 0; i < count; i++ {
				first := intFromBytes(data[position : position+5])
				span := 0
				if entryType == 1 {
					span = int(data[position+5])<<8 | int(data[position+6])
				}
				revoked = append(revoked, [2]int{first, first + span})
				position += width
			}
		}
		position = end
	}
	return SRM{
		Data:          append([]byte(nil), data...),
		Version:       int(data[2])<<8 | int(data[3]),
		Generation:    generation,
		RevokedRanges: revoked,
	}, nil
}

func intFromBytes(b []byte) int {
	v := 0
	for _, c := range b {
		v = v<<8 | int(c)
	}
	return v
}

func (s SRM) IsNewerThan(other SRM) bool {
	if s.Version != other.Version {
		return s.Version > other.Version
	}
	return len(s.Data) > len(other.Data)
}

func (s SRM) CheckDevice(certificate []byte) error {
	id := DeviceIDOf(certificate)
	for _, r := range s.RevokedRanges {
		if id >= r[0] && id <= r[1] {
			return NewDTCPError("The device certificate is revoked by the SRM.")
		}
	}
	return nil
}

// Parse method on SRM type for convenience
func (s *SRM) Parse(data []byte) error {
	parsed, err := ParseSRM(data)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

var _ = errors.New
var _ = fmt.Sprint
