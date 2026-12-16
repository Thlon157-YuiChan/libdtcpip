// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"fmt"
	"os"
	"path/filepath"
)

// FileSink saves recording data to a file.
type FileSink struct {
	Path        string
	PendingPath string
	file        *os.File
	hasCreated  bool
}

func NewFileSink(path string) *FileSink {
	return &FileSink{Path: path, PendingPath: filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".part")}
}

func (s *FileSink) Write(chunk []byte) error {
	if s.file == nil {
		if _, err := os.Stat(s.Path); err == nil {
			return fmt.Errorf("destination already exists: %s", s.Path)
		}
		f, err := os.OpenFile(s.PendingPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		s.file = f
		s.hasCreated = true
	}
	_, err := s.file.Write(chunk)
	return err
}

func (s *FileSink) Persist() error {
	if s.file == nil {
		return nil
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	s.file.Close()
	s.file = nil
	return nil
}

func (s *FileSink) Commit() error {
	s.closeFile()
	// create destination exclusively
	f, err := os.OpenFile(s.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	f.Close()
	if err := os.Rename(s.PendingPath, s.Path); err != nil {
		os.Remove(s.Path)
		return fmt.Errorf("could not move received data: %v; remains at %s", err, s.PendingPath)
	}
	return nil
}

func (s *FileSink) Discard() error {
	s.closeFile()
	if s.hasCreated {
		os.Remove(s.PendingPath)
		s.hasCreated = false
	}
	return nil
}

func (s *FileSink) closeFile() {
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

func ResumeFileSink(path string) (*FileSink, error) {
	s := NewFileSink(path)
	if _, err := os.Stat(s.PendingPath); err != nil {
		return nil, fmt.Errorf("received recording data not found: %s", s.PendingPath)
	}
	return s, nil
}
