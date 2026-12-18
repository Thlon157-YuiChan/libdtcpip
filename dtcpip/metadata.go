// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// RecordingMetadata is the minimal metadata archive stored beside a recording.
type RecordingMetadata struct {
	RawXML        string         `json:"raw_xml"`
	TransferEvents []map[string]any `json:"transfer_events"`
}

// MetadataSidecar persists recording metadata beside the media file.
type MetadataSidecar struct {
	Path     string
	Metadata RecordingMetadata
}

func NewMetadataSidecar(output string, metadata RecordingMetadata) (*MetadataSidecar, error) {
	sidecar := &MetadataSidecar{
		Path:     output[:len(output)-len(filepath.Ext(output))] + ".metadata.json",
		Metadata: metadata,
	}
	xmlPath := output[:len(output)-len(filepath.Ext(output))] + ".xml"
	if _, err := os.Stat(xmlPath); err == nil {
		return nil, fmt.Errorf("recording metadata already exists beside %s", output)
	}
	if _, err := os.Stat(sidecar.Path); err == nil {
		return nil, fmt.Errorf("recording metadata already exists beside %s", output)
	}
	// write xml
	if err := os.WriteFile(xmlPath, []byte(metadata.RawXML), 0644); err != nil {
		return nil, err
	}
	// fsync
	f, _ := os.OpenFile(xmlPath, os.O_RDWR, 0644)
	if f != nil {
		f.Sync()
		f.Close()
	}
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(sidecar.Path, data, 0644); err != nil {
		return nil, err
	}
	f2, _ := os.OpenFile(sidecar.Path, os.O_RDWR, 0644)
	if f2 != nil {
		f2.Sync()
		f2.Close()
	}
	return sidecar, nil
}

func ResumeMetadataSidecar(output string) *MetadataSidecar {
	path := output[:len(output)-len(filepath.Ext(output))] + ".metadata.json"
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var m RecordingMetadata
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	return &MetadataSidecar{Path: path, Metadata: m}
}

func (m *MetadataSidecar) OnEvent(event map[string]any) {
	etype, _ := event["type"].(string)
	switch etype {
	case "media_info_received", "transfer_started", "transfer_protection_observed",
		"transfer_received", "sink_persisted", "move_finalize_requested",
		"move_finalized", "move_completed", "move_cancel_requested",
		"move_cancelled", "move_resume_required", "move_finalize_rejected":
	default:
		return
	}
	m.Metadata.TransferEvents = append(m.Metadata.TransferEvents, event)
	// atomic replace
	data, err := json.MarshalIndent(m.Metadata, "", "  ")
	if err != nil {
		return
	}
	tmp := m.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return
	}
	f, _ := os.OpenFile(tmp, os.O_RDWR, 0644)
	if f != nil {
		f.Sync()
		f.Close()
	}
	os.Rename(tmp, m.Path)
}
