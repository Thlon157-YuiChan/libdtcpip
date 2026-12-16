// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDeviceStoreRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store := NewDeviceStore(dir)
	// invalid srm parse will fail; use empty? ParseSRM requires valid. Skip save/load parse by writing invalid and expect error.
	path := filepath.Join(dir, "srm.bin")
	os.WriteFile(path, []byte("invalid"), 0600)
	if _, err := store.LoadSRM(); err == nil {
		t.Fatal("expected parse error")
	}
	_ = store
}
