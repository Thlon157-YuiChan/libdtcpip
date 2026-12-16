// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DeviceStore manages credentials and SRM files.
type DeviceStore struct {
	DataDir string
}

func NewDeviceStore(dataDir string) *DeviceStore {
	if dataDir == "" {
		home, _ := os.UserHomeDir()
		dataDir = filepath.Join(home, ".local", "share", "pydtcpip")
	}
	return &DeviceStore{DataDir: dataDir}
}

func (s *DeviceStore) CredentialsPath() string {
	return filepath.Join(s.DataDir, "credentials.env")
}

func (s *DeviceStore) SRMPath() string {
	return filepath.Join(s.DataDir, "srm.bin")
}

// LoadCredentials reads credentials.env (dotenv) or env vars.
func (s *DeviceStore) LoadCredentials(path string) (DeviceCredentials, error) {
	if path == "" {
		path = s.CredentialsPath()
	}
	if _, err := os.Stat(path); err != nil && path != s.CredentialsPath() {
		return DeviceCredentials{}, fmt.Errorf("credentials file not found: %s", path)
	}
	data, _ := os.ReadFile(path)
	certHex, keyHex := "", ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), "\"'")
		if env := os.Getenv("PYDTCPIP_" + strings.ToUpper(k)); env != "" {
			v = env
		}
		switch strings.ToUpper(k) {
		case "CERTIFICATE", "PYDTCPIP_CERTIFICATE":
			certHex = v
		case "PRIVATE_KEY", "PYDTCPIP_PRIVATE_KEY":
			keyHex = v
		}
	}
	// env overrides
	if v := os.Getenv("PYDTCPIP_CERTIFICATE"); v != "" {
		certHex = v
	}
	if v := os.Getenv("PYDTCPIP_PRIVATE_KEY"); v != "" {
		keyHex = v
	}
	if certHex == "" || keyHex == "" {
		return DeviceCredentials{}, fmt.Errorf("place credentials in %s or set PYDTCPIP_CERTIFICATE/PRIVATE_KEY", path)
	}
	cert, err := hexDecode(certHex)
	if err != nil {
		return DeviceCredentials{}, err
	}
	key, err := hexDecode(keyHex)
	if err != nil {
		return DeviceCredentials{}, err
	}
	creds := DeviceCredentials{Certificate: cert, PrivateKey: key}
	if err := creds.Validate(); err != nil {
		return DeviceCredentials{}, err
	}
	return creds, nil
}

func (s *DeviceStore) LoadSRM() (*SRM, error) {
	data, err := os.ReadFile(s.SRMPath())
	if err != nil {
		return nil, nil
	}
	srm, err := ParseSRM(data)
	if err != nil {
		return nil, err
	}
	return &srm, nil
}

func (s *DeviceStore) SaveSRM(srm SRM) error {
	if err := os.MkdirAll(s.DataDir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.DataDir, "srm-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(srm.Data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	tmp.Close()
	os.Chmod(tmpName, 0600)
	return os.Rename(tmpName, s.SRMPath())
}
