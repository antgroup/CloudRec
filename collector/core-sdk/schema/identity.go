// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements.  See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License.  You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package schema

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// One installation shares a device identity across restarts and platform workers.
// Separate enrollment tokens or servers select separate identities.
func collectorIdentity(serverURL, enrollment string) (key, deviceID string, err error) {
	dir := os.Getenv("CLOUDREC_COLLECTOR_STATE_DIR")
	if dir == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return "", "", err
		}
		dir = filepath.Join(root, "cloudrec", "collector")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", "", err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", "", errors.New("collector state directory must be private to the collector account")
	}
	selector := sha256.Sum256([]byte(strings.TrimRight(serverURL, "/") + "\x00" + enrollment))
	path := filepath.Join(dir, hex.EncodeToString(selector[:])+".key")
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := createDeviceKey(dir, path); err != nil {
			return "", "", err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", "", errors.New("collector device key must be a private regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	if len(raw) != 32 {
		return "", "", errors.New("invalid collector device key")
	}
	fingerprint := sha256.Sum256(raw)
	return base64.StdEncoding.EncodeToString(raw), hex.EncodeToString(fingerprint[:]), nil
}

func createDeviceKey(dir, path string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".device-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(raw); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	// A concurrent platform worker may have finished enrollment first. Never overwrite its key.
	if err := os.Link(temp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("install collector device key: %w", err)
	}
	return nil
}
