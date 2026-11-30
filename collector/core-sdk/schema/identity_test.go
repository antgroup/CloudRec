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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestCollectorIdentityPersistsAcrossWorkers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("CLOUDREC_COLLECTOR_STATE_DIR", dir)
	var workers sync.WaitGroup
	var keys [12]string
	for i := range keys {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			key, id, err := collectorIdentity("https://server/", "enrollment-a")
			if err != nil {
				t.Errorf("worker initialization: %v", err)
				return
			}
			raw, err := base64.StdEncoding.DecodeString(key)
			digest := sha256.Sum256(raw)
			if err != nil || len(raw) != 32 || hex.EncodeToString(digest[:]) != id {
				t.Error("invalid device identity")
			}
			keys[i] = key
		}(i)
	}
	workers.Wait()
	for _, key := range keys {
		if key == "" || key != keys[0] {
			t.Fatal("workers did not enroll the same device")
		}
	}
	again, _, err := collectorIdentity("https://server", "enrollment-a")
	if err != nil || again != keys[0] {
		t.Fatal("restart did not load the original key", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("expected one persisted key", err)
	}
	if runtime.GOOS != "windows" {
		entry, err := entries[0].Info()
		if err != nil || entry.Mode().Perm() != 0600 {
			t.Fatal("key is not private", err)
		}
	}
	other, _, err := collectorIdentity("https://server", "enrollment-b")
	if err != nil || other == keys[0] {
		t.Fatal("new enrollment reused an identity", err)
	}
	t.Setenv("CLOUDREC_COLLECTOR_STATE_DIR", filepath.Join(t.TempDir(), "another-instance"))
	other, _, err = collectorIdentity("https://server", "enrollment-a")
	if err != nil || other == keys[0] {
		t.Fatal("independent installation reused an identity", err)
	}
}

func TestCollectorIdentityRejectsLostOrUnsafeState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("CLOUDREC_COLLECTOR_STATE_DIR", dir)
	if _, _, err := collectorIdentity("server", "enrollment"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(err)
	}
	path := filepath.Join(dir, entries[0].Name())
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := collectorIdentity("server", "enrollment"); err == nil {
		t.Fatal("corrupt state silently replaced")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := collectorIdentity("server", "another"); err == nil {
			t.Fatal("accepted public state directory")
		}
	}
}

func TestCollectorWriteAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		http int
		body string
		ok   bool
	}{
		{200, `{"code":200}`, true}, {200, `{"code":401}`, false},
		{403, `{"code":200}`, false}, {200, `{}`, false},
	} {
		response := &http.Response{StatusCode: tc.http, Body: io.NopCloser(strings.NewReader(tc.body))}
		if (checkCollectorAcknowledgement(response) == nil) != tc.ok {
			t.Errorf("unexpected acknowledgement for HTTP %d body %s", tc.http, tc.body)
		}
	}
}
