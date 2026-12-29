// Copyright © 2026 Bank-Vaults Maintainers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package vault

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVaultKVMaxVersions(t *testing.T) {
	engines := []secretEngine{
		{Path: "staging/kv", Type: "kv", MaxVersions: new(10)},
		{Path: "staging/kv/team", Type: "kv", MaxVersions: new(5)},
		{Path: "secret", Type: "kv", MaxVersions: new(15)},
		{Path: "prod/kv", Type: "kv"},
		{Path: "other", Type: "database"},
	}

	tests := []struct {
		name     string
		path     string
		expected *int
	}{
		{
			name:     "returns max_versions from matching engine",
			path:     "staging/kv/data/app1",
			expected: new(10),
		},
		{
			name:     "returns nil when engine has no max_versions",
			path:     "prod/kv/data/app1",
			expected: nil,
		},
		{
			name:     "returns nil for non-kv engine",
			path:     "other/data/app1",
			expected: nil,
		},
		{
			name:     "returns nil for unmatched path",
			path:     "unknown/data/app1",
			expected: nil,
		},
		{
			name:     "prefix collision: secret should not match secret2",
			path:     "secret2/data/app1",
			expected: nil,
		},
		{
			name:     "more specific path matches: staging/kv/team over staging/kv",
			path:     "staging/kv/team/data/app1",
			expected: new(5),
		},
		{
			name:     "exact prefix match with trailing slash",
			path:     "secret/data/app1",
			expected: new(15),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := vaultKVMaxVersions(tt.path, engines)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestVaultKVVersion(t *testing.T) {
	engines := []secretEngine{
		{Path: "staging/kv", Type: "kv", Options: map[string]string{"version": "2"}},
		{Path: "staging/kv/team", Type: "kv", Options: map[string]string{"version": "2"}},
		{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}},
		{Path: "legacy/kv", Type: "kv", Options: map[string]string{"version": "1"}},
		{Path: "other", Type: "database"},
	}

	tests := []struct {
		name     string
		path     string
		expected string
	}{
		{
			name:     "returns version 2",
			path:     "staging/kv/data/app1",
			expected: "2",
		},
		{
			name:     "returns version 1",
			path:     "legacy/kv/data/app1",
			expected: "1",
		},
		{
			name:     "returns empty for non-kv",
			path:     "other/data/app1",
			expected: "",
		},
		{
			name:     "returns empty for unknown path",
			path:     "unknown/data/app1",
			expected: "",
		},
		{
			name:     "prefix collision: secret should not match secret2",
			path:     "secret2/data/app1",
			expected: "",
		},
		{
			name:     "more specific path matches: staging/kv/team over staging/kv",
			path:     "staging/kv/team/data/app1",
			expected: "2",
		},
		{
			name:     "exact prefix match with trailing slash",
			path:     "secret/data/app1",
			expected: "2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := vaultKVVersion(tt.path, engines)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// writeRecord captures a write call to the fake Vault server.
type writeRecord struct {
	Path string
	Data map[string]any
}

// newFakeVaultServer returns an httptest.Server that records writes and a slice to inspect them.
func newFakeVaultServer(t *testing.T) (*httptest.Server, *[]writeRecord, *sync.Mutex) {
	t.Helper()
	var writes []writeRecord
	var mu sync.Mutex

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			writes = append(writes, writeRecord{
				Path: r.URL.Path[len("/v1/"):], // strip /v1/ prefix
				Data: body,
			})
			mu.Unlock()
		}
		// Return a valid empty Vault response
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{}) //nolint:errcheck
	})

	srv := httptest.NewServer(mux)
	return srv, &writes, &mu
}

func newTestVault(t *testing.T, serverURL string, secrets []secretEngine) *vault {
	t.Helper()
	cfg := api.DefaultConfig()
	cfg.Address = serverURL
	cl, err := api.NewClient(cfg)
	require.NoError(t, err)

	return &vault{
		cl: cl,
		externalConfig: &externalConfig{
			Secrets: secrets,
		},
		managed: &externalConfig{},
	}
}

func TestHandleKVSecret_MaxVersionsOverride(t *testing.T) {
	engines := []secretEngine{
		{
			Path:        "staging/kv",
			Type:        "kv",
			Options:     map[string]string{"version": "2"},
			MaxVersions: new(10),
		},
	}

	tests := []struct {
		name                 string
		startupSecret        startupSecret
		expectMetadataWrite  bool
		expectedMetadataPath string
		expectedDataPath     string
		expectedMaxVersions  float64 // JSON numbers decode as float64
	}{
		{
			name: "startup secret overrides engine max_versions",
			startupSecret: startupSecret{
				Type:        "kv",
				Path:        "staging/kv/data/app1",
				MaxVersions: new(20),
				Data: struct {
					Data         map[string]any   `mapstructure:"data"`
					Options      map[string]any   `mapstructure:"options,omitempty"`
					SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
				}{
					Data: map[string]any{"key": "value1"},
				},
			},
			expectMetadataWrite:  true,
			expectedMetadataPath: "staging/kv/metadata/app1",
			expectedDataPath:     "staging/kv/data/app1",
			expectedMaxVersions:  20,
		},
		{
			name: "uses engine default when startup has no max_versions",
			startupSecret: startupSecret{
				Type: "kv",
				Path: "staging/kv/data/app2",
				Data: struct {
					Data         map[string]any   `mapstructure:"data"`
					Options      map[string]any   `mapstructure:"options,omitempty"`
					SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
				}{
					Data: map[string]any{"key": "value2"},
				},
			},
			expectMetadataWrite:  true,
			expectedMetadataPath: "staging/kv/metadata/app2",
			expectedDataPath:     "staging/kv/data/app2",
			expectedMaxVersions:  10,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, writes, mu := newFakeVaultServer(t)
			defer srv.Close()

			v := newTestVault(t, srv.URL, engines)

			err := v.handleKVSecret(context.Background(), tt.startupSecret)
			require.NoError(t, err)

			mu.Lock()
			defer mu.Unlock()

			if tt.expectMetadataWrite {
				// Expect 2 writes: metadata first, then data
				require.Len(t, *writes, 2, "expected a metadata write and a data write")

				metadataWrite := (*writes)[0]
				assert.Equal(t, tt.expectedMetadataPath, metadataWrite.Path)
				assert.Equal(t, tt.expectedMaxVersions, metadataWrite.Data["max_versions"])

				dataWrite := (*writes)[1]
				assert.Equal(t, tt.expectedDataPath, dataWrite.Path)
			}
		})
	}
}

func TestHandleKVSecret_NoMaxVersions(t *testing.T) {
	engines := []secretEngine{
		{
			Path:    "staging/kv",
			Type:    "kv",
			Options: map[string]string{"version": "2"},
			// No MaxVersions set on engine
		},
	}

	secret := startupSecret{
		Type: "kv",
		Path: "staging/kv/data/app1",
		// No MaxVersions set on startup secret
		Data: struct {
			Data         map[string]any   `mapstructure:"data"`
			Options      map[string]any   `mapstructure:"options,omitempty"`
			SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
		}{
			Data: map[string]any{"key": "value"},
		},
	}

	srv, writes, mu := newFakeVaultServer(t)
	defer srv.Close()

	v := newTestVault(t, srv.URL, engines)

	err := v.handleKVSecret(context.Background(), secret)
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()

	// Only 1 write for the secret data, no metadata write
	assert.Len(t, *writes, 1, "expected only a data write, no metadata write")
}

// A startup secret can target a secrets engine declared in another config file.
func TestHandleKVSecret_EngineDeclaredInAnotherFile(t *testing.T) {
	secret := startupSecret{
		Type: "kv",
		Path: "staging/kv/data/app1",
		Data: struct {
			Data         map[string]any   `mapstructure:"data"`
			Options      map[string]any   `mapstructure:"options,omitempty"`
			SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
		}{
			Data: map[string]any{"key": "value"},
		},
	}

	srv, writes, mu := newFakeVaultServer(t)
	defer srv.Close()

	v := newTestVault(t, srv.URL, nil)
	v.managed.Secrets = []secretEngine{
		{
			Path:        "staging/kv",
			Type:        "kv",
			Options:     map[string]string{"version": "2"},
			MaxVersions: new(10),
		},
	}

	require.NoError(t, v.handleKVSecret(context.Background(), secret))

	mu.Lock()
	defer mu.Unlock()

	require.Len(t, *writes, 2, "expected a metadata write and a data write")
	assert.Equal(t, "staging/kv/metadata/app1", (*writes)[0].Path)
	assert.Equal(t, float64(10), (*writes)[0].Data["max_versions"])
}

func TestHandleKVSecret_KVv1RejectsMaxVersions(t *testing.T) {
	engines := []secretEngine{
		{
			Path:    "legacy/kv",
			Type:    "kv",
			Options: map[string]string{"version": "1"},
		},
	}

	secret := startupSecret{
		Type:        "kv",
		Path:        "legacy/kv/app1",
		MaxVersions: new(5),
		Data: struct {
			Data         map[string]any   `mapstructure:"data"`
			Options      map[string]any   `mapstructure:"options,omitempty"`
			SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
		}{
			Data: map[string]any{"key": "value"},
		},
	}

	srv, _, _ := newFakeVaultServer(t)
	defer srv.Close()

	v := newTestVault(t, srv.URL, engines)

	err := v.handleKVSecret(context.Background(), secret)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "max_versions is only supported for KV v2")
}

func TestHandleKVSecret_MissingDataSegmentRejectsMaxVersions(t *testing.T) {
	engines := []secretEngine{
		{
			Path:    "staging/kv",
			Type:    "kv",
			Options: map[string]string{"version": "2"},
		},
	}

	secret := startupSecret{
		Type:        "kv",
		Path:        "staging/kv/app1", // missing /data/ segment
		MaxVersions: new(5),
		Data: struct {
			Data         map[string]any   `mapstructure:"data"`
			Options      map[string]any   `mapstructure:"options,omitempty"`
			SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
		}{
			Data: map[string]any{"key": "value"},
		},
	}

	srv, _, _ := newFakeVaultServer(t)
	defer srv.Close()

	v := newTestVault(t, srv.URL, engines)

	err := v.handleKVSecret(context.Background(), secret)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot derive metadata path")
}

// The keys of a Kubernetes secret are the keys of a KV v1 secret, and are
// wrapped in "data" for KV v2.
func TestHandleKVSecret_SecretKeyRef(t *testing.T) {
	k8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		responses := map[string]string{
			"/api":    `{"kind": "APIVersions", "versions": ["v1"]}`,
			"/apis":   `{"kind": "APIGroupList", "apiVersion": "v1", "groups": []}`,
			"/api/v1": `{"kind": "APIResourceList", "groupVersion": "v1", "resources": [{"name": "secrets", "namespaced": true, "kind": "Secret", "verbs": ["get"]}]}`,
			"/api/v1/namespaces/default/secrets/creds": `{"kind": "Secret", "apiVersion": "v1", "metadata": {"name": "creds"}, "data": {"password": "aHVudGVyMg=="}}`,
		}
		w.Header().Set("Content-Type", "application/json")
		if _, ok := responses[r.URL.Path]; !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		w.Write([]byte(responses[r.URL.Path])) //nolint:errcheck
	}))
	defer k8s.Close()

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfig, []byte(`{"clusters": [{"name": "test", "cluster": {"server": "`+k8s.URL+`"}}], "contexts": [{"name": "test", "context": {"cluster": "test"}}], "current-context": "test"}`), 0o600))
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Setenv("NAMESPACE", "default")

	engines := []secretEngine{
		{Path: "legacy", Type: "kv", Options: map[string]string{"version": "1"}},
		{Path: "secret", Type: "kv", Options: map[string]string{"version": "2"}},
	}

	tests := map[string]map[string]any{
		"legacy/app":      {"password": "hunter2"},
		"secret/data/app": {"data": map[string]any{"password": "hunter2"}},
	}

	for path, expected := range tests {
		t.Run(path, func(t *testing.T) {
			srv, writes, mu := newFakeVaultServer(t)
			defer srv.Close()

			secret := startupSecret{Type: "kv", Path: path}
			secret.Data.SecretKeyRef = []map[string]any{{"name": "creds", "key": "password"}}
			require.NoError(t, newTestVault(t, srv.URL, engines).handleKVSecret(context.Background(), secret))

			mu.Lock()
			defer mu.Unlock()

			require.Len(t, *writes, 1)
			assert.Equal(t, expected, (*writes)[0].Data)
		})
	}
}
