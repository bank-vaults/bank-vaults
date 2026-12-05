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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestVaultClient(t *testing.T, handler http.HandlerFunc) *vault {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 0
	cl, err := api.NewClient(cfg)
	require.NoError(t, err)
	return &vault{cl: cl}
}

func TestGetUnmanagedAuditsPropagatesListError(t *testing.T) {
	v := newTestVaultClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"errors":["vault sealed"]}`))
	})

	unmanaged, err := v.getUnmanagedAudits([]audit{{Type: "file", Path: "file"}})
	require.Error(t, err)
	assert.Nil(t, unmanaged)
	assert.Contains(t, err.Error(), "unable to list existing audits")
}

func TestAddManagedAuditsPropagatesListError(t *testing.T) {
	v := newTestVaultClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"errors":["vault sealed"]}`))
	})

	err := v.addManagedAudits([]audit{{Type: "file", Path: "file"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to list existing audits")
}

func TestGetUnmanagedAuditsExcludesManaged(t *testing.T) {
	v := newTestVaultClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"file/":{"type":"file"},"syslog/":{"type":"syslog"}}}`))
	})

	unmanaged, err := v.getUnmanagedAudits([]audit{{Type: "file", Path: "file"}})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{"syslog": true}, unmanaged)
}
