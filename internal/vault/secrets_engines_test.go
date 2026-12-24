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
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplaceAccessor_SubstringCollision(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		mounts      map[string]*api.MountOutput
		expected    string
		description string
	}{
		{
			name:  "longer path with prefix collision",
			input: "__accessor__kubernetes_cluster",
			mounts: map[string]*api.MountOutput{
				"kubernetes/": {
					Accessor: "auth_kubernetes_12345",
				},
				"kubernetes_cluster/": {
					Accessor: "auth_kubernetes_cluster_67890",
				},
			},
			expected:    "auth_kubernetes_cluster_67890",
			description: "Should replace longer path first to avoid substring collision",
		},
		{
			name:  "shorter path with prefix collision",
			input: "__accessor__kubernetes",
			mounts: map[string]*api.MountOutput{
				"kubernetes/": {
					Accessor: "auth_kubernetes_12345",
				},
				"kubernetes_cluster/": {
					Accessor: "auth_kubernetes_cluster_67890",
				},
			},
			expected:    "auth_kubernetes_12345",
			description: "Should correctly replace shorter path when it's the target",
		},
		{
			name:  "no matching accessor",
			input: "__accessor__nonexistent",
			mounts: map[string]*api.MountOutput{
				"kubernetes/": {
					Accessor: "auth_kubernetes_12345",
				},
			},
			expected:    "__accessor__nonexistent",
			description: "Should return input unchanged when no match found",
		},
		{
			name:  "single mount",
			input: "__accessor__kubernetes",
			mounts: map[string]*api.MountOutput{
				"kubernetes/": {
					Accessor: "auth_kubernetes_12345",
				},
			},
			expected:    "auth_kubernetes_12345",
			description: "Should work correctly with single mount",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := replaceAccessor(tt.input, tt.mounts)
			assert.Equal(t, tt.expected, result, tt.description)
		})
	}
}

// The __accessor__ placeholder must be replaced in the SAN fields of a PKI
// role as well, not only in allowed_domains.
func TestAddManagedSecretsEnginesReplacesAccessorInSans(t *testing.T) {
	var mu sync.Mutex
	writes := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/mounts":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{ //nolint:errcheck
				"pki/": map[string]any{"type": "pki"},
			}})
		case r.Method == http.MethodPut || r.Method == http.MethodPost:
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			mu.Lock()
			writes[r.URL.Path] = body
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	cl, err := api.NewClient(cfg)
	require.NoError(t, err)

	vi, err := New(context.Background(), rootTokenStore{}, cl, Config{StoreRootToken: true})
	require.NoError(t, err)
	v := vi.(*vault)

	mounts := map[string]*api.MountOutput{
		"jwt/": {Accessor: "auth_jwt_123"},
	}
	engines := initSecretsEnginesConfig([]secretEngine{{
		Path: "pki",
		Type: "pki",
		Configuration: map[string]any{
			"roles": []any{map[string]any{
				"name":               "svid",
				"allowed_domains":    []any{"{{identity.entity.aliases.__accessor__jwt.metadata.ns}}.example.com"},
				"allowed_uri_sans":   []any{"spiffe://example.org/ns/{{identity.entity.aliases.__accessor__jwt.metadata.ns}}"},
				"allowed_other_sans": []any{"1.2.3.4;UTF8:{{identity.entity.aliases.__accessor__jwt.metadata.ns}}"},
				"max_ttl":            "1h",
			}},
		},
	}})

	require.NoError(t, v.addManagedSecretsEngines(context.Background(), engines, mounts))

	mu.Lock()
	defer mu.Unlock()
	role := writes["/v1/pki/roles/svid"]
	require.NotNil(t, role)
	assert.Equal(t, []any{"{{identity.entity.aliases.auth_jwt_123.metadata.ns}}.example.com"}, role["allowed_domains"])
	assert.Equal(t, []any{"spiffe://example.org/ns/{{identity.entity.aliases.auth_jwt_123.metadata.ns}}"}, role["allowed_uri_sans"])
	assert.Equal(t, []any{"1.2.3.4;UTF8:{{identity.entity.aliases.auth_jwt_123.metadata.ns}}"}, role["allowed_other_sans"])
	assert.Equal(t, "1h", role["max_ttl"])
}

// rolePurgeServer is a fake Vault server for the role purge tests. It serves
// the given mounts (path to type) and LIST responses, fails the requests
// listed in failures ("METHOD /path") with a 500 and records the paths it
// received a DELETE or a LIST for.
type rolePurgeServer struct {
	mounts   map[string]string
	lists    map[string][]string
	failures map[string]bool

	mu          sync.Mutex
	deletes     []string
	listedPaths []string
}

func (s *rolePurgeServer) deleted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.deletes)
}

func (s *rolePurgeServer) listed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.listedPaths)
}

func (s *rolePurgeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The client sends a LIST as a GET with list=true
	method := r.Method
	if method == http.MethodGet && r.URL.Query().Get("list") == "true" {
		method = "LIST"
	}
	if s.failures[method+" "+r.URL.Path] {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	switch {
	case method == http.MethodGet && r.URL.Path == "/v1/sys/mounts":
		mounts := map[string]any{}
		for path, mountType := range s.mounts {
			mounts[path+"/"] = map[string]any{"type": mountType}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": mounts}) //nolint:errcheck
	case method == http.MethodGet && r.URL.Path == "/v1/sys/auth":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}}) //nolint:errcheck
	case method == http.MethodDelete:
		s.mu.Lock()
		s.deletes = append(s.deletes, r.URL.Path)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case method == "LIST":
		s.mu.Lock()
		s.listedPaths = append(s.listedPaths, r.URL.Path)
		s.mu.Unlock()
		keys, ok := s.lists[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}}) //nolint:errcheck
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// newRolePurgeTestVault returns a vault backed by the given fake Vault server.
func newRolePurgeTestVault(t *testing.T, server *rolePurgeServer) *vault {
	t.Helper()

	srv := httptest.NewServer(server)
	t.Cleanup(srv.Close)

	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 0
	cl, err := api.NewClient(cfg)
	require.NoError(t, err)

	vi, err := New(context.Background(), rootTokenStore{}, cl, Config{StoreRootToken: true})
	require.NoError(t, err)

	return vi.(*vault)
}

// loadRolePurgeConfigs loads the given config files in order into v.
func loadRolePurgeConfigs(t *testing.T, v *vault, configs ...string) {
	t.Helper()

	for i, config := range configs {
		require.NoError(t, v.LoadConfig(fmt.Sprintf("config-%d.yml", i), parseTestConfig(t, config)))
	}
	v.managed = v.managedConfig()
}

const rolePurgeConfig = `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws
    type: aws
    configuration:
      config/root:
        - access_key: key
          secret_key: secret
      roles:
        - name: role-1
          credential_type: assumed_role
  - path: db
    type: database
    configuration:
      static-roles:
        - name: app
          db_name: postgres
  - path: transit
    type: transit
    configuration:
      keys:
        - name: managed
`

var rolePurgeMounts = map[string]string{
	"aws":     "aws",
	"db":      "database",
	"transit": "transit",
	"secret":  "kv",
	"plugin":  "my-custom-plugin",
}

func TestRemoveUnmanagedSecretsEngineRoles(t *testing.T) {
	lists := map[string][]string{
		"/v1/aws/roles":       {"role-1", "role-2"},
		"/v1/db/static-roles": {"app", "old-app"},
		"/v1/db/roles":        {"manual"},
		"/v1/transit/keys":    {"managed", "other"},
	}

	tests := map[string]struct {
		config  string
		deletes []string
	}{
		"role purge switched on": {
			config: rolePurgeConfig,
			// db/roles and transit/keys aren't declared or purgeable, so they stay
			deletes: []string{"/v1/aws/roles/role-2", "/v1/db/static-roles/old-app"},
		},
		"role purge not switched on": {
			config: strings.Replace(rolePurgeConfig, "  secrets-engine-roles: true\n", "", 1),
		},
		"secrets excluded": {
			config: strings.Replace(rolePurgeConfig, "enabled: true", "enabled: true\n  exclude:\n    secrets: true", 1),
		},
		"roles excluded": {
			config: strings.Replace(rolePurgeConfig, "enabled: true", "enabled: true\n  exclude:\n    secrets-engine-roles: true", 1),
		},
		"purge disabled": {
			config: strings.Replace(rolePurgeConfig, "enabled: true", "enabled: false", 1),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			server := &rolePurgeServer{mounts: rolePurgeMounts, lists: lists}
			v := newRolePurgeTestVault(t, server)
			loadRolePurgeConfigs(t, v, test.config)

			require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
			assert.ElementsMatch(t, test.deletes, server.deleted())
		})
	}
}

// The role purge switch and its exclude key can live in different files.
func TestRemoveUnmanagedSecretsEngineRolesExcludedInOtherFile(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/aws/roles": {"role-1", "role-2"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, rolePurgeConfig, `
purgeUnmanagedConfig:
  exclude:
    secrets-engine-roles: true
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Empty(t, server.deleted())
}

// Roles declared by another loaded config file must survive the purge.
func TestRemoveUnmanagedSecretsEngineRolesKeepsRolesOfOtherFiles(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/aws/roles": {"role-1", "role-2", "role-3"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws/
    type: aws
    configuration:
      roles:
        - name: role-1
`, `
secrets:
  - path: aws
    type: aws
    configuration:
      roles:
        - name: role-2
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Equal(t, []string{"/v1/aws/roles/role-3"}, server.deleted())
}

// An empty roles list declares no roles, so the whole collection is purged.
func TestRemoveUnmanagedSecretsEngineRolesEmptyListPurgesAll(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/aws/roles": {"role-1", "role-2"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws
    type: aws
    configuration:
      roles: []
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.ElementsMatch(t, []string{"/v1/aws/roles/role-1", "/v1/aws/roles/role-2"}, server.deleted())
}

// KV and unknown plugin mounts can hold ordinary data under roles/, so the
// purge must never touch them.
func TestRemoveUnmanagedSecretsEngineRolesSkipsUnknownEngineTypes(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/secret/roles": {"declared", "user-data"},
		"/v1/plugin/roles": {"declared", "other"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: secret
    type: kv
    options:
      version: 1
    configuration:
      roles:
        - name: declared
          value: foo
  - path: plugin
    type: my-custom-plugin
    configuration:
      roles:
        - name: declared
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Empty(t, server.deleted())
}

// A config entry whose type differs from the real mount (here a database
// entry colliding with a KV v1 mount) must not list or delete anything there.
func TestRemoveUnmanagedSecretsEngineRolesChecksRealMountType(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/secret/roles": {"declared", "user-data"},
		"/v1/aws/roles":    {"role-1", "role-2"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: secret
    type: database
    configuration:
      roles:
        - name: declared
  - path: aws
    type: aws
    configuration:
      roles:
        - name: role-1
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Equal(t, []string{"/v1/aws/roles/role-2"}, server.deleted())
	assert.NotContains(t, server.listed(), "/v1/secret/roles")
}

// List and Delete failures must be returned, not swallowed.
func TestRemoveUnmanagedSecretsEngineRolesErrors(t *testing.T) {
	config := `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws
    type: aws
    configuration:
      roles:
        - name: role-1
`
	tests := map[string]struct {
		failure string
		err     string
	}{
		"list mounts": {failure: "GET /v1/sys/mounts", err: "error reading mounts"},
		"list roles":  {failure: "LIST /v1/aws/roles", err: "error listing aws/roles"},
		"delete role": {failure: "DELETE /v1/aws/roles/role-2", err: "error removing aws/roles/role-2"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			server := &rolePurgeServer{
				mounts:   rolePurgeMounts,
				lists:    map[string][]string{"/v1/aws/roles": {"role-1", "role-2"}},
				failures: map[string]bool{test.failure: true},
			}
			v := newRolePurgeTestVault(t, server)
			loadRolePurgeConfigs(t, v, config)

			err := v.removeUnmanagedSecretsEngineRoles()
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.err)
		})
	}
}

// configureSecretsEngines must run the role purge after configuring engines.
func TestConfigureSecretsEnginesPurgesRoles(t *testing.T) {
	config := `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws
    type: aws
    configuration:
      roles:
        - name: role-1
          credential_type: iam_user
`
	server := &rolePurgeServer{
		mounts: map[string]string{"aws": "aws"},
		lists:  map[string][]string{"/v1/aws/roles": {"role-1", "role-2"}},
	}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, config)
	v.externalConfig = v.managed

	require.NoError(t, v.configureSecretsEngines(context.Background()))
	assert.Equal(t, []string{"/v1/aws/roles/role-2"}, server.deleted())

	t.Run("list error", func(t *testing.T) {
		server := &rolePurgeServer{
			mounts:   map[string]string{"aws": "aws"},
			lists:    map[string][]string{"/v1/aws/roles": {"role-1", "role-2"}},
			failures: map[string]bool{"LIST /v1/aws/roles": true},
		}
		v := newRolePurgeTestVault(t, server)
		loadRolePurgeConfigs(t, v, config)
		v.externalConfig = v.managed

		err := v.configureSecretsEngines(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "error removing unmanaged secrets engine roles")
		assert.Empty(t, server.deleted())
	})
}

// A malformed role collection in any loaded file must fail the purge before
// anything gets deleted, instead of counting as an empty managed set.
func TestRemoveUnmanagedSecretsEngineRolesRejectsMalformedRoles(t *testing.T) {
	tests := map[string]string{
		"not a list": `
      roles: role-2
`,
		"entry not a map": `
      roles:
        - role-2
`,
		"missing name": `
      roles:
        - credential_type: iam_user
`,
		"empty name": `
      roles:
        - name: ""
`,
	}

	for name, roles := range tests {
		t.Run(name, func(t *testing.T) {
			server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
				"/v1/aws/roles": {"role-1", "role-2"},
				"/v1/db/roles":  {"app", "old-app"},
			}}
			v := newRolePurgeTestVault(t, server)
			loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: db
    type: database
    configuration:
      roles:
        - name: app
`, `
secrets:
  - path: aws
    type: aws
    configuration:`+roles)

			require.Error(t, v.removeUnmanagedSecretsEngineRoles())
			assert.Empty(t, server.deleted())
		})
	}
}

// The allowlist follows the real mount type, and a path is skipped if any
// config entry for it has another type, whichever order the entries come in.
func TestRemoveUnmanagedSecretsEngineRolesMixedEntryTypes(t *testing.T) {
	database := `
  - path: secret
    type: database
    configuration:
      roles:
        - name: declared
`
	kv := `
  - path: secret
    type: kv
    options:
      version: 1
`
	base := `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:`

	tests := map[string]string{
		"database entry first": base + database + kv,
		"kv entry first":       base + kv + database,
	}

	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
				"/v1/secret/roles": {"declared", "user-data"},
			}}
			v := newRolePurgeTestVault(t, server)
			loadRolePurgeConfigs(t, v, config)

			require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
			assert.Empty(t, server.deleted())
			assert.NotContains(t, server.listed(), "/v1/secret/roles")
		})
	}
}

// Roles declared in an entry without a type must not be deleted because
// another entry for the same path has one, so the path is skipped.
func TestRemoveUnmanagedSecretsEngineRolesEntryWithoutType(t *testing.T) {
	server := &rolePurgeServer{mounts: rolePurgeMounts, lists: map[string][]string{
		"/v1/aws/roles": {"role-1", "role-2"},
	}}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: aws
    configuration:
      roles:
        - name: role-2
  - path: aws
    type: aws
    configuration:
      roles:
        - name: role-1
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Empty(t, server.deleted())
}

// Azure and Kubernetes store role names in lower case, so a declared MyApp
// comes back as myapp and must not be deleted.
func TestRemoveUnmanagedSecretsEngineRolesIgnoresCase(t *testing.T) {
	server := &rolePurgeServer{
		mounts: map[string]string{"kubernetes": "kubernetes"},
		lists:  map[string][]string{"/v1/kubernetes/roles": {"myapp", "other"}},
	}
	v := newRolePurgeTestVault(t, server)
	loadRolePurgeConfigs(t, v, `
purgeUnmanagedConfig:
  enabled: true
  secrets-engine-roles: true
secrets:
  - path: kubernetes
    type: kubernetes
    configuration:
      roles:
        - name: MyApp
`)

	require.NoError(t, v.removeUnmanagedSecretsEngineRoles())
	assert.Equal(t, []string{"/v1/kubernetes/roles/other"}, server.deleted())
}
