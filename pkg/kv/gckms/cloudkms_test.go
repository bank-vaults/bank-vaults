// Copyright © 2026 Banzai Cloud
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

package gckms

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cloudkms "google.golang.org/api/cloudkms/v1"
	"google.golang.org/api/option"

	"github.com/bank-vaults/bank-vaults/pkg/kv"
)

type memStore map[string][]byte

func (m memStore) Get(_ context.Context, key string) ([]byte, error) {
	v, ok := m[key]
	if !ok {
		return nil, kv.NewNotFoundError("key not found: %s", key)
	}
	return v, nil
}

func (m memStore) Set(_ context.Context, key string, val []byte) error {
	m[key] = val
	return nil
}

// fakeKMS encrypts by prefixing the plaintext with the key version, like
// Cloud KMS binds a ciphertext to the version that made it.
type fakeKMS struct {
	primary     string
	disabled    map[string]bool
	encrypts    int
	failEncrypt bool
	// staleVersion, if set, is used by encrypt instead of the primary, like
	// right after a rotation while the change is still propagating.
	staleVersion string
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch {
	case strings.HasSuffix(r.URL.Path, ":encrypt"):
		f.encrypts++
		if f.failEncrypt {
			http.Error(w, `{"error":{"code":403,"message":"permission denied on cryptoKeys.encrypt"}}`, http.StatusForbidden)
			return
		}
		plain, _ := base64.StdEncoding.DecodeString(req.Plaintext)
		version := f.primary
		if f.staleVersion != "" {
			version = f.staleVersion
		}
		ct := base64.StdEncoding.EncodeToString([]byte(version + ":" + string(plain)))
		_ = json.NewEncoder(w).Encode(cloudkms.EncryptResponse{Ciphertext: ct})
	case strings.HasSuffix(r.URL.Path, ":decrypt"):
		ct, _ := base64.StdEncoding.DecodeString(req.Ciphertext)
		version, plain, _ := strings.Cut(string(ct), ":")
		if f.disabled[version] {
			http.Error(w, fmt.Sprintf(`{"error":{"code":400,"message":"cryptoKeyVersions/%s is not enabled"}}`, version), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(cloudkms.DecryptResponse{
			Plaintext:   base64.StdEncoding.EncodeToString([]byte(plain)),
			UsedPrimary: version == f.primary,
		})
	default:
		http.NotFound(w, r)
	}
}

func newTestKms(t *testing.T, fake *fakeKMS, store kv.Service) *googleKms {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	svc, err := cloudkms.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return &googleKms{svc: svc, store: store, keyPath: "projects/p/locations/global/keyRings/r/cryptoKeys/k"}
}

func TestGetReencryptsAfterKeyRotation(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{primary: "1", disabled: map[string]bool{}}
	store := memStore{}
	g := newTestKms(t, fake, store)

	if err := g.Set(ctx, "vault-root", []byte("s3cr3t")); err != nil {
		t.Fatal(err)
	}

	// Rotate the key, the stored value is still bound to version 1.
	fake.primary = "2"
	got, err := g.Get(ctx, "vault-root")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cr3t" {
		t.Fatalf("got %q, want %q", got, "s3cr3t")
	}
	if string(store["vault-root"][:2]) != "2:" {
		t.Fatalf("value wasn't re-encrypted with the primary version, stored %q", store["vault-root"])
	}

	// Now the old version can be disabled without losing the value.
	fake.disabled["1"] = true
	got, err = g.Get(ctx, "vault-root")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cr3t" {
		t.Fatalf("got %q, want %q", got, "s3cr3t")
	}
}

func TestGetDoesNotReencryptWithPrimary(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{primary: "1", disabled: map[string]bool{}}
	g := newTestKms(t, fake, memStore{})

	if err := g.Set(ctx, "vault-root", []byte("s3cr3t")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := g.Get(ctx, "vault-root"); err != nil {
			t.Fatal(err)
		}
	}
	if fake.encrypts != 1 {
		t.Fatalf("got %d encrypt calls, want 1", fake.encrypts)
	}
}

func TestGetReencryptsAllStoredKeysAfterKeyRotation(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{primary: "1", disabled: map[string]bool{}}
	store := memStore{}
	g := newTestKms(t, fake, store)

	keys := []string{"vault-root", "vault-test", "vault-recovery-0", "vault-recovery-1"}
	for i := range 5 {
		keys = append(keys, fmt.Sprint("vault-unseal-", i))
	}
	for _, key := range keys {
		if err := g.Set(ctx, key, []byte("s3cr3t-"+key)); err != nil {
			t.Fatal(err)
		}
	}

	// Unseal only reads the threshold of keys, a single read must still
	// move every stored key to the new primary version.
	fake.primary = "2"
	if _, err := g.Get(ctx, "vault-unseal-0"); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if string(store[key][:2]) != "2:" {
			t.Errorf("key %q wasn't re-encrypted with the primary version, stored %q", key, store[key])
		}
	}

	fake.disabled["1"] = true
	for _, key := range keys {
		got, err := g.Get(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "s3cr3t-"+key {
			t.Fatalf("got %q, want %q", got, "s3cr3t-"+key)
		}
	}
}

type failingSetStore struct {
	memStore
	sets *int
}

func (s failingSetStore) Set(context.Context, string, []byte) error {
	*s.sets++
	return fmt.Errorf("read-only store")
}

func TestGetReturnsValueWhenStoreWriteFails(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{primary: "2", disabled: map[string]bool{}}
	var sets int
	store := failingSetStore{memStore{"vault-root": []byte("1:s3cr3t")}, &sets}
	g := newTestKms(t, fake, store)

	got, err := g.Get(ctx, "vault-root")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cr3t" {
		t.Fatalf("got %q, want %q", got, "s3cr3t")
	}
	if sets != 1 {
		t.Fatalf("got %d writes, want the re-encrypted value to be written once", sets)
	}
}

func TestGetReturnsValueWhenEncryptFails(t *testing.T) {
	ctx := context.Background()
	fake := &fakeKMS{primary: "2", disabled: map[string]bool{}, failEncrypt: true}
	store := memStore{"vault-root": []byte("1:s3cr3t")}
	g := newTestKms(t, fake, store)

	got, err := g.Get(ctx, "vault-root")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cr3t" {
		t.Fatalf("got %q, want %q", got, "s3cr3t")
	}
	if fake.encrypts != 1 {
		t.Fatalf("got %d encrypt calls, want 1", fake.encrypts)
	}
	if string(store["vault-root"]) != "1:s3cr3t" {
		t.Fatalf("stored value changed after a failed encrypt: %q", store["vault-root"])
	}
}

// flakyStore fails the first Get or Set of the given keys.
type flakyStore struct {
	memStore
	failGet map[string]int
	failSet map[string]int
}

func (s flakyStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failGet[key] > 0 {
		s.failGet[key]--
		return nil, fmt.Errorf("storage unavailable")
	}
	return s.memStore.Get(ctx, key)
}

func (s flakyStore) Set(ctx context.Context, key string, val []byte) error {
	if s.failSet[key] > 0 {
		s.failSet[key]--
		return fmt.Errorf("storage unavailable")
	}
	return s.memStore.Set(ctx, key, val)
}

func storedOnOldVersion(store memStore, keys []string) []string {
	var old []string
	for _, key := range keys {
		if !strings.HasPrefix(string(store[key]), "2:") {
			old = append(old, key)
		}
	}
	return old
}

// A pass that partly fails leaves the key that was read on the old version,
// so reading it again finishes the job.
func TestGetRetriesPartlyFailedPass(t *testing.T) {
	ctx := context.Background()
	keys := []string{"vault-root", "vault-test", "vault-unseal-0", "vault-unseal-1", "vault-unseal-2", "vault-recovery-0"}
	mem := memStore{}
	for _, key := range keys {
		mem[key] = []byte("1:s3cr3t-" + key)
	}
	store := flakyStore{mem, map[string]int{"vault-unseal-1": 1}, map[string]int{"vault-test": 1}}
	fake := &fakeKMS{primary: "2", disabled: map[string]bool{}}
	g := newTestKms(t, fake, store)

	got, err := g.Get(ctx, "vault-root")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "s3cr3t-vault-root" {
		t.Fatalf("got %q, want %q", got, "s3cr3t-vault-root")
	}
	old := storedOnOldVersion(mem, keys)
	want := []string{"vault-root", "vault-test", "vault-unseal-1"}
	if strings.Join(old, ",") != strings.Join(want, ",") {
		t.Fatalf("keys on the old version after the first pass: %v, want %v", old, want)
	}

	if _, err := g.Get(ctx, "vault-root"); err != nil {
		t.Fatal(err)
	}
	if old := storedOnOldVersion(mem, keys); len(old) > 0 {
		t.Fatalf("keys still on the old version after the second pass: %v", old)
	}
}

// A store that keeps failing doesn't make the walk over indexed keys endless.
func TestGetStopsAfterRepeatedStoreErrors(t *testing.T) {
	ctx := context.Background()
	mem := memStore{"vault-root": []byte("1:s3cr3t")}
	failGet := map[string]int{}
	for _, prefix := range storedIndexedKeys {
		for i := range 100 {
			failGet[fmt.Sprint(prefix, i)] = 1
		}
	}
	g := newTestKms(t, &fakeKMS{primary: "2", disabled: map[string]bool{}}, flakyStore{mem, failGet, nil})

	if _, err := g.Get(ctx, "vault-root"); err != nil {
		t.Fatal(err)
	}
	if string(mem["vault-root"]) != "1:s3cr3t" {
		t.Fatalf("read key was moved although other keys failed: %q", mem["vault-root"])
	}
	if failGet["vault-unseal-"+fmt.Sprint(maxIndexedKeyErrors)] != 1 {
		t.Fatalf("walk didn't stop after %d store errors", maxIndexedKeyErrors)
	}
}

// Right after a rotation Encrypt can still use the old version. The value
// must not be stored or logged as moved then.
func TestGetKeepsValueWhenEncryptUsesStaleVersion(t *testing.T) {
	ctx := context.Background()
	mem := memStore{"vault-root": []byte("1:s3cr3t"), "vault-unseal-0": []byte("1:u0")}
	fake := &fakeKMS{primary: "2", disabled: map[string]bool{}, staleVersion: "1"}
	g := newTestKms(t, fake, mem)

	if _, err := g.Get(ctx, "vault-root"); err != nil {
		t.Fatal(err)
	}
	if string(mem["vault-unseal-0"]) != "1:u0" || string(mem["vault-root"]) != "1:s3cr3t" {
		t.Fatalf("stored values changed: %q, %q", mem["vault-unseal-0"], mem["vault-root"])
	}

	fake.staleVersion = ""
	if _, err := g.Get(ctx, "vault-root"); err != nil {
		t.Fatal(err)
	}
	if old := storedOnOldVersion(mem, []string{"vault-root", "vault-unseal-0"}); len(old) > 0 {
		t.Fatalf("keys still on the old version: %v", old)
	}
}
