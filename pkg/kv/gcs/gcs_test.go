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

package gcs

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"
)

func newTestStorage(t *testing.T, h http.HandlerFunc) *gcsStorage {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	cl, err := storage.NewClient(context.Background(),
		option.WithEndpoint(srv.URL+"/storage/v1/"),
		option.WithoutAuthentication(),
		option.WithHTTPClient(srv.Client()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })

	return &gcsStorage{cl: cl, bucket: "bucket", prefix: "prefix/"}
}

func TestSetReportsFailedUpload(t *testing.T) {
	g := newTestStorage(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Error(w, `{"error":{"code":403,"message":"permission denied"}}`, http.StatusForbidden)
	})

	if err := g.Set(context.Background(), "vault-root", []byte("s3cr3t")); err == nil {
		t.Fatal("expected an error from a failed upload, got nil")
	}
}

func TestSetUploads(t *testing.T) {
	var uploads int
	g := newTestStorage(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		uploads++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"bucket":"bucket","name":"prefix/vault-root"}`)
	})

	if err := g.Set(context.Background(), "vault-root", []byte("s3cr3t")); err != nil {
		t.Fatal(err)
	}
	if uploads != 1 {
		t.Fatalf("got %d uploads, want 1", uploads)
	}
}
