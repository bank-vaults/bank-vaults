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

package main

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKVStoreForConfigWarnsAboutIgnoredKMSKey(t *testing.T) {
	tests := []struct {
		name     string
		buckets  []string
		sseAlgos []string
		keyIDs   []string
		warnFor  []string
	}{
		{name: "AES256 with a key", buckets: []string{"b1"}, sseAlgos: []string{"AES256"}, keyIDs: []string{"key-1"}, warnFor: []string{"b1"}},
		{name: "AES256 with an empty key", buckets: []string{"b1"}, sseAlgos: []string{"AES256"}, keyIDs: []string{""}},
		{name: "AES256 without keys", buckets: []string{"b1", "b2"}, sseAlgos: []string{"AES256", "AES256"}},
		{name: "aws:kms with a key", buckets: []string{"b1"}, sseAlgos: []string{"aws:kms"}, keyIDs: []string{"key-1"}},
		{name: "no SSE with a key", buckets: []string{"b1"}, sseAlgos: []string{""}, keyIDs: []string{"key-1"}},
		{name: "only the AES256 bucket", buckets: []string{"b1", "b2"}, sseAlgos: []string{"aws:kms", "AES256"}, keyIDs: []string{"key-1", "key-2"}, warnFor: []string{"b2"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			original := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(original) })

			regions := func(n int) []string {
				r := make([]string, n)
				for i := range r {
					r[i] = "eu-west-1"
				}

				return r
			}

			cfg := viper.New()
			cfg.Set(cfgMode, cfgModeValueAWSKMS3)
			cfg.Set(cfgAWSS3Region, regions(len(tt.buckets)))
			cfg.Set(cfgAWSS3Bucket, tt.buckets)
			cfg.Set(cfgAWS3SSEAlgo, tt.sseAlgos)
			cfg.Set(cfgAWSKMSRegion, regions(len(tt.keyIDs)))
			cfg.Set(cfgAWSKMSKeyID, tt.keyIDs)

			_, err := kvStoreForConfig(t.Context(), cfg)
			require.NoError(t, err)

			assert.Equal(t, len(tt.warnFor), bytes.Count(logs.Bytes(), []byte("level=WARN")), logs.String())
			for _, bucket := range tt.warnFor {
				assert.Contains(t, logs.String(), "S3 bucket "+bucket)
			}
		})
	}
}
