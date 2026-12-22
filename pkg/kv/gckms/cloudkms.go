// Copyright © 2018 Banzai Cloud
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
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"

	"emperror.dev/errors"
	"golang.org/x/oauth2/google"
	cloudkms "google.golang.org/api/cloudkms/v1"
	"google.golang.org/api/option"

	"github.com/bank-vaults/bank-vaults/pkg/kv"
)

// googleKms is an implementation of the kv.Service interface, that encrypts
// and decrypts data using Google Cloud KMS before storing into another kv
// backend.
type googleKms struct {
	svc     *cloudkms.Service
	store   kv.Service
	keyPath string
}

var _ kv.Service = &googleKms{}

// New creates a new kv.Service encrypted by Google KMS
func New(ctx context.Context, store kv.Service, project, location, keyring, cryptoKey string) (kv.Service, error) {
	client, err := google.DefaultClient(ctx, cloudkms.CloudPlatformScope)
	if err != nil {
		return nil, errors.Wrap(err, "error creating google client")
	}

	kmsService, err := cloudkms.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, errors.Wrap(err, "error creating google kms service client")
	}

	return &googleKms{
		store:   store,
		svc:     kmsService,
		keyPath: fmt.Sprintf("projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s", project, location, keyring, cryptoKey),
	}, nil
}

func (g *googleKms) encrypt(s []byte) ([]byte, error) {
	resp, err := g.svc.Projects.Locations.KeyRings.CryptoKeys.Encrypt(g.keyPath, &cloudkms.EncryptRequest{
		Plaintext: base64.StdEncoding.EncodeToString(s),
	}).Do()
	if err != nil {
		return nil, errors.Wrap(err, "error encrypting data")
	}

	return base64.StdEncoding.DecodeString(resp.Ciphertext)
}

// decrypt decrypts s and reports whether the primary key version was used.
func (g *googleKms) decrypt(s []byte) ([]byte, bool, error) {
	resp, err := g.svc.Projects.Locations.KeyRings.CryptoKeys.Decrypt(g.keyPath, &cloudkms.DecryptRequest{
		Ciphertext: base64.StdEncoding.EncodeToString(s),
	}).Do()
	if err != nil {
		return nil, false, errors.Wrap(err, "error decrypting data")
	}

	plainText, err := base64.StdEncoding.DecodeString(resp.Plaintext)
	if err != nil {
		return nil, false, errors.Wrap(err, "error decoding decrypted data")
	}

	return plainText, resp.UsedPrimary, nil
}

// Get decrypts the value stored under key. Cloud KMS keeps decrypting with the
// key version that encrypted the data, so once a read shows that the key was
// rotated, every stored key is encrypted again with the new primary version.
// Otherwise disabling the old version would make them unreadable. This needs
// KMS encrypt and storage write permissions too; without them the read still
// works, but a warning is logged and the keys stay on the old version.
func (g *googleKms) Get(ctx context.Context, key string) ([]byte, error) {
	cipherText, err := g.store.Get(ctx, key)
	if err != nil {
		return nil, errors.Wrap(err, "error getting data")
	}

	plainText, usedPrimary, err := g.decrypt(cipherText)
	if err != nil {
		return nil, err
	}

	if !usedPrimary {
		// The value was read fine, so a failed re-encryption shouldn't fail
		// the Get, it is tried again the next time.
		if err := g.reencryptAll(ctx, key, plainText); err != nil {
			slog.Warn(fmt.Sprintf("error re-encrypting stored keys with the primary key version: %s", err))
		}
	}

	return plainText, nil
}

// Keys bank-vaults stores, see internal/vault. The indexed ones are numbered
// from 0 without gaps.
var (
	storedKeys        = []string{"vault-root", "vault-test"}
	storedIndexedKeys = []string{"vault-unseal-", "vault-recovery-"}
)

// maxIndexedKeyErrors bounds the walk over the indexed keys of a prefix when
// the store keeps failing.
const maxIndexedKeyErrors = 3

// reencryptAll encrypts every stored key that isn't on the primary key version
// again with the primary version. The key that was read, readKey, is moved
// last and only if all the others were moved: while it stays on the old
// version, the next read of it starts another pass.
func (g *googleKms) reencryptAll(ctx context.Context, readKey string, readValue []byte) error {
	var errs error
	for _, key := range storedKeys {
		if key == readKey {
			continue
		}
		if _, err := g.reencrypt(ctx, key); err != nil {
			errs = errors.Append(errs, err)
		}
	}

	for _, prefix := range storedIndexedKeys {
		failures := 0
		for i := 0; failures < maxIndexedKeyErrors; i++ {
			key := fmt.Sprint(prefix, i)
			if key == readKey {
				continue
			}
			found, err := g.reencrypt(ctx, key)
			if err != nil {
				errs = errors.Append(errs, err)
			}
			if found {
				continue
			}
			if err == nil {
				break
			}
			// The store failed, so it isn't known whether the key exists.
			// Go on with the next one, up to a bound.
			failures++
		}
		if failures >= maxIndexedKeyErrors {
			errs = errors.Append(errs, errors.Errorf("stopped re-encrypting %q keys after %d store errors", prefix, failures))
		}
	}

	if errs != nil {
		return errors.Append(errs, errors.Errorf("key %q stays on the old key version until every other key is re-encrypted", readKey))
	}

	return g.migrate(ctx, readKey, readValue)
}

// reencrypt encrypts the value stored under key again if it wasn't encrypted
// with the primary key version, and reports whether the key exists. On a store
// error other than not found it reports false.
func (g *googleKms) reencrypt(ctx context.Context, key string) (bool, error) {
	cipherText, err := g.store.Get(ctx, key)
	if err != nil {
		if kv.IsNotFoundError(err) {
			return false, nil
		}

		return false, errors.Wrapf(err, "error getting key %q", key)
	}

	plainText, usedPrimary, err := g.decrypt(cipherText)
	if err != nil {
		return true, errors.Wrapf(err, "error decrypting key %q", key)
	}
	if usedPrimary {
		return true, nil
	}

	return true, g.migrate(ctx, key, plainText)
}

// migrate encrypts plainText with the primary key version and stores it under
// key. A change of the primary version is eventually consistent in Cloud KMS,
// so the new ciphertext is decrypted first to check that the primary version
// made it; otherwise the old value is kept.
func (g *googleKms) migrate(ctx context.Context, key string, plainText []byte) error {
	cipherText, err := g.encrypt(plainText)
	if err != nil {
		return errors.Wrapf(err, "error re-encrypting key %q", key)
	}

	check, usedPrimary, err := g.decrypt(cipherText)
	if err != nil {
		return errors.Wrapf(err, "error checking re-encrypted key %q", key)
	}
	if !bytes.Equal(check, plainText) {
		return errors.Errorf("re-encrypted key %q doesn't decrypt to the stored value", key)
	}
	if !usedPrimary {
		return errors.Errorf("re-encrypted key %q isn't on the primary key version yet", key)
	}

	if err := g.store.Set(ctx, key, cipherText); err != nil {
		return errors.Wrapf(err, "error storing re-encrypted key %q", key)
	}
	slog.Info(fmt.Sprintf("re-encrypted key %q with the primary key version", key))

	return nil
}

func (g *googleKms) Set(ctx context.Context, key string, val []byte) error {
	cipherText, err := g.encrypt(val)
	if err != nil {
		return errors.Wrap(err, "error setting data")
	}

	return g.store.Set(ctx, key, cipherText)
}
