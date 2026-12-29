// Copyright © 2022 Banzai Cloud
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
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"emperror.dev/errors"
	"github.com/spf13/cast"
	corev1 "k8s.io/api/core/v1"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	crconfig "sigs.k8s.io/controller-runtime/pkg/client/config"
)

type startupSecret struct {
	Type        string `mapstructure:"type"`
	Path        string `mapstructure:"path"`
	MaxVersions *int   `mapstructure:"max_versions"`
	Data        struct {
		Data         map[string]any   `mapstructure:"data"`
		Options      map[string]any   `mapstructure:"options,omitempty"`
		SecretKeyRef []map[string]any `mapstructure:"secretKeyRef"`
	} `mapstructure:"data"`
}

func getOrDefaultSecretData(ctx context.Context, m any) (map[string]any, error) {
	values, err := cast.ToSliceE(m)
	if err != nil {
		return map[string]any{}, err
	}

	c, err := crclient.New(crconfig.GetConfigOrDie(), crclient.Options{})
	if err != nil {
		return map[string]any{}, err
	}

	secData := map[string]any{}
	for _, value := range values {
		keyRef, err := cast.ToStringMapStringE(value)
		if err != nil {
			return map[string]any{}, err
		}

		secret := &corev1.Secret{}
		err = c.Get(ctx, crclient.ObjectKey{
			Namespace: os.Getenv("NAMESPACE"),
			Name:      keyRef["name"],
		}, secret)
		if err != nil {
			return map[string]any{}, err
		}
		secData[keyRef["key"]] = cast.ToString(secret.Data[keyRef["key"]])
	}
	data := map[string]any{}
	data["data"] = secData

	return data, nil
}

// matchKVEngine returns the most specific (longest path) KV engine whose path
// is a boundary-aware prefix of secretPath. A boundary means the secretPath
// either equals the engine path or continues with a '/' separator, preventing
// "secret" from matching "secret2/...".
func matchKVEngine(secretPath string, secretEngines []secretEngine) *secretEngine {
	var best *secretEngine
	for i := range secretEngines {
		e := &secretEngines[i]
		if e.Type != "kv" {
			continue
		}
		if secretPath != e.Path && !strings.HasPrefix(secretPath, e.Path+"/") {
			continue
		}
		if best == nil || len(e.Path) > len(best.Path) {
			best = e
		}
	}
	return best
}

func vaultKVVersion(secretPath string, secretEngines []secretEngine) string {
	if e := matchKVEngine(secretPath, secretEngines); e != nil {
		return e.Options["version"]
	}
	return ""
}

// vaultKVMaxVersions returns the max_versions configured on the secret engine for the given path.
func vaultKVMaxVersions(secretPath string, secretEngines []secretEngine) *int {
	if e := matchKVEngine(secretPath, secretEngines); e != nil {
		return e.MaxVersions
	}
	return nil
}

func readStartupSecret(ctx context.Context, startupSecret startupSecret, secretEngines []secretEngine) (string, map[string]any, error) {
	if len(startupSecret.Data.Data) > 0 && len(startupSecret.Data.SecretKeyRef) > 0 {
		return "", nil, errors.New("the startup secret data source should be either 'data' or 'secretKeyRef'." +
			"They are mutually exclusive and cannot be used together")
	}

	data := map[string]any{
		"data": startupSecret.Data.Data,
	}
	if len(startupSecret.Data.SecretKeyRef) > 0 {
		secretData, err := getOrDefaultSecretData(ctx, startupSecret.Data.SecretKeyRef)
		if err != nil {
			return "", nil, errors.Wrap(err, "error getting secret data from k8s secret")
		}
		data = secretData
	}

	// KV v1 stores the request body as it is, there is no "data" wrapper around it
	if vaultKVVersion(startupSecret.Path, secretEngines) == "1" {
		data = cast.ToStringMap(data["data"])
	}

	return startupSecret.Path, data, nil
}

func generateCertPayload(data any) (map[string]any, error) {
	pkiData, err := cast.ToStringMapStringE(data)
	if err != nil {
		return map[string]any{}, errors.Wrap(err, "cast to map[string]string failed")
	}

	pkiSlice := []string{}
	for _, v := range pkiData {
		pkiSlice = append(pkiSlice, v)
	}

	if len(pkiSlice) < 2 {
		return map[string]any{}, errors.New("missing key or certificate in pki data")
	}

	return map[string]any{"pem_bundle": strings.Join(pkiSlice, "\n")}, nil
}

// kvEngines returns the secrets engines a startup secret can target: those of
// its own file first, so they win the ties of matchKVEngine, then those of every
// loaded file.
func (v *vault) kvEngines() []secretEngine {
	return append(slices.Clone(v.externalConfig.Secrets), v.managed.Secrets...)
}

func (v *vault) configureStartupSecrets(ctx context.Context) error {
	managedStartupSecrets := v.externalConfig.StartupSecrets
	for _, startupSecret := range managedStartupSecrets {
		var err error
		switch startupSecret.Type {
		case "kv":
			err = v.handleKVSecret(ctx, startupSecret)

		case "pki":
			err = v.handlePKISecret(ctx, startupSecret)

		default:
			return errors.Errorf("'%s' startup secret type is not supported, only 'kv' or 'pki'", startupSecret.Type)
		}
		if err != nil {
			return errors.Wrap(err, "error handling startup secret")
		}
	}

	return nil
}

func (v *vault) handleKVSecret(ctx context.Context, startupSecret startupSecret) error {
	path, data, err := readStartupSecret(ctx, startupSecret, v.kvEngines())
	if err != nil {
		return errors.Wrap(err, "unable to read 'kv' startup secret")
	}

	if len(startupSecret.Data.Options) > 0 {
		data["options"] = startupSecret.Data.Options
	}

	// Resolve max_versions: startup secret overrides secret engine default
	maxVersions := vaultKVMaxVersions(startupSecret.Path, v.kvEngines())
	if startupSecret.MaxVersions != nil {
		maxVersions = startupSecret.MaxVersions
	}

	// Set max_versions via the metadata endpoint before writing data (KV v2 only).
	// Writing metadata first avoids a partial-success state where data is persisted
	// but metadata write fails, which could cause repeated reconcile failures.
	if maxVersions != nil {
		kvVersion := vaultKVVersion(startupSecret.Path, v.kvEngines())
		if kvVersion == "" {
			return errors.Errorf("max_versions is only supported for KV v2 secrets, but the secret engine configuration for path '%s' is missing or does not specify options.version", path)
		}
		if kvVersion != "2" {
			return errors.Errorf("max_versions is only supported for KV v2 secrets, but '%s' is KV v%s", path, kvVersion)
		}
		if !strings.Contains(path, "/data/") {
			return errors.Errorf("cannot derive metadata path for '%s': expected path to contain '/data/'", path)
		}
		metadataPath := strings.Replace(path, "/data/", "/metadata/", 1)
		metadataData := map[string]any{
			"max_versions": *maxVersions,
		}
		slog.Info(fmt.Sprintf("setting max_versions=%d for secret %s", *maxVersions, path))
		if _, err := v.writeWithWarningCheck(metadataPath, metadataData); err != nil {
			return errors.Wrapf(err, "error setting max_versions for secret '%s'", path)
		}
	}

	_, err = v.writeWithWarningCheck(path, data)
	if err != nil {
		return errors.Wrapf(err, "error writing data for startup 'kv' secret '%s'", path)
	}

	return nil
}

func (v *vault) handlePKISecret(ctx context.Context, startupSecret startupSecret) error {
	path, data, err := readStartupSecret(ctx, startupSecret, v.kvEngines())
	if err != nil {
		return errors.Wrap(err, "unable to read 'pki' startup secret")
	}

	certData, err := generateCertPayload(data["data"])
	if err != nil {
		return errors.Wrap(err, "error generating 'pki' startup secret")
	}

	_, err = v.writeWithWarningCheck(path, certData)
	if err != nil {
		return errors.Wrapf(err, "error writing data for startup 'pki' secret '%s'", path)
	}

	return nil
}
