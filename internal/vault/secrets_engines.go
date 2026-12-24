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
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"emperror.dev/errors"
	vaultpkg "github.com/bank-vaults/vault-sdk/vault"
	"github.com/hashicorp/vault/api"
	"github.com/jpillora/backoff"
	"github.com/mitchellh/mapstructure"
	"github.com/spf13/cast"
)

func isOverwriteProhibitedError(err error) bool {
	return strings.Contains(err.Error(), "delete them before reconfiguring")
}

// secretEnginesWithoutNameConfig holds the secret engine types where
// the name shouldn't be part of the config path
var secretEnginesWithoutNameConfig = map[string]bool{
	"ad":       true,
	"alicloud": true,
	"azure":    true,
	"gcp":      true,
	"gcpkms":   true,
	"kv":       true,
}

// This object is used to easily find fields in secret engines that contain potentially templated expressions
type secretEngineTemplatedConfig struct {
	AllowedDomains   []string       `mapstructure:"allowed_domains"`
	AllowedURISans   []string       `mapstructure:"allowed_uri_sans"`
	AllowedOtherSans []string       `mapstructure:"allowed_other_sans"`
	Other            map[string]any `mapstructure:",remain"`
}

type secretEngine struct {
	Path          string            `mapstructure:"path"`
	Type          string            `mapstructure:"type"`
	Description   string            `mapstructure:"description"`
	Configuration map[string]any    `mapstructure:"configuration"`
	Config        map[string]any    `mapstructure:"config"`
	Options       map[string]string `mapstructure:"options"`
	PluginName    string            `mapstructure:"plugin_name"`
	Local         bool              `mapstructure:"local"`
	SealWrap      bool              `mapstructure:"seal_wrap"`
	MaxVersions   *int              `mapstructure:"max_versions"`
}

func replaceAccessor(input string, mounts map[string]*api.MountOutput) string {
	// Sort mount paths by length (longest first) to avoid substring collisions
	// e.g., "__accessor__kubernetes_cluster" should be replaced before "__accessor__kubernetes"
	mountPaths := slices.Collect(maps.Keys(mounts))
	slices.SortFunc(mountPaths, func(a, b string) int {
		return len(b) - len(a)
	})

	result := input
	for _, mountPath := range mountPaths {
		placeholder := fmt.Sprintf("__accessor__%s", strings.TrimSuffix(mountPath, "/"))
		if strings.Contains(result, placeholder) {
			slog.Info("replaced __accessor__ placeholder",
				"placeholder", placeholder,
				"accessor", mounts[mountPath].Accessor)
			result = strings.ReplaceAll(result, placeholder, mounts[mountPath].Accessor)
		}
	}

	return result
}

// replaceAccessors runs replaceAccessor on every value.
func replaceAccessors(values []string, mounts map[string]*api.MountOutput) []string {
	replaced := make([]string, 0, len(values))
	for _, value := range values {
		replaced = append(replaced, replaceAccessor(value, mounts))
	}

	return replaced
}

func initSecretsEnginesConfig(configs []secretEngine) []secretEngine {
	for index, config := range configs {
		if config.Path == "" {
			configs[index].Path = config.Type
		}

		configs[index].Path = strings.Trim(configs[index].Path, "/")
	}

	return configs
}

func (se *secretEngine) getMountConfigInput() (api.MountConfigInput, error) {
	var mountConfigInput api.MountConfigInput
	if err := mapstructure.Decode(se.Config, &mountConfigInput); err != nil {
		return mountConfigInput, errors.Wrap(err, "error parsing config for secret engine")
	}

	// Bank-Vaults supported options outside config to be used options in the mount request
	// so for now, to preserve backward compatibility we overwrite the options inside config
	// with the options outside.
	mountConfigInput.Options = se.Options

	return mountConfigInput, nil
}

func (v *vault) mountExists(path string) (bool, error) {
	mounts, err := v.cl.Sys().ListMounts()
	if err != nil {
		return false, errors.Wrap(err, "error reading mounts from vault")
	}
	slog.Debug(fmt.Sprintf("already existing mounts: %+v", mounts))

	return mounts[path+"/"] != nil, nil
}

func (v *vault) rotateSecretEngineCredentials(secretEngineType, path, name, configPath string) error {
	var rotatePath string
	switch secretEngineType {
	case "aws":
		rotatePath = fmt.Sprintf("%s/config/rotate-root", path)
	case "database":
		rotatePath = fmt.Sprintf("%s/rotate-root/%s", path, name)
	case "gcp":
		rotatePath = fmt.Sprintf("%s/%s/rotate", path, name)
	default:
		return errors.Errorf("secret engine type '%s' doesn't support credential rotation", secretEngineType)
	}

	if _, ok := v.rotateCache[rotatePath]; !ok {
		slog.Info(fmt.Sprintf("doing credential rotation at %s", rotatePath))

		_, err := v.writeWithWarningCheck(rotatePath, nil)
		if err != nil {
			return errors.Wrapf(err, "error rotating credentials for '%s' config in vault", configPath)
		}

		slog.Info(fmt.Sprintf("credential got rotated at %s", rotatePath))

		v.rotateCache[rotatePath] = true
	} else {
		slog.Info(fmt.Sprintf("credentials were rotated previously for %s", rotatePath))
	}

	return nil
}

// NOTE: Maybe we could convert "getExisting*" and "getUnmanaged*" methods to generic functions
// since probably they will be the same for all config types.

// getExistingSecretsEngines gets all secrets engines that are already in Vault.
func (v *vault) getExistingSecretsEngines() (map[string]bool, error) {
	existingSecretsEngines := make(map[string]bool)

	existingSecretsEnginesList, err := v.cl.Sys().ListMounts()
	if err != nil {
		return nil, errors.Wrapf(err, "unable to list existing secrets engines")
	}

	for existingSecretEnginePath := range existingSecretsEnginesList {
		existingSecretsEngines[strings.Trim(existingSecretEnginePath, "/")] = true
	}

	return existingSecretsEngines, nil
}

// builtInSecretsEngines are mounts Vault provides out of the box and refuses
// to unmount via the API. Attempting to unmount them returns HTTP 400.
// "agent-registry" was introduced in Vault 2.0.
var builtInSecretsEngines = []string{"sys", "identity", "cubbyhole", "agent-registry"}

// getUnmanagedSecretsEngines gets unmanaged secrets engines by comparing what's already in Vault
// and what's in the externalConfig.
func (v *vault) getUnmanagedSecretsEngines(managedSecretsEngines []secretEngine) map[string]bool {
	unmanagedSecretsEngines, _ := v.getExistingSecretsEngines()

	// Ignore system mounts that Vault refuses to unmount.
	for _, builtIn := range builtInSecretsEngines {
		delete(unmanagedSecretsEngines, builtIn)
	}

	// Remove managed secret engine form the items since the reset will be removed.
	for _, managedSecretEngine := range managedSecretsEngines {
		delete(unmanagedSecretsEngines, managedSecretEngine.Path)
	}

	return unmanagedSecretsEngines
}

func configNeedsNoName(secretEngineType string, configOption string) bool {
	if configOption == "config" {
		_, ok := secretEnginesWithoutNameConfig[secretEngineType]
		return ok
	}

	if secretEngineType == "aws" && configOption == "config/root" {
		return true
	}

	if secretEngineType == "transit" && configOption == "cache-config" {
		return true
	}

	return false
}

func (v *vault) addManagedSecretsEngines(ctx context.Context, managedSecretsEngines []secretEngine, mounts map[string]*api.MountOutput) error {
	b := &backoff.Backoff{
		Min:    500 * time.Millisecond,
		Max:    60 * time.Second,
		Factor: 2,
		Jitter: false,
	}

	for _, secretEngine := range managedSecretsEngines {
		mountExists, err := v.mountExists(secretEngine.Path)
		if err != nil {
			return err
		}

		mountConfigInput, err := secretEngine.getMountConfigInput()
		if err != nil {
			return err
		}

		if !mountExists {
			// Mount the secret engine if it's not already there.
			mountInput := api.MountInput{
				Type:        secretEngine.Type,
				Description: secretEngine.Description,
				PluginName:  secretEngine.PluginName, //nolint:staticcheck
				Config:      mountConfigInput,
				Options:     mountConfigInput.Options, // options needs to be sent here first time
				Local:       secretEngine.Local,
				SealWrap:    secretEngine.SealWrap,
			}

			slog.Info(fmt.Sprintf("adding secret engine %s (%s)", secretEngine.Path, secretEngine.Type))
			slog.Debug(fmt.Sprintf("secret engine input %#v", mountInput))
			for {
				err = v.cl.Sys().Mount(secretEngine.Path, &mountInput)
				if err != nil {
					d := b.Duration()
					slog.Info(fmt.Sprintf("error mounting %s into vault: %s, waiting %s before trying again...", secretEngine.Path, err.Error(), d))

					if d == b.Max {
						// Stop retrying after reaching the max backoff time
						return errors.Wrapf(err, "error mounting %s into vault after several attempts", secretEngine.Path)
					}
					time.Sleep(d)
					continue
				}
				b.Reset()
				break // if successful, break out of the loop
			}
		} else {
			// If the secret engine is already mounted, only update its config in place.
			slog.Info(fmt.Sprintf("tuning already existing secret engine %s/", secretEngine.Path))
			for {
				if err = v.cl.Sys().TuneMountAllowNilWithContext(ctx, secretEngine.Path, convertToTuneMountConfigInput(mountConfigInput)); err != nil {
					slog.Info(fmt.Sprintf("error tuning %s: %s, waiting %s before trying again...", secretEngine.Path, err.Error(), b.Duration()))

					if b.Duration() == b.Max {
						// Stop retrying after reaching the max backoff time
						return errors.Wrapf(err, "error mounting %s into vault after several attempts", secretEngine.Path)
					}
					time.Sleep(b.Duration())
					continue
				}
				b.Reset()
				break
			}
		}

		// Configuration of the Secret Engine in a very generic manner, YAML config file should have the proper format
		for configOption, configData := range secretEngine.Configuration {
			configData, err := cast.ToSliceE(configData)
			if err != nil {
				return errors.Wrap(err, "error converting config data for secret engine")
			}
			for _, subConfigDataRaw := range configData {
				var subConfigData map[string]any

				// If subConfigDataRaw has fields that are supported for templated policies,
				// it will be cast successfully into secretEngineTemplatedConfig
				var pkiRole secretEngineTemplatedConfig
				err := mapstructure.Decode(subConfigDataRaw, &pkiRole)
				if err == nil {
					templatedDomains := []string{}
					for _, domain := range pkiRole.AllowedDomains {
						templatedDomains = append(templatedDomains, replaceAccessor(domain, mounts))
					}
					pkiRole.AllowedDomains = templatedDomains
					subConfigData = pkiRole.Other
					subConfigData["allowed_domains"] = pkiRole.AllowedDomains

					// Substitute auth mount accessors in the URI and other SAN fields too, so PKI roles
					// can use {{identity.entity.aliases.<accessor>.metadata.*}} templating there.
					if len(pkiRole.AllowedURISans) > 0 {
						subConfigData["allowed_uri_sans"] = replaceAccessors(pkiRole.AllowedURISans, mounts)
					}
					if len(pkiRole.AllowedOtherSans) > 0 {
						subConfigData["allowed_other_sans"] = replaceAccessors(pkiRole.AllowedOtherSans, mounts)
					}
				} else {
					// If the object could not be cast into a secretEngineTemplatedConfig,
					// subConfigData will just be initialized from the subConfigDataRaw
					subConfigData, err = cast.ToStringMapE(subConfigDataRaw)
					if err != nil {
						return errors.Wrap(err, "error converting sub config data for secret engine")
					}
				}

				name, ok := subConfigData["name"]
				if !ok && !configNeedsNoName(secretEngine.Type, configOption) {
					return errors.Errorf("error finding sub config data name for secret engine: %s/%s", secretEngine.Path, configOption)
				}

				// config data can have a child dict. But it will cause:
				// `json: unsupported type: map[interface {}]interface {}`
				// So check and replace by `map[string]interface{}` before using it.
				for k, v := range subConfigData {
					if val, ok := v.(map[any]any); ok {
						subConfigData[k] = cast.ToStringMap(val)
					}
				}

				var configPath string
				if name != nil {
					configPath = fmt.Sprintf("%s/%s/%s", secretEngine.Path, configOption, name)
				} else {
					configPath = fmt.Sprintf("%s/%s", secretEngine.Path, configOption)
				}

				// Control if the configs should be updated or just Created once and skipped later on
				// This is a workaround to secrets backend like GCP that will destroy and recreate secrets at every iteration
				createOnly := cast.ToBool(subConfigData["create_only"])
				// Delete the create_only key from the map, so we don't push it to vault
				delete(subConfigData, "create_only")

				rotate := cast.ToBool(subConfigData["rotate"])
				// Delete the rotate key from the map, so we don't push it to vault
				delete(subConfigData, "rotate")

				saveTo := cast.ToString(subConfigData["save_to"])
				// Delete the rotate key from the map, so we don't push it to vault
				delete(subConfigData, "save_to")

				shouldUpdate := true
				if (createOnly || rotate) && mountExists {
					secretExists := false
					if configOption == "root/generate" { // the pki generate call is a different beast
						req := v.cl.NewRequest("GET", fmt.Sprintf("/v1/%s/ca", secretEngine.Path))
						resp, err := v.cl.RawRequestWithContext(ctx, req) //nolint
						if resp != nil {
							defer func() {
								if err := resp.Body.Close(); err != nil {
									slog.Error(fmt.Sprintf("error closing response body: %s", err.Error()))
								}
							}()
						}
						if err != nil {
							return errors.Wrapf(err, "failed to check pki CA")
						}
						if resp.StatusCode == http.StatusOK {
							secretExists = true
						}
					} else {
						secret, err := v.cl.Logical().Read(configPath)
						if err != nil {
							return errors.Wrapf(err, "error reading configPath %s", configPath)
						}
						if secret != nil && secret.Data != nil {
							secretExists = true
						}
					}

					if secretExists {
						reason := "rotate"
						if createOnly {
							reason = "create_only"
						}
						slog.Info(fmt.Sprintf("Secret at configpath %s already exists, %s was set so this will not be updated", configPath, reason))
						shouldUpdate = false
					}
				}

				if shouldUpdate {
					sec, err := v.writeWithWarningCheck(configPath, subConfigData)
					if err != nil {
						if isOverwriteProhibitedError(err) {
							slog.Info(fmt.Sprintf("can't reconfigure %s, please delete it manually", configPath))

							continue
						}
						return errors.Wrapf(err, "error configuring %s config in vault", configPath)
					}

					if saveTo != "" {
						_, err = v.writeWithWarningCheck(saveTo, vaultpkg.NewData(0, sec.Data))
						if err != nil {
							return errors.Wrapf(err, "error saving secret in vault to %s", saveTo)
						}
					}
				}

				// For secret engines where the root credentials are rotatable we don't want to reconfigure again
				// with the old credentials, because that would cause access denied issues. Currently these are:
				// - AWS
				// - Database
				if rotate && mountExists &&
					((secretEngine.Type == "database" && configOption == "config") ||
						(secretEngine.Type == "aws" && configOption == "config/root")) {
					// TODO we need to find out if it was rotated or not
					nameStr := ""
					if name != nil {
						nameStr = name.(string)
					}
					err = v.rotateSecretEngineCredentials(secretEngine.Type, secretEngine.Path, nameStr, configPath)
					if err != nil {
						return errors.Wrapf(err, "error rotating credentials for '%s' config in vault", configPath)
					}
				}
			}
		}
	}

	return nil
}

func (v *vault) removeUnmanagedSecretsEngines(unmanagedSecretsEngines map[string]bool) error {
	if len(unmanagedSecretsEngines) == 0 || !v.managed.PurgeUnmanagedConfig.Enabled ||
		v.managed.PurgeUnmanagedConfig.Exclude.Secrets {
		return nil
	}

	for secretEnginePath := range unmanagedSecretsEngines {
		slog.Info(fmt.Sprintf("removing secret engine path %s ", secretEnginePath))
		if err := v.cl.Sys().Unmount(secretEnginePath); err != nil {
			return errors.Wrapf(err, "error unmounting %s secret engine from vault", secretEnginePath)
		}
	}

	return nil
}

// purgeableSecretsEngineConfigOptions maps the secrets engine types whose
// configuration collections the purge lists and deletes by name. Other engine
// types (KV, plugins) and options are left alone, since the generic writer can
// put ordinary data or keys there and deleting it would destroy data.
var purgeableSecretsEngineConfigOptions = map[string][]string{
	"aws":        {"roles"},
	"azure":      {"roles"},
	"consul":     {"roles"},
	"database":   {"roles", "static-roles"},
	"kubernetes": {"roles"},
	"pki":        {"roles"},
	"ssh":        {"roles"},
}

// managedSecretsEngineRoles returns, for every secrets engine path, the names
// declared under each purgeable configuration option. The options are looked up
// by the real type of the mount, never by the type in the config. A path is
// skipped when it isn't mounted, or when any config entry for it has a type
// (or no type) that differs from the real mount, so a mismatch can never get
// something deleted. An option that no config declares for a path isn't
// returned, so its entries are never purged. Names are lower-cased, since some
// engines (Azure, Kubernetes) store them that way. Any malformed entry fails
// the whole inventory, so nothing is deleted based on it.
func managedSecretsEngineRoles(secretsEngines []secretEngine, mounts map[string]*api.MountOutput) (map[string]map[string]map[string]bool, error) {
	entriesByPath := map[string][]secretEngine{}
	var paths []string
	for _, secretEngine := range secretsEngines {
		if _, ok := entriesByPath[secretEngine.Path]; !ok {
			paths = append(paths, secretEngine.Path)
		}
		entriesByPath[secretEngine.Path] = append(entriesByPath[secretEngine.Path], secretEngine)
	}

	managed := map[string]map[string]map[string]bool{}
	for _, path := range paths {
		mount := mounts[path+"/"]
		if mount == nil {
			continue
		}
		configOptions := purgeableSecretsEngineConfigOptions[mount.Type]
		if len(configOptions) == 0 {
			continue
		}

		entries := entriesByPath[path]
		if i := slices.IndexFunc(entries, func(e secretEngine) bool { return e.Type != mount.Type }); i >= 0 {
			slog.Warn(fmt.Sprintf("not purging roles of secret engine %s: it's mounted as %q, but a config entry has type %q", path, mount.Type, entries[i].Type))
			continue
		}

		for _, secretEngine := range entries {
			for _, configOption := range configOptions {
				configData, ok := secretEngine.Configuration[configOption]
				if !ok {
					continue
				}

				names, err := secretsEngineRoleNames(path, configOption, configData)
				if err != nil {
					return nil, err
				}

				if managed[path] == nil {
					managed[path] = map[string]map[string]bool{}
				}
				if managed[path][configOption] == nil {
					managed[path][configOption] = map[string]bool{}
				}
				maps.Copy(managed[path][configOption], names)
			}
		}
	}

	return managed, nil
}

// secretsEngineRoleNames returns the lower-cased names declared in one
// configuration collection, failing on any malformed or unnamed entry.
func secretsEngineRoleNames(path, configOption string, configData any) (map[string]bool, error) {
	entries, err := cast.ToSliceE(configData)
	if err != nil {
		return nil, errors.Wrapf(err, "error parsing %s/%s", path, configOption)
	}

	names := map[string]bool{}
	for _, entry := range entries {
		entryData, err := cast.ToStringMapE(entry)
		if err != nil {
			return nil, errors.Wrapf(err, "error parsing %s/%s entry", path, configOption)
		}
		name, err := cast.ToStringE(entryData["name"])
		if err != nil {
			return nil, errors.Wrapf(err, "error parsing name of %s/%s entry", path, configOption)
		}
		if name == "" {
			return nil, errors.Errorf("missing name in %s/%s entry", path, configOption)
		}
		names[strings.ToLower(name)] = true
	}

	return names, nil
}

// removeUnmanagedSecretsEngineRoles deletes the roles of managed secrets engines
// that no config declares anymore. It only runs if purgeUnmanagedConfig has both
// enabled and secrets-engine-roles set, and neither secrets nor
// secrets-engine-roles is excluded. An empty list (roles: []) declares no roles,
// so every role in that collection gets deleted, like the other purges do.
// Names are compared case-insensitively.
func (v *vault) removeUnmanagedSecretsEngineRoles() error {
	purge := v.managed.PurgeUnmanagedConfig
	if !purge.Enabled || !purge.SecretsEngineRoles || purge.Exclude.Secrets || purge.Exclude.SecretsEngineRoles {
		return nil
	}

	secretsEngines := initSecretsEnginesConfig(v.managed.Secrets)
	if len(secretsEngines) == 0 {
		return nil
	}

	mounts, err := v.cl.Sys().ListMounts()
	if err != nil {
		return errors.Wrap(err, "error reading mounts from vault")
	}

	managed, err := managedSecretsEngineRoles(secretsEngines, mounts)
	if err != nil {
		return err
	}

	for path, configOptions := range managed {
		for configOption, names := range configOptions {
			listPath := fmt.Sprintf("%s/%s", path, configOption)
			secret, err := v.cl.Logical().List(listPath)
			if err != nil {
				return errors.Wrapf(err, "error listing %s", listPath)
			}
			if secret == nil || secret.Data == nil {
				continue
			}

			for _, key := range cast.ToStringSlice(secret.Data["keys"]) {
				if key == "" || strings.HasSuffix(key, "/") || names[strings.ToLower(key)] {
					continue
				}

				rolePath := fmt.Sprintf("%s/%s", listPath, key)
				slog.Info(fmt.Sprintf("removing unmanaged secret engine config %s", rolePath))
				if _, err := v.cl.Logical().Delete(rolePath); err != nil {
					return errors.Wrapf(err, "error removing %s from vault", rolePath)
				}
			}
		}
	}

	return nil
}

func (v *vault) configureSecretsEngines(ctx context.Context) error {
	auths, err := v.cl.Sys().ListAuth()
	if err != nil {
		return errors.Wrap(err, "error while getting list of auth engines for secret engine configuration")
	}
	managedSecretsEngines := initSecretsEnginesConfig(v.externalConfig.Secrets)
	unmanagedSecretsEngines := v.getUnmanagedSecretsEngines(initSecretsEnginesConfig(v.managed.Secrets))

	if err := v.addManagedSecretsEngines(ctx, managedSecretsEngines, auths); err != nil {
		return errors.Wrap(err, "error adding secrets engines")
	}

	if err := v.removeUnmanagedSecretsEngines(unmanagedSecretsEngines); err != nil {
		return errors.Wrap(err, "error removing secrets engines")
	}

	if err := v.removeUnmanagedSecretsEngineRoles(); err != nil {
		return errors.Wrap(err, "error removing unmanaged secrets engine roles")
	}

	return nil
}
