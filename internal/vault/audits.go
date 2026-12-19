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
	"fmt"
	"log/slog"
	"strings"

	"emperror.dev/errors"
	"github.com/hashicorp/vault/api"
	"github.com/mitchellh/mapstructure"
)

type audit struct {
	Type        string         `mapstructure:"type"`
	Path        string         `mapstructure:"path"`
	Description string         `mapstructure:"description"`
	Options     map[string]any `mapstructure:"options"`
}

func initAuditConfig(configs []audit) []audit {
	for index, config := range configs {
		if config.Path == "" {
			configs[index].Path = config.Type
		}

		configs[index].Path = strings.Trim(configs[index].Path, "/")
	}

	return configs
}

// getExistingAudits gets all audits that are already in Vault.
func (v *vault) getExistingAudits() (map[string]bool, error) {
	existingAudits := make(map[string]bool)

	existingAuditsList, err := v.cl.Sys().ListAudit()
	if err != nil {
		return nil, errors.Wrapf(err, "unable to list existing audits")
	}

	slog.Debug(fmt.Sprintf("already existing audit devices: %#v", existingAuditsList))

	for existingAuditPath := range existingAuditsList {
		existingAudits[strings.Trim(existingAuditPath, "/")] = true
	}

	return existingAudits, nil
}

func (v *vault) getUnmanagedAudits(managedAudits []audit) (map[string]bool, error) {
	unmanagedAudits, err := v.getExistingAudits()
	if err != nil {
		return nil, err
	}

	// Remove managed audits form the items since the reset will be removed.
	for _, managedAudit := range managedAudits {
		delete(unmanagedAudits, managedAudit.Path)
	}

	return unmanagedAudits, nil
}

func (v *vault) addManagedAudits(managedAudits []audit) error {
	existingAudits, err := v.getExistingAudits()
	if err != nil {
		return err
	}

	for _, auditDevice := range managedAudits {
		if existingAudits[auditDevice.Path] {
			slog.Info(fmt.Sprintf("audit device is already mounted %s/", auditDevice.Path))
		} else {
			var options api.EnableAuditOptions
			err := mapstructure.Decode(auditDevice, &options)
			if err != nil {
				return errors.Wrap(err, "error parsing audit options")
			}

			slog.Info(fmt.Sprintf("adding audit device %s (%s)", auditDevice.Path, auditDevice.Type))
			slog.Debug(fmt.Sprintf("audit device options %#v", options))
			err = v.cl.Sys().EnableAuditWithOptions(auditDevice.Path+"/", &options)
			if err != nil {
				return errors.Wrapf(err, "error enabling audit device %s in vault", auditDevice.Path)
			}
		}
	}

	return nil
}

// Disables any audit that's not managed if purgeUnmanagedConfig option is enabled, otherwise it leaves them
func (v *vault) removeUnmanagedAudits(unmanagedAudits map[string]bool) error {
	if len(unmanagedAudits) == 0 || !v.managed.PurgeUnmanagedConfig.Enabled || v.managed.PurgeUnmanagedConfig.Exclude.Audit {
		return nil
	}

	for auditPath := range unmanagedAudits {
		slog.Info(fmt.Sprintf("removing unmanaged audit device %s", auditPath))
		err := v.cl.Sys().DisableAudit(auditPath)
		if err != nil {
			return errors.Wrapf(err, "error disabling %s audit in vault", auditPath)
		}
	}
	return nil
}

func (v *vault) configureAuditDevices() error {
	managedAudits := initAuditConfig(v.externalConfig.Audit)
	if err := v.addManagedAudits(managedAudits); err != nil {
		return errors.Wrap(err, "error configuring managed audits")
	}

	unmanagedAudits, err := v.getUnmanagedAudits(initAuditConfig(v.managed.Audit))
	if err != nil {
		return errors.Wrap(err, "error getting unmanaged audits")
	}
	if err := v.removeUnmanagedAudits(unmanagedAudits); err != nil {
		return errors.Wrap(err, "error while disabling unmanaged auth methods")
	}

	return nil
}
