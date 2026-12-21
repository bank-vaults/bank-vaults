// Copyright © 2019 Banzai Cloud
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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bank-vaults/vault-sdk/utils/templater"
	"github.com/bank-vaults/vault-sdk/vault"
	"github.com/fsnotify/fsnotify"
	"github.com/jpillora/backoff"
	"github.com/ramizpolic/multiparser"
	"github.com/ramizpolic/multiparser/parser"
	"github.com/spf13/cobra"

	internalVault "github.com/bank-vaults/bank-vaults/internal/vault"
)

const (
	cfgVaultConfigFile = "vault-config-file"
	cfgFatal           = "fatal"
	cfgDisableMetrics  = "disable-metrics"
	cfgMaxFailures     = "max-failures"
)

type configFile struct {
	Path string
	Data map[string]any
}

var configureCmd = &cobra.Command{
	Use:   "configure",
	Short: "Configures a Vault based on a YAML/JSON configuration file",
	Long: `This configuration is an extension to what is available through the Vault configuration:
			https://www.vaultproject.io/docs/configuration/index.html. With this it is possible to
			configure secret engines, auth methods, etc...`,
	Run: func(cmd *cobra.Command, _ []string) {
		var unsealConfig unsealCfg
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		runOnce := c.GetBool(cfgOnce)
		errorFatal := c.GetBool(cfgFatal)
		unsealConfig.unsealPeriod = c.GetDuration(cfgUnsealPeriod)
		vaultConfigFiles := c.GetStringSlice(cfgVaultConfigFile)
		disableMetrics := c.GetBool(cfgDisableMetrics)
		maxFailures := c.GetInt(cfgMaxFailures)
		if maxFailures < 0 {
			slog.Error(fmt.Sprintf("--%s must not be negative, got %d", cfgMaxFailures, maxFailures))
			os.Exit(1)
		}

		store, err := kvStoreForConfig(ctx, c)
		if err != nil {
			slog.Error(fmt.Sprintf("error creating kv store: %s", err.Error()))
			os.Exit(1)
		}

		cl, err := vault.NewRawClient()
		if err != nil {
			slog.Error(fmt.Sprintf("error connecting to vault: %s", err.Error()))
			os.Exit(1)
		}

		v, err := internalVault.New(ctx, store, cl, vaultConfigForConfig(c))
		if err != nil {
			slog.Error(fmt.Sprintf("error creating vault helper: %s", err.Error()))
			os.Exit(1)
		}

		if !disableMetrics {
			metrics := prometheusExporter{Vault: v, Mode: "configure"}
			go func() {
				err := metrics.Run()
				if err != nil {
					slog.Error(fmt.Sprintf("error creating prometheus exporter: %s", err.Error()))
					os.Exit(1)
				}
			}()
		}

		// Create parsers
		parser, err := multiparser.New(parser.JSON, parser.YAML)
		if err != nil {
			slog.Error(fmt.Sprintf("error file parsers: %v", err))
			os.Exit(1)
		}

		configurations := make(chan []*configFile, len(vaultConfigFiles))
		batch := make([]*configFile, 0, len(vaultConfigFiles))
		for i, vaultConfigFile := range vaultConfigFiles {
			vaultConfigFiles[i] = filepath.Clean(vaultConfigFile)
			batch = append(batch, parseConfiguration(parser, vaultConfigFiles[i]))
		}
		configurations <- batch

		if !runOnce {
			go func() {
				err := watchConfigurations(parser, vaultConfigFiles, configurations)
				if err != nil {
					slog.Error(fmt.Sprintf("error watching configuration: %v", err))
					os.Exit(1)
				}
			}()
		} else {
			close(configurations)
		}

		opts := applyOptions{
			unsealPeriod: unsealConfig.unsealPeriod,
			fatal:        errorFatal,
			maxFailures:  maxFailures,
			// Handle backoff for configuration errors
			backoff: &backoff.Backoff{
				Min:    500 * time.Millisecond,
				Max:    60 * time.Second,
				Factor: 2,
				Jitter: false,
			},
		}
		// With --once the channel is closed, there is nothing to retry
		if !runOnce {
			opts.retry = func(paths []string, delay time.Duration) {
				go handleConfigurationError(parser, paths, configurations, delay)
			}
		}

		if err := processBatches(ctx, v, configurations, opts); err != nil {
			slog.Error(err.Error())
			os.Exit(1)
		}
	},
}

type configurer interface {
	LoadConfig(path string, config map[string]any) error
	Sealed() (bool, error)
	Configure(ctx context.Context, path string) error
}

type applyOptions struct {
	unsealPeriod time.Duration
	// fatal stops at the first failed file
	fatal bool
	// maxFailures stops the daemon after this many failed attempts in a row,
	// either rounds with a failed file or sealed checks that fail or find Vault
	// sealed. A round without failures resets the first count, finding Vault
	// unsealed the second; 0 keeps retrying forever. Ignored with --once.
	maxFailures int
	backoff     *backoff.Backoff
	// retry re-queues the failed files of a round after delay; nil with
	// --once, which then fails once every file is applied
	retry func(paths []string, delay time.Duration)
}

var errGaveUp = errors.New("giving up configuring vault")

// failureLimit counts the failed rounds and the failed sealed checks in a row,
// separately, so that sealed polls during startup don't add up with a later
// failed round; max 0 means no limit.
type failureLimit struct {
	max    int
	rounds int
	checks int
}

// failRound records a round with a failed file and returns an errGaveUp error
// once the limit is reached.
func (l *failureLimit) failRound(err error) error {
	l.rounds++

	return l.check(l.rounds, err)
}

// failCheck records a sealed check that failed or found Vault sealed.
func (l *failureLimit) failCheck(err error) error {
	l.checks++

	return l.check(l.checks, err)
}

func (l *failureLimit) check(count int, err error) error {
	if l.max <= 0 || count < l.max {
		return nil
	}

	return fmt.Errorf("%w after %d failed attempts in a row: %w", errGaveUp, count, err)
}

// processBatches loads every file of a batch, with the batches already queued,
// before applying them: applying a file must not purge what the following
// ones declare.
func processBatches(ctx context.Context, v configurer, configurations <-chan []*configFile, opts applyOptions) error {
	failed := false
	limit := &failureLimit{}
	if opts.retry != nil {
		limit.max = opts.maxFailures
	}
	for batch := range configurations {
		// Load the batches already queued too (see vault.LoadConfig)
	drain:
		for {
			select {
			case more, ok := <-configurations:
				if !ok {
					break drain
				}
				batch = append(batch, more...)
			default:
				break drain
			}
		}

		for _, config := range batch {
			if err := v.LoadConfig(config.Path, config.Data); err != nil {
				slog.Error(fmt.Sprintf("error loading vault config file: %s", err.Error()))
			}
		}

		// Configure applies the latest version of a file, apply it once
		applied := map[string]bool{}
		var failedPaths []string
		var lastErr error
		for _, config := range batch {
			if applied[config.Path] {
				continue
			}
			applied[config.Path] = true

			if err := applyConfig(ctx, v, config.Path, opts.unsealPeriod, limit); err != nil {
				if errors.Is(err, errGaveUp) {
					return err
				}
				slog.Error(fmt.Sprintf("error configuring vault: %s", err.Error()))
				failedConfigurationsCount++
				if opts.fatal {
					return err
				}
				failedPaths = append(failedPaths, config.Path)
				lastErr = err

				continue
			}

			// On *any* successful configuration reset the backoff
			opts.backoff.Reset()
			successfulConfigurationsCount++
			slog.Info("successfully configured vault")
		}

		if len(failedPaths) == 0 {
			limit.rounds = 0

			continue
		}
		if opts.retry == nil {
			failed = true

			continue
		}
		if err := limit.failRound(lastErr); err != nil {
			return err
		}
		// Failed configuration handler - Increase the backoff sleep
		opts.retry(failedPaths, opts.backoff.Duration())
	}

	if failed {
		return errors.New("failed to configure vault")
	}

	return nil
}

// applyConfig waits for Vault to be unsealed, then configures the file. Every
// failed or sealed check counts against the limit until Vault is unsealed.
func applyConfig(ctx context.Context, v configurer, path string, unsealPeriod time.Duration, limit *failureLimit) error {
	slog.Info(fmt.Sprintf("applying config file: %s", path))
	for {
		slog.Info("checking if vault is sealed...")
		sealed, err := v.Sealed()
		if err != nil {
			if gaveUp := limit.failCheck(fmt.Errorf("error checking if vault is sealed: %w", err)); gaveUp != nil {
				return gaveUp
			}
			slog.Error(fmt.Sprintf("error checking if vault is sealed: %s, waiting %s before trying again...", err.Error(), unsealPeriod))
			time.Sleep(unsealPeriod)

			continue
		}

		// If vault is sealed, we stop here and wait another unsealPeriod
		if sealed {
			if gaveUp := limit.failCheck(errors.New("vault is sealed")); gaveUp != nil {
				return gaveUp
			}
			slog.Info(fmt.Sprintf("vault is sealed, waiting %s before trying again...", unsealPeriod))
			time.Sleep(unsealPeriod)

			continue
		}
		slog.Info("vault is unsealed, configuring...")
		limit.checks = 0

		return v.Configure(ctx, path)
	}
}

func handleConfigurationError(parser multiparser.Parser, vaultConfigFiles []string, configurations chan<- []*configFile, sleepTime time.Duration) {
	// This handler will sleep for a exponential backoff amount of time and re-inject the failed configuration into the
	// configurations channel to be re-applied to vault
	// Eventually consistent model - all recoverable errors (5xx and configs that depend on other configs) will be eventually fixed
	// non recoverable errors will be retried and keep failing every MAX BACKOFF seconds, increasing the error counters ont he vault-configurator pod.
	slog.Info(fmt.Sprintf("Failed applying configuration files: %s , sleeping for %s before trying again", strings.Join(vaultConfigFiles, ", "), sleepTime))
	time.Sleep(sleepTime)
	batch := make([]*configFile, 0, len(vaultConfigFiles))
	for _, vaultConfigFile := range vaultConfigFiles {
		batch = append(batch, parseConfiguration(parser, vaultConfigFile))
	}
	configurations <- batch
}

func watchConfigurations(parser multiparser.Parser, vaultConfigFiles []string, configurations chan<- []*configFile) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("cannot create watcher: %w", err)
	}
	defer func() {
		if err := watcher.Close(); err != nil {
			slog.Error(fmt.Sprintf("error closing watcher: %s", err.Error()))
		}
	}()

	// Map used to match on kubernetes ..data to files inside of directory
	configFileDirs := make(map[string][]string)

	for _, vaultConfigFile := range vaultConfigFiles {
		// we have to watch the entire directory to pick up renames/atomic saves in a cross-platform way
		configFile := vaultConfigFile
		configDir, _ := filepath.Split(configFile)
		configDirTrimmed := strings.TrimRight(configDir, "/")

		files := make([]string, 0)
		if len(configFileDirs[configDirTrimmed]) != 0 {
			files = configFileDirs[configDirTrimmed]
		}
		files = append(files, configFile)

		configFileDirs[configDirTrimmed] = files

		slog.Info(fmt.Sprintf("watching directory for changes: %s", configDir))
		err := watcher.Add(configDir)
		if err != nil {
			return fmt.Errorf("cannot watch %s: %w", configDir, err)
		}
	}

	for {
		select {
		case event := <-watcher.Events:
			// we only care about the config file or the ConfigMap directory (if in Kubernetes)
			// For real Files we only need to watch the WRITE Event # TODO: Sometimes it triggers 2 WRITE when a file is edited and saved
			// For Kubernetes configMaps we need to watch for CREATE on the "..data"
			if event.Op&fsnotify.Write == fsnotify.Write && slices.Contains(vaultConfigFiles, filepath.Clean(event.Name)) {
				slog.Info(fmt.Sprintf("file has changed: %s", event.Name))
				configurations <- []*configFile{parseConfiguration(parser, filepath.Clean(event.Name))}
			} else if event.Op&fsnotify.Create == fsnotify.Create && filepath.Base(event.Name) == "..data" {
				// Every file of the ConfigMap changes at once, send them as one batch
				var batch []*configFile
				for _, fileName := range configFileDirs[filepath.Dir(event.Name)] {
					slog.Info(fmt.Sprintf("ConfigMap has changed, reparsing: %s", fileName))
					batch = append(batch, parseConfiguration(parser, fileName))
				}
				configurations <- batch
			}

		case err := <-watcher.Errors:
			return fmt.Errorf("watcher exited with error: %w", err)
		}
	}
}

func parseConfiguration(parser multiparser.Parser, vaultConfigFile string) *configFile {
	// Read file
	vaultConfig, err := os.ReadFile(vaultConfigFile)
	if err != nil {
		slog.Error(fmt.Sprintf("error reading vault config template: %s", err.Error()))
		os.Exit(1)
	}

	// Replace env templating data
	templater := templater.NewTemplater(templater.DefaultLeftDelimiter, templater.DefaultRightDelimiter)
	buffer, err := templater.EnvTemplate(string(vaultConfig))
	if err != nil {
		slog.Error(fmt.Sprintf("error executing vault config template: %s", err.Error()))
		os.Exit(1)
	}

	// Load raw data into map
	var data map[string]any
	if err := parser.Parse(buffer.Bytes(), &data); err != nil {
		slog.Error(fmt.Sprintf("error parsing vault config file: %v", err))
		os.Exit(1)
	}

	return &configFile{
		Path: vaultConfigFile,
		Data: data,
	}
}

func init() {
	configBoolVar(configureCmd, cfgFatal, false, "Make configuration errors fatal to the configurator")
	configStringSliceVar(configureCmd, cfgVaultConfigFile, []string{internalVault.DefaultConfigFile}, "The filename of the YAML/JSON Vault configuration")
	configBoolVar(configureCmd, cfgDisableMetrics, false, "Disable configurer metrics")
	configIntVar(configureCmd, cfgMaxFailures, 0, "Exit with an error after this many failed attempts in a row (0 retries forever, ignored with --once). Sealed Vault checks count too, so keep it above the polls a slow unseal takes")

	rootCmd.AddCommand(configureCmd)
}
