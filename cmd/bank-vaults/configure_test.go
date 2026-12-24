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
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jpillora/backoff"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeVault records the calls in order. Sealed fails sealedErrs times, then
// returns the scripted values, then false; Configure fails for the failing
// paths.
type fakeVault struct {
	calls      []string
	sealedErrs int
	sealed     []bool
	failing    map[string]bool
	onLoad     func()
}

func (f *fakeVault) LoadConfig(path string, _ map[string]any) error {
	f.calls = append(f.calls, "load:"+path)
	if f.onLoad != nil {
		f.onLoad()
	}

	return nil
}

func (f *fakeVault) Sealed() (bool, error) {
	if f.sealedErrs > 0 {
		f.sealedErrs--
		f.calls = append(f.calls, "sealed:error")

		return false, errors.New("sealed check failed")
	}
	sealed := false
	if len(f.sealed) > 0 {
		sealed, f.sealed = f.sealed[0], f.sealed[1:]
	}
	f.calls = append(f.calls, fmt.Sprintf("sealed:%t", sealed))

	return sealed, nil
}

func (f *fakeVault) Configure(_ context.Context, path string) error {
	f.calls = append(f.calls, "configure:"+path)
	if f.failing[path] {
		return errors.New("configure failed")
	}

	return nil
}

func runBatches(v *fakeVault, opts applyOptions, batches ...[]*configFile) error {
	configurations := make(chan []*configFile, len(batches))
	for _, batch := range batches {
		configurations <- batch
	}
	close(configurations)

	if opts.backoff == nil {
		opts.backoff = &backoff.Backoff{Min: time.Millisecond, Max: time.Second, Factor: 2}
	}

	return processBatches(context.Background(), v, configurations, opts)
}

// runRounds queues each batch only once the previous one is being applied, so
// that they are not merged and every batch is a round of its own.
func runRounds(v *fakeVault, opts applyOptions, rounds ...[]*configFile) error {
	configurations := make(chan []*configFile, 1)
	configurations <- rounds[0]
	next, closed := rounds[1:], false
	v.onLoad = func() {
		if closed || len(configurations) > 0 {
			return
		}
		if len(next) == 0 {
			close(configurations)
			closed = true

			return
		}
		configurations <- next[0]
		next = next[1:]
	}

	if opts.backoff == nil {
		opts.backoff = &backoff.Backoff{Min: time.Millisecond, Max: time.Second, Factor: 2}
	}

	return processBatches(context.Background(), v, configurations, opts)
}

// daemon returns the options of the daemon mode, recording the retries.
func daemon(v *fakeVault) applyOptions {
	return applyOptions{retry: func(paths []string, delay time.Duration) {
		v.calls = append(v.calls, fmt.Sprintf("retry:%s:%s", strings.Join(paths, ","), delay))
	}}
}

// Every file of a batch is loaded before the first one is applied, so that it
// does not purge what the following ones declare.
func TestProcessBatchesLoadsEveryFileBeforeApplying(t *testing.T) {
	v := &fakeVault{}
	err := runBatches(v, daemon(v), []*configFile{{Path: "a.yml"}, {Path: "b.yml"}})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml",
		"sealed:false", "configure:a.yml",
		"sealed:false", "configure:b.yml",
	}, v.calls)
}

// The batches already queued are loaded with the current one, and a file
// queued twice is applied once: Configure applies its latest version.
func TestProcessBatchesMergesQueuedBatches(t *testing.T) {
	v := &fakeVault{}
	err := runBatches(v, daemon(v),
		[]*configFile{{Path: "a.yml"}},
		[]*configFile{{Path: "b.yml"}},
		[]*configFile{{Path: "a.yml"}},
	)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml", "load:a.yml",
		"sealed:false", "configure:a.yml",
		"sealed:false", "configure:b.yml",
	}, v.calls)
}

// A file is configured only once Vault is unsealed.
func TestProcessBatchesWaitsForUnseal(t *testing.T) {
	v := &fakeVault{sealed: []bool{true, true}}
	err := runBatches(v, daemon(v), []*configFile{{Path: "a.yml"}})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml",
		"sealed:true", "sealed:true", "sealed:false", "configure:a.yml",
	}, v.calls)
}

// The daemon retries the failed files of a round together with the backoff,
// which any success resets.
func TestProcessBatchesRetriesInDaemonMode(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true, "c.yml": true}}
	err := runBatches(v, daemon(v), []*configFile{{Path: "a.yml"}, {Path: "b.yml"}, {Path: "c.yml"}})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml", "load:c.yml",
		"sealed:false", "configure:a.yml",
		"sealed:false", "configure:b.yml",
		"sealed:false", "configure:c.yml",
		"retry:a.yml,c.yml:1ms",
	}, v.calls)
}

// With --once the channel is closed: a failed file is not retried, the other
// files are still applied, and the run fails at the end.
func TestProcessBatchesOnceFailsWithoutRetrying(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true}}
	err := runBatches(v, applyOptions{}, []*configFile{{Path: "a.yml"}, {Path: "b.yml"}})

	require.Error(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml",
		"sealed:false", "configure:a.yml",
		"sealed:false", "configure:b.yml",
	}, v.calls)
}

// With --fatal the first failed file stops the run.
func TestProcessBatchesFatalStopsAtFirstFailure(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true}}
	opts := daemon(v)
	opts.fatal = true
	err := runBatches(v, opts, []*configFile{{Path: "a.yml"}, {Path: "b.yml"}})

	require.Error(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml",
		"sealed:false", "configure:a.yml",
	}, v.calls)
}

// With --max-failures the daemon gives up after that many failed rounds in a
// row, however many files fail in each round.
func TestProcessBatchesMaxFailuresCountsRounds(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true}}
	opts := daemon(v)
	opts.maxFailures = 3
	err := runRounds(v, opts, []*configFile{{Path: "a.yml"}}, []*configFile{{Path: "a.yml"}})
	require.NoError(t, err, "two failed rounds stay under the limit")
	assert.Equal(t, []string{
		"load:a.yml", "sealed:false", "configure:a.yml", "retry:a.yml:1ms",
		"load:a.yml", "sealed:false", "configure:a.yml", "retry:a.yml:2ms",
	}, v.calls)

	files := []*configFile{{Path: "a.yml"}, {Path: "b.yml"}, {Path: "c.yml"}, {Path: "d.yml"}}
	v = &fakeVault{failing: map[string]bool{"a.yml": true, "b.yml": true, "c.yml": true, "d.yml": true}}
	configurations := make(chan []*configFile, 1)
	configurations <- files
	retries := 0
	opts = applyOptions{
		maxFailures: 3,
		backoff:     &backoff.Backoff{Min: time.Millisecond, Max: time.Second, Factor: 2},
		retry: func(paths []string, _ time.Duration) {
			retries++
			assert.Len(t, paths, len(files))
			configurations <- files
		},
	}

	err = processBatches(context.Background(), v, configurations, opts)
	require.ErrorIs(t, err, errGaveUp)
	require.ErrorContains(t, err, "after 3 failed attempts in a row")
	assert.Equal(t, 2, retries)
	configures := 0
	for _, call := range v.calls {
		if strings.HasPrefix(call, "configure:") {
			configures++
		}
	}
	assert.Equal(t, 3*len(files), configures)
}

// A round without failures resets the count of failures in a row.
func TestProcessBatchesMaxFailuresResetsOnSuccess(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true}}
	opts := daemon(v)
	opts.maxFailures = 2
	err := runRounds(v, opts,
		[]*configFile{{Path: "a.yml"}},
		[]*configFile{{Path: "b.yml"}},
		[]*configFile{{Path: "a.yml"}},
	)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "sealed:false", "configure:a.yml", "retry:a.yml:1ms",
		"load:b.yml", "sealed:false", "configure:b.yml",
		"load:a.yml", "sealed:false", "configure:a.yml", "retry:a.yml:1ms",
	}, v.calls)
}

// A sealed Vault and failed sealed checks count against --max-failures too.
func TestProcessBatchesMaxFailuresCountsSealedChecks(t *testing.T) {
	v := &fakeVault{sealed: []bool{true, true, true}}
	opts := daemon(v)
	opts.maxFailures = 2
	err := runBatches(v, opts, []*configFile{{Path: "a.yml"}})

	require.ErrorIs(t, err, errGaveUp)
	require.ErrorContains(t, err, "vault is sealed")
	assert.Equal(t, []string{"load:a.yml", "sealed:true", "sealed:true"}, v.calls)

	v = &fakeVault{sealedErrs: 3}
	opts = daemon(v)
	opts.maxFailures = 2
	err = runBatches(v, opts, []*configFile{{Path: "a.yml"}})

	require.ErrorIs(t, err, errGaveUp)
	require.ErrorContains(t, err, "sealed check failed")
	assert.Equal(t, []string{"load:a.yml", "sealed:error", "sealed:error"}, v.calls)
}

// Sealed polls at startup don't add up with a failed round once Vault is
// found unsealed.
func TestProcessBatchesMaxFailuresUnsealResetsSealedChecks(t *testing.T) {
	v := &fakeVault{sealedErrs: 1, sealed: []bool{true, true, true}, failing: map[string]bool{"a.yml": true}}
	opts := daemon(v)
	opts.maxFailures = 5
	err := runBatches(v, opts, []*configFile{{Path: "a.yml"}})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "sealed:error", "sealed:true", "sealed:true", "sealed:true", "sealed:false",
		"configure:a.yml", "retry:a.yml:1ms",
	}, v.calls)

	// Each file finds Vault sealed once: without the reset the second sealed
	// poll would reach the limit.
	v = &fakeVault{sealed: []bool{true, false, true, false}}
	opts = daemon(v)
	opts.maxFailures = 2
	err = runBatches(v, opts, []*configFile{{Path: "a.yml"}, {Path: "b.yml"}})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml",
		"sealed:true", "sealed:false", "configure:a.yml",
		"sealed:true", "sealed:false", "configure:b.yml",
	}, v.calls)
}

// A round where one file succeeds and another fails still counts as failed.
func TestProcessBatchesMaxFailuresCountsMixedRounds(t *testing.T) {
	v := &fakeVault{failing: map[string]bool{"a.yml": true}}
	opts := daemon(v)
	opts.maxFailures = 2
	err := runRounds(v, opts,
		[]*configFile{{Path: "a.yml"}, {Path: "b.yml"}},
		[]*configFile{{Path: "a.yml"}, {Path: "b.yml"}},
	)

	require.ErrorIs(t, err, errGaveUp)
	require.ErrorContains(t, err, "after 2 failed attempts in a row")
}

// --once ignores --max-failures: every file is applied and the run fails at
// the end.
func TestProcessBatchesOnceIgnoresMaxFailures(t *testing.T) {
	v := &fakeVault{sealed: []bool{true}, failing: map[string]bool{"a.yml": true, "b.yml": true}}
	err := runBatches(v, applyOptions{maxFailures: 1},
		[]*configFile{{Path: "a.yml"}, {Path: "b.yml"}, {Path: "c.yml"}})

	require.Error(t, err)
	require.NotErrorIs(t, err, errGaveUp)
	assert.Equal(t, []string{
		"load:a.yml", "load:b.yml", "load:c.yml",
		"sealed:true", "sealed:false", "configure:a.yml",
		"sealed:false", "configure:b.yml",
		"sealed:false", "configure:c.yml",
	}, v.calls)
}
