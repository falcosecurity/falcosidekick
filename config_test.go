// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	kingpin "github.com/alecthomas/kingpin/v2"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/falcosidekick/types"
)

// TestTelegramMessageThreadIDDefaultRegistered guards against regression of #1283:
// the MessageThreadID env var (TELEGRAM_MESSAGETHREADID) and yaml key
// (telegram.messagethreadid) only bind to Configuration.Telegram.MessageThreadID
// when the key is registered in outputDefaults so viper's AutomaticEnv knows about it.
func TestTelegramMessageThreadIDDefaultRegistered(t *testing.T) {
	telegramDefaults, ok := outputDefaults["Telegram"]
	require.True(t, ok, "outputDefaults must contain Telegram entry")
	_, present := telegramDefaults["MessageThreadID"]
	require.True(t, present, "outputDefaults[\"Telegram\"] must register MessageThreadID for viper env binding to work")
}

// TestTelegramMessageThreadIDEnvBinding exercises the same viper setup getConfig()
// uses (SetDefault from outputDefaults + AutomaticEnv with "." -> "_" replacer) and
// confirms TELEGRAM_MESSAGETHREADID flows into Configuration.Telegram.MessageThreadID.
// Without the outputDefaults entry this test fails: viper's AutomaticEnv only binds
// keys it has seen via SetDefault during Unmarshal.
func TestTelegramMessageThreadIDEnvBinding(t *testing.T) {
	t.Setenv("TELEGRAM_MESSAGETHREADID", "4")

	v := viper.New()
	for prefix, m := range outputDefaults {
		for key, val := range m {
			v.SetDefault(prefix+"."+key, val)
		}
	}
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	c := &types.Configuration{}
	require.NoError(t, v.Unmarshal(c))
	require.Equal(t, "4", c.Telegram.MessageThreadID)
}

// TestAlertmanagerDefaultDropEventThresholds checks that the registered default
// for alertmanager.dropeventthresholds parses into the documented list of
// thresholds, each with a valid Falco priority.
func TestAlertmanagerDefaultDropEventThresholds(t *testing.T) {
	def, ok := outputDefaults["Alertmanager"]["DropEventThresholds"].(string)
	require.True(t, ok, "outputDefaults[\"Alertmanager\"] must register DropEventThresholds as a string")

	require.Equal(t, []types.ThresholdConfig{
		{Value: 10000, Priority: types.Critical},
		{Value: 1000, Priority: types.Critical},
		{Value: 100, Priority: types.Critical},
		{Value: 10, Priority: types.Warning},
		{Value: 1, Priority: types.Warning},
	}, parseDropEventThresholds(def))
}

// TestEnvVarsReachConfig covers documented env vars that were ignored because
// getConfig() never registered their key with viper, and AutomaticEnv only
// binds registered keys.
func TestEnvVarsReachConfig(t *testing.T) {
	tests := []struct {
		env   string
		value string
		got   func(*types.Configuration) any
	}{
		{"YANDEX_S3_MINIMUMPRIORITY", "warning", func(c *types.Configuration) any { return c.Yandex.S3.MinimumPriority }},
		{"NATS_MINIMUMPRIORITY", "error", func(c *types.Configuration) any { return c.Nats.MinimumPriority }},
		{"STAN_MINIMUMPRIORITY", "critical", func(c *types.Configuration) any { return c.Stan.MinimumPriority }},
		{"WAVEFRONT_FLUSHINTERVALSECONDS", "5", func(c *types.Configuration) any { return c.Wavefront.FlushIntervalSeconds }},
	}
	for _, tc := range tests {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv(tc.env, tc.value)

			require.Equal(t, tc.value, fmt.Sprint(tc.got(loadConfig(t))))
		})
	}
}

// TestEnvVarsReachEmptySections covers a config file that names a section and
// leaves it empty, as config_example.yaml does.
func TestEnvVarsReachEmptySections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("webhook:\n  # address: \"\"\naws:\n  sqs:\n    # url: \"\"\n"), 0o600))
	t.Setenv("WEBHOOK_ADDRESS", "http://webhook.example.com")
	t.Setenv("AWS_SQS_URL", "https://sqs.example.com/queue")

	c := loadConfig(t, "-c", path)
	require.Equal(t, "http://webhook.example.com", c.Webhook.Address)
	require.Equal(t, "POST", c.Webhook.Method, "the defaults of an empty section stay")
	require.Equal(t, "https://sqs.example.com/queue", c.AWS.SQS.URL)
}

// loadConfig runs getConfig with the given arguments. getConfig parses os.Args
// with the global kingpin parser, which rejects the test flags.
func loadConfig(t *testing.T, flags ...string) *types.Configuration {
	t.Helper()
	args, cmdLine := os.Args, kingpin.CommandLine
	os.Args, kingpin.CommandLine = append([]string{"falcosidekick"}, flags...), kingpin.New("falcosidekick", "")
	t.Cleanup(func() { os.Args, kingpin.CommandLine = args, cmdLine })
	return getConfig()
}
