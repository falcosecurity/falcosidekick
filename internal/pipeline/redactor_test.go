// Copyright (C) 2026 The Falco Authors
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
//
// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/falcosidekick/internal/domain/event"
	"github.com/falcosecurity/falcosidekick/internal/domain/output"
)

func TestNewRedactorDisabled(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{Enabled: false, BuiltinRules: true, Mask: "[REDACTED]"})
	require.NoError(t, err)
	assert.Nil(t, r)
}

func TestNewRedactorInvalidPattern(t *testing.T) {
	_, err := newRedactor(output.RedactionConfig{
		Enabled: true,
		Mask:    "[REDACTED]",
		Rules:   []output.RedactionRule{{Name: "bad", Pattern: "(unclosed"}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad")
	assert.NotContains(t, err.Error(), "(unclosed", "the pattern is not echoed")
}

func TestRedactorRules(t *testing.T) {
	tests := []struct {
		name  string
		mask  string
		input string
		want  string
		rule  output.RedactionRule
	}{
		{
			name:  "capture group is masked",
			rule:  output.RedactionRule{Name: "pg", Pattern: `postgresql://[^:/]+:([^@]+)@`},
			mask:  "*****",
			input: "psql postgresql://appuser:EAzndiaZ@db.internal:5432/appdb",
			want:  "psql postgresql://appuser:*****@db.internal:5432/appdb",
		},
		{
			name:  "keep leaves a prefix",
			rule:  output.RedactionRule{Name: "pg", Pattern: `postgresql://[^:/]+:([^@]+)@`, Keep: 2},
			mask:  "*****",
			input: "psql postgresql://appuser:EAzndiaZ@db.internal:5432/appdb",
			want:  "psql postgresql://appuser:EA*****@db.internal:5432/appdb",
		},
		{
			name:  "keep never shows a short secret whole",
			rule:  output.RedactionRule{Name: "pw", Pattern: `--password=(\S+)`, Keep: 4},
			mask:  "*",
			input: "app --password=abcd",
			want:  "app --password=*",
		},
		{
			name:  "keep counts characters, not bytes",
			rule:  output.RedactionRule{Name: "pw", Pattern: `--password=(\S+)`, Keep: 2},
			mask:  "*",
			input: "app --password=éèsecret",
			want:  "app --password=éè*",
		},
		{
			name:  "whole match without a group",
			rule:  output.RedactionRule{Name: "tok", Pattern: `tok_[a-z0-9]+`},
			mask:  "[REDACTED]",
			input: "a tok_abc123 and tok_def456",
			want:  "a [REDACTED] and [REDACTED]",
		},
		{
			name:  "optional group that did not match masks the whole match",
			rule:  output.RedactionRule{Name: "opt", Pattern: `key(=(\w+))?`},
			mask:  "X",
			input: "key",
			want:  "X",
		},
		{
			name:  "no match leaves the text alone",
			rule:  output.RedactionRule{Name: "tok", Pattern: `tok_[a-z0-9]+`},
			mask:  "X",
			input: "nothing to see",
			want:  "nothing to see",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := newRedactor(output.RedactionConfig{Enabled: true, Mask: tt.mask, Rules: []output.RedactionRule{tt.rule}})
			require.NoError(t, err)
			assert.Equal(t, tt.want, r.redact(tt.input))
		})
	}
}

func TestRedactorBuiltinRules(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{Enabled: true, BuiltinRules: true, Mask: "***"})
	require.NoError(t, err)

	got := r.redact("aws s3 ls with AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE set")
	assert.NotContains(t, got, "AKIARZPUZDIKQEXAMPLE")
	assert.Contains(t, got, "***")
	assert.Equal(t, "ls -la /tmp", r.redact("ls -la /tmp"))
	assert.Equal(t, got, r.redact(got), "redacting twice changes nothing")
}

func TestRedactorBuiltinRulesOff(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{
		Enabled: true,
		Mask:    "X",
		Rules:   []output.RedactionRule{{Name: "tok", Pattern: `tok_\w+`}},
	})
	require.NoError(t, err)
	in := "AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE tok_abc"
	assert.Equal(t, "AWS_ACCESS_KEY_ID=AKIARZPUZDIKQEXAMPLE X", r.redact(in))
}

func TestRedactorNestedFields(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{
		Enabled: true,
		Mask:    "X",
		Rules:   []output.RedactionRule{{Name: "pw", Pattern: `--password=(\S+)`}},
	})
	require.NoError(t, err)
	evt := &event.Event{OutputFields: map[string]any{
		"list": []any{"--password=topsecret", "plain", int64(3)},
		"obj":  map[string]any{"a": "--password=hunter2", "b": []any{"--password=zzz"}},
	}}
	r.redactEvent(evt)
	assert.Equal(t, []any{"--password=X", "plain", int64(3)}, evt.OutputFields["list"])
	assert.Equal(t, map[string]any{"a": "--password=X", "b": []any{"--password=X"}}, evt.OutputFields["obj"])
}

func TestEnricherRedactsOutputAndFields(t *testing.T) {
	cfg := testEnricherConfig()
	cfg.TemplatedFields = map[string]string{"copy": `{{ index . "proc.cmdline" }}`}
	cfg.Redaction = output.RedactionConfig{
		Enabled: true,
		Mask:    "*****",
		Rules:   []output.RedactionRule{{Name: "pg", Pattern: `postgresql://[^:/]+:([^@]+)@`}},
	}
	e, err := NewEnricher(cfg)
	require.NoError(t, err)

	evt := newTestEvent()
	evt.Output = "Database client run (cmdline=psql postgresql://app:EAzndiaZ@db:5432/appdb)"
	evt.OutputFields["proc.cmdline"] = "psql postgresql://app:EAzndiaZ@db:5432/appdb"
	evt.OutputFields["proc.pid"] = int64(42)
	evt.OutputFields["list"] = []any{"psql postgresql://app:EAzndiaZ@db:5432/appdb", "plain"}
	e.Enrich(evt)
	assert.Equal(t, []any{"psql postgresql://app:*****@db:5432/appdb", "plain"}, evt.OutputFields["list"])

	assert.Equal(t, "Database client run (cmdline=psql postgresql://app:*****@db:5432/appdb)", evt.Output)
	assert.Equal(t, "psql postgresql://app:*****@db:5432/appdb", evt.OutputFields["proc.cmdline"])
	assert.Equal(t, "psql postgresql://app:*****@db:5432/appdb", evt.OutputFields["copy"], "a templated copy is redacted too")
	assert.Equal(t, int64(42), evt.OutputFields["proc.pid"])
	assert.Equal(t, "bash", evt.OutputFields["proc.name"])
}

func TestRedactorKeepsFalcoTimestamp(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{Enabled: true, BuiltinRules: true, Mask: "[REDACTED]"})
	require.NoError(t, err)

	tests := []struct{ name, in, want string }{
		{
			name: "plain time",
			in:   "16:31:56.746609046: Error File below a known binary directory opened for writing (user=root command=touch /bin/hack file=/bin/hack)",
			want: "16:31:56.746609046: Error File below a known binary directory opened for writing (user=root command=touch /bin/hack file=/bin/hack)",
		},
		{
			name: "iso 8601",
			in:   "2026-12-03T16:31:56.746609046+0000: Error File below a known binary directory opened for writing (user=root file=/bin/hack)",
			want: "2026-12-03T16:31:56.746609046+0000: Error File below a known binary directory opened for writing (user=root file=/bin/hack)",
		},
		{
			name: "secret after the time is still masked",
			in:   "16:31:56.746609046: Warning key AKIARZPUZDIKQEXAMPLE used",
			want: "16:31:56.746609046: Warning key [REDACTED] used",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, r.redactOutput(tt.in))
		})
	}
}

func TestRedactorBuiltinOverlaps(t *testing.T) {
	r, err := newRedactor(output.RedactionConfig{Enabled: true, BuiltinRules: true, Mask: "[REDACTED]"})
	require.NoError(t, err)

	stripe := "sk_" + "live_" + "51H8abcdefghijklmnopqrstuvwx"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	got := r.redact(stripe + jwt)
	assert.Equal(t, "[REDACTED]", got, "a stripe key right before a jwt")

	slack := "https://hooks." + "slack.com/services/" + "T00000000/B00000000/" + "XXXXXXXXXXXXXXXXXXXXXXXX"
	got = r.redact(slack + "AKIARZPUZDIKQEXAMPLE")
	assert.NotContains(t, got, "RZPUZDIKQEXAMPLE")
	assert.NotContains(t, got, "hooks.slack.com")
}

func TestRedactorBuiltinRulesRunFirst(t *testing.T) {
	newWithRule := func(pattern string, keep int) *redactor {
		r, err := newRedactor(output.RedactionConfig{
			Enabled:      true,
			BuiltinRules: true,
			Mask:         "[REDACTED]",
			Rules:        []output.RedactionRule{{Name: "rule", Pattern: pattern, Keep: keep}},
		})
		require.NoError(t, err)
		return r
	}

	r := newWithRule(`--password=(\S+)`, 2)
	assert.Equal(t,
		"mysql -u app --password=EA[REDACTED] appdb",
		r.redact("mysql -u app --password=EAzndiaZ appdb"))
	assert.Equal(t,
		"mysql -u app --password=EA[REDACTED] appdb key=[REDACTED]",
		r.redact("mysql -u app --password=EAzndiaZ appdb key=AKIARZPUZDIKQEXAMPLE"),
		"built-in rules still apply to the rest of the text")

	r = newWithRule(`://([^:@/]+)[:@]`, 0)
	assert.Equal(t,
		"psql postgresql://[REDACTED]:[REDACTED]@db:5432/appdb",
		r.redact("psql postgresql://app:EAzndiaZ@db:5432/appdb"),
		"a rule on the user must not leave the password in clear")

	r = newWithRule(`(?i)key\s*[=:]\s*(\w+)`, 0)
	out := r.redact("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	assert.NotContains(t, out, "K7MDENG")
	assert.NotContains(t, out, "wJalrXUtnFEMI")
	assert.NotContains(t, out, "bPxRfiCYEXAMPLEKEY")

	r = newWithRule(`postgresql://[^:/]+:([^@]+)@`, 2)
	assert.Equal(t,
		"psql postgresql://app:[REDACTED]@db:5432/appdb",
		r.redact("psql postgresql://app:EAzndiaZ@db:5432/appdb"),
		"keep is skipped on a secret the built-in rules already masked")
}
