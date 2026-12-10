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
	"fmt"
	"regexp"
	"strings"

	"github.com/docker/portcullis"

	"github.com/falcosecurity/falcosidekick/internal/domain/event"
	"github.com/falcosecurity/falcosidekick/internal/domain/output"
)

// redactor masks secrets in an event before it reaches any output.
type redactor struct {
	mask    string
	rules   []redactionRule
	builtin bool
}

type redactionRule struct {
	re   *regexp.Regexp
	keep int
}

// newRedactor returns nil when redaction is disabled.
func newRedactor(cfg output.RedactionConfig) (*redactor, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	r := &redactor{mask: cfg.Mask, builtin: cfg.BuiltinRules}
	for _, rule := range cfg.Rules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("enricher: redaction rule %q: invalid pattern", rule.Name)
		}
		r.rules = append(r.rules, redactionRule{re: re, keep: rule.Keep})
	}
	return r, nil
}

// timePrefix matches the event time Falco puts at the start of output, e.g. "16:31:56.746609046: " or
// "2026-12-03T16:31:56.746609046+0000: ". Its nanoseconds look like a US SSN to the built-in rules.
var timePrefix = regexp.MustCompile(`^(?:\d{4}-\d{2}-\d{2}T)?\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?: `)

func (r *redactor) redactEvent(evt *event.Event) {
	evt.Output = r.redactOutput(evt.Output)
	for k, v := range evt.OutputFields {
		evt.OutputFields[k] = r.redactValue(v)
	}
}

// redactOutput redacts an output line without touching the leading event time.
func (r *redactor) redactOutput(s string) string {
	prefix := timePrefix.FindString(s)
	return prefix + r.redact(s[len(prefix):])
}

// redactValue redacts strings inside output fields, including lists and nested objects.
func (r *redactor) redactValue(v any) any {
	switch typed := v.(type) {
	case string:
		return r.redact(typed)
	case []any:
		for i := range typed {
			typed[i] = r.redactValue(typed[i])
		}
	case map[string]any:
		for k, item := range typed {
			typed[k] = r.redactValue(item)
		}
	}
	return v
}

// redact applies the built-in rules to the whole string, then the user rules to the result,
// so a user rule never takes away the context a built-in rule needs.
func (r *redactor) redact(s string) string {
	if s == "" {
		return s
	}
	s = r.redactBuiltin(s)
	for _, rule := range r.rules {
		s = rule.apply(s, r.mask)
	}
	return s
}

// apply masks the first capture group of every match, or the whole match when the pattern has no group.
// keep is skipped on a secret that already holds the mask.
func (rule redactionRule) apply(s, mask string) string {
	idx := rule.re.FindAllStringSubmatchIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	var b strings.Builder
	cursor := 0
	for _, m := range idx {
		start, end := m[0], m[1]
		if len(m) >= 4 && m[2] >= 0 {
			start, end = m[2], m[3]
		}
		if end <= start {
			continue
		}
		if !strings.Contains(s[start:end], mask) {
			start += keepPrefixLen(s[start:end], rule.keep)
		}
		_, _ = b.WriteString(s[cursor:start])
		_, _ = b.WriteString(mask)
		cursor = end
	}
	_, _ = b.WriteString(s[cursor:])
	return b.String()
}

// redactBuiltin masks the built-in matches. portcullis.Redact merges overlapping matches,
// so two secrets back to back are both masked.
func (r *redactor) redactBuiltin(s string) string {
	if !r.builtin || s == "" {
		return s
	}
	return strings.ReplaceAll(portcullis.Redact(s), portcullis.Marker, r.mask)
}

// keepPrefixLen returns the byte length of the first keep characters of secret.
// It keeps nothing when the secret is not longer than keep, so a short secret is never shown whole.
func keepPrefixLen(secret string, keep int) int {
	if keep <= 0 {
		return 0
	}
	n := 0
	for i := range secret {
		if n == keep {
			return i
		}
		n++
	}
	return 0
}
