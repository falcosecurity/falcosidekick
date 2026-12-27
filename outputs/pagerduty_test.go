// SPDX-License-Identifier: MIT OR Apache-2.0

package outputs

import (
	"encoding/json"
	"expvar"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/PagerDuty/go-pagerduty"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	otlpmetrics "github.com/falcosecurity/falcosidekick/outputs/otlp_metrics"
	"github.com/falcosecurity/falcosidekick/types"
)

func TestPagerdutyPayload(t *testing.T) {
	var falcoTestInput = `{"output":"This is a test from falcosidekick","priority":"Debug","rule":"Test rule","hostname":"test-host","time":"2001-01-01T01:10:00Z","output_fields": {"hostname": "test-host", "proc.name":"falcosidekick", "proc.tty": 1234}}`
	var excpectedOutput = pagerduty.V2Event{
		RoutingKey: "",
		Action:     "trigger",
		Payload: &pagerduty.V2Payload{
			Summary:   "This is a test from falcosidekick",
			Source:    "falco",
			Severity:  "critical",
			Timestamp: "2001-01-01T01:10:00Z",
			Component: "",
			Group:     "",
			Class:     "",
			Details: map[string]interface{}{
				"hostname":  "test-host",
				"proc.name": "falcosidekick",
				"proc.tty":  float64(1234),
			},
		},
	}

	var f types.FalcoPayload
	json.Unmarshal([]byte(falcoTestInput), &f)

	event := createPagerdutyEvent(f, types.PagerdutyConfig{})

	require.Equal(t, excpectedOutput, event)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestPagerdutyPostUsesRegionEndpoint(t *testing.T) {
	var requestURL string
	transport := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = transport })
	http.DefaultClient.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		requestURL = req.URL.String()
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(strings.NewReader(`{"status":"success"}`))}, nil
	})

	promStats := &types.PromStatistics{Outputs: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "pagerduty_region_test", Help: "test"}, []string{"destination", "status"})} //nolint:goconst // label names of the production outputs CounterVec

	for region, expected := range map[string]string{
		"":   "https://events.pagerduty.com/v2/enqueue",
		"us": "https://events.pagerduty.com/v2/enqueue",
		"eu": "https://events.eu.pagerduty.com/v2/enqueue",
	} {
		t.Run("region "+region, func(t *testing.T) {
			stats := &types.Statistics{Pagerduty: new(expvar.Map)}
			client := &Client{
				Config:      &types.Configuration{Pagerduty: types.PagerdutyConfig{Region: region}},
				Stats:       stats,
				PromStats:   promStats,
				OTLPMetrics: &otlpmetrics.OTLPMetrics{Outputs: noopCounter{}},
			}

			var falcoPayload types.FalcoPayload
			require.NoError(t, json.Unmarshal([]byte(falcoTestInput), &falcoPayload))
			client.PagerdutyPost(falcoPayload)

			require.Equal(t, expected, requestURL)
			require.Equal(t, int64(1), getExpvarInt64(t, stats.Pagerduty, OK))
		})
	}
}
