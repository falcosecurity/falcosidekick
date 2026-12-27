// SPDX-License-Identifier: MIT OR Apache-2.0

package outputs

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/PagerDuty/go-pagerduty"
	"go.opentelemetry.io/otel/attribute"

	"github.com/falcosecurity/falcosidekick/internal/pkg/utils"
	"github.com/falcosecurity/falcosidekick/types"
)

const EUEndpoint string = "https://events.eu.pagerduty.com"

// PagerdutyPost posts alert event to Pagerduty
func (c *Client) PagerdutyPost(falcopayload types.FalcoPayload) {
	c.Stats.Pagerduty.Add(Total, 1)

	event := createPagerdutyEvent(falcopayload, c.Config.Pagerduty)

	var err error
	if strings.ToLower(c.Config.Pagerduty.Region) == "eu" {
		client := pagerduty.NewClient("", pagerduty.WithV2EventsAPIEndpoint(EUEndpoint))
		client.HTTPClient = http.DefaultClient
		_, err = client.ManageEventWithContext(context.Background(), &event)
	} else {
		_, err = pagerduty.ManageEventWithContext(context.Background(), event)
	}
	if err != nil {
		go c.CountMetric(Outputs, 1, []string{"output:pagerduty", "status:error"})
		c.Stats.Pagerduty.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "pagerduty", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "pagerduty"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType, err.Error())
		return
	}

	go c.CountMetric(Outputs, 1, []string{"output:pagerduty", "status:ok"})
	c.Stats.Pagerduty.Add(OK, 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "pagerduty", "status": OK}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "pagerduty"),
		attribute.String("status", OK)).Inc()
	utils.Log(utils.InfoLvl, c.OutputType, "Create Incident OK")
}

func createPagerdutyEvent(falcopayload types.FalcoPayload, config types.PagerdutyConfig) pagerduty.V2Event {
	details := make(map[string]interface{}, len(falcopayload.OutputFields)+4)
	details["rule"] = falcopayload.Rule
	details["priority"] = falcopayload.Priority.String()
	details["source"] = falcopayload.Source
	if len(falcopayload.Hostname) != 0 {
		falcopayload.OutputFields[Hostname] = falcopayload.Hostname
	}
	if len(falcopayload.Tags) != 0 {
		sort.Strings(falcopayload.Tags)
		details["tags"] = strings.Join(falcopayload.Tags, ", ")
	}
	event := pagerduty.V2Event{
		RoutingKey: config.RoutingKey,
		Action:     "trigger",
		Payload: &pagerduty.V2Payload{
			Source:    "falco",
			Summary:   falcopayload.Output,
			Severity:  "critical",
			Timestamp: falcopayload.Time.Format(time.RFC3339),
			Details:   falcopayload.OutputFields,
		},
	}
	return event
}
