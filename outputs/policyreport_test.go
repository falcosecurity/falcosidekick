// SPDX-License-Identifier: MIT OR Apache-2.0

package outputs

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kubefake "k8s.io/client-go/kubernetes/fake"
	wgpolicy "sigs.k8s.io/wg-policy-prototypes/policy-report/pkg/api/wgpolicyk8s.io/v1alpha2"
	crdfake "sigs.k8s.io/wg-policy-prototypes/policy-report/pkg/generated/v1alpha2/clientset/versioned/fake"

	"github.com/falcosecurity/falcosidekick/types"
)

func TestNewResultTimestamp(t *testing.T) {
	var f types.FalcoPayload
	require.Nil(t, json.Unmarshal([]byte(falcoTestInput), &f))

	result := newResult(f)

	// falcoTestInput carries 2001-01-01T01:10:00Z, which is 978311400 seconds
	// since the Unix epoch.
	require.Equal(t, int64(978311400), result.Timestamp.Seconds)
	require.Equal(t, int32(0), result.Timestamp.Nanos)

	// The event time has to survive the round trip into the PolicyReport
	// result: consumers use this field to order events and to decide whether
	// a result is too old to accept.
	require.Equal(t, f.Time.UTC(), time.Unix(result.Timestamp.Seconds, int64(result.Timestamp.Nanos)).UTC())
}

// newPolicyReportTestClient returns a client backed by fake clientsets holding the given namespaces
// and reports.
func newPolicyReportTestClient(namespaces []string, reports ...runtime.Object) (*Client, *crdfake.Clientset) {
	nsObjects := make([]runtime.Object, 0, len(namespaces))
	for _, ns := range namespaces {
		nsObjects = append(nsObjects, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	}
	crdclient := crdfake.NewSimpleClientset(reports...)
	kubeclient := kubefake.NewClientset(nsObjects...)
	config := &types.Configuration{}
	config.PolicyReport.MaxEvents = 1000
	return &Client{
		OutputType:       "PolicyReport",
		Config:           config,
		KubernetesClient: kubeclient,
		Crdclient:        crdclient,
	}, crdclient
}

func resultsWithRules(rules ...string) []wgpolicy.PolicyReportResult {
	results := make([]wgpolicy.PolicyReportResult, 0, len(rules))
	for _, rule := range rules {
		results = append(results, wgpolicy.PolicyReportResult{Rule: rule})
	}
	return results
}

func policyReportIn(namespace string, rules ...string) *wgpolicy.PolicyReport {
	report := newPolicyReport()
	report.Namespace = namespace
	report.Results = resultsWithRules(rules...)
	return report
}

func clusterPolicyReportWith(rules ...string) *wgpolicy.ClusterPolicyReport {
	report := newClusterPolicyReport()
	report.Results = resultsWithRules(rules...)
	return report
}

func rulesOf(results []wgpolicy.PolicyReportResult) []string {
	rules := make([]string, 0, len(results))
	for _, r := range results {
		rules = append(rules, r.Rule)
	}
	return rules
}

// An event for a namespace that no longer exists goes to the default namespace's report, even when
// it has no subject: with a namespace but no pod or resource name, getSubjects returns none.
func TestPolicyReportFallbackForAnEventWithoutSubject(t *testing.T) {
	c, crdclient := newPolicyReportTestClient([]string{defaultNamespace}, policyReportIn(defaultNamespace))

	event := types.FalcoPayload{
		Rule:         "no-subject",
		Priority:     types.Warning,
		Time:         time.Now(),
		OutputFields: map[string]interface{}{k8sNsName: "deleted-namespace"},
	}
	require.NotPanics(t, func() {
		require.NoError(t, c.createOrUpdatePolicyReport(newResult(event), getNamespace(event.OutputFields)))
	})

	report, err := crdclient.Wgpolicyk8sV1alpha2().PolicyReports(defaultNamespace).Get(t.Context(), policyReportName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{"no-subject"}, rulesOf(report.Results))
}

// A report already over MaxEvents (after maxevents was lowered) is trimmed to the newest MaxEvents
// results, not by one result per write.
func TestPolicyReportTrimsToMaxEvents(t *testing.T) {
	c, crdclient := newPolicyReportTestClient([]string{"app"}, policyReportIn("app", "r0", "r1", "r2", "r3", "r4", "r5"))
	c.Config.PolicyReport.MaxEvents = 3

	require.NoError(t, c.createOrUpdatePolicyReport(&wgpolicy.PolicyReportResult{Rule: "new"}, "app"))

	report, err := crdclient.Wgpolicyk8sV1alpha2().PolicyReports("app").Get(t.Context(), policyReportName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r5", "new"}, rulesOf(report.Results))
}

// The same for the ClusterPolicyReport.
func TestClusterPolicyReportTrimsToMaxEvents(t *testing.T) {
	c, crdclient := newPolicyReportTestClient(nil, clusterPolicyReportWith("r0", "r1", "r2", "r3", "r4", "r5"))
	c.Config.PolicyReport.MaxEvents = 3

	require.NoError(t, c.createOrUpdateClusterPolicyReport(&wgpolicy.PolicyReportResult{Rule: "new"}))

	report, err := crdclient.Wgpolicyk8sV1alpha2().ClusterPolicyReports().Get(t.Context(), clusterPolicyReportName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{"r4", "r5", "new"}, rulesOf(report.Results))
}

// maxevents isn't validated, so a negative value must not make the trim panic; like 0, it keeps no
// results.
func TestPolicyReportNegativeMaxEvents(t *testing.T) {
	c, crdclient := newPolicyReportTestClient([]string{"app"}, policyReportIn("app", "r0"))
	c.Config.PolicyReport.MaxEvents = -1

	require.NotPanics(t, func() {
		require.NoError(t, c.createOrUpdatePolicyReport(&wgpolicy.PolicyReportResult{Rule: "new"}, "app"))
	})

	report, err := crdclient.Wgpolicyk8sV1alpha2().PolicyReports("app").Get(t.Context(), policyReportName, metav1.GetOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Results)
}
