// SPDX-License-Identifier: MIT OR Apache-2.0

package outputs

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	otlpmetrics "github.com/falcosecurity/falcosidekick/outputs/otlp_metrics"
	"github.com/falcosecurity/falcosidekick/types"
)

// TestUploadS3SendsChecksum covers the integrity value S3 requires on PutObject
// for buckets with Object Lock enabled.
func TestUploadS3SendsChecksum(t *testing.T) {
	var body []byte
	var headerChecksum, trailerChecksum string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		headerChecksum = r.Header.Get("x-amz-checksum-crc32")
		trailerChecksum = r.Header.Get("x-amz-trailer")
		w.Header().Set("ETag", `"5d41402abc4b2a76b9719d911017c592"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	config := &types.Configuration{}
	config.AWS.S3.Bucket = "falcosidekick-test"
	config.AWS.S3.Endpoint = ts.URL

	awscfg := aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("id", "secret", ""),
		HTTPClient:  &http.Client{Transport: &redirectTransport{base: http.DefaultTransport, targetURL: ts.URL}},
	}

	client := &Client{
		OutputType:  "AWS",
		Config:      config,
		AWSConfig:   &awscfg,
		PromStats:   &types.PromStatistics{Outputs: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "outputs_awss3_test_checksum", Help: "test"}, []string{"destination", "status"})},
		OTLPMetrics: &otlpmetrics.OTLPMetrics{Outputs: noopCounter{}},
	}

	var falcoPayload types.FalcoPayload
	require.NoError(t, json.Unmarshal([]byte(falcoTestInput), &falcoPayload))

	client.UploadS3(falcoPayload)

	require.NotEmpty(t, body, "server handler should have received the payload")
	require.True(t, headerChecksum != "" || trailerChecksum != "",
		"PutObject must carry a CRC32 checksum, either as a header or as an aws-chunked trailer")

	if headerChecksum != "" {
		sum := make([]byte, 4)
		binary.BigEndian.PutUint32(sum, crc32.ChecksumIEEE(body))
		require.Equal(t, base64.StdEncoding.EncodeToString(sum), headerChecksum)
	}
}

// TestAWSConfigLoadOptionsUsesStaticKeys covers the documented aws.accesskeyid
// and aws.secretaccesskey settings, which LoadDefaultConfig alone ignores.
func TestAWSConfigLoadOptionsUsesStaticKeys(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "env-id")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	retrieve := func(accessKeyID, secretAccessKey string) aws.Credentials {
		t.Helper()
		config := &types.Configuration{}
		config.AWS.AccessKeyID = accessKeyID
		config.AWS.SecretAccessKey = secretAccessKey
		awscfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsConfigLoadOptions(config)...)
		require.NoError(t, err)
		creds, err := awscfg.Credentials.Retrieve(context.Background())
		require.NoError(t, err)
		return creds
	}

	creds := retrieve("config-id", "config-secret")
	require.Equal(t, "config-id", creds.AccessKeyID)
	require.Equal(t, "config-secret", creds.SecretAccessKey)

	// Without both keys the default chain still applies.
	require.Equal(t, "env-id", retrieve("", "").AccessKeyID)
	require.Equal(t, "env-id", retrieve("config-id", "").AccessKeyID)
}

// TestAWSConfigLoadOptionsUsesRegion covers the documented aws.region setting,
// which LoadDefaultConfig alone reads only from the environment.
func TestAWSConfigLoadOptionsUsesRegion(t *testing.T) {
	t.Setenv("AWS_REGION", "env-region")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))

	for setting, want := range map[string]string{"config-region": "config-region", "": "env-region"} {
		config := &types.Configuration{}
		config.AWS.Region = setting
		awscfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsConfigLoadOptions(config)...)
		require.NoError(t, err)
		require.Equal(t, want, awscfg.Region)
	}
}

// TestNewAWSClientAssumesRole covers the documented aws.rolearn and aws.externalid
// settings, which LoadDefaultConfig alone ignores.
func TestNewAWSClientAssumesRole(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/falcosidekick"

	type stsCall struct{ action, roleARN, externalID, authorization string }
	var calls []stsCall
	denied := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.FormValue("Action")
		calls = append(calls, stsCall{action, r.FormValue("RoleArn"), r.FormValue("ExternalId"), r.Header.Get("Authorization")})
		w.Header().Set("Content-Type", "text/xml")
		switch {
		case action == "AssumeRole" && denied:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`)
		case action == "AssumeRole":
			fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>role-id</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		default:
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult/></GetCallerIdentityResponse>`)
		}
	}))
	defer ts.Close()

	t.Setenv("AWS_ENDPOINT_URL_STS", ts.URL)
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "base-id")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "base-secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	newClient := func(roleARN, externalID string) (*Client, error) {
		calls = nil
		config := &types.Configuration{}
		config.AWS.RoleARN = roleARN
		config.AWS.ExternalID = externalID
		config.AWS.CheckIdentity = true
		return NewAWSClient(config, nil, nil, nil, nil, nil)
	}

	for _, externalID := range []string{"external-id", ""} {
		client, err := newClient(roleARN, externalID)
		require.NoError(t, err)

		// The outputs sign with the credentials of the role, which are requested once.
		creds, err := client.AWSConfig.Credentials.Retrieve(context.Background())
		require.NoError(t, err)
		require.Equal(t, "role-id", creds.AccessKeyID)
		require.Equal(t, "role-token", creds.SessionToken)

		require.Len(t, calls, 2)
		require.Equal(t, "AssumeRole", calls[0].action)
		require.Equal(t, roleARN, calls[0].roleARN)
		require.Equal(t, externalID, calls[0].externalID)
		require.Contains(t, calls[0].authorization, "Credential=base-id/")
		require.Equal(t, "GetCallerIdentity", calls[1].action)
		require.Contains(t, calls[1].authorization, "Credential=role-id/")
	}

	// Without a role the credentials of the default chain are used as they are.
	client, err := newClient("", "external-id")
	require.NoError(t, err)
	creds, err := client.AWSConfig.Credentials.Retrieve(context.Background())
	require.NoError(t, err)
	require.Equal(t, "base-id", creds.AccessKeyID)
	require.Len(t, calls, 1)
	require.Equal(t, "GetCallerIdentity", calls[0].action)

	// A role that cannot be assumed fails the identity check, it does not fall back to the base credentials.
	denied = true
	_, err = newClient(roleARN, "")
	require.Error(t, err)
	require.Len(t, calls, 1)
	require.Equal(t, "AssumeRole", calls[0].action)
}
