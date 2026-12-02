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

package awss3

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"

	"github.com/falcosecurity/falcosidekick/internal/domain/event"
	"github.com/falcosecurity/falcosidekick/internal/domain/output"
	"github.com/falcosecurity/falcosidekick/internal/outputs/shared"
	sharedaws "github.com/falcosecurity/falcosidekick/internal/outputs/shared/aws"
	"github.com/falcosecurity/falcosidekick/internal/utils"
)

const (
	name            = "awss3"
	opPutObject     = "PutObject"
	opHeadBucket    = "HeadBucket"
	suggestedPrefix = "falco"
	// keyTime is basic ISO 8601: object keys stay free of ':', which some S3 clients and tools must escape.
	keyTime = "20060102T150405.000000000Z"

	contentTypeJSON   = "application/json"
	contentTypeNDJSON = "application/x-ndjson"
	checksumNone      = "none"
)

// bucketPattern also accepts the dotted names some S3-compatible stores allow.
var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

var cannedACLs = func() []string {
	acls := s3types.ObjectCannedACL("").Values()
	values := make([]string, 0, len(acls))
	for _, v := range acls {
		values = append(values, string(v))
	}
	return values
}()

var checksumAlgorithms = func() []string {
	algs := s3types.ChecksumAlgorithm("").Values()
	values := make([]string, 0, len(algs)+1)
	values = append(values, checksumNone)
	for _, v := range algs {
		values = append(values, strings.ToLower(string(v)))
	}
	return values
}()

type config struct {
	Bucket            string `mapstructure:"bucket"`
	Prefix            string `mapstructure:"prefix"`
	ObjectCannedACL   string `mapstructure:"object_canned_acl"`
	ChecksumAlgorithm string `mapstructure:"checksum_algorithm"`
	sharedaws.Config  `mapstructure:",squash"`
	Runtime           output.RuntimeConfig `mapstructure:"runtime"`
	UsePathStyle      bool                 `mapstructure:"use_path_style"`
}

// OutputType describes the AWS S3 output for the catalog.
var OutputType = output.Type{
	New:      createOutput,
	Name:     name,
	Category: output.CategoryStorage,
	Schema: output.Schema{
		Fields: append(append([]output.SchemaField{
			{
				Name: "bucket", Type: "string", Required: true, Label: "Bucket",
				Description: "Name of the bucket the events are written to, 3 to 63 lowercase letters, digits, `.` or `-`.",
			},
			{
				Name: "prefix", Type: "string", Suggested: suggestedPrefix, Label: "Key Prefix",
				Description: "Start of every object key, followed by `/YYYY-MM-DD/<event time>_<event id>.json`, or `.ndjson` for a batch, " +
					"with the time as `20060102T150405.000000000Z`. Leading and trailing `/` are removed; empty writes the keys from the date, at the root of the bucket.",
			},
			{
				Name: "object_canned_acl", Type: "enum", Values: cannedACLs, Label: "Object Canned ACL",
				Description: "Canned ACL set on every object written. Empty sends none: buckets created since April 2023 disable ACLs " +
					"and refuse all but `bucket-owner-full-control`.",
			},
			{
				Name: "checksum_algorithm", Type: "enum", Values: checksumAlgorithms, Default: strings.ToLower(string(s3types.ChecksumAlgorithmCrc32)), Label: "Checksum Algorithm",
				Description: "Integrity checksum algorithm sent on PutObject requests (`crc32` by default for Object Lock compatibility; set `none` for S3-compatible stores that reject `aws-chunked` trailing checksums).",
			},
			{
				Name: "use_path_style", Type: "bool", Default: false, Label: "Path-style addressing (for S3-compatible endpoints)",
				Description: "Addresses the bucket in the path, as `https://host/bucket/key`, instead of in the host name; S3-compatible stores such as MinIO often need it.",
			},
		}, sharedaws.SchemaFields()...), shared.BatchRuntimeConfigSchemaFields()...),
	},
}

type driver struct {
	client *s3.Client
	cfg    config
}

func (d *driver) RuntimeConfig() output.RuntimeConfig { return d.cfg.Runtime }

func (c *config) validate() utils.ValidationErrors {
	var errs utils.ValidationErrors
	errs.Merge("", c.Config.Validate())
	if c.Bucket == "" {
		errs.Add("bucket", "is required")
	} else if !bucketPattern.MatchString(c.Bucket) || strings.Contains(c.Bucket, "..") {
		errs.Add("bucket", "invalid bucket name")
	}
	c.Prefix = strings.Trim(c.Prefix, "/")
	if c.ObjectCannedACL != "" && !slices.Contains(cannedACLs, c.ObjectCannedACL) {
		errs.Add("object_canned_acl", "must be one of "+strings.Join(cannedACLs, "/"))
	}
	c.ChecksumAlgorithm = strings.ToLower(strings.TrimSpace(c.ChecksumAlgorithm))
	if c.ChecksumAlgorithm == "" {
		c.ChecksumAlgorithm = strings.ToLower(string(s3types.ChecksumAlgorithmCrc32))
	} else if !slices.Contains(checksumAlgorithms, c.ChecksumAlgorithm) {
		errs.Add("checksum_algorithm", "must be one of "+strings.Join(checksumAlgorithms, "/"))
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

func createOutput(raw map[string]any, _ output.Deps) (output.Driver, error) {
	var cfg config
	if err := shared.DecodeDriverConfig(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s config: %w", name, err)
	}
	if errs := cfg.validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%s: %w", name, errs)
	}
	awsCfg, err := cfg.Load(context.Background(), "")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.UsePathStyle = cfg.UsePathStyle
		if cfg.ChecksumAlgorithm == checksumNone {
			o.RequestChecksumCalculation = sdkaws.RequestChecksumCalculationWhenRequired
		}
	})
	return &driver{client: client, cfg: cfg}, nil
}

func (d *driver) Name() string { return name }

func (d *driver) Init(context.Context) error { return nil }

func (d *driver) Send(ctx context.Context, evt *event.Event) error {
	body, err := json.Marshal(evt)
	if err != nil {
		return shared.WrapDeliveryError(name, shared.OpMarshal, err)
	}
	return d.put(ctx, d.objectKey(evt, ".json"), body, contentTypeJSON)
}

func (d *driver) SendBatch(ctx context.Context, events []*event.Event) error {
	if len(events) == 0 {
		return nil
	}
	var body []byte
	for _, evt := range events {
		line, err := json.Marshal(evt)
		if err != nil {
			return shared.WrapDeliveryError(name, shared.OpMarshal, err)
		}
		body = append(append(body, line...), '\n')
	}
	return d.put(ctx, d.objectKey(events[0], ".ndjson"), body, contentTypeNDJSON)
}

func (d *driver) put(ctx context.Context, key string, body []byte, contentType string) error {
	input := &s3.PutObjectInput{
		Bucket:      sdkaws.String(d.cfg.Bucket),
		Key:         sdkaws.String(key),
		Body:        bytes.NewReader(body),
		ContentType: sdkaws.String(contentType),
		ACL:         s3types.ObjectCannedACL(d.cfg.ObjectCannedACL),
	}
	if d.cfg.ChecksumAlgorithm != "" && d.cfg.ChecksumAlgorithm != checksumNone {
		// Object Lock buckets reject PutObject requests carrying no integrity value.
		input.ChecksumAlgorithm = s3types.ChecksumAlgorithm(strings.ToUpper(d.cfg.ChecksumAlgorithm))
	}
	_, err := d.client.PutObject(ctx, input)
	return d.cfg.WrapError(name, opPutObject, err)
}

// objectKey includes the event UUID so a retried delivery overwrites the same object.
func (d *driver) objectKey(evt *event.Event, ext string) string {
	t := evt.Time
	if t.IsZero() {
		t = time.Now()
	}
	t = t.UTC()
	id := evt.UUID
	if id == "" {
		id = uuid.NewString()
	}
	key := fmt.Sprintf("%s/%s_%s%s", t.Format(time.DateOnly), t.Format(keyTime), id, ext)
	if d.cfg.Prefix == "" {
		return key
	}
	return d.cfg.Prefix + "/" + key
}

// HealthCheck sends HeadBucket, which needs s3:ListBucket on the bucket.
func (d *driver) HealthCheck(ctx context.Context) error {
	_, err := d.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: sdkaws.String(d.cfg.Bucket)})
	return d.cfg.WrapProbeError(name, opHeadBucket, err)
}

func (d *driver) Close() error {
	sharedaws.CloseIdleConnections(d.client.Options().HTTPClient)
	return nil
}
