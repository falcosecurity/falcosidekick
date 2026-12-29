// SPDX-License-Identifier: MIT OR Apache-2.0

package outputs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/DataDog/datadog-go/v5/statsd"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	cloudwatchlogstypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"

	"github.com/falcosecurity/falcosidekick/internal/pkg/utils"
	otlpmetrics "github.com/falcosecurity/falcosidekick/outputs/otlp_metrics"
	"github.com/falcosecurity/falcosidekick/types"
)

// awsRoleSessionName identifies the sessions of the assumed role in CloudTrail.
const awsRoleSessionName = "falcosidekick"

// awsConfigLoadOptions returns the options that make the default AWS config
// chain honour the documented aws.accesskeyid, aws.secretaccesskey and aws.region settings.
func awsConfigLoadOptions(config *types.Configuration) []func(*awsconfig.LoadOptions) error {
	var opts []func(*awsconfig.LoadOptions) error
	if config.AWS.Region != "" {
		opts = append(opts, awsconfig.WithRegion(config.AWS.Region))
	}
	if config.AWS.AccessKeyID != "" && config.AWS.SecretAccessKey != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(config.AWS.AccessKeyID, config.AWS.SecretAccessKey, "")))
	}
	return opts
}

// NewAWSClient returns a new output.Client for accessing the AWS API.
func NewAWSClient(config *types.Configuration, stats *types.Statistics, promStats *types.PromStatistics,
	otlpMetrics *otlpmetrics.OTLPMetrics, statsdClient, dogstatsdClient *statsd.Client) (*Client, error) {

	awscfg, err := awsconfig.LoadDefaultConfig(context.TODO(), awsConfigLoadOptions(config)...)
	if err != nil {
		utils.Log(utils.ErrorLvl, "AWS", fmt.Sprintf("Error loading AWS config: %v", err.Error()))
		return nil, errors.New("error while loading AWS config")
	}

	if config.AWS.RoleARN != "" {
		// The STS client keeps the credentials loaded above, they are the ones allowed to assume the role.
		provider := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(awscfg), config.AWS.RoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = awsRoleSessionName
				if config.AWS.ExternalID != "" {
					o.ExternalID = aws.String(config.AWS.ExternalID)
				}
			})
		awscfg.Credentials = aws.NewCredentialsCache(provider)
	}

	if config.AWS.CheckIdentity {
		_, err := sts.NewFromConfig(awscfg).GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
		if err != nil {
			utils.Log(utils.ErrorLvl, "AWS", fmt.Sprintf("Error while getting AWS Token: %v", err.Error()))
			return nil, errors.New("error while getting AWS Token")
		}
	}

	var endpointURL *url.URL
	endpointURL, err = url.Parse(config.AWS.SQS.URL)
	if err != nil {
		utils.Log(utils.ErrorLvl, "AWS SQS", err.Error())
		return nil, ErrClientCreation
	}

	return &Client{
		OutputType:      "AWS",
		EndpointURL:     endpointURL,
		Config:          config,
		AWSConfig:       &awscfg,
		Stats:           stats,
		PromStats:       promStats,
		OTLPMetrics:     otlpMetrics,
		StatsdClient:    statsdClient,
		DogstatsdClient: dogstatsdClient,
	}, nil
}

// InvokeLambda invokes a lambda function
func (c *Client) InvokeLambda(falcopayload types.FalcoPayload) {
	svc := lambda.NewFromConfig(*c.AWSConfig)

	f, _ := json.Marshal(falcopayload)

	input := &lambda.InvokeInput{
		FunctionName:   aws.String(c.Config.AWS.Lambda.FunctionName),
		InvocationType: lambdatypes.InvocationType(c.Config.AWS.Lambda.InvocationType),
		LogType:        lambdatypes.LogType(c.Config.AWS.Lambda.LogType),
		Payload:        f,
	}

	c.Stats.AWSLambda.Add("total", 1)

	resp, err := svc.Invoke(context.Background(), input)
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awslambda", "status:error"})
		c.Stats.AWSLambda.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "awslambda", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awslambda"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" Lambda", err.Error())
		return
	}

	if c.Config.Debug {
		r, _ := base64.StdEncoding.DecodeString(*resp.LogResult)
		utils.Log(utils.DebugLvl, c.OutputType+" Lambda", fmt.Sprintf("result : %v", string(r)))
	}

	utils.Log(utils.InfoLvl, c.OutputType+" Lambda", fmt.Sprintf("Invoke OK (%v)", resp.StatusCode))
	go c.CountMetric("outputs", 1, []string{"output:awslambda", "status:ok"})
	c.Stats.AWSLambda.Add("ok", 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "awslambda", "status": "ok"}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awslambda"),
		attribute.String("status", OK)).Inc()
}

// SendMessage sends a message to SQS Queue
func (c *Client) SendMessage(falcopayload types.FalcoPayload) {
	svc := sqs.NewFromConfig(*c.AWSConfig)

	f, _ := json.Marshal(falcopayload)

	input := &sqs.SendMessageInput{
		MessageBody: aws.String(string(f)),
		QueueUrl:    aws.String(c.Config.AWS.SQS.URL),
	}

	c.Stats.AWSSQS.Add("total", 1)

	resp, err := svc.SendMessage(context.Background(), input)
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awssqs", "status:error"})
		c.Stats.AWSSQS.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "awssqs", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awssqs"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" SQS", err.Error())
		return
	}

	if c.Config.Debug {
		utils.Log(utils.DebugLvl, c.OutputType+" SQS", fmt.Sprintf("MD5OfMessageBody : %v", *resp.MD5OfMessageBody))
	}

	utils.Log(utils.InfoLvl, c.OutputType+" SQS", fmt.Sprintf("Send Message OK (%v)", *resp.MessageId))
	go c.CountMetric("outputs", 1, []string{"output:awssqs", "status:ok"})
	c.Stats.AWSSQS.Add(OK, 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "awssqs", "status": "ok"}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awssqs"),
		attribute.String("status", OK)).Inc()
}

// UploadS3 upload payload to S3
func (c *Client) UploadS3(falcopayload types.FalcoPayload) {
	f, _ := json.Marshal(falcopayload)

	prefix := ""
	t := time.Now()
	if c.Config.AWS.S3.Prefix != "" {
		prefix = c.Config.AWS.S3.Prefix
	}

	key := fmt.Sprintf("%s/%s/%s.json", prefix, t.Format("2006-01-02"), t.Format(time.RFC3339Nano))
	var client *s3.Client
	if c.Config.AWS.S3.Endpoint != "" {
		client = s3.NewFromConfig(*c.AWSConfig,
			s3.WithEndpointResolver(s3.EndpointResolverFromURL(c.Config.AWS.S3.Endpoint)))
	} else {
		client = s3.NewFromConfig(*c.AWSConfig)
	}
	resp, err := client.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String(c.Config.AWS.S3.Bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(f),
		ACL:    s3types.ObjectCannedACL(c.Config.AWS.S3.ObjectCannedACL),
		// Object Lock buckets reject PutObject requests carrying no integrity value.
		ChecksumAlgorithm: s3types.ChecksumAlgorithmCrc32,
	})
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awss3", "status:error"})
		c.PromStats.Outputs.With(map[string]string{"destination": "awss3", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awss3"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" S3", err.Error())
		return
	}

	if resp.SSECustomerAlgorithm != nil {
		utils.Log(utils.InfoLvl, c.OutputType+" S3", fmt.Sprintf("Upload payload OK (%v)", *resp.SSECustomerKeyMD5))
	} else {
		utils.Log(utils.InfoLvl, c.OutputType+" S3", "Upload payload OK")
	}

	go c.CountMetric("outputs", 1, []string{"output:awss3", "status:ok"})
	c.PromStats.Outputs.With(map[string]string{"destination": "awss3", "status": "ok"}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awss3"),
		attribute.String("status", OK)).Inc()
}

// PublishTopic sends a message to a SNS Topic
func (c *Client) PublishTopic(falcopayload types.FalcoPayload) {
	svc := sns.NewFromConfig(*c.AWSConfig)

	var msg *sns.PublishInput

	if c.Config.AWS.SNS.RawJSON {
		f, _ := json.Marshal(falcopayload)
		msg = &sns.PublishInput{
			Message:  aws.String(string(f)),
			TopicArn: aws.String(c.Config.AWS.SNS.TopicArn),
		}
	} else {
		msg = &sns.PublishInput{
			Message: aws.String(falcopayload.Output),
			MessageAttributes: map[string]snstypes.MessageAttributeValue{
				"priority": {
					DataType:    aws.String("String"),
					StringValue: aws.String(falcopayload.Priority.String()),
				},
				"rule": {
					DataType:    aws.String("String"),
					StringValue: aws.String(falcopayload.Rule),
				},
				"source": {
					DataType:    aws.String("String"),
					StringValue: aws.String(falcopayload.Source),
				},
			},
			TopicArn: aws.String(c.Config.AWS.SNS.TopicArn),
		}

		if len(falcopayload.Tags) != 0 {
			msg.MessageAttributes["tags"] = snstypes.MessageAttributeValue{
				DataType:    aws.String("String"),
				StringValue: aws.String(strings.Join(falcopayload.Tags, ",")),
			}
		}
		if falcopayload.Hostname != "" {
			msg.MessageAttributes[Hostname] = snstypes.MessageAttributeValue{
				DataType:    aws.String("String"),
				StringValue: aws.String(falcopayload.Hostname),
			}
		}
		for i, j := range falcopayload.OutputFields {
			m := strings.ReplaceAll(strings.ReplaceAll(i, "]", ""), "[", ".")
			switch j.(type) {
			case string:
				msg.MessageAttributes[m] = snstypes.MessageAttributeValue{
					DataType:    aws.String("String"),
					StringValue: aws.String(fmt.Sprintf("%v", j)),
				}
			case json.Number:
				msg.MessageAttributes[m] = snstypes.MessageAttributeValue{
					DataType:    aws.String("Number"),
					StringValue: aws.String(fmt.Sprintf("%v", j)),
				}
			default:
				continue
			}
		}
	}

	if c.Config.Debug {
		p, _ := json.Marshal(msg)
		utils.Log(utils.DebugLvl, c.OutputType+" SNS", fmt.Sprintf("Message : %v", string(p)))
	}

	c.Stats.AWSSNS.Add("total", 1)
	resp, err := svc.Publish(context.TODO(), msg)
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awssns", "status:error"})
		c.Stats.AWSSNS.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "awssns", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awssns"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" SNS", err.Error())
		return
	}

	utils.Log(utils.DebugLvl, c.OutputType+" SNS", fmt.Sprintf("Send to topic OK (%v)", *resp.MessageId))
	go c.CountMetric("outputs", 1, []string{"output:awssns", "status:ok"})
	c.Stats.AWSSNS.Add(OK, 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "awssns", "status": OK}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awssns"),
		attribute.String("status", OK)).Inc()
}

// SendCloudWatchLog sends a message to CloudWatch Log
func (c *Client) SendCloudWatchLog(falcopayload types.FalcoPayload) {
	svc := cloudwatchlogs.NewFromConfig(*c.AWSConfig)

	f, _ := json.Marshal(falcopayload)

	c.Stats.AWSCloudWatchLogs.Add(Total, 1)

	if c.Config.AWS.CloudWatchLogs.LogStream == "" {
		streamName := "falcosidekick-logstream"
		utils.Log(utils.InfoLvl, c.OutputType+" CloudWatchLogs", fmt.Sprintf("Log Stream not configured creating one called %s", streamName))
		inputLogStream := &cloudwatchlogs.CreateLogStreamInput{
			LogGroupName:  aws.String(c.Config.AWS.CloudWatchLogs.LogGroup),
			LogStreamName: aws.String(streamName),
		}

		_, err := svc.CreateLogStream(context.Background(), inputLogStream)
		if err != nil {
			var rae *cloudwatchlogstypes.ResourceAlreadyExistsException
			if errors.As(err, &rae) {
				utils.Log(utils.InfoLvl, c.OutputType+" CloudWatchLogs", fmt.Sprintf("Log Stream %s already exist, reusing...", streamName))
			} else {
				go c.CountMetric("outputs", 1, []string{"output:awscloudwatchlogs", "status:error"})
				c.Stats.AWSCloudWatchLogs.Add(Error, 1)
				c.PromStats.Outputs.With(map[string]string{"destination": "awscloudwatchlogs", "status": Error}).Inc()
				c.OTLPMetrics.Outputs.With(attribute.String("destination", "awscloudwatchlogs"),
					attribute.String("status", Error)).Inc()
				utils.Log(utils.ErrorLvl, c.OutputType+" CloudWatchLogs", err.Error())
				return
			}
		}

		c.Config.AWS.CloudWatchLogs.LogStream = streamName
	}

	logevent := cloudwatchlogstypes.InputLogEvent{
		Message:   aws.String(string(f)),
		Timestamp: aws.Int64(falcopayload.Time.UnixNano() / int64(time.Millisecond)),
	}

	input := &cloudwatchlogs.PutLogEventsInput{
		LogEvents:     []cloudwatchlogstypes.InputLogEvent{logevent},
		LogGroupName:  aws.String(c.Config.AWS.CloudWatchLogs.LogGroup),
		LogStreamName: aws.String(c.Config.AWS.CloudWatchLogs.LogStream),
	}

	var err error
	resp, err := c.putLogEvents(svc, input)
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awscloudwatchlogs", "status:error"})
		c.Stats.AWSCloudWatchLogs.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "awscloudwatchlogs", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awscloudwatchlogs"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" CloudWatchLogs", err.Error())
		return
	}

	utils.Log(utils.InfoLvl, c.OutputType+" CloudWatchLogs", fmt.Sprintf("Send Log OK (%v)", resp.ResultMetadata))
	go c.CountMetric("outputs", 1, []string{"output:awscloudwatchlogs", "status:ok"})
	c.Stats.AWSCloudWatchLogs.Add(OK, 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "awscloudwatchlogs", "status": OK}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awscloudwatchlogs"),
		attribute.String("status", OK)).Inc()
}

// PutLogEvents will attempt to execute and handle invalid tokens.
func (c *Client) putLogEvents(svc *cloudwatchlogs.Client, input *cloudwatchlogs.PutLogEventsInput) (*cloudwatchlogs.PutLogEventsOutput, error) {
	resp, err := svc.PutLogEvents(context.Background(), input)
	if err != nil {
		if exception, ok := err.(*cloudwatchlogstypes.InvalidSequenceTokenException); ok {
			utils.Log(utils.InfoLvl, c.OutputType+" CloudWatchLogs", fmt.Sprintf("Refreshing token for LogGroup: %s LogStream: %s", *input.LogGroupName, *input.LogStreamName))
			input.SequenceToken = exception.ExpectedSequenceToken

			return c.putLogEvents(svc, input)
		}

		return nil, err
	}

	return resp, nil
}

// PutRecord puts a record in Kinesis
func (c *Client) PutRecord(falcoPayLoad types.FalcoPayload) {
	svc := kinesis.NewFromConfig(*c.AWSConfig)

	c.Stats.AWSKinesis.Add(Total, 1)

	f, _ := json.Marshal(falcoPayLoad)
	input := &kinesis.PutRecordInput{
		Data:         f,
		PartitionKey: aws.String(uuid.NewString()),
		StreamName:   aws.String(c.Config.AWS.Kinesis.StreamName),
	}

	resp, err := svc.PutRecord(context.Background(), input)
	if err != nil {
		go c.CountMetric("outputs", 1, []string{"output:awskinesis", "status:error"})
		c.Stats.AWSKinesis.Add(Error, 1)
		c.PromStats.Outputs.With(map[string]string{"destination": "awskinesis", "status": Error}).Inc()
		c.OTLPMetrics.Outputs.With(attribute.String("destination", "awskinesis"),
			attribute.String("status", Error)).Inc()
		utils.Log(utils.ErrorLvl, c.OutputType+" Kinesis", err.Error())
		return
	}

	utils.Log(utils.InfoLvl, c.OutputType+" Kinesis", fmt.Sprintf("Put Record OK (%v)", resp.SequenceNumber))
	go c.CountMetric("outputs", 1, []string{"output:awskinesis", "status:ok"})
	c.Stats.AWSKinesis.Add(OK, 1)
	c.PromStats.Outputs.With(map[string]string{"destination": "awskinesis", "status": "ok"}).Inc()
	c.OTLPMetrics.Outputs.With(attribute.String("destination", "awskinesis"),
		attribute.String("status", OK)).Inc()
}
