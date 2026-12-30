package cloudidentity

import (
	"errors"
	"strings"
	"testing"
)

// TestS3IssuerRegion: the bucket must be the one the issuer URL names, at
// its regional address. A dotted bucket, another bucket, a path-style or
// global address, or a port is refused: the gateways would write
// documents the issuer does not serve.
func TestS3IssuerRegion(t *testing.T) {
	const bucket = "aerolvm-issuer-0f1e2d3c"
	for _, tc := range []struct {
		name, issuer, bucket, want string
	}{
		{name: "regional", issuer: "https://" + bucket + ".s3.us-east-1.amazonaws.com", bucket: bucket, want: "us-east-1"},
		{name: "another region", issuer: "https://" + bucket + ".s3.eu-central-1.amazonaws.com", bucket: bucket, want: "eu-central-1"},
		{name: "aws-cn", issuer: "https://" + bucket + ".s3.cn-north-1.amazonaws.com.cn", bucket: bucket, want: "cn-north-1"},
		{name: "gov", issuer: "https://" + bucket + ".s3.us-gov-west-1.amazonaws.com", bucket: bucket, want: "us-gov-west-1"},
		{name: "another bucket", issuer: "https://other-bucket.s3.us-east-1.amazonaws.com", bucket: bucket},
		{name: "global address", issuer: "https://" + bucket + ".s3.amazonaws.com", bucket: bucket},
		{name: "path style", issuer: "https://s3.us-east-1.amazonaws.com", bucket: bucket},
		{name: "a port", issuer: "https://" + bucket + ".s3.us-east-1.amazonaws.com:443", bucket: bucket},
		{name: "not AWS", issuer: "https://" + bucket + ".s3.us-east-1.example.com", bucket: bucket},
		{name: "not a region", issuer: "https://" + bucket + ".s3.useast1.amazonaws.com", bucket: bucket},
		{name: "a dotted bucket", issuer: "https://a.b.s3.us-east-1.amazonaws.com", bucket: "a.b"},
		{name: "upper case", issuer: "https://bucket.s3.us-east-1.amazonaws.com", bucket: "Bucket"},
		{name: "http", issuer: "http://" + bucket + ".s3.us-east-1.amazonaws.com", bucket: bucket},
		{name: "no bucket", issuer: "https://.s3.us-east-1.amazonaws.com", bucket: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := S3IssuerRegion(tc.issuer, tc.bucket)
			if tc.want == "" {
				if !errors.Is(err, ErrS3Issuer) {
					t.Fatalf("S3IssuerRegion = %q, %v; want ErrS3Issuer", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("S3IssuerRegion = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestValidAWSRoleARN(t *testing.T) {
	account := strings.Repeat("1", 12)
	for arn, want := range map[string]bool{
		"arn:aws:iam::" + account + ":role/aerolvm-issuer":  true,
		"arn:aws-cn:iam::" + account + ":role/path/to/role": true,
		"arn:aws:iam::" + account + ":user/alice":           false,
		"arn:aws:iam::1111:role/short-account":              false,
		"":                                                  false,
	} {
		if got := ValidAWSRoleARN(arn); got != want {
			t.Errorf("ValidAWSRoleARN(%q) = %v, want %v", arn, got, want)
		}
	}
}
