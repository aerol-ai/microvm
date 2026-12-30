package cloudidentity

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// An issuer kept in an S3 bucket of the customer's own account (the EKS
// stack's SandboxCloudIdentity): the bucket holds the discovery document
// and the JWKS at DiscoveryPath and JWKSPath, anyone may read those two
// keys, and a remote cell's signer gateways write them
// (internal/issuerbucket). The issuer is the bucket's regional address, so
// only the account that owns the bucket can change what the clouds read.
// No DNS zone or certificate outside that account vouches for it.

// ErrS3Issuer is a bucket that is not the one the issuer URL names.
var ErrS3Issuer = errors.New("SB_IDENTITY_ISSUER_BUCKET must be the bucket SB_IDENTITY_ISSUER_URL names: https://<bucket>.s3.<region>.amazonaws.com")

var (
	// s3BucketRe has no dot: a bucket with one has no valid certificate
	// under its https://<bucket>.s3... name, so STS could not read it.
	s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	s3RegionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
)

// S3IssuerRegion is the region of bucket, when issuer (canonical, as
// ValidateIssuerURL returns it) is the bucket's regional address in the
// aws or aws-cn partition. Anything else is ErrS3Issuer: the gateways
// would write documents that the issuer does not serve.
func S3IssuerRegion(issuer, bucket string) (string, error) {
	host, ok := strings.CutPrefix(issuer, "https://")
	if ok && s3BucketRe.MatchString(bucket) {
		if rest, ok := strings.CutPrefix(host, bucket+".s3."); ok {
			for _, suffix := range []string{".amazonaws.com", ".amazonaws.com.cn"} {
				if region, ok := strings.CutSuffix(rest, suffix); ok && s3RegionRe.MatchString(region) {
					return region, nil
				}
			}
		}
	}
	return "", fmt.Errorf("%w (bucket %q, issuer %q)", ErrS3Issuer, bucket, issuer)
}

// ValidAWSRoleARN reports whether arn is an IAM role ARN of a partition
// sandboxd knows, as Request.Validate accepts one.
func ValidAWSRoleARN(arn string) bool { return awsRoleARNRe.MatchString(arn) }
