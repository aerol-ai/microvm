package backuppush

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// The env EKS Pod Identity gives a pod whose ServiceAccount has an
// association: the agent's address on the node, and the file that holds
// the pod's token for it.
const (
	EnvPodIdentityURI   = "AWS_CONTAINER_CREDENTIALS_FULL_URI"
	EnvPodIdentityToken = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"
)

// podIdentityHosts are the EKS Pod Identity agent's addresses.
var podIdentityHosts = map[string]bool{"169.254.170.23": true, "fd00:ec2::23": true}

// staticKeyEnv is the env of a static key. The job refuses it: the writer
// is the hosting cluster's role, through Pod Identity, and nothing else.
var staticKeyEnv = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}

// ErrNoPodIdentity is a job with no Pod Identity credentials: its
// ServiceAccount has no association, or the pod was given static keys.
var ErrNoPodIdentity = errors.New("no EKS Pod Identity credentials")

// PodIdentityEndpoint reads the Pod Identity agent's address and token
// file from getenv. It refuses a static key, and an address that is not
// the agent's: the SDK's default chain would fall back to them, or to the
// node's own role, without a word.
func PodIdentityEndpoint(getenv func(string) string) (uri, tokenFile string, err error) {
	for _, k := range staticKeyEnv {
		if getenv(k) != "" {
			return "", "", fmt.Errorf("%w: %s is set; the backup job takes no static key", ErrNoPodIdentity, k)
		}
	}
	uri, tokenFile = strings.TrimSpace(getenv(EnvPodIdentityURI)), strings.TrimSpace(getenv(EnvPodIdentityToken))
	if uri == "" || tokenFile == "" {
		return "", "", fmt.Errorf("%w: %s and %s are not both set (does the ServiceAccount have a Pod Identity association?)", ErrNoPodIdentity, EnvPodIdentityURI, EnvPodIdentityToken)
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "http" || !podIdentityHosts[strings.Trim(u.Hostname(), "[]")] {
		return "", "", fmt.Errorf("%w: %s=%q is not the Pod Identity agent", ErrNoPodIdentity, EnvPodIdentityURI, uri)
	}
	return uri, tokenFile, nil
}

// podIdentityTransport carries the calls to the Pod Identity agent. It
// never uses a proxy: with HTTP_PROXY or HTTPS_PROXY in the job's env, the
// default transport would send the pod's token, and the keys it buys, to
// the proxy. The agent is on the node's link-local address, which no proxy
// is needed for (Go's own proxy rule skips only loopback). A test wraps it.
var podIdentityTransport http.RoundTripper = &http.Transport{
	Proxy:                 nil,
	DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	ResponseHeaderTimeout: 10 * time.Second,
	MaxIdleConns:          1,
}

// podIdentityTimeout bounds one call to the agent.
const podIdentityTimeout = 30 * time.Second

// tokenFile reads the pod's token on each call: the kubelet renews it.
type tokenFile string

func (f tokenFile) GetToken() (string, error) {
	b, err := os.ReadFile(string(f))
	if err != nil {
		return "", fmt.Errorf("read the Pod Identity token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// S3Config is the bucket's client.
type S3Config struct {
	Region string
	// Endpoint is an S3 VPC endpoint's address; empty for S3's own.
	Endpoint string
	// PathStyle puts the bucket in the path, as some endpoints need.
	PathStyle bool
}

// NewS3 is an S3 client whose only credentials are the Pod Identity
// endpoint's. It reads no shared config file and no other env.
func NewS3(cfg S3Config, uri, tokenFilePath string) (*s3.Client, error) {
	if cfg.Region == "" {
		return nil, fmt.Errorf("%w: no region", ErrUsage)
	}
	if cfg.Endpoint != "" {
		if u, err := url.Parse(cfg.Endpoint); err != nil || u.Host == "" || (u.Scheme != "https" && !loopback(u.Hostname())) {
			// Plain http only to this machine, for a test store.
			return nil, fmt.Errorf("%w: endpoint %q is not an https address", ErrUsage, cfg.Endpoint)
		}
	}
	creds := endpointcreds.New(uri, func(o *endpointcreds.Options) {
		o.AuthorizationTokenProvider = tokenFile(tokenFilePath)
		o.HTTPClient = &http.Client{Transport: podIdentityTransport, Timeout: podIdentityTimeout}
	})
	return s3.New(s3.Options{
		Region:      cfg.Region,
		Credentials: aws.NewCredentialsCache(creds),
		BaseEndpoint: func() *string {
			if cfg.Endpoint == "" {
				return nil
			}
			return aws.String(cfg.Endpoint)
		}(),
		UsePathStyle: cfg.PathStyle,
		// Each part's SHA-256 is sent as computed here; the SDK adds no
		// trailing checksum of its own.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}), nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
