package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The guest's AWS client (plans/security-gaps-m1-m4.md §5.2 point 4; eng
// review D7): the init assumes the customer's role with its sandbox's OIDC
// token (STS AssumeRoleWithWebIdentity, which takes no signature) and asks
// KMS for its disk key (SigV4-signed JSON), over TLS that trusts the pinned
// Amazon roots only (roots.go), at the regional endpoints: the standard
// names, which reach AWS over the internet or, with private DNS, through
// the VPC's interface endpoints. Its clock is the NSM's (release.go), not
// the VM's, so the host cannot move it. It uses the standard library only.

// awsDial dials an endpoint; tests send it to a server of their own.
var awsDial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

const (
	// awsMaxAnswer bounds an answer: STS's and KMS's are a few KiB.
	awsMaxAnswer = 64 << 10
	// awsCallTimeout bounds one call; awsTries and awsRetryWait bound the
	// retries of a call that failed before AWS answered it, or that AWS
	// throttled: a new sandbox's egress may still be opening.
	awsCallTimeout = 30 * time.Second
	awsTries       = 6
	awsRetryWait   = 2 * time.Second
	// stsSessionSeconds is the session's length: STS's minimum. The guest
	// needs it for two calls.
	stsSessionSeconds = 900
)

// awsCreds are an STS session's credentials. The secret is kept as bytes
// so it can be wiped.
type awsCreds struct {
	accessKeyID  string
	secret       []byte
	sessionToken string
}

func (c *awsCreds) wipe() { clear(c.secret) }

// awsClient calls one region's STS and KMS.
type awsClient struct {
	region string
	http   *http.Client
	clock  func() time.Time
	sleep  func(time.Duration)
}

func newAWSClient(region string, clock func() time.Time, sleep func(time.Duration)) *awsClient {
	tr := &http.Transport{
		Proxy:       nil, // never the environment's
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return awsDial(ctx, network, addr) },
		TLSClientConfig: &tls.Config{
			RootCAs:    awsRoots,
			MinVersion: tls.VersionTLS12,
			Time:       clock,
		},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  awsCallTimeout,
		MaxResponseHeaderBytes: awsMaxAnswer,
		// HTTP/1.1 only: one request each, nothing to multiplex.
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives: true,
	}
	return &awsClient{region: region, http: &http.Client{Transport: tr, Timeout: awsCallTimeout}, clock: clock, sleep: sleep}
}

func (c *awsClient) stsHost() string { return "sts." + c.region + ".amazonaws.com" }
func (c *awsClient) kmsHost() string { return "kms." + c.region + ".amazonaws.com" }

// awsError is an answer from AWS that is not a success.
type awsError struct {
	status  int
	code    string
	message string
}

func (e *awsError) Error() string {
	return fmt.Sprintf("HTTP %d %s: %s", e.status, e.code, e.message)
}

// retryable: AWS's own fault or a throttle, which a wait may fix.
func (e *awsError) retryable() bool {
	return e.status >= 500 || strings.Contains(e.code, "Throttl") || e.code == "IDPCommunicationError"
}

// do sends a request made by mk, retrying a failure that a wait may fix,
// and returns the body of a 200 answer. parseErr reads another answer.
func (c *awsClient) do(mk func(ctx context.Context) (*http.Request, error), parseErr func(int, []byte) *awsError) ([]byte, error) {
	var last error
	for try := 1; ; try++ {
		body, err := c.once(mk, parseErr)
		if err == nil {
			return body, nil
		}
		last = err
		var ae *awsError
		var ns errNotSent
		if (errors.As(err, &ae) && !ae.retryable()) || errors.As(err, &ns) || try == awsTries {
			return nil, last
		}
		c.sleep(time.Duration(try) * awsRetryWait)
	}
}

// errNotSent is a request the client could not make: nothing reached AWS
// and a wait would change nothing, so it is not tried again.
type errNotSent struct{ err error }

func (e errNotSent) Error() string { return e.err.Error() }
func (e errNotSent) Unwrap() error { return e.err }

func (c *awsClient) once(mk func(ctx context.Context) (*http.Request, error), parseErr func(int, []byte) *awsError) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), awsCallTimeout)
	defer cancel()
	req, err := mk(ctx)
	if err != nil {
		return nil, errNotSent{err}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, awsMaxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(body) > awsMaxAnswer {
		return nil, fmt.Errorf("an answer over %d bytes", awsMaxAnswer)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseErr(resp.StatusCode, body)
	}
	return body, nil
}

// stsAnswer is AssumeRoleWithWebIdentity's answer, as XML.
type stsAnswer struct {
	Result struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
		} `xml:"Credentials"`
		AssumedRoleUser struct {
			Arn string `xml:"Arn"`
		} `xml:"AssumedRoleUser"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
}

// maxSessionName is the longest RoleSessionName STS takes.
const maxSessionName = 64

// stsSessionName is the role session's name for a sandbox: its ID, which
// CloudTrail shows next to the role. An ID over STS's 64 characters (the
// server refuses such KMS sandboxes first) keeps its first 47 and 16 hex
// digits of its SHA-256, so two long IDs still get two names. The session
// tag, from the token, carries the whole ID either way.
func stsSessionName(sandboxID string) string {
	if len(sandboxID) <= maxSessionName {
		return sandboxID
	}
	sum := sha256.Sum256([]byte(sandboxID))
	return sandboxID[:maxSessionName-17] + "-" + hex.EncodeToString(sum[:8])
}

// assumeRole swaps the token for a session of roleARN, named session.
func (c *awsClient) assumeRole(roleARN, session, token string) (awsCreds, error) {
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {roleARN},
		"RoleSessionName":  {session},
		"WebIdentityToken": {token},
		"DurationSeconds":  {fmt.Sprint(stsSessionSeconds)},
	}
	body := []byte(form.Encode())
	defer clear(body)
	raw, err := c.do(func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.stsHost()+"/", bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		}
		return req, err
	}, stsError)
	if err != nil {
		return awsCreds{}, fmt.Errorf("STS AssumeRoleWithWebIdentity: %w", err)
	}
	var a stsAnswer
	err = xml.Unmarshal(raw, &a)
	clear(raw)
	cr := a.Result.Credentials
	if err != nil || cr.AccessKeyID == "" || cr.SecretAccessKey == "" || cr.SessionToken == "" {
		return awsCreds{}, errors.New("STS AssumeRoleWithWebIdentity: no credentials in the answer")
	}
	if err := sameRole(roleARN, a.Result.AssumedRoleUser.Arn); err != nil {
		return awsCreds{}, fmt.Errorf("STS AssumeRoleWithWebIdentity: %w", err)
	}
	return awsCreds{accessKeyID: cr.AccessKeyID, secret: []byte(cr.SecretAccessKey), sessionToken: cr.SessionToken}, nil
}

// stsError reads an STS error answer: <ErrorResponse><Error><Code>.
func stsError(status int, body []byte) *awsError {
	var e struct {
		Error struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
	}
	_ = xml.Unmarshal(body, &e)
	return &awsError{status: status, code: e.Error.Code, message: e.Error.Message}
}

// sameRole checks STS assumed the role the guest measured (PCR19): the
// assumed role's partition, account and name are the role ARN's.
func sameRole(roleARN, assumed string) error {
	// arn:aws:iam::<account>:role/<path/>name, arn:aws:sts::<account>:assumed-role/<name>/<session>
	r := strings.SplitN(roleARN, ":", 6)
	a := strings.SplitN(assumed, ":", 6)
	if len(r) != 6 || len(a) != 6 {
		return fmt.Errorf("assumed %q for role %q", assumed, roleARN)
	}
	rolePath := strings.TrimPrefix(r[5], "role/")
	name := rolePath[strings.LastIndex(rolePath, "/")+1:]
	parts := strings.Split(a[5], "/")
	if r[1] != a[1] || r[4] != a[4] || a[2] != "sts" || len(parts) != 3 || parts[0] != "assumed-role" || parts[1] != name {
		return fmt.Errorf("assumed %q, not the role %q", assumed, roleARN)
	}
	return nil
}

// kmsRecipient is KMS's Recipient: the guest's attestation document, whose
// key KMS encrypts its answer to.
type kmsRecipient struct {
	AttestationDocument    []byte `json:"AttestationDocument"`
	KeyEncryptionAlgorithm string `json:"KeyEncryptionAlgorithm"`
}

// kmsAnswer is what GenerateDataKey, Decrypt and DeriveSharedSecret
// answer with a Recipient.
type kmsAnswer struct {
	KeyID                  string `json:"KeyId"`
	CiphertextBlob         []byte `json:"CiphertextBlob"`
	CiphertextForRecipient []byte `json:"CiphertextForRecipient"`
}

// kms calls KMS's action (GenerateDataKey, Decrypt, DeriveSharedSecret)
// with what in makes, signed with creds. in runs once per try, so each try
// can carry a Recipient document made for it (release.go kmsSession).
func (c *awsClient) kms(creds awsCreds, action string, in func() (any, error)) (kmsAnswer, error) {
	raw, err := c.do(func(ctx context.Context) (*http.Request, error) {
		v, err := in()
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.kmsHost()+"/", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", "TrentService."+action)
		signV4(req, payload, creds, c.region, "kms", c.clock())
		return req, nil
	}, kmsError)
	if err != nil {
		return kmsAnswer{}, fmt.Errorf("KMS %s: %w", action, err)
	}
	var out kmsAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		return kmsAnswer{}, fmt.Errorf("KMS %s: the answer is not JSON", action)
	}
	return out, nil
}

// kmsError reads a KMS error answer: {"__type": ..., "message": ...}.
func kmsError(status int, body []byte) *awsError {
	var e struct {
		Type    string `json:"__type"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	return &awsError{status: status, code: e.Type, message: e.Message}
}

// signV4 signs req (Signature Version 4): every header on it and host,
// the payload's SHA-256, the scope date/region/service/aws4_request.
func signV4(req *http.Request, payload []byte, creds awsCreds, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	if creds.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.sessionToken)
	}
	headers := map[string]string{"host": req.URL.Host}
	if req.ContentLength > 0 {
		// The transport sends it; AWS's SDKs sign it too.
		headers["content-length"] = fmt.Sprint(req.ContentLength)
	}
	for k, v := range req.Header {
		headers[strings.ToLower(k)] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, k := range names {
		canonical.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	payloadHash := sha256.Sum256(payload)
	request := strings.Join([]string{req.Method, path, req.URL.RawQuery, canonical.String(), signed, hex.EncodeToString(payloadHash[:])}, "\n")
	requestHash := sha256.Sum256([]byte(request))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	k0 := append([]byte("AWS4"), creds.secret...)
	k := hmacSHA256(k0, date)
	clear(k0)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hmacSHA256(k, toSign)
	clear(k)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.accessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(sig))
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
