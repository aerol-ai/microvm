package confidential

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const (
	testRole = "arn:aws:iam::111122223333:role/team-a"
	testKey  = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testIss  = "https://id.example.com"
)

func TestMeasuredPCR(t *testing.T) {
	inner := sha512.Sum384([]byte("x"))
	outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	if got := MeasuredPCRHex("x"); got != hex.EncodeToString(outer[:]) || len(MeasuredPCR("x")) != 48 {
		t.Fatalf("MeasuredPCRHex = %s", got)
	}
}

// The hand-off's value, computed by hand: one extend with start's text
// from zeros. It is not zeros, and PCR20 is past the measured PCR16-19.
func TestHandoff(t *testing.T) {
	run := sha512.Sum384([]byte("aerolvm-handoff/1 run"))
	after := sha512.Sum384(append(make([]byte, 48), run[:]...))
	if got := HandoffAfterHex(); got != hex.EncodeToString(after[:]) {
		t.Fatalf("HandoffAfterHex = %s", got)
	}
	if bytes.Equal(after[:], make([]byte, 48)) || !bytes.Equal(ExtendedPCR(), make([]byte, 48)) || HandoffPCR <= 19 {
		t.Fatalf("PCR%d: after %s", HandoffPCR, HandoffAfterHex())
	}
}

// A node opens a sealed env only with both keys and the sealed profile.
func TestOpensSealedEnv(t *testing.T) {
	for _, tc := range []struct {
		name              string
		kms, env, profile string
		want              bool
	}{
		{"both keys, sealed", testKey, testKey + "-env", ProfileSealed, true},
		{"no KMS key", "", testKey + "-env", ProfileSealed, false},
		{"a blank KMS key", "  ", testKey + "-env", ProfileSealed, false},
		{"no env key", testKey, "", ProfileSealed, false},
		{"the open profile", testKey, testKey + "-env", ProfileOpen, false},
		{"no profile", testKey, testKey + "-env", "", false},
	} {
		if got := OpensSealedEnv(tc.kms, tc.env, tc.profile); got != tc.want {
			t.Errorf("%s: OpensSealedEnv = %v", tc.name, got)
		}
	}
}

// Without a profile setting, a node with the KMS key runs sealed guests,
// and any other open ones.
func TestDefaultNodeProfile(t *testing.T) {
	for kms, want := range map[string]string{testKey: ProfileSealed, "": ProfileOpen, "  ": ProfileOpen} {
		if got := DefaultNodeProfile(kms); got != want {
			t.Errorf("DefaultNodeProfile(%q) = %q, want %q", kms, got, want)
		}
	}
}

func TestKMS(t *testing.T) {
	k, err := NewKMS(testRole, testKey, testIss)
	if err != nil {
		t.Fatal(err)
	}
	if k.Region != "eu-west-1" || k.STSHost() != "sts.eu-west-1.amazonaws.com" || k.KMSHost() != "kms.eu-west-1.amazonaws.com" {
		t.Errorf("%+v %s %s", k, k.STSHost(), k.KMSHost())
	}
	want := "aerolvm-kms/1 region=eu-west-1 role=" + testRole + " key=" + testKey + " issuer=" + testIss
	if k.Text() != want || (KMS{}).Text() != KMSNone || !(KMS{}).IsZero() || k.IsZero() {
		t.Errorf("Text = %q", k.Text())
	}
	mrk := "arn:aws:kms:us-east-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef"
	if r, err := KeyRegion(mrk); err != nil || r != "us-east-1" {
		t.Errorf("a multi-Region key: %q, %v", r, err)
	}
	for name, tc := range map[string]struct{ role, key, iss, want string }{
		"an alias":         {testRole, "arn:aws:kms:eu-west-1:111122223333:alias/x", testIss, "not a KMS key ARN"},
		"a key id":         {testRole, "1234abcd-12ab-34cd-56ef-1234567890ab", testIss, "not a KMS key ARN"},
		"a user, no role":  {"arn:aws:iam::111122223333:user/bob", testKey, testIss, "not an IAM role ARN"},
		"a role with a sp": {testRole + " x", testKey, testIss, "not an IAM role ARN"},
		"http issuer":      {testRole, testKey, "http://id.example.com", "not an https URL"},
		"issuer w/ query":  {testRole, testKey, testIss + "?a=b", "not an https URL"},
		"issuer w/ space":  {testRole, testKey, "https://id.example.com/a b", "not an https URL"},
		"bad issuer":       {testRole, testKey, "https://%zz", "not an https URL"},
		// The guest calls the aws partition's endpoints only.
		"a China key":     {testRole, "arn:aws-cn:kms:cn-north-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", testIss, "in the aws partition"},
		"a GovCloud key":  {testRole, "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", testIss, "in the aws partition"},
		"a GovCloud role": {"arn:aws-us-gov:iam::111122223333:role/r", testKey, testIss, "not an IAM role ARN in the aws partition"},
	} {
		if _, err := NewKMS(tc.role, tc.key, tc.iss); !errors.Is(err, ErrInvalidKMS) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	k.Region = "us-east-1"
	if err := k.Validate(); err == nil || !strings.Contains(err.Error(), "not the key's") {
		t.Errorf("a region that is not the key's: %v", err)
	}
	// Validate on its own checks the key as well as the region.
	if err := (KMS{Region: "eu-west-1", RoleARN: testRole, KeyARN: "alias/x", Issuer: testIss}).Validate(); !errors.Is(err, ErrInvalidKMS) {
		t.Errorf("a key that is not an ARN: %v", err)
	}
}

func TestMeasures(t *testing.T) {
	k, _ := NewKMS(testRole, testKey, testIss)
	m := Measures{Image: "sha256:" + strings.Repeat("a", 64), Agent: "sha256:" + strings.Repeat("b", 64),
		Profile: ProfileSealed, SandboxID: "sb-1", Owner: "team:acme", KMS: k}
	texts := m.Texts()
	want := [4]string{
		"aerolvm-image/3 disk=guest-verified digest=sha256:" + strings.Repeat("a", 64) + " agent=sha256:" + strings.Repeat("b", 64) + " cmd=image env=none",
		"aerolvm-profile/1 name=sealed",
		"aerolvm-sandbox/1 id=sb-1 owner=team:acme",
		k.Text(),
	}
	if texts != want {
		t.Fatalf("Texts = %q", texts)
	}
	for i, p := range m.PCRs() {
		if p != MeasuredPCRHex(want[i]) {
			t.Errorf("PCR%d = %s", 16+i, p)
		}
	}
	if !KnownProfile(ProfileOpen) || !KnownProfile(ProfileSealed) || KnownProfile("debug") {
		t.Error("KnownProfile")
	}
	if p := PublishedPCRs(); len(p) != 4 || p[0] != PCR0 || p[6] != PCR6 {
		t.Errorf("PublishedPCRs = %v", p)
	}
}

func TestPulledDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("c", 64)
	for image, want := range map[string]string{
		"docker.io/library/alpine@" + d:             d,
		"alpine:3.20":                               "",
		"alpine@sha256:abc":                         "",
		"alpine@sha512:" + strings.Repeat("c", 128): "",
	} {
		if got := PulledDigest(image); got != want {
			t.Errorf("PulledDigest(%q) = %q, want %q", image, got, want)
		}
	}
}
