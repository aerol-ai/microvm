package firecracker

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeReleaser stands in for the service: a nonce, then the token sealed
// to the guest's key (here, any bytes: the fake init only passes them on).
type fakeReleaser struct {
	mu       sync.Mutex
	nonceErr error
	relErr   error
	nonces   []string
	releases []string
	answers  [][]byte
}

func (r *fakeReleaser) GuestReleaseNonce(_ context.Context, sandboxID string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nonces = append(r.nonces, sandboxID)
	if r.nonceErr != nil {
		return nil, r.nonceErr
	}
	return bytes.Repeat([]byte{0x4E}, 41), nil
}

func (r *fakeReleaser) ReleaseGuestToken(_ context.Context, sandboxID string, nonce, nsmAnswer []byte) (sbruntime.GuestRelease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releases = append(r.releases, sandboxID)
	r.answers = append(r.answers, nsmAnswer)
	if r.relErr != nil {
		return sbruntime.GuestRelease{}, r.relErr
	}
	if !bytes.Equal(nonce, bytes.Repeat([]byte{0x4E}, 41)) {
		return sbruntime.GuestRelease{}, errors.New("another nonce")
	}
	return sbruntime.GuestRelease{Sealed: []byte("sealed for " + sandboxID), Expires: time.Now().Add(time.Hour)}, nil
}

// kmsFixture is a confidential node with SB_CONFIDENTIAL_KMS_KEY_ARN and a
// sealed profile, its releaser and its fake init.
func kmsFixture(t *testing.T, init *fakeInit) (*driverFixture, *fakeReleaser) {
	t.Helper()
	f := confidentialFixture(t, init)
	f.driver.cfg.NitroProfile = "sealed"
	f.driver.cfg.ConfidentialKMSKeyARN = testKMSKey
	f.driver.cfg.IdentityIssuerURL = "https://id.example.com"
	r := &fakeReleaser{}
	f.driver.SetGuestReleaser(r)
	return f, r
}

func kmsCreate(f *driverFixture, id string) (*models.SandboxRuntimeState, error) {
	ctx := sbruntime.WithCreateOwner(context.Background(), "team:acme")
	return f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: testKMSRole},
	}, id, "tok", nil)
}

// A create on a KMS node: BOOT names where the disk key lives and the
// sealed profile; the attestation is on a server's nonce; DISK carries the
// token the server sealed to the guest's key; the wrapped disk key the
// guest's first boot made is kept with the VM.
func TestCreate_NitroConfidentialWithKMS(t *testing.T) {
	init := &fakeInit{}
	f, r := kmsFixture(t, init)
	if _, err := kmsCreate(f, "sb-kms"); err != nil {
		t.Fatalf("Create: %v", err)
	}
	boot := init.boots[0]
	if boot.KMS == nil || boot.KMS.KeyARN != testKMSKey || boot.KMS.RoleARN != testKMSRole || boot.KMS.Region != "eu-west-1" ||
		boot.Profile != "sealed" || boot.WrappedKey != "" {
		t.Fatalf("BOOT %+v", boot)
	}
	if strings.Join(init.reqs, ",") != "BOOT,ATTEST,DISK,DONE" || len(r.nonces) != 1 || len(r.releases) != 1 {
		t.Fatalf("requests %v, nonces %v, releases %v", init.reqs, r.nonces, r.releases)
	}
	if init.sealed[0] != base64.StdEncoding.EncodeToString([]byte("sealed for sb-kms")) {
		t.Fatalf("DISK carried %q, not the sealed token", init.sealed[0])
	}
	m, ok := f.driver.guestMeasureOf("sb-kms")
	if !ok || m.WrappedKey != base64.StdEncoding.EncodeToString([]byte("wrapped by "+testKMSKey)) || m.KMS == nil {
		t.Fatalf("measure kept %+v", m)
	}
	got := f.driver.attestRecorder.(*attestRecorder).results()
	if len(got) != 1 || !got[0].Verified || got[0].PCR19 != wantPCR(m.KMS.Text()) || got[0].Nonce != strings.Repeat("4e", 41) {
		t.Fatalf("recorded %+v", got)
	}
}

// What a KMS node refuses or fails on.
func TestCreate_NitroConfidentialWithKMSFails(t *testing.T) {
	t.Run("no role to assume", func(t *testing.T) {
		f, _ := kmsFixture(t, &fakeInit{})
		_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
			Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		}, "sb-kms", "tok", nil)
		if !errors.Is(err, errConfidentialKMSIdentity) || f.rootfs.builds+len(f.rootfs.drives) != 0 {
			t.Fatalf("Create = %v", err)
		}
	})
	t.Run("nothing releases on this node", func(t *testing.T) {
		f, _ := kmsFixture(t, &fakeInit{})
		f.driver.SetGuestReleaser(nil)
		if _, err := kmsCreate(f, "sb-kms"); err == nil || !strings.Contains(err.Error(), "nothing releases") {
			t.Fatalf("Create = %v", err)
		}
	})
	for _, tc := range []struct {
		name  string
		init  *fakeInit
		edit  func(r *fakeReleaser)
		want  string
		check string
	}{
		{"no nonce from a server", &fakeInit{}, func(r *fakeReleaser) { r.nonceErr = errors.New("no server") }, "a nonce for the release: no server", "release_refused"},
		{"the server refuses the release", &fakeInit{}, func(r *fakeReleaser) { r.relErr = errors.New("PCR16 is not image") }, "the release of the sandbox's token: PCR16", "release_refused"},
		{"a first boot with no wrapped key", &fakeInit{ready: "READY"}, nil, "gave no wrapped disk key", "guest_failed"},
		{"a wrapped key that is not base64", &fakeInit{ready: "READY !!"}, nil, "gave no wrapped disk key", "guest_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := kmsFixture(t, tc.init)
			if tc.edit != nil {
				tc.edit(r)
			}
			if _, err := kmsCreate(f, "sb-kms"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Create = %v, want %q", err, tc.want)
			}
			if got := f.driver.attestRecorder.(*attestRecorder).results(); len(got) != 1 || got[0].Check != tc.check {
				t.Fatalf("recorded %+v, want %s", got, tc.check)
			}
			if _, ok := f.driver.guestMeasureOf("sb-kms"); ok {
				t.Fatal("a failed create kept a measure")
			}
		})
	}
}
