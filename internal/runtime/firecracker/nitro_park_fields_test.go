package firecracker

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// How the parked pool treats each field of a create (nitroParkKeyOrReason,
// adoptParked). A field the cold path acts on before or during the boot
// must be keyed (or make the create boot cold), or the claim must do the
// same for it; anything else must be a field the Firecracker driver on a
// Nitro node does not read. Three live runs found a field the service fills
// in that the key had not been taught (TestPlainNitroCreateMatchesParkedVM
// in internal/service): every field is listed here, so a new one fails this
// test until someone decides which it is.
const (
	// fieldKeyed: the key reads it; a create that differs boots cold.
	fieldKeyed = "keyed"
	// fieldClaim: the claim puts it on the parked VM.
	fieldClaim = "claim"
	// fieldBefore: Driver.Create checks it before the claim, on both paths.
	fieldBefore = "before"
	// fieldNitroIgnored: the driver reads it, but on a Nitro node neither
	// path acts on it.
	fieldNitroIgnored = "nitro-ignored"
	// fieldConfidential: only a confidential node's driver reads it, and a
	// confidential node runs no parked pool (newNitroParkPool).
	fieldConfidential = "confidential"
	// fieldService: the service reads it; the Firecracker driver does not.
	fieldService = "service"
)

var nitroParkFields = map[string]string{
	"Image":                 fieldKeyed,        // the key's image
	"ImageDistributionMode": fieldKeyed,        // nitroRegistryCopy
	"ImageRegistryRef":      fieldKeyed,        // nitroRegistryCopy
	"CPU":                   fieldKeyed,        // vCPUs
	"MemoryMB":              fieldKeyed,        // memory
	"DiskGB":                fieldKeyed,        // disk (0 is the default)
	"Registry":              fieldKeyed,        // a registry login boots cold
	"TemplateID":            fieldKeyed,        // boots cold (Nitro refuses templates)
	"OverlaySizeGB":         fieldKeyed,        // boots cold
	"NetworkBlockAll":       fieldKeyed,        // boots cold (egress_block_all)
	"NetworkAllowOut":       fieldClaim,        // installed at the claim; the key checks it is an address policy
	"NetworkDenyOut":        fieldClaim,        // as NetworkAllowOut
	"Env":                   fieldClaim,        // set_env
	"Runtime":               fieldBefore,       // checkRuntimeFits
	"ContainerCommand":      fieldNitroIgnored, // runsGuestCommand is false on Nitro; only a measured guest takes one
	"Confidential":          fieldConfidential, // the measured guest's sealed env
	"Identity":              fieldConfidential, // the measured guest's KMS role
	"ImageDigest":           fieldService,      // pinned into Image by the service (pinImageDigest)
	"ImageVerifiedAt":       fieldService,
	"OSUser":                fieldService,
	"VerifyRegistryAccess":  fieldService, // the Docker client's
	"RequireNonRootUser":    fieldService, // container runtimes only
	"Mounts":                fieldService, // refused for Firecracker
	"PlatformVolumes":       fieldService, // become Mounts
	"Lifecycle":             fieldService,
	"Failover":              fieldService,
	"Name":                  fieldService,
	"Tags":                  fieldService,
	"CompatState":           fieldService,
	"GPUs":                  fieldService, // refused for Firecracker
	"Placement":             fieldService,
	"NetworkBytesInLimit":   fieldService, // refused for Firecracker
	"NetworkBytesOutLimit":  fieldService, // refused for Firecracker
	"EgressProfiles":        fieldService, // expanded into the lists by the service
	"NetworkEgressMode":     fieldService, // gateway mode: the driver gets block-all
	"NetworkEgressRules":    fieldService, // refused for Firecracker
	"EgressWithheldEnv":     fieldService, // withheld from Env by the service
	"AllowPublicTraffic":    fieldService,
	"MaskRequestHost":       fieldService,
	"CustomDomains":         fieldService,
	"CreateRequestDigests":  fieldService,
	"Durability":            fieldService,
	"ModuleRef":             fieldService, // WASM
	"TenantID":              fieldService,
}

// Every field of a create is classified, and the driver's code agrees: a
// field said to be the service's alone is never read as req.<Field> in this
// package, and each keyed or claimed one is.
func TestNitroParkClassifiesEveryCreateField(t *testing.T) {
	typ := reflect.TypeOf(models.CreateSandboxRequest{})
	seen := map[string]bool{}
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		seen[name] = true
		if _, ok := nitroParkFields[name]; !ok {
			t.Errorf("CreateSandboxRequest.%s is not classified for the Nitro parked pool: add it to nitroParkFields, and to nitroParkKeyOrReason or adoptParked if the cold path acts on it", name)
		}
	}
	for name := range nitroParkFields {
		if !seen[name] {
			t.Errorf("nitroParkFields lists %s, which CreateSandboxRequest no longer has", name)
		}
	}

	var src strings.Builder
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src.Write(b)
	}
	code := src.String()
	for name, class := range nitroParkFields {
		read := regexp.MustCompile(`\breq\.` + name + `\b`).MatchString(code)
		switch class {
		case fieldService:
			if read {
				t.Errorf("the driver reads req.%s, classified as the service's alone: classify it again", name)
			}
		case fieldKeyed, fieldClaim:
			if !read {
				t.Errorf("req.%s is classified %s, but the driver never reads it", name, class)
			}
		}
	}
}
