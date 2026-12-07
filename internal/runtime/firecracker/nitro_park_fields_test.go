package firecracker

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"reflect"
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
// field said to be the service's alone is never selected on a
// models.CreateSandboxRequest anywhere in this package, and each keyed or
// claimed one is. "Selected" is by type, whatever the value is called
// (createRequestFieldUses).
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
	uses := createRequestFieldUses(t)
	for name, class := range nitroParkFields {
		switch class {
		case fieldService:
			if uses[name] {
				t.Errorf("the driver uses CreateSandboxRequest.%s, classified as the service's alone: classify it again", name)
			}
		case fieldKeyed, fieldClaim:
			if !uses[name] {
				t.Errorf("CreateSandboxRequest.%s is classified %s, but the driver never uses it", name, class)
			}
		}
	}
}

// firecrackerPkg is this package's import path.
const firecrackerPkg = "github.com/aerol-ai/microvm/internal/runtime/firecracker"

// createRequestFieldUses type-checks this package's own files (no tests)
// for the platform the test runs on, from the export data `go list
// -export` hands out, and reports each field of models.CreateSandboxRequest
// the code selects: x.F on a value or pointer of that type, or promoted
// through a struct that embeds it, whatever x is called. A file a build
// constraint leaves out here is not type-checked, so it must not name the
// type at all; the other platform's run (CI is Linux) checks it.
func createRequestFieldUses(t *testing.T) map[string]bool {
	t.Helper()
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range pkg.IgnoredGoFiles {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "CreateSandboxRequest") {
			t.Fatalf("%s names CreateSandboxRequest but is left out on this platform, so its uses are not type-checked here", name)
		}
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is needed to read export data: %v", err)
	}
	out, err := exec.Command(gobin, "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(pkg.GoFiles))
	for _, name := range pkg.GoFiles {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	info := &types.Info{Selections: map[*ast.SelectorExpr]*types.Selection{}}
	checked, err := conf.Check(firecrackerPkg, fset, files, info)
	if err != nil {
		t.Fatalf("type-check: %v", err)
	}
	// The fields' own objects, from the models package this check imported:
	// a selection names one of them however it reached it.
	fields := map[*types.Var]string{}
	for _, imp := range checked.Imports() {
		if imp.Path() != "github.com/aerol-ai/microvm/pkg/models" {
			continue
		}
		st := imp.Scope().Lookup("CreateSandboxRequest").Type().Underlying().(*types.Struct)
		for i := range st.NumFields() {
			fields[st.Field(i)] = st.Field(i).Name()
		}
	}
	if len(fields) == 0 {
		t.Fatal("this package does not import models.CreateSandboxRequest")
	}
	uses := map[string]bool{}
	for _, sel := range info.Selections {
		if v, ok := sel.Obj().(*types.Var); ok && sel.Kind() == types.FieldVal {
			if name, ok := fields[v]; ok {
				uses[name] = true
			}
		}
	}
	return uses
}
