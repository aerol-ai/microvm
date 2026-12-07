package safety

import (
	"bufio"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// The measured guest for confidential Nitro sandboxes (packaging/guest-
// initrd, plans/security-gaps-m1-m4.md §5.2): an initrd and an EIF that
// joins it to the guest kernel, built the same every time, and the PCR0,
// PCR1 and PCR2 the Nitro System measures for that EIF, published with
// every release. A key policy or a verifier pins those values, so they must
// name exactly what the tagged source builds. These checks keep the parts
// that make that true: the pins, the measured command line and flags (and
// that the flags still match what the driver launches), the init's
// standard-library-only build, the PCR recipe (against a second, Go
// implementation of AWS's published one), the two builds and their
// comparison in guest-kernel.yml, and the release that ships the files.

const (
	guestInitrdName = "nitro-guest-initrd_x86_64.cpio.gz"
	guestEIFName    = "nitro-guest_x86_64.eif"
	guestPCRsName   = "nitro-guest_x86_64.pcrs.json"
	guestSumsName   = "nitro-guest_x86_64.sha256"
)

func readGuestInitrdEnv(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot(t), "packaging", "guest-initrd", "nitro.env"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !regexp.MustCompile(`^NITRO_GUEST_[A-Z0-9_]+$`).MatchString(k) {
			t.Fatalf("nitro.env: %q is not a NITRO_GUEST_*=value line", line)
		}
		out[k] = strings.Trim(v, `"`)
	}
	return out
}

// TestGuestInitrdPins: every input is pinned by something that cannot move
// (an image digest, a commit and its archive's SHA-256, a dated snapshot, a
// fixed time), and the result pins are real values.
func TestGuestInitrdPins(t *testing.T) {
	env := readGuestInitrdEnv(t)
	hex64, hex96 := `^[0-9a-f]{64}$`, `^[0-9a-f]{96}$`
	for key, re := range map[string]string{
		"NITRO_GUEST_GO_IMAGE":                `^golang:[0-9.]+-trixie@sha256:[0-9a-f]{64}$`,
		"NITRO_GUEST_RUST_IMAGE":              `^rust:[0-9.]+-slim-trixie@sha256:[0-9a-f]{64}$`,
		"NITRO_GUEST_INIT_PACKAGE":            `^\./cmd/aerolvm-guest-init$`,
		"NITRO_GUEST_DEBIAN_SNAPSHOT":         `^[0-9]{8}T[0-9]{6}Z$`,
		"NITRO_GUEST_GO_PACKAGES":             `^[a-z0-9.+-]+( [a-z0-9.+-]+)*$`,
		"NITRO_GUEST_MKFS_PACKAGES":           `^e2fsprogs( [a-z0-9.+-]+)*$`,
		"NITRO_GUEST_MKFS_LIBS":               `^lib[a-z0-9_]+\.so\.[0-9]+( lib[a-z0-9_]+\.so\.[0-9]+)*$`,
		"NITRO_GUEST_RUST_PACKAGES":           `^[a-z0-9.+-]+( [a-z0-9.+-]+)*$`,
		"NITRO_GUEST_EIF_BUILD_COMMIT":        `^[0-9a-f]{40}$`,
		"NITRO_GUEST_EIF_BUILD_SOURCE_URL":    `^https://codeload\.github\.com/aws/aws-nitro-enclaves-image-format/tar\.gz/[0-9a-f]{40}$`,
		"NITRO_GUEST_EIF_BUILD_SOURCE_SHA256": hex64,
		"NITRO_GUEST_SOURCE_DATE_EPOCH":       `^[1-9][0-9]{9}$`,
		"NITRO_GUEST_EIF_BUILD_TIME":          `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00$`,
		"NITRO_GUEST_EIF_NAME":                `^[a-z][a-z0-9-]*$`,
		"NITRO_GUEST_EIF_VERSION":             `^[0-9][0-9.]*$`,
		"NITRO_GUEST_EIF_FLAGS_HEX":           `^0x[0-9a-f]{4}$`,
		"NITRO_GUEST_INITRD_SHA256_X86_64":    hex64,
		"NITRO_GUEST_EIF_SHA256_X86_64":       hex64,
		"NITRO_GUEST_PCR0_X86_64":             hex96,
		"NITRO_GUEST_PCR1_X86_64":             hex96,
		"NITRO_GUEST_PCR2_X86_64":             hex96,
		"NITRO_GUEST_PCR6_X86_64":             hex96,
	} {
		if !regexp.MustCompile(re).MatchString(env[key]) {
			t.Errorf("nitro.env %s = %q, want %s", key, env[key], re)
		}
	}
	if !strings.HasSuffix(env["NITRO_GUEST_EIF_BUILD_SOURCE_URL"], "/"+env["NITRO_GUEST_EIF_BUILD_COMMIT"]) {
		t.Errorf("NITRO_GUEST_EIF_BUILD_SOURCE_URL is not the archive of NITRO_GUEST_EIF_BUILD_COMMIT")
	}
	epoch, _ := strconv.ParseInt(env["NITRO_GUEST_SOURCE_DATE_EPOCH"], 10, 64)
	if got := time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05") + "+00:00"; got != env["NITRO_GUEST_EIF_BUILD_TIME"] {
		t.Errorf("NITRO_GUEST_EIF_BUILD_TIME %s is not NITRO_GUEST_SOURCE_DATE_EPOCH (%s)", env["NITRO_GUEST_EIF_BUILD_TIME"], got)
	}
	for _, key := range []string{"NITRO_GUEST_INITRD_SHA256_X86_64", "NITRO_GUEST_EIF_SHA256_X86_64",
		"NITRO_GUEST_PCR0_X86_64", "NITRO_GUEST_PCR1_X86_64", "NITRO_GUEST_PCR2_X86_64", "NITRO_GUEST_PCR6_X86_64"} {
		if strings.Trim(env[key], "0") == "" {
			t.Errorf("%s is a placeholder: pin the value the workflow's two builds gave", key)
		}
	}
	// The Go toolchain is the module's: the init is built with the same Go
	// as the rest of the release.
	gomod, err := os.ReadFile(filepath.Join(repoRoot(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	goLine := regexp.MustCompile(`(?m)^go ([0-9.]+)$`).FindSubmatch(gomod)
	if goLine == nil || !strings.HasPrefix(env["NITRO_GUEST_GO_IMAGE"], "golang:"+string(goLine[1])+"-") {
		t.Errorf("NITRO_GUEST_GO_IMAGE %s is not go.mod's Go %s", env["NITRO_GUEST_GO_IMAGE"], goLine)
	}
}

// TestGuestInitrdCmdline: the measured command line is one for every
// sandbox and boots from the initrd alone. It has nothing per sandbox
// (ip=), no other root or init, keeps PCI on (Nitro devices are PCI), turns
// IPv6 off on the guest's interfaces as every KVM guest's line does
// (internal/runtime/firecracker guestNoIPv6Arg), and has no quote or
// backslash (it is written as is into pcrs.json). It zeroes each page as
// it is freed (init_on_free=1), so nothing the init held (its key, the
// copies Go made of it) is left in memory the sandbox's code could read:
// nothing that turns that off (page poisoning, which takes precedence),
// tells the kernel to keep memory as it is, or points it at a saved
// memory image to resume from (resume=, resume_offset=, hibernate=: the
// guest kernel builds hibernation). Nor anything that changes the guest
// before /init runs: initrd= (the x86 EFI stub loads one more initrd after
// the measured one) or a sysctl. word (the kernel sets that sysctl before
// /init runs, kernel.core_pattern say).
func TestGuestInitrdCmdline(t *testing.T) {
	cmdline := readGuestInitrdEnv(t)["NITRO_GUEST_CMDLINE"]
	words := strings.Fields(cmdline)
	noIPv6 := goConsts(t, filepath.Join(repoRoot(t), "internal", "runtime", "firecracker", "coldboot_agent.go"))["guestNoIPv6Arg"]
	if noIPv6 == "" {
		t.Fatal("internal/runtime/firecracker has no guestNoIPv6Arg")
	}
	for _, want := range []string{"console=ttyS0", "panic=1", "initcall_blacklist=i8042_init", noIPv6, "init_on_free=1"} {
		if !slices.Contains(words, want) {
			t.Errorf("NITRO_GUEST_CMDLINE %q lacks %s", cmdline, want)
		}
	}
	for _, w := range words {
		for _, bad := range []string{"ip=", "root=", "init=", "rdinit=", "pci=", "nokaslr", "debug", "earlyprintk", "nomodules",
			"page_poison", "init_on_alloc", "crashkernel", "memmap", "mem=", "resume=", "resume_offset=", "hibernate=", "initrd=", "sysctl."} {
			if strings.HasPrefix(w, bad) {
				t.Errorf("NITRO_GUEST_CMDLINE has %q", w)
			}
		}
		if strings.HasPrefix(w, "init_on_free=") && w != "init_on_free=1" {
			t.Errorf("NITRO_GUEST_CMDLINE has %q: the last init_on_free wins", w)
		}
	}
	if strings.ContainsAny(cmdline, "\"\\\t\n") || strings.Join(words, " ") != cmdline {
		t.Errorf("NITRO_GUEST_CMDLINE %q must be plain words with single spaces", cmdline)
	}
}

// The EIF header's matched flags (aws-nitro-enclaves-image-format
// src/defs/mod.rs; Firecracker src/vmm/src/nitro_enclave/ne_ioctl.rs).
var eifFlagBits = map[string]uint16{
	"--pcie": 1 << 6, "--pcie-vsock": 1 << 7, "--pcie-hotplug": 1 << 8, "--pcie-virtio": 1 << 9,
	"--cpu-overcommit": 1 << 11, "--cpu-accounting": 1 << 12, "--pcie-numa": 1 << 13,
}

// TestGuestInitrdFlagsMatchTheDriver: a pre-built EIF launches only when
// its flags equal the ones Firecracker derives from PUT /enclave, and the
// flags are in PCR0. So the published PCR0 is good only while the driver
// sends what the EIF was built for: confidential mode, no debug mode, CPU
// overcommit, and none of hot plug, CPU accounting or NUMA nodes. A change
// to either side fails here.
func TestGuestInitrdFlagsMatchTheDriver(t *testing.T) {
	env := readGuestInitrdEnv(t)
	var flags uint16
	for _, f := range strings.Fields(env["NITRO_GUEST_EIF_FLAGS"]) {
		bit, ok := eifFlagBits[f]
		if !ok {
			t.Fatalf("NITRO_GUEST_EIF_FLAGS has %q, not an eif_build flag", f)
		}
		flags |= bit
	}
	if got := fmt.Sprintf("0x%04x", flags); got != env["NITRO_GUEST_EIF_FLAGS_HEX"] {
		t.Errorf("NITRO_GUEST_EIF_FLAGS gives %s, NITRO_GUEST_EIF_FLAGS_HEX says %s", got, env["NITRO_GUEST_EIF_FLAGS_HEX"])
	}
	// Firecracker always asks for PCIE and PCIE_VIRTIO; the driver adds
	// CPU_OVERCOMMIT (cpu_overcommit true) and nothing else.
	if want := eifFlagBits["--pcie"] | eifFlagBits["--pcie-virtio"] | eifFlagBits["--cpu-overcommit"]; flags != want {
		t.Errorf("EIF flags %#04x, want %#04x (PCIE, PCIE_VIRTIO, CPU_OVERCOMMIT)", flags, want)
	}

	fset := token.NewFileSet()
	types, err := parser.ParseFile(fset, filepath.Join(repoRoot(t), "pkg", "firecracker", "types.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	ast.Inspect(types, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "Enclave" {
			return true
		}
		for _, f := range ts.Type.(*ast.StructType).Fields.List {
			tags = append(tags, f.Tag.Value)
		}
		return false
	})
	if want := []string{"`json:\"direct_mode\"`", "`json:\"debug_mode\"`", "`json:\"cpu_overcommit\"`"}; !slices.Equal(tags, want) {
		t.Errorf("firecracker.Enclave sends %v, want %v: a new PUT /enclave field (hot plug, CPU accounting, NUMA) changes the EIF's flags and PCR0", tags, want)
	}

	nitro, err := parser.ParseFile(fset, filepath.Join(repoRoot(t), "internal", "runtime", "firecracker", "nitro.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	ast.Inspect(nitro, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "putEnclave" {
			return true
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if sel, isSel := cl.Type.(*ast.SelectorExpr); !isSel || sel.Sel.Name != "Enclave" {
				return true
			}
			for _, e := range cl.Elts {
				kv := e.(*ast.KeyValueExpr)
				fields[kv.Key.(*ast.Ident).Name] = exprSource(t, fset, kv.Value)
			}
			return false
		})
		return false
	})
	// putEnclave is the only PUT /enclave: a second launch path (the parked
	// pool, a move) with other settings would not boot this EIF.
	var got []string
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(repoRoot(t), top), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			if strings.Contains(string(mustRead(t, path)), "firecracker.Enclave{") {
				rel, _ := filepath.Rel(repoRoot(t), path)
				got = append(got, filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"internal/runtime/firecracker/nitro.go"}) {
		t.Errorf("firecracker.Enclave is built in %v; only putEnclave (internal/runtime/firecracker/nitro.go) may send PUT /enclave", got)
	}
	if fields["CPUOvercommit"] != "true" {
		t.Errorf("putEnclave sends CPUOvercommit %q; the EIF is built with --cpu-overcommit", fields["CPUOvercommit"])
	}
	if v, ok := fields["DebugMode"]; ok && v != "false" {
		t.Errorf("putEnclave sends DebugMode %q: debug mode zeroes the PCRs", v)
	}
	if fields["DirectMode"] != "d.cfg.NitroMode != config.FirecrackerNitroModeConfidential" {
		t.Errorf("putEnclave sends DirectMode %q; confidential mode must be what turns it off", fields["DirectMode"])
	}
}

// exprSource is an expression's Go source, as written.
func exprSource(t *testing.T, fset *token.FileSet, e ast.Expr) string {
	t.Helper()
	src := mustRead(t, fset.Position(e.Pos()).Filename)
	return string(src[fset.Position(e.Pos()).Offset:fset.Position(e.End()).Offset])
}

// TestGuestInitBuildsFromTheStandardLibrary: the initrd's bytes must not
// move with a dependency bump, so the init imports the standard library
// only and builds from guest-init.mod, which requires nothing.
func TestGuestInitBuildsFromTheStandardLibrary(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "cmd", "aerolvm-guest-init")
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s (%v)", dir, err)
	}
	fset := token.NewFileSet()
	sawPort := false
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if file.Name.Name != "main" {
			t.Errorf("%s is package %s, want main", f, file.Name.Name)
		}
		for _, imp := range file.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
				t.Errorf("%s imports %s: the init uses the standard library only", filepath.Base(f), path)
			}
		}
		// The live check and the docs dial this port.
		if regexp.MustCompile(`(?m)^\s*hostPort = 5000$`).Match(mustRead(t, f)) {
			sawPort = true
		}
	}
	if !sawPort {
		t.Error("cmd/aerolvm-guest-init no longer dials the parent on vsock port 5000")
	}
	mod := string(mustRead(t, filepath.Join(repoRoot(t), "packaging", "guest-initrd", "guest-init.mod")))
	if !regexp.MustCompile(`(?m)^module github\.com/aerol-ai/microvm$`).MatchString(mod) {
		t.Error("guest-init.mod must name the module github.com/aerol-ai/microvm")
	}
	if regexp.MustCompile(`(?m)^\s*(require|replace|exclude|toolchain|godebug)\b`).MatchString(mod) {
		t.Errorf("guest-init.mod must require nothing:\n%s", mod)
	}
	goVer := regexp.MustCompile(`(?m)^go ([0-9]+\.[0-9]+)$`).FindStringSubmatch(mod)
	gomod := string(mustRead(t, filepath.Join(repoRoot(t), "go.mod")))
	if goVer == nil || !strings.Contains(gomod, "\ngo "+goVer[1]+".") {
		t.Errorf("guest-init.mod's go line %v is not go.mod's language version", goVer)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestGuestInitrdBuildScript: build.sh takes eif_build's source only with
// its pins, builds it from the pinned Cargo.lock without the AWS SDK,
// builds the init with no VCS stamp or build paths, packs the initrd with
// fixed names, owners and times, and stops unless its PCRs equal
// eif_build's.
func TestGuestInitrdBuildScript(t *testing.T) {
	path := filepath.Join(repoRoot(t), "packaging", "guest-initrd", "build.sh")
	if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("bash -n build.sh: %v\n%s", err, out)
	}
	script := string(mustRead(t, path))
	for _, want := range []string{
		`[[ "$got" == "$NITRO_GUEST_EIF_BUILD_SOURCE_SHA256" ]]`,
		`[[ "$commit" == "$NITRO_GUEST_EIF_BUILD_COMMIT" ]]`,
		`[[ "$got" == "${NITRO_KERNEL_SHA256_X86_64:-}" ]]`,
		`"URIs: $snap/debian/$NITRO_GUEST_DEBIAN_SNAPSHOT"`,
		`export DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC`,
		`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=`,
		`go build -modfile=/recipe/guest-init.mod -trimpath -buildvcs=false`,
		`-ldflags='-s -w -buildid='`,
		`find . -exec touch -h -d "@$NITRO_GUEST_SOURCE_DATE_EPOCH" {} +`,
		`find . -print0 | LC_ALL=C sort -z |`,
		`cpio --null --create --format=newc --reproducible --owner=0:0 --quiet |`,
		`gzip -9 -n >/work/initrd.cpio.gz`,
		`eif_build_dep='aws-nitro-enclaves-image-format = { version = "0.9", path = ".." }'`,
		`cp /recipe/eif_build.Cargo.lock Cargo.lock`,
		`(cd eif_build && cargo build --locked --release)`,
		`$NITRO_GUEST_EIF_FLAGS --build-time "$NITRO_GUEST_EIF_BUILD_TIME"`,
		`--kernel /work/kernel.bzImage --cmdline "$NITRO_GUEST_CMDLINE" --ramdisk /work/initrd.cpio.gz`,
		`[[ "$printed" == "${!mine}" ]] || die`,
		`docker run --rm --platform linux/amd64`,
		`run_in -v "$repo:/src:ro" "$NITRO_GUEST_GO_IMAGE" bash /recipe/build.sh --inside-initrd`,
		`run_in "$NITRO_GUEST_RUST_IMAGE" bash /recipe/build.sh --inside-eif build`,
		// mke2fs comes from the snapshot's packages as they are, and runs
		// once in the packed root before the initrd is made.
		`download $NITRO_GUEST_MKFS_PACKAGES`,
		`dpkg-deb -x "$deb" /build/pkgs`,
		`guest_mkfs_files /build/root`,
		`chroot "$root" /lib/ld-linux-x86-64.so.2 --library-path /lib /sbin/mke2fs -V`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build.sh lacks %q", want)
		}
	}
	if n := strings.Count(script, `apt-get "${apt[@]}" install`); n != 1 {
		t.Errorf("build.sh installs packages in %d places, want 1 (apt_snapshot)", n)
	}
	for _, want := range []string{`apt_snapshot "$NITRO_GUEST_GO_PACKAGES"`, `apt_snapshot "$NITRO_GUEST_RUST_PACKAGES"`} {
		if !strings.Contains(script, want) {
			t.Errorf("build.sh lacks %q", want)
		}
	}
	// The lock is the one cargo resolved for this commit: it names the
	// library at the pinned version and eif_build.
	lock := string(mustRead(t, filepath.Join(repoRoot(t), "packaging", "guest-initrd", "eif_build.Cargo.lock")))
	for _, want := range []string{"version = 4\n", "name = \"eif_build\"\nversion = \"0.4.0\"\n", "name = \"aws-nitro-enclaves-image-format\"\nversion = \"0.9.0\"\n"} {
		if !strings.Contains(lock, want) {
			t.Errorf("eif_build.Cargo.lock lacks %q", want)
		}
	}
}

// eifSection is one section of a test EIF.
type eifSection struct {
	typ  uint16
	data []byte
}

const (
	eifKernel   = 1
	eifCmdline  = 2
	eifRamdisk  = 3
	eifMetadata = 5
)

// makeEIF writes an EIF as the EIF format's README describes it: a
// 548-byte big-endian header, then each section's 12-byte header and data.
func makeEIF(flags uint16, sections []eifSection, trailing []byte) []byte {
	hdr := make([]byte, 548)
	copy(hdr, ".eif")
	binary.BigEndian.PutUint16(hdr[4:], 4)
	binary.BigEndian.PutUint16(hdr[6:], flags)
	binary.BigEndian.PutUint64(hdr[8:], 1<<30)
	binary.BigEndian.PutUint64(hdr[16:], 2)
	binary.BigEndian.PutUint16(hdr[26:], uint16(len(sections)))
	var body []byte
	for i, s := range sections {
		binary.BigEndian.PutUint64(hdr[28+8*i:], uint64(548+len(body)))
		binary.BigEndian.PutUint64(hdr[284+8*i:], uint64(len(s.data)))
		sh := make([]byte, 12)
		binary.BigEndian.PutUint16(sh, s.typ)
		binary.BigEndian.PutUint64(sh[4:], uint64(len(s.data)))
		body = append(append(body, sh...), s.data...)
	}
	return append(append(hdr, body...), trailing...)
}

// measured is a PCR measured once: SHA-384(48 zero bytes || SHA-384(data)).
func measured(data []byte) string {
	inner := sha512.Sum384(data)
	outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	return hex.EncodeToString(outer[:])
}

// wantPCRs is the EIF format README's recipe, written again in Go.
func wantPCRs(flags uint16, sections []eifSection, file []byte, extent int) map[string]string {
	var pcr0, pcr1, pcr2 []byte
	ramdisks := 0
	for _, s := range sections {
		switch s.typ {
		case eifKernel, eifCmdline:
			pcr0, pcr1 = append(pcr0, s.data...), append(pcr1, s.data...)
		case eifRamdisk:
			pcr0 = append(pcr0, s.data...)
			if ramdisks == 0 {
				pcr1 = append(pcr1, s.data...)
			} else {
				pcr2 = append(pcr2, s.data...)
			}
			ramdisks++
		}
	}
	if fold := flags &^ 1; fold != 0 {
		pcr0 = append(pcr0, byte(fold>>8), byte(fold))
	}
	return map[string]string{"PCR0": measured(pcr0), "PCR1": measured(pcr1), "PCR2": measured(pcr2), "PCR6": measured(file[:extent])}
}

// copyGuestRecipe puts build.sh and the given nitro.env files in a temp
// tree shaped like packaging/, so --verify and --pcrs run on test data.
func copyGuestRecipe(t *testing.T, guestEnv, kernelEnv string) string {
	t.Helper()
	root := t.TempDir()
	recipe := filepath.Join(root, "packaging", "guest-initrd")
	mustMkdir(t, recipe)
	mustMkdir(t, filepath.Join(root, "packaging", "guest-kernel"))
	mustWrite(t, filepath.Join(recipe, "build.sh"), string(mustRead(t, filepath.Join(repoRoot(t), "packaging", "guest-initrd", "build.sh"))))
	mustWrite(t, filepath.Join(recipe, "nitro.env"), guestEnv)
	mustWrite(t, filepath.Join(root, "packaging", "guest-kernel", "nitro.env"), kernelEnv)
	return filepath.Join(recipe, "build.sh")
}

// TestGuestPCRRecipe runs build.sh --pcrs, the recipe the build, the
// workflow's check and a release's verifier use, against EIFs made here and
// the README's recipe written again in Go.
func TestGuestPCRRecipe(t *testing.T) {
	script := copyGuestRecipe(t, "", "")
	kernel, cmdline := []byte("a kernel\x00with a zero byte"), []byte("console=ttyS0 panic=1")
	meta := []byte(`{"ImageName":"x"}`)
	for _, tc := range []struct {
		name     string
		flags    uint16
		sections []eifSection
		trailing []byte
		wantErr  string
	}{
		{name: "the measured guest's shape: one ramdisk, the Nitro Sandbox flags", flags: 0x0a40,
			sections: []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifMetadata, meta}, {eifRamdisk, []byte("initrd")}}},
		{name: "two ramdisks and no matched flags: nothing folded", flags: 0,
			sections: []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifRamdisk, []byte("first")}, {eifRamdisk, []byte("second")}, {eifMetadata, meta}}},
		{name: "the ARM64 bit is not folded", flags: 0x0a41,
			sections: []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifRamdisk, []byte("r")}, {eifMetadata, meta}}},
		{name: "a ramdisk whose bytes end in a newline", flags: 0x0240,
			sections: []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifRamdisk, []byte("r\n\n")}, {eifMetadata, meta}}},
		{name: "bytes after the last section are not in PCR6", flags: 0x0a40,
			sections: []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifRamdisk, []byte("r")}}, trailing: []byte("junk")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := makeEIF(tc.flags, tc.sections, tc.trailing)
			eif := filepath.Join(t.TempDir(), "x.eif")
			mustWrite(t, eif, string(file))
			out, err := exec.Command("bash", script, "--pcrs", eif).CombinedOutput()
			if err != nil {
				t.Fatalf("build.sh --pcrs: %v\n%s", err, out)
			}
			want := wantPCRs(tc.flags, tc.sections, file, len(file)-len(tc.trailing))
			wantOut := fmt.Sprintf("PCR0=%s\nPCR1=%s\nPCR2=%s\nPCR6=%s\n", want["PCR0"], want["PCR1"], want["PCR2"], want["PCR6"])
			if string(out) != wantOut {
				t.Errorf("build.sh --pcrs:\n%s\nwant:\n%s", out, wantOut)
			}
		})
	}
	// AWS's published example (EC2 guide, "Compute the expected PCR
	// values"): an image with one initial RAM disk has PCR2
	// 21b9efbc...500a, the measurement of empty data.
	if got := measured(nil); got != "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a" {
		t.Errorf("PCR2 of one ramdisk = %s, not AWS's published value", got)
	}

	good := makeEIF(0x0a40, []eifSection{{eifKernel, kernel}, {eifCmdline, cmdline}, {eifRamdisk, []byte("r")}}, nil)
	sizeMismatch := append([]byte(nil), good...)
	binary.BigEndian.PutUint64(sizeMismatch[548+4:], 99)
	outside := append([]byte(nil), good...)
	binary.BigEndian.PutUint64(outside[284:], 1<<40)
	oneSection := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(oneSection[26:], 1)
	for name, tc := range map[string]struct {
		file    []byte
		wantErr string
	}{
		"not an EIF":                 {append([]byte("ELF!"), good[4:]...), "no .eif magic"},
		"shorter than a header":      {good[:100], "shorter than an EIF header"},
		"a section header disagrees": {sizeMismatch, "header says 99 bytes"},
		"a section outside the file": {outside, "is outside the file"},
		"one section":                {oneSection, "has 1 sections"},
	} {
		t.Run(name, func(t *testing.T) {
			eif := filepath.Join(t.TempDir(), "x.eif")
			mustWrite(t, eif, string(tc.file))
			out, err := exec.Command("bash", script, "--pcrs", eif).CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.wantErr) {
				t.Errorf("build.sh --pcrs = %v, want an error with %q:\n%s", err, tc.wantErr, out)
			}
		})
	}
}

// guestBuild is one made-up build folder for --verify.
type guestBuild struct {
	kernel, cmdline, initrd, eifRamdisk []byte
	flags                               uint16
	trailing                            []byte
	pcrsEdit                            func(string) string
	sumsEdit                            func(string) string
	skip                                string
}

// write puts the build's four files in dir and returns its EIF's PCRs and
// the SHA-256 of its initrd and EIF.
func (b guestBuild) write(t *testing.T, dir string) (map[string]string, string, string) {
	t.Helper()
	mustMkdir(t, dir)
	ramdisk := b.eifRamdisk
	if ramdisk == nil {
		ramdisk = b.initrd
	}
	sections := []eifSection{{eifKernel, b.kernel}, {eifCmdline, b.cmdline}, {eifMetadata, []byte(`{"ImageName":"aerolvm-nitro-guest"}`)}, {eifRamdisk, ramdisk}}
	eif := makeEIF(b.flags, sections, b.trailing)
	pcrs := wantPCRs(b.flags, sections, eif, len(eif)-len(b.trailing))
	// The published file, as RELEASE-VERIFICATION.md and the docs describe
	// it, written here without build.sh.
	pcrsJSON := fmt.Sprintf(`{
  "HashAlgorithm": "SHA384",
  "PCR0": "%s",
  "PCR1": "%s",
  "PCR2": "%s",
  "PCR6": "%s",
  "eif": "%s",
  "eif_sha256": "%s",
  "kernel": "nitro-guest-kernel_x86_64.bzImage",
  "kernel_sha256": "%s",
  "initrd": "%s",
  "initrd_sha256": "%s",
  "cmdline": "%s",
  "eif_flags": "0x0a40",
  "enclave": {"direct_mode": false, "debug_mode": false, "cpu_overcommit": true, "cpu_accounting": false, "hotplug_mode": false}
}
`, pcrs["PCR0"], pcrs["PCR1"], pcrs["PCR2"], pcrs["PCR6"], guestEIFName, sha256Hex(eif), sha256Hex(b.kernel),
		guestInitrdName, sha256Hex(b.initrd), b.cmdline)
	if !json.Valid([]byte(pcrsJSON)) {
		t.Fatalf("the pcrs.json shape is not JSON:\n%s", pcrsJSON)
	}
	if b.pcrsEdit != nil {
		pcrsJSON = b.pcrsEdit(pcrsJSON)
	}
	sums := fmt.Sprintf("%s  %s\n%s  %s\n%s  %s\n", sha256Hex(b.initrd), guestInitrdName, sha256Hex(eif), guestEIFName,
		sha256Hex([]byte(pcrsJSON)), guestPCRsName)
	if b.sumsEdit != nil {
		sums = b.sumsEdit(sums)
	}
	for name, content := range map[string]string{guestInitrdName: string(b.initrd), guestEIFName: string(eif), guestPCRsName: pcrsJSON, guestSumsName: sums} {
		if name != b.skip {
			mustWrite(t, filepath.Join(dir, name), content)
		}
	}
	return pcrs, sha256Hex(b.initrd), sha256Hex(eif)
}

// TestGuestInitrdVerify runs build.sh --verify, the check the workflow, the
// release and a release's verifier rely on, against made-up builds.
func TestGuestInitrdVerify(t *testing.T) {
	const cmdline = "console=ttyS0 panic=1 initcall_blacklist=i8042_init"
	kernel := []byte("the pinned kernel")
	base := guestBuild{kernel: kernel, cmdline: []byte(cmdline), initrd: []byte("initrd\x00bytes\n"), flags: 0x0a40}
	with := func(edit func(*guestBuild)) guestBuild { b := base; edit(&b); return b }
	for _, tc := range []struct {
		name       string
		builds     []guestBuild
		pinned     *guestBuild // the build whose values nitro.env pins; nil pins builds[0]
		stalePins  bool
		wantOK     bool
		wantOutput string
	}{
		{name: "two builds, the same bytes, the pinned ones", builds: []guestBuild{base, base}, wantOK: true, wantOutput: "all 2 builds are the same bytes"},
		{name: "one build (a release download), pinned", builds: []guestBuild{base}, wantOK: true, wantOutput: "the files match the pins: PCR0 "},
		{name: "the builds differ", builds: []guestBuild{base, with(func(b *guestBuild) { b.initrd = []byte("other") })}, wantOutput: "not reproducible"},
		{name: "the same bytes, not the pinned ones: prints the new pins", builds: []guestBuild{base, base}, stalePins: true,
			wantOutput: "NITRO_GUEST_PCR0_X86_64="},
		{name: "a pcrs.json that is not the EIF's", builds: []guestBuild{with(func(b *guestBuild) {
			b.pcrsEdit = func(s string) string { return strings.Replace(s, `"PCR0": "`, `"PCR0": "00`, 1) }
		})}, wantOutput: "does not hold the PCRs the recipe computes"},
		{name: "a .sha256 file that does not match its files", builds: []guestBuild{with(func(b *guestBuild) {
			b.sumsEdit = func(s string) string { return strings.Replace(s, guestEIFName, "other.eif", 1) }
		})}, wantOutput: "does not match the files next to it"},
		{name: "a file missing", builds: []guestBuild{with(func(b *guestBuild) { b.skip = guestPCRsName })}, wantOutput: "has no " + guestPCRsName},
		{name: "an EIF with another kernel", builds: []guestBuild{with(func(b *guestBuild) { b.kernel = []byte("another kernel") })},
			wantOutput: "not the pinned guest kernel's"},
		{name: "an EIF with another command line", builds: []guestBuild{with(func(b *guestBuild) { b.cmdline = []byte(cmdline + " ip=10.0.0.2") })},
			wantOutput: "its command line is not NITRO_GUEST_CMDLINE"},
		{name: "an EIF whose ramdisk is not the initrd next to it", builds: []guestBuild{with(func(b *guestBuild) { b.eifRamdisk = []byte("another initrd") })},
			wantOutput: "its ramdisk is not"},
		{name: "an EIF with other flags", builds: []guestBuild{with(func(b *guestBuild) { b.flags = 0x0240 })}, wantOutput: "flags 0x0240, want 0x0a40"},
		{name: "an EIF with bytes after its last section", builds: []guestBuild{with(func(b *guestBuild) { b.trailing = []byte("x") })},
			wantOutput: "1 bytes after its last section"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var args []string
			var pins map[string]string
			var initrdSHA, eifSHA string
			for i, b := range tc.builds {
				d := filepath.Join(dir, fmt.Sprintf("nitro-guest-image-build-%d", i+1))
				p, is, es := b.write(t, d)
				if i == 0 {
					pins, initrdSHA, eifSHA = p, is, es
				}
				args = append(args, d)
			}
			if tc.stalePins {
				pins = map[string]string{"PCR0": strings.Repeat("ab", 48), "PCR1": pins["PCR1"], "PCR2": pins["PCR2"], "PCR6": pins["PCR6"]}
			}
			guestEnv := fmt.Sprintf("NITRO_GUEST_CMDLINE=%q\nNITRO_GUEST_EIF_FLAGS_HEX=0x0a40\n"+
				"NITRO_GUEST_INITRD_SHA256_X86_64=%s\nNITRO_GUEST_EIF_SHA256_X86_64=%s\n"+
				"NITRO_GUEST_PCR0_X86_64=%s\nNITRO_GUEST_PCR1_X86_64=%s\nNITRO_GUEST_PCR2_X86_64=%s\nNITRO_GUEST_PCR6_X86_64=%s\n",
				cmdline, initrdSHA, eifSHA, pins["PCR0"], pins["PCR1"], pins["PCR2"], pins["PCR6"])
			script := copyGuestRecipe(t, guestEnv, "NITRO_KERNEL_SHA256_X86_64="+sha256Hex(kernel)+"\n")
			out, err := exec.Command("bash", append([]string{script, "--verify"}, args...)...).CombinedOutput()
			if ok := err == nil; ok != tc.wantOK {
				t.Fatalf("build.sh --verify ok=%v, want %v:\n%s", ok, tc.wantOK, out)
			}
			if !strings.Contains(string(out), tc.wantOutput) {
				t.Errorf("output lacks %q:\n%s", tc.wantOutput, out)
			}
		})
	}
}

type guestWorkflowJob struct {
	Needs    any    `yaml:"needs"`
	If       string `yaml:"if"`
	Strategy struct {
		Matrix struct {
			Include []map[string]string `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []struct {
		Name string            `yaml:"name"`
		Uses string            `yaml:"uses"`
		Run  string            `yaml:"run"`
		If   string            `yaml:"if"`
		With map[string]string `yaml:"with"`
	} `yaml:"steps"`
}

// TestGuestImageWorkflow: guest-kernel.yml builds the measured guest twice,
// each time on its own build's kernel and runner, checks both builds with
// --verify (the PCRs computed again from each EIF), and only then hands the
// files to the release as a dist-* artifact, which the release job attaches
// with everything else (TestReleaseShipsTheGuestKernel).
func TestGuestImageWorkflow(t *testing.T) {
	var wf struct {
		Jobs map[string]guestWorkflowJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(mustRead(t, filepath.Join(repoRoot(t), ".github", "workflows", "guest-kernel.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	image := wf.Jobs["image"]
	if needs, _ := image.Needs.(string); needs != "build" {
		t.Errorf("image needs %v, want build", image.Needs)
	}
	buildRunners := map[string]string{}
	for _, inc := range wf.Jobs["build"].Strategy.Matrix.Include {
		buildRunners[inc["n"]] = inc["runner"]
	}
	runners := map[string]bool{}
	for _, inc := range image.Strategy.Matrix.Include {
		runners[inc["runner"]] = true
		if buildRunners[inc["n"]] != inc["runner"] {
			t.Errorf("image build %s runs on %s, its kernel's build on %s", inc["n"], inc["runner"], buildRunners[inc["n"]])
		}
	}
	if len(image.Strategy.Matrix.Include) != 2 || len(runners) != 2 {
		t.Errorf("image matrix = %v, want two builds on two different runners", image.Strategy.Matrix.Include)
	}
	step := func(job guestWorkflowJob, match func(name, uses, run string, with map[string]string) bool) int {
		for i, s := range job.Steps {
			if match(s.Name, s.Uses, s.Run, s.With) {
				return i
			}
		}
		return -1
	}
	kernel := step(image, func(_, uses, _ string, with map[string]string) bool {
		return strings.HasPrefix(uses, "actions/download-artifact@") && with["name"] == "nitro-guest-kernel-build-${{ matrix.n }}" &&
			with["path"] == "${{ runner.temp }}/kernel"
	})
	build := step(image, func(_, _, run string, _ map[string]string) bool {
		return run == `packaging/guest-initrd/build.sh --kernel "$RUNNER_TEMP/kernel" --out "$RUNNER_TEMP/guest"`
	})
	keep := step(image, func(_, uses, _ string, with map[string]string) bool {
		return strings.HasPrefix(uses, "actions/upload-artifact@") && with["name"] == "nitro-guest-image-build-${{ matrix.n }}" &&
			with["path"] == "${{ runner.temp }}/guest/"
	})
	if kernel < 0 || build < kernel || keep < build {
		t.Errorf("image must download its kernel (step %d), build (step %d), then keep the files (step %d)", kernel, build, keep)
	}

	check := wf.Jobs["check"]
	if needs, _ := check.Needs.([]any); !slices.Contains(needs, any("image")) {
		t.Errorf("check needs %v, want image too", check.Needs)
	}
	if !strings.Contains(check.If, "!cancelled()") || !strings.Contains(check.If, "needs.build.result == 'success'") {
		t.Errorf("check runs if %q; it must run after good kernel builds even when a guest build failed", check.If)
	}
	verify := step(check, func(_, _, run string, _ map[string]string) bool {
		return strings.Contains(run, "packaging/guest-initrd/build.sh --verify builds/nitro-guest-image-build-1 builds/nitro-guest-image-build-2") &&
			strings.Contains(run, `exit "$rc"`)
	})
	handOver := step(check, func(_, _, _ string, with map[string]string) bool {
		return with["name"] == "dist-nitro-guest-image" && with["path"] == "builds/nitro-guest-image-build-1/"
	})
	if verify < 0 || handOver < verify {
		t.Errorf("check must verify both guest builds (step %d) before it hands the files to the release (step %d)", verify, handOver)
	}
	if handOver >= 0 && check.Steps[handOver].If != "" {
		t.Errorf("the hand-over runs if %q; it must run only when every check passed", check.Steps[handOver].If)
	}
}

// TestGuestPCRDocs: the docs and RELEASE-VERIFICATION.md tell a reader how
// to check a release's PCRs, with the file and commands that exist.
func TestGuestPCRDocs(t *testing.T) {
	for _, doc := range []string{
		filepath.Join("docs", "src", "content", "docs", "firecracker-architecture.mdx"),
		"RELEASE-VERIFICATION.md",
	} {
		text := string(mustRead(t, filepath.Join(repoRoot(t), doc)))
		// Confidential sandboxes boot this image, so a running sandbox's
		// PCR0-2 are these values, PCR16-19 name its image, profile,
		// sandbox and KMS settings, each with the text a verifier
		// rebuilds, and PCR20 is the hand-off: a document lists only
		// locked PCRs, so it shows PCR20 only after the hand-off locks it.
		wants := []string{guestPCRsName, guestEIFName, "packaging/guest-initrd/build.sh --pcrs", "packaging/guest-initrd/build.sh --verify",
			"Confidential sandboxes boot this image", "PCR16", "PCR17", "PCR18", "PCR19", "PCR20",
			"aerolvm-image/3 disk=guest-verified digest=", "aerolvm-profile/1 name=sealed", "aerolvm-profile/1 name=open", "aerolvm-sandbox/1 id=",
			"aerolvm-kms/1 region=", confidential.HandoffRunMeasure, "lists only the PCRs that are locked"}
		// The release notes give the value PCR20 holds after the
		// hand-off, the one an ATTEST document of a running sandbox shows.
		if doc == "RELEASE-VERIFICATION.md" {
			wants = append(wants, confidential.HandoffAfterHex())
		}
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", doc, want)
			}
		}
		// The guest no longer extends PCR20 at boot: a document made
		// before the hand-off has no PCR20 to show.
		if strings.Contains(text, "aerolvm-handoff/1 boot") {
			t.Errorf("%s still names the boot extend of PCR20", doc)
		}
	}
}

// goConsts reads the string and integer constants (and simple package
// variables of those kinds) a Go file declares, as written.
func goConsts(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					v := lit.Value
					if uq, err := strconv.Unquote(v); err == nil {
						v = uq
					}
					out[name.Name] = v
				}
			}
		}
	}
	return out
}

// jsonTags is the json tags of a struct type's fields, in order.
func jsonTags(t *testing.T, path, typeName string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != typeName {
			return true
		}
		for _, field := range ts.Type.(*ast.StructType).Fields.List {
			tag, _ := strconv.Unquote(field.Tag.Value)
			tags = append(tags, regexp.MustCompile(`json:"([^"]*)"`).FindStringSubmatch(tag)[1])
		}
		return false
	})
	if tags == nil {
		t.Fatalf("%s has no type %s", path, typeName)
	}
	return tags
}

// TestGuestInitMatchesTheDriver: the measured guest's init and the driver
// that boots it (cmd/aerolvm-guest-init, internal/runtime/firecracker
// nitro_guest.go) build separately, the init from the standard library
// only, so nothing but this test keeps their halves of the protocol in
// step: the port and protocol number, the BOOT config's fields, the texts
// measured into PCR16-18 (a verifier rebuilds them), the profile, the
// agent's path, the two drives' names, and the image drive's entry names,
// which pkg/oci writes and the init reads in that order.
func TestGuestInitMatchesTheDriver(t *testing.T) {
	root := repoRoot(t)
	initDir := filepath.Join(root, "cmd", "aerolvm-guest-init")
	fc := filepath.Join(root, "internal", "runtime", "firecracker")
	init := goConsts(t, filepath.Join(initDir, "protocol.go"))
	for k, v := range goConsts(t, filepath.Join(initDir, "boot.go")) {
		init[k] = v
	}
	drv := goConsts(t, filepath.Join(fc, "nitro_guest.go"))
	for k, v := range goConsts(t, filepath.Join(fc, "coldboot_agent.go")) {
		drv[k] = v
	}
	// The measured texts live in pkg/confidential, which the driver and
	// the server both use.
	for k, v := range goConsts(t, filepath.Join(root, "pkg", "confidential", "confidential.go")) {
		drv[k] = v
	}
	for initName, drvName := range map[string]string{
		"hostPort":        "guestInitPort",
		"protocolVersion": "guestInitProtocol",
		"imageMeasure":    "ImageMeasure",
		"profileMeasure":  "ProfileMeasure",
		"sandboxMeasure":  "SandboxMeasure",
		"kmsMeasure":      "KMSMeasure",
		"kmsNone":         "KMSNone",
		"handoffPCR":      "HandoffPCR",
		"handoffRun":      "HandoffRunMeasure",
		"agentPath":       "guestToolboxPath",
	} {
		if init[initName] == "" || init[initName] != drv[drvName] {
			t.Errorf("the init's %s = %q, the driver's %s = %q", initName, init[initName], drvName, drv[drvName])
		}
	}
	// The program's measure (PCR16 cmd=): the init (stdlib only) keeps a
	// copy of pkg/confidential's encoding; both pass the same vectors
	// (pkg/confidential/testdata/command_vectors.json).
	initCmd := goConsts(t, filepath.Join(initDir, "command.go"))
	confCmd := goConsts(t, filepath.Join(root, "pkg", "confidential", "command.go"))
	for initName, confName := range map[string]string{
		"commandImage": "CommandImage", "commandDomain": "CommandDomain",
	} {
		if initCmd[initName] == "" || initCmd[initName] != confCmd[confName] {
			t.Errorf("the init's %s = %q, pkg/confidential's %s = %q", initName, initCmd[initName], confName, confCmd[confName])
		}
	}
	// The sealed env (M3 PR 4): the init (stdlib only) keeps a copy of
	// pkg/envbox's format and bounds, and both open the same vectors
	// (pkg/envbox/testdata/vectors.json); PCR16's env= for none is
	// pkg/confidential's; and the init names the agent's memfd with the
	// name toolboxd reads.
	initEnv := goConsts(t, filepath.Join(initDir, "envbox.go"))
	envboxConsts := goConsts(t, filepath.Join(root, "pkg", "envbox", "envbox.go"))
	toolboxEnv := goConsts(t, filepath.Join(root, "cmd", "toolboxd", "sealed_env.go"))
	for _, pair := range []struct{ initName, otherName, other string }{
		{"envboxVersion", "Version", envboxConsts["Version"]},
		{"maxSealedEnvVars", "MaxVars", envboxConsts["MaxVars"]},
		{"envNoneMeasure", "pkg/confidential EnvNone", drv["EnvNone"]},
		{"sealedEnvFDEnv", "cmd/toolboxd sealedEnvFDEnv", toolboxEnv["sealedEnvFDEnv"]},
	} {
		if initEnv[pair.initName] == "" || initEnv[pair.initName] != pair.other {
			t.Errorf("the init's %s = %q, %s = %q", pair.initName, initEnv[pair.initName], pair.otherName, pair.other)
		}
	}
	// MaxBox is written 64 << 10 in both: a shift, not a literal.
	for path, name := range map[string]string{filepath.Join(initDir, "envbox.go"): "maxSealedEnv", filepath.Join(root, "pkg", "envbox", "envbox.go"): "MaxBox"} {
		if !strings.Contains(string(mustRead(t, path)), name+" = 64 << 10") {
			t.Errorf("%s: %s is not 64 << 10", path, name)
		}
	}
	// The init sets the memfd's name for the agent and nothing else may:
	// it is one of the names the init keeps for itself.
	if !strings.HasPrefix(initEnv["sealedEnvFDEnv"], "SB_") {
		t.Errorf("the memfd's name %q is not one the init reserves (SB_)", initEnv["sealedEnvFDEnv"])
	}

	// The image drive's entries: pkg/oci writes them, the init reads them.
	image := goConsts(t, filepath.Join(initDir, "image.go"))
	oci := goConsts(t, filepath.Join(root, "pkg", "oci", "image_drive.go"))
	for initName, ociName := range map[string]string{
		"driveIndex": "DriveIndex", "driveManifest": "DriveManifest", "driveConfig": "DriveConfig",
		"driveLayer": "DriveLayer", "driveAgent": "DriveAgent",
	} {
		if image[initName] == "" || image[initName] != oci[ociName] {
			t.Errorf("the init reads the drive entry %s = %q, pkg/oci writes %s = %q", initName, image[initName], ociName, oci[ociName])
		}
	}

	if got, want := jsonTags(t, filepath.Join(fc, "nitro_guest.go"), "guestBootConfig"), jsonTags(t, filepath.Join(initDir, "boot.go"), "bootConfig"); !slices.Equal(got, want) {
		t.Errorf("the driver's BOOT config has fields %v, the init reads %v", got, want)
	}
	if got, want := jsonTags(t, filepath.Join(fc, "nitro_guest.go"), "guestBootNetwork"), jsonTags(t, filepath.Join(initDir, "boot.go"), "bootNetwork"); !slices.Equal(got, want) {
		t.Errorf("the driver's BOOT network has fields %v, the init reads %v", got, want)
	}
	// The KMS settings: the driver sends pkg/confidential's KMS, the init
	// reads its bootKMS.
	if got, want := jsonTags(t, filepath.Join(root, "pkg", "confidential", "confidential.go"), "KMS"), jsonTags(t, filepath.Join(initDir, "boot.go"), "bootKMS"); !slices.Equal(got, want) {
		t.Errorf("the driver's KMS settings have fields %v, the init reads %v", got, want)
	}
	// The profiles: the init keeps every one pkg/confidential names (the
	// node's setting is checked against those).
	boot := string(mustRead(t, filepath.Join(initDir, "boot.go")))
	conf := goConsts(t, filepath.Join(root, "pkg", "confidential", "confidential.go"))
	if !strings.Contains(boot, `var profiles = map[string]bool{"`+conf["ProfileOpen"]+`": true, "`+conf["ProfileSealed"]+`": true}`) {
		t.Errorf("the init does not keep the profiles %q and %q", conf["ProfileOpen"], conf["ProfileSealed"])
	}
	for _, disk := range []string{drv["guestRootDisk"], drv["guestImageDisk"]} {
		if !regexp.MustCompile(`^vd[a-z]$`).MatchString(disk) || !strings.Contains(boot, "diskRE      = regexp.MustCompile(`^vd[a-z]$`)") {
			t.Errorf("the driver's drive %q is not one the init takes", disk)
		}
	}
	if drv["guestRootDisk"] == drv["guestImageDisk"] {
		t.Error("the driver gives the disk and the image drive one name")
	}
	// The agent's environment: the init takes only the variables the
	// driver sends, so a new one the driver adds must be added to the
	// init's list too, and the list holds nothing else.
	sent := funcStrings(t, filepath.Join(fc, "coldboot_agent.go"), "toolboxEnvVars", regexp.MustCompile(`^SB_TOOLBOX_[A-Z_]+$`))
	if taken := mapLitKeys(t, filepath.Join(initDir, "boot.go"), "agentEnvKeys"); len(sent) == 0 || !slices.Equal(sent, taken) {
		t.Errorf("the driver sends the agent %v, the init takes %v", sent, taken)
	}
	// The layer types: pkg/oci refuses before boot what the guest would.
	guestLayers := []string{image["mediaOCILayer"], image["mediaOCILayerGzip"], image["mediaDockerLayer"]}
	slices.Sort(guestLayers)
	if host := mapLitKeys(t, filepath.Join(root, "pkg", "oci", "image_drive.go"), "driveLayerTypes"); !slices.Equal(host, guestLayers) {
		t.Errorf("pkg/oci takes layers %v, the guest %v", host, guestLayers)
	}
}

// funcStrings is the string literals in a function's body that match re,
// sorted, each once.
func funcStrings(t *testing.T, path, name string, re *regexp.Regexp) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if v, err := strconv.Unquote(lit.Value); err == nil && re.MatchString(v) && !slices.Contains(out, v) {
					out = append(out, v)
				}
			}
			return true
		})
	}
	slices.Sort(out)
	return out
}

// mapLitKeys is the string keys of the map literal a package variable is
// set to, sorted.
func mapLitKeys(t *testing.T, path, name string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || vs.Names[0].Name != name || len(vs.Values) != 1 {
				continue
			}
			cl, ok := vs.Values[0].(*ast.CompositeLit)
			if !ok {
				t.Fatalf("%s: %s is not a map literal", path, name)
			}
			for _, e := range cl.Elts {
				kv := e.(*ast.KeyValueExpr)
				lit, ok := kv.Key.(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: a key of %s is not a string literal", path, name)
				}
				k, _ := strconv.Unquote(lit.Value)
				out = append(out, k)
			}
		}
	}
	if out == nil {
		t.Fatalf("%s has no map literal %s", path, name)
	}
	slices.Sort(out)
	return out
}

// TestDriverPinsTheGuestPCRs: the driver checks every confidential boot's
// attestation document, and a server every release's, against PCR0, PCR1,
// PCR2 and PCR6 compiled into sandboxd (pkg/confidential). They must be
// the values nitro.env pins, the EIF the agent image carries: a new guest
// with old values in sandboxd would refuse every confidential create.
func TestDriverPinsTheGuestPCRs(t *testing.T) {
	env := readGuestInitrdEnv(t)
	drv := goConsts(t, filepath.Join(repoRoot(t), "pkg", "confidential", "confidential.go"))
	for _, n := range []string{"0", "1", "2", "6"} {
		pin, got := env["NITRO_GUEST_PCR"+n+"_X86_64"], drv["PCR"+n]
		if pin == "" || got != pin {
			t.Errorf("pkg/confidential's PCR%s = %q, nitro.env pins %q: update pkg/confidential with nitro.env", n, got, pin)
		}
	}
}

// TestGuestShmMountsMatchToolboxdInit: every Firecracker guest gets the
// same /dev/shm and /dev/mqueue a container gets. Two programs mount them:
// toolboxd-init.sh on KVM and Nitro direct-mode guests, and the measured
// init's switchRoot on confidential guests. They build separately (the
// init from the standard library only, the script as text), so this is
// what keeps their source, type and options in step.
func TestGuestShmMountsMatchToolboxdInit(t *testing.T) {
	root := repoRoot(t)
	script := string(mustRead(t, filepath.Join(root, "internal", "runtime", "firecracker", "assets", "toolboxd-init.sh")))
	init := string(mustRead(t, filepath.Join(root, "cmd", "aerolvm-guest-init", "sys_linux.go")))
	flagNames := map[string]string{"syscall.MS_NOSUID": "nosuid", "syscall.MS_NODEV": "nodev", "syscall.MS_NOEXEC": "noexec"}
	for _, target := range []string{"/dev/shm", "/dev/mqueue"} {
		sh := regexp.MustCompile(`(?m)^\s*mount -t (\S+) -o (\S+) (\S+) ` + regexp.QuoteMeta(target) + ` `).FindStringSubmatch(script)
		if sh == nil {
			t.Errorf("toolboxd-init.sh mounts nothing with options on %s", target)
			continue
		}
		goEntry := regexp.MustCompile(`\{"([^"]+)", "` + regexp.QuoteMeta(target) + `", "([^"]+)", ([^,]+), "([^"]*)"\}`).FindStringSubmatch(init)
		if goEntry == nil {
			t.Errorf("cmd/aerolvm-guest-init's switchRootMounts has no %s entry", target)
			continue
		}
		var goOpts []string
		for _, f := range strings.Split(goEntry[3], "|") {
			f = strings.TrimSpace(f)
			name, ok := flagNames[f]
			if !ok {
				t.Fatalf("switchRootMounts %s: flag %q has no mount option name here; add it", target, f)
			}
			goOpts = append(goOpts, name)
		}
		if goEntry[4] != "" {
			goOpts = append(goOpts, strings.Split(goEntry[4], ",")...)
		}
		shOpts := strings.Split(sh[2], ",")
		slices.Sort(goOpts)
		slices.Sort(shOpts)
		if sh[1] != goEntry[2] || sh[3] != goEntry[1] || !slices.Equal(shOpts, goOpts) {
			t.Errorf("%s differs: toolboxd-init.sh mounts %s %q with %v; the measured init mounts %s %q with %v",
				target, sh[1], sh[3], shOpts, goEntry[2], goEntry[1], goOpts)
		}
	}
}

// TestAgentImageTakesThePinnedMeasuredGuest: the aerolvm image carries the
// EIF confidential VMs boot, the one the release built and checked
// (guest-kernel.yml), and only through the SHA-256 that
// packaging/guest-initrd/nitro.env pins; the chart points a confidential
// pool at it.
func TestAgentImageTakesThePinnedMeasuredGuest(t *testing.T) {
	root := repoRoot(t)
	dockerfile := string(mustRead(t, filepath.Join(root, "packaging", "images", "aerolvm.Dockerfile")))
	for _, want := range []string{
		"ARG NITRO_GUEST_EIF_SHA256_X86_64\n",
		"COPY ${TARGETARCH}/nitro-guest-imag[e]/ /nitro-guest-image/\n",
		`echo "${NITRO_GUEST_EIF_SHA256_X86_64}  /nitro-guest-image/nitro-guest.eif" | sha256sum -c --quiet -;`,
		"install -m 0644 /nitro-guest-image/nitro-guest.eif /out/fc-nitro/\n",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("aerolvm.Dockerfile lacks %q", want)
		}
	}
	if check, install := strings.Index(dockerfile, `echo "${NITRO_GUEST_EIF_SHA256_X86_64}`), strings.Index(dockerfile, "install -m 0644 /nitro-guest-image/"); check < 0 || install < check {
		t.Error("aerolvm.Dockerfile installs the measured guest before it checks it")
	}
	script := string(mustRead(t, filepath.Join(root, "scripts", "build-images.sh")))
	for _, want := range []string{
		`eif="$dist/nitro-guest_x86_64.eif"`,
		`install -m 0644 "$eif" "$ctx/$arch/nitro-guest-image/nitro-guest.eif"`,
		`echo "build-images: missing $eif: a pushed image must carry the measured guest" >&2`,
		`grep -E '^NITRO_GUEST_EIF_SHA256_X86_64=' "$root/packaging/guest-initrd/nitro.env"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build-images.sh lacks %q", want)
		}
	}
	wf := readKernelWorkflow(t, "release.yml")
	images := wf.Jobs["images"]
	download := slices.IndexFunc(images.Steps, func(s workflowStep) bool {
		return s.With["name"] == "dist-nitro-guest-image" && s.With["path"] == "dist"
	})
	build := slices.IndexFunc(images.Steps, func(s workflowStep) bool {
		return strings.Contains(s.Run, "scripts/build-images.sh --dist dist")
	})
	if download < 0 || build < download {
		t.Errorf("the images job must download dist-nitro-guest-image into dist (step %d) before build-images.sh (step %d)", download, build)
	}
	chart := string(mustRead(t, filepath.Join(root, "charts", "aerolvm", "templates", "_workerpod.tpl")))
	if !strings.Contains(chart, "- { name: SB_FIRECRACKER_NITRO_EIF, value: /opt/aerolvm/firecracker-nitro/nitro-guest.eif }") {
		t.Error("the chart does not point a confidential pool at the image's measured guest")
	}
}
