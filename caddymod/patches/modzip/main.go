// Command modzip serves a patched module from a local module proxy, under a
// version of its own, so a Caddy build can use it like any other module.
//
// scripts/build-caddy.sh runs it once per patched module. It takes the
// module's upstream zip (already checked against the checksum database and
// caddymod/patches/manifest.txt), renames every file from module@base/ to
// module@patched/, takes each file's content from the patched tree, and
// writes the result where GOPROXY=file://<proxy> finds it. It prints the
// new zip's h1: hash and its go.mod's h1: hash.
//
// Why a version and not a folder: a build that replaces a module with a
// local folder records it in the binary as a path with no version and no
// hash, and vulnerability scanners that read Go build info (govulncheck,
// Trivy, Grype) then skip it. Served as github.com/caddyserver/certmagic
// v0.25.7-0.0.aerolvm.1, a version that sorts just after v0.25.6, it is
// matched by the same advisories as v0.25.6 (scripts/build-caddy.sh,
// check_manifest, has the naming rule and why).
//
// The file set stays the upstream zip's. A patch that adds or removes a file
// is refused: it would need a new zip layout, which this tool does not make.
// So is anything in the patched tree that is not a regular file.
// The standard library only, so it adds nothing to caddymod's go.mod, which
// takes part in the release build's version selection.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

type options struct {
	zip      string // the upstream zip, as go mod download left it
	module   string
	from     string // the upstream version
	to       string // the patched version
	src      string // the patched tree
	proxy    string // the proxy folder to write
	infoTime string // RFC 3339, the upstream version's time
}

type result struct {
	zipSum   string // h1: of the patched zip, as go.sum records it
	goModSum string // h1: of its go.mod, the "/go.mod" line in go.sum
}

func main() { os.Exit(cli(os.Args[1:], os.Stdout, os.Stderr)) }

func cli(args []string, stdout, stderr io.Writer) int {
	var o options
	fl := flag.NewFlagSet("modzip", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.StringVar(&o.zip, "zip", "", "the upstream module zip")
	fl.StringVar(&o.module, "module", "", "the module path")
	fl.StringVar(&o.from, "from", "", "the upstream version")
	fl.StringVar(&o.to, "to", "", "the patched version")
	fl.StringVar(&o.src, "src", "", "the patched module tree")
	fl.StringVar(&o.proxy, "proxy", "", "the module proxy folder to write")
	fl.StringVar(&o.infoTime, "time", "", "the upstream version's time (RFC 3339)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	r, err := run(o)
	if err != nil {
		fmt.Fprintln(stderr, "modzip:", err)
		return 1
	}
	fmt.Fprintln(stdout, r.zipSum, r.goModSum)
	return 0
}

func run(o options) (result, error) {
	for name, v := range map[string]string{"-zip": o.zip, "-module": o.module, "-from": o.from, "-to": o.to, "-src": o.src, "-proxy": o.proxy} {
		if v == "" {
			return result{}, fmt.Errorf("%s is required", name)
		}
	}
	if o.from == o.to {
		return result{}, fmt.Errorf("the patched version must differ from %s", o.from)
	}
	if o.infoTime == "" {
		o.infoTime = time.Unix(0, 0).UTC().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, o.infoTime); err != nil {
		return result{}, fmt.Errorf("-time: %w", err)
	}
	escMod, err := escape(o.module)
	if err != nil {
		return result{}, err
	}
	escTo, err := escape(o.to)
	if err != nil {
		return result{}, err
	}

	upstream, err := zip.OpenReader(o.zip)
	if err != nil {
		return result{}, err
	}
	defer upstream.Close()
	oldPrefix, newPrefix := o.module+"@"+o.from+"/", o.module+"@"+o.to+"/"
	var names []string
	for _, f := range upstream.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		rel, ok := strings.CutPrefix(f.Name, oldPrefix)
		if !ok || rel == "" {
			return result{}, fmt.Errorf("%s holds %q, outside %s", o.zip, f.Name, oldPrefix)
		}
		// A Go module zip holds only plain relative names (the go command
		// refuses others), and this one was checked against the checksum
		// database. Refuse any other name anyway. The names are only
		// compared with the patched tree's own file list; no file path is
		// ever built from one.
		if !plainName(rel) {
			return result{}, fmt.Errorf("%s holds %q, which is not a plain relative path", o.zip, f.Name)
		}
		names = append(names, rel)
	}
	tree, err := readTree(o.src)
	if err != nil {
		return result{}, err
	}
	if err := sameFiles(o.src, tree, names); err != nil {
		return result{}, err
	}
	sort.Strings(names)

	dir := filepath.Join(o.proxy, filepath.FromSlash(escMod), "@v")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return result{}, err
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	sums := make(map[string][]byte, len(names))
	var goMod []byte
	for _, rel := range names {
		content := tree[rel]
		if rel == "go.mod" {
			goMod = content
		}
		fw, err := w.CreateHeader(&zip.FileHeader{Name: newPrefix + rel, Method: zip.Deflate})
		if err != nil {
			return result{}, err
		}
		if _, err := fw.Write(content); err != nil {
			return result{}, err
		}
		s := sha256.Sum256(content)
		sums[newPrefix+rel] = s[:]
	}
	if err := w.Close(); err != nil {
		return result{}, err
	}
	if goMod == nil {
		// A module with no go.mod gets one naming only its path, as the go
		// command synthesizes it.
		goMod = []byte("module " + o.module + "\n")
	}
	info, err := json.Marshal(struct{ Version, Time string }{o.to, o.infoTime})
	if err != nil {
		return result{}, err
	}
	for name, data := range map[string][]byte{
		escTo + ".zip":  buf.Bytes(),
		escTo + ".mod":  goMod,
		escTo + ".info": info,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return result{}, err
		}
	}
	if err := addToList(filepath.Join(dir, "list"), o.to); err != nil {
		return result{}, err
	}
	goModSum := sha256.Sum256(goMod)
	return result{
		zipSum:   hash1(sums),
		goModSum: hash1(map[string][]byte{"go.mod": goModSum[:]}),
	}, nil
}

// plainName reports whether rel is a plain relative file name, slash
// separated: no empty, "." or ".." element, no backslash, not absolute. A
// name such as "a..b.go" is plain.
func plainName(rel string) bool {
	if rel == "" || strings.Contains(rel, `\`) || !filepath.IsLocal(filepath.FromSlash(rel)) {
		return false
	}
	for _, elem := range strings.Split(rel, "/") {
		if elem == "" || elem == "." || elem == ".." {
			return false
		}
	}
	return true
}

// readTree reads every file under src, by its slash-separated name relative
// to src. Anything that is not a directory or a regular file (a symlink, a
// device) is refused: a patch changes file contents, and the zip must hold
// what is in the tree, not what a link points at.
func readTree(src string) (map[string][]byte, error) {
	tree := map[string][]byte{}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s in %s is not a regular file (%s): the patched tree may hold only regular files", rel, src, d.Type())
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		tree[rel] = content
		return nil
	})
	return tree, err
}

// sameFiles fails unless the tree read from src holds exactly the files
// named: a patch may change files, not add or remove them.
func sameFiles(src string, tree map[string][]byte, names []string) error {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	var extra []string
	for rel := range tree {
		if !want[rel] {
			extra = append(extra, rel)
		}
		delete(want, rel)
	}
	var missing []string
	for n := range want {
		missing = append(missing, n)
	}
	sort.Strings(extra)
	sort.Strings(missing)
	switch {
	case len(extra) > 0:
		return fmt.Errorf("%s has files the upstream zip does not (%s): a patch may not add files", src, strings.Join(extra, ", "))
	case len(missing) > 0:
		return fmt.Errorf("%s lacks files the upstream zip has (%s): a patch may not remove files", src, strings.Join(missing, ", "))
	}
	return nil
}

// hash1 is the go command's "h1:" hash (golang.org/x/mod/sumdb/dirhash
// Hash1): SHA-256 over the sorted lines "<sha256 hex>  <name>\n".
func hash1(sums map[string][]byte) string {
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%x  %s\n", sums[n], n)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// escape is a module path or version as a proxy names it
// (golang.org/x/mod/module EscapePath): each upper-case letter becomes "!"
// and its lower case.
func escape(s string) (string, error) {
	if s == "" || strings.Contains(s, "!") || path.Clean(s) != s || strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("cannot name %q in a module proxy", s)
	}
	var b strings.Builder
	for _, r := range s {
		if r > unicode.MaxASCII {
			return "", fmt.Errorf("cannot name %q in a module proxy", s)
		}
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String(), nil
}

// addToList adds version to a proxy's @v/list, once.
func addToList(file, version string) error {
	old, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, l := range strings.Split(string(old), "\n") {
		if l == version {
			return nil
		}
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, version+"\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
