// Offline guard for #1793: the live runs never pull a test image from
// Docker Hub.
//
// Why it matters: Docker Hub caps anonymous pulls per IP address, per
// hour. On the paid live run for the Firecracker v1.18 releases, a
// benchmark and a check failed half way with `toomanyrequests` and had to
// be run again. The Docker official images are mirrored on ECR Public
// (public.ecr.aws/docker/library/<name>:<tag>, the same digests). ECR
// Public has limits too: 1 unauthenticated pull a second from outside AWS
// and 10 a second to EC2, which cannot be raised. They are per second, not
// per hour, so a burst can still get a 429, but a run does not use them up
// for the hour. An image that is not an official one comes from
// mirror.gcr.io, Google's cache of Docker Hub: the same bytes from the same
// publisher, which the project's own registry (quay.io, ghcr.io) does not
// always give. mirror.gcr.io promises to keep nothing: if it drops an
// image, the run fails with "not found" and that image must move.
//
// Where a file names an image, the guard denies by default: any ref whose
// first part has no '.' or ':' and is not localhost is Docker Hub's, with
// or without a tag. Those places are an image key (image:, "image":,
// Image:, req.Image =, --image, sandbox_image=, --set sandbox.image=,
// SB_CONTAINERD_POOL_IMAGES=, and the default in ${IMAGE:-...}), helm's
// image.repository (--set, a YAML block under image:, a flow map), the
// items of a YAML images: list, FROM, skopeo's docker://, and the image
// arguments of docker, nerdctl and podman ("$DOCKER" too) run|create|pull,
// ctr and crictl pull, crane, and kind load docker-image. Anywhere else it
// catches a Docker Hub host, a quoted ref with a path and a tag
// (alpine/git:latest), and a listed official image or organisation with a
// tag.
//
// Known gaps, none in a live-run file today: a bare name passed to a
// function (createSandbox(t, "busybox"): only the types say it is an
// image) or held in a Go list or a variable not named for an image
// (img := "busybox"), kubectl set image, and a docker value flag not in
// runFlags before the image (docker run --memory-swappiness 0 alpine reads
// 0 as the image).
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// hubHosts are Docker Hub's own registry names.
const hubHosts = `docker\.io|index\.docker\.io|registry-1\.docker\.io|registry\.hub\.docker\.com`

// hubOfficial are Docker official images (Docker Hub's library/), and
// hubOrgs Docker Hub organisations, that a test could name with no
// registry outside an image key or command, where only a listed name is
// caught.
const (
	hubOfficial = `alpine|busybox|debian|ubuntu|fedora|centos|rockylinux|almalinux|amazonlinux|oraclelinux|archlinux|` +
		`python|node|golang|rust|ruby|php|perl|openjdk|eclipse-temurin|amazoncorretto|gradle|maven|erlang|elixir|gcc|` +
		`nginx|httpd|caddy|traefik|haproxy|redis|valkey|postgres|mysql|mariadb|mongo|memcached|rabbitmq|` +
		`elasticsearch|registry|docker|hello-world|bash|tomcat|nats|zookeeper|cassandra|influxdb|telegraf`
	hubOrgs = `library|curlimages|jupyter|moby|bitnami|nicolaka|kindest|rancher|hashicorp|grafana|prom|minio|daytonaio|e2bdev`
)

var (
	// hubHostRef is an image on a Docker Hub host, named outright.
	hubHostRef = regexp.MustCompile(`(?:^|[^A-Za-z0-9.-]|:-)((?:` + hubHosts + `)/[A-Za-z0-9._/-]+)`)
	// transportRef is a ref after skopeo's docker:// transport.
	transportRef = regexp.MustCompile(`docker://([A-Za-z0-9$][^\s"'` + "`" + `,)\]}]*)`)
	// fromRef is a Dockerfile's base image.
	fromRef = regexp.MustCompile(`(?:^|[\s"'\\n])FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9$][^\s"'` + "`" + `\\]*)`)
	// bareRef is a listed official image or organisation with a tag or a
	// digest and no registry in front: not after a '/', '.', '@' or ':'
	// (public.ecr.aws/docker/library/alpine:3.20, quay.io/jupyter/...,
	// DNS:node:...), but after a shell default's ":-" (${3:-alpine:3.20}).
	// The tag starts with a digit, or is one of the words
	// official tags use; that tells python:3.12-slim from node:probe-x (an
	// id) and registry:5000 (an address, below).
	bareRef = regexp.MustCompile(`(?:^|[^A-Za-z0-9._/@:-]|:-)((?:(?:` + hubOrgs + `)/[a-z0-9._-]+|(?:` + hubOfficial + `))` +
		`(?::(?:[0-9][A-Za-z0-9._-]*|(?:latest|lts|current|stable|edge|mainline|slim|alpine|bookworm|bullseye|buster|trixie|sid|rolling|devel|jammy|noble|focal|jdk|jre|debug)(?:[A-Za-z0-9._-]*))(?:@sha256:[0-9a-f]{64})?|@sha256:[0-9a-f]{64}))` +
		`(?:[^A-Za-z0-9._-]|$)`)
	// portTag is a host:port, not an image tag: registry:5000, node:17003.
	portTag = regexp.MustCompile(`:[0-9]{4,5}$`)
	// hubHost is a registry name that is Docker Hub's.
	hubHost = regexp.MustCompile(`^(?:` + hubHosts + `)$`)
	// hubOfficialName is a listed official image's name alone.
	hubOfficialName = regexp.MustCompile(`^(?:` + hubOfficial + `)$`)

	// imageKey is a key or variable that names an image, or images when it
	// ends in "images": image:, "image":, Image:, --image=, sandbox_image=,
	// SB_CONTAINERD_POOL_IMAGES=. Its value follows. imagePullPolicy:,
	// image.tag=, a ref that ends in "image" (x/some-image:1) and a shell
	// test of a variable ([ "$image" = x ]) are not keys.
	imageKey = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_/:@$-])[A-Za-z0-9_-]*image(s?)["']?[ \t]*(?::=|=|:)[ \t]*`)
	// imageKeyEnd is Go source that ends in an image key, so the string
	// after it is an image: Image: "x", "image": "x", image := "x".
	imageKeyEnd = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_/:@$-])[A-Za-z0-9_-]*images?["']?[ \t]*(?::=|=|:)[ \t]*$`)
	// nonOCIRuntime is a create for a runtime whose "image" names no OCI
	// image: a WASM module, or the V8-isolate host.
	nonOCIRuntime = regexp.MustCompile(`"runtime"[ \t]*:[ \t]*"(?:wasm|isolate)"`)
	// imageFlag is --image with its value after a space.
	imageFlag = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])--image[ \t]+`)
	// imageDefault is the default in ${IMAGE:-default} or ${X_IMAGES-...}.
	imageDefault = regexp.MustCompile(`(?i)\$\{[A-Za-z0-9_]*images?:?-([^}]*)\}`)
	// imageRepoKey is helm's image.repository, as --set writes it
	// (--set image.repository=busybox, sandbox.image.repository=...).
	imageRepoKey = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_/:@$-])[A-Za-z0-9_.-]*image\.repository[ \t]*[:=][ \t]*`)
	// flowRepository is the repository in a YAML flow map's text.
	flowRepository = regexp.MustCompile(`(?:^|[\s,])repository[ \t]*:[ \t]*([^,\s]+)`)
	// yamlBlockKey is a YAML key with no value on its line: the block below
	// it holds the value. Group 1 is its indent, group 2 its name.
	yamlBlockKey = regexp.MustCompile(`^([ \t]*)(?:- )?([A-Za-z0-9_-]+)[ \t]*:[ \t]*(?:#.*)?$`)
	// engineVar is a variable that holds the engine's command: "$DOCKER" run.
	engineVar = regexp.MustCompile(`(?i)^\$\{?[A-Za-z0-9_]*(?:docker|nerdctl|podman)[A-Za-z0-9_]*\}?$`)
	// shellDefault is a whole ${NAME:-default}: its default is the value.
	shellDefault = regexp.MustCompile(`^\$\{[A-Za-z0-9_]+:?-([^}]*)\}$`)
	// quotedRef is an org/name ref with a tag or a digest, quoted or a
	// whole Go string: "alpine/git:latest". It is an image anywhere. A
	// Docker Hub repository has one '/' at most, so a longer path
	// (cluster/x/snapshots/python:latest) is something else.
	quotedRef = regexp.MustCompile(`(?:^|["'` + "`" + `])([A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*` +
		`(?::[A-Za-z0-9_][A-Za-z0-9_.-]*(?:@sha256:[0-9a-f]{64})?|@sha256:[0-9a-f]{64}))(?:["'` + "`" + `]|$)`)
	// refShape is what an image ref looks like; a word that is not one is
	// not judged.
	refShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]+)?(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*` +
		`(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?(?:@sha256:[0-9a-f]{64})?$`)
)

// notImage are the values an image key can hold that name no image.
var notImage = map[string]bool{"true": true, "false": true, "null": true, "nil": true, "none": true, "yes": true, "no": true}

// isDockerHub reports whether ref, as written, is pulled from Docker Hub:
// a name with no registry in front (alpine:3.20, moby/buildkit:v0.22.0)
// or a Docker Hub host. A variable ($IMAGE, ${X}) is not judged.
func isDockerHub(ref string) bool {
	ref = strings.TrimPrefix(ref, "docker://")
	if ref == "" || ref == "scratch" || strings.ContainsAny(ref, "${}%<>") {
		return false
	}
	first, _, hasPath := strings.Cut(ref, "/")
	if !hasPath {
		return !portTag.MatchString(ref)
	}
	if hubHost.MatchString(first) {
		return true
	}
	return !strings.ContainsAny(first, ".:") && first != "localhost"
}

// hubImage reports whether a value in an image position is a Docker Hub
// image: a ref that isDockerHub, after taking a shell default's value. A
// number (${DRILL_ECR_IMAGES:-200} counts images) is not one.
func hubImage(v string) bool {
	if m := shellDefault.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	v = strings.TrimPrefix(v, "docker://")
	if notImage[strings.ToLower(v)] || strings.Trim(v, "0123456789") == "" {
		return false
	}
	return refShape.MatchString(v) && isDockerHub(v)
}

// hubListItem reports whether an item of an image list is a Docker Hub
// image. A list also holds the names of images a kit builds itself
// (images="aerolvm aerolvm-runtime"), so a bare name counts only when it
// is a listed official image.
func hubListItem(v string) bool {
	return hubImage(v) && (strings.ContainsAny(v, ":@/") || hubOfficialName.MatchString(v))
}

// keyedValues splits the text after an image key into its values: one
// quoted or bare word, or for a list (a key ending in "images", [a, b],
// (a b)) each item. In code (code is true), a bare word is an expression,
// not a name. list says the values are a list's items.
func keyedValues(rest string, plural, code bool) (values []string, list bool) {
	if rest == "" {
		return nil, false
	}
	body, list := "", plural
	switch c := rest[0]; c {
	case '"', '\'', '`':
		body, _, _ = strings.Cut(rest[1:], string(c))
	case '(', '[':
		body, _, _ = strings.Cut(rest[1:], map[byte]string{'(': ")", '[': "]"}[c])
		list = true
	case '{':
		// A YAML flow map, as helm values write it: image: {repository:
		// busybox, tag: "1.36"}. The repository is the image.
		body, _, _ = strings.Cut(rest[1:], "}")
		if m := flowRepository.FindStringSubmatch(body); m != nil {
			return []string{strings.Trim(m[1], `"'`)}, false
		}
		return nil, false
	default:
		if code {
			return nil, false
		}
		body = rest[:strings.IndexFunc(rest+" ", func(r rune) bool { return strings.ContainsRune(" \t;)}]\"'#", r) })]
	}
	if !list {
		return []string{body}, false
	}
	return strings.FieldsFunc(body, func(r rune) bool { return strings.ContainsRune(" \t,\"'`", r) }), true
}

// Value flags of the commands that name images: a flag listed here takes
// the next word as its value, so that word is not the image.
var (
	engineGlobalFlags = wordSet(`-H --host -c --context --config --log-level -n --namespace -a --address --snapshotter`)
	runFlags          = wordSet(`-a --attach --add-host --annotation --blkio-weight -c --cpu-shares --cap-add --cap-drop ` +
		`--cgroup-parent --cgroupns --cidfile --cpu-period --cpu-quota --cpus --cpuset-cpus --cpuset-mems --cwd ` +
		`--device --dns --dns-option --dns-search --domainname --entrypoint -e --env --env-file --expose --gpus ` +
		`--group-add --health-cmd --health-interval --health-retries --health-start-period --health-timeout ` +
		`-h --hostname --ip --ip6 --ipc --isolation -l --label --label-file --link --log-driver --log-opt ` +
		`--mac-address -m --memory --memory-limit --memory-reservation --memory-swap --mount --name --net ` +
		`--network --network-alias --oom-score-adj --pid --pids-limit --platform -p --publish --pull --restart ` +
		`--runtime --security-opt --shm-size --snapshotter --stop-signal --stop-timeout --storage-opt --sysctl ` +
		`--tmpfs --ulimit -u --user --userns --uts -v --volume --volume-driver --volumes-from -w --workdir`)
	pullFlags = wordSet(`--platform -u --user --snapshotter --hosts-dir --creds --auth --pod-config --label ` +
		`--max-concurrent-downloads --format --name --nodes`)
)

func wordSet(s string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(s) {
		set[w] = true
	}
	return set
}

// shellWords splits text into shell words, with quotes taken off and
// $(...) or ${...} kept whole. A command's end (; | & a redirect, a
// parenthesis or a new line) becomes the word ";". A backslash before a
// new line joins the lines.
func shellWords(text string) []string {
	var words []string
	var cur strings.Builder
	started := false
	flush := func() {
		if started {
			words = append(words, cur.String())
			cur.Reset()
			started = false
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && i+1 < len(text):
			i++
			if text[i] != '\n' {
				cur.WriteByte(text[i])
				started = true
			}
		case c == '\'' || c == '"' || c == '`':
			end := strings.IndexByte(text[i+1:], c)
			if end < 0 {
				end = len(text) - i - 1
			}
			cur.WriteString(text[i+1 : i+1+end])
			i += end + 1
			started = true
		case c == '$' && i+1 < len(text) && (text[i+1] == '(' || text[i+1] == '{'):
			open, closer, depth, j := text[i+1], map[byte]byte{'(': ')', '{': '}'}[text[i+1]], 0, i+1
			for ; j < len(text); j++ {
				if text[j] == open {
					depth++
				} else if text[j] == closer {
					if depth--; depth == 0 {
						break
					}
				}
			}
			cur.WriteString(text[i:min(j+1, len(text))])
			i = j
			started = true
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case strings.IndexByte("\n;|&<>()", c) >= 0:
			flush()
			words = append(words, ";")
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	flush()
	return words
}

// positionals returns the first n words of a command's arguments that are
// not flags or a flag's value (n < 0: all of them), up to the command's
// end.
func positionals(args []string, valueFlags map[string]bool, n int) []string {
	var out []string
	for i := 0; i < len(args) && n != 0; i++ {
		a := args[i]
		switch {
		case a == ";":
			return out
		case a == "--":
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if valueFlags[a] {
				i++
			}
		default:
			out = append(out, a)
			n--
		}
	}
	return out
}

// commandImages lists the image arguments of the commands in text that
// name images: docker, nerdctl and podman run|create|pull (also as image
// pull and container run|create), ctr and crictl pull, ctr run, crane,
// and kind load docker-image. A variable named for the engine ("$DOCKER")
// counts as the engine.
func commandImages(text string) []string {
	words := shellWords(text)
	var refs []string
	for i, w := range words {
		args := words[i+1:]
		if engineVar.MatchString(w) {
			w = "docker"
		}
		switch w {
		case "docker", "nerdctl", "podman":
			sub := positionals(args, engineGlobalFlags, 2)
			if len(sub) == 0 {
				continue
			}
			verb := sub[0]
			if (verb == "image" || verb == "container") && len(sub) == 2 {
				verb = sub[1]
			}
			at := slices.Index(args, verb)
			switch verb {
			case "run", "create":
				refs = append(refs, positionals(args[at+1:], runFlags, 1)...)
			case "pull":
				refs = append(refs, positionals(args[at+1:], pullFlags, 1)...)
			}
		case "ctr", "crictl":
			for j, a := range args {
				if a == ";" {
					break
				}
				if a == "pull" || (a == "run" && w == "ctr") {
					refs = append(refs, positionals(args[j+1:], runFlags, 1)...)
					break
				}
			}
		case "crane":
			sub := positionals(args, pullFlags, 1)
			if len(sub) == 0 {
				continue
			}
			n := map[string]int{"pull": 1, "export": 1, "digest": 1, "manifest": 1, "config": 1, "validate": 1, "copy": 2, "cp": 2}[sub[0]]
			if n > 0 {
				refs = append(refs, positionals(args[slices.Index(args, sub[0])+1:], pullFlags, n)...)
			}
		case "kind":
			if len(args) > 1 && args[0] == "load" && args[1] == "docker-image" {
				refs = append(refs, positionals(args[2:], pullFlags, -1)...)
			}
		}
	}
	return refs
}

// yamlBlockRefs lists, by line number, the Docker Hub images that YAML
// lines name in a block under an image key, where no one line shows the
// key and its value together:
//
//	images:            image:
//	  - busybox          repository: busybox
//
// An images list item counts as hubListItem judges it (a kit's own build
// names pass); a repository under image is denied by default.
func yamlBlockRefs(lines []string) map[int][]string {
	refs := map[int][]string{}
	indent := func(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }
	for i, line := range lines {
		m := yamlBlockKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := strings.ToLower(m[2])
		list, block := strings.HasSuffix(key, "images"), strings.HasSuffix(key, "image")
		if !list && !block {
			continue
		}
		at := len(m[1])
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			// The block ends at a line left of the key, or level with it
			// unless it is one of the key's own list items.
			if in := indent(lines[j]); in < at || (in == at && !(list && strings.HasPrefix(t, "- "))) {
				break
			}
			var v string
			switch {
			case list && strings.HasPrefix(t, "- "):
				v = strings.TrimSpace(strings.TrimPrefix(t, "- "))
			case block && strings.HasPrefix(t, "repository:"):
				v = strings.TrimSpace(strings.TrimPrefix(t, "repository:"))
			default:
				continue
			}
			v, _, _ = strings.Cut(v, " #")
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if (list && hubListItem(v)) || (block && hubImage(v)) {
				refs[j+1] = append(refs[j+1], v)
			}
		}
	}
	return refs
}

// dockerHubRefs lists the Docker Hub images text names. code says the
// text is a line of a program (JavaScript, Python), where a bare word
// after an image key is an expression, not a name.
func dockerHubRefs(text string, code bool) []string {
	var refs []string
	for _, m := range hubHostRef.FindAllStringSubmatch(text, -1) {
		refs = append(refs, m[1])
	}
	for _, m := range transportRef.FindAllStringSubmatch(text, -1) {
		if isDockerHub(m[1]) && !hubHostRef.MatchString(m[1]) {
			refs = append(refs, m[1])
		}
	}
	for _, m := range fromRef.FindAllStringSubmatch(text, -1) {
		// SQL has FROM too: a table name has no tag, digest or path.
		if isDockerHub(m[1]) && !hubHostRef.MatchString(m[1]) &&
			(strings.ContainsAny(m[1], ":@/") || hubOfficialName.MatchString(m[1])) {
			refs = append(refs, m[1])
		}
	}
	for _, m := range bareRef.FindAllStringSubmatch(text, -1) {
		if !portTag.MatchString(m[1]) {
			refs = append(refs, m[1])
		}
	}
	// Image positions: deny by default.
	var values []string
	keyed := func(rest string, plural bool) {
		rest, _, _ = strings.Cut(rest, "\n")
		items, list := keyedValues(rest, plural, code)
		for _, v := range items {
			if list && hubListItem(v) && !hubHostRef.MatchString(v) {
				refs = append(refs, v)
			} else if !list {
				values = append(values, v)
			}
		}
	}
	if !nonOCIRuntime.MatchString(text) {
		for _, m := range imageKey.FindAllStringSubmatchIndex(text, -1) {
			keyed(text[m[1]:], m[3] > m[2])
		}
	}
	for _, m := range imageRepoKey.FindAllStringIndex(text, -1) {
		keyed(text[m[1]:], false)
	}
	for _, m := range imageFlag.FindAllStringIndex(text, -1) {
		keyed(text[m[1]:], false)
	}
	for _, m := range imageDefault.FindAllStringSubmatch(text, -1) {
		values = append(values, m[1])
	}
	for _, m := range quotedRef.FindAllStringSubmatch(text, -1) {
		values = append(values, m[1])
	}
	values = append(values, commandImages(text)...)
	for _, v := range values {
		if hubImage(v) && !hubHostRef.MatchString(v) {
			refs = append(refs, v)
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

// hubAllowed are the Docker Hub refs a live run names on purpose, by file
// (relative to integration-tests/, or the repo for scripts/) and a text
// that holds them. In a Go file that text is the string itself, with the
// key right before it (Title: "..."), not the rest of its line; in other
// files it is the line. Each one says why.
var hubAllowed = map[string][]string{
	// The builtin:docker-hub egress profile's own check (UC-198): the
	// sandbox pulls from Docker Hub through it, so it must name Docker Hub.
	"suite/egress_phase2_test.go": {"crane pull alpine:3.20"},
	// Image name parsing: how containerd stores a short Docker Hub ref, to
	// remove it from a node. It names no image.
	"suite/cluster_chaos_support_test.go": {`"docker.io/"`},
	// Use-case titles say which image a check runs in, by its short name.
	// A title is report text; nothing pulls it.
	"suite/harness/usecases.go": {`Title: "`},
	// The create from the snapshot the gate committed: "upg-committed" is
	// that snapshot's name, which sandboxd finds before any registry.
	"upgrade-gate.sh": {`"image":"upg-committed"`},
	// A sample of the node's report, for the grader's own check. The image
	// is one the node built itself (build-import); nothing pulls it.
	"k8s/m1/vm-n1.sh": {"read=ok image=aerolvm-build/0123456789ab:latest"},
}

// goAllowText is what an allow entry is matched against for a Go string
// lit: the string, and before it the source after the last ',', '{' or
// '(' on its line (the key, as in Title: "...").
func goAllowText(prefix, lit string) string {
	return prefix[strings.LastIndexAny(prefix, ",{(")+1:] + lit
}

// liveRunFile reports whether the walk reads path: the files a live run
// runs or renders. Docs (.md) describe; the safety tests and the reports
// are not run against a live node.
func liveRunFile(path string) bool {
	base := filepath.Base(path)
	if strings.HasPrefix(base, "Dockerfile") {
		return true
	}
	switch filepath.Ext(path) {
	case ".go", ".sh", ".py", ".mjs", ".js", ".ts", ".yaml", ".yml", ".tf", ".tfvars", ".tftpl", ".json", ".toml", ".env":
		return true
	}
	return false
}

// hubRefsIn lists every Docker Hub image the live-run files under root
// name, as file:line: ref, with file relative to rel. Go files are read by
// their strings only and other files skip their comment lines, so prose
// about Docker Hub is not counted.
func hubRefsIn(rel, root string, skipDirs ...string) ([]string, error) {
	var bad []string
	// report checks refs; allowText is what an allow entry is matched
	// against (see hubAllowed).
	report := func(path string, line int, refs []string, allowText string) {
		name, _ := filepath.Rel(rel, path)
		name = filepath.ToSlash(name)
		for _, ref := range refs {
			allowed := false
			for _, ok := range hubAllowed[name] {
				allowed = allowed || strings.Contains(allowText, ok)
			}
			if !allowed {
				bad = append(bad, name+":"+strconv.Itoa(line)+": "+ref)
			}
		}
	}
	skip := map[string]bool{"reports": true, "node_modules": true}
	for _, d := range skipDirs {
		skip[d] = true
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skip[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !liveRunFile(path) {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(src), "\n")
		if strings.HasSuffix(path, ".go") {
			fset := token.NewFileSet()
			var s scanner.Scanner
			s.Init(fset.AddFile(path, -1, len(src)), src, nil, 0) // mode 0 skips comments
			for {
				pos, tok, lit := s.Scan()
				if tok == token.EOF {
					return nil
				}
				if tok != token.STRING {
					continue
				}
				p := fset.Position(pos)
				text, err := strconv.Unquote(lit)
				if err != nil {
					text = lit
				}
				refs := dockerHubRefs(text, false)
				// A string after an image key is an image: Image: "x".
				prefix := lines[p.Line-1][:p.Column-1]
				if imageKeyEnd.MatchString(prefix) && hubImage(text) && !slices.Contains(refs, text) {
					refs = append(refs, text)
				}
				report(path, p.Line, refs, goAllowText(prefix, lit))
			}
		}
		code := slices.Contains([]string{".py", ".js", ".mjs", ".ts"}, filepath.Ext(path))
		var blocks map[int][]string
		if ext := filepath.Ext(path); ext == ".yaml" || ext == ".yml" {
			blocks = yamlBlockRefs(lines)
		}
		for i := 0; i < len(lines); i++ {
			// A line that ends in a backslash goes on in the next one.
			start, line := i+1, lines[i]
			for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
				i++
				line = line[:len(line)-1] + " " + lines[i]
			}
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
				continue
			}
			report(path, start, append(dockerHubRefs(line, code), blocks[start]...), line)
		}
		return nil
	})
	return bad, err
}

// TestLiveRunsPullNoDockerHubImage keeps every image a live run pulls off
// Docker Hub: the suite, the k8s kits, the scenarios, the gates, and the
// script the kind kits build sandboxd with.
func TestLiveRunsPullNoDockerHubImage(t *testing.T) {
	root := integrationDir(t)
	bad, err := hubRefsIn(root, root, "safety")
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "..")
	for _, script := range []string{"scripts/k8s-dev.sh"} {
		more, err := hubRefsIn(repo, filepath.Join(repo, script))
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, more...)
	}
	if len(bad) > 0 {
		t.Fatalf("Docker Hub images in live-run files (Docker Hub limits anonymous pulls; use the ECR Public mirror, public.ecr.aws/docker/library/<name>:<tag>, or mirror.gcr.io/<org>/<name>:<tag>):\n  %s",
			strings.Join(bad, "\n  "))
	}
}

// TestLiveRunsShareOneTestImage: the suite's image (harness.DefaultImage),
// the scripts' (AEROL_TEST_IMAGE), the one each scenario pins its
// containerd pool to, and the one run.sh's overlay pins a pool that is on
// to are one image, off Docker Hub. A warm pool waits with one exact name:
// a create from another name misses it, and the pool's own pull goes where
// its name points. The M2 kit's parked pool and its checks share one too.
func TestLiveRunsShareOneTestImage(t *testing.T) {
	root := integrationDir(t)
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	goImage := regexp.MustCompile(`(?m)^const DefaultImage = "([^"]+)"$`).FindStringSubmatch(read("suite/harness/client.go"))
	shImage := regexp.MustCompile(`(?m)^AEROL_TEST_IMAGE=(\S+)$`).FindStringSubmatch(read("lib/common.sh"))
	if goImage == nil || shImage == nil {
		t.Fatalf("cannot find harness.DefaultImage (%v) or lib/common.sh AEROL_TEST_IMAGE (%v); update this test", goImage, shImage)
	}
	image := goImage[1]
	if shImage[1] != image {
		t.Errorf("lib/common.sh AEROL_TEST_IMAGE = %s, harness.DefaultImage = %s; they must be one image", shImage[1], image)
	}
	if !strings.HasPrefix(image, "public.ecr.aws/") {
		t.Errorf("the test image %s is not on ECR Public", image)
	}

	scenarios, err := filepath.Glob(filepath.Join(root, "scenarios", "*.tfvars"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := 0
	for _, f := range scenarios {
		rel, _ := filepath.Rel(root, f)
		for _, m := range regexp.MustCompile(`SB_CONTAINERD_POOL_IMAGES=([^'"\s]+)`).FindAllStringSubmatch(read(rel), -1) {
			pinned++
			if m[1] != image {
				t.Errorf("%s pins the containerd pool to %s, want the suite's %s", rel, m[1], image)
			}
		}
	}
	if pinned == 0 {
		t.Fatal("no scenario names SB_CONTAINERD_POOL_IMAGES any more; update this test")
	}

	checks := regexp.MustCompile(`(?m)^IMAGE = "([^"]+)"$`).FindStringSubmatch(read("k8s/m2/spb_sandboxd.py"))
	parked := regexp.MustCompile(`parked='\[\{"image":"([^"]+)"`).FindStringSubmatch(read("k8s/m2/spb-sandboxd.sh"))
	if checks == nil || parked == nil {
		t.Fatalf("cannot find the M2 kit's IMAGE (%v) or parked pool (%v); update this test", checks, parked)
	}
	if checks[1] != parked[1] || isDockerHub(checks[1]) {
		t.Errorf("M2 kit: checks create %s, the parked pool waits with %s; want one image, off Docker Hub", checks[1], parked[1])
	}

	shipped := readRepoFile(t, "config", "cluster.yml")
	on := runOverlay(t, shipped, runOverlayVars+" caps_docker_pool=true caps_containerd_pool=true")
	off := runOverlay(t, shipped, runOverlayVars)
	for _, engine := range []string{"docker", "containerd"} {
		images := func(got map[string]any) []any {
			t.Helper()
			l, _ := got[engine].(map[string]any)["pool"].(map[string]any)["images"].([]any)
			return l
		}
		if got := images(on); len(got) != 1 || got[0] != image {
			t.Errorf("run.sh: the %s pool, on, waits with %v; want [%s]", engine, got, image)
		}
		if got := images(off); len(got) != 0 {
			t.Errorf("run.sh: the %s pool, off, got images %v; want the config's own (none), so the nodes' user data stays the same", engine, got)
		}
	}
}

// Every way a live-run file can name a Docker Hub image is caught, in a
// script line and in a Go string; a mirror, another registry, a variable,
// an id that looks like name:tag, a host:port, a build list, a count and a
// comment pass.
func TestDockerHubGuardCatchesEveryForm(t *testing.T) {
	scan := func(t *testing.T, name, src string) []string {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		bad, err := hubRefsIn(root, root)
		if err != nil {
			t.Fatal(err)
		}
		return bad
	}
	check := func(t *testing.T, line string) (sh, goStr []string) {
		t.Helper()
		return scan(t, "kit.sh", "#!/usr/bin/env bash\n"+line+"\n"),
			scan(t, "case_test.go", "package suite\n\nvar planted = "+strconv.Quote(line)+"\n")
	}
	for _, line := range []string{
		// The forms the review found the old guard let through.
		`runBuiltinProfile(t, "builtin:github", "alpine/git:latest", "git clone")`,
		`{"image":"alpine","runtime":"gvisor"}`,
		`kc run t --image=busybox --restart=Never`,
		`image: nginx`,
		`docker pull alpine`,
		`kc run t --image=traefik/whoami:v1.10`,
		`Image: "ubuntu:rolling"`,
		`Image: "debian:sid-slim"`,
		`Image: "nicolaka/netshoot"`,
		`image="${X:-ealen/echo-server:0.9.2}"`,
		// Image keys, any name with no registry.
		`kc run t --image busybox`,
		`image: "someorg/tool"`,
		`sandbox_image=someorg/tool`,
		`sandbox_image="${BYOC_LAB_IMAGE:-docker.io/library/alpine:3.20}"`,
		`"${IMAGE:-someorg/tool:1}"`,
		`SB_CONTAINERD_POOL_IMAGES=public.ecr.aws/docker/library/alpine:3.20,someorg/tool:1`,
		`images: [public.ecr.aws/docker/library/alpine:3.20, someorg/tool:1]`,
		`IMAGES=(python:3.12-slim node:22-alpine)`,
		`SB_CONTAINERD_POOL_IMAGES=alpine:3.20`,
		// Commands.
		`docker run --rm -e A=b -v /a:/b --name x --user "$(id -u):$(id -g)" someorg/tool sh -c 'true'`,
		`docker run -d --network kind -p "127.0.0.1:5000:5000" myregistry`,
		`docker container create someorg/tool`,
		`docker image pull --platform linux/amd64 someorg/tool:1`,
		`sudo nerdctl pull nicolaka/netshoot`,
		`podman run --rm someorg/tool`,
		`ctr -n k8s.io images pull --platform linux/amd64 someorg/tool:1`,
		`crictl pull someorg/tool:1`,
		`kind load docker-image --name c ghcr.io/aerol-ai/aerolvm:1 someorg/tool:1`,
		`crane copy someorg/tool:1 localhost:5000/tool:1`,
		"docker run --rm \\\n  someorg/tool:1 true",
		`"$DOCKER" run --rm alpine`,
		`${DOCKER} pull someorg/tool`,
		// A key reached through a dot, and helm's forms.
		`req.Image = "busybox"`,
		`opts.image = "busybox"`,
		`helm install x c --set sandbox.image=busybox`,
		`helm install x c --set image.repository=busybox`,
		`image: {repository: busybox, tag: "1.36"}`,
		// Anywhere.
		`alpine:3.20`,
		`docker://alpine:3.20`,
		`docker://library/alpine:3.20`,
		`docker run --rm python:3.12-slim true`,
		`kc run t --image=nginx:1.27-alpine`,
		`image: busybox:1.36.1`,
		`FROM golang:1.26 AS build`,
		`FROM alpine`,
		`FROM someorg/tool:1`,
		`docker.io/library/alpine:3.20`,
		`base="${BASE:-docker.io/library/alpine:3.20}"`,
		`docker.io/moby/buildkit:v0.22.0`,
		`index.docker.io/library/redis:7`,
		`registry-1.docker.io/library/registry:2`,
		`library/alpine:3.20`,
		`curlimages/curl:8.11.1`,
		`jupyter/minimal-notebook:latest`,
		`debian:trixie-slim@sha256:` + strings.Repeat("a", 64),
		`alpine@sha256:` + strings.Repeat("b", 64),
		`node:22-slim`,
		`eclipse-temurin:21-jdk`,
		`python:latest`,
		`image="${3:-alpine:3.20}"`,
		`go_image="${AEROL_K8S_GO_IMAGE:-golang:1.26}"`,
	} {
		t.Run("caught "+line, func(t *testing.T) {
			sh, goStr := check(t, line)
			if len(sh) == 0 || len(goStr) == 0 {
				t.Fatalf("not caught: script %v, Go string %v", sh, goStr)
			}
		})
	}
	for _, line := range []string{
		`public.ecr.aws/docker/library/alpine:3.20`,
		`docker://public.ecr.aws/docker/library/python:3.12-alpine`,
		`FROM public.ecr.aws/docker/library/golang:1.26`,
		`public.ecr.aws/docker/library/debian@sha256:` + strings.Repeat("a", 64),
		`public.ecr.aws/amazonlinux/amazonlinux:2023`,
		`quay.io/jupyter/minimal-notebook:latest`,
		`mirror.gcr.io/moby/buildkit:v0.22.0`,
		`mirror.gcr.io/alpine/git:latest`,
		`ghcr.io/aerol-ai/aerolvm:v0.7.13`,
		`gcr.io/go-containerregistry/crane:debug`,
		`localhost:5000/alpine:3.20`,
		`docker://localhost:5000/x:1`,
		`image="${3:-public.ecr.aws/docker/library/alpine:3.20}"`,
		`docker://$IMAGE`,
		`docker://${IMAGE}`,
		`FROM ${BASE}`,
		`FROM scratch`,
		`SELECT count(*) FROM sandboxes WHERE state='running';`,
		`SELECT name FROM pragma_table_info('sandbox_snapshots');`,
		`registry:5000`,
		`node:17003`,
		`uris: ["node:probe-no-role"]`,
		`DNS:node:aerolvm-itest-1-node1`,
		`ALPINE="${ALPINE:-3.20}"`,
		`wasm_ref="python"`,
		`# a comment about alpine:3.20 on Docker Hub`,
		// Image positions that hold no Docker Hub name.
		`image: $python_image`,
		`imagePullPolicy: Never`,
		`helm upgrade x --set image.tag="$tag" --set image.pullPolicy=Never`,
		`[ "$image" = aerolvm ] && file=aerolvm.Dockerfile`,
		`images="aerolvm aerolvm-runtime aerolvm-operator"`,
		`images="$images,aerolvm-edge"`,
		`echo "images: done"`,
		`n="${DRILL_ECR_IMAGES:-200}"`,
		`{"runtime":"wasm","image":"split-stdio.wasm","module_ref":"split-stdio.wasm"}`,
		`{"runtime": "isolate", "image": "isolate", "module_ref": ref}`,
		`ref: ghcr.io/x/some-image:1`,
		`"cluster/prod-aerolvm-us-east-1/snapshots/python:latest--ttl-1h"`,
		`docker run -d --name e --network kind -v "$HERE/edge.py:/edge.py:ro" "$python_image" python3 /edge.py`,
		`docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null`,
		`kind load docker-image --name "$cluster" "ghcr.io/aerol-ai/aerolvm:$tag" "$test_image"`,
		`t.Fatalf("docker run probe: %v", err)`,
		`helm upgrade x --set image.repository=public.ecr.aws/docker/library/alpine --set image.tag=3.20`,
		`image: {repository: ghcr.io/aerol-ai/aerolvm, tag: "1"}`,
		`"$DOCKER" run --rm "$IMAGE" true`,
		`opts.image = "$IMAGE"`,
	} {
		t.Run("passes "+line, func(t *testing.T) {
			sh, goStr := check(t, line)
			if strings.HasPrefix(line, "#") {
				goStr = nil // a Go string is not a comment
			}
			if len(sh) != 0 || len(goStr) != 0 {
				t.Fatalf("flagged: script %v, Go string %v", sh, goStr)
			}
		})
	}

	// Go source: the string after an image key is an image, and so is a
	// whole org/name:tag string; another key's string is not.
	goSrc := "package suite\n\nfunc f() {\n" +
		"\t_ = req{Image: \"ubuntu:rolling\"}\n" +
		"\t_ = map[string]any{\"image\": \"alpine\"}\n" +
		"\trunBuiltinProfile(t, \"builtin:github\", \"alpine/git:latest\", \"x\")\n" +
		"\timage := \"nicolaka/netshoot\"\n" +
		"\t_ = req{Image: harness.DefaultImage, Name: \"busybox\"}\n" +
		"\t_ = req{Image: \"public.ecr.aws/docker/library/alpine:3.20\"}\n" +
		"\treq.Image = \"busybox\"\n" +
		"\tspec.Containers[0].Image = \"nginx\"\n" +
		"}\n"
	want := []string{
		"case_test.go:4: ubuntu:rolling", "case_test.go:5: alpine",
		"case_test.go:6: alpine/git:latest", "case_test.go:7: nicolaka/netshoot",
		"case_test.go:10: busybox", "case_test.go:11: nginx",
	}
	if got := scan(t, "case_test.go", goSrc); !slices.Equal(got, want) {
		t.Fatalf("Go source: %v, want %v", got, want)
	}

	// In a program (JavaScript, Python), a bare word after an image key is
	// an expression; a quoted name is still judged, through a dot too.
	for name, want := range map[string]int{
		"kit.js": 0, "kit.py": 0, "kit.yaml": 1,
	} {
		if got := scan(t, name, "image: process.env.CI_IMAGE\n"); len(got) != want {
			t.Errorf("%s: %v, want %d refs", name, got, want)
		}
	}
	for name, src := range map[string]string{
		"kit.js": "const s = {image: \"alpine\"}\n",
		"kit.ts": "opts.image = \"busybox\"\n",
		"kit.py": "params.image = \"busybox\"\n",
	} {
		if got := scan(t, name, src); len(got) != 1 {
			t.Errorf("%s, quoted: %v, want 1 ref", name, got)
		}
	}

	// YAML blocks: the items of an images list, and a repository under
	// image, where no one line holds the key and its value. A block ends at
	// a line level with its key (or left of it).
	for src, want := range map[string][]string{
		"images:\n  - busybox\n  - someorg/tool:1\n  - aerolvm-runtime\n":                {"kit.yaml:2: busybox", "kit.yaml:3: someorg/tool:1"},
		"images:\n- public.ecr.aws/docker/library/alpine:3.20\nnext: alpine\n":           nil,
		"sandbox:\n  images:\n    - busybox\n  other:\n    - nginx\n":                    {"kit.yaml:3: busybox"},
		"sandbox:\n  images:\n    - busybox\nnext:\n  - nginx\n":                         {"kit.yaml:3: busybox"},
		"image:\n  repository: busybox\n  tag: \"1.36\"\n":                               {"kit.yaml:2: busybox"},
		"image:\n  repository: ghcr.io/aerol-ai/aerolvm\nrepository: aerol-ai/microvm\n": nil,
		"containers:\n- name: x\n  image: busybox\n":                                     {"kit.yaml:3: busybox"},
	} {
		if got := scan(t, "kit.yaml", src); !slices.Equal(got, want) {
			t.Errorf("YAML %q: %v, want %v", src, got, want)
		}
	}

	// An allowed text passes only in its own file and, in Go, only in its
	// own string: the Title passes, the Image on the same line does not.
	root := t.TempDir()
	for _, dir := range []string{"suite", "suite/harness"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	crane := "package suite\n\nfunc f() { run(\"gcr.io/go-containerregistry/crane:debug\", \"crane pull alpine:3.20 /tmp/alpine.tar\") }\n"
	files := map[string]string{
		"suite/egress_phase2_test.go": crane,
		"suite/other_test.go":         crane,
		"suite/harness/usecases.go":   "package harness\n\nvar u = []UseCase{\n\t{ID: \"UC-1\", Title: \"runs in python:3.12-slim\", Image: \"python:3.12-slim\"},\n}\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bad, err := hubRefsIn(root, root)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(bad)
	if want := []string{"suite/harness/usecases.go:4: python:3.12-slim", "suite/other_test.go:3: alpine:3.20"}; !slices.Equal(bad, want) {
		t.Fatalf("the allowed texts: %v, want %v", bad, want)
	}
}
