package nodeupgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
)

// The KVM backend's Firecracker files (plans/firecracker-v1.18-kvm.md §4.6,
// D4): the firecracker and jailer binaries and the guest kernel with its
// build config. A release ships the four per CPU type, and an upgrade swaps
// them like the other binaries, with *.prev copies, before sandboxd. Two
// rules set them apart:
//
//   - The replace rule. Only a file AerolVM installed is replaced: one whose
//     SHA-256 is a pin in firecrackerPins, or no file at all. Any other file
//     is the operator's own build. It is kept, logged and named in the
//     record (FileState.Kept).
//   - Pairs. firecracker goes with jailer, and the kernel with its config:
//     both are swapped or neither is. The jailer runs the firecracker beside
//     it, and a kernel without its own config cannot be checked.
//
// Each swapped file keeps the owner and mode of the file it replaces
// (keepAttrs). In privilege mode split the root helper runs only a
// firecracker and jailer that are root's plain files no one else can write,
// and boots only a kernel of root's (internal/rootd), so a file written as
// anyone else would stop every VM.

// Roles of the Firecracker files.
const (
	roleFirecracker  = "firecracker"
	roleJailer       = "jailer"
	roleKernel       = "kernel"
	roleKernelConfig = "kernel_config"
)

// firecrackerPairs are the files that go together.
var firecrackerPairs = [][2]string{{roleFirecracker, roleJailer}, {roleKernel, roleKernelConfig}}

// isFirecrackerRole reports whether role is one of the Firecracker files.
func isFirecrackerRole(role string) bool {
	switch role {
	case roleFirecracker, roleJailer, roleKernel, roleKernelConfig:
		return true
	}
	return false
}

// pairOf is the other file of role's pair.
func pairOf(role string) string {
	for _, p := range firecrackerPairs {
		switch role {
		case p[0]:
			return p[1]
		case p[1]:
			return p[0]
		}
	}
	return ""
}

// Release asset names of the Firecracker files, before the "_<os>_<arch>"
// suffix. The kernel's config is the kernel's name plus ".config", as on
// disk (vmlinux, vmlinux.config).
const (
	assetFirecracker = "firecracker"
	assetJailer      = "jailer"
	assetKernel      = "firecracker-kernel"
	configSuffix     = ".config"
)

// firecrackerAssetRe is a release asset of a Firecracker file: an optional
// "<tag>_" prefix (release.yml ships each file under both names), the file,
// an optional OS and CPU type, and ".config" for the kernel's config.
var firecrackerAssetRe = regexp.MustCompile(`^(?:v[0-9][A-Za-z0-9.+-]*_)?(firecracker|jailer|firecracker-kernel)(?:_([a-z0-9]+)_([a-z0-9]+))?(\.config)?$`)

// firecrackerRoleOf maps a Firecracker asset to its role; ok is false for
// any other asset.
func firecrackerRoleOf(asset, goos, goarch string) (role string, ok bool, err error) {
	role, builtOS, builtArch := firecrackerAssetRole(asset)
	if role == "" {
		return "", false, nil
	}
	if builtOS != "" && (builtOS != goos || !archMatches(builtArch, goarch)) {
		return "", true, fmt.Errorf("%s is built for %s_%s, and this node is %s_%s", asset, builtOS, builtArch, goos, goarch)
	}
	return role, true, nil
}

// firecrackerAssetRole is the role a Firecracker asset carries and the OS
// and CPU type it names, if any; role is "" for any other asset.
func firecrackerAssetRole(asset string) (role, goos, goarch string) {
	m := firecrackerAssetRe.FindStringSubmatch(asset)
	switch {
	case m == nil:
		return "", "", ""
	case m[1] == assetKernel && m[4] != "":
		role = roleKernelConfig
	case m[4] != "":
		return "", "", "" // only the kernel has a config
	case m[1] == assetKernel:
		role = roleKernel
	default:
		role = m[1]
	}
	return role, m[2], m[3]
}

// FirecrackerInstallSet is the part of files (upgradewire FirecrackerFiles
// names) this node installs: the files for its CPU type, when it runs
// Firecracker on the KVM backend. A node that runs none keeps none, so a
// cluster rollout never downloads them to it; the leader sends the names
// to every node, and only the node knows its own settings. The four have
// one rule, so a pair is never split here.
func FirecrackerInstallSet(p Paths, goarch string, files map[string]string) map[string]string {
	if p.Firecracker == "" || p.Jailer == "" || p.Kernel == "" {
		return nil
	}
	out := map[string]string{}
	for name, sum := range files {
		if role, ok, err := firecrackerRoleOf(name, "linux", goarch); ok && err == nil && role != "" {
			out[name] = sum
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FirecrackerPrevFiles is what a rollback may put back of the Firecracker
// files a node reported at staging (installed, by role, from
// InstalledFiles): each pair whose two files the target replaces and whose
// two hashes are this build's own pins for goarch. A rollout keeps one hash
// per file for the whole fleet (the first report wins), which is right for
// sandboxd, the same file on every node of a version, but not for these:
// a node may run the operator's own build. Taking only this build's pins
// means a rollback never spreads one node's own file to the others, and
// every node's replace rule still keeps its own. The leader stages the
// nodes before any restart, so it runs the version a rollback goes back
// to; when it does not, nothing is taken here, and the rollback gets the
// pair from FirecrackerRollbackFill or putBackFirecrackerPairs instead.
func FirecrackerPrevFiles(installed map[string]string, goarch string, target map[string]string) map[string]string {
	var pin *FirecrackerPin
	for i := range firecrackerPins {
		if firecrackerPins[i].Arch == goarch {
			pin = &firecrackerPins[i]
		}
	}
	if pin == nil {
		return nil
	}
	assets := FirecrackerAssets(goarch)
	out := map[string]string{}
	for _, pair := range firecrackerPairs {
		ok := true
		for _, role := range pair {
			_, replaced := target[assets[role]]
			ok = ok && replaced && installed[role] != "" && installed[role] == pin.knownSHA256(role)
		}
		if ok {
			for _, role := range pair {
				out[assets[role]] = installed[role]
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FirecrackerRollbackFill is what a rollback's leader adds to the rollout's
// PrevFiles for goarch: each Firecracker pair the record lacks, from the
// earlier pin the nodes ran (plans/firecracker-v1.18-kvm.md §7, B1). The
// record lacks a pair when no node of the CPU type reported it at staging
// (a split node's jailer, which sandboxd can't read), and a rollback would
// then leave the new pair beside the old sandboxd, whose replace rule has
// no pin for it and keeps it for good. A pair is filled only when:
//
//   - the target carries it as this build's own pin, so this build is the
//     release the rollout went to and knows the pins before it. A leader
//     still on the release a rollback goes back to fills nothing; each
//     node's upgrader then puts the pair back itself
//     (putBackFirecrackerPairs);
//   - exactly one earlier pin of goarch fits: its pair differs from the
//     target's, and it matches every pair the record does hold, which the
//     nodes reported. Two that fit are a guess, and nothing is filled.
//
// Each node's replace rule still keeps a file that is the operator's own.
func FirecrackerRollbackFill(goarch string, target, prev map[string]string) map[string]string {
	cur := currentPin(goarch)
	if cur == nil {
		return nil
	}
	assets := FirecrackerAssets(goarch)
	var missing [][2]string
	for _, pair := range firecrackerPairs {
		ours := true
		for _, role := range pair {
			_, have := prev[assets[role]]
			ours = ours && !have && target[assets[role]] == cur.knownSHA256(role)
		}
		if ours {
			missing = append(missing, pair)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var from *FirecrackerPin
	for i := range previousFirecrackerPins {
		p := &previousFirecrackerPins[i]
		if p.Arch != goarch {
			continue
		}
		fits := true
		for role, name := range assets {
			if sum, have := prev[name]; have && sum != p.knownSHA256(role) {
				fits = false
			}
		}
		differs := false
		for _, pair := range missing {
			for _, role := range pair {
				differs = differs || p.knownSHA256(role) != cur.knownSHA256(role)
			}
		}
		if !fits || !differs {
			continue
		}
		if from != nil {
			return nil
		}
		from = p
	}
	if from == nil {
		return nil
	}
	out := map[string]string{}
	for _, pair := range missing {
		for _, role := range pair {
			out[assets[role]] = from.knownSHA256(role)
		}
	}
	return out
}

// currentPin is this build's pin for goarch, or nil.
func currentPin(goarch string) *FirecrackerPin {
	for i := range firecrackerPins {
		if firecrackerPins[i].Arch == goarch {
			return &firecrackerPins[i]
		}
	}
	return nil
}

// putBackFirecrackerPairs completes a rollback that names its files (a
// cluster rollback, or --rollback with --sha256) with each Firecracker
// pair it leaves out but an upgrade from the version rolled back to
// swapped: the pair goes back from its *.prev files, as a rollback with
// no files puts it back (prevSet). Without this the node would end on the
// old sandboxd beside the new pair, which an older release's replace rule
// takes for the operator's own and keeps even under --rollback
// (plans/firecracker-v1.18-kvm.md §7, B1). The node's own upgrader runs
// every rollback the leader sends, and a node with the new pair runs the
// release that installed it, so this needs no particular leader: one
// whose record lacks the pair leaves it out, and the node fills it here.
//
// A pair goes back only when the newest op that swapped it (firecrackerPairOp)
// came from the version rolled back to, the files it installed are still
// there, the files it replaced were an AerolVM pin, and both *.prev files
// are still those. Anything else (a pair that op kept as the operator's
// own, a pair no op swapped, a rollback already done, a *.prev that
// changed) is left as before. The replace rule then still applies.
func (u *Upgrader) putBackFirecrackerPairs(req Request, files []FileState) []FileState {
	named := map[string]bool{}
	for _, f := range files {
		named[f.Role] = true
	}
	for _, pair := range firecrackerPairs {
		if named[pair[0]] || named[pair[1]] || u.firecrackerSkip(pair[0]) != "" {
			continue
		}
		op := u.firecrackerPairOp(pair)
		if op == nil || op.Rollback || (op.FromVersion != "" && op.FromVersion != req.Version) {
			continue
		}
		var back []FileState
		for _, role := range pair {
			f := op.file(role)
			if f.Path != u.rolePath(role) || f.PrevSHA256 == "" || !isKnownPin(role, f.PrevSHA256) {
				back = nil
				break
			}
			if cur, _ := fileSHA256(f.Path); cur != f.SHA256 {
				back = nil
				break
			}
			prev := f.Path + ".prev"
			if got, err := prevSHA256(prev); err != nil || got != f.PrevSHA256 {
				u.logf("not putting back %s: %s is no longer the file op %s replaced", f.Path, prev, op.Op)
				back = nil
				break
			}
			back = append(back, FileState{Role: role, Asset: f.Asset, Path: f.Path, SHA256: f.PrevSHA256, source: prev})
		}
		if len(back) == len(pair) {
			u.logf("putting back %s and %s from their *.prev files: the rollback names neither, and op %s swapped them", back[0].Path, back[1].Path, op.Op)
			files = append(files, back...)
		}
	}
	return files
}

// firecrackerPairOp is the newest finished op that swapped both files of
// pair, a rollback included, or nil. An op after it that changed other
// files (a re-run of install.sh) does not hide it.
func (u *Upgrader) firecrackerPairOp(pair [2]string) *State {
	states, err := listStates(u.Paths.StateDir)
	if err != nil {
		return nil
	}
	for i := len(states) - 1; i >= 0; i-- {
		s := states[i]
		if s.Phase != PhaseDone || (s.Result != ResultUpgraded && s.Result != ResultCompletedAtBoot) {
			continue
		}
		a, b := s.file(pair[0]), s.file(pair[1])
		if a != nil && b != nil && a.Changed && b.Changed {
			return s
		}
	}
	return nil
}

// FirecrackerAssets are the release asset names of the four Firecracker
// files for a Linux CPU type (GOARCH), by role: what release.yml ships
// (cmd/releasefirecracker) and what an upgrade names with --sha256.
func FirecrackerAssets(goarch string) map[string]string {
	suffix := "_linux_" + goarch
	return map[string]string{
		roleFirecracker:  assetFirecracker + suffix,
		roleJailer:       assetJailer + suffix,
		roleKernel:       assetKernel + suffix,
		roleKernelConfig: assetKernel + suffix + configSuffix,
	}
}

// checkFirecrackerPairs refuses a request that names one file of a pair
// without the other.
func checkFirecrackerPairs(seen map[string]string) error {
	for _, p := range firecrackerPairs {
		a, hasA := seen[p[0]]
		b, hasB := seen[p[1]]
		switch {
		case hasA && !hasB:
			return usageErr("--sha256 names %s but no %s file; the two go together", a, p[1])
		case hasB && !hasA:
			return usageErr("--sha256 names %s but no %s file; the two go together", b, p[0])
		}
	}
	return nil
}

// FirecrackerPin is one Firecracker release AerolVM installs on one CPU
// type: scripts/install.sh's pins, and packaging/images/versions.env's
// (TestFirecrackerPinsMatchInstallShAndVersionsEnv keeps the three equal).
type FirecrackerPin struct {
	// Arch is the GOARCH: amd64 or arm64. UpstreamArch is Firecracker's
	// name for it: x86_64 or aarch64.
	Arch, UpstreamArch string
	// Version is the Firecracker release; TarballSHA256 is its
	// firecracker-<version>-<arch>.tgz.
	Version, TarballSHA256 string
	// FirecrackerSHA256 and JailerSHA256 are the two binaries in the
	// tarball.
	FirecrackerSHA256, JailerSHA256 string
	// KernelCIVersion is the folder of Firecracker's CI bucket the kernel
	// comes from; KernelVersion names the file (vmlinux-<version>).
	KernelCIVersion, KernelVersion string
	// KernelSHA256 and KernelConfigSHA256 are the kernel and its .config.
	KernelSHA256, KernelConfigSHA256 string
}

// firecrackerPins are the files this release installs, one entry per CPU
// type. A pin bump keeps the old entry in previousFirecrackerPins, so an
// upgrade still knows the files the last release installed as AerolVM's.
// amd64 runs v1.18.0 and kernel 6.18.65; arm64 stays on v1.15.1 and
// 5.10.245 until it can be tested live (plans/firecracker-v1.18-kvm.md D8).
var firecrackerPins = []FirecrackerPin{
	{
		Arch: "amd64", UpstreamArch: "x86_64",
		Version:           "v1.18.0",
		TarballSHA256:     "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
		FirecrackerSHA256: "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
		JailerSHA256:      "ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460",
		KernelCIVersion:   "20261209-90f750c9a2cf-0", KernelVersion: "6.18.65",
		KernelSHA256:       "1fd20d8cca2c2e332e42eb5594e5765f2d05bb960ad55235667d74b990b33942",
		KernelConfigSHA256: "014085af24ebb9b284e54acc76ce1750c46b72c3987b67765487bb9c940acc07",
	},
	{
		Arch: "arm64", UpstreamArch: "aarch64",
		Version:           "v1.15.1",
		TarballSHA256:     "00654ac1e702a22744121ea9f10a4f792ebd7c3a744cba587dfac9fcb79b41a5",
		FirecrackerSHA256: "e9ce7466c3b0d879d7a9158f4bf710dd5e131bbc5e580e5269fec66d5b5a0f0a",
		JailerSHA256:      "7faa581395fd1994ee005efc0a9c8826b4a9f0616dd942c2486adb8a8eac13f0",
		KernelCIVersion:   "v1.15", KernelVersion: "5.10.245",
		KernelSHA256:       "f88e4f934b8d9c3f3a58a4df24c3cef4e6d94976d34a9360525c008e7e5df0a7",
		KernelConfigSHA256: "ecd245d7a011920456813472f5182db730884a3088dbe79aad4c1e7e23401656",
	},
}

// previousFirecrackerPins are files earlier releases installed. Never drop
// an entry: a node that skipped a release still has its files, and they
// are AerolVM's to replace. install.sh's FIRECRACKER_PREVIOUS_KERNEL_*
// lists hold the same kernels and configs, and its download_pins the same
// releases (TestPreviousFirecrackerPinsMatchInstallSh).
var previousFirecrackerPins = []FirecrackerPin{
	{
		// Every amd64 node before v1.18.0.
		Arch: "amd64", UpstreamArch: "x86_64",
		Version:           "v1.15.1",
		TarballSHA256:     "d4a32ab2322d887ca1bc4a4e7afa9cc35393e6362dfc2b3becb389d362e4275a",
		FirecrackerSHA256: "7e8b57e88c459396d4680d83dcdd8c7f72305447cb55b11f4ac98ad70a3f7825",
		JailerSHA256:      "4830a9b1fc6cece036d8992ff12f1fe9c5247aacad77f42c7aba683c7a08622e",
		KernelCIVersion:   "v1.15", KernelVersion: "5.10.245",
		KernelSHA256:       "c453f36520d2f2792ab8e4532a814e4a647a4a41a4c94d4e9083a502800159b1",
		KernelConfigSHA256: "bccb4a2403d902e1e184e6281270b2b755c6ad6eff1a830c5b8bc788c7b205f8",
	},
}

// FirecrackerPins are the files this release installs, per CPU type.
func FirecrackerPins() []FirecrackerPin { return slices.Clone(firecrackerPins) }

// Files are the pin's four release assets (FirecrackerAssets names) with
// their SHA-256: what cmd/releasefirecracker writes and release.json
// vouches for.
func (p FirecrackerPin) Files() map[string]string {
	out := map[string]string{}
	for role, name := range FirecrackerAssets(p.Arch) {
		out[name] = p.knownSHA256(role)
	}
	return out
}

// knownSHA256 is the hash a pin gives role's file.
func (p FirecrackerPin) knownSHA256(role string) string {
	switch role {
	case roleFirecracker:
		return p.FirecrackerSHA256
	case roleJailer:
		return p.JailerSHA256
	case roleKernel:
		return p.KernelSHA256
	case roleKernelConfig:
		return p.KernelConfigSHA256
	}
	return ""
}

// isKnownPin reports whether sum is a file AerolVM installs in role, for
// any CPU type and any release this one knows.
func isKnownPin(role, sum string) bool {
	for _, set := range [][]FirecrackerPin{firecrackerPins, previousFirecrackerPins} {
		for _, p := range set {
			if s := p.knownSHA256(role); s != "" && s == sum {
				return true
			}
		}
	}
	return false
}

// firecrackerSkip says why this node installs no file of role, or "" when
// it does. A node skips them when it runs no Firecracker on the KVM
// backend, when a path setting is not a clean absolute path (the upgrader
// writes there as root, so it never guesses), or when the file's folder is
// missing (install.sh makes it; an upgrade does not). A file is skipped
// with the other file of its pair, so the two never part.
func (u *Upgrader) firecrackerSkip(role string) string {
	if u.Paths.Firecracker == "" || u.Paths.Jailer == "" || u.Paths.Kernel == "" {
		return "this node runs no Firecracker on the KVM backend"
	}
	for _, r := range []string{role, pairOf(role)} {
		p := u.rolePath(r)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return fmt.Sprintf("the %s path %q is not a clean absolute path; fix SB_FIRECRACKER_BINARY, SB_JAILER_BINARY or SB_FIRECRACKER_KERNEL", r, p)
		}
		if fi, err := os.Stat(filepath.Dir(p)); err != nil || !fi.IsDir() {
			return fmt.Sprintf("the %s folder %s is missing; install.sh --with-firecracker makes it", r, filepath.Dir(p))
		}
	}
	return ""
}

// isOwnFile says why the installed file of a Firecracker role is the
// operator's own, or "" when AerolVM may replace it. It is the operator's
// own when it is anything at the path but a plain file (a link the
// operator made, even one to a pinned file, stays a link), or, when pins
// is set, a plain file whose SHA-256 is no AerolVM pin. No file at all is
// AerolVM's to install.
func isOwnFile(f FileState, pins bool) string {
	if fi, err := os.Lstat(f.Path); err == nil && !fi.Mode().IsRegular() {
		return "it is not a plain file (" + fi.Mode().Type().String() + "), so this node set it up itself"
	}
	if f.notPlain {
		return "it was not a plain file when the upgrade looked, so this node set it up itself"
	}
	if pins && f.PrevSHA256 != "" && !isKnownPin(f.Role, f.PrevSHA256) {
		return "its SHA-256 " + f.PrevSHA256 + " is no AerolVM release's, so it is this node's own file"
	}
	return ""
}

// applyReplaceRule decides, before anything is staged, which Firecracker
// files the op changes. A file whose installed copy is the operator's own
// is kept, and so is the other file of its pair. pins is false for a
// rollback of the last op (isOwnFile).
func (u *Upgrader) applyReplaceRule(st *State, pins bool) {
	own := map[string]string{}
	for _, f := range st.Files {
		if !isFirecrackerRole(f.Role) || !f.Changed {
			continue
		}
		if why := isOwnFile(f, pins); why != "" {
			own[f.Role] = why
		}
	}
	for i := range st.Files {
		f := &st.Files[i]
		if !isFirecrackerRole(f.Role) {
			continue
		}
		pair := pairOf(f.Role)
		switch {
		case own[f.Role] != "":
			f.Kept = own[f.Role]
			u.logf("keeping %s: %s", f.Path, own[f.Role])
		case own[pair] != "" && f.Changed:
			f.Kept = "kept with " + pair + ", which is this node's own"
			u.logf("keeping %s too: it goes with %s", f.Path, pair)
		default:
			continue
		}
		f.Changed, f.PrevSHA256 = false, ""
	}
}

// fileAttrs are the owner and mode a swapped file gets.
type fileAttrs struct {
	mode os.FileMode
	// uid and gid are set when chown is: the file the swap replaces had
	// them.
	uid, gid int
	chown    bool
}

// defaultMode is the mode install.sh gives a role's file.
func defaultMode(role string) os.FileMode {
	if role == roleKernel || role == roleKernelConfig {
		return 0o644
	}
	return 0o755
}

// keepAttrs reports whether a role's swapped file keeps the owner and mode
// of the file it replaces. The other roles get 0755, as before.
func keepAttrs(role string) bool { return isFirecrackerRole(role) }

// attrsOf is the owner and mode of the file at path, or role's default mode
// and this process's owner when there is none. Only the permission bits
// carry over, never a set-id or sticky bit, and never write for group or
// others: the upgrader runs as root, and these files run or boot as root,
// so it writes none that anyone else could change (hardening; the root
// helper refuses such a file anyway).
func attrsOf(path, role string) (fileAttrs, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return fileAttrs{mode: defaultMode(role)}, nil
	}
	if err != nil {
		return fileAttrs{}, err
	}
	if !fi.Mode().IsRegular() {
		return fileAttrs{}, fmt.Errorf("%s is not a plain file (%s)", path, fi.Mode().Type())
	}
	return attrsFromInfo(fi), nil
}

// attrsFromInfo is attrsOf for a plain file already looked at.
func attrsFromInfo(fi os.FileInfo) fileAttrs {
	a := fileAttrs{mode: fi.Mode().Perm() &^ 0o022}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		a.uid, a.gid, a.chown = int(st.Uid), int(st.Gid), true
	}
	return a
}

// checkSplitFirecrackerFolders refuses, on a privilege mode split node, to
// write a Firecracker file into a folder anyone but root can write or a
// link leads to: the upgrader writes there as root, and the root helper
// runs or boots what it writes. install.sh puts them in /usr/local/bin and
// /usr/local/lib/aerolvm-firecracker.
func (u *Upgrader) checkSplitFirecrackerFolders(st *State) error {
	if !u.Paths.Split {
		return nil
	}
	for _, f := range st.Files {
		if !isFirecrackerRole(f.Role) || !f.Changed {
			continue
		}
		if err := checkRootOnlyFolder(filepath.Dir(f.Path)); err != nil {
			return fmt.Errorf("%s: this node runs in privilege mode split, so its Firecracker files must sit in root's own folder: %w", f.Path, err)
		}
	}
	return nil
}
