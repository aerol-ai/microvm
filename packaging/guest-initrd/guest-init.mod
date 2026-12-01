// The go.mod that build.sh builds cmd/aerolvm-guest-init with (go build
// -modfile), in place of the module's own. The init imports the standard
// library only, so this file needs no require lines, and a dependency bump
// in go.mod never changes the initrd's bytes. The language version is the
// module's (go.mod); the toolchain is the image nitro.env pins.
module github.com/aerol-ai/microvm

go 1.26
