// Package dnssuffix answers "is this name a public suffix?" once, for
// every rule that must not span unrelated owners: an egress wildcard
// (pkg/egresspolicy) and a zone an edge report's host names may be under
// (pkg/edgedns, #2207). It has no other dependency than the Public Suffix
// List, so the operator can import it through pkg/edgedns without the
// egress policy's own.
package dnssuffix

import "golang.org/x/net/publicsuffix"

// IsPublicSuffix reports whether name is itself a public suffix ("com",
// "co.uk", "github.io"), where a wildcard would cover unrelated tenants.
// publicsuffix's default rule also reports unlisted single-label TLDs
// ("internal", "corp") as public suffixes, which is the right answer for a
// user wildcard: "*.internal" is never a deliberate scope.
func IsPublicSuffix(name string) bool {
	ps, _ := publicsuffix.PublicSuffix(name)
	return ps == name
}
