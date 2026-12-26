package edgedns

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/aerol-ai/microvm/pkg/dnssuffix"
)

// cloudApexes are the known cloud and CDN providers' whole domains that
// the Public Suffix List does not mark as wide. amazonaws.com sits over
// plain rules (us-east-1.amazonaws.com), not over a wildcard rule, so
// neither probe in HostZoneKind sees it, and its own suffix is com, in the
// ICANN section, as a customer's domain's is. The others are the same. A
// zone that is one is refused; a zone under one is the cloud's, never a
// customer's own (#2207). A load balancer zone under one, such as
// cloudapp.usgovcloudapi.net, is not listed: it is a shared zone under its
// apex, as cloudapp.azure.com is. A storage zone under one is listed:
// core.windows.net sits over plain rules (blob.core.windows.net), as
// amazonaws.com does, and holds every storage account's names. A provider
// not listed here sorts as a customer's own zone: the docs say so.
var cloudApexes = []string{
	// AWS: the commercial, China and European Sovereign Cloud partitions,
	// the isolated partitions, and its other service domains.
	"amazonaws.com", "amazonaws.com.cn", "amazonaws.eu",
	"c2s.ic.gov", "sc2s.sgov.gov", "cloud.adc-e.uk", "csp.hci.ic.gov",
	"on.aws", "api.aws", "aws.dev", "amazonlightsail.com", "amazoncognito.com",
	// Azure: the public, US Government and China clouds.
	"azure.com", "windows.net", "usgovcloudapi.net", "chinacloudapi.cn", "chinacloudapp.cn", "azure.cn",
	// Google Cloud (bc.googleusercontent.com names spell any VM's
	// address), Oracle Cloud, Fastly.
	"googleusercontent.com", "oraclecloud.com", "fastly.net",
	// Azure Storage in each Azure cloud: each under an apex above, and
	// listed after it on purpose (HostZoneKind checks every apex for
	// equality before any suffix, and TestHostZoneKindRefusesEveryApex
	// pins it).
	"core.windows.net", "core.usgovcloudapi.net", "core.chinacloudapi.cn",
}

// ZoneKind is who answers the DNS of a host zone a cell takes.
type ZoneKind int

const (
	// ZoneOwn is a customer's own zone: its suffix is in the ICANN
	// section of the Public Suffix List, and it is under no cloud apex.
	// Its owner can point a name somewhere else after the check, and the
	// deny list sees only the name.
	ZoneOwn ZoneKind = iota + 1
	// ZoneSharedCloud is a zone a cloud runs for all its customers: its
	// suffix is in the list's private section, or it is under a cloud
	// apex. Other tenants' load balancers and Aerol's own are under it,
	// and the deny list is the only guard against them. A cell takes one
	// only on an opt-in.
	ZoneSharedCloud
)

// HostZoneKind says who answers the DNS of zone z, canonical as
// ParseHostZones gives it, or why no cell may take it: z is a public
// suffix, every name right under z is one (a wildcard rule such as
// *.compute-1.amazonaws.com), or z is a cloud apex. Each of those holds
// the names of unrelated owners at once, and no opt-in takes it. So is a
// zone under a top-level domain the list does not know (corp, lan).
func HostZoneKind(z string) (ZoneKind, error) {
	switch {
	case dnssuffix.IsPublicSuffix(z):
		return 0, fmt.Errorf("%q is a public suffix: the names under it belong to unrelated owners", z)
	case dnssuffix.IsPublicSuffix("x." + z):
		return 0, fmt.Errorf("every name right under %q is a public suffix: the names under it belong to unrelated owners", z)
	}
	// Every apex for equality first, then any for a suffix: an apex under
	// another (core.windows.net under windows.net) must be refused
	// wherever the list puts it.
	if slices.Contains(cloudApexes, z) {
		return 0, fmt.Errorf("%q is a cloud provider's whole domain", z)
	}
	for _, a := range cloudApexes {
		if strings.HasSuffix(z, "."+a) {
			return ZoneSharedCloud, nil
		}
	}
	ps, icann := publicsuffix.PublicSuffix(z)
	switch {
	case !icann && !strings.Contains(ps, "."):
		// The list's default rule: a top-level domain it does not know.
		return 0, fmt.Errorf("%q is under the top-level domain %q, which the Public Suffix List does not know: no public load balancer is named there", z, ps)
	case !icann:
		return ZoneSharedCloud, nil
	}
	return ZoneOwn, nil
}

// HostZoneSettings names the three settings CheckHostZones reads, for its
// errors: the env names on a server, the AerolCluster's fields on the
// operator.
type HostZoneSettings struct {
	Zones, Deny, AllowShared string
}

// CheckHostZones checks the zones a cell takes host names under (#2207),
// as ParseHostZones and ParseDenied give them. A zone HostZoneKind refuses
// is refused. A shared cloud zone is taken only with allowShared, and
// then only when the deny list names a host name strictly under one of
// the shared zones: an Aerol load balancer, by its exact name. A deny
// entry that is the zone itself would take every name under it, so it
// does not count. A customer's own zone is taken; the server warns at
// start (pkg/daemon warnEdgeHostZones).
func CheckHostZones(names HostZoneSettings, zones []string, denied Denied, allowShared bool) error {
	var shared []string
	for _, z := range zones {
		kind, err := HostZoneKind(z)
		if err != nil {
			return fmt.Errorf("%s: %w", names.Zones, err)
		}
		if kind != ZoneSharedCloud {
			continue
		}
		if !allowShared {
			return fmt.Errorf("%s: %q is a zone a cloud runs for all its customers, so other tenants' load balancers and Aerol's own are under it. List no zones and report the load balancer's IP addresses, or set %s and name each Aerol load balancer under it in %s", names.Zones, z, names.AllowShared, names.Deny)
		}
		shared = append(shared, z)
	}
	if len(shared) == 0 {
		return nil
	}
	for _, d := range denied.Zones {
		for _, z := range shared {
			if strings.HasSuffix(d, "."+z) {
				return nil
			}
		}
	}
	return fmt.Errorf("%s takes the shared cloud zone %s only when %s names an Aerol load balancer under it by its exact host name", names.AllowShared, strings.Join(shared, ", "), names.Deny)
}

// SplitHostZones sorts zones that passed CheckHostZones into the shared
// cloud zones and the customer's own, for the warnings at start and on
// the AerolCluster. A zone HostZoneKind refuses is in neither.
func SplitHostZones(zones []string) (shared, own []string) {
	for _, z := range zones {
		switch kind, err := HostZoneKind(z); {
		case err != nil:
		case kind == ZoneSharedCloud:
			shared = append(shared, z)
		default:
			own = append(own, z)
		}
	}
	return shared, own
}
