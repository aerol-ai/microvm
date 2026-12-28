package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// bankGateway is the bank's own Gateway, with status.addresses.
func bankGateway(ns, name string, addrs ...map[string]any) *unstructured.Unstructured {
	gw := &unstructured.Unstructured{Object: map[string]any{}}
	gw.SetGroupVersionKind(gatewayGVK)
	gw.SetNamespace(ns)
	gw.SetName(name)
	if addrs != nil {
		list := make([]any, len(addrs))
		for i, a := range addrs {
			list[i] = a
		}
		_ = unstructured.SetNestedSlice(gw.Object, list, "status", "addresses")
	}
	return gw
}

func gwAddr(typ, value string) map[string]any {
	a := map[string]any{"value": value}
	if typ != "" {
		a["type"] = typ
	}
	return a
}

// gatewayReadFails is a reader whose read of a Gateway fails with err.
type gatewayReadFails struct {
	client.Reader
	err error
}

func (g gatewayReadFails) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if u, ok := obj.(*unstructured.Unstructured); ok && u.GroupVersionKind() == gatewayGVK {
		return g.err
	}
	return g.Reader.Get(ctx, key, obj, opts...)
}

// Behind the bank's own Gateway (#2173), with readAddresses on, the report
// names that Gateway's status.addresses, through the same checks as the
// gateways' own load balancer. Off, it names none, as before.
func TestEdgeReportBehindTheBanksGateway(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	gwGR := schema.GroupResource{Group: gatewayGVK.Group, Resource: "gateways"}
	for _, tc := range []struct {
		name string
		ref  v1.GatewayRef
		// gw is the Gateway in the cluster; nil for none.
		gw    *unstructured.Unstructured
		hosts map[string][]string
		err   error // the Gateway read fails with it
		ok    bool
		want  []string
		why   string // in the Warning, "" for none
	}{
		{name: "off: no address, the Gateway not read", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways"},
			gw: bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "34.120.7.10")), ok: true, want: []string{}},
		{name: "an IP address", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "34.120.7.10"), gwAddr("IPAddress", "2603:1030::7")),
			ok: true, want: []string{"34.120.7.10", "2603:1030::7"}},
		// The Gateway API's default type is IPAddress.
		{name: "no type: an IP address", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("", "::ffff:3.4.5.6")), ok: true, want: []string{"3.4.5.6"}},
		{name: "no namespace: the cluster's", ref: v1.GatewayRef{Name: "bank-gw", ReadAddresses: true},
			gw: bankGateway(testNS, "bank-gw", gwAddr("IPAddress", "34.120.7.10")), ok: true, want: []string{"34.120.7.10"}},
		// A host name: an NLB's is looked up, as the Service's is.
		{name: "an NLB's name", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw:    bankGateway("gateways", "bank-gw", gwAddr("Hostname", reportNLB)),
			hosts: map[string][]string{reportNLB: {"44.200.1.2", "3.4.5.6"}}, ok: true, want: []string{"3.4.5.6", "44.200.1.2"}},
		{name: "a name under no AWS domain", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("Hostname", "lb.example.net")), ok: true, want: []string{"lb.example.net"}},
		{name: "a Classic Load Balancer", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("Hostname", reportCLB)), ok: true, want: []string{}, why: "Use a Network Load Balancer"},
		// An implementation's own type: nothing here can tell what it
		// names, so no address, with a why, as for a Classic Load Balancer.
		{name: "a type of its own", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("example.com/vip", "vip-1"), gwAddr("IPAddress", "34.120.7.10")),
			ok: true, want: []string{}, why: "type example.com/vip"},
		{name: "an empty value", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "")), ok: true, want: []string{}},
		{name: "no address yet", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("gateways", "bank-gw"), ok: true, want: []string{}},
		// Gone: the cell drops the records.
		{name: "no such Gateway", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			ok: true, want: []string{}, why: "gateways/bank-gw that gatewayRef names is not there"},
		{name: "another namespace's Gateway", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			gw: bankGateway("other", "bank-gw", gwAddr("IPAddress", "34.120.7.10")), ok: true, want: []string{}, why: "is not there"},
		{name: "no Gateway API", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			err: &meta.NoKindMatchError{GroupKind: gatewayGVK.GroupKind()}, ok: true, want: []string{}, why: "no Gateway API Gateways"},
		// A read that fails otherwise sends nothing: the last report
		// stands.
		{name: "forbidden", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			err: apierrors.NewForbidden(gwGR, "bank-gw", errors.New("no right")), ok: false},
		{name: "the API server down", ref: v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true},
			err: errAPIDown, ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, sec := edgeCluster(t, notAfter)
			c.Spec.Gateways.GatewayRef = &tc.ref
			objs := []client.Object{sec}
			if tc.gw != nil {
				objs = append(objs, tc.gw)
			}
			r, _, cl := clusterRig(t, c, objs...)
			if tc.err != nil {
				r.Reader = gatewayReadFails{cl, tc.err}
			}
			dns := &dnsAnswers{hosts: tc.hosts}
			r.Resolver = dns
			ctx := context.Background()
			// The first pass starts an NLB lookup; the second has it.
			r.edgeReport(ctx, c)
			r.dns().runDue(ctx)
			rep, why, ok := r.edgeReport(ctx, c)
			if ok != tc.ok || (ok && !slices.Equal(rep.Addresses, tc.want)) {
				t.Fatalf("report = %q %v, want %q %v", rep.Addresses, ok, tc.want, tc.ok)
			}
			if (why == "") != (tc.why == "") || !strings.Contains(why, tc.why) {
				t.Fatalf("why = %q, want it to say %q", why, tc.why)
			}
			if asked := dns.count() > 0; asked != (tc.hosts != nil) {
				t.Fatalf("asked the DNS = %v, want %v", asked, tc.hosts != nil)
			}
			if ok && rep.CertNotAfterUnix != notAfter.Unix() {
				t.Fatalf("the report lost the certificate: %+v", rep)
			}
			// EdgeDNS stays the cluster's own condition: the report carries
			// it as it is.
			if ok && rep.DNS.Status != edgedns.DNSStatusTrue {
				t.Fatalf("DNS = %+v, want the cluster's EdgeDNS", rep.DNS)
			}
		})
	}
}
