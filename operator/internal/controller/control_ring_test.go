package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// AWS's own placeholder account, as in backup_test.go.
const (
	testKMSKey    = "arn:aws:kms:eu-west-1:111122223333:key/control-ring"
	testKMSKeyNew = "arn:aws:kms:eu-west-1:111122223333:key/another"
	testRoleARN   = "arn:aws:iam::111122223333:role/servers"
)

func withKeyStore(c *v1.AerolCluster, key string) *v1.AerolCluster {
	if key == "" {
		c.Spec.Orchestrator.ControlOnly.KeyStore = nil
		return c
	}
	c.Spec.Orchestrator.ControlOnly.KeyStore = &v1.ControlRingKeyStore{Provider: "awskms", AWSKMSKeyID: key}
	return c
}

func custodyFileRec() *v1.ControlRingStatus { return &v1.ControlRingStatus{Custody: custodyFile} }

func custodyWrappedRec(key string) *v1.ControlRingStatus {
	return &v1.ControlRingStatus{Custody: custodyWrapped, Provider: "awskms", AWSKMSKeyID: key}
}

// The record follows the spec until the cell starts and is kept after: a
// change on a started cell is refused (put keyStore on, take it off, or
// move it to another key), the same spec again is not, and a cell that
// started before the record existed, with no pod to read, records the
// spec as it is.
func TestSyncControlRing(t *testing.T) {
	someNode := []v1.AerolNode{*server("prod-server-0", v1.StateServing)}
	for _, tc := range []struct {
		name    string
		c       *v1.AerolCluster
		nodes   []v1.AerolNode
		rec     *v1.ControlRingStatus
		refuse  string
		wantRec *v1.ControlRingStatus
	}{
		{name: "a cell of its own", c: testCluster()},
		{name: "not started, no record, no keyStore", c: controlOnlyCluster(), wantRec: custodyFileRec()},
		{name: "not started, no record, a keyStore", c: withKeyStore(controlOnlyCluster(), testKMSKey), wantRec: custodyWrappedRec(testKMSKey)},
		{name: "not started, keyStore added before the start", c: withKeyStore(controlOnlyCluster(), testKMSKey), rec: custodyFileRec(), wantRec: custodyWrappedRec(testKMSKey)},
		{name: "not started, keyStore dropped before the start", c: controlOnlyCluster(), rec: custodyWrappedRec(testKMSKey), wantRec: custodyFileRec()},
		{name: "not started, another key before the start", c: withKeyStore(controlOnlyCluster(), testKMSKeyNew), rec: custodyWrappedRec(testKMSKey), wantRec: custodyWrappedRec(testKMSKeyNew)},
		{name: "started, the same keyStore again", c: withKeyStore(controlOnlyCluster(), testKMSKey), nodes: someNode, rec: custodyWrappedRec(testKMSKey), wantRec: custodyWrappedRec(testKMSKey)},
		{name: "started, still no keyStore", c: controlOnlyCluster(), nodes: someNode, rec: custodyFileRec(), wantRec: custodyFileRec()},
		{name: "started, keyStore added", c: withKeyStore(controlOnlyCluster(), testKMSKey), nodes: someNode, rec: custodyFileRec(),
			refuse: "The cell started with a plain key file (no keyStore) (status.controlRing), and the spec asks for the ring wrapped by awskms key", wantRec: custodyFileRec()},
		{name: "started, keyStore removed", c: controlOnlyCluster(), nodes: someNode, rec: custodyWrappedRec(testKMSKey),
			refuse: `The cell started with the ring wrapped by awskms key "` + testKMSKey + `"`, wantRec: custodyWrappedRec(testKMSKey)},
		{name: "started, another key", c: withKeyStore(controlOnlyCluster(), testKMSKeyNew), nodes: someNode, rec: custodyWrappedRec(testKMSKey),
			refuse: `the spec asks for the ring wrapped by awskms key "` + testKMSKeyNew + `"`, wantRec: custodyWrappedRec(testKMSKey)},
		{name: "started by the Bootstrapped condition alone, keyStore added", c: bootstrapped(withKeyStore(controlOnlyCluster(), testKMSKey)), rec: custodyFileRec(),
			refuse: "cannot change on a cell that has started", wantRec: custodyFileRec()},
		{name: "started before the record existed: the spec as it is", c: withKeyStore(controlOnlyCluster(), testKMSKey), nodes: someNode, wantRec: custodyWrappedRec(testKMSKey)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.Status.ControlRing = tc.rec
			got := syncControlRing(tc.c, tc.nodes)
			if (tc.refuse == "") != (got == "") || !strings.Contains(got, tc.refuse) {
				t.Fatalf("refusal %q, want %q", got, tc.refuse)
			}
			if tc.refuse != "" && (!strings.Contains(got, "orchestrator.controlOnly.keyStore") || !strings.Contains(got, "Nothing was restarted")) {
				t.Fatalf("refusal %q does not name the field and say nothing was restarted", got)
			}
			if rec := tc.c.Status.ControlRing; !sameCustody(rec, tc.wantRec) {
				t.Fatalf("record %+v, want %+v", rec, tc.wantRec)
			}
		})
	}
}

// A server pod is made with the recorded custody once there is a record,
// so a pod made again after a refused change holds the ring the other
// servers hold; the spec counts only before the first record. Wrapped, the
// pod runs as the servers' own account with no API token, and AWS_REGION
// comes from a key ARN only.
func TestControlRingStampFollowsRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		key        string
		rec        *v1.ControlRingStatus
		wantKey    string // SB_SECRET_AWS_KMS_KEY_ID, "" for a plain ring
		wantRegion string
	}{
		{name: "no record, no keyStore"},
		{name: "no record, a keyStore", key: testKMSKey, wantKey: testKMSKey, wantRegion: "eu-west-1"},
		{name: "no record, an alias ARN", key: "arn:aws:kms:us-east-1:111122223333:alias/control-ring", wantKey: "arn:aws:kms:us-east-1:111122223333:alias/control-ring", wantRegion: "us-east-1"},
		{name: "recorded wrapped, keyStore removed", rec: custodyWrappedRec(testKMSKey), wantKey: testKMSKey, wantRegion: "eu-west-1"},
		{name: "recorded wrapped, another key", key: testKMSKeyNew, rec: custodyWrappedRec(testKMSKey), wantKey: testKMSKey, wantRegion: "eu-west-1"},
		{name: "recorded plain, keyStore added", key: testKMSKey, rec: custodyFileRec()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := withKeyStore(controlOnlyCluster(), tc.key)
			c.Status.ControlRing = tc.rec
			pod := stampedServer(t, c, "prod-server-1", "pod-1")
			agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			setup := pod.Spec.InitContainers[containerIndex(pod.Spec.InitContainers, SetupContainer)]
			if tc.wantKey == "" {
				for _, name := range []string{envKeyCustody, envProvider, envAWSKMSKey, "AWS_REGION"} {
					if got := env(agent, name); got != "<unset>" {
						t.Fatalf("a plain ring: %s = %q, want unset", name, got)
					}
				}
				if pod.Spec.ServiceAccountName == ServerServiceAccount("prod") {
					t.Fatalf("a plain ring runs as %s", pod.Spec.ServiceAccountName)
				}
				return
			}
			for _, ctr := range []corev1.Container{agent, setup} {
				for name, want := range map[string]string{envKeyCustody: custodyWrapped, envProvider: "awskms", envAWSKMSKey: tc.wantKey, "AWS_REGION": tc.wantRegion} {
					if got := env(ctr, name); got != want {
						t.Fatalf("%s: %s = %q, want %q", ctr.Name, name, got, want)
					}
				}
			}
			if pod.Spec.ServiceAccountName != ServerServiceAccount("prod") || pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
				t.Fatalf("account %q, automount %v; want %s with no token", pod.Spec.ServiceAccountName, pod.Spec.AutomountServiceAccountToken, ServerServiceAccount("prod"))
			}
		})
	}
}

// Only a control-only cell's servers take the custody: its gateways and
// workers are elsewhere, and a cell of its own has no keyStore.
func TestControlRingOnlyOnServers(t *testing.T) {
	c := withKeyStore(controlOnlyCluster(), testKMSKey)
	for _, role := range []string{v1.RoleGateway, v1.RoleWorker} {
		spec := corev1.PodSpec{ServiceAccountName: "aerolvm-node", Containers: []corev1.Container{{Name: AgentContainer}}}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{skipContainers: "setup"}}, Spec: spec}
		in := StampInput{Cluster: c, Node: node("prod-x-0", role, "", "z-a")}
		addOrchestrator(&pod.Spec, in)
		useServerAccount(pod, in)
		if pod.Spec.ServiceAccountName != "aerolvm-node" || pod.Annotations[skipContainers] != "setup" || env(pod.Spec.Containers[0], envKeyCustody) != "<unset>" {
			t.Fatalf("%s: account %q, skip %q, custody %q; want it left as it was", role, pod.Spec.ServiceAccountName, pod.Annotations[skipContainers], env(pod.Spec.Containers[0], envKeyCustody))
		}
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer}}}}
	useServerAccount(pod, StampInput{Cluster: testCluster(), Node: node("prod-server-0", v1.RoleServer, "", "z-a")})
	if pod.Spec.ServiceAccountName != "" {
		t.Fatalf("a cell of its own: account %q", pod.Spec.ServiceAccountName)
	}
}

// With the audit store's IRSA role on (the chart's skip list), setup must
// still reach the key store: init wraps the ring there, and every start
// verifies it. Setup alone comes off the list; the rest stays.
func TestControlRingSetupReachesTheKeyStore(t *testing.T) {
	for _, tc := range []struct {
		name, skip, want string
		gone             bool
	}{
		{name: "the chart's server list", skip: "setup", gone: true},
		{name: "setup among others", skip: "preflight, setup ,egress", want: "preflight,egress"},
		{name: "no setup", skip: "edge", want: "edge"},
		{name: "empty names", skip: " , setup,", gone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := withKeyStore(controlOnlyCluster(), testKMSKey)
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{skipContainers: tc.skip}}}
			useServerAccount(pod, StampInput{Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a")})
			got, ok := pod.Annotations[skipContainers]
			if tc.gone == ok || (!tc.gone && got != tc.want) {
				t.Fatalf("skip list %q (present %v), want %q (gone %v)", got, ok, tc.want, tc.gone)
			}
		})
	}
	// A plain ring leaves the list alone.
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{skipContainers: "setup"}}}
	useServerAccount(pod, StampInput{Cluster: controlOnlyCluster(), Node: node("prod-server-0", v1.RoleServer, "", "z-a")})
	if pod.Annotations[skipContainers] != "setup" {
		t.Fatalf("a plain ring: skip list %q, want setup", pod.Annotations[skipContainers])
	}
}

func TestKMSARNRegion(t *testing.T) {
	for id, want := range map[string]string{
		testKMSKey: "eu-west-1",
		"arn:aws:kms:us-east-1:111122223333:alias/control-ring":            "us-east-1",
		"arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/x":              "us-gov-west-1",
		"1234abcd-12ab-34cd-56ef-1234567890ab":                             "",
		"alias/control-ring":                                               "",
		"arn:aws:s3:::bucket":                                              "",
		"arn:aws:kms:eu-west-1":                                            "",
		"urn:aws:kms:eu-west-1:111122223333:key/control-ring":              "",
		"arn:aws:kms::111122223333:key/control-ring":                       "",
		"arn:aws:iam::111122223333:role/servers":                           "",
		"arn:aws:kms:eu-west-1:111122223333:key/with:colons:in:the:suffix": "eu-west-1",
	} {
		if got := kmsARNRegion(id); got != want {
			t.Errorf("kmsARNRegion(%q) = %q, want %q", id, got, want)
		}
	}
}

// A server pod's custody, read as the operator writes it: the last of a
// repeated name wins; a value from a reference, or no agent, is unread.
func TestPodCustody(t *testing.T) {
	agent := func(env ...corev1.EnvVar) *corev1.Pod {
		return &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer, Env: env}}}}
	}
	wrapped := []corev1.EnvVar{{Name: envKeyCustody, Value: "wrapped"}, {Name: envProvider, Value: "awskms"}, {Name: envAWSKMSKey, Value: testKMSKey}}
	for _, tc := range []struct {
		name string
		pod  *corev1.Pod
		want v1.ControlRingStatus
		why  string
	}{
		{name: "no setting", pod: agent(), want: *custodyFileRec()},
		{name: "file", pod: agent(corev1.EnvVar{Name: envKeyCustody, Value: "file"}), want: *custodyFileRec()},
		{name: "wrapped", pod: agent(wrapped...), want: *custodyWrappedRec(testKMSKey)},
		{name: "wrapped, in capitals and spaces", pod: agent(corev1.EnvVar{Name: envKeyCustody, Value: " Wrapped "}, corev1.EnvVar{Name: envProvider, Value: "awskms"}, corev1.EnvVar{Name: envAWSKMSKey, Value: " " + testKMSKey}),
			want: *custodyWrappedRec(testKMSKey)},
		{name: "a repeated key: the last wins", pod: agent(append(wrapped, corev1.EnvVar{Name: envAWSKMSKey, Value: testKMSKeyNew})...), want: *custodyWrappedRec(testKMSKeyNew)},
		{name: "the key from a reference", pod: agent(corev1.EnvVar{Name: envKeyCustody, Value: "wrapped"}, corev1.EnvVar{Name: envAWSKMSKey, ValueFrom: &corev1.EnvVarSource{}}), why: envAWSKMSKey + " is set from a reference"},
		{name: "no agent", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "other"}}}}, why: "no " + AgentContainer + " container"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, why := podCustody(tc.pod)
			if (tc.why == "") != (why == "") || !strings.Contains(why, tc.why) {
				t.Fatalf("why %q, want %q", why, tc.why)
			}
			if tc.why == "" && got != tc.want {
				t.Fatalf("custody %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A started cell with no record takes it from its server pods (a cell from
// before the record, or a lost status), even where the spec says
// otherwise: the event says so. Pods that disagree, or one that cannot be
// read, record nothing and name each pod.
func TestControlRingFromPods(t *testing.T) {
	wrappedPod := func(name, key string) *corev1.Pod {
		return limitsPod(name, name, corev1.EnvVar{Name: envKeyCustody, Value: "wrapped"}, corev1.EnvVar{Name: envProvider, Value: "awskms"}, corev1.EnvVar{Name: envAWSKMSKey, Value: key})
	}
	for _, tc := range []struct {
		name    string
		key     string
		objs    []client.Object
		wantRec *v1.ControlRingStatus
		refuse  []string
		event   string
	}{
		{name: "no pod yet: nothing read", key: testKMSKey, objs: []client.Object{server("prod-server-0", v1.StateServing)}},
		{name: "the pods as the spec", key: testKMSKey,
			objs:    []client.Object{server("prod-server-0", v1.StateServing), wrappedPod("prod-server-0", testKMSKey), server("prod-server-1", v1.StateServing), wrappedPod("prod-server-1", testKMSKey)},
			wantRec: custodyWrappedRec(testKMSKey)},
		{name: "the pods plain, the spec wrapped", key: testKMSKey,
			objs:    []client.Object{server("prod-server-0", v1.StateServing), limitsPod("prod-server-0", "pod-0")},
			wantRec: custodyFileRec(), event: "ControlRingFromPods"},
		{name: "the pods under another key", key: testKMSKeyNew,
			objs:    []client.Object{server("prod-server-0", v1.StateServing), wrappedPod("prod-server-0", testKMSKey)},
			wantRec: custodyWrappedRec(testKMSKey), event: "ControlRingFromPods"},
		{name: "two custodies", key: testKMSKey,
			objs:   []client.Object{server("prod-server-0", v1.StateServing), wrappedPod("prod-server-0", testKMSKey), server("prod-server-1", v1.StateServing), limitsPod("prod-server-1", "pod-1")},
			refuse: []string{"prod-server-0 hold the ring wrapped", "prod-server-1 hold a plain key file", "nothing was restarted"}},
		{name: "one pod unread", key: testKMSKey,
			objs: []client.Object{server("prod-server-0", v1.StateServing), wrappedPod("prod-server-0", testKMSKey), server("prod-server-1", v1.StateServing),
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "prod-server-1", Namespace: testNS}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "other", Image: "x"}}}}},
			refuse: []string{"prod-server-1's custody cannot be read (no agent container)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := withKeyStore(controlOnlyCluster(), tc.key)
			r, _, cl := clusterRig(t, c, tc.objs...)
			var nodes v1.AerolNodeList
			if err := cl.List(context.Background(), &nodes); err != nil {
				t.Fatal(err)
			}
			got, err := r.controlRingFromPods(context.Background(), c, nodes.Items)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.refuse {
				if !strings.Contains(got, want) {
					t.Fatalf("refusal %q does not say %q", got, want)
				}
			}
			if len(tc.refuse) == 0 && got != "" {
				t.Fatalf("refused %q", got)
			}
			if !sameCustody(c.Status.ControlRing, tc.wantRec) {
				t.Fatalf("record %+v, want %+v", c.Status.ControlRing, tc.wantRec)
			}
			events := r.Recorder.(*record.FakeRecorder).Events
			select {
			case e := <-events:
				if tc.event == "" || !strings.Contains(e, tc.event) {
					t.Fatalf("event %q, want %q", e, tc.event)
				}
			default:
				if tc.event != "" {
					t.Fatalf("no event, want %q", tc.event)
				}
			}
		})
	}
}

// A pod read that fails stops the pass with the API server's error.
func TestControlRingFromPodsReadFails(t *testing.T) {
	failPods := func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Pod); ok {
			return errAPIAway
		}
		return cl.Get(ctx, key, obj, opts...)
	}
	c := withKeyStore(controlOnlyCluster(), testKMSKey)
	cl := interceptedCellClient(t, interceptor.Funcs{Get: failPods}, c)
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(10), Now: time.Now}
	if _, err := r.controlRingFromPods(context.Background(), c, []v1.AerolNode{*server("prod-server-0", v1.StateServing)}); !errors.Is(err, errAPIAway) {
		t.Fatalf("err %v, want the API server's", err)
	}
	if c.Status.ControlRing != nil {
		t.Fatalf("a record from unread pods: %+v", c.Status.ControlRing)
	}
}

// The servers' account: made with the cell as owner, no API token and the
// spec's annotations; kept in line when they change; never made for a
// plain ring; and one the cell does not own is never taken over.
func TestEnsureServerAccount(t *testing.T) {
	ctx := context.Background()
	key := types.NamespacedName{Namespace: testNS, Name: ServerServiceAccount("prod")}
	get := func(t *testing.T, cl client.Client) *corev1.ServiceAccount {
		t.Helper()
		var sa corev1.ServiceAccount
		if err := cl.Get(ctx, key, &sa); err != nil {
			t.Fatal(err)
		}
		return &sa
	}

	t.Run("a plain ring makes none", func(t *testing.T) {
		c := controlOnlyCluster()
		r, _, cl := clusterRig(t, c)
		if err := r.ensureServerAccount(ctx, c); err != nil {
			t.Fatal(err)
		}
		var sa corev1.ServiceAccount
		if err := cl.Get(ctx, key, &sa); err == nil {
			t.Fatalf("made %s for a plain ring", key.Name)
		}
	})

	t.Run("made, then kept in line", func(t *testing.T) {
		c := withKeyStore(controlOnlyCluster(), testKMSKey)
		c.Spec.Orchestrator.ControlOnly.KeyStore.ServiceAccountAnnotations = map[string]string{"eks.amazonaws.com/role-arn": testRoleARN}
		r, _, cl := clusterRig(t, c)
		var stored v1.AerolCluster
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &stored); err != nil {
			t.Fatal(err)
		}
		if err := r.ensureServerAccount(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		sa := get(t, cl)
		if !metav1.IsControlledBy(sa, &stored) || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken ||
			sa.Annotations["eks.amazonaws.com/role-arn"] != testRoleARN || sa.Labels[LabelCluster] != "prod" {
			t.Fatalf("made %+v", sa)
		}

		// The same again writes nothing.
		rv := sa.ResourceVersion
		if err := r.ensureServerAccount(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		if get(t, cl).ResourceVersion != rv {
			t.Fatal("an unchanged account was written again")
		}

		// The annotations moved, and the token turned on by hand: both
		// put back.
		sa.AutomountServiceAccountToken = ptr(true)
		if err := cl.Update(ctx, sa); err != nil {
			t.Fatal(err)
		}
		stored.Spec.Orchestrator.ControlOnly.KeyStore.ServiceAccountAnnotations = nil
		if err := r.ensureServerAccount(ctx, &stored); err != nil {
			t.Fatal(err)
		}
		if sa = get(t, cl); len(sa.Annotations) != 0 || sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
			t.Fatalf("kept in line: annotations %v, automount %v", sa.Annotations, sa.AutomountServiceAccountToken)
		}
	})

	t.Run("one the cell does not own", func(t *testing.T) {
		c := withKeyStore(controlOnlyCluster(), testKMSKey)
		theirs := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: testNS, Annotations: map[string]string{"eks.amazonaws.com/role-arn": "theirs"}}}
		r, _, cl := clusterRig(t, c, theirs)
		err := r.ensureServerAccount(ctx, c)
		if err == nil || !strings.Contains(err.Error(), "is not this cell's") {
			t.Fatalf("err %v, want a refusal to take it over", err)
		}
		if got := get(t, cl); got.Annotations["eks.amazonaws.com/role-arn"] != "theirs" {
			t.Fatalf("their account changed: %v", got.Annotations)
		}
	})

	t.Run("the read fails", func(t *testing.T) {
		failSAs := func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ServiceAccount); ok {
				return errAPIAway
			}
			return cl.Get(ctx, key, obj, opts...)
		}
		c := withKeyStore(controlOnlyCluster(), testKMSKey)
		cl := interceptedCellClient(t, interceptor.Funcs{Get: failSAs}, c)
		r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: time.Now}
		if err := r.ensureServerAccount(ctx, c); !errors.Is(err, errAPIAway) {
			t.Fatalf("err %v, want the API server's", err)
		}
	})
}

// Through the whole reconcile, on a started control-only cell with a key
// store: the record is read from the server's pod and the account is
// made. A change of the key, or keyStore taken off, is Refused with its
// own reason and ends no pod; put back as it was, the cell goes on; a
// change of the account's annotations alone is not a custody change.
func TestControlRingChangeRefusedThroughReconcile(t *testing.T) {
	ctx := context.Background()
	c := withKeyStore(startedControlOnly(trialCluster()), testKMSKey)
	c.Status.Version = c.Spec.Version
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	r, api, cl := clusterRig(t, c, server("prod-server-0", v1.StateServing), pod)
	api.members = voters("prod-server-0", "prod-server-0")
	rec, ok := r.Recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder %T", r.Recorder)
	}
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	edit := func(f func(*v1.AerolCluster)) {
		t.Helper()
		var got v1.AerolCluster
		if err := cl.Get(ctx, key, &got); err != nil {
			t.Fatal(err)
		}
		f(&got)
		if err := cl.Update(ctx, &got); err != nil {
			t.Fatal(err)
		}
	}
	podLeft := func(when string) {
		t.Helper()
		if uid := (&cellRig{cl: cl}).podUID(t, "prod-server-0"); uid != "pod-0" {
			t.Fatalf("%s: the server's pod is %q, want pod-0 left running", when, uid)
		}
		for {
			select {
			case e := <-rec.Events:
				if strings.Contains(e, "CellLimitsRestart") || strings.Contains(e, "ControlRingFromPods") {
					t.Fatalf("%s: event %q", when, e)
				}
				continue
			default:
			}
			return
		}
	}
	refused := func(when, says string) {
		t.Helper()
		for range 2 {
			got := reconcileCluster(t, r)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
			if cond == nil || cond.Reason != "ControlRingChanged" || !strings.Contains(cond.Message, says) || got.Status.Phase != "Refused" {
				t.Fatalf("%s: refused %+v, phase %q", when, cond, got.Status.Phase)
			}
			if !sameCustody(got.Status.ControlRing, custodyWrappedRec(testKMSKey)) {
				t.Fatalf("%s: record %+v, want the first key kept", when, got.Status.ControlRing)
			}
			podLeft(when)
		}
	}
	notRefused := func(when string) *v1.AerolCluster {
		t.Helper()
		got := reconcileCluster(t, r)
		if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil {
			t.Fatalf("%s: refused %+v", when, cond)
		}
		if !sameCustody(got.Status.ControlRing, custodyWrappedRec(testKMSKey)) {
			t.Fatalf("%s: record %+v", when, got.Status.ControlRing)
		}
		podLeft(when)
		return got
	}

	notRefused("first pass")
	var sa corev1.ServiceAccount
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ServerServiceAccount("prod")}, &sa); err != nil {
		t.Fatalf("first pass made no server account: %v", err)
	}

	edit(func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.KeyStore.AWSKMSKeyID = testKMSKeyNew })
	refused("another key", testKMSKeyNew)
	edit(func(c *v1.AerolCluster) { c.Spec.Orchestrator.ControlOnly.KeyStore = nil })
	refused("keyStore taken off", "a plain key file (no keyStore)")

	edit(func(c *v1.AerolCluster) { withKeyStore(c, testKMSKey) })
	notRefused("put back")

	edit(func(c *v1.AerolCluster) {
		c.Spec.Orchestrator.ControlOnly.KeyStore.ServiceAccountAnnotations = map[string]string{"eks.amazonaws.com/role-arn": testRoleARN}
	})
	notRefused("annotations")
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ServerServiceAccount("prod")}, &sa); err != nil || sa.Annotations["eks.amazonaws.com/role-arn"] != testRoleARN {
		t.Fatalf("annotations not on the account: %v, %v", sa.Annotations, err)
	}
	if api.transfers != 0 {
		t.Fatalf("%d leadership transfers", api.transfers)
	}
}

// A started cell whose status was lost while its spec moved to a key
// store: the record comes from the running server (a plain ring), with
// an event, and the spec is refused. Nothing restarts into a ring of two
// kinds.
func TestControlRingLostStatusRefusesTheMovedSpec(t *testing.T) {
	c := startedControlOnly(trialCluster())
	c.Status.Version = c.Spec.Version
	pod := stampedServer(t, c, "prod-server-0", "pod-0")
	withKeyStore(c, testKMSKey)
	r, api, _ := clusterRig(t, c, server("prod-server-0", v1.StateServing), pod)
	api.members = voters("prod-server-0", "prod-server-0")
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "ControlRingChanged" || !sameCustody(got.Status.ControlRing, custodyFileRec()) {
		t.Fatalf("refused %+v, record %+v; want ControlRingChanged and a plain ring recorded", cond, got.Status.ControlRing)
	}
	events := r.Recorder.(*record.FakeRecorder).Events
	for {
		select {
		case e := <-events:
			if strings.Contains(e, "ControlRingFromPods") && strings.Contains(e, "a plain key file") {
				return
			}
			continue
		default:
		}
		t.Fatal("no ControlRingFromPods event")
	}
}

// Server pods in two custodies: Refused as ControlRingMixed, no record.
func TestControlRingMixedThroughReconcile(t *testing.T) {
	c := limitsCell()
	c.Spec.Servers.Count = 3
	c = startedControlOnly(c)
	plain := stampedServer(t, c, "prod-server-0", "pod-0")
	wrapped := stampedServer(t, withKeyStore(c.DeepCopy(), testKMSKey), "prod-server-1", "pod-1")
	r, _, _ := clusterRig(t, c, server("prod-server-0", v1.StateServing), plain, server("prod-server-1", v1.StateServing), wrapped)
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "ControlRingMixed" || got.Status.ControlRing != nil {
		t.Fatalf("refused %+v, record %+v; want ControlRingMixed and no record", cond, got.Status.ControlRing)
	}
}

// A pass that changes the record of a cell that has not started stores it
// and makes nothing else (#2256, as for the shared ring); the next pass
// makes server 0 from the stored record, and the server account first.
func TestControlRingStoredBeforeTheFirstNode(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		key     string
		rec     *v1.ControlRingStatus
		stores  bool
		wantRec *v1.ControlRingStatus
	}{
		{name: "a new cell with a keyStore", key: testKMSKey, stores: true, wantRec: custodyWrappedRec(testKMSKey)},
		{name: "keyStore added since the record", key: testKMSKey, rec: custodyFileRec(), stores: true, wantRec: custodyWrappedRec(testKMSKey)},
		{name: "another key since the record", key: testKMSKeyNew, rec: custodyWrappedRec(testKMSKey), stores: true, wantRec: custodyWrappedRec(testKMSKeyNew)},
		{name: "the record already stored", key: testKMSKey, rec: custodyWrappedRec(testKMSKey), wantRec: custodyWrappedRec(testKMSKey)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := withKeyStore(controlOnlyCluster(), tc.key)
			c.Status.ControlRing = tc.rec
			// The shared ring's record already stored: only this one moves.
			c.Status.InsecureSharedRing = ringRecord(false)
			r, _, cl := clusterRig(t, c)
			res, err := reconcileResult(r)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			var got v1.AerolCluster
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got); err != nil {
				t.Fatal(err)
			}
			if !sameCustody(got.Status.ControlRing, tc.wantRec) {
				t.Fatalf("stored record %+v, want %+v", got.Status.ControlRing, tc.wantRec)
			}
			servers := len(nodesByRole(t, cl)[v1.RoleServer])
			if tc.stores && (servers != 0 || res.RequeueAfter != time.Second) {
				t.Fatalf("the record's pass made %d servers or did not come back in a second (%v)", servers, res.RequeueAfter)
			}
			if tc.stores {
				reconcileCluster(t, r)
			}
			if servers := nodesByRole(t, cl)[v1.RoleServer]; len(servers) != 1 {
				t.Fatalf("servers %v, want server 0", servers)
			}
			var sa corev1.ServiceAccount
			if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ServerServiceAccount("prod")}, &sa); err != nil {
				t.Fatalf("server 0 made with no server account: %v", err)
			}
		})
	}
}

// A shared operator refuses a key store on its trial cells, and makes
// nothing for them: it may not make <cluster>-server or run a pod as it
// (the chart's trial-cells fence). With keyStore taken off, the cell runs.
// An operator of the cell's own runs the same cell with its key store.
func TestControlRingSharedOperatorRefusesKeyStore(t *testing.T) {
	const ns = "trial-a"
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		trialsOnly bool
	}{
		{name: "the shared operator", trialsOnly: true},
		{name: "an operator of its own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := sharedClusterRig(t, withKeyStore(trialIn(ns), testKMSKey), templatesIn(t, ns))
			r.TrialsOnly = tc.trialsOnly
			_, c := reconcileIn(t, r, ns)
			cond := meta.FindStatusCondition(c.Status.Conditions, CondRefused)
			accounts := func() int { return countIn(t, cl, &corev1.ServiceAccountList{}, ns) }
			if !tc.trialsOnly {
				if cond != nil {
					t.Fatalf("refused: %+v", cond)
				}
				reconcileIn(t, r, ns)
				if n, a := countIn(t, cl, &v1.AerolNodeList{}, ns), accounts(); n != 1 || a != 1 {
					t.Fatalf("nodes %d, accounts %d; want server 0 and its account", n, a)
				}
				return
			}
			if cond == nil || cond.Reason != "Unsupported" || !strings.Contains(cond.Message, "not for a trial cell the shared operator runs") || c.Status.Phase != "Refused" {
				t.Fatalf("refusal %+v, phase %q", cond, c.Status.Phase)
			}
			if n, a := countIn(t, cl, &v1.AerolNodeList{}, ns), accounts(); n+a != 0 {
				t.Fatalf("made for a refused cell: %d nodes, %d accounts", n, a)
			}
			c.Spec.Orchestrator.ControlOnly.KeyStore = nil
			if err := cl.Update(ctx, c); err != nil {
				t.Fatal(err)
			}
			if _, c = reconcileIn(t, r, ns); meta.FindStatusCondition(c.Status.Conditions, CondRefused) != nil {
				t.Fatalf("still refused with no keyStore: %+v", c.Status.Conditions)
			}
			reconcileIn(t, r, ns)
			if n, a := countIn(t, cl, &v1.AerolNodeList{}, ns), accounts(); n != 1 || a != 0 {
				t.Fatalf("nodes %d, accounts %d; want server 0 and no account", n, a)
			}
		})
	}
}

// The key must be a KMS key or alias ARN: the servers call KMS in its
// region, and a bare key id or alias name names none (EKS Pod Identity
// gives none either). Refused through the whole reconcile too, before
// anything is made.
func TestRefuseKeyStore(t *testing.T) {
	for _, tc := range []struct {
		name, key, refuse string
	}{
		{"a key ARN", testKMSKey, ""},
		{"an alias ARN", "arn:aws:kms:us-east-1:111122223333:alias/control-ring", ""},
		{"a GovCloud key ARN", "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/k", ""},
		{"a bare key id", "1234abcd-12ab-34cd-56ef-1234567890ab", `got "1234abcd-12ab-34cd-56ef-1234567890ab"`},
		{"an alias name", "alias/control-ring", "must be the key's ARN or an alias ARN"},
		{"another service's ARN", "arn:aws:iam::111122223333:role/servers", "must be the key's ARN or an alias ARN"},
		{"an ARN with no region", "arn:aws:kms::111122223333:key/k", "must be the key's ARN or an alias ARN"},
		{"an ARN with no key", "arn:aws:kms:eu-west-1:111122223333:key/", "must be the key's ARN or an alias ARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := refuseKeyStore(withKeyStore(controlOnlyCluster(), tc.key))
			if (tc.refuse == "") != (got == "") || !strings.Contains(got, tc.refuse) {
				t.Fatalf("refusal %q, want %q", got, tc.refuse)
			}
		})
	}
	if got := refuseKeyStore(controlOnlyCluster()); got != "" {
		t.Fatalf("no keyStore refused: %q", got)
	}
	if got := refuseKeyStore(testCluster()); got != "" {
		t.Fatalf("a cell of its own refused: %q", got)
	}

	c := withKeyStore(controlOnlyCluster(), "alias/control-ring")
	r, _, cl := clusterRig(t, c)
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if cond == nil || cond.Reason != "Unsupported" || !strings.Contains(cond.Message, "awsKMSKeyID must be the key's ARN") {
		t.Fatalf("refused %+v, want Unsupported naming the key", cond)
	}
	if n, a := countIn(t, cl, &v1.AerolNodeList{}, testNS), countIn(t, cl, &corev1.ServiceAccountList{}, testNS); n+a != 0 {
		t.Fatalf("made for a refused key: %d nodes, %d accounts", n, a)
	}
}

// A restore of a wrapped cell's server 0 opens the ring through the key
// store: the restore pod runs as the servers' account, with no API token,
// and its one container has the custody settings and the key's region. A
// plain cell's restore keeps the template's account and no such settings.
func TestRestorePodOfAWrappedCell(t *testing.T) {
	cell := func(key string) *v1.AerolCluster {
		c := restoreCluster()
		c.Spec.Gateways, c.Spec.WorkerPools = v1.GatewaySpec{}, nil
		c.Spec.Orchestrator = controlOnlyCluster().Spec.Orchestrator
		return withKeyStore(c, key)
	}
	pod, err := restorePod(restoreTemplate(t), cell(testKMSKey), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ServiceAccountName != ServerServiceAccount("prod") || pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatalf("account %q, automount %v; want %s with no token", pod.Spec.ServiceAccountName, pod.Spec.AutomountServiceAccountToken, ServerServiceAccount("prod"))
	}
	if len(pod.Spec.Containers) != 1 {
		t.Fatalf("%d containers, want the restore alone", len(pod.Spec.Containers))
	}
	for name, want := range map[string]string{envKeyCustody: custodyWrapped, envProvider: "awskms", envAWSKMSKey: testKMSKey, "AWS_REGION": "eu-west-1"} {
		if got := env(pod.Spec.Containers[0], name); got != want {
			t.Fatalf("restore: %s = %q, want %q", name, got, want)
		}
	}

	pod, err = restorePod(restoreTemplate(t), cell(""), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ServiceAccountName == ServerServiceAccount("prod") || env(pod.Spec.Containers[0], envKeyCustody) != "<unset>" {
		t.Fatalf("a plain cell's restore: account %q, custody %q", pod.Spec.ServiceAccountName, env(pod.Spec.Containers[0], envKeyCustody))
	}
}
