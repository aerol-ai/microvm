package controller

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The control ring's custody (#2660): a plain key file on each server's
// volume, or the ring wrapped by a key store
// (spec.orchestrator.controlOnly.keyStore).
const (
	custodyFile    = "file"
	custodyWrapped = "wrapped"
)

// The server settings a key store gives (sandboxd internal/config).
const (
	envKeyCustody = "SB_CREDENTIAL_KEY_CUSTODY"
	envProvider   = "SB_SECRET_PROVIDER"
	envAWSKMSKey  = "SB_SECRET_AWS_KMS_KEY_ID"
)

// ServerServiceAccount is the account a control-only cell's servers run as
// when a key store wraps their ring: theirs alone, so the key's rights are
// bound to the servers and to no other pod in the namespace (the chart's
// audit account, <release>-node, is every node's).
func ServerServiceAccount(cluster string) string { return cluster + "-server" }

// wantControlRing is the custody the spec asks for.
func wantControlRing(c *v1.AerolCluster) v1.ControlRingStatus {
	ks := c.Spec.Orchestrator.ControlOnly.KeyStore
	if ks == nil {
		return v1.ControlRingStatus{Custody: custodyFile}
	}
	return v1.ControlRingStatus{Custody: custodyWrapped, Provider: ks.Provider, AWSKMSKeyID: ks.AWSKMSKeyID}
}

// controlRing is the custody a control-only cell's server pods are made
// with: the record once there is one, so a pod made again after a refused
// change (a lost node, an eviction) holds the ring the other servers hold.
// The spec only before the first record.
func controlRing(c *v1.AerolCluster) v1.ControlRingStatus {
	if rec := c.Status.ControlRing; rec != nil {
		return *rec
	}
	return wantControlRing(c)
}

// sameCustody is whether two records say the same, an absent one only
// matching another.
func sameCustody(a, b *v1.ControlRingStatus) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// syncControlRing keeps status.controlRing and names what is wrong, or "".
// Until the cell starts, the record follows the spec. Once it has started,
// the record is the custody its servers hold, and a change of the spec is
// refused, never restarted into: restarted one at a time, the servers
// would hold a plain ring and a wrapped one, or rings under two keys, and
// a server join copies the ring as the cell holds it. A started cell with
// no record took it from its server pods first (controlRingFromPods); with
// no pod to read, it records the spec, as syncSharedRing does.
func syncControlRing(c *v1.AerolCluster, nodes []v1.AerolNode) string {
	if !controlOnly(c) {
		return ""
	}
	want := wantControlRing(c)
	if rec := c.Status.ControlRing; rec != nil && ringStarted(c, nodes) {
		if *rec == want {
			return ""
		}
		return fmt.Sprintf("orchestrator.controlOnly.keyStore cannot change on a cell that has started: restarted one at a time, its servers would hold the control ring in two custodies. The cell started with %s (status.controlRing), and the spec asks for %s; put keyStore back as it was, or make a new AerolCluster. Nothing was restarted",
			describeControlRing(*rec), describeControlRing(want))
	}
	c.Status.ControlRing = &want
	return ""
}

// describeControlRing names a custody in a refusal or an event. The key id
// is a plain value (it names the key and grants nothing), so it is shown.
func describeControlRing(r v1.ControlRingStatus) string {
	if r.Custody != custodyWrapped {
		return "a plain key file (no keyStore)"
	}
	return fmt.Sprintf("the ring wrapped by %s key %q", r.Provider, r.AWSKMSKeyID)
}

// controlRingFromPods fills an empty record of a started control-only
// cell from the custody its server pods were made with, as ringFromPods
// does for the shared ring: a cell from before the record, or one whose
// status was lost, while its spec may have changed since. It returns a
// refusal when the pods differ or one cannot be read; nothing is recorded
// then. No pod at all records nothing here: syncControlRing takes the
// spec. A pod the cache lacks is read again past it.
func (r *ClusterReconciler) controlRingFromPods(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) (string, error) {
	held := map[v1.ControlRingStatus][]string{}
	var unread []string
	for _, n := range nodes {
		if n.Spec.Role != v1.RoleServer {
			continue
		}
		var pod corev1.Pod
		key := types.NamespacedName{Namespace: c.Namespace, Name: n.Name}
		err := r.Get(ctx, key, &pod)
		if apierrors.IsNotFound(err) {
			err = r.apiReader().Get(ctx, key, &pod)
		}
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		got, why := podCustody(&pod)
		if why != "" {
			unread = append(unread, fmt.Sprintf("%s's custody cannot be read (%s)", n.Name, why))
			continue
		}
		held[got] = append(held[got], n.Name)
	}
	if len(unread) == 0 && len(held) < 2 {
		for got, names := range held {
			c.Status.ControlRing = &got
			if want := wantControlRing(c); got != want {
				slices.Sort(names)
				r.event(c, corev1.EventTypeWarning, "ControlRingFromPods", fmt.Sprintf(
					"status.controlRing recorded as %s, read from the running server pods: %s. The spec asks for %s. Nothing was restarted",
					describeControlRing(got), strings.Join(names, ", "), describeControlRing(want)))
			}
		}
		return "", nil
	}
	var parts []string
	for got, names := range held {
		slices.Sort(names)
		parts = append(parts, strings.Join(names, ", ")+" hold "+describeControlRing(got))
	}
	slices.Sort(parts)
	slices.Sort(unread)
	parts = append(parts, unread...)
	return fmt.Sprintf("this cell's server pods do not all hold the control ring in one custody, so the operator cannot tell which one the cell runs with (status.controlRing): %s. No custody is recorded and nothing was restarted. A new AerolCluster is the safe fix",
		strings.Join(parts, "; ")), nil
}

// podCustody is the custody a server pod was made with, read from its
// agent container: the settings controlRingEnv gives. why says when it
// cannot be read: no agent container, or a setting from a reference
// (valueFrom), which the operator never gives.
func podCustody(pod *corev1.Pod) (v1.ControlRingStatus, string) {
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 {
		return v1.ControlRingStatus{}, "no " + AgentContainer + " container"
	}
	vals := map[string]string{}
	for _, e := range pod.Spec.Containers[i].Env {
		switch e.Name {
		case envKeyCustody, envProvider, envAWSKMSKey:
			if e.ValueFrom != nil {
				return v1.ControlRingStatus{}, e.Name + " is set from a reference (valueFrom)"
			}
			// The last wins, as Kubernetes resolves a repeated name.
			vals[e.Name] = strings.TrimSpace(e.Value)
		}
	}
	if !strings.EqualFold(vals[envKeyCustody], custodyWrapped) {
		return v1.ControlRingStatus{Custody: custodyFile}, ""
	}
	return v1.ControlRingStatus{Custody: custodyWrapped, Provider: vals[envProvider], AWSKMSKeyID: vals[envAWSKMSKey]}, ""
}

// controlRingEnv is the server settings of a custody: none for a plain
// ring, which the chart's settings already give.
func controlRingEnv(r v1.ControlRingStatus) []corev1.EnvVar {
	if r.Custody != custodyWrapped {
		return nil
	}
	env := []corev1.EnvVar{
		{Name: envKeyCustody, Value: custodyWrapped},
		{Name: envProvider, Value: r.Provider},
		{Name: envAWSKMSKey, Value: r.AWSKMSKeyID},
	}
	// sandboxd's KMS client takes its region from the AWS chain, and EKS
	// Pod Identity gives none: a key ARN names its own, so the servers
	// call KMS there. Derived from the recorded key, so it is never a
	// second setting to keep in line.
	if region := kmsARNRegion(r.AWSKMSKeyID); region != "" {
		env = append(env, corev1.EnvVar{Name: "AWS_REGION", Value: region})
	}
	return env
}

// kmsARNRegion is the region of a KMS key or alias ARN
// (arn:<partition>:kms:<region>:<account>:...), or "".
func kmsARNRegion(id string) string {
	parts := strings.SplitN(id, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "kms" {
		return ""
	}
	return parts[3]
}

// skipContainers is the IRSA webhook's list of containers it gives no
// AWS role to (the chart's aerolvm.nodePodAnnotations).
const skipContainers = "eks.amazonaws.com/skip-containers"

// useServerAccount runs a control-only server whose ring is wrapped as
// <cluster>-server, the one account the key's rights are bound to. The
// pod still mounts no Kubernetes API token: IRSA and EKS Pod Identity
// give their own credentials. A join still passes: it shows the pod's own
// account's token, whatever the account is (identity.go).
//
// Setup must reach the key store too: the first server's init makes the
// wrapped ring (`sandboxd key wrap --generate --seed`), and every later
// start checks it (`key verify`). So setup comes off the IRSA skip list
// the chart sets for the audit store's role, which otherwise keeps every
// container but the agent from it: with no role, setup fails and the
// server never starts.
//
// A server of a cell whose backups name a KMS key runs as <cluster>-server
// too (serverAccountForBackup), when it would run as the default account:
// only the agent calls KMS for a backup, so the skip list stays.
func useServerAccount(pod *corev1.Pod, in StampInput) {
	c := in.Cluster
	if !controlOnly(c) || in.Node.Spec.Role != v1.RoleServer {
		return
	}
	if controlRing(c).Custody != custodyWrapped {
		if serverAccountForBackup(c, in.SharedOperator) && onDefaultAccount(pod) {
			pod.Spec.ServiceAccountName = ServerServiceAccount(c.Name)
			pod.Spec.AutomountServiceAccountToken = ptr(false)
		}
		return
	}
	pod.Spec.ServiceAccountName = ServerServiceAccount(c.Name)
	pod.Spec.AutomountServiceAccountToken = ptr(false)
	skip, ok := pod.Annotations[skipContainers]
	if !ok {
		return
	}
	var keep []string
	for _, name := range strings.Split(skip, ",") {
		if name = strings.TrimSpace(name); name != "" && name != SetupContainer {
			keep = append(keep, name)
		}
	}
	if len(keep) == 0 {
		delete(pod.Annotations, skipContainers)
		return
	}
	pod.Annotations[skipContainers] = strings.Join(keep, ",")
}

// ensureServerAccount makes <cluster>-server for a control-only cell whose
// ring a key store wraps, before any server pod runs as it. It holds no
// Kubernetes rights, and pods that run as it mount no Kubernetes API
// token (automountServiceAccountToken false, as the chart's node
// accounts). Its annotations are the spec's, kept in line on every pass;
// a server takes them when its pod starts.
//
// It is read past the cache: the cache spans the worker namespace (and,
// for a shared operator, every namespace), where the operator has no
// right to list ServiceAccounts and needs none. One of that name the cell
// does not own is never taken over: its rights would reach the servers.
//
// A cell whose backups name a KMS key gets it too (serverAccountForBackup).
// With no key store its annotations are not the spec's, which names none:
// they are left as they are, so an IRSA role an admin put there stays.
func (r *ClusterReconciler) ensureServerAccount(ctx context.Context, c *v1.AerolCluster) error {
	wrapped := controlOnly(c) && controlRing(c).Custody == custodyWrapped
	if !wrapped && !serverAccountForBackup(c, r.TrialsOnly) {
		return nil
	}
	var ann map[string]string
	if ks := c.Spec.Orchestrator.ControlOnly.KeyStore; ks != nil {
		ann = ks.ServiceAccountAnnotations
	}
	ownAnnotations := wrapped || c.Spec.Orchestrator.ControlOnly.KeyStore != nil
	key := types.NamespacedName{Namespace: c.Namespace, Name: ServerServiceAccount(c.Name)}
	var sa corev1.ServiceAccount
	err := r.apiReader().Get(ctx, key, &sa)
	if apierrors.IsNotFound(err) {
		sa = corev1.ServiceAccount{
			ObjectMeta:                   metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: clusterLabels(c), Annotations: maps.Clone(ann)},
			AutomountServiceAccountToken: ptr(false),
		}
		if err := controllerutil.SetControllerReference(c, &sa, r.Scheme); err != nil {
			return err
		}
		return r.Create(ctx, &sa)
	}
	if err != nil {
		return err
	}
	if !metav1.IsControlledBy(&sa, c) {
		return fmt.Errorf("ServiceAccount %s exists and is not this cell's: its servers would run as it, so the operator does not take it over. Delete or rename it", key.Name)
	}
	if !ownAnnotations {
		ann = sa.Annotations
	}
	if maps.Equal(sa.Annotations, ann) && sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken {
		return nil
	}
	sa.Annotations = maps.Clone(ann)
	sa.AutomountServiceAccountToken = ptr(false)
	return r.Update(ctx, &sa)
}

// sharedKeyStore refuses a key store on a cell a shared operator runs
// (TrialsOnly). The servers would run as <cluster>-server, and the shared
// operator may not make that account or run a pod as it: its ClusterRole
// holds no ServiceAccounts, and the chart's admission policy (the
// trial-cells fence in templates/operator.yaml) refuses a pod of its that
// runs as any account but default or the cell release's node account. A
// cell handed to an operator of its own before it first starts takes the
// key store then, since nothing has recorded its custody yet.
func sharedKeyStore(c *v1.AerolCluster) string {
	if !controlOnly(c) || c.Spec.Orchestrator.ControlOnly.KeyStore == nil {
		return ""
	}
	return "orchestrator.controlOnly.keyStore is not for a trial cell the shared operator runs: its servers would run as their own ServiceAccount, which the shared operator may not make or run a pod as. Leave keyStore empty, or hand the cell to an operator of its own (the annotation aerolvm.io/operator: namespaced) before it first starts"
}

// kmsKeyARN is a KMS key or alias ARN, the form the CRD takes
// (orchestrator.controlOnly.keyStore.awsKMSKeyID).
var kmsKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:(key|alias)/\S+$`)

// refuseKeyStore refuses a key the servers could not reach: the key must
// be a KMS key or alias ARN, whose region the servers call KMS in
// (controlRingEnv). A bare key id or alias name names no region, and a
// server whose identity gives none (EKS Pod Identity) could not wrap the
// ring, so server 0 would never start. The CRD's pattern refuses the same
// at admission; this holds when that check did not run (an older CRD).
func refuseKeyStore(c *v1.AerolCluster) string {
	if !controlOnly(c) || c.Spec.Orchestrator.ControlOnly.KeyStore == nil {
		return ""
	}
	id := c.Spec.Orchestrator.ControlOnly.KeyStore.AWSKMSKeyID
	if kmsKeyARN.MatchString(id) && kmsARNRegion(id) != "" {
		return ""
	}
	return fmt.Sprintf("orchestrator.controlOnly.keyStore.awsKMSKeyID must be the key's ARN or an alias ARN (arn:aws:kms:<region>:<account>:key/<id> or :alias/<name>), got %q: the servers call KMS in the ARN's region", id)
}
