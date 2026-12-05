package safety

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// The key policies of confidential-sandboxes.mdx, run against the
// documents a guest really makes. An NSM attestation document lists only
// the PCRs that are locked when it is made (the NSM API's
// attestation_process.md: "map of all locked PCRs at the moment the
// attestation document was generated"). The Nitro System locks PCR0-15,
// the guest locks PCR16-19 at BOOT, and PCR20 only at the hand-off. So a
// document made for DISK's KMS calls lists PCR0-19, and any document made
// after the hand-off lists PCR0-20. KMS sees a PCR that a document does not
// list as a condition key that is not there.
//
// The check runs the statements the page gives, as IAM evaluates a key
// policy: a Deny that matches wins over every Allow, then an Allow that
// matches lets the call through, and no match refuses it. The old design,
// a PCR20 value pinned in the Allow and the Deny, refuses DISK's own
// document with an explicit deny: what the live run saw.
func TestConfidentialKeyPolicyAgainstDocuments(t *testing.T) {
	text := readRepoFile(t, "docs", "src", "content", "docs", "confidential-sandboxes.mdx")
	statements, _ := docsPolicyStatements(t, text)
	pcr0, pcr19 := confidential.PCR0, confidential.MeasuredPCRHex("aerolvm-kms/1 region=us-east-1 role=r key=k issuer=i")
	// The page's placeholders, filled in as an operator would.
	fill := func(st map[string]any) map[string]any {
		var raw strings.Builder
		enc := json.NewEncoder(&raw)
		enc.SetEscapeHTML(false) // keep the placeholders' < and >
		if err := enc.Encode(st); err != nil {
			t.Fatal(err)
		}
		s := regexp.MustCompile(`<PCR0 [^>]*>`).ReplaceAllString(raw.String(), pcr0)
		s = regexp.MustCompile(`<your PCR19[^>]*>`).ReplaceAllString(s, pcr19)
		var out map[string]any
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	denies := []string{"AerolVMNoKeyMaterialWithoutAttestation", "AerolVMNoKeyMaterialForAnotherImage", "AerolVMNoKeyMaterialUnlessSealed",
		"AerolVMNoKeyMaterialForAnotherRoleOrIssuer", "AerolVMNoKeyMaterialAfterTheHandoff"}
	policy := func(allow string) []map[string]any {
		var p []map[string]any
		for _, sid := range append([]string{allow}, denies...) {
			st, ok := statements[sid]
			if !ok {
				t.Fatalf("the page has no statement %s", sid)
			}
			p = append(p, fill(st))
		}
		return p
	}

	sealed := confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed))
	open := confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileOpen))
	// doc is the condition keys of a document that lists PCR0 to PCR last:
	// the release's PCR0, the profile's PCR17, the run's PCR19, and PCR20
	// at the hand-off's value. The others' values do not matter here.
	doc := func(last int, edit func(map[string]string)) map[string]string {
		keys := map[string]string{}
		for i := 0; i <= last; i++ {
			keys[fmt.Sprintf("kms:RecipientAttestation:PCR%d", i)] = strings.Repeat("00", 48)
		}
		keys["kms:RecipientAttestation:PCR0"], keys["kms:RecipientAttestation:PCR17"] = pcr0, sealed
		if last >= 19 {
			keys["kms:RecipientAttestation:PCR19"] = pcr19
		}
		if last >= 20 {
			keys["kms:RecipientAttestation:PCR20"] = confidential.HandoffAfterHex()
		}
		if edit != nil {
			edit(keys)
		}
		return keys
	}
	const role = "arn:aws:iam::111122223333:role/aerolvm-payments-confidential"
	disk := func(keys map[string]string) kmsCall {
		keys["aws:PrincipalTag/sandbox"] = "sb-1"
		keys["kms:EncryptionContext:sandbox"], keys["kms:EncryptionContext:purpose"] = "sb-1", "disk"
		return kmsCall{principal: role, action: "kms:GenerateDataKey", keys: keys}
	}
	env := func(keys map[string]string) kmsCall {
		keys["kms:KeyAgreementAlgorithm"] = "ECDH"
		return kmsCall{principal: role, action: "kms:DeriveSharedSecret", keys: keys}
	}
	const before, after = 19, 20 // the last PCR a document lists
	for _, c := range []struct {
		name string
		key  string
		call kmsCall
		want string
	}{
		{"DISK's document: PCR0-19, PCR20 still open", "AerolVMConfidentialDiskKey", disk(doc(before, nil)), "allow"},
		{"a document made after the hand-off: PCR0-20", "AerolVMConfidentialDiskKey", disk(doc(after, nil)), "deny AerolVMNoKeyMaterialAfterTheHandoff"},
		{"no document", "AerolVMConfidentialDiskKey", disk(map[string]string{}),
			"deny AerolVMNoKeyMaterialForAnotherImage,AerolVMNoKeyMaterialForAnotherRoleOrIssuer,AerolVMNoKeyMaterialUnlessSealed,AerolVMNoKeyMaterialWithoutAttestation"},
		{"the open profile", "AerolVMConfidentialDiskKey", disk(doc(before, func(k map[string]string) { k["kms:RecipientAttestation:PCR17"] = open })),
			"deny AerolVMNoKeyMaterialUnlessSealed"},
		{"a guest that did not measure PCR19", "AerolVMConfidentialDiskKey", disk(doc(18, nil)), "deny AerolVMNoKeyMaterialForAnotherRoleOrIssuer"},
		{"another sandbox's disk", "AerolVMConfidentialDiskKey", disk(doc(before, nil)).with("kms:EncryptionContext:sandbox", "sb-2"), "implicit deny"},
		{"the env key, DISK's document", "AerolVMConfidentialEnvKey", env(doc(before, nil)), "allow"},
		{"the env key, after the hand-off", "AerolVMConfidentialEnvKey", env(doc(after, nil)), "deny AerolVMNoKeyMaterialAfterTheHandoff"},
		{"the env key, another algorithm", "AerolVMConfidentialEnvKey", env(doc(before, nil)).with("kms:KeyAgreementAlgorithm", "OTHER"), "implicit deny"},
	} {
		if got := evalKeyPolicy(t, policy(c.key), c.call); got != c.want {
			t.Errorf("%s: %s", c.name, got+", want "+c.want)
		}
	}

	// The old design: the Allow pins PCR20 to the value after a BOOT
	// extend, and the Deny refuses any other value. A document never shows
	// an open PCR, so DISK's document has no PCR20: the Allow cannot match,
	// and the Deny's "not equal" matches a key that is not there. KMS
	// refuses the guest's own first call with an explicit deny, as it did
	// on the live run.
	pinned := confidential.MeasuredPCRHex("aerolvm-handoff/1 boot")
	old := func(allow string) []map[string]any {
		p := policy(allow)
		for _, st := range p {
			cond, _ := st["Condition"].(map[string]any)
			switch st["Sid"] {
			case allow:
				delete(cond, "Null")
				cond["StringEqualsIgnoreCase"].(map[string]any)["kms:RecipientAttestation:PCR20"] = pinned
			case "AerolVMNoKeyMaterialAfterTheHandoff":
				st["Condition"] = map[string]any{"StringNotEqualsIgnoreCase": map[string]any{"kms:RecipientAttestation:PCR20": pinned}}
			}
		}
		return p
	}
	for _, key := range []string{"AerolVMConfidentialDiskKey", "AerolVMConfidentialEnvKey"} {
		call := disk(doc(before, nil))
		if key == "AerolVMConfidentialEnvKey" {
			call = env(doc(before, nil))
		}
		if got := evalKeyPolicy(t, old(key), call); got != "deny AerolVMNoKeyMaterialAfterTheHandoff" {
			t.Errorf("the old design's %s on DISK's document: %s, want the explicit deny the live run saw", key, got)
		}
	}
}

// kmsCall is one KMS call as a key policy sees it: the caller, the
// action, and the condition keys it carries. A key that is not in keys is
// not there, as a PCR a document does not list.
type kmsCall struct {
	principal string
	action    string
	keys      map[string]string
}

func (c kmsCall) with(key, value string) kmsCall {
	c.keys[key] = value
	return c
}

// evalKeyPolicy decides c as IAM decides a call on one key policy:
// "deny <Sids>" when Deny statements match, else "allow" when an Allow
// matches, else "implicit deny". Only the operators the page uses are
// known; any other fails the test.
func evalKeyPolicy(t *testing.T, policy []map[string]any, c kmsCall) string {
	t.Helper()
	var denied []string
	allowed := false
	for _, st := range policy {
		if !principalMatches(st["Principal"], c.principal) || !actionMatches(t, st["Action"], c.action) {
			continue
		}
		cond, _ := st["Condition"].(map[string]any)
		if !conditionsHold(t, cond, c) {
			continue
		}
		if st["Effect"] == "Deny" {
			denied = append(denied, st["Sid"].(string))
		} else if st["Effect"] == "Allow" {
			allowed = true
		}
	}
	switch {
	case len(denied) > 0:
		slices.Sort(denied)
		return "deny " + strings.Join(denied, ",")
	case allowed:
		return "allow"
	}
	return "implicit deny"
}

func principalMatches(p any, principal string) bool {
	if p == "*" {
		return true
	}
	m, _ := p.(map[string]any)
	return slices.Contains(strs(m["AWS"]), principal)
}

func actionMatches(t *testing.T, a any, action string) bool {
	for _, pat := range strs(a) {
		ok, err := path.Match(pat, action)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			return true
		}
	}
	return false
}

// conditionsHold: every operator, and every key under it, must hold. A
// String operator on a key the call does not carry: Equals is false and
// NotEquals is true. Null "true" holds when the key is not there, "false"
// when it is.
func conditionsHold(t *testing.T, cond map[string]any, c kmsCall) bool {
	t.Helper()
	vars := regexp.MustCompile(`\$\{([^}]+)\}`)
	for op, keys := range cond {
		for key, want := range keys.(map[string]any) {
			got, there := c.keys[key]
			var match bool
			for _, w := range strs(want) {
				w = vars.ReplaceAllStringFunc(w, func(v string) string { return c.keys[v[2:len(v)-1]] })
				switch op {
				case "StringEquals", "StringNotEquals":
					match = match || (there && got == w)
				case "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase":
					match = match || (there && strings.EqualFold(got, w))
				case "Null":
					match = (w == "true") == !there
				default:
					t.Fatalf("the check does not know the operator %s", op)
				}
			}
			if strings.HasPrefix(op, "StringNot") {
				match = !match
			}
			if !match {
				return false
			}
		}
	}
	return true
}

func strs(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, s := range v {
			out = append(out, fmt.Sprint(s))
		}
		return out
	}
	return nil
}
