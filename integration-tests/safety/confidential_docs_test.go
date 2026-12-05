package safety

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// confidential-sandboxes.mdx holds the key policies customers copy. The
// hand-off is checked by presence: an NSM attestation document lists only
// the PCRs that are locked, and the guest locks PCR20 only at the hand-off.
// So the disk key's and the env key's Allow ask that PCR20 is missing
// (Null "true"), and the Deny that refuses a document made after the
// hand-off matches when it is there (Null "false"). A value pin for PCR20
// never matches a document the guest makes before the hand-off, and so
// locks every customer's sandboxes out of their keys. The two Allow
// statements are checked whole, every PCR, action and condition. The Deny
// statements must be the five the live run's key policy carries
// (TestKMSUp, spb_kms_aws.py), by name, actions and condition, and the
// page must say what each one refuses.
func TestConfidentialDocsKeyPolicy(t *testing.T) {
	text := readRepoFile(t, "docs", "src", "content", "docs", "confidential-sandboxes.mdx")

	// No statement may pin a PCR20 value: the guest's documents never show
	// one while KMS should answer. PCR20 appears only under Null, three
	// times: the disk key's Allow, the hand-off's Deny, the env key's Allow.
	pcr20 := regexp.MustCompile(`"kms:RecipientAttestation:PCR20":\s*"([^"]*)"`).FindAllStringSubmatch(text, -1)
	var got []string
	for _, m := range pcr20 {
		got = append(got, m[1])
	}
	if !slices.Equal(got, []string{"true", "false", "true"}) {
		t.Errorf("the page's PCR20 conditions are %q, want only Null: \"true\", \"false\", \"true\"", got)
	}
	// Operators read why: the key answers only before the hand-off.
	const operator = "The key answers only before the hand-off; after it, every attestation shows PCR20 and KMS refuses"
	if !strings.Contains(text, operator) {
		t.Errorf("the page does not say %q", operator)
	}

	statements, denies := docsPolicyStatements(t, text)

	// The two Allow statements, whole: the role, the actions and every
	// condition. Each pins the release's PCR0, the sealed profile's PCR17
	// and the customer's PCR19, and asks for no PCR20. Without PCR17 a
	// guest of the open profile gets the key; without PCR19 a guest of any
	// role or issuer; without the PCR20 check the sandbox's own code; a
	// wider action lets the guest do more with the key than it needs. The disk key's also binds the data key to the sandbox and its
	// purpose; the env key's allows only ECDH.
	role := map[string]any{"AWS": "arn:aws:iam::111122223333:role/aerolvm-payments-confidential"}
	sealedPCR17 := confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed))
	attested := func(pcr19 string) map[string]any {
		return map[string]any{
			"kms:RecipientAttestation:PCR0":  "<PCR0 from nitro-guest_x86_64.pcrs.json>",
			"kms:RecipientAttestation:PCR17": sealedPCR17,
			"kms:RecipientAttestation:PCR19": pcr19,
		}
	}
	beforeHandoff := map[string]any{"kms:RecipientAttestation:PCR20": "true"}
	allows := []struct {
		sid    string
		action any
		cond   map[string]any
	}{
		{"AerolVMConfidentialDiskKey", []any{"kms:GenerateDataKey", "kms:Decrypt"}, map[string]any{
			"StringEqualsIgnoreCase": attested("<your PCR19, see below>"),
			"Null":                   beforeHandoff,
			"StringEquals": map[string]any{
				"kms:EncryptionContext:sandbox": "${aws:PrincipalTag/sandbox}",
				"kms:EncryptionContext:purpose": "disk",
			},
		}},
		{"AerolVMConfidentialEnvKey", "kms:DeriveSharedSecret", map[string]any{
			"StringEqualsIgnoreCase": attested("<your PCR19, the disk key's>"),
			"Null":                   beforeHandoff,
			"StringEquals":           map[string]any{"kms:KeyAgreementAlgorithm": "ECDH"},
		}},
	}
	for _, a := range allows {
		st := statements[a.sid]
		want := map[string]any{"Sid": a.sid, "Effect": "Allow", "Principal": role, "Action": a.action, "Resource": "*", "Condition": a.cond}
		if !reflect.DeepEqual(st, want) {
			t.Errorf("%s = %v\nwant %v", a.sid, st, want)
		}
	}

	// The run's five, with AerolVM before each name; the profile's is the
	// sealed one, the only profile a KMS key is for.
	keyMaterial := []any{"kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"}
	want := []struct {
		sid  string
		cond map[string]any
	}{
		{"AerolVMNoKeyMaterialWithoutAttestation", map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR0": "true"}}},
		{"AerolVMNoKeyMaterialForAnotherImage", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{
			"kms:RecipientAttestation:PCR0": "<PCR0 from nitro-guest_x86_64.pcrs.json>"}}},
		{"AerolVMNoKeyMaterialUnlessSealed", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{
			"kms:RecipientAttestation:PCR17": confidential.MeasuredPCRHex(fmt.Sprintf(confidential.ProfileMeasure, confidential.ProfileSealed))}}},
		{"AerolVMNoKeyMaterialForAnotherRoleOrIssuer", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{
			"kms:RecipientAttestation:PCR19": "<your PCR19, see below>"}}},
		{"AerolVMNoKeyMaterialAfterTheHandoff", map[string]any{"Null": map[string]any{"kms:RecipientAttestation:PCR20": "false"}}},
	}
	var wantSids []string
	for _, w := range want {
		wantSids = append(wantSids, w.sid)
		st := statements[w.sid]
		if st["Principal"] != "*" || st["Resource"] != "*" || !reflect.DeepEqual(st["Action"], keyMaterial) || !reflect.DeepEqual(st["Condition"], w.cond) {
			t.Errorf("%s = %v\nwant a Deny to every principal of %v when %v", w.sid, st, keyMaterial, w.cond)
		}
		// The page says, by name, what each one refuses.
		if !strings.Contains(text, "- **`"+w.sid+"`: ") {
			t.Errorf("the page does not say what %s refuses", w.sid)
		}
	}
	if !reflect.DeepEqual(denies, wantSids) {
		t.Errorf("the page's Deny statements are %v, want %v", denies, wantSids)
	}
}

// docsPolicyStatements are the key policy statements in the page's json
// blocks, by Sid, and the Sids of the Deny statements in page order.
func docsPolicyStatements(t *testing.T, text string) (map[string]map[string]any, []string) {
	t.Helper()
	statements := map[string]map[string]any{}
	var denies []string
	for _, block := range regexp.MustCompile("(?s)```json\n(.*?)\n```").FindAllStringSubmatch(text, -1) {
		var v any
		if err := json.Unmarshal([]byte(block[1]), &v); err != nil {
			t.Fatalf("a json block of the page is not JSON: %v\n%s", err, block[1])
		}
		list, ok := v.([]any)
		if !ok {
			list = []any{v}
		}
		for _, s := range list {
			st, _ := s.(map[string]any)
			sid, _ := st["Sid"].(string)
			if sid == "" {
				continue
			}
			statements[sid] = st
			if st["Effect"] == "Deny" {
				denies = append(denies, sid)
			}
		}
	}
	return statements, denies
}
