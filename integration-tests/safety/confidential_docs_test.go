package safety

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// confidential-sandboxes.mdx holds the key policies customers copy. Each
// PCR20 pin in them must be the value the guest's documents show before
// the hand-off (pkg/confidential HandoffPinnedHex): in the disk key's and
// the env key's Allow, and in the Deny that refuses a document made after
// the hand-off. A pin that drifts from the code either locks every
// customer's sandboxes out of their keys or lets the sandbox's own
// documents through. The Deny statements must be the five the live run's
// key policy carries (TestKMSUp, spb_kms_aws.py), by name, actions and
// condition, and the page must say what each one refuses.
func TestConfidentialDocsKeyPolicy(t *testing.T) {
	text := readRepoFile(t, "docs", "src", "content", "docs", "confidential-sandboxes.mdx")
	pinned := confidential.HandoffPinnedHex()

	pins := regexp.MustCompile(`"kms:RecipientAttestation:PCR20":\s*"([^"]*)"`).FindAllStringSubmatch(text, -1)
	if len(pins) != 3 {
		t.Fatalf("the page pins PCR20 %d times, want 3 (the disk key's Allow, the hand-off's Deny, the env key's Allow)", len(pins))
	}
	for _, m := range pins {
		if m[1] != pinned {
			t.Errorf("the page pins PCR20 to %s, not the hand-off's %s", m[1], pinned)
		}
	}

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

	for _, sid := range []string{"AerolVMConfidentialDiskKey", "AerolVMConfidentialEnvKey"} {
		cond, _ := statements[sid]["Condition"].(map[string]any)
		eq, _ := cond["StringEqualsIgnoreCase"].(map[string]any)
		if statements[sid]["Effect"] != "Allow" || eq["kms:RecipientAttestation:PCR20"] != pinned {
			t.Errorf("%s: %v, want an Allow that pins PCR20 to %s", sid, statements[sid], pinned)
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
		{"AerolVMNoKeyMaterialAfterTheHandoff", map[string]any{"StringNotEqualsIgnoreCase": map[string]any{
			"kms:RecipientAttestation:PCR20": pinned}}},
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
