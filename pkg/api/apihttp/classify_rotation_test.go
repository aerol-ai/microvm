package apihttp

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/service"
)

// A rotation refused on a gateway that has not checked the Secret's
// identity file is a 409 whose message names both versions, so the
// operator knows to wait a pass or use another gateway.
func TestClassifyRotationUnchecked(t *testing.T) {
	err := fmt.Errorf("%w (it uses version 1, and the Secret holds version 2)", service.ErrApprovalKeyIdentityUnchecked)
	c := Classify(err)
	if c.Status != http.StatusConflict || !strings.HasPrefix(c.Message, service.ErrApprovalKeyIdentityUnchecked.Error()) ||
		!strings.Contains(c.Message, "it uses version 1, and the Secret holds version 2") {
		t.Fatalf("classify = %+v", c)
	}
}
