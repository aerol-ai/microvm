package backupwire

import (
	"strings"
	"testing"
	"time"
)

func TestPath(t *testing.T) {
	for id, want := range map[string]string{
		"server-0": "/v1/cluster/nodes/server-0/backup",
		"a/b c":    "/v1/cluster/nodes/a%2Fb%20c/backup",
	} {
		if got := Path(id); got != want {
			t.Errorf("Path(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestValidSHA256(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	for s, want := range map[string]bool{
		good:                    true,
		strings.ToUpper(good):   false, // the server sends lower case
		good[:63]:               false,
		good + "0":              false,
		good[:63] + "g":         false,
		"":                      false,
		strings.Repeat("é", 32): false,
	} {
		if got := ValidSHA256(s); got != want {
			t.Errorf("ValidSHA256(%q) = %v, want %v", s, got, want)
		}
	}
}

// TestS3Key pins the bucket layout agreed with Aerol's hosting side: the
// writer's IAM policy allows cells/<namespace>/ only, so any drift here
// makes every scheduled backup fail.
func TestS3Key(t *testing.T) {
	at := time.Date(2026, 12, 29, 17, 40, 54, 999, time.FixedZone("x", 5*3600))
	key, err := S3Key("aerolvm-cell-7", "aerolvm-server-0", at)
	if err != nil || key != "cells/aerolvm-cell-7/20261229T124054Z-aerolvm-server-0.tar.gz" {
		t.Fatalf("S3Key = %q, %v", key, err)
	}
	if p, err := S3CellPrefix("aerolvm-cell-7"); err != nil || p != "cells/aerolvm-cell-7/" || !strings.HasPrefix(key, p) {
		t.Fatalf("S3CellPrefix = %q, %v", p, err)
	}
	for _, ns := range []string{"", "-a", "a-", "A", "a/b", "a.b", "..", strings.Repeat("a", 64)} {
		if _, err := S3Key(ns, "server-0", at); err == nil {
			t.Errorf("namespace %q taken", ns)
		}
	}
	for _, id := range []string{"", ".hidden", "a/b", "a b", "../x", strings.Repeat("a", 254)} {
		if _, err := S3Key("cell", id, at); err == nil {
			t.Errorf("node %q taken", id)
		}
	}
	if _, err := S3Key("a", "Node_1.x-2", at); err != nil {
		t.Errorf("a plain node id: %v", err)
	}
}
