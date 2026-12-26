package edgedns

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ReadReportFile, as a gateway reads the operator's file: none yet is no
// report and no error; a file it cannot use is refused with the
// gateway's code, and keeps what it read so the operator can tell which
// file was refused; a good one is the report, with its bytes.
func TestReadReportFile(t *testing.T) {
	good, err := json.Marshal(goodReport())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		// body is the file; "-" is no file.
		body    string
		ok      bool
		code    string
		raw     bool
		wantErr string
	}{
		{name: "no file", body: "-"},
		{name: "empty", body: ""},
		{name: "only space", body: " \n\t\n"},
		{name: "a report", body: string(good) + "\n", ok: true, raw: true},
		{name: "a report with a field this build does not know", body: strings.Replace(string(good), `{`, `{"later":1,`, 1), ok: true, raw: true},
		{name: "not JSON", body: "{", code: GatewayCodeNotAReport, raw: true, wantErr: "edge report file"},
		{name: "two reports", body: string(good) + string(good), code: GatewayCodeNotAReport, raw: true, wantErr: "more than one JSON value"},
		{name: "no domain", body: `{"addresses":["34.120.7.10"]}`, code: GatewayCodeNotAReport, raw: true, wantErr: "no domain"},
		{name: "a blank domain", body: `{"domain":"  "}`, code: GatewayCodeNotAReport, raw: true, wantErr: "no domain"},
		{name: "not an object", body: `["sandboxes.bank.example.com"]`, code: GatewayCodeNotAReport, raw: true, wantErr: "edge report file"},
		{name: "too large", body: `{"domain":"` + strings.Repeat("a", MaxReportFileBytes) + `"}`, code: GatewayCodeTooLarge, raw: true, wantErr: "over 16384 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.json")
			if tc.body != "-" {
				if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rep, raw, ok, code, err := ReadReportFile(path)
			if ok != tc.ok || code != tc.code || (len(raw) > 0) != tc.raw {
				t.Fatalf("ok %v code %q raw %d bytes, want %v %q %v (err %v)", ok, code, len(raw), tc.ok, tc.code, tc.raw, err)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !errors.Is(err, ErrReportFile) || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.code == GatewayCodeTooLarge && len(raw) != MaxReportFileBytes+1 {
				t.Fatalf("read %d bytes of a file too large, want %d", len(raw), MaxReportFileBytes+1)
			}
			if ok && (rep.Domain != goodReport().Domain || len(rep.Addresses) != 2 || ReportDigest(raw) != ReportDigest([]byte(tc.body))) {
				t.Fatalf("report %+v, raw %q", rep, raw)
			}
		})
	}

	// A path the gateway cannot open as a file.
	dir := t.TempDir()
	if _, _, ok, code, err := ReadReportFile(dir); ok || code != GatewayCodeNotAReport || !errors.Is(err, ErrReportFile) {
		t.Fatalf("a directory: ok %v code %q err %v", ok, code, err)
	}
	unreadable := filepath.Join(dir, "report.json")
	if err := os.WriteFile(unreadable, good, 0o000); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, _, ok, code, err := ReadReportFile(unreadable); ok || code != GatewayCodeNotAReport || !errors.Is(err, ErrReportFile) {
			t.Fatalf("an unreadable file: ok %v code %q err %v", ok, code, err)
		}
	}
}

// ReportDigest is short, stable, and tells two files apart.
func TestReportDigest(t *testing.T) {
	a, b := ReportDigest([]byte(`{"domain":"a.example.com"}`)), ReportDigest([]byte(`{"domain":"b.example.com"}`))
	if len(a) != 16 || a == b || a != ReportDigest([]byte(`{"domain":"a.example.com"}`)) {
		t.Fatalf("digests %q %q", a, b)
	}
	if strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("digest %q is not hex", a)
	}
}
