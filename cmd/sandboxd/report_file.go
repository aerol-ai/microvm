package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// --report-file is for a pod whose logs its reader cannot read: a restore
// drill's pod runs restore, state-summary and sealed-check with
// --report-file /dev/termination-log, and the drill reads the reports from
// the pod's status, so it needs no pods/log right. Kubernetes keeps at most
// 4096 bytes of a termination message, and so does the file.
const reportFileMax = 4096

// reportTruncated ends a report cut at reportFileMax, after its last whole
// line that fits. It is neither a key=value line nor a status line, so a
// reader that takes only whole reports refuses a cut one.
const reportTruncated = "!truncated\n"

// reportFile is one command's --report-file: a copy of its report, written
// when the command ends, whatever its exit status.
//
// The copy is a value of its own, not a field beside path: a restore's
// refusal line can name an archive entry, and a code scanner that sees it
// written into the struct that holds path reads path as coming from the
// archive too. path comes only from the command line.
type reportFile struct {
	path string
	body *reportBody
}

// reportBody is the copy of a report.
type reportBody struct{ buf bytes.Buffer }

// kept is the report's copy, made at its first use.
func (r *reportFile) kept() *reportBody {
	if r.body == nil {
		r.body = &reportBody{}
	}
	return r.body
}

// tee is the writer for the command's report: stdout, and the copy when
// --report-file is set.
func (r *reportFile) tee(stdout io.Writer) io.Writer {
	if r.path == "" {
		return stdout
	}
	return io.MultiWriter(stdout, r.kept())
}

// Write keeps the first bytes up to one past the cap: enough to cut the
// report and to know it was cut.
func (b *reportBody) Write(p []byte) (int, error) {
	if room := reportFileMax + 1 - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// line adds a status line that did not go to stdout (an error the command
// wrote to stderr) to the report.
func (r *reportFile) line(s string) {
	if r.path != "" {
		fmt.Fprintln(r.kept(), s)
	}
}

// finish writes the report file and returns code, or 1 when a run that
// succeeded cannot write it: the drill would read no report.
func (r *reportFile) finish(code int, name string, stderr io.Writer) int {
	if r.path == "" {
		return code
	}
	if err := os.WriteFile(r.path, capReport(r.kept().buf.Bytes()), 0o644); err != nil {
		fmt.Fprintf(stderr, "%s: --report-file: %v\n", name, err)
		if code == 0 {
			return 1
		}
	}
	return code
}

// capReport is b, or its whole lines that fit with reportTruncated after
// them in reportFileMax.
func capReport(b []byte) []byte {
	if len(b) <= reportFileMax {
		return b
	}
	cut := b[:reportFileMax-len(reportTruncated)]
	cut = cut[:bytes.LastIndexByte(cut, '\n')+1]
	return append(append([]byte{}, cut...), reportTruncated...)
}

// reportPathIn finds --report-file in args the flag set could not parse,
// so a usage error still writes its report. The flag package's own forms
// are taken: -report-file or --report-file, then =<path> or <path>.
func reportPathIn(args []string) string {
	path := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "report-file" {
			continue
		}
		switch {
		case hasValue:
			path = value
		case i+1 < len(args):
			i++
			path = args[i]
		}
	}
	return path
}
