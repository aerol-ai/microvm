package models

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestFirecrackerCommandJSON(t *testing.T) {
	atLimit := []string{strings.Repeat("x", MaxFirecrackerCommandJSONBytes-4)} // ["…"] adds 4 bytes
	overLimit := []string{strings.Repeat("x", MaxFirecrackerCommandJSONBytes-3)}
	tests := []struct {
		name    string
		argv    []string
		wantErr error
		wantMsg string
	}{
		{name: "no command", argv: nil},
		{name: "empty list", argv: []string{}},
		{name: "plain", argv: []string{"python3", "-m", "http.server", "8080"}},
		{name: "shell bytes and an empty argument", argv: []string{"sh", "-c", "a < b && c > d; echo \"$X\"\n", ""}},
		{name: "at the limit", argv: atLimit},
		{name: "over the limit", argv: overLimit, wantMsg: "at most 768"},
		{name: "no program", argv: []string{"", "x"}, wantErr: ErrContainerCommandNoProgram},
		{name: "a NUL byte", argv: []string{"sh", "a\x00b"}, wantErr: ErrContainerCommandNUL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := FirecrackerCommandJSON(tt.argv)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			case tt.wantMsg != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantMsg) {
					t.Fatalf("err = %v, want %q", err, tt.wantMsg)
				}
				// The error names the size, never an argument.
				if strings.Contains(err.Error(), "xxxx") {
					t.Fatalf("err names the command: %v", err)
				}
				return
			case err != nil:
				t.Fatalf("FirecrackerCommandJSON: %v", err)
			}
			if len(tt.argv) == 0 {
				if raw != nil {
					t.Fatalf("no command gave %q, want nil", raw)
				}
				return
			}
			if strings.Contains(string(raw), `\u00`) || strings.HasSuffix(string(raw), "\n") {
				t.Fatalf("JSON %q is HTML-escaped or ends in a newline", raw)
			}
			var back []string
			if err := json.Unmarshal(raw, &back); err != nil || !slices.Equal(back, tt.argv) {
				t.Fatalf("round trip = %q, %v; want %q", back, err, tt.argv)
			}
		})
	}
}

func TestValidateFirecrackerCommand(t *testing.T) {
	tooLong := []string{"sh", "-c", strings.Repeat("echo hi; ", 100)}
	tests := []struct {
		name     string
		runtime  string
		template string
		argv     []string
		wantErr  bool
	}{
		{name: "KVM Firecracker, too long", runtime: RuntimeFirecracker, argv: tooLong, wantErr: true},
		{name: "KVM Firecracker, no program", runtime: RuntimeFirecracker, argv: []string{""}, wantErr: true},
		{name: "KVM Firecracker, fine", runtime: RuntimeFirecracker, argv: []string{"sleep", "60"}},
		{name: "KVM Firecracker, no command", runtime: RuntimeFirecracker},
		{name: "a template and no runtime is KVM Firecracker", template: "py311", argv: tooLong, wantErr: true},
		{name: "a blank template is no template", template: "  ", argv: tooLong},
		{name: "no runtime is the node's default, checked there", argv: tooLong},
		{name: "Docker takes any command", runtime: RuntimeDocker, argv: tooLong},
		{name: "the Nitro backend is not KVM", runtime: RuntimeFirecrackerNitro, argv: tooLong},
		{name: "Nitro with a template is refused elsewhere", runtime: RuntimeFirecrackerNitro, template: "py311", argv: tooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateFirecrackerCommand(tt.runtime, tt.template, tt.argv)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateFirecrackerCommand(%q, %q) = %v, wantErr %v", tt.runtime, tt.template, err, tt.wantErr)
			}
		})
	}
}

// TestRefuseNitroDirectCommand: a firecracker-nitro create without the
// confidential field runs only in direct mode, whose guest starts no
// command, so a command on it is a 400 with a code that names both fixes.
// Every other create is left to its own rules.
func TestRefuseNitroDirectCommand(t *testing.T) {
	cmd := []string{"python", "app.py"}
	for _, tt := range []struct {
		name    string
		req     *CreateSandboxRequest
		refused bool
	}{
		{name: "plain Nitro with a command", req: &CreateSandboxRequest{Runtime: RuntimeFirecrackerNitro, ContainerCommand: cmd}, refused: true},
		{name: "plain Nitro, the runtime with spaces", req: &CreateSandboxRequest{Runtime: " firecracker-nitro ", ContainerCommand: cmd}, refused: true},
		{name: "plain Nitro, no command", req: &CreateSandboxRequest{Runtime: RuntimeFirecrackerNitro}},
		{name: "plain Nitro, an empty command", req: &CreateSandboxRequest{Runtime: RuntimeFirecrackerNitro, ContainerCommand: []string{}}},
		{name: "confidential Nitro runs it", req: &CreateSandboxRequest{Runtime: RuntimeFirecrackerNitro, ContainerCommand: cmd, Confidential: &ConfidentialRequest{}}},
		{name: "confidential, runtime not settled yet", req: &CreateSandboxRequest{ContainerCommand: cmd, Confidential: &ConfidentialRequest{Profile: "sealed"}}},
		{name: "KVM Firecracker runs it", req: &CreateSandboxRequest{Runtime: RuntimeFirecracker, ContainerCommand: cmd}},
		{name: "Docker runs it", req: &CreateSandboxRequest{Runtime: RuntimeDocker, ContainerCommand: cmd}},
		{name: "the node's default is never Nitro", req: &CreateSandboxRequest{ContainerCommand: cmd}},
		{name: "no request", req: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := RefuseNitroDirectCommand(tt.req)
			if !tt.refused {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrContainerCommandUnsupported) {
				t.Fatalf("err = %v, want ErrContainerCommandUnsupported", err)
			}
			for _, want := range []string{ErrorCodeContainerCommandUnsupported + ": ", "Use a confidential create", `"firecracker" (KVM)`} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("message %q does not name %q", err, want)
				}
			}
			if errors.Is(err, ErrInvalidConfidential) || errors.Is(err, ErrPlacementUnsatisfiable) {
				t.Fatalf("the command refusal reads as another one: %v", err)
			}
		})
	}
}
