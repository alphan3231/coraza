// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestInspectFileRefusesUnusableArguments(t *testing.T) {
	dir := t.TempDir()
	notExecutable := filepath.Join(dir, "approve.sh")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\necho 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		arg  string
	}{
		{"empty", ""},
		{"lua script", "/tmp/waf/scripts/reject.lua"},
		{"lua script with upper-case extension", "scripts/Reject.LUA"},
		{"missing program", filepath.Join(dir, "missing.sh")},
		{"missing program name", "zz-coraza-no-such-program"},
		{"relative path found nowhere", "scripts/missing.sh"},
		{"directory", dir},
		{"file without execute permission", notExecutable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newInspectFile(plugintypes.OperatorOptions{Arguments: tc.arg, Path: []string{dir}})
			if err == nil {
				t.Errorf("argument %q: expected a load error", tc.arg)
			}
		})
	}
}

// A program that disappears after the rule was loaded does not match and is logged.
func TestInspectFileLogsProgramThatCannotStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell approver")
	}
	script := filepath.Join(t.TempDir(), "approve.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	op, err := newInspectFile(plugintypes.OperatorOptions{Arguments: script})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	waf := corazawaf.NewWAF()
	waf.Logger = debuglog.Default().WithOutput(&logs).WithLevel(debuglog.LevelError)
	if op.Evaluate(waf.NewTransaction(), "/x") {
		t.Error("a program that cannot start matched")
	}
	if !strings.Contains(logs.String(), "@inspectFile could not run the program") {
		t.Errorf("start failure was not logged, log: %q", logs.String())
	}
}

func TestInspectFileResolvesRelativePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell approver")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho 0\n"
	if err := os.WriteFile(filepath.Join(dir, "scripts", "approve.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	op, err := newInspectFile(plugintypes.OperatorOptions{
		Arguments: "scripts/approve.sh",
		Path:      []string{dir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !op.Evaluate(nil, "/x") {
		t.Error("the script in the config directory was not run")
	}
}
