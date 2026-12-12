package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "update completion golden files in testdata")

var completionShellsForTest = []struct {
	shell string
	file  string
	gen   func([]commandCompletion) string
}{
	{"bash", "completion.bash", bashCompletion},
	{"zsh", "completion.zsh", zshCompletion},
	{"fish", "completion.fish", fishCompletion},
	{"powershell", "completion.ps1", powershellCompletion},
}

// TestCompletionGolden pins the generated scripts. They are generated from
// completionCommands (which reads the real FlagSets), so a changed command
// or flag shows up here and the golden files are refreshed with:
//
//	go test ./cmd/wardmap/ -run TestCompletionGolden -update
func TestCompletionGolden(t *testing.T) {
	specs := completionCommands()
	var scanFlags []flagCompletion
	for _, spec := range specs {
		if spec.name == "scan" {
			scanFlags = spec.flags
		}
	}
	if len(scanFlags) == 0 {
		t.Fatal("scan command has no flags in completionCommands")
	}
	for _, tc := range completionShellsForTest {
		t.Run(tc.shell, func(t *testing.T) {
			got := tc.gen(specs)
			path := filepath.Join("testdata", tc.file)
			if *updateGolden {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden %s: %v (regenerate with: go test ./cmd/wardmap/ -run TestCompletionGolden -update)", path, err)
			}
			if got != string(want) {
				t.Errorf("completion script for %s differs from %s:\n%s\nregenerate with: go test ./cmd/wardmap/ -run TestCompletionGolden -update",
					tc.shell, path, firstDiff(string(want), got))
			}
			for _, spec := range specs {
				if !strings.Contains(got, spec.name) {
					t.Errorf("%s script does not mention command %q", tc.shell, spec.name)
				}
			}
			for _, f := range scanFlags {
				needle := f.form()
				if tc.shell == "fish" {
					if len(f.name) == 1 {
						needle = "-s " + f.name
					} else {
						needle = "-l " + f.name
					}
				}
				if !strings.Contains(got, needle) {
					t.Errorf("%s script does not mention scan flag %q (looking for %q)", tc.shell, f.name, needle)
				}
			}
			for _, shell := range completionShells {
				if !strings.Contains(got, shell) {
					t.Errorf("%s script does not mention shell %q", tc.shell, shell)
				}
			}
		})
	}
}

func TestCompletionCommand(t *testing.T) {
	specs := completionCommands()
	markers := map[string]string{
		"bash":       "_wardmap()",
		"zsh":        "_wardmap()",
		"fish":       "complete -c wardmap",
		"powershell": "Register-ArgumentCompleter",
	}
	generators := map[string]func([]commandCompletion) string{
		"bash":       bashCompletion,
		"zsh":        zshCompletion,
		"fish":       fishCompletion,
		"powershell": powershellCompletion,
	}
	for _, shell := range completionShells {
		code, out := wm(t, "completion", shell)
		if code != 0 {
			t.Errorf("completion %s: exit %d", shell, code)
		}
		if !strings.Contains(out, markers[shell]) {
			t.Errorf("completion %s: output does not look like a %s script", shell, shell)
		}
		if out != generators[shell](specs) {
			t.Errorf("completion %s: stdout does not match the generated script", shell)
		}
	}
	if code, out := wm(t, "completion", "--help"); code != 0 || !strings.Contains(out, "wardmap completion <bash|zsh|fish|powershell>") {
		t.Errorf("completion --help: exit %d, output:\n%s", code, out)
	}
	for _, args := range [][]string{
		{"completion"},
		{"completion", "bash", "extra"},
		{"completion", "tcsh"},
		{"completion", "--bogus"},
	} {
		if code, _ := wm(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, out := wm(t, "--help"); code != 0 || !strings.Contains(out, "wardmap completion <bash|zsh|fish|powershell>") {
		t.Errorf("top-level help should mention completion: exit %d, output:\n%s", code, out)
	}
}

func firstDiff(want, got string) string {
	wl := strings.Split(want, "\n")
	gl := strings.Split(got, "\n")
	for i := 0; i < len(wl) && i < len(gl); i++ {
		if wl[i] != gl[i] {
			return fmt.Sprintf("line %d:\n want: %s\n got:  %s", i+1, wl[i], gl[i])
		}
	}
	return fmt.Sprintf("line counts differ: want %d lines, got %d lines", len(wl), len(gl))
}
