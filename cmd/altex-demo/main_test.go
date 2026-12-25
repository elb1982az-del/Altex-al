package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotCLI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "altex-demo")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	outDir := filepath.Join(t.TempDir(), "out")
	cmd := exec.Command(bin, "--snapshot", "--out-dir", outDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("snapshot run: %v\n%s", err, out)
	}
	line := strings.TrimSpace(string(out))
	if strings.Count(line, "\n") != 0 {
		t.Errorf("snapshot is not one line: %q", line)
	}
	if strings.Contains(line, "\x1b") {
		t.Errorf("snapshot contains ANSI")
	}
	for _, want := range []string{"findings=12", "verified=12", "proofs=12", "tried=16", "clean=4", "evidence=" + filepath.Join(outDir, "evidence.json"), "sarif=" + filepath.Join(outDir, "altex-al.sarif")} {
		if !strings.Contains(line, want) {
			t.Errorf("snapshot missing %q: %s", want, line)
		}
	}
	for _, f := range []string{"evidence.json", "altex-al.sarif", "report.html"} {
		if st, err := os.Stat(filepath.Join(outDir, f)); err != nil || st.Size() == 0 {
			t.Errorf("missing export %s: %v", f, err)
		}
	}
}
