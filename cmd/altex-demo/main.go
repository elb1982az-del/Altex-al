// Command altex-demo runs the self-contained Altex-al demo lab, scans it,
// verifies every finding against its exact raw request/response capture and
// replay, renders a terminal dashboard and exports evidence.
//
// Standard library only. Binds 127.0.0.1 only. No Docker, PostgreSQL, LLM or
// API key required.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/elb1982az-del/Altex-al/demo"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("altex-demo", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		snapshot bool
		outDir   string
		width    int
		noColor  bool
		help     bool
	)
	fs.BoolVar(&snapshot, "snapshot", false, "print one machine-readable summary line and exit")
	fs.StringVar(&outDir, "out-dir", "", "output directory (default <cwd>/demo-out)")
	fs.IntVar(&width, "width", 100, "dashboard width in columns (60-120)")
	fs.BoolVar(&noColor, "no-color", false, "disable ANSI color")
	fs.BoolVar(&help, "help", false, "show help")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `altex-demo - Altex-al zero-setup local demo

Usage: altex-demo [flags]

Flags:
  --snapshot        print one machine-readable line (findings=... verified=... tried=... clean=... proofs=... evidence=... sarif=... elapsed_ms=...)
  --out-dir <dir>   output directory (default <cwd>/demo-out)
  --width <n>       dashboard width in columns (default 100, compact 60-72)
  --no-color        disable ANSI color (auto-off when stdout is not a TTY)
  --help            show this help

The demo starts an intentionally vulnerable lab on 127.0.0.1 (free port),
runs 12 real checks plus clean controls, captures raw request/response bytes,
hashes them with SHA-256 and replays each finding to verify the proof.
`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if help {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return 0
	}

	if outDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "altex-demo: getwd: %v\n", err)
			return 1
		}
		outDir = filepath.Join(cwd, demo.DefaultOutDirName)
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "altex-demo: out-dir: %v\n", err)
		return 1
	}

	lab, err := demo.NewLab()
	if err != nil {
		fmt.Fprintf(os.Stderr, "altex-demo: start lab: %v\n", err)
		return 1
	}
	defer lab.Close()

	res := demo.Scan(lab)
	// Stop the lab before rendering so the status line is truthful.
	lab.Close()
	res.StatusStopped = true

	ex, err := demo.WriteExports(absOut, res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "altex-demo: write exports: %v\n", err)
		return 1
	}

	if snapshot {
		fmt.Println(demo.SnapshotLine(res, ex))
		return 0
	}

	color := !noColor && demo.IsTTY(os.Stdout)
	demo.RenderDashboard(os.Stdout, res, ex, demo.DashboardOptions{Color: color, Width: width, Out: os.Stdout})
	fmt.Println()
	fmt.Println(demo.SummaryLine(res))
	return 0
}
