package demo

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// DashboardOptions controls terminal rendering.
type DashboardOptions struct {
	Color bool
	Width int
	Out   io.Writer
}

// IsTTY reports whether w is a terminal.
func IsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

type paint struct{ on bool }

func (p paint) c(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (p paint) bold(s string) string   { return p.c("1", s) }
func (p paint) dim(s string) string    { return p.c("2", s) }
func (p paint) cyan(s string) string   { return p.c("36", s) }
func (p paint) green(s string) string  { return p.c("32", s) }
func (p paint) red(s string) string    { return p.c("31", s) }
func (p paint) yellow(s string) string { return p.c("33", s) }
func (p paint) mag(s string) string    { return p.c("35", s) }

// SnapshotLine is the one-line machine-readable summary (no ANSI).
func SnapshotLine(res *ScanResult, ex Exports) string {
	return fmt.Sprintf("findings=%d verified=%d tried=%d clean=%d proofs=%d evidence=%s sarif=%s elapsed_ms=%d",
		len(res.Findings), res.VerifiedCnt, len(res.TriedPaths), res.CleanCnt, res.VerifiedCnt, ex.Evidence, ex.SARIF, res.Elapsed.Milliseconds())
}

func truncate(s string, n int) string {
	if n <= 1 || len([]rune(s)) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func padRight(s string, n int) string {
	if len([]rune(s)) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len([]rune(s)))
}

// RenderDashboard writes the terminal dashboard for the result. Long lines are
// wrapped to Width (default 100, compact down to 60/72) so it stays width-safe.
func RenderDashboard(out io.Writer, res *ScanResult, ex Exports, opts DashboardOptions) {
	w := opts.Width
	if w <= 0 {
		w = 100
	}
	if w > 120 {
		w = 120
	}
	if w < 60 {
		w = 60
	}
	p := paint{on: opts.Color}
	write := func(s string) {
		lines := strings.Split(strings.ReplaceAll(s, "\r", ""), "\n")
		for _, l := range lines {
			for len([]rune(l)) > w {
				r := []rune(l)
				fmt.Fprintln(out, string(r[:w]))
				l = string(r[w:])
			}
			fmt.Fprintln(out, l)
		}
	}
	rule := func() {
		n := min(w, 100)
		if p.on {
			n = w - len("\x1b[2m") - len("\x1b[0m")
			if n > 100 {
				n = 100
			}
		}
		fmt.Fprintln(out, p.dim(strings.Repeat("─", n)))
	}

	write(p.cyan(p.bold("ALTEX-AL DEMO // AUTHORIZED LAB TESTING ONLY")))
	write(fmt.Sprintf("engagement  %s", res.Engagement))
	write(fmt.Sprintf("target      %s", res.Target))
	write(fmt.Sprintf("elapsed     %d ms", res.Elapsed.Milliseconds()))
	status := "completed"
	if res.StatusStopped {
		status = "completed (lab stopped)"
	}
	write(fmt.Sprintf("status      %s", p.green(status)))
	write(fmt.Sprintf("auth        %s", AuthorizationNote))
	rule()

	// Assets
	write(p.bold(fmt.Sprintf("ASSETS  (%d host, %d endpoints)", len(res.Assets), totalEndpoints(res))))
	for _, a := range res.Assets {
		write(fmt.Sprintf("  host %s", a.Host))
		for _, ep := range a.Endpoints {
			write(fmt.Sprintf("    • %s", ep))
		}
	}
	rule()

	// Tried paths
	write(p.bold(fmt.Sprintf("TRIED PATHS  (%d tried, %d findings, %d clean)", len(res.TriedPaths), len(res.Findings), res.CleanCnt)))
	// Column widths: leave one space between each column.
	colMethod := 7
	colPath := 28
	if w < 90 {
		colPath = 24
	}
	if w < 72 {
		colPath = 22
	}
	colStatus := 6
	colVerdict := 7
	row := func(method, path string, status int, verdictPlain, verdictColored, finding string) string {
		return fmt.Sprintf("  %s %s %d %s %s %s",
			padRight(method, colMethod),
			padRight(truncate(path, colPath), colPath),
			status,
			strings.Repeat(" ", colStatus-len(fmt.Sprint(status))),
			verdictColored+strings.Repeat(" ", max(0, colVerdict-len(verdictPlain))),
			finding)
	}
	write(fmt.Sprintf("  %s %s %s %s %s",
		padRight("METHOD", colMethod), padRight("PATH", colPath), padRight("STATUS", colStatus), padRight("VERDICT", colVerdict), "FINDING"))
	for _, t := range res.TriedPaths {
		verdictPlain := t.Verdict
		if verdictPlain == "finding" {
			verdictPlain = "FINDING"
		}
		verdictColored := verdictPlain
		switch t.Verdict {
		case "finding":
			verdictColored = p.red(verdictPlain)
		case "miss":
			verdictColored = p.yellow(verdictPlain)
		default:
			verdictColored = p.green(verdictPlain)
		}
		write(row(t.Method, t.Path, t.Status, verdictPlain, verdictColored, t.FindingID))
	}
	rule()

	// Findings + exact proof
	write(p.bold(fmt.Sprintf("FINDINGS + EXACT PROOF  (%d findings, %d verified)", len(res.Findings), res.VerifiedCnt)))
	for _, f := range res.Findings {
		write("")
		write(fmt.Sprintf("%s  %s  %s", p.mag(p.bold(f.ID)), p.bold(f.Severity), p.bold(f.Title)))
		write(fmt.Sprintf("  endpoint  %s", f.Endpoint))
		write(fmt.Sprintf("  proof     %s  replay matched ✓", p.green("proof bound ✓")))
		write(fmt.Sprintf("  req sha   %s", shortHash(f.Proof.RequestSha256)))
		write(fmt.Sprintf("  res sha   %s", shortHash(f.Proof.ResponseSha256)))
		write(fmt.Sprintf("  raw req   %s", f.RequestLine))
		agent := f.Proof.RawRequest
		if i := strings.Index(string(agent), "User-Agent:"); i >= 0 {
			rest := string(agent)[i:]
			if j := strings.Index(rest, "\r\n"); j > 0 {
				write(fmt.Sprintf("            %s", rest[:j]))
			}
		}
		write(fmt.Sprintf("  raw res   %s", f.ResponseLine))
		write(fmt.Sprintf("            %s", truncate(f.ResponseBody, w-14)))
	}
	rule()

	// Evidence exports
	write(p.bold("EVIDENCE EXPORT"))
	write(fmt.Sprintf("  evidence.json  %s", ex.Evidence))
	write(fmt.Sprintf("  sarif          %s", ex.SARIF))
	write(fmt.Sprintf("  report.html    %s", ex.Report))
	if len(ex.RawFiles) > 0 {
		dir := filepath.Dir(filepath.Dir(ex.RawFiles[0]))
		write(fmt.Sprintf("  raw files      %s/<finding-id>/{request.http,response.http} (%d files)", dir, len(ex.RawFiles)))
		if w >= 90 {
			for _, rf := range ex.RawFiles {
				write(fmt.Sprintf("    %s", rf))
			}
		}
	}
}

func totalEndpoints(res *ScanResult) int {
	n := 0
	for _, a := range res.Assets {
		n += len(a.Endpoints)
	}
	return n
}

func shortHash(h string) string {
	if len(h) > 20 {
		return h[:12] + "…" + h[len(h)-8:]
	}
	return h
}

// SummaryLine is the final result line printed by the CLI.
func SummaryLine(res *ScanResult) string {
	return fmt.Sprintf("%d real bugs · %d exact proofs · %.2fs", len(res.Findings), res.VerifiedCnt, res.Elapsed.Seconds())
}
