package demo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startLab(t *testing.T) *Lab {
	t.Helper()
	lab, err := NewLab()
	if err != nil {
		t.Fatalf("NewLab: %v", err)
	}
	t.Cleanup(func() { lab.Close() })
	return lab
}

func TestLabAllBugsAndControls(t *testing.T) {
	lab := startLab(t)
	if !strings.HasPrefix(lab.URL(), "http://127.0.0.1:") {
		t.Fatalf("lab not on loopback: %s", lab.URL())
	}
	host := lab.Addr
	get := func(method, target string, hdr [][2]string) (int, map[string][]string, string) {
		t.Helper()
		_, raw, st, h, b, err := capture(host, wireRequest{Method: method, Target: target, Host: host, Headers: hdr})
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		if len(raw) == 0 {
			t.Fatalf("%s %s: empty raw response", method, target)
		}
		return st, h, string(b)
	}

	// 1 SQLi
	if st, _, b := get("GET", "/search?q=1'", defaultHeaders()); st != 500 || !strings.Contains(b, "SQL syntax error") {
		t.Errorf("sqli: status=%d body=%q", st, b)
	}
	if st, _, b := get("GET", "/search?q=hello", defaultHeaders()); st != 200 || strings.Contains(b, "syntax error") {
		t.Errorf("search benign: status=%d body=%q", st, b)
	}
	// 2 XSS
	if _, _, b := get("GET", "/greet?name=%3Cscript%3Ealert(1)%3C/script%3E", defaultHeaders()); !strings.Contains(b, "<script>alert(1)</script>") {
		t.Errorf("xss not reflected: %q", b)
	}
	// 3 command injection safe echo
	if _, _, b := get("GET", "/ping?host=127.0.0.1%3Bid%3Becho+INJECTED-ECHO-PROOF", defaultHeaders()); !strings.Contains(b, "INJECTED-ECHO-PROOF") {
		t.Errorf("cmd injection proof missing: %q", b)
	}
	// 4 path traversal
	if st, _, b := get("GET", "/files?file=../secret.txt", defaultHeaders()); st != 200 || !strings.Contains(b, "ALTB_LAB_FIXTURE_SECRET") {
		t.Errorf("traversal: status=%d body=%q", st, b)
	}
	if st, _, _ := get("GET", "/files?file=missing.txt", defaultHeaders()); st != 404 {
		t.Errorf("files missing: status=%d", st)
	}
	// 5 open redirect
	if st, h, _ := get("GET", "/redirect?next=https%3A%2F%2Fevil.example%2F", defaultHeaders()); st != 302 || hdrVal(h, "Location") != "https://evil.example/" {
		t.Errorf("redirect: status=%d loc=%q", st, hdrVal(h, "Location"))
	}
	if st, h, _ := get("GET", "/redirect?next=%2Fhealth", defaultHeaders()); st != 200 || hdrVal(h, "Location") != "" {
		t.Errorf("relative redirect: status=%d loc=%q", st, hdrVal(h, "Location"))
	}
	// 6 .env
	if st, _, b := get("GET", "/.env", defaultHeaders()); st != 200 || !strings.Contains(b, fakeAPIKey) {
		t.Errorf("env: status=%d body=%q", st, b)
	}
	// 7 CSP missing
	if _, h, _ := get("GET", "/greet?name=world", defaultHeaders()); hasHdr(h, "Content-Security-Policy") {
		t.Errorf("unexpected CSP header")
	}
	// 8 X-Content-Type-Options missing
	if _, h, _ := get("GET", "/static/app.js", defaultHeaders()); hasHdr(h, "X-Content-Type-Options") {
		t.Errorf("unexpected XCTO header")
	}
	// 9 CORS
	_, h, _ := get("GET", "/api/status", append(defaultHeaders(), [2]string{"Origin", "https://evil.example"}))
	if hdrVal(h, "Access-Control-Allow-Origin") != "https://evil.example" || hdrVal(h, "Access-Control-Allow-Credentials") != "true" {
		t.Errorf("cors headers missing: %v", h)
	}
	if _, h, _ := get("GET", "/api/status", defaultHeaders()); hdrVal(h, "Access-Control-Allow-Origin") != "" {
		t.Errorf("cors leaked without Origin")
	}
	// 10 cookie
	if _, h, _ := get("GET", "/login", defaultHeaders()); !strings.Contains(strings.ToLower(hdrVal(h, "Set-Cookie")), "session=") || strings.Contains(strings.ToLower(hdrVal(h, "Set-Cookie")), "httponly") {
		t.Errorf("cookie: %q", hdrVal(h, "Set-Cookie"))
	}
	// 11 TRACE
	if st, _, b := get("TRACE", "/", defaultHeaders()); st != 200 || !strings.Contains(b, "TRACE-EVIL-OK") {
		t.Errorf("trace: status=%d body=%q", st, b)
	}
	// 12 admin IDOR
	if st, _, b := get("GET", "/api/admin", defaultHeaders()); st != 200 || !strings.Contains(b, `"admin":true`) {
		t.Errorf("idor: status=%d body=%q", st, b)
	}
	// clean controls
	if st, _, b := get("GET", "/health", defaultHeaders()); st != 200 || strings.TrimSpace(b) != "ok" {
		t.Errorf("health: %d %q", st, b)
	}
	if st, _, b := get("GET", "/robots.txt", defaultHeaders()); (st != 200 && st != 404) || strings.Contains(b, "SECRET") {
		t.Errorf("robots: %d %q", st, b)
	}
	if st, _, b := get("GET", "/api/status", defaultHeaders()); st != 200 || strings.TrimSpace(b) != `{"status":"ok"}` {
		t.Errorf("status: %d %q", st, b)
	}
	if st, _, b := get("GET", "/static/app.js", defaultHeaders()); st != 200 || !strings.Contains(b, "DOMContentLoaded") {
		t.Errorf("app.js: %d %q", st, b)
	}
}

func TestScannerFinds12VerifiedProofsAndCleanControls(t *testing.T) {
	lab := startLab(t)
	start := time.Now()
	res := Scan(lab)
	elapsed := time.Since(start)
	if elapsed > 120*time.Second {
		t.Fatalf("scan took %s, want <120s", elapsed)
	}
	if len(res.Findings) != 12 {
		t.Fatalf("findings = %d, want 12", len(res.Findings))
	}
	if res.VerifiedCnt != 12 {
		t.Fatalf("verified = %d, want 12", res.VerifiedCnt)
	}
	ids := map[string]bool{}
	for _, f := range res.Findings {
		if !f.Verified {
			t.Errorf("%s not verified: %s", f.ID, f.VerifyError)
		}
		if err := f.Proof.Verify(); err != nil {
			t.Errorf("%s proof verify: %v", f.ID, err)
		}
		if !f.Proof.Replay.Matched {
			t.Errorf("%s replay not matched", f.ID)
		}
		if f.Proof.RequestSha256 != Sha256Hex(NormalizeRaw(f.Proof.RawRequest)) {
			t.Errorf("%s request hash mismatch", f.ID)
		}
		if f.Proof.ResponseSha256 != Sha256Hex(NormalizeRaw(f.Proof.RawResponse)) {
			t.Errorf("%s response hash mismatch", f.ID)
		}
		if ids[f.ID] {
			t.Errorf("duplicate finding id %s", f.ID)
		}
		ids[f.ID] = true
	}
	// tried paths: 12 finding + 4 clean controls = 16
	if len(res.TriedPaths) != 16 {
		t.Fatalf("tried paths = %d, want 16", len(res.TriedPaths))
	}
	cleanPaths := map[string]bool{"/health": false, "/robots.txt": false, "/api/status": false, "/static/app.js": false}
	cleanCount := 0
	for _, tp := range res.TriedPaths {
		if tp.Verdict == "clean" {
			cleanCount++
			if _, ok := cleanPaths[tp.Path]; ok {
				cleanPaths[tp.Path] = true
			}
			if tp.FindingID != "" {
				t.Errorf("clean path %s has finding id %s", tp.Path, tp.FindingID)
			}
			if tp.Check == "" || !strings.HasPrefix(tp.Check, "CTRL-") {
				t.Errorf("finding check %s marked clean", tp.Check)
			}
		}
	}
	if cleanCount != 4 || res.CleanCnt != 4 {
		t.Fatalf("clean = %d/%d, want 4", cleanCount, res.CleanCnt)
	}
	for p, ok := range cleanPaths {
		if !ok {
			t.Errorf("clean control %s not tried as clean", p)
		}
	}
	if len(res.Misses) != 0 {
		t.Errorf("unexpected misses: %v", res.Misses)
	}
	if len(res.Assets) != 1 || len(res.Assets[0].Endpoints) < 4 {
		t.Errorf("assets = %+v", res.Assets)
	}
}

func TestTamperPreventsProofBinding(t *testing.T) {
	lab := startLab(t)
	res := Scan(lab)
	if len(res.Findings) == 0 {
		t.Fatal("no findings")
	}
	orig := res.Findings[0].Proof
	if err := orig.Verify(); err != nil {
		t.Fatalf("baseline proof invalid: %v", err)
	}

	// 1. Mutating captured response bytes after binding must fail verification.
	tampered := orig
	tampered.RawResponse = append(append([]byte(nil), orig.RawResponse...), []byte("tampered")...)
	if err := tampered.Verify(); err == nil {
		t.Error("mutated response verified, want failure")
	}
	// 2. Mutating the bound hash must fail.
	tampered2 := orig
	tampered2.ResponseSha256 = strings.Repeat("0", 64)
	if err := tampered2.Verify(); err == nil {
		t.Error("mutated hash verified, want failure")
	}
	// 3. A replay with a non-matching hash must fail.
	tampered3 := orig
	tampered3.Replay.ResponseSha256 = strings.Repeat("a", 64)
	tampered3.Replay.Matched = true
	if err := tampered3.Verify(); err == nil {
		t.Error("mismatching replay verified, want failure")
	}
	// 4. A replay flagged unmatched must fail.
	tampered4 := orig
	tampered4.Replay.Matched = false
	if err := tampered4.Verify(); err == nil {
		t.Error("unmatched replay verified, want failure")
	}

	// 5. Gating: a check whose replay returns different bytes must not count.
	lab2 := startLab(t)
	var counter atomic.Int64
	origHandler := lab2.srv.Handler
	lab2.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if counter.Add(1)%2 == 0 {
			w.Header().Set("X-Replay-Drift", "1")
		}
		origHandler.ServeHTTP(w, r)
	})
	c := defaultChecks(lab2.Addr)[0] // DEMO-001 SQLi
	f, tp, ok := c.run(lab2)
	if ok {
		t.Errorf("drifting replay counted as finding: %+v", f)
	}
	if f.Verified {
		t.Errorf("drifting finding marked verified")
	}
	if f.VerifyError == "" {
		t.Errorf("drifting finding has no verify error")
	}
	if tp.Verdict != "miss" {
		t.Errorf("drifting verdict = %q, want miss", tp.Verdict)
	}

	// 6. A genuinely verified check counts.
	lab3 := startLab(t)
	f3, tp3, ok3 := defaultChecks(lab3.Addr)[0].run(lab3)
	if !ok3 || !f3.Verified || tp3.Verdict != "finding" || !f3.Proof.Replay.Matched {
		t.Errorf("baseline check not verified: ok=%v finding=%+v tp=%+v", ok3, f3, tp3)
	}
}

func TestEvidenceExportsValidate(t *testing.T) {
	lab := startLab(t)
	res := Scan(lab)
	lab.Close()
	res.StatusStopped = true
	outDir := t.TempDir()
	ex, err := WriteExports(outDir, res)
	if err != nil {
		t.Fatalf("WriteExports: %v", err)
	}
	for _, p := range []string{ex.Evidence, ex.SARIF, ex.Report} {
		if st, err := os.Stat(p); err != nil || st.Size() == 0 {
			t.Errorf("missing export %s: %v", p, err)
		}
		if !filepath.IsAbs(p) {
			t.Errorf("export path not absolute: %s", p)
		}
	}

	// evidence.json
	var doc struct {
		Schema            string          `json:"schema"`
		AuthorizationNote string          `json:"authorizationNote"`
		Target            string          `json:"target"`
		GeneratedAt       string          `json:"generatedAt"`
		Summary           EvidenceSummary `json:"summary"`
		Assets            []Asset         `json:"assets"`
		TriedPaths        []TriedPath     `json:"triedPaths"`
		Findings          []struct {
			ID              string      `json:"id"`
			Severity        string      `json:"severity"`
			Endpoint        string      `json:"endpoint"`
			Verified        bool        `json:"verified"`
			RequestSha256   string      `json:"requestSha256"`
			ResponseSha256  string      `json:"responseSha256"`
			Replay          ReplayProof `json:"replay"`
			RawRequestPath  string      `json:"rawRequestPath"`
			RawResponsePath string      `json:"rawResponsePath"`
			RequestPreview  string      `json:"requestPreview"`
			ResponsePreview string      `json:"responsePreview"`
		} `json:"findings"`
	}
	eb, err := os.ReadFile(ex.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(eb, &doc); err != nil {
		t.Fatalf("evidence.json: %v", err)
	}
	if doc.Schema != "altex.evidence.v1" {
		t.Errorf("schema = %q", doc.Schema)
	}
	if doc.AuthorizationNote != "Authorized lab testing only - local loopback demo target." {
		t.Errorf("authorizationNote = %q", doc.AuthorizationNote)
	}
	if doc.Summary.Findings != 12 || doc.Summary.Verified != 12 || doc.Summary.Tried != 16 || doc.Summary.Clean != 4 || doc.Summary.Assets != 1 {
		t.Errorf("summary = %+v", doc.Summary)
	}
	if len(doc.Assets) != 1 || len(doc.TriedPaths) != 16 || len(doc.Findings) != 12 {
		t.Errorf("assets=%d tried=%d findings=%d", len(doc.Assets), len(doc.TriedPaths), len(doc.Findings))
	}
	rawCount := 0
	for _, f := range doc.Findings {
		if !f.Verified || f.RequestSha256 == "" || f.ResponseSha256 == "" || !f.Replay.Matched {
			t.Errorf("%s incomplete proof: %+v", f.ID, f)
		}
		if f.RequestSha256 != f.Replay.RequestSha256 || f.ResponseSha256 != f.Replay.ResponseSha256 {
			t.Errorf("%s replay hashes differ", f.ID)
		}
		if f.RequestPreview == "" || f.ResponsePreview == "" || f.Endpoint == "" || f.Severity == "" {
			t.Errorf("%s missing fields", f.ID)
		}
		for _, rp := range []string{f.RawRequestPath, f.RawResponsePath} {
			b, err := os.ReadFile(rp)
			if err != nil || len(b) == 0 {
				t.Errorf("%s raw file %s: %v", f.ID, rp, err)
			}
			rawCount++
		}
		// Raw bytes on disk hash to the bound hashes, except a response whose
		// Set-Cookie value was scrubbed in the export (those hashes come from
		// the unscrubbed capture in memory).
		rb, _ := os.ReadFile(f.RawRequestPath)
		sb, _ := os.ReadFile(f.RawResponsePath)
		if Sha256Hex(NormalizeRaw(rb)) != f.RequestSha256 {
			t.Errorf("%s request file hash mismatch", f.ID)
		}
		if f.ID == "DEMO-010" {
			if strings.Contains(string(sb), "lab-fake-session-id") || !strings.Contains(string(sb), "session=[REDACTED]") {
				t.Errorf("expected scrubbed Set-Cookie in export, got %q", sb)
			}
		} else if Sha256Hex(NormalizeRaw(sb)) != f.ResponseSha256 {
			t.Errorf("%s response file hash mismatch", f.ID)
		}
	}
	if rawCount != 24 {
		t.Errorf("raw .http files = %d, want 24", rawCount)
	}
	if len(ex.RawFiles) != 24 {
		t.Errorf("exports raw files = %d, want 24", len(ex.RawFiles))
	}

	// SARIF
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Properties map[string]any `json:"properties"`
			Results    []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Message    map[string]any `json:"message"`
				Locations  []any          `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	sb, _ := os.ReadFile(ex.SARIF)
	if err := json.Unmarshal(sb, &sarif); err != nil {
		t.Fatalf("sarif: %v", err)
	}
	if sarif.Version != "2.1.0" {
		t.Errorf("sarif version = %q", sarif.Version)
	}
	if len(sarif.Runs) != 1 {
		t.Fatalf("sarif runs = %d", len(sarif.Runs))
	}
	run := sarif.Runs[0]
	if len(run.Tool.Driver.Rules) != 12 {
		t.Errorf("sarif rules = %d, want 12", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 12 {
		t.Errorf("sarif results = %d, want 12", len(run.Results))
	}
	for _, r := range run.Results {
		props := r.Properties
		if props["verified"] != true || props["replayMatched"] != true {
			t.Errorf("sarif result %s props: %v", r.RuleID, props)
		}
		if props["requestSha256"] == "" || props["responseSha256"] == "" {
			t.Errorf("sarif result %s missing hashes", r.RuleID)
		}
		if r.Level != "error" && r.Level != "warning" && r.Level != "note" {
			t.Errorf("sarif level %q", r.Level)
		}
		if len(r.Locations) != 1 {
			t.Errorf("sarif result %s locations", r.RuleID)
		}
	}
	if run.Properties["exactProof"] != true || run.Properties["scope"] != res.Target || run.Properties["authorizationNote"] == "" || run.Properties["generatedAt"] == "" {
		t.Errorf("sarif run properties: %v", run.Properties)
	}

	// report.html
	hb, _ := os.ReadFile(ex.Report)
	h := string(hb)
	for _, want := range []string{
		"ALTEX-AL DEMO // AUTHORIZED LAB TESTING ONLY", "/search", "/api/admin",
		"/health", "/robots.txt", "TRIED PATHS", "Tried paths", "FINDING", "clean",
		"proof bound", "request", "response", "DEMO-001", "DEMO-012",
	} {
		if !strings.Contains(h, want) && !strings.Contains(strings.ToLower(h), strings.ToLower(want)) {
			t.Errorf("report.html missing %q", want)
		}
	}
	low := strings.ToLower(h)
	for _, bad := range []string{"src=", "href=\"http", "<script", "<link", "<iframe", "@import", "url(", "<img"} {
		if strings.Contains(low, bad) {
			t.Errorf("report.html must be self-contained: found %q", bad)
		}
	}
	// No external http(s) URLs other than the in-page report metadata are loaded.
	if strings.Contains(low, "chrome-extension://") {
		t.Errorf("unexpected external reference")
	}
	for _, f := range doc.Findings {
		if !strings.Contains(h, f.RequestSha256) || !strings.Contains(h, f.ResponseSha256) {
			t.Errorf("report.html missing proof hashes for %s", f.ID)
		}
	}
}

func TestDashboardSnapshotAndPlainOutput(t *testing.T) {
	lab := startLab(t)
	res := Scan(lab)
	lab.Close()
	res.StatusStopped = true
	ex, err := WriteExports(t.TempDir(), res)
	if err != nil {
		t.Fatal(err)
	}
	snap := SnapshotLine(res, ex)
	if strings.Contains(snap, "\x1b") {
		t.Errorf("snapshot contains ANSI: %q", snap)
	}
	for _, want := range []string{"findings=12", "verified=12", "proofs=12", "tried=16", "clean=4", "evidence=" + ex.Evidence, "sarif=" + ex.SARIF, "elapsed_ms="} {
		if !strings.Contains(snap, want) {
			t.Errorf("snapshot missing %q: %s", want, snap)
		}
	}
	if strings.Contains(snap, "\n") {
		t.Errorf("snapshot is not one line")
	}

	var buf bytes.Buffer
	RenderDashboard(&buf, res, ex, DashboardOptions{Color: false, Width: 100, Out: &buf})
	out := buf.String()
	for _, want := range []string{"ALTEX-AL DEMO // AUTHORIZED LAB TESTING ONLY", "completed (lab stopped)", "ASSETS", "TRIED PATHS", "FINDINGS + EXACT PROOF", "proof bound ✓", "replay matched", "EVIDENCE EXPORT", ex.Evidence, ex.SARIF, ex.Report, "DEMO-012"} {
		if !strings.Contains(out, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("plain dashboard contains ANSI")
	}
	for _, line := range strings.Split(out, "\n") {
		if len([]rune(line)) > 100 {
			t.Errorf("dashboard line exceeds 100 cols (%d): %q", len([]rune(line)), line)
		}
	}
	// compact width with color, measured after stripping ANSI
	var small bytes.Buffer
	RenderDashboard(&small, res, ex, DashboardOptions{Color: true, Width: 72, Out: &small})
	if !strings.Contains(small.String(), "\x1b[") {
		t.Errorf("colored dashboard has no ANSI")
	}
	for _, line := range strings.Split(stripANSI(small.String()), "\n") {
		if len([]rune(line)) > 72 {
			t.Errorf("compact dashboard line exceeds 72 cols (%d): %q", len([]rune(line)), line)
		}
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && !(s[j] >= 'A' && s[j] <= 'Z') && !(s[j] >= 'a' && s[j] <= 'z') {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestFullRunUnder120s(t *testing.T) {
	start := time.Now()
	lab, err := NewLab()
	if err != nil {
		t.Fatal(err)
	}
	res := Scan(lab)
	lab.Close()
	if _, err := WriteExports(t.TempDir(), res); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed >= 120*time.Second {
		t.Fatalf("full demo run took %s, want <120s", elapsed)
	}
	if !strings.Contains(SummaryLine(res), "12 real bugs · 12 exact proofs ·") {
		t.Errorf("summary line: %q", SummaryLine(res))
	}
	t.Logf("full demo run: %s", elapsed)
}
