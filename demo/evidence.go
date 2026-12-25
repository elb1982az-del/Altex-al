package demo

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EvidenceSchema is the schema identifier written to evidence.json.
const EvidenceSchema = "altex.evidence.v1"

// EvidenceSummary holds the headline counts.
type EvidenceSummary struct {
	Assets   int `json:"assets"`
	Tried    int `json:"tried"`
	Findings int `json:"findings"`
	Verified int `json:"verified"`
	Clean    int `json:"clean"`
}

// EvidenceFinding is the exported finding record.
type EvidenceFinding struct {
	ID              string      `json:"id"`
	RuleID          string      `json:"ruleId"`
	Title           string      `json:"title"`
	Severity        string      `json:"severity"`
	Endpoint        string      `json:"endpoint"`
	Description     string      `json:"description"`
	Evidence        string      `json:"evidence"`
	Verified        bool        `json:"verified"`
	RequestSha256   string      `json:"requestSha256"`
	ResponseSha256  string      `json:"responseSha256"`
	Replay          ReplayProof `json:"replay"`
	RawRequestPath  string      `json:"rawRequestPath"`
	RawResponsePath string      `json:"rawResponsePath"`
	RequestPreview  string      `json:"requestPreview"`
	ResponsePreview string      `json:"responsePreview"`
}

// EvidenceDoc is the full evidence.json document.
type EvidenceDoc struct {
	Schema            string            `json:"schema"`
	Engagement        string            `json:"engagement"`
	AuthorizationNote string            `json:"authorizationNote"`
	Target            string            `json:"target"`
	GeneratedAt       string            `json:"generatedAt"`
	ElapsedMs         int64             `json:"elapsedMs"`
	Summary           EvidenceSummary   `json:"summary"`
	Assets            []Asset           `json:"assets"`
	TriedPaths        []TriedPath       `json:"triedPaths"`
	Findings          []EvidenceFinding `json:"findings"`
}

// Exports holds the absolute paths of everything written.
type Exports struct {
	OutDir   string
	Evidence string
	SARIF    string
	Report   string
	RawFiles []string
}

// WriteExports writes evidence.json, altex-al.sarif, report.html and the raw
// request/response .http files for every finding under outDir.
func WriteExports(outDir string, res *ScanResult) (Exports, error) {
	abs, err := filepath.Abs(outDir)
	if err != nil {
		return Exports{}, err
	}
	ex := Exports{
		OutDir:   abs,
		Evidence: filepath.Join(abs, "evidence.json"),
		SARIF:    filepath.Join(abs, "altex-al.sarif"),
		Report:   filepath.Join(abs, "report.html"),
	}
	if err := os.MkdirAll(filepath.Join(abs, "evidence"), 0o755); err != nil {
		return ex, err
	}

	doc := EvidenceDoc{
		Schema:            EvidenceSchema,
		Engagement:        res.Engagement,
		AuthorizationNote: AuthorizationNote,
		Target:            res.Target,
		GeneratedAt:       res.StartedAt.UTC().Format(time.RFC3339),
		ElapsedMs:         res.Elapsed.Milliseconds(),
		Summary: EvidenceSummary{
			Assets:   len(res.Assets),
			Tried:    len(res.TriedPaths),
			Findings: len(res.Findings),
			Verified: res.VerifiedCnt,
			Clean:    res.CleanCnt,
		},
		Assets:     res.Assets,
		TriedPaths: res.TriedPaths,
		Findings:   []EvidenceFinding{},
	}

	for _, f := range res.Findings {
		dir := filepath.Join(abs, "evidence", f.ID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return ex, err
		}
		reqPath := filepath.Join(dir, "request.http")
		respPath := filepath.Join(dir, "response.http")
		if err := os.WriteFile(reqPath, Scrub(f.Proof.RawRequest), 0o644); err != nil {
			return ex, err
		}
		if err := os.WriteFile(respPath, Scrub(f.Proof.RawResponse), 0o644); err != nil {
			return ex, err
		}
		ex.RawFiles = append(ex.RawFiles, reqPath, respPath)

		doc.Findings = append(doc.Findings, EvidenceFinding{
			ID:              f.ID,
			RuleID:          f.RuleID,
			Title:           f.Title,
			Severity:        f.Severity,
			Endpoint:        f.Endpoint,
			Description:     f.Description,
			Evidence:        f.Evidence,
			Verified:        f.Verified,
			RequestSha256:   f.Proof.RequestSha256,
			ResponseSha256:  f.Proof.ResponseSha256,
			Replay:          f.Proof.Replay,
			RawRequestPath:  reqPath,
			RawResponsePath: respPath,
			RequestPreview:  f.RequestLine,
			ResponsePreview: f.ResponseLine + "\n" + f.ResponseBody,
		})
	}

	evJSON, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ex, err
	}
	if err := os.WriteFile(ex.Evidence, append(evJSON, '\n'), 0o644); err != nil {
		return ex, err
	}
	if err := os.WriteFile(ex.SARIF, []byte(buildSARIF(res)), 0o644); err != nil {
		return ex, err
	}
	if err := os.WriteFile(ex.Report, []byte(buildReport(res, doc)), 0o644); err != nil {
		return ex, err
	}
	return ex, nil
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func buildSARIF(res *ScanResult) string {
	rules := make([]map[string]any, 0, len(res.Findings))
	results := make([]map[string]any, 0, len(res.Findings))
	for _, f := range res.Findings {
		rules = append(rules, map[string]any{
			"id":               f.RuleID,
			"name":             f.RuleID,
			"shortDescription": map[string]any{"text": f.Title},
			"fullDescription":  map[string]any{"text": f.Description},
			"defaultConfiguration": map[string]any{
				"level": sarifLevel(f.Severity),
			},
			"properties": map[string]any{"severity": f.Severity},
		})
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   sarifLevel(f.Severity),
			"message": map[string]any{"text": fmt.Sprintf("%s - %s (%s)", f.Title, f.Evidence, f.Endpoint)},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": f.Endpoint},
				},
			}},
			"properties": map[string]any{
				"id":                   f.ID,
				"severity":             f.Severity,
				"verified":             f.Verified,
				"requestSha256":        f.Proof.RequestSha256,
				"responseSha256":       f.Proof.ResponseSha256,
				"replayMatched":        f.Proof.Replay.Matched,
				"replayRequestSha256":  f.Proof.Replay.RequestSha256,
				"replayResponseSha256": f.Proof.Replay.ResponseSha256,
			},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "Altex-al Demo",
					"version":        "1.1.0",
					"informationUri": "https://github.com/elb1982az-del/Altex-al",
					"rules":          rules,
				},
			},
			"invocations": []map[string]any{{
				"executionSuccessful": true,
			}},
			"properties": map[string]any{
				"scope":             res.Target,
				"authorizationNote": AuthorizationNote,
				"generatedAt":       res.StartedAt.UTC().Format(time.RFC3339),
				"exactProof":        true,
				"engagement":        res.Engagement,
			},
			"results": results,
		}},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b) + "\n"
}

func buildReport(res *ScanResult, doc EvidenceDoc) string {
	var b strings.Builder
	e := html.EscapeString
	b.WriteString(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Altex-al Demo Evidence Report</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1117;color:#e6e8ee;line-height:1.45}
header{padding:28px 32px;background:#161a24;border-bottom:1px solid #2a3040}
h1{margin:0 0 6px;font-size:22px;letter-spacing:.02em}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;background:#1f3b2c;color:#6ee7a0;font-size:12px;font-weight:600}
.sub{color:#9aa3b5;font-size:13px;margin-top:8px}
main{padding:24px 32px;max-width:1100px}
section{margin-bottom:34px}
h2{font-size:16px;text-transform:uppercase;letter-spacing:.08em;color:#9aa3b5;margin:0 0 12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #232938;vertical-align:top}
th{color:#9aa3b5;font-weight:600}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
pre{background:#0b0d13;border:1px solid #232938;border-radius:6px;padding:10px 12px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.finding{background:#161a24;border:1px solid #2a3040;border-radius:8px;padding:16px 18px;margin-bottom:16px}
.fhead{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.id{font-weight:700;color:#c4b5fd}
.sev{font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;text-transform:uppercase}
.sev-critical,.sev-high{background:#4a1d24;color:#fda4af}
.sev-medium{background:#4a3a1d;color:#fcd34d}
.sev-low,.sev-info{background:#1d334a;color:#93c5fd}
.verified{color:#6ee7a0;font-weight:700}
.unverified{color:#fda4af;font-weight:700}
.hash{color:#9aa3b5;word-break:break-all}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:800px){.grid{grid-template-columns:1fr}}
.lbl{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:#9aa3b5;margin-top:8px}
.clean{color:#6ee7a0}.findingv{color:#fda4af;font-weight:700}
</style></head><body>
`)
	fmt.Fprintf(&b, `<header><h1>ALTEX-AL DEMO // AUTHORIZED LAB TESTING ONLY</h1>
<div><span class="badge">completed (lab stopped)</span></div>
<div class="sub">Engagement: %s &middot; Target: <code>%s</code> &middot; Elapsed: %d ms &middot; Generated: %s</div>
<div class="sub">%s</div></header><main>`,
		e(doc.Engagement), e(doc.Target), doc.ElapsedMs, e(doc.GeneratedAt), e(doc.AuthorizationNote))

	// Assets
	b.WriteString(`<section><h2>Assets</h2><table><tr><th>Host</th><th>Discovered endpoints</th></tr>`)
	for _, a := range doc.Assets {
		fmt.Fprintf(&b, `<tr><td><code>%s</code></td><td><code>%s</code></td></tr>`, e(a.Host), e(strings.Join(a.Endpoints, " ")))
	}
	b.WriteString(`</table></section>`)

	// Tried paths
	b.WriteString(`<section><h2>Tried paths</h2><table><tr><th>Method</th><th>Path</th><th>Status</th><th>Verdict</th><th>Finding</th></tr>`)
	for _, t := range doc.TriedPaths {
		cls := "clean"
		verdict := t.Verdict
		if t.Verdict == "finding" {
			cls = "findingv"
			verdict = "FINDING"
		}
		fmt.Fprintf(&b, `<tr><td>%s</td><td><code>%s</code></td><td>%d</td><td class="%s">%s</td><td>%s</td></tr>`,
			e(t.Method), e(t.Path), t.Status, cls, e(verdict), e(t.FindingID))
	}
	b.WriteString(`</table></section>`)

	// Findings
	fmt.Fprintf(&b, `<section><h2>Findings &amp; exact proof &mdash; %d findings, %d verified</h2>`,
		doc.Summary.Findings, doc.Summary.Verified)
	for i := range doc.Findings {
		f := &doc.Findings[i]
		vclass, vtext := "verified", "proof bound ✓"
		if !f.Verified {
			vclass, vtext = "unverified", "unverified"
		}
		fmt.Fprintf(&b, `<div class="finding" id="%s"><div class="fhead"><span class="id">%s</span><span class="sev sev-%s">%s</span><strong>%s</strong><span class="%s">%s</span></div>
<div class="sub">%s &middot; endpoint <code>%s</code></div>
<div class="lbl">Proof evidence</div><div>%s</div>
<div class="lbl">Proof hashes</div>
<pre>request  %s
response %s
replay   matched=%t request=%s response=%s</pre>
<div class="grid">
<div><div class="lbl">Raw request</div><pre>%s</pre></div>
<div><div class="lbl">Raw response</div><pre>%s</pre></div>
</div>
<div class="lbl">Raw files</div><pre>%s
%s</pre></div>`,
			e(f.ID), e(f.ID), e(strings.ToLower(f.Severity)), e(f.Severity), e(f.Title), vclass, e(vtext),
			e(f.Description), e(f.Endpoint), e(f.Evidence),
			e(f.RequestSha256), e(f.ResponseSha256), f.Replay.Matched, e(f.Replay.RequestSha256), e(f.Replay.ResponseSha256),
			e(f.RequestPreview), e(f.ResponsePreview),
			e(f.RawRequestPath), e(f.RawResponsePath))
	}
	b.WriteString(`</section></main></body></html>`)
	b.WriteString("\n")
	return b.String()
}
