package demo

import (
	"net/url"
	"strings"
	"time"
)

// Engagement metadata is shared by the dashboard and every export.
const (
	EngagementName    = "altex-demo-lab"
	AuthorizationNote = "Authorized lab testing only - local loopback demo target."
	DefaultOutDirName = "demo-out"
	proofTimeout      = 5 * time.Second
)

// Finding is a bug confirmed by a verified proof.
type Finding struct {
	ID             string `json:"id"`
	RuleID         string `json:"ruleId"`
	Title          string `json:"title"`
	Severity       string `json:"severity"` // critical | high | medium | low | info
	Endpoint       string `json:"endpoint"`
	Description    string `json:"description"`
	Evidence       string `json:"evidence"`
	RequestLine    string `json:"requestLine"`
	ResponseLine   string `json:"responseLine"` // status line
	ResponseStatus int    `json:"responseStatus"`
	ResponseBody   string `json:"responseBody"`
	Proof          Proof  `json:"-"`
	Verified       bool   `json:"verified"`
	VerifyError    string `json:"verifyError,omitempty"`
}

// TriedPath records one scanner attempt: what was sent, what came back and
// the verdict derived from the check (never hardcoded).
type TriedPath struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Verdict   string `json:"verdict"` // finding | clean
	FindingID string `json:"findingId,omitempty"`
	Check     string `json:"check"`
}

// Asset is one host/endpoint discovered on the lab.
type Asset struct {
	Host      string   `json:"host"`
	Endpoints []string `json:"endpoints"`
}

// ScanResult is the complete outcome of a scan.
type ScanResult struct {
	Target        string
	Engagement    string
	StartedAt     time.Time
	Elapsed       time.Duration
	Assets        []Asset
	Findings      []Finding
	TriedPaths    []TriedPath
	Misses        []TriedPath
	VerifiedCnt   int
	CleanCnt      int
	StatusStopped bool
}

// capture sends one raw request to the lab and returns the exact request bytes
// and response bytes, plus the parsed response for assertions.
func capture(addr string, req wireRequest) (rawReq, rawResp []byte, status int, hdr map[string][]string, body []byte, err error) {
	rawReq = req.Raw()
	rawResp, err = sendRaw(addr, rawReq, proofTimeout)
	if err != nil {
		return rawReq, nil, 0, nil, nil, err
	}
	code, h, b := parseRawResponse(rawResp)
	return rawReq, rawResp, code, h, b, nil
}

// check describes one scanner probe: a request and a predicate that decides
// whether the lab's real response proves the bug.
type check struct {
	ID          string
	RuleID      string
	Title       string
	Severity    string
	Endpoint    string
	Description string
	Request     wireRequest
	// detect returns evidence string when the response proves the bug; empty
	// string means clean/miss.
	detect func(status int, hdr map[string][]string, body string) string
}

func (c check) run(lab *Lab) (Finding, TriedPath, bool) {
	addr := lab.Addr
	rawReq, rawResp, status, hdr, body, err := capture(addr, c.Request)
	tp := TriedPath{Method: c.Request.Method, Path: c.Request.Target, Status: status, Check: c.ID}
	if err != nil {
		tp.Verdict = "miss"
		return Finding{}, tp, false
	}
	bs := string(body)
	ev := c.detect(status, hdr, bs)
	if ev == "" {
		tp.Verdict = "clean"
		return Finding{}, tp, false
	}

	// Replay the identical raw request bytes; the response must hash equal.
	replayRaw, rerr := sendRaw(addr, rawReq, proofTimeout)
	rp := ReplayProof{}
	if rerr == nil {
		rp.RequestSha256 = Sha256Hex(NormalizeRaw(rawReq))
		rp.ResponseSha256 = Sha256Hex(NormalizeRaw(replayRaw))
		rp.Matched = rp.RequestSha256 == Sha256Hex(NormalizeRaw(rawReq)) &&
			rp.ResponseSha256 == Sha256Hex(NormalizeRaw(rawResp))
	}
	proof := BindProof(rawReq, rawResp, rp)
	f := Finding{
		ID:             c.ID,
		RuleID:         c.RuleID,
		Title:          c.Title,
		Severity:       c.Severity,
		Endpoint:       c.Endpoint,
		Description:    c.Description,
		Evidence:       ev,
		RequestLine:    firstLine(rawReq),
		ResponseStatus: status,
		ResponseLine:   firstLine(rawResp),
		ResponseBody:   previewBody(bs),
		Proof:          proof,
	}
	if verr := proof.Verify(); verr != nil {
		f.Verified = false
		f.VerifyError = verr.Error()
		tp.Verdict = "miss"
		return f, tp, false
	}
	f.Verified = true
	tp.Verdict = "finding"
	tp.FindingID = c.ID
	return f, tp, true
}

func firstLine(b []byte) string {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func previewBody(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

func hdrVal(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func hasHdr(h map[string][]string, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// Scan runs every check against the lab and records all tried paths.
func Scan(lab *Lab) *ScanResult {
	res := &ScanResult{
		Target:     lab.URL(),
		Engagement: EngagementName,
		StartedAt:  time.Now(),
	}
	host := lab.Addr
	checks := defaultChecks(host)
	endpointSet := map[string]bool{}
	var paths []string

	for _, c := range checks {
		f, tp, ok := c.run(lab)
		res.TriedPaths = append(res.TriedPaths, tp)
		ep := c.Endpoint
		if ep == "" {
			ep = "/"
		}
		if !endpointSet[ep] {
			endpointSet[ep] = true
			paths = append(paths, ep)
		}
		if ok {
			res.Findings = append(res.Findings, f)
			res.VerifiedCnt++
		} else if tp.Verdict == "clean" {
			res.CleanCnt++
		} else {
			res.Misses = append(res.Misses, tp)
		}
	}
	// Discovered endpoints include the clean controls too.
	for _, extra := range []string{"/health", "/robots.txt", "/api/status", "/static/app.js"} {
		if !endpointSet[extra] {
			endpointSet[extra] = true
			paths = append(paths, extra)
		}
	}
	res.Assets = []Asset{{Host: host, Endpoints: paths}}
	res.Elapsed = time.Since(res.StartedAt)
	return res
}

func defaultChecks(host string) []check {
	return []check{
		{
			ID: "DEMO-001", RuleID: "altex.demo.sql-injection", Title: "Error-based SQL injection",
			Severity: "high", Endpoint: "/search",
			Description: "Single quote in q reaches the query and leaks a SQL syntax error.",
			Request:     wireRequest{Method: "GET", Target: "/search?q=1'", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status >= 500 && strings.Contains(body, "SQL syntax error") && strings.Contains(body, "1'") {
					return "HTTP 500 body: " + previewBody(body)
				}
				return ""
			},
		},
		{
			ID: "DEMO-002", RuleID: "altex.demo.reflected-xss", Title: "Reflected XSS",
			Severity: "high", Endpoint: "/greet",
			Description: "name is reflected into HTML without escaping.",
			Request:     wireRequest{Method: "GET", Target: "/greet?name=" + url.QueryEscape("<script>alert('ALTB-XSS')</script>"), Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if strings.Contains(body, "<script>alert('ALTB-XSS')</script>") {
					return "unescaped script tag reflected in body"
				}
				return ""
			},
		},
		{
			ID: "DEMO-003", RuleID: "altex.demo.command-injection", Title: "Command injection (safe echo proof)",
			Severity: "critical", Endpoint: "/ping",
			Description: "host is passed to a shell; proof runs only a fixed local echo, never arbitrary commands.",
			Request:     wireRequest{Method: "GET", Target: "/ping?host=" + url.QueryEscape("127.0.0.1;id;echo "+injectedEchoToken), Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if strings.Contains(body, injectedEchoToken) {
					return "fixed proof token echoed: " + injectedEchoToken
				}
				return ""
			},
		},
		{
			ID: "DEMO-004", RuleID: "altex.demo.path-traversal", Title: "Path traversal",
			Severity: "high", Endpoint: "/files",
			Description: "file parameter is joined to the web root without confinement and reads a fixture outside it.",
			Request:     wireRequest{Method: "GET", Target: "/files?file=../secret.txt", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, "ALTB_LAB_FIXTURE_SECRET") {
					return "fixture outside web root returned: " + previewBody(body)
				}
				return ""
			},
		},
		{
			ID: "DEMO-005", RuleID: "altex.demo.open-redirect", Title: "Open redirect",
			Severity: "medium", Endpoint: "/redirect",
			Description: "next parameter redirects to an external host.",
			Request:     wireRequest{Method: "GET", Target: "/redirect?next=" + url.QueryEscape("https://evil.example/"), Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				loc := hdrVal(h, "Location")
				if status == 302 && strings.HasPrefix(loc, "https://evil.example/") {
					return "302 Location: " + loc
				}
				return ""
			},
		},
		{
			ID: "DEMO-006", RuleID: "altex.demo.exposed-env", Title: "Exposed .env (fake placeholder API key)",
			Severity: "high", Endpoint: "/.env",
			Description: ".env is served publicly and contains a fake placeholder API key.",
			Request:     wireRequest{Method: "GET", Target: "/.env", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, "API_KEY="+fakeAPIKey) {
					return "fake placeholder key exposed in /.env"
				}
				return ""
			},
		},
		{
			ID: "DEMO-007", RuleID: "altex.demo.missing-csp", Title: "Missing Content-Security-Policy header",
			Severity: "medium", Endpoint: "/greet",
			Description: "Response has no Content-Security-Policy header.",
			Request:     wireRequest{Method: "GET", Target: "/greet?name=world", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && !hasHdr(h, "Content-Security-Policy") {
					return "no Content-Security-Policy header on HTTP 200"
				}
				return ""
			},
		},
		{
			ID: "DEMO-008", RuleID: "altex.demo.missing-nosniff", Title: "Missing X-Content-Type-Options header",
			Severity: "low", Endpoint: "/static/app.js",
			Description: "Response has no X-Content-Type-Options: nosniff header.",
			Request:     wireRequest{Method: "GET", Target: "/static/app.js", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && !hasHdr(h, "X-Content-Type-Options") {
					return "no X-Content-Type-Options header on static asset"
				}
				return ""
			},
		},
		{
			ID: "DEMO-009", RuleID: "altex.demo.cors-credentials", Title: "Permissive CORS with credentials",
			Severity: "medium", Endpoint: "/api/status",
			Description: "Untrusted Origin is reflected with Access-Control-Allow-Credentials: true.",
			Request:     wireRequest{Method: "GET", Target: "/api/status", Host: host, Headers: append(defaultHeaders(), [2]string{"Origin", "https://evil.example"})},
			detect: func(status int, h map[string][]string, body string) string {
				acao := hdrVal(h, "Access-Control-Allow-Origin")
				if acao == "https://evil.example" && strings.EqualFold(hdrVal(h, "Access-Control-Allow-Credentials"), "true") {
					return "Origin reflected with credentials=true"
				}
				return ""
			},
		},
		{
			ID: "DEMO-010", RuleID: "altex.demo.cookie-no-httponly", Title: "Session cookie missing HttpOnly",
			Severity: "medium", Endpoint: "/login",
			Description: "Session cookie is set without HttpOnly.",
			Request:     wireRequest{Method: "GET", Target: "/login", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				for k, vals := range h {
					if strings.EqualFold(k, "Set-Cookie") {
						for _, v := range vals {
							low := strings.ToLower(v)
							if strings.HasPrefix(low, "session=") && !strings.Contains(low, "; httponly") {
								return "Set-Cookie without HttpOnly: " + v
							}
						}
					}
				}
				return ""
			},
		},
		{
			ID: "DEMO-011", RuleID: "altex.demo.trace-enabled", Title: "TRACE method enabled",
			Severity: "medium", Endpoint: "/",
			Description: "HTTP TRACE is answered with the proof echo token.",
			Request:     wireRequest{Method: "TRACE", Target: "/", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, "TRACE-EVIL-OK") {
					return "TRACE answered: " + previewBody(body)
				}
				return ""
			},
		},
		{
			ID: "DEMO-012", RuleID: "altex.demo.admin-idor", Title: "Admin IDOR",
			Severity: "critical", Endpoint: "/api/admin",
			Description: "/api/admin returns admin data without authentication.",
			Request:     wireRequest{Method: "GET", Target: "/api/admin", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, `"admin":true`) && strings.Contains(body, "LAB-IDOR-PROOF") {
					return "admin JSON without auth: " + previewBody(body)
				}
				return ""
			},
		},
		// Clean controls: expected verdict clean.
		{
			ID: "CTRL-HEALTH", RuleID: "altex.demo.control", Title: "clean control /health",
			Severity: "info", Endpoint: "/health",
			Description: "Clean control path.",
			Request:     wireRequest{Method: "GET", Target: "/health", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status != 200 || strings.TrimSpace(body) != "ok" {
					return "unexpected /health response"
				}
				return ""
			},
		},
		{
			ID: "CTRL-ROBOTS", RuleID: "altex.demo.control", Title: "clean control /robots.txt",
			Severity: "info", Endpoint: "/robots.txt",
			Description: "Clean control path.",
			Request:     wireRequest{Method: "GET", Target: "/robots.txt", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if (status == 404 || status == 200) && !strings.Contains(body, "SECRET") && !strings.Contains(body, "API_KEY") {
					return ""
				}
				return "unexpected /robots.txt response"
			},
		},
		{
			ID: "CTRL-STATUS", RuleID: "altex.demo.control", Title: "clean control /api/status",
			Severity: "info", Endpoint: "/api/status",
			Description: "Clean control path.",
			Request:     wireRequest{Method: "GET", Target: "/api/status", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, `"status":"ok"`) && !strings.Contains(body, "admin") {
					return ""
				}
				return "unexpected /api/status response"
			},
		},
		{
			ID: "CTRL-APPJS", RuleID: "altex.demo.control", Title: "clean control /static/app.js",
			Severity: "info", Endpoint: "/static/app.js",
			Description: "Clean control path.",
			Request:     wireRequest{Method: "GET", Target: "/static/app.js", Host: host, Headers: defaultHeaders()},
			detect: func(status int, h map[string][]string, body string) string {
				if status == 200 && strings.Contains(body, "DOMContentLoaded") && !strings.Contains(body, "API_KEY") {
					return ""
				}
				return "unexpected /static/app.js response"
			},
		},
	}
}

func defaultHeaders() [][2]string {
	return [][2]string{
		{"Accept", "*/*"},
		{"User-Agent", "altex-demo-scanner/1.1"},
	}
}

// Scrub replaces credential-bearing header values (Authorization, Cookie,
// Set-Cookie) with [REDACTED] while preserving the original CRLF line endings
// so the exported bytes hash identically to the capture. The lab uses fake
// placeholder data only, so nothing real is present; this is defence in depth.
func Scrub(raw []byte) []byte {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		c := strings.IndexByte(l, ':')
		if c <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(l[:c]))
		if k == "authorization" || k == "cookie" || k == "set-cookie" {
			// For Set-Cookie keep the cookie name so the finding stays legible.
			if k == "set-cookie" {
				val := strings.TrimSpace(l[c+1:])
				if eq := strings.IndexByte(val, '='); eq > 0 {
					lines[i] = l[:c+1] + " " + val[:eq+1] + "[REDACTED]"
				} else {
					lines[i] = l[:c+1] + " [REDACTED]"
				}
			} else {
				lines[i] = l[:c+1] + " [REDACTED]"
			}
		}
	}
	return []byte(strings.Join(lines, "\r\n"))
}
