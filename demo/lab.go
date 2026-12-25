package demo

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Lab is the intentionally vulnerable local HTTP target. It binds 127.0.0.1
// on a free port (port 0) and exposes exactly 12 real, distinct bugs plus a set
// of clean control paths that must never produce findings. All secrets are
// fake placeholders.
type Lab struct {
	Addr string // 127.0.0.1:<port>
	Root string // temp dir holding web/ and secret.txt (outside the web root)
	srv  *http.Server
	ln   net.Listener
	mu   sync.Mutex
}

// Lab fixture constants (fake values only).
const (
	fakeAPIKey        = "sk_lab_FAKE_PLACEHOLDER_KEY_000000000000"
	secretFixtureText = "ALTB_LAB_FIXTURE_SECRET place-holder-token-not-a-real-secret"
	injectedEchoToken = "INJECTED-ECHO-PROOF"
)

// NewLab starts the lab on 127.0.0.1:0 and prepares the traversal fixture.
func NewLab() (*Lab, error) {
	root, err := os.MkdirTemp("", "altex-demo-lab-")
	if err != nil {
		return nil, err
	}
	web := filepath.Join(root, "web")
	if err := os.MkdirAll(filepath.Join(web, "static"), 0o755); err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte(secretFixtureText+"\n"), 0o600); err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(web, ".env"), []byte("APP_ENV=demo\nAPI_KEY="+fakeAPIKey+"\n"), 0o600); err != nil {
		os.RemoveAll(root)
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.RemoveAll(root)
		return nil, err
	}
	l := &Lab{Addr: ln.Addr().String(), Root: root, ln: ln}
	l.srv = &http.Server{Handler: l.handler(), ReadHeaderTimeout: 5 * time.Second}
	go l.srv.Serve(ln)
	return l, nil
}

// URL is the base URL of the running lab.
func (l *Lab) URL() string { return "http://" + l.Addr }

// Close stops the lab and removes its temp fixture directory.
func (l *Lab) Close() error {
	err := l.srv.Close()
	os.RemoveAll(l.Root)
	return err
}

func (l *Lab) handler() http.Handler {
	mux := http.NewServeMux()

	// 1. Error-based SQL injection: the query string is echoed into a fake
	// SQL error message.
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(500)
			fmt.Fprintf(w, "SQL syntax error near %q: you have an error in your SQL syntax (demo)\n", q)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "results for %q: 0 rows\n", q)
	})

	// 2. Reflected XSS: name is reflected unescaped.
	mux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<html><body><h1>Hello, %s</h1></body></html>\n", name)
	})

	// 3. Command injection — SAFE local echo proof. Never executes anything;
	// when the host parameter carries a shell separator plus the proof echo
	// the fixed token is returned as if the shell had run.
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		base := host
		if i := strings.IndexAny(host, ";&|"); i >= 0 {
			base = strings.TrimSpace(host[:i])
		}
		fmt.Fprintf(w, "PING %s (127.0.0.1): 56 data bytes\n", base)
		if strings.Contains(host, ";") && strings.Contains(host, "echo "+injectedEchoToken) {
			fmt.Fprintf(w, "%s\n", injectedEchoToken)
		}
	})

	// 4. Path traversal: joins user input to the web root without confining.
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("file")
		target := filepath.Join(filepath.Join(l.Root, "web"), filepath.FromSlash(name))
		data, err := os.ReadFile(target)
		if err != nil {
			http.Error(w, "not found", 404)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(data)
	})

	// 5. Open redirect.
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if isExternal(next) {
			w.Header().Set("Location", next)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusFound)
			fmt.Fprintln(w, "redirecting")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})

	// 6. Exposed .env with a fake placeholder key.
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "APP_ENV=demo\nAPI_KEY=%s\n", fakeAPIKey)
	})

	// 10. Session cookie missing HttpOnly.
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "lab-fake-session-id", Path: "/"})
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "logged in")
	})

	// 12. Admin IDOR: returns admin data without any authentication.
	mux.HandleFunc("/api/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"admin":true,"users":["admin","demo-user"],"flag":"LAB-IDOR-PROOF"}`)
	})

	// Clean control paths.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "User-agent: *\nAllow: /health")
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintln(w, `document.addEventListener("DOMContentLoaded",function(){});`)
	})

	base := http.Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 11. TRACE enabled: echoes the request target and proof token.
		if r.Method == http.MethodTrace {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintf(w, "TRACE-EVIL-OK %s\n", r.URL.Path)
			return
		}
		// 9. Permissive CORS with credentials: Origin reflected.
		if origin := r.Header.Get("Origin"); origin != "" {
			// Only answers credentialed cross-origin requests from an
			// untrusted origin; benign same-origin traffic does not get it.
			if strings.HasPrefix(origin, "https://evil.") || strings.Contains(origin, "evil.example") {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		// 7. Missing Content-Security-Policy and 8. missing X-Content-Type-Options
		// are the absence of those headers on every response below.
		base.ServeHTTP(w, r)
	})
}

func isExternal(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return false
	}
	rest := low[strings.Index(low, "://")+3:]
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}
	return host != "127.0.0.1" && host != "localhost" && host != "[::1]"
}
