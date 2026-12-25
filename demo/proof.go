// Package demo contains the self-contained, deterministic demo lab, scanner,
// terminal dashboard and evidence export for Altex-al.
//
// Everything in this package uses the Go standard library only, binds to
// 127.0.0.1 and needs no Docker, PostgreSQL, LLM or API key.
package demo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Minimal normalisation used before hashing raw bytes.
//
//   - Volatile per-run headers (Date and Content-Length) are dropped from the
//     header block, because the HTTP server regenerates them on every response
//     and a replay a few milliseconds later carries a different Date.
//   - CRLF line endings are normalised to LF so a checkout on Windows hashes
//     the same bytes as Linux.
//
// Nothing else is touched: status line, header order, header values and body
// bytes are hashed exactly as captured.
var volatileHeaders = map[string]bool{
	"date":           true,
	"content-length": true,
	"connection":     true,
}

// NormalizeRaw returns the canonical bytes that are hashed for a raw HTTP
// message. It is the only transformation applied between capture and hash.
func NormalizeRaw(raw []byte) []byte {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	i := strings.Index(s, "\n\n")
	if i < 0 {
		return []byte(s)
	}
	head := strings.Split(s[:i], "\n")
	out := make([]string, 0, len(head))
	for idx, line := range head {
		if idx > 0 {
			if c := strings.IndexByte(line, ':'); c > 0 {
				if volatileHeaders[strings.ToLower(strings.TrimSpace(line[:c]))] {
					continue
				}
			}
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n") + s[i:])
}

// Sha256Hex returns the lower-case hex SHA-256 of b.
func Sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReplayProof is the second, independent capture of the same request.
type ReplayProof struct {
	RequestSha256  string `json:"requestSha256"`
	ResponseSha256 string `json:"responseSha256"`
	Matched        bool   `json:"matched"`
}

// Proof binds a finding to the exact raw request and response that proved it.
type Proof struct {
	RequestSha256  string      `json:"requestSha256"`
	ResponseSha256 string      `json:"responseSha256"`
	RawRequest     []byte      `json:"-"`
	RawResponse    []byte      `json:"-"`
	Replay         ReplayProof `json:"replay"`
}

// RequestHash returns the SHA-256 of the normalised raw request bytes.
func (p Proof) RequestHash() string { return Sha256Hex(NormalizeRaw(p.RawRequest)) }

// ResponseHash returns the SHA-256 of the normalised raw response bytes.
func (p Proof) ResponseHash() string { return Sha256Hex(NormalizeRaw(p.RawResponse)) }

// BindProof builds a proof from a first capture. The hashes are always
// recomputed from the raw bytes; callers cannot smuggle a mismatching hash.
func BindProof(rawRequest, rawResponse []byte, replay ReplayProof) Proof {
	p := Proof{RawRequest: rawRequest, RawResponse: rawResponse, Replay: replay}
	p.RequestSha256 = p.RequestHash()
	p.ResponseSha256 = p.ResponseHash()
	return p
}

// Verify checks that the stored hashes match the captured bytes, that the
// replay was for the identical request and returned the identical response.
// A proof only binds a finding when Verify returns nil.
func (p Proof) Verify() error {
	if len(p.RawRequest) == 0 || len(p.RawResponse) == 0 {
		return fmt.Errorf("proof: empty raw capture")
	}
	reqHash := p.RequestHash()
	if p.RequestSha256 == "" || p.RequestSha256 != reqHash {
		return fmt.Errorf("proof: request hash mismatch (bound %s, captured %s)", short(p.RequestSha256), short(reqHash))
	}
	respHash := p.ResponseHash()
	if p.ResponseSha256 == "" || p.ResponseSha256 != respHash {
		return fmt.Errorf("proof: response hash mismatch (bound %s, captured %s)", short(p.ResponseSha256), short(respHash))
	}
	if !p.Replay.Matched {
		return fmt.Errorf("proof: replay did not match")
	}
	if p.Replay.RequestSha256 != reqHash {
		return fmt.Errorf("proof: replay request hash mismatch (replay %s, capture %s)", short(p.Replay.RequestSha256), short(reqHash))
	}
	if p.Replay.ResponseSha256 != respHash {
		return fmt.Errorf("proof: replay response hash mismatch (replay %s, capture %s)", short(p.Replay.ResponseSha256), short(respHash))
	}
	return nil
}

// wireRequest is the raw HTTP/1.1 request sent over loopback TCP.
type wireRequest struct {
	Method  string
	Target  string // path + query
	Host    string
	Headers [][2]string
	Body    []byte
}

// Raw renders the exact request bytes put on the wire.
func (w wireRequest) Raw() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", w.Method, w.Target)
	fmt.Fprintf(&b, "Host: %s\r\n", w.Host)
	hdrs := append([][2]string(nil), w.Headers...)
	sort.SliceStable(hdrs, func(i, j int) bool { return hdrs[i][0] < hdrs[j][0] })
	for _, h := range hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	if len(w.Body) > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(w.Body))
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.Write(w.Body)
	return []byte(b.String())
}

// sendRaw dials the loopback host and writes raw request bytes, returning the
// exact response bytes (status line, headers, body) read off the socket.
func sendRaw(addr string, rawReq []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(rawReq); err != nil {
		return nil, err
	}
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				return out, fmt.Errorf("read timeout")
			}
			break // EOF closes the response (Connection: close)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty response")
	}
	return out, nil
}

// parseRawResponse splits a raw response into status code, headers and body.
func parseRawResponse(raw []byte) (int, http.Header, []byte) {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	head, body, _ := strings.Cut(s, "\n\n")
	lines := strings.Split(head, "\n")
	code := 0
	if len(lines) > 0 {
		if i := strings.Index(lines[0], " "); i > 0 {
			parts := strings.SplitN(lines[0][i+1:], " ", 2)
			fmt.Sscanf(parts[0], "%d", &code)
		}
	}
	h := http.Header{}
	for _, l := range lines[1:] {
		if c := strings.IndexByte(l, ':'); c > 0 {
			h.Add(http.CanonicalHeaderKey(strings.TrimSpace(l[:c])), strings.TrimSpace(l[c+1:]))
		}
	}
	return code, h, []byte(body)
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
