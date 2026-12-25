package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
)

func generateSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// securityMiddleware enforces:
//   - Strict Host header check (prevents DNS rebinding)
//   - Strict Origin header check when present (prevents cross-site CSRF)
//   - Per-session crypto-random token header on every /api/* route
//   - Defensive CSP & browser security headers on every response
func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every response (no external CDNs allowed, 100% offline).
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

		if !s.isAllowedHost(r.Host) {
			s.engine.LogEvent("WARN", "security", fmt.Sprintf("Rejected request %s %s: forbidden Host %q", r.Method, r.URL.Path, r.Host))
			writeJSONError(w, http.StatusForbidden, "Forbidden host header")
			return
		}

		// Validate Origin when sent (browsers always attach Origin on POST/PUT/DELETE/fetch CORS).
		if origin := r.Header.Get("Origin"); origin != "" {
			if !s.isAllowedOrigin(origin) {
				s.engine.LogEvent("WARN", "security", fmt.Sprintf("Rejected request %s %s: forbidden Origin %q", r.Method, r.URL.Path, origin))
				writeJSONError(w, http.StatusForbidden, "Forbidden origin")
				return
			}
		}

		// Enforce secret session token on all API routes.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			provided := r.Header.Get(TokenHeader)
			if subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "Missing or invalid session token")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(host string) bool {
	if host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	allowed := []string{
		fmt.Sprintf("127.0.0.1:%d", s.port),
		fmt.Sprintf("localhost:%d", s.port),
	}
	for _, a := range allowed {
		if h == a {
			return true
		}
	}
	return false
}

func (s *Server) isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" {
		return false
	}
	return s.isAllowedHost(u.Host)
}

// buildStandaloneHTMLReport exports a clean, zero-dependency offline HTML snapshot.
func buildStandaloneHTMLReport(exp SnapshotExport) string {
	var sb strings.Builder
	esc := html.EscapeString
	statusColor := "#10b981"
	if exp.Overview.TrafficLight == "amber" {
		statusColor = "#f59e0b"
	} else if exp.Overview.TrafficLight == "red" {
		statusColor = "#ef4444"
	}

	sb.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	sb.WriteString(`<title>` + esc(exp.AppName) + ` — Security Snapshot</title>`)
	sb.WriteString(`<style>body{font-family:"Segoe UI",system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.45}h1,h2{margin:0 0 8px}h2{margin-top:24px;font-size:16px;border-bottom:1px solid #334155;padding-bottom:6px}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px}.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-weight:600;font-size:12px;color:#0f172a;background:` + statusColor + `}.mono{font-family:Consolas,ui-monospace,monospace;font-size:12px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #334155}th{color:#94a3b8;font-weight:600}.muted{color:#94a3b8;font-size:12px}</style></head><body>`)
	sb.WriteString(`<div class="card"><span class="badge">` + esc(strings.ToUpper(exp.Overview.TrafficLight)) + `</span>`)
	sb.WriteString(`<h1>` + esc(exp.AppName) + ` — ` + esc(exp.Overview.Headline) + `</h1>`)
	sb.WriteString(`<p>` + esc(exp.Overview.Summary) + `</p>`)
	sb.WriteString(`<p class="muted">Exported: ` + esc(exp.ExportedAt) + ` · Host: ` + esc(exp.Overview.Meta.HostName) + ` · OS: ` + esc(exp.Overview.Meta.OSLabel) + ` · Admin: ` + fmt.Sprintf("%v", exp.Overview.Meta.IsAdmin) + `</p>`)
	sb.WriteString(`<p class="muted">Honest framing note: This report reflects baseline matches, exposed bindings, persistence entries, and firewall drop records observed locally — it does not guarantee absence of threats.</p></div>`)

	sb.WriteString(`<div class="card"><h2>Baseline Diff Changes (` + fmt.Sprintf("%d", len(exp.Signals.Diff.Changes)) + `)</h2>`)
	if len(exp.Signals.Diff.Changes) == 0 {
		sb.WriteString(`<p class="muted">No deviations from the saved baseline.</p>`)
	} else {
		sb.WriteString(`<table><thead><tr><th>Severity</th><th>Category</th><th>Change</th><th>Detail</th></tr></thead><tbody>`)
		for _, c := range exp.Signals.Diff.Changes {
			sb.WriteString(`<tr><td>` + esc(strings.ToUpper(c.Severity)) + `</td><td>` + esc(c.Category) + `</td><td>` + esc(c.Title) + `</td><td class="mono">` + esc(c.Detail) + `</td></tr>`)
		}
		sb.WriteString(`</tbody></table>`)
	}
	sb.WriteString(`</div>`)

	sb.WriteString(`<div class="card"><h2>Active Sockets (` + fmt.Sprintf("%d", len(exp.Connections)) + `)</h2>`)
	sb.WriteString(`<table><thead><tr><th>App</th><th>PID</th><th>Proto</th><th>Local</th><th>Remote</th><th>Scope</th><th>State</th></tr></thead><tbody>`)
	limit := len(exp.Connections)
	if limit > 150 {
		limit = 150
	}
	for i := 0; i < limit; i++ {
		c := exp.Connections[i]
		sb.WriteString(`<tr><td>` + esc(c.ProcessName) + `</td><td class="mono">` + fmt.Sprintf("%d", c.PID) + `</td><td>` + esc(c.Protocol) + `</td><td class="mono">` + esc(fmt.Sprintf("%s:%d", c.LocalIP, c.LocalPort)) + `</td><td class="mono">` + esc(fmt.Sprintf("%s:%d", c.RemoteIP, c.RemotePort)) + `</td><td>` + esc(c.Scope) + `</td><td>` + esc(c.State) + `</td></tr>`)
	}
	sb.WriteString(`</tbody></table></div>`)

	sb.WriteString(`<div class="card"><h2>Firewall &amp; Exposed Ports (` + fmt.Sprintf("%d", len(exp.Firewall)) + `)</h2>`)
	sb.WriteString(`<table><thead><tr><th>Bucket</th><th>Name</th><th>Dir</th><th>Action</th><th>Proto</th><th>Port</th><th>Scope</th></tr></thead><tbody>`)
	fwLimit := len(exp.Firewall)
	if fwLimit > 150 {
		fwLimit = 150
	}
	for i := 0; i < fwLimit; i++ {
		f := exp.Firewall[i]
		sb.WriteString(`<tr><td>` + esc(f.Bucket) + `</td><td>` + esc(f.DisplayName) + `</td><td>` + esc(f.Direction) + `</td><td>` + esc(f.Action) + `</td><td>` + esc(f.Protocol) + `</td><td class="mono">` + esc(f.LocalPort) + `</td><td>` + esc(f.Scope) + `</td></tr>`)
	}
	sb.WriteString(`</tbody></table></div>`)

	sb.WriteString(`<div class="card"><h2>Persistence Entries (` + fmt.Sprintf("%d", len(exp.Signals.Persistence)) + `)</h2>`)
	sb.WriteString(`<table><thead><tr><th>Type</th><th>Name</th><th>Location</th><th>Command</th></tr></thead><tbody>`)
	for _, p := range exp.Signals.Persistence {
		sb.WriteString(`<tr><td>` + esc(p.Type) + `</td><td>` + esc(p.Name) + `</td><td class="mono">` + esc(p.Location) + `</td><td class="mono">` + esc(p.Command) + `</td></tr>`)
	}
	sb.WriteString(`</tbody></table></div></body></html>`)
	return sb.String()
}
