package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed ui/*
var embeddedUI embed.FS

// Server serves the embedded pure HTML/CSS/JS frontend and secured local JSON API.
type Server struct {
	engine   *Engine
	token    string
	port     int
	listener net.Listener
	httpSrv  *http.Server
	onQuit   func()
}

func newServer(engine *Engine, token string, preferredPort int, onQuit func()) (*Server, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		// Fall back to ephemeral port if preferred port is busy.
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("bind localhost: %w", err)
		}
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s := &Server{
		engine:   engine,
		token:    token,
		port:     port,
		listener: ln,
		onQuit:   onQuit,
	}
	engine.SetListenAddr(ln.Addr().String())

	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.httpSrv = &http.Server{
		Handler:           s.securityMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

func (s *Server) URL(hashFragment string) string {
	base := fmt.Sprintf("http://127.0.0.1:%d/", s.port)
	if hashFragment != "" {
		return base + "#t=" + s.token + "&" + strings.TrimPrefix(hashFragment, "#")
	}
	return base + "#t=" + s.token
}

func (s *Server) Start() {
	go func() {
		_ = s.httpSrv.Serve(s.listener)
	}()
}

func (s *Server) Close() {
	_ = s.httpSrv.Close()
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// Static UI (embedded inside binary)
	sub, _ := fs.Sub(embeddedUI, "ui")
	fileSrv := http.FileServer(http.FS(sub))
	mux.Handle("/", fileSrv)

	// Read-only telemetry endpoints
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/ping", s.handlePing)
	mux.HandleFunc("POST /api/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/pause", s.handlePause)
	mux.HandleFunc("GET /api/connections", s.handleConnections)
	mux.HandleFunc("GET /api/firewall", s.handleFirewall)
	mux.HandleFunc("GET /api/signals", s.handleSignals)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/rules", s.handleGetRules)
	mux.HandleFunc("PUT /api/rules", s.handleSaveRules)
	mux.HandleFunc("POST /api/rules/ecosystem", s.handleUpsertEcosystemRule)
	mux.HandleFunc("DELETE /api/rules/ecosystem/{id}", s.handleDeleteEcosystemRule)

	// Baseline & export
	mux.HandleFunc("POST /api/baseline/capture", s.handleCaptureBaseline)
	mux.HandleFunc("GET /api/export/json", s.handleExportJSON)
	mux.HandleFunc("GET /api/export/html", s.handleExportHTML)

	// Process / Firewall / Lease actions
	mux.HandleFunc("POST /api/process/open-location", s.handleOpenLocation)
	mux.HandleFunc("POST /api/process/kill", s.handleKillProcess)
	mux.HandleFunc("POST /api/firewall/toggle", s.handleToggleFirewall)
	mux.HandleFunc("POST /api/firewall/block", s.handleBlockRule)
	mux.HandleFunc("POST /api/firewall/drop-logging", s.handleSetDropLogging)
	mux.HandleFunc("POST /api/leases", s.handleStartLease)
	mux.HandleFunc("POST /api/leases/{id}/{action}", s.handleLeaseAction)

	// Cleaner & Quarantine
	mux.HandleFunc("GET /api/cleaner/last", s.handleCleanerLast)
	mux.HandleFunc("POST /api/cleaner/scan", s.handleCleanerScan)
	mux.HandleFunc("POST /api/cleaner/quarantine", s.handleQuarantine)
	mux.HandleFunc("GET /api/quarantine", s.handleGetQuarantine)
	mux.HandleFunc("POST /api/quarantine/restore", s.handleRestoreQuarantine)
	mux.HandleFunc("POST /api/quarantine/purge", s.handlePurgeQuarantine)

	// Settings & system controls
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleSaveSettings)
	mux.HandleFunc("POST /api/alerts/toggle", s.handleToggleAlerts)
	mux.HandleFunc("POST /api/system/open-data-dir", s.handleOpenDataDir)
	mux.HandleFunc("POST /api/system/create-shortcuts", s.handleCreateShortcuts)
	mux.HandleFunc("POST /api/system/restart-admin", s.handleRestartAdmin)
	mux.HandleFunc("POST /api/system/quit", s.handleQuit)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetOverview())
}

func (s *Engine) MarkAlertsRead() {
	e := s
	e.mu.Lock()
	e.unreadAlerts = 0
	e.mu.Unlock()
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	s.engine.RecordUIPing()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	s.engine.runCycle()
	writeJSON(w, http.StatusOK, s.engine.GetOverview())
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paused bool `json:"paused"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.engine.SetPaused(body.Paused)
	writeJSON(w, http.StatusOK, map[string]bool{"paused": body.Paused})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetRadar())
}

func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetFirewall())
}

func (s *Server) handleSignals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetSignals())
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"events": s.engine.GetEvents()})
}

func (s *Server) handleGetRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.GetRules())
}

func (s *Server) handleSaveRules(w http.ResponseWriter, r *http.Request) {
	var cfg RulesConfig
	if err := readJSON(r, &cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
		return
	}
	if err := s.engine.SaveRules(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpsertEcosystemRule(w http.ResponseWriter, r *http.Request) {
	var rule EcosystemRule
	if err := readJSON(r, &rule); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(rule.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "Rule name is required")
		return
	}
	if strings.TrimSpace(rule.ID) == "" {
		rule.ID = "eco-" + randomShortID()
	}
	rule.UpdatedAt = time.Now().Format(time.RFC3339)

	cfg := s.engine.GetRules()
	replaced := false
	for i := range cfg.EcosystemRules {
		if cfg.EcosystemRules[i].ID == rule.ID {
			cfg.EcosystemRules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.EcosystemRules = append(cfg.EcosystemRules, rule)
	}
	if err := s.engine.SaveRules(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.engine.LogEvent("INFO", "rules", fmt.Sprintf("Saved ecosystem rule: %s", rule.Name))
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteEcosystemRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := s.engine.GetRules()
	var kept []EcosystemRule
	found := false
	for _, er := range cfg.EcosystemRules {
		if er.ID == id {
			found = true
			continue
		}
		kept = append(kept, er)
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "Rule not found")
		return
	}
	cfg.EcosystemRules = kept
	if err := s.engine.SaveRules(cfg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleCaptureBaseline(w http.ResponseWriter, r *http.Request) {
	snap := s.engine.CaptureBaseline()
	writeJSON(w, http.StatusOK, map[string]any{"baseline": snap, "overview": s.engine.GetOverview()})
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	exp := s.engine.BuildExport()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pc-pulse-guard-snapshot.json"`)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(exp)
}

func (s *Server) handleExportHTML(w http.ResponseWriter, r *http.Request) {
	exp := s.engine.BuildExport()
	htmlDoc := buildStandaloneHTMLReport(exp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pc-pulse-guard-report.html"`)
	_, _ = w.Write([]byte(htmlDoc))
}

func (s *Server) handleOpenLocation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Path) == "" {
		writeJSONError(w, http.StatusBadRequest, "Valid path required")
		return
	}
	clean := filepath.Clean(body.Path)
	if err := s.engine.platform.OpenFileLocation(clean); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleKillProcess(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PID uint32 `json:"pid"`
	}
	if err := readJSON(r, &body); err != nil || body.PID == 0 {
		writeJSONError(w, http.StatusBadRequest, "Valid PID required")
		return
	}
	if int(body.PID) == os.Getpid() {
		writeJSONError(w, http.StatusBadRequest, "Cannot terminate PC Pulse Guard from this action")
		return
	}
	if err := s.engine.platform.KillProcess(body.PID); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.engine.LogEvent("WARN", "process", fmt.Sprintf("Terminated PID %d on user confirmation", body.PID))
	s.engine.TriggerRefresh()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleToggleFirewall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		Enable bool   `json:"enable"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "Firewall rule name required")
		return
	}
	if err := s.engine.platform.ToggleFirewallRule(body.Name, body.Enable); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.engine.LogEvent("WARN", "firewall", fmt.Sprintf("Set rule %q enabled=%v", body.Name, body.Enable))
	s.engine.TriggerRefresh()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleBlockRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DisplayName string `json:"displayName"`
		Program     string `json:"program"`
		RemoteIP    string `json:"remoteIp"`
		Port        int    `json:"port"`
		Protocol    string `json:"protocol"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(body.DisplayName) == "" {
		body.DisplayName = AppShortName + " Block Rule"
	}
	if err := s.engine.platform.CreateBlockRule(body.DisplayName, body.Program, body.RemoteIP, body.Port, body.Protocol); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.engine.LogEvent("ALERT", "firewall", fmt.Sprintf("Created firewall block rule: %s", body.DisplayName))
	s.engine.TriggerRefresh()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSetDropLogging(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.engine.platform.SetFirewallDropLogging(body.Enable); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	s.engine.LogEvent("INFO", "firewall", fmt.Sprintf("Firewall drop logging (pfirewall.log) enabled=%v", body.Enable))
	s.engine.runCycle()
	writeJSON(w, http.StatusOK, s.engine.GetSignals().DropLog)
}

func (s *Server) handleStartLease(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RuleID       string `json:"ruleId"`
		FirewallRule string `json:"firewallRule"`
		Label        string `json:"label"`
		Port         int    `json:"port"`
		Protocol     string `json:"protocol"`
		Scope        string `json:"scope"`
		DurationMin  int    `json:"durationMin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	lease, err := s.engine.StartLease(body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, lease)
}

func (s *Server) handleLeaseAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	lease, err := s.engine.LeaseAction(id, action)
	if err != nil {
		if lease.ID != "" {
			// Lease state updated even if optional OS firewall toggle needed elevation
			writeJSON(w, http.StatusOK, map[string]any{"lease": lease, "warning": err.Error()})
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lease": lease})
}

func (s *Server) handleCleanerLast(w http.ResponseWriter, r *http.Request) {
	scan := s.engine.cleaner.LastScan()
	writeJSON(w, http.StatusOK, map[string]any{"scan": scan})
}

func (s *Server) handleCleanerScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	_ = readJSON(r, &body)
	res := s.engine.cleaner.Scan(s.engine.GetRules(), body.Mode)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	var req CleanRequest
	if err := readJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.engine.cleaner.QuarantineSelected(s.engine.GetRules(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetQuarantine(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.cleaner.GetQuarantineSummary())
}

func (s *Server) handleRestoreQuarantine(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs        []string `json:"ids"`
		RestoreAll bool     `json:"restoreAll"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	count, errs, err := s.engine.cleaner.Restore(body.IDs, body.RestoreAll)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"restored": count, "errors": errs})
}

func (s *Server) handlePurgeQuarantine(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExpiredOnly bool     `json:"expiredOnly"`
		IDs         []string `json:"ids"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	count, freed, err := s.engine.cleaner.Purge(body.ExpiredOnly, body.IDs)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"purged": count, "freedBytes": freed})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	s.engine.mu.RLock()
	st := s.engine.settings
	s.engine.mu.RUnlock()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var st Settings
	if err := readJSON(r, &st); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.engine.UpdateSettings(st); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleToggleAlerts(w http.ResponseWriter, r *http.Request) {
	paused := s.engine.ToggleAlertsPaused()
	writeJSON(w, http.StatusOK, map[string]bool{"alertsPaused": paused})
}

func (s *Server) handleOpenDataDir(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.platform.OpenFolder(s.engine.paths.BaseDir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleCreateShortcuts(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	iconPath := filepath.Join(s.engine.paths.IconDir, "app.ico")
	if err := s.engine.platform.CreateShortcuts(exe, iconPath); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.engine.LogEvent("INFO", "setup", "Created Desktop and Start Menu shortcuts for "+AppName)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRestartAdmin(w http.ResponseWriter, r *http.Request) {
	if s.engine.platform.IsAdmin() {
		writeJSON(w, http.StatusOK, map[string]bool{"alreadyAdmin": true})
		return
	}
	if err := s.engine.platform.RestartAsAdmin(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"restarting": true})
	go func() {
		time.Sleep(350 * time.Millisecond)
		if s.onQuit != nil {
			s.onQuit()
		}
	}()
}

func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"quitting": true})
	go func() {
		time.Sleep(250 * time.Millisecond)
		if s.onQuit != nil {
			s.onQuit()
		}
	}()
}

func readJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, 4*1024*1024)
	dec := json.NewDecoder(lim)
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
