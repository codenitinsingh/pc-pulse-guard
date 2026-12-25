package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEnv(t *testing.T) (AppPaths, Platform, *Engine, *Server) {
	t.Helper()
	dir := t.TempDir()
	paths, err := resolvePaths(dir)
	if err != nil {
		t.Fatalf("resolvePaths: %v", err)
	}
	plat := newPlatform(paths, true)
	eng, err := newEngine(paths, plat)
	if err != nil {
		t.Fatalf("newEngine: %v", err)
	}
	tok, err := generateSessionToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	srv, err := newServer(eng, tok, 0, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() {
		eng.Stop()
		srv.Close()
	})
	return paths, plat, eng, srv
}

func TestSecurityMiddlewareAndLocalhostBind(t *testing.T) {
	_, _, _, srv := testEnv(t)
	if !strings.HasPrefix(srv.listener.Addr().String(), "127.0.0.1:") {
		t.Fatalf("server must bind strictly to 127.0.0.1, got %s", srv.listener.Addr().String())
	}

	mux := http.NewServeMux()
	srv.registerRoutes(mux)
	handler := srv.securityMiddleware(mux)

	host := fmt.Sprintf("127.0.0.1:%d", srv.port)

	// 1. Missing token -> 401
	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Host = host
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rr.Code)
	}

	// 2. Wrong token -> 401
	req = httptest.NewRequest("GET", "/api/status", nil)
	req.Host = host
	req.Header.Set(TokenHeader, "deadbeef")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad token, got %d", rr.Code)
	}

	// 3. DNS rebinding Host header -> 403
	req = httptest.NewRequest("GET", "/api/status", nil)
	req.Host = "evil.attacker.example:80"
	req.Header.Set(TokenHeader, srv.token)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Host, got %d", rr.Code)
	}

	// 4. Cross-site Origin header -> 403
	req = httptest.NewRequest("POST", "/api/refresh", bytes.NewBufferString("{}"))
	req.Host = host
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set(TokenHeader, srv.token)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d", rr.Code)
	}

	// 5. Valid Host + Origin + Token -> 200
	req = httptest.NewRequest("GET", "/api/status", nil)
	req.Host = host
	req.Header.Set("Origin", "http://"+host)
	req.Header.Set(TokenHeader, srv.token)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorized request, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
}

func TestRulesValidation(t *testing.T) {
	var def RulesConfig
	if err := json.Unmarshal(embeddedDefaultRules, &def); err != nil {
		t.Fatalf("embedded rules unmarshal: %v", err)
	}
	if err := validateRules(def); err != nil {
		t.Fatalf("default rules should be valid: %v", err)
	}
	bad := def
	bad.EcosystemRules = append(bad.EcosystemRules, EcosystemRule{ID: "sutraswitch", Name: "Dup"})
	if err := validateRules(bad); err == nil {
		t.Fatalf("expected duplicate ID error")
	}
	bad2 := def
	bad2.EcosystemRules = []EcosystemRule{{ID: "x", Name: "BadPort", Ports: []int{70000}}}
	if err := validateRules(bad2); err == nil {
		t.Fatalf("expected invalid port error")
	}
}

func TestScopeClassificationAndBuckets(t *testing.T) {
	if got := classifyIPScope("127.0.0.1"); got != "Loopback" {
		t.Fatalf("127.0.0.1 -> %s", got)
	}
	if got := classifyIPScope("::1"); got != "Loopback" {
		t.Fatalf("::1 -> %s", got)
	}
	if got := classifyIPScope("192.168.1.50"); got != "LAN" {
		t.Fatalf("192.168.1.50 -> %s", got)
	}
	if got := classifyIPScope("0.0.0.0"); got != "LAN" {
		t.Fatalf("0.0.0.0 -> %s", got)
	}
	if got := classifyIPScope("142.250.193.78"); got != "WAN" {
		t.Fatalf("142.250.193.78 -> %s", got)
	}

	var def RulesConfig
	_ = json.Unmarshal(embeddedDefaultRules, &def)
	b, _, _ := classifyProcessBucket("AirBridge.exe", `C:\Tools\AirBridge\AirBridge.exe`, 9080, def)
	if b != "ecosystem" {
		t.Fatalf("expected ecosystem bucket, got %s", b)
	}
	b, _, _ = classifyProcessBucket("svchost.exe", `C:\Windows\System32\svchost.exe`, 135, def)
	if b != "windows-core" {
		t.Fatalf("expected windows-core bucket, got %s", b)
	}
	b, _, _ = classifyProcessBucket("mystery.exe", `C:\Users\Alex\AppData\Local\Temp\mystery.exe`, 4444, def)
	if b != "unknown" {
		t.Fatalf("expected unknown bucket for Temp EXE, got %s", b)
	}
}

func TestDropLogParserAndSpikeDetection(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "pfirewall.log")
	now := time.Now()
	var sb strings.Builder
	sb.WriteString("#Version: 1.5\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n")
	for i := 0; i < 32; i++ {
		ts := now.Add(-time.Duration(i) * time.Minute).Format("2006-01-02 15:04:05")
		sb.WriteString(fmt.Sprintf("%s DROP TCP 198.51.100.%d 192.168.1.42 54000 445 52 S 0 0 0 - - - RECEIVE\n", ts, (i%3)+1))
	}
	// Old line (>24h ago) should be ignored
	old := now.Add(-30 * time.Hour).Format("2006-01-02 15:04:05")
	sb.WriteString(fmt.Sprintf("%s DROP UDP 203.0.113.9 192.168.1.42 5000 53 64 - - - - - - - RECEIVE\n", old))
	if err := os.WriteFile(logFile, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	sum, off := parseFirewallDropLog(logFile, 0, now)
	if !sum.Enabled || !sum.Readable || off == 0 {
		t.Fatalf("expected readable enabled drop log")
	}
	if sum.DropsLast1h != 32 || sum.DropsLast24h != 32 {
		t.Fatalf("expected 32 drops in 1h & 24h, got 1h=%d 24h=%d", sum.DropsLast1h, sum.DropsLast24h)
	}
	if !sum.SpikeDetected {
		t.Fatalf("expected spike detection at 32 drops/hr")
	}
	if len(sum.TopPorts) == 0 || sum.TopPorts[0].Label != "445/TCP" {
		t.Fatalf("unexpected top port: %+v", sum.TopPorts)
	}
}

func TestCleanerLockQuarantineRestoreAndPurge(t *testing.T) {
	paths, _, eng, _ := testEnv(t)
	// Create isolated sandbox folders for safe test cleanup (never touching real OS files).
	sandboxRoot := t.TempDir()
	tempDir := filepath.Join(sandboxRoot, "sandbox-temp")
	lockedDir := filepath.Join(sandboxRoot, "sandbox-locked")
	highDir := filepath.Join(sandboxRoot, "sandbox-high")
	for _, d := range []string{tempDir, lockedDir, highDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	oldFile := filepath.Join(tempDir, "old_leftover.tmp")
	newFile := filepath.Join(tempDir, "fresh_active.tmp")
	lockedFile := filepath.Join(lockedDir, "cache.bin")
	highFile := filepath.Join(highDir, "session.dat")
	symlinkPath := filepath.Join(tempDir, "escape_link.tmp")
	outsideSecret := filepath.Join(sandboxRoot, "outside_secret.txt")

	payload := []byte("pc-pulse-guard-restore-check-payload")
	_ = os.WriteFile(oldFile, payload, 0o644)
	_ = os.WriteFile(newFile, []byte("keep-fresh"), 0o644)
	_ = os.WriteFile(lockedFile, []byte("locked-by-running-app"), 0o644)
	_ = os.WriteFile(highFile, []byte("high-impact"), 0o644)
	_ = os.WriteFile(outsideSecret, []byte("never-touch"), 0o644)
	_ = os.Symlink(outsideSecret, symlinkPath)

	oldTime := time.Now().Add(-72 * time.Hour)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	_ = os.Chtimes(lockedFile, oldTime, oldTime)
	_ = os.Chtimes(highFile, oldTime, oldTime)

	// Find current test process name so Active-App Lock definitely fires!
	selfExe, _ := os.Executable()
	selfName := filepath.Base(selfExe)

	rules := RulesConfig{
		SchemaVersion: 1,
		CleanerRules: []CleanerRule{
			{ID: "t-low", Name: "Sandbox Temp", Category: "temp", Risk: "low", DefaultAction: "preview", Paths: []string{tempDir}, MinAgeHours: 48, Enabled: true},
			{ID: "t-locked", Name: "Running App Cache", Category: "creative", Risk: "medium", DefaultAction: "ask", Paths: []string{lockedDir}, MinAgeHours: 48, LinkedApps: []string{selfName}, Enabled: true},
			{ID: "t-high", Name: "High Impact Data", Category: "recovery", Risk: "high", DefaultAction: "locked", LockedByDef: true, Paths: []string{highDir}, MinAgeHours: 0, Enabled: true},
		},
	}

	// 1. Dry-run scan modifies zero files and locks the running app rule.
	scan := eng.cleaner.Scan(rules, "full")
	if _, err := os.Stat(oldFile); err != nil {
		t.Fatalf("dry-run must not move oldFile")
	}
	var lowT, lockT, highT CleanerTarget
	for _, tg := range scan.Targets {
		switch tg.RuleID {
		case "t-low":
			lowT = tg
		case "t-locked":
			lockT = tg
		case "t-high":
			highT = tg
		}
	}
	if lowT.ItemCount != 1 {
		t.Fatalf("expected 1 old regular file (skipping fresh & symlink), got %d", lowT.ItemCount)
	}
	if !lockT.Locked {
		t.Fatalf("expected running app target to be LOCKED by Active-App Cache Lock (%s)", selfName)
	}
	if !highT.RequiresUnlock {
		t.Fatalf("expected high-risk target to require explicit unlock")
	}

	// 2. Attempt cleaning locked & high-risk without unlock -> both blocked, low quarantined.
	res, err := eng.cleaner.QuarantineSelected(rules, CleanRequest{RuleIDs: []string{"t-low", "t-locked", "t-high"}})
	if err != nil {
		t.Fatalf("QuarantineSelected: %v", err)
	}
	if res.QuarantinedCount != 1 {
		t.Fatalf("expected 1 quarantined item, got %d", res.QuarantinedCount)
	}
	if len(res.BlockedRules) != 2 {
		t.Fatalf("expected 2 blocked rules (locked + high without unlock), got %v", res.BlockedRules)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("oldFile should have moved into _quarantine")
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatalf("fresh file must remain untouched")
	}
	if _, err := os.Stat(outsideSecret); err != nil {
		t.Fatalf("symlink target outside sandbox must remain untouched")
	}

	// 3. Remove original parent dir, then restore -> recreates dir and restores exact bytes!
	_ = os.RemoveAll(tempDir)
	qs := eng.cleaner.GetQuarantineSummary()
	if qs.TotalItems != 1 {
		t.Fatalf("expected 1 item in quarantine manifest, got %d", qs.TotalItems)
	}
	restored, errs, err := eng.cleaner.Restore([]string{qs.Items[0].ID}, false)
	if err != nil || len(errs) != 0 || restored != 1 {
		t.Fatalf("restore failed: restored=%d errs=%v err=%v", restored, errs, err)
	}
	gotBytes, err := os.ReadFile(oldFile)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("restored file mismatch: %v %q", err, string(gotBytes))
	}

	// 4. Test Purge expired removes expired quarantine item only.
	dummyQ := filepath.Join(paths.QuarantineDir, "exp-item.tmp")
	_ = os.WriteFile(dummyQ, []byte("expired"), 0o600)
	eng.cleaner.mu.Lock()
	eng.cleaner.manifest = append(eng.cleaner.manifest, QuarantineItem{
		ID: "exp1", OriginalPath: oldFile, QuarantinePath: dummyQ,
		Timestamp: time.Now().Add(-72 * time.Hour).Format(time.RFC3339),
		ExpiresAt: time.Now().Add(-24 * time.Hour).Format(time.RFC3339),
		SizeBytes: 7,
	})
	_ = eng.cleaner.saveManifestLocked()
	eng.cleaner.mu.Unlock()
	purged, freed, err := eng.cleaner.Purge(true, nil)
	if err != nil || purged != 1 || freed != 7 {
		t.Fatalf("purge expired failed: purged=%d freed=%d err=%v", purged, freed, err)
	}
}

func TestBaselineDiffAndDevPortLeases(t *testing.T) {
	_, _, eng, _ := testEnv(t)
	eng.runCycle()
	eng.CaptureBaseline()
	ov := eng.GetOverview()
	if ov.TrafficLight != "green" {
		// In demo mode, suspicious persistence entry exists -> red; test baseline delta directly:
		eng.mu.Lock()
		eng.persistence = []PersistenceItem{}
		eng.connections = []ConnectionEntry{{ID: "c1", PID: 100, ProcessName: "node.exe", Protocol: "TCP", LocalIP: "127.0.0.1", LocalPort: 3000, State: "LISTENING", Scope: "Loopback", Category: "ecosystem"}}
		eng.firewall = []FirewallRuleEntry{}
		eng.dropLog = DropLogSummary{}
		eng.mu.Unlock()
		eng.CaptureBaseline()
		if eng.GetOverview().TrafficLight != "green" {
			t.Fatalf("clean baseline must evaluate GREEN, got %s (%s)", eng.GetOverview().TrafficLight, eng.GetOverview().Headline)
		}
	}

	// Simulate scope widening Loopback (127.0.0.1:3000) -> LAN (0.0.0.0:3000)
	eng.mu.Lock()
	eng.connections = []ConnectionEntry{{ID: "c1", PID: 100, ProcessName: "node.exe", Protocol: "TCP", LocalIP: "0.0.0.0", LocalPort: 3000, State: "LISTENING", Scope: "LAN", Category: "ecosystem"}}
	eng.diff = eng.evaluateDiffLocked(time.Now())
	eng.mu.Unlock()
	if eng.diff.Status != "red" || eng.diff.ScopeShifts != 1 {
		t.Fatalf("expected RED status and 1 scope shift, got %s shifts=%d", eng.diff.Status, eng.diff.ScopeShifts)
	}

	// Lease lifecycle: start -> extend -> promote -> revoke
	lease, err := eng.StartLease(struct {
		RuleID       string `json:"ruleId"`
		FirewallRule string `json:"firewallRule"`
		Label        string `json:"label"`
		Port         int    `json:"port"`
		Protocol     string `json:"protocol"`
		Scope        string `json:"scope"`
		DurationMin  int    `json:"durationMin"`
	}{Label: "Temp Vite", Port: 5173, Protocol: "TCP", Scope: "LAN", DurationMin: 60})
	if err != nil {
		t.Fatalf("StartLease: %v", err)
	}
	ext, err := eng.LeaseAction(lease.ID, "extend")
	if err != nil || ext.DurationMin != 120 {
		t.Fatalf("extend lease failed: %+v %v", ext, err)
	}
	prom, err := eng.LeaseAction(lease.ID, "promote")
	if err != nil || prom.Status != "promoted" {
		t.Fatalf("promote lease failed: %+v %v", prom, err)
	}
	foundPort := false
	for _, er := range eng.GetRules().EcosystemRules {
		if containsInt(er.Ports, 5173) {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("promoted lease port 5173 should appear in rules.json ecosystemRules")
	}
}

func TestICOGeneration(t *testing.T) {
	data := generateICO("green")
	if len(data) < 22 {
		t.Fatalf("ICO too small: %d bytes", len(data))
	}
	reserved := binary.LittleEndian.Uint16(data[0:2])
	typ := binary.LittleEndian.Uint16(data[2:4])
	cnt := binary.LittleEndian.Uint16(data[4:6])
	if reserved != 0 || typ != 1 || cnt != 4 {
		t.Fatalf("invalid ICO header: reserved=%d type=%d count=%d", reserved, typ, cnt)
	}
}
