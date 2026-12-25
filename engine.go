package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Engine coordinates telemetry polling, reverse-DNS caching, baseline diffing,
// Dev Port Leases, event logging, cleaner scans, and tray state updates.
type Engine struct {
	mu           sync.RWMutex
	paths        AppPaths
	platform     Platform
	settings     Settings
	rules        RulesConfig
	cleaner      *Cleaner
	startedAt    time.Time
	listenAddr   string
	livePaused   bool
	unreadAlerts int

	netStatus     NetworkStatus
	prevRxBytes   uint64
	prevTxBytes   uint64
	prevNetAt     time.Time
	wasConnected  bool
	hasNetSample  bool
	sparkline     []TrafficSample
	connections   []ConnectionEntry
	firewall      []FirewallRuleEntry
	fwSupported   bool
	fwNote        string
	persistence   []PersistenceItem
	dnsCache      []DNSEntry
	dropLog       DropLogSummary
	dropLogOffset int64

	baseline     *BaselineSnapshot
	diff         DiffReport
	trafficLight string
	headline     string
	summary      string
	lastScanAt   string

	leases []PortLease
	events []EventLogEntry

	// Non-blocking reverse DNS cache
	rdnsMu      sync.Mutex
	rdnsCache   map[string]rdnsEntry
	rdnsPending map[string]bool
	rdnsQueue   chan string

	// Heartbeat for MinimizeToTray=false window-close detection
	uiSeenMu   sync.Mutex
	uiSeen     bool
	uiLastPing time.Time

	refreshCh chan struct{}
	stopCh    chan struct{}
	stopOnce  sync.Once
}

type rdnsEntry struct {
	host      string
	expiresAt time.Time
}

func newEngine(paths AppPaths, platform Platform) (*Engine, error) {
	settings := loadSettings(paths.SettingsFile)
	rules, err := loadOrInitRules(paths.RulesFile)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		paths:        paths,
		platform:     platform,
		settings:     settings,
		rules:        rules,
		startedAt:    time.Now(),
		trafficLight: "amber",
		headline:     "Initializing Monitor",
		summary:      "Gathering initial network, firewall, and persistence telemetry.",
		rdnsCache:    make(map[string]rdnsEntry),
		rdnsPending:  make(map[string]bool),
		rdnsQueue:    make(chan string, 128),
		refreshCh:    make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
	}
	e.cleaner = newCleaner(
		paths,
		platform,
		e.LogEvent,
		func() int {
			e.mu.RLock()
			defer e.mu.RUnlock()
			return e.settings.QuarantineRetentionHr
		},
		func() int {
			e.mu.RLock()
			defer e.mu.RUnlock()
			return e.settings.QuarantineDiskCapMB
		},
	)
	e.loadBaseline()
	e.loadLeases()
	e.loadEvents()
	e.LogEvent("INFO", "core", fmt.Sprintf("%s v%s started (%s, admin=%v)", AppName, AppVersion, platform.OSLabel(), platform.IsAdmin()))
	return e, nil
}

func (e *Engine) Start() {
	// Reverse DNS workers (2 lightweight goroutines, non-blocking)
	for i := 0; i < 2; i++ {
		go e.rdnsWorker()
	}
	// Initial synchronous scan so first dashboard paint already has real data
	e.runCycle()
	// Background polling loop
	go e.loop()
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
	})
}

func (e *Engine) SetListenAddr(addr string) {
	e.mu.Lock()
	e.listenAddr = addr
	e.mu.Unlock()
}

func (e *Engine) TriggerRefresh() {
	select {
	case e.refreshCh <- struct{}{}:
	default:
	}
}

func (e *Engine) loop() {
	// Fast 2-second connectivity + lease ticker (ultra-lightweight CPU)
	fastTick := time.NewTicker(2 * time.Second)
	defer fastTick.Stop()

	lastFull := time.Now()
	for {
		select {
		case <-e.stopCh:
			return
		case <-e.refreshCh:
			e.runCycle()
			lastFull = time.Now()
		case <-fastTick.C:
			e.checkConnectivityAndTraffic()
			e.checkLeases()

			e.mu.RLock()
			paused := e.livePaused
			interval := e.settings.PollIntervalSec
			e.mu.RUnlock()
			if !paused && interval > 0 && time.Since(lastFull) >= time.Duration(interval)*time.Second {
				e.runCycle()
				lastFull = time.Now()
			}
		}
	}
}

func (e *Engine) rdnsWorker() {
	for {
		select {
		case <-e.stopCh:
			return
		case ip := <-e.rdnsQueue:
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			names, err := net.DefaultResolver.LookupAddr(ctx, ip)
			cancel()
			host := ""
			if err == nil && len(names) > 0 {
				host = strings.TrimSuffix(names[0], ".")
			}
			e.rdnsMu.Lock()
			e.rdnsCache[ip] = rdnsEntry{host: host, expiresAt: time.Now().Add(10 * time.Minute)}
			delete(e.rdnsPending, ip)
			e.rdnsMu.Unlock()
		}
	}
}

func (e *Engine) lookupCachedHost(ip string) string {
	if ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "*" || classifyIPScope(ip) != "WAN" {
		return ""
	}
	e.rdnsMu.Lock()
	defer e.rdnsMu.Unlock()
	if ent, ok := e.rdnsCache[ip]; ok && time.Now().Before(ent.expiresAt) {
		return ent.host
	}
	if !e.rdnsPending[ip] {
		select {
		case e.rdnsQueue <- ip:
			e.rdnsPending[ip] = true
		default:
		}
	}
	return ""
}

func (e *Engine) checkConnectivityAndTraffic() {
	ns := e.platform.GetNetworkStatus()
	now := time.Now()

	e.mu.Lock()
	var rxBps, txBps float64
	if e.hasNetSample {
		dt := now.Sub(e.prevNetAt).Seconds()
		if dt > 0.2 {
			if ns.RxBytesTotal >= e.prevRxBytes {
				rxBps = float64(ns.RxBytesTotal-e.prevRxBytes) / dt
			}
			if ns.TxBytesTotal >= e.prevTxBytes {
				txBps = float64(ns.TxBytesTotal-e.prevTxBytes) / dt
			}
		}
		if ns.Connected != e.wasConnected {
			if ns.Connected {
				msg := fmt.Sprintf("Network connected: %s (%s, IP %s)", ns.AdapterType, ns.InterfaceName, ns.LocalIP)
				e.appendLogLocked("INFO", "network", msg)
				if e.settings.InternetConnectAlert && e.settings.TrayToastAlerts && !e.settings.AlertsPaused {
					go e.platform.ShowNotification(AppName+" — Connected", msg, "info")
				}
			} else {
				msg := "Network disconnected — running offline monitoring"
				e.appendLogLocked("WARN", "network", msg)
				if e.settings.InternetConnectAlert && e.settings.TrayToastAlerts && !e.settings.AlertsPaused {
					go e.platform.ShowNotification(AppName+" — Offline", msg, "warn")
				}
			}
		}
	}
	e.prevRxBytes = ns.RxBytesTotal
	e.prevTxBytes = ns.TxBytesTotal
	e.prevNetAt = now
	e.wasConnected = ns.Connected
	e.hasNetSample = true

	ns.RxBps = rxBps
	ns.TxBps = txBps
	ns.UpdatedAt = now.Format(time.RFC3339)
	e.netStatus = ns

	e.sparkline = append(e.sparkline, TrafficSample{
		Timestamp: now.Format("15:04:05"),
		RxBps:     rxBps,
		TxBps:     txBps,
	})
	if len(e.sparkline) > 30 { // 30 samples * 2s = 60s rolling window
		e.sparkline = e.sparkline[len(e.sparkline)-30:]
	}
	e.mu.Unlock()
}

func (e *Engine) runCycle() {
	e.checkConnectivityAndTraffic()

	e.mu.RLock()
	rules := e.rules
	leasesCopy := append([]PortLease(nil), e.leases...)
	prevOffset := e.dropLogOffset
	e.mu.RUnlock()

	conns := e.platform.GetConnections(rules)
	for i := range conns {
		if conns[i].RemoteHost == "" {
			conns[i].RemoteHost = e.lookupCachedHost(conns[i].RemoteIP)
		}
	}
	fw, fwSup, fwNote := e.platform.GetFirewallRules(rules, leasesCopy)
	persist := e.platform.GetPersistence()
	dns := e.platform.GetDNSCache()
	drops, newOffset := e.platform.GetDropLog(prevOffset)

	// Enrich firewall rules with active lease info & remaining seconds
	now := time.Now()
	leaseByRule := make(map[string]*PortLease)
	leaseByPort := make(map[string]*PortLease)
	for i := range leasesCopy {
		l := &leasesCopy[i]
		if l.Status == "active" || l.Status == "expiring" || l.Status == "expired" {
			if exp, err := time.Parse(time.RFC3339, l.ExpiresAt); err == nil {
				l.RemainingSec = int64(time.Until(exp).Seconds())
				if l.RemainingSec < 0 {
					l.RemainingSec = 0
				}
			}
			if l.FirewallRule != "" {
				leaseByRule[strings.ToLower(l.FirewallRule)] = l
			}
			if l.Port > 0 {
				leaseByPort[fmt.Sprintf("%s:%d", strings.ToUpper(l.Protocol), l.Port)] = l
			}
		}
	}
	for i := range fw {
		if l, ok := leaseByRule[strings.ToLower(fw[i].Name)]; ok {
			cp := *l
			fw[i].Lease = &cp
		} else if fw[i].LocalPort != "" && fw[i].LocalPort != "*" {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(fw[i].Protocol), fw[i].LocalPort)
			if l, ok := leaseByPort[key]; ok {
				cp := *l
				fw[i].Lease = &cp
			}
		}
	}

	e.mu.Lock()
	e.connections = conns
	e.firewall = fw
	e.fwSupported = fwSup
	e.fwNote = fwNote
	e.persistence = persist
	e.dnsCache = dns
	e.dropLog = drops
	e.dropLogOffset = newOffset
	e.lastScanAt = now.Format(time.RFC3339)

	e.diff = e.evaluateDiffLocked(now)
	e.trafficLight = e.diff.Status
	e.headline = e.diff.Headline
	e.summary = e.diff.Summary
	status := e.trafficLight
	head := e.headline
	paused := e.settings.AlertsPaused
	e.mu.Unlock()

	e.platform.UpdateTrayStatus(status, fmt.Sprintf("%s — %s", AppName, head), paused)
}

func (e *Engine) checkLeases() {
	now := time.Now()
	changed := false
	var notifyMsgs []struct{ title, msg, level string }

	e.mu.Lock()
	for i := range e.leases {
		l := &e.leases[i]
		if l.Status == "revoked" || l.Status == "promoted" {
			continue
		}
		exp, err := time.Parse(time.RFC3339, l.ExpiresAt)
		if err != nil {
			continue
		}
		rem := int64(exp.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		l.RemainingSec = rem

		if rem == 0 && l.Status != "expired" {
			l.Status = "expired"
			changed = true
			msg := fmt.Sprintf("Dev Port Lease expired: %s (port %d/%s). Choose Revoke, Extend +1h, or Promote.", l.Label, l.Port, l.Protocol)
			e.appendLogLocked("LEASE", "lease", msg)
			e.unreadAlerts++
			if e.settings.TrayToastAlerts && !e.settings.AlertsPaused {
				notifyMsgs = append(notifyMsgs, struct{ title, msg, level string }{
					AppName + " — Lease Expired", msg, "warn",
				})
			}
		} else if rem > 0 && rem <= 900 && l.Status == "active" {
			l.Status = "expiring"
			changed = true
			e.appendLogLocked("LEASE", "lease", fmt.Sprintf("Dev Port Lease expiring soon (<15m): %s (port %d/%s)", l.Label, l.Port, l.Protocol))
		}
	}
	if changed {
		_ = saveJSONAtomic(e.paths.LeasesFile, e.leases)
		e.diff = e.evaluateDiffLocked(now)
		e.trafficLight = e.diff.Status
		e.headline = e.diff.Headline
		e.summary = e.diff.Summary
	}
	e.mu.Unlock()

	for _, n := range notifyMsgs {
		e.platform.ShowNotification(n.title, n.msg, n.level)
	}
}

func (e *Engine) buildSnapshotLocked(now time.Time) BaselineSnapshot {
	host, _ := os.Hostname()
	portSet := make(map[string]bool)
	portScopes := make(map[string]string)
	outSet := make(map[string]bool)
	for _, c := range e.connections {
		if c.State == "LISTENING" || (c.Protocol == "UDP" && c.RemotePort == 0 && c.LocalPort > 0) {
			k := fmt.Sprintf("%s:%s:%d:%s", c.Protocol, c.LocalIP, c.LocalPort, strings.ToLower(c.ProcessName))
			portSet[k] = true
			sk := fmt.Sprintf("%s:%d", c.Protocol, c.LocalPort)
			// Track widest scope for that port
			prev := portScopes[sk]
			if scopeRank(c.Scope) >= scopeRank(prev) {
				portScopes[sk] = c.Scope
			}
		} else if c.Direction == "Outbound" && c.Scope == "WAN" {
			k := fmt.Sprintf("%s|%d", strings.ToLower(c.ProcessName), c.RemotePort)
			outSet[k] = true
		}
	}
	fwSet := make(map[string]bool)
	for _, f := range e.firewall {
		if f.Source == "firewall" {
			k := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%v", f.Name, f.Direction, f.Action, f.Protocol, f.LocalPort, f.LocalAddress, f.Enabled)
			fwSet[k] = true
		}
	}
	persSet := make(map[string]bool)
	for _, p := range e.persistence {
		k := fmt.Sprintf("%s|%s|%s|%s", p.Type, p.Location, p.Name, p.Command)
		persSet[k] = true
	}

	return BaselineSnapshot{
		CapturedAt:     now.Format(time.RFC3339),
		HostName:       host,
		ListeningPorts: mapKeysSorted(portSet),
		FirewallRules:  mapKeysSorted(fwSet),
		Persistence:    mapKeysSorted(persSet),
		OutboundApps:   mapKeysSorted(outSet),
		PortScopes:     portScopes,
	}
}

func (e *Engine) CaptureBaseline() BaselineSnapshot {
	now := time.Now()
	e.mu.Lock()
	snap := e.buildSnapshotLocked(now)
	e.baseline = &snap
	_ = saveJSONAtomic(e.paths.BaselineFile, snap)
	e.diff = e.evaluateDiffLocked(now)
	e.trafficLight = e.diff.Status
	e.headline = e.diff.Headline
	e.summary = e.diff.Summary
	e.unreadAlerts = 0
	e.appendLogLocked("INFO", "baseline", fmt.Sprintf("Captured baseline snapshot (%d ports, %d firewall rules, %d persistence items)",
		len(snap.ListeningPorts), len(snap.FirewallRules), len(snap.Persistence)))
	status, head, paused := e.trafficLight, e.headline, e.settings.AlertsPaused
	e.mu.Unlock()

	e.platform.UpdateTrayStatus(status, fmt.Sprintf("%s — %s", AppName, head), paused)
	return snap
}

func (e *Engine) evaluateDiffLocked(now time.Time) DiffReport {
	rep := DiffReport{
		EvaluatedAt: now.Format(time.RFC3339),
		Changes:     []DiffChange{},
	}

	// Always evaluate leases and firewall drop spikes even without a baseline.
	for _, l := range e.leases {
		if l.Status == "expired" {
			rep.ExpiringLeases++
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "lease-exp-" + l.ID,
				Category:       "lease",
				Severity:       "amber",
				Title:          "Temporary Dev Port Lease expired: " + l.Label,
				Detail:         fmt.Sprintf("Port %d/%s (%s) passed its scheduled expiry.", l.Port, l.Protocol, l.Scope),
				Timestamp:      l.ExpiresAt,
				Recommendation: "Revoke/disable the rule, extend +1 hr, or promote to Permanent Trusted.",
			})
		} else if l.Status == "expiring" {
			rep.ExpiringLeases++
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "lease-soon-" + l.ID,
				Category:       "lease",
				Severity:       "amber",
				Title:          "Dev Port Lease expiring soon: " + l.Label,
				Detail:         fmt.Sprintf("Port %d/%s has %dm remaining.", l.Port, l.Protocol, l.RemainingSec/60+1),
				Timestamp:      l.ExpiresAt,
				Recommendation: "Review whether this LAN/dev exposure is still needed.",
			})
		}
	}

	if e.dropLog.SpikeDetected {
		rep.DropSpikes++
		rep.Changes = append(rep.Changes, DiffChange{
			ID:             "drop-spike",
			Category:       "drop-spike",
			Severity:       "red",
			Title:          "Firewall dropped-packet spike detected",
			Detail:         fmt.Sprintf("%d dropped packets recorded in the last hour (%d in 24h).", e.dropLog.DropsLast1h, e.dropLog.DropsLast24h),
			Timestamp:      now.Format(time.RFC3339),
			Recommendation: "Inspect top blocked remote IPs and ports in Attack Signals.",
		})
	}

	for _, p := range e.persistence {
		if p.Suspicious {
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "pers-susp-" + p.ID,
				Category:       "persistence",
				Severity:       "red",
				Title:          "Suspicious startup persistence entry: " + p.Name,
				Detail:         fmt.Sprintf("%s — %s (%s)", p.Location, p.Command, p.Reason),
				Timestamp:      now.Format(time.RFC3339),
				Recommendation: "Verify the publisher and file location before trusting.",
			})
		}
	}

	if e.baseline == nil {
		rep.HasBaseline = false
		hasRed := false
		for _, ch := range rep.Changes {
			if ch.Severity == "red" {
				hasRed = true
			}
		}
		// Check for any exposed unknown listening ports
		for _, c := range e.connections {
			if c.State == "LISTENING" && (c.Scope == "LAN" || c.Scope == "WAN") && c.Category == "unknown" {
				hasRed = true
				rep.NewPorts++
				rep.Changes = append(rep.Changes, DiffChange{
					ID:             "unbaselined-port-" + c.ID,
					Category:       "port",
					Severity:       "red",
					Title:          fmt.Sprintf("Exposed unknown listener: %s (:%d)", c.ProcessName, c.LocalPort),
					Detail:         fmt.Sprintf("Bound to %s:%d (%s)", c.LocalIP, c.LocalPort, c.Scope),
					Timestamp:      now.Format(time.RFC3339),
					Recommendation: "Confirm this app belongs on your network or add a rule/firewall block.",
				})
			}
		}
		if hasRed {
			rep.Status = "red"
			rep.Headline = "Action Required — Exposed Items Detected"
			rep.Summary = "Review unexpected exposures or alerts below, then capture a clean baseline snapshot."
		} else {
			rep.Status = "amber"
			rep.Headline = "Review Needed — No Saved Baseline Yet"
			rep.Summary = "PC Pulse Guard is monitoring live. Capture a clean baseline snapshot to detect future changes accurately."
		}
		return rep
	}

	rep.HasBaseline = true
	rep.BaselineAt = e.baseline.CapturedAt
	live := e.buildSnapshotLocked(now)

	basePorts := toSet(e.baseline.ListeningPorts)
	for _, lp := range live.ListeningPorts {
		if !basePorts[lp] {
			rep.NewPorts++
			sev := "amber"
			parts := strings.Split(lp, ":")
			ip := ""
			if len(parts) >= 2 {
				ip = parts[1]
			}
			sc := classifyIPScope(ip)
			if sc == "LAN" || sc == "WAN" {
				sev = "red"
			}
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "port-new-" + lp,
				Category:       "port",
				Severity:       sev,
				Title:          "New listening port opened",
				Detail:         fmt.Sprintf("%s (%s scope)", lp, sc),
				Timestamp:      now.Format(time.RFC3339),
				Recommendation: "Verify the owning application; bind to 127.0.0.1 if LAN access is unnecessary.",
			})
		}
	}

	for portKey, liveScope := range live.PortScopes {
		if baseScope, ok := e.baseline.PortScopes[portKey]; ok {
			if scopeRank(liveScope) > scopeRank(baseScope) {
				rep.ScopeShifts++
				rep.Changes = append(rep.Changes, DiffChange{
					ID:             "scope-shift-" + portKey,
					Category:       "scope-shift",
					Severity:       "red",
					Title:          fmt.Sprintf("Binding scope widened on %s", portKey),
					Detail:         fmt.Sprintf("Shifted from %s to %s since baseline.", baseScope, liveScope),
					Timestamp:      now.Format(time.RFC3339),
					Recommendation: "Confirm why this port is now reachable outside its previous scope.",
				})
			}
		}
	}

	baseFW := toSet(e.baseline.FirewallRules)
	for _, fr := range live.FirewallRules {
		if !baseFW[fr] {
			rep.NewFirewall++
			parts := strings.Split(fr, "|")
			name := fr
			if len(parts) > 0 {
				name = parts[0]
			}
			sev := "amber"
			if len(parts) >= 3 && strings.EqualFold(parts[1], "Inbound") && strings.EqualFold(parts[2], "Allow") {
				sev = "red"
			}
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "fw-new-" + name,
				Category:       "firewall",
				Severity:       sev,
				Title:          "New or modified firewall rule: " + name,
				Detail:         fr,
				Timestamp:      now.Format(time.RFC3339),
				Recommendation: "Review rule scope/profile in Firewall & Ecosystem Reporter.",
			})
		}
	}

	basePers := toSet(e.baseline.Persistence)
	for _, pr := range live.Persistence {
		if !basePers[pr] {
			rep.NewPersistence++
			parts := strings.Split(pr, "|")
			name := pr
			if len(parts) >= 3 {
				name = parts[2]
			}
			rep.Changes = append(rep.Changes, DiffChange{
				ID:             "pers-new-" + name,
				Category:       "persistence",
				Severity:       "amber",
				Title:          "New startup / scheduled task entry: " + name,
				Detail:         pr,
				Timestamp:      now.Format(time.RFC3339),
				Recommendation: "Confirm this persistence item belongs to software you intentionally installed.",
			})
		}
	}

	baseOut := toSet(e.baseline.OutboundApps)
	newOut := 0
	for _, o := range live.OutboundApps {
		if !baseOut[o] {
			newOut++
			if newOut <= 10 {
				parts := strings.Split(o, "|")
				rep.Changes = append(rep.Changes, DiffChange{
					ID:             "out-new-" + o,
					Category:       "outbound",
					Severity:       "amber",
					Title:          "New outbound WAN destination port",
					Detail:         fmt.Sprintf("Process %s contacted external port %s", parts[0], parts[1]),
					Timestamp:      now.Format(time.RFC3339),
					Recommendation: "Check the process in Live Connection Radar if unexpected.",
				})
			}
		}
	}

	hasRed, hasAmber := false, false
	for _, ch := range rep.Changes {
		if ch.Severity == "red" {
			hasRed = true
		} else if ch.Severity == "amber" {
			hasAmber = true
		}
	}

	switch {
	case hasRed:
		rep.Status = "red"
		rep.Headline = "Action Required — Exposure or Alert Change"
		rep.Summary = fmt.Sprintf("%d change(s) vs saved baseline require attention (scope shifts, exposed listeners, drop spikes, or suspicious entries).", len(rep.Changes))
	case hasAmber:
		rep.Status = "amber"
		rep.Headline = "Review Needed — Changes Since Baseline"
		rep.Summary = fmt.Sprintf("%d unreviewed change(s) detected compared to your saved baseline.", len(rep.Changes))
	default:
		rep.Status = "green"
		rep.Headline = "All Clear — Matches Saved Baseline"
		rep.Summary = "No new exposures, scope shifts, firewall edits, or unexpected persistence entries detected since baseline."
	}
	return rep
}

func (e *Engine) loadBaseline() {
	data, err := os.ReadFile(e.paths.BaselineFile)
	if err != nil {
		return
	}
	var snap BaselineSnapshot
	if err := json.Unmarshal(data, &snap); err == nil && snap.CapturedAt != "" {
		e.baseline = &snap
	}
}

func (e *Engine) loadLeases() {
	data, err := os.ReadFile(e.paths.LeasesFile)
	if err != nil {
		e.leases = []PortLease{}
		return
	}
	var ls []PortLease
	if err := json.Unmarshal(data, &ls); err == nil {
		e.leases = ls
	}
}

func (e *Engine) StartLease(req struct {
	RuleID       string `json:"ruleId"`
	FirewallRule string `json:"firewallRule"`
	Label        string `json:"label"`
	Port         int    `json:"port"`
	Protocol     string `json:"protocol"`
	Scope        string `json:"scope"`
	DurationMin  int    `json:"durationMin"`
}) (PortLease, error) {
	if req.DurationMin < 1 || req.DurationMin > 24*60 {
		return PortLease{}, errors.New("duration must be between 1 and 1440 minutes")
	}
	if req.Port < 1 || req.Port > 65535 {
		return PortLease{}, errors.New("port must be 1..65535")
	}
	proto := strings.ToUpper(strings.TrimSpace(req.Protocol))
	if proto != "TCP" && proto != "UDP" {
		proto = "TCP"
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "LAN"
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = fmt.Sprintf("Port %d/%s", req.Port, proto)
	}
	now := time.Now()
	exp := now.Add(time.Duration(req.DurationMin) * time.Minute)
	lease := PortLease{
		ID:           "lease-" + randomShortID(),
		RuleID:       req.RuleID,
		FirewallRule: req.FirewallRule,
		Label:        label,
		Port:         req.Port,
		Protocol:     proto,
		Scope:        scope,
		CreatedAt:    now.Format(time.RFC3339),
		ExpiresAt:    exp.Format(time.RFC3339),
		DurationMin:  req.DurationMin,
		RemainingSec: int64(req.DurationMin * 60),
		Status:       "active",
	}

	e.mu.Lock()
	e.leases = append(e.leases, lease)
	_ = saveJSONAtomic(e.paths.LeasesFile, e.leases)
	e.appendLogLocked("LEASE", "lease", fmt.Sprintf("Started %dm Dev Port Lease for %s (port %d/%s, %s)", req.DurationMin, label, req.Port, proto, scope))
	e.mu.Unlock()
	e.TriggerRefresh()
	return lease, nil
}

func (e *Engine) LeaseAction(id, action string) (PortLease, error) {
	e.mu.Lock()
	idx := -1
	for i := range e.leases {
		if e.leases[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		e.mu.Unlock()
		return PortLease{}, errors.New("lease not found")
	}
	l := e.leases[idx]
	e.mu.Unlock()

	var err error
	switch action {
	case "extend":
		base := time.Now()
		if exp, perr := time.Parse(time.RFC3339, l.ExpiresAt); perr == nil && exp.After(base) {
			base = exp
		}
		newExp := base.Add(time.Hour)
		l.ExpiresAt = newExp.Format(time.RFC3339)
		l.DurationMin += 60
		l.RemainingSec = int64(time.Until(newExp).Seconds())
		l.Status = "active"
		e.LogEvent("LEASE", "lease", fmt.Sprintf("Extended Dev Port Lease +1 hr: %s", l.Label))
	case "revoke":
		if l.FirewallRule != "" {
			if fwErr := e.platform.ToggleFirewallRule(l.FirewallRule, false); fwErr != nil {
				err = fwErr
				e.LogEvent("WARN", "lease", fmt.Sprintf("Lease revoked locally, firewall disable failed: %v", fwErr))
			}
		}
		l.Status = "revoked"
		l.RemainingSec = 0
		l.AutoRevoked = true
		e.LogEvent("LEASE", "lease", fmt.Sprintf("Revoked Dev Port Lease: %s (port %d/%s)", l.Label, l.Port, l.Protocol))
	case "promote":
		l.Status = "promoted"
		l.RemainingSec = 0
		// Promote to ecosystem rules.json if matching rule isn't present yet
		e.mu.Lock()
		found := false
		for i := range e.rules.EcosystemRules {
			if e.rules.EcosystemRules[i].ID == l.RuleID || strings.EqualFold(e.rules.EcosystemRules[i].Name, l.Label) {
				if !containsInt(e.rules.EcosystemRules[i].Ports, l.Port) {
					e.rules.EcosystemRules[i].Ports = append(e.rules.EcosystemRules[i].Ports, l.Port)
				}
				e.rules.EcosystemRules[i].Trusted = true
				e.rules.EcosystemRules[i].Enabled = true
				e.rules.EcosystemRules[i].UpdatedAt = time.Now().Format(time.RFC3339)
				found = true
				break
			}
		}
		if !found {
			e.rules.EcosystemRules = append(e.rules.EcosystemRules, EcosystemRule{
				ID:            "promoted-" + randomShortID(),
				Name:          l.Label,
				Category:      "ecosystem",
				Description:   "Promoted from temporary Dev Port Lease.",
				Ports:         []int{l.Port},
				Protocol:      l.Protocol,
				AllowedScopes: []string{"Loopback", l.Scope},
				Direction:     "Inbound",
				Enabled:       true,
				Trusted:       true,
				FirewallRef:   l.FirewallRule,
				UpdatedAt:     time.Now().Format(time.RFC3339),
			})
		}
		_ = saveJSONAtomic(e.paths.RulesFile, e.rules)
		e.mu.Unlock()
		e.LogEvent("LEASE", "lease", fmt.Sprintf("Promoted Dev Port Lease to Permanent Trusted: %s (port %d/%s)", l.Label, l.Port, l.Protocol))
	default:
		return PortLease{}, errors.New("unknown lease action")
	}

	e.mu.Lock()
	e.leases[idx] = l
	_ = saveJSONAtomic(e.paths.LeasesFile, e.leases)
	e.diff = e.evaluateDiffLocked(time.Now())
	e.trafficLight = e.diff.Status
	e.headline = e.diff.Headline
	e.summary = e.diff.Summary
	e.mu.Unlock()
	e.TriggerRefresh()
	return l, err
}

func (e *Engine) loadEvents() {
	data, err := os.ReadFile(e.paths.EventLogFile)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev EventLogEntry
		if json.Unmarshal([]byte(line), &ev) == nil {
			e.events = append(e.events, ev)
		}
	}
}

func (e *Engine) LogEvent(level, source, msg string) {
	e.mu.Lock()
	e.appendLogLocked(level, source, msg)
	e.mu.Unlock()
}

func (e *Engine) appendLogLocked(level, source, msg string) {
	ev := EventLogEntry{
		ID:        randomShortID(),
		Timestamp: time.Now().Format(time.RFC3339),
		Level:     strings.ToUpper(level),
		Source:    source,
		Message:   msg,
	}
	e.events = append(e.events, ev)
	if len(e.events) > 500 {
		e.events = e.events[len(e.events)-500:]
	}
	if b, err := json.Marshal(ev); err == nil {
		if fi, statErr := os.Stat(e.paths.EventLogFile); statErr == nil && fi.Size() > 1024*1024 {
			_ = os.Remove(e.paths.EventLogFile)
		}
		if f, oerr := os.OpenFile(e.paths.EventLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); oerr == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
}

func (e *Engine) GetOverview() OverviewPayload {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	host, _ := os.Hostname()

	e.mu.RLock()
	defer e.mu.RUnlock()

	var inbound, outbound, openPorts, exposed int
	for _, c := range e.connections {
		if c.State == "LISTENING" || (c.Protocol == "UDP" && c.RemotePort == 0 && c.LocalPort > 0) {
			openPorts++
			if c.Scope == "LAN" || c.Scope == "WAN" {
				exposed++
			}
		} else if c.Direction == "Inbound" {
			inbound++
		} else {
			outbound++
		}
	}

	var activeLeases, expiredLeases []PortLease
	for _, l := range e.leases {
		if l.Status == "active" || l.Status == "expiring" {
			activeLeases = append(activeLeases, l)
		} else if l.Status == "expired" {
			expiredLeases = append(expiredLeases, l)
		}
	}

	kpi := KPISummary{
		TotalConnections: len(e.connections),
		InboundCount:     inbound,
		OutboundCount:    outbound,
		OpenPorts:        openPorts,
		ExposedPorts:     exposed,
		DropsLast1h:      e.dropLog.DropsLast1h,
		DropsAvailable:   e.dropLog.Enabled && e.dropLog.Readable,
	}
	if scan := e.cleaner.LastScan(); scan != nil {
		kpi.CleanerScanned = true
		kpi.ReclaimSafeBytes = scan.SafeBytes
		kpi.ReclaimCautBytes = scan.CautionBytes
	}

	trayState := e.trafficLight
	if e.settings.AlertsPaused {
		trayState = "paused"
	}

	meta := SystemMeta{
		AppName:         AppName,
		Version:         AppVersion,
		Platform:        e.platform.Name(),
		HostName:        host,
		OSLabel:         e.platform.OSLabel(),
		IsAdmin:         e.platform.IsAdmin(),
		DemoMode:        e.platform.DemoMode(),
		DemoNote:        e.platform.DemoNote(),
		GoVersion:       runtime.Version(),
		WindowMode:      e.platform.WindowMode(),
		WebView2Found:   e.platform.WebView2Found(),
		SelfPID:         os.Getpid(),
		AllocMB:         float64(ms.Alloc) / (1024 * 1024),
		SysMB:           float64(ms.Sys) / (1024 * 1024),
		RSSMB:           e.platform.SelfRSSMB(),
		UptimeSec:       int64(time.Since(e.startedAt).Seconds()),
		ListenAddr:      e.listenAddr,
		DataDir:         e.paths.BaseDir,
		ConfigFile:      e.paths.RulesFile,
		AdminMissingOps: e.platform.AdminMissingOps(),
	}

	return OverviewPayload{
		Meta:             meta,
		Settings:         e.settings,
		Network:          e.netStatus,
		Sparkline:        append([]TrafficSample(nil), e.sparkline...),
		TrafficLight:     e.trafficLight,
		Headline:         e.headline,
		Summary:          e.summary,
		Diff:             e.diff,
		KPI:              kpi,
		ActiveLeases:     nonNilLeases(activeLeases),
		ExpiredLeases:    nonNilLeases(expiredLeases),
		LastScanAt:       e.lastScanAt,
		LivePaused:       e.livePaused,
		TrayState:        trayState,
		UnreadAlerts:     e.unreadAlerts,
		DropLogEnabled:   e.dropLog.Enabled,
		DropLogSupported: e.dropLog.Supported,
	}
}

func (e *Engine) GetRadar() RadarPayload {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var in, out, lis, exp int
	for _, c := range e.connections {
		if c.State == "LISTENING" {
			lis++
			if c.Scope == "LAN" || c.Scope == "WAN" {
				exp++
			}
		} else if c.Direction == "Inbound" {
			in++
		} else {
			out++
		}
	}
	return RadarPayload{
		UpdatedAt:   e.lastScanAt,
		Connections: append([]ConnectionEntry(nil), e.connections...),
		Inbound:     in,
		Outbound:    out,
		Listening:   lis,
		Exposed:     exp,
	}
}

func (e *Engine) GetFirewall() FirewallPayload {
	e.mu.RLock()
	defer e.mu.RUnlock()
	buckets := map[string]int{
		"ecosystem":    0,
		"windows-core": 0,
		"third-party":  0,
		"unknown":      0,
	}
	for _, r := range e.firewall {
		buckets[r.Bucket]++
	}
	return FirewallPayload{
		UpdatedAt: e.lastScanAt,
		Rules:     append([]FirewallRuleEntry(nil), e.firewall...),
		Buckets:   buckets,
		Leases:    nonNilLeases(e.leases),
		Supported: e.fwSupported,
		Note:      e.fwNote,
	}
}

func (e *Engine) GetSignals() AttackSignalsPayload {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return AttackSignalsPayload{
		UpdatedAt:   e.lastScanAt,
		Diff:        e.diff,
		Persistence: append([]PersistenceItem(nil), e.persistence...),
		DNS:         append([]DNSEntry(nil), e.dnsCache...),
		DropLog:     e.dropLog,
		Note:        e.platform.DemoNote(),
	}
}

func (e *Engine) GetEvents() []EventLogEntry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make([]EventLogEntry, len(e.events))
	copy(cp, e.events)
	return cp
}

func (e *Engine) GetRules() RulesConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.rules
}

func (e *Engine) SaveRules(cfg RulesConfig) error {
	if err := validateRules(cfg); err != nil {
		return err
	}
	if err := saveJSONAtomic(e.paths.RulesFile, cfg); err != nil {
		return err
	}
	e.mu.Lock()
	e.rules = cfg
	e.appendLogLocked("INFO", "rules", fmt.Sprintf("Saved config/rules.json (%d ecosystem rules, %d cleaner rules)", len(cfg.EcosystemRules), len(cfg.CleanerRules)))
	e.mu.Unlock()
	e.TriggerRefresh()
	return nil
}

func (e *Engine) UpdateSettings(s Settings) error {
	s.Normalize()
	e.mu.Lock()
	prevStart := e.settings.StartWithWindows
	e.settings = s
	_ = saveJSONAtomic(e.paths.SettingsFile, s)
	status, head, paused := e.trafficLight, e.headline, s.AlertsPaused
	e.mu.Unlock()

	if prevStart != s.StartWithWindows {
		exe, _ := os.Executable()
		if err := e.platform.SetStartWithWindows(s.StartWithWindows, exe); err != nil {
			e.LogEvent("WARN", "settings", fmt.Sprintf("Failed to update Start with Windows: %v", err))
		}
	}
	e.platform.UpdateTrayStatus(status, fmt.Sprintf("%s — %s", AppName, head), paused)
	e.LogEvent("INFO", "settings", "Updated application settings")
	return nil
}

func (e *Engine) SetPaused(livePaused bool) {
	e.mu.Lock()
	e.livePaused = livePaused
	e.mu.Unlock()
	if livePaused {
		e.LogEvent("INFO", "radar", "Live polling paused by user")
	} else {
		e.LogEvent("INFO", "radar", "Live polling resumed")
		e.TriggerRefresh()
	}
}

func (e *Engine) ToggleAlertsPaused() bool {
	e.mu.Lock()
	e.settings.AlertsPaused = !e.settings.AlertsPaused
	paused := e.settings.AlertsPaused
	_ = saveJSONAtomic(e.paths.SettingsFile, e.settings)
	status, head := e.trafficLight, e.headline
	e.mu.Unlock()
	e.platform.UpdateTrayStatus(status, fmt.Sprintf("%s — %s", AppName, head), paused)
	if paused {
		e.LogEvent("INFO", "alerts", "Tray & toast alerts paused")
	} else {
		e.LogEvent("INFO", "alerts", "Tray & toast alerts resumed")
	}
	return paused
}

func (e *Engine) RecordUIPing() {
	e.uiSeenMu.Lock()
	e.uiSeen = true
	e.uiLastPing = time.Now()
	e.uiSeenMu.Unlock()
}

func (e *Engine) BuildExport() SnapshotExport {
	return SnapshotExport{
		AppName:     AppName,
		Version:     AppVersion,
		ExportedAt:  time.Now().Format(time.RFC3339),
		Overview:    e.GetOverview(),
		Connections: e.GetRadar().Connections,
		Firewall:    e.GetFirewall().Rules,
		Signals:     e.GetSignals(),
		Events:      e.GetEvents(),
	}
}

// --- Shared classification helpers ---

func classifyIPScope(ip string) string {
	ip = strings.TrimSpace(strings.Trim(ip, "[]"))
	if ip == "" || ip == "*" {
		return "LAN"
	}
	if ip == "0.0.0.0" || ip == "::" || strings.EqualFold(ip, "any") {
		return "LAN"
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "LAN"
	}
	if parsed.IsLoopback() {
		return "Loopback"
	}
	if parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() || parsed.IsMulticast() {
		return "LAN"
	}
	if parsed.IsUnspecified() {
		return "LAN"
	}
	return "WAN"
}

func classifyProcessBucket(procName, procPath string, port int, rules RulesConfig) (bucket, label, matchedRuleID string) {
	lowName := strings.ToLower(strings.TrimSpace(procName))
	lowPath := strings.ToLower(strings.TrimSpace(procPath))

	for _, r := range rules.EcosystemRules {
		if !r.Enabled || !r.Trusted {
			continue
		}
		for _, pn := range r.ProcessNames {
			if pn != "" && (lowName == strings.ToLower(pn) || strings.HasPrefix(lowName, strings.ToLower(strings.TrimSuffix(pn, ".exe")))) {
				return "ecosystem", r.Name, r.ID
			}
		}
		for _, pc := range r.PathContains {
			if pc != "" && lowPath != "" && strings.Contains(lowPath, strings.ToLower(pc)) {
				return "ecosystem", r.Name, r.ID
			}
		}
		if port > 0 && containsInt(r.Ports, port) {
			return "ecosystem", r.Name, r.ID
		}
	}

	for _, core := range rules.WindowsCoreApps {
		if lowName == strings.ToLower(core) {
			return "windows-core", "Windows Core", ""
		}
	}

	if lowName == "" || lowName == "unknown" || strings.HasPrefix(lowName, "pid ") {
		return "unknown", "Unknown / Review", ""
	}
	if strings.Contains(lowPath, `\temp\`) || strings.Contains(lowPath, `\downloads\`) || strings.Contains(lowPath, "/tmp/") {
		return "unknown", "Unknown / Review", ""
	}
	return "third-party", "Third-Party App", ""
}

func scopeRank(scope string) int {
	switch scope {
	case "Loopback":
		return 1
	case "LAN":
		return 2
	case "WAN":
		return 3
	default:
		return 0
	}
}

func containsInt(slice []int, v int) bool {
	for _, x := range slice {
		if x == v {
			return true
		}
	}
	return false
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

func mapKeysSorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func nonNilLeases(in []PortLease) []PortLease {
	if in == nil {
		return []PortLease{}
	}
	return in
}

func topCounts(m map[string]int, limit int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Label: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Label < items[j].Label
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
