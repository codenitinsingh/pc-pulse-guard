//go:build !windows

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type linuxPlatform struct {
	paths    AppPaths
	demoMode bool
	lockFile *os.File
	quitCh   chan struct{}
	mu       sync.Mutex
	dropOn   bool
	fwState  map[string]bool
}

func newPlatform(paths AppPaths, demoWinData bool) Platform {
	return &linuxPlatform{
		paths:    paths,
		demoMode: demoWinData,
		quitCh:   make(chan struct{}),
		fwState: map[string]bool{
			"SutraSwitch LAN Rule":      true,
			"AirBridge File Transfer":   true,
			"Local Dev Server (3000)":   true,
			"Unknown Telemetry Helper":  true,
		},
	}
}

func (p *linuxPlatform) Name() string        { return "linux" }
func (p *linuxPlatform) OSLabel() string     { return "Linux (Cross-Build & Verification Host)" }
func (p *linuxPlatform) IsAdmin() bool       { return os.Geteuid() == 0 }
func (p *linuxPlatform) DemoMode() bool      { return p.demoMode }
func (p *linuxPlatform) DemoNote() string {
	if p.demoMode {
		return "Simulated Windows sample data active (non-Windows verification host). On Windows 10/11, native Windows Firewall, Registry, Scheduled Tasks, and pfirewall.log APIs run directly."
	}
	return "Running native Linux socket/process telemetry. Windows-specific collectors (Windows Firewall, Registry Run, pfirewall.log) activate automatically on Windows 10/11."
}
func (p *linuxPlatform) WebView2Found() bool { return false }
func (p *linuxPlatform) WindowMode() string  { return "Browser / headless verification mode (Edge --app active on Windows)" }
func (p *linuxPlatform) AdminMissingOps() []string {
	if p.IsAdmin() {
		return nil
	}
	return []string{
		"Full process-to-socket owner mapping for root/system processes",
		"Windows Firewall rule edits (Windows 10/11)",
		"Automatic lease revocation via Windows Firewall (Windows 10/11)",
		"pfirewall.log toggle & read access (Windows 10/11)",
	}
}

func (p *linuxPlatform) SelfRSSMB() float64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return float64(pages*int64(os.Getpagesize())) / (1024 * 1024)
}

func (p *linuxPlatform) AcquireSingleInstance() (bool, error) {
	lockPath := filepath.Join(p.paths.DataDir, "instance.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return true, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return false, nil
	}
	p.lockFile = f
	return true, nil
}

func (p *linuxPlatform) ReleaseSingleInstance() {
	if p.lockFile != nil {
		_ = syscall.Flock(int(p.lockFile.Fd()), syscall.LOCK_UN)
		_ = p.lockFile.Close()
		p.lockFile = nil
	}
}

func (p *linuxPlatform) NotifyExistingInstance()                          {}
func (p *linuxPlatform) SetupTray(callbacks TrayCallbacks) error          { return nil }
func (p *linuxPlatform) UpdateTrayStatus(status, tooltip string, _ bool)  {}
func (p *linuxPlatform) ShowNotification(title, message, level string)    {}
func (p *linuxPlatform) RunTrayLoop()                                     { <-p.quitCh }
func (p *linuxPlatform) StopTrayLoop() {
	p.mu.Lock()
	select {
	case <-p.quitCh:
	default:
		close(p.quitCh)
	}
	p.mu.Unlock()
}
func (p *linuxPlatform) OpenDashboardWindow(targetURL string) error {
	if _, err := exec.LookPath("xdg-open"); err == nil {
		return exec.Command("xdg-open", targetURL).Start()
	}
	return nil
}
func (p *linuxPlatform) RestartAsAdmin() error {
	return errors.New("UAC elevation ('Restart as Administrator') runs natively on Windows 10/11")
}

func (p *linuxPlatform) GetNetworkStatus() NetworkStatus {
	ns := NetworkStatus{
		AdapterType: "Offline",
		AllLocalIPs: []string{},
		UpdatedAt:   time.Now().Format(time.RFC3339),
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
					continue
				}
				ns.AllLocalIPs = append(ns.AllLocalIPs, ipNet.IP.String())
				if !ns.Connected && ipNet.IP.To4() != nil {
					ns.Connected = true
					ns.LocalIP = ipNet.IP.String()
					ns.InterfaceName = iface.Name
					if strings.HasPrefix(iface.Name, "wl") {
						ns.AdapterType = "Wi-Fi"
					} else {
						ns.AdapterType = "Ethernet"
					}
				}
			}
		}
	}
	if !ns.Connected {
		// On isolated sandbox/loopback-only hosts, still reflect loopback status accurately
		ns.LocalIP = "127.0.0.1"
	}

	// Read /proc/net/dev byte totals
	f, err := os.Open("/proc/net/dev")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			if lineNo <= 2 {
				continue
			}
			parts := strings.SplitN(sc.Text(), ":", 2)
			if len(parts) != 2 {
				continue
			}
			name := strings.TrimSpace(parts[0])
			if name == "lo" {
				continue
			}
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				rx, _ := strconv.ParseUint(fields[0], 10, 64)
				tx, _ := strconv.ParseUint(fields[8], 10, 64)
				ns.RxBytesTotal += rx
				ns.TxBytesTotal += tx
			}
		}
	}
	return ns
}

func (p *linuxPlatform) GetProcesses() []ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []ProcessInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		name := strings.TrimSpace(string(comm))
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if name == "" && exe != "" {
			name = filepath.Base(exe)
		}
		out = append(out, ProcessInfo{PID: uint32(pid64), Name: name, Path: exe})
	}
	return out
}

func (p *linuxPlatform) buildInodePIDMap() map[string]ProcessInfo {
	res := make(map[string]ProcessInfo)
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return res
	}
	for _, e := range procs {
		if !e.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		info := ProcessInfo{PID: uint32(pid64), Name: strings.TrimSpace(string(comm)), Path: exe}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
				inode := link[8 : len(link)-1]
				res[inode] = info
			}
		}
	}
	return res
}

func (p *linuxPlatform) GetConnections(rules RulesConfig) []ConnectionEntry {
	inodeMap := p.buildInodePIDMap()
	unusual := make(map[int]bool)
	for _, up := range rules.UnusualPorts {
		unusual[up] = true
	}

	var out []ConnectionEntry
	out = append(out, parseProcNet("/proc/net/tcp", "TCP", false, inodeMap, unusual, rules)...)
	out = append(out, parseProcNet("/proc/net/tcp6", "TCP", true, inodeMap, unusual, rules)...)
	out = append(out, parseProcNet("/proc/net/udp", "UDP", false, inodeMap, unusual, rules)...)
	out = append(out, parseProcNet("/proc/net/udp6", "UDP", true, inodeMap, unusual, rules)...)

	if p.demoMode {
		out = append(out, demoConnections(rules, unusual)...)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].State == "LISTENING" && out[j].State != "LISTENING" {
			return true
		}
		if out[i].State != "LISTENING" && out[j].State == "LISTENING" {
			return false
		}
		return out[i].LocalPort < out[j].LocalPort
	})
	return out
}

func parseProcNet(path, proto string, isV6 bool, inodeMap map[string]ProcessInfo, unusual map[int]bool, rules RulesConfig) []ConnectionEntry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	var out []ConnectionEntry
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		lip, lp := parseHexAddrPort(fields[1], isV6)
		rip, rp := parseHexAddrPort(fields[2], isV6)
		stCode, _ := strconv.ParseUint(fields[3], 16, 8)
		state := linuxTCPState(byte(stCode))
		if proto == "UDP" && rp == 0 {
			state = "LISTENING"
		}
		inode := fields[9]
		pi := inodeMap[inode]
		name := pi.Name
		if name == "" {
			name = "system/restricted"
		}
		dir := "Outbound"
		if state == "LISTENING" {
			dir = "Listening"
		} else if rp > 49151 && lp < rp {
			dir = "Inbound"
		}
		scopeIP := rip
		if state == "LISTENING" || rip == "0.0.0.0" || rip == "::" {
			scopeIP = lip
		}
		scope := classifyIPScope(scopeIP)
		bucket, label, ruleID := classifyProcessBucket(name, pi.Path, lp, rules)
		out = append(out, ConnectionEntry{
			ID:            fmt.Sprintf("%s-%s-%d-%s-%d-%s", proto, lip, lp, rip, rp, inode),
			PID:           pi.PID,
			ProcessName:   name,
			ProcessPath:   pi.Path,
			Protocol:      proto,
			LocalIP:       lip,
			LocalPort:     lp,
			RemoteIP:      rip,
			RemotePort:    rp,
			Scope:         scope,
			State:         state,
			Direction:     dir,
			Category:      bucket,
			CategoryLabel: label,
			MatchedRule:   ruleID,
			AdminRequired: pi.PID == 0,
			UnusualPort:   unusual[lp] || (rp > 0 && unusual[rp]),
		})
	}
	return out
}

func parseHexAddrPort(s string, isV6 bool) (string, int) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return "0.0.0.0", 0
	}
	port64, _ := strconv.ParseUint(parts[1], 16, 16)
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "0.0.0.0", int(port64)
	}
	if !isV6 && len(raw) == 4 {
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), int(port64)
	}
	if isV6 && len(raw) == 16 {
		ip := make(net.IP, 16)
		for word := 0; word < 4; word++ {
			b := word * 4
			ip[b] = raw[b+3]
			ip[b+1] = raw[b+2]
			ip[b+2] = raw[b+1]
			ip[b+3] = raw[b]
		}
		return ip.String(), int(port64)
	}
	return "0.0.0.0", int(port64)
}

func linuxTCPState(s byte) string {
	switch s {
	case 0x01:
		return "ESTABLISHED"
	case 0x02:
		return "SYN_SENT"
	case 0x03:
		return "SYN_RCVD"
	case 0x04:
		return "FIN_WAIT1"
	case 0x05:
		return "FIN_WAIT2"
	case 0x06:
		return "TIME_WAIT"
	case 0x07:
		return "CLOSE"
	case 0x08:
		return "CLOSE_WAIT"
	case 0x09:
		return "LAST_ACK"
	case 0x0A:
		return "LISTENING"
	case 0x0B:
		return "CLOSING"
	default:
		return "OTHER"
	}
}

func demoConnections(rules RulesConfig, unusual map[int]bool) []ConnectionEntry {
	samples := []struct {
		pid         uint32
		name, path  string
		proto       string
		lip         string
		lp          int
		rip         string
		rp          int
		state, dir  string
		rx, tx      float64
	}{
		{4120, "SutraSwitch.exe", `C:\Tools\SutraSwitch\SutraSwitch.exe`, "TCP", "192.168.1.42", 8443, "0.0.0.0", 0, "LISTENING", "Listening", 0, 0},
		{5210, "AirBridge.exe", `C:\Tools\AirBridge\AirBridge.exe`, "TCP", "192.168.1.42", 9080, "192.168.1.19", 51422, "ESTABLISHED", "Inbound", 48200, 12800},
		{6104, "node.exe", `C:\Dev\projects\app\node.exe`, "TCP", "127.0.0.1", 5173, "0.0.0.0", 0, "LISTENING", "Listening", 0, 0},
		{2880, "svchost.exe", `C:\Windows\System32\svchost.exe`, "UDP", "0.0.0.0", 5353, "*", 0, "LISTENING", "Listening", 0, 0},
		{7740, "mystery_sync.exe", `C:\Users\Alex\AppData\Local\Temp\mystery_sync.exe`, "TCP", "0.0.0.0", 4444, "0.0.0.0", 0, "LISTENING", "Listening", 0, 0},
		{8832, "msedge.exe", `C:\Program Files (x86)\Microsoft\Edge\msedge.exe`, "TCP", "192.168.1.42", 52104, "142.250.193.78", 443, "ESTABLISHED", "Outbound", 124500, 18400},
		{9120, "ffmpeg.exe", `C:\Tools\ffmpeg\ffmpeg.exe`, "TCP", "127.0.0.1", 8188, "0.0.0.0", 0, "LISTENING", "Listening", 0, 0},
	}
	var out []ConnectionEntry
	for _, s := range samples {
		scopeIP := s.rip
		if s.state == "LISTENING" || s.rip == "*" || s.rip == "0.0.0.0" {
			scopeIP = s.lip
		}
		b, lbl, rid := classifyProcessBucket(s.name, s.path, s.lp, rules)
		out = append(out, ConnectionEntry{
			ID:            fmt.Sprintf("demo-%s-%d-%d", s.proto, s.pid, s.lp),
			PID:           s.pid,
			ProcessName:   s.name,
			ProcessPath:   s.path,
			Protocol:      s.proto,
			LocalIP:       s.lip,
			LocalPort:     s.lp,
			RemoteIP:      s.rip,
			RemotePort:    s.rp,
			Scope:         classifyIPScope(scopeIP),
			State:         s.state,
			Direction:     s.dir,
			RxBps:         s.rx,
			TxBps:         s.tx,
			Category:      b,
			CategoryLabel: lbl,
			MatchedRule:   rid,
			HighTraffic:   s.rx+s.tx > 50000,
			UnusualPort:   unusual[s.lp] || (s.rp > 0 && unusual[s.rp]),
		})
	}
	return out
}

func (p *linuxPlatform) GetFirewallRules(rules RulesConfig, leases []PortLease) ([]FirewallRuleEntry, bool, string) {
	var entries []FirewallRuleEntry
	p.mu.Lock()
	fwMap := make(map[string]bool, len(p.fwState))
	for k, v := range p.fwState {
		fwMap[k] = v
	}
	p.mu.Unlock()

	if p.demoMode {
		demo := []FirewallRuleEntry{
			{ID: "demo-fw-1", Name: "SutraSwitch LAN Rule", DisplayName: "SutraSwitch LAN Helper", Direction: "Inbound", Action: "Allow", Enabled: fwMap["SutraSwitch LAN Rule"], Profile: "Private", Protocol: "TCP", LocalPort: "8443", LocalAddress: "192.168.1.42", RemoteAddress: "LocalSubnet", Program: `C:\Tools\SutraSwitch\SutraSwitch.exe`, Scope: "LAN", ExposureLevel: "lan", Bucket: "ecosystem", Source: "firewall"},
			{ID: "demo-fw-2", Name: "AirBridge File Transfer", DisplayName: "AirBridge Wi-Fi Transfer", Direction: "Inbound", Action: "Allow", Enabled: fwMap["AirBridge File Transfer"], Profile: "Private", Protocol: "TCP", LocalPort: "9080", LocalAddress: "192.168.1.42", RemoteAddress: "LocalSubnet", Program: `C:\Tools\AirBridge\AirBridge.exe`, Scope: "LAN", ExposureLevel: "lan", Bucket: "ecosystem", Source: "firewall"},
			{ID: "demo-fw-3", Name: "Local Dev Server (3000)", DisplayName: "Antigravity Dev Preview", Direction: "Inbound", Action: "Allow", Enabled: fwMap["Local Dev Server (3000)"], Profile: "Private", Protocol: "TCP", LocalPort: "3000", LocalAddress: "127.0.0.1", RemoteAddress: "127.0.0.1", Program: `C:\Dev\node.exe`, Scope: "Loopback", ExposureLevel: "safe", Bucket: "ecosystem", Source: "firewall"},
			{ID: "demo-fw-4", Name: "CoreNet-DNS", DisplayName: "Core Networking - DNS (UDP-Out)", Direction: "Outbound", Action: "Allow", Enabled: true, Profile: "Any", Protocol: "UDP", LocalPort: "Any", RemotePort: "53", LocalAddress: "Any", RemoteAddress: "Any", Program: `C:\Windows\System32\svchost.exe`, Scope: "Loopback", ExposureLevel: "safe", Bucket: "windows-core", Source: "firewall"},
			{ID: "demo-fw-5", Name: "Edge-mDNS", DisplayName: "Microsoft Edge (mDNS-In)", Direction: "Inbound", Action: "Allow", Enabled: true, Profile: "Private", Protocol: "UDP", LocalPort: "5353", LocalAddress: "Any", RemoteAddress: "LocalSubnet", Program: `C:\Program Files (x86)\Microsoft\Edge\msedge.exe`, Scope: "LAN", ExposureLevel: "lan", Bucket: "third-party", Source: "firewall"},
			{ID: "demo-fw-6", Name: "Unknown Telemetry Helper", DisplayName: "Mystery Sync Inbound", Direction: "Inbound", Action: "Allow", Enabled: fwMap["Unknown Telemetry Helper"], Profile: "Public, Private", Protocol: "TCP", LocalPort: "4444", LocalAddress: "0.0.0.0", RemoteAddress: "Any", Program: `C:\Users\Alex\AppData\Local\Temp\mystery_sync.exe`, Scope: "WAN", ExposureLevel: "public", Bucket: "unknown", Source: "firewall"},
		}
		entries = append(entries, demo...)
	}

	for _, er := range rules.EcosystemRules {
		ports := "Editable (unset)"
		if len(er.Ports) > 0 {
			var ps []string
			for _, pt := range er.Ports {
				ps = append(ps, strconv.Itoa(pt))
			}
			ports = strings.Join(ps, ",")
		}
		sc := strings.Join(er.AllowedScopes, "/")
		if sc == "" {
			sc = "Loopback"
		}
		exp := "safe"
		if strings.Contains(sc, "WAN") {
			exp = "public"
		} else if strings.Contains(sc, "LAN") {
			exp = "lan"
		}
		entries = append(entries, FirewallRuleEntry{
			ID:            "eco-cfg-" + er.ID,
			Name:          er.FirewallRef,
			DisplayName:   er.Name,
			Direction:     er.Direction,
			Action:        "Allow",
			Enabled:       er.Enabled,
			Profile:       "Ecosystem Config",
			Protocol:      er.Protocol,
			LocalPort:     ports,
			LocalAddress:  sc,
			Program:       strings.Join(er.ProcessNames, ", "),
			Scope:         sc,
			ExposureLevel: exp,
			Bucket:        "ecosystem",
			MatchedRuleID: er.ID,
			Source:        "ecosystem-config",
		})
	}
	return entries, p.demoMode, p.DemoNote()
}

func (p *linuxPlatform) ToggleFirewallRule(ruleName string, enable bool) error {
	if !p.demoMode {
		return errors.New("Windows Firewall management is only active on Windows 10/11")
	}
	p.mu.Lock()
	p.fwState[ruleName] = enable
	p.mu.Unlock()
	return nil
}

func (p *linuxPlatform) CreateBlockRule(displayName, program, remoteIP string, port int, protocol string) error {
	if !p.demoMode {
		return errors.New("Windows Firewall management is only active on Windows 10/11")
	}
	p.mu.Lock()
	p.fwState[displayName] = true
	p.mu.Unlock()
	return nil
}

func (p *linuxPlatform) GetPersistence() []PersistenceItem {
	if !p.demoMode {
		return []PersistenceItem{}
	}
	return []PersistenceItem{
		{ID: "demo-p1", Type: "registry-run", Location: `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`, Name: "AirBridge Tray", Command: `"C:\Tools\AirBridge\AirBridge.exe" --tray`, Enabled: true},
		{ID: "demo-p2", Type: "scheduled-task", Location: `\`, Name: "AdobeGCInvoker-1.0", Command: `C:\Program Files (x86)\Common Files\Adobe\AdobeGCClient\AGCInvokerUtility.exe`, Enabled: true},
		{ID: "demo-p3", Type: "registry-run", Location: `HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce`, Name: "TempUpdater", Command: `C:\Users\Alex\AppData\Local\Temp\mystery_sync.exe -silent`, Enabled: true, Suspicious: true, Reason: "Launches executable directly from user Temp directory"},
	}
}

func (p *linuxPlatform) GetDNSCache() []DNSEntry {
	if !p.demoMode {
		return []DNSEntry{}
	}
	return []DNSEntry{
		{Name: "localhost", Record: "A", Data: "127.0.0.1", TTL: 3600},
		{Name: "update.microsoft.com", Record: "A", Data: "20.190.159.10", TTL: 245},
		{Name: "relay-check.example.invalid", Record: "A", Data: "198.51.100.44", TTL: 30, Flagged: true},
	}
}

func (p *linuxPlatform) GetDropLog(prevOffset int64) (DropLogSummary, int64) {
	if p.demoMode {
		p.mu.Lock()
		enabled := p.dropOn
		p.mu.Unlock()
		if !enabled {
			return DropLogSummary{
				Supported:     true,
				Enabled:       false,
				Readable:      false,
				LogPath:       `C:\Windows\System32\LogFiles\Firewall\pfirewall.log (sample)`,
				Message:       "Simulated sample: Firewall drop logging is currently OFF. Click 'Enable Firewall Drop Logging' to preview live parsing.",
				TopRemoteIPs:  []CountItem{},
				TopPorts:      []CountItem{},
				Protocols:     []CountItem{},
				RecentEntries: []DropLogEntry{},
			}, 0
		}
		now := time.Now()
		return DropLogSummary{
			Supported:     true,
			Enabled:       true,
			Readable:      true,
			LogPath:       `C:\Windows\System32\LogFiles\Firewall\pfirewall.log (sample)`,
			DropsLast1h:   14,
			DropsLast24h:  82,
			SpikeDetected: false,
			TopRemoteIPs:  []CountItem{{Label: "198.51.100.44", Count: 7}, {Label: "203.0.113.19", Count: 4}, {Label: "192.0.2.88", Count: 3}},
			TopPorts:      []CountItem{{Label: "445/TCP", Count: 6}, {Label: "3389/TCP", Count: 5}, {Label: "5353/UDP", Count: 3}},
			Protocols:     []CountItem{{Label: "TCP", Count: 11}, {Label: "UDP", Count: 3}},
			RecentEntries: []DropLogEntry{
				{Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339), Action: "DROP", Protocol: "TCP", SrcIP: "198.51.100.44", DstIP: "192.168.1.42", SrcPort: "54822", DstPort: "445", Size: "52", Direction: "RECEIVE"},
				{Timestamp: now.Add(-7 * time.Minute).Format(time.RFC3339), Action: "DROP", Protocol: "TCP", SrcIP: "203.0.113.19", DstIP: "192.168.1.42", SrcPort: "49100", DstPort: "3389", Size: "52", Direction: "RECEIVE"},
				{Timestamp: now.Add(-15 * time.Minute).Format(time.RFC3339), Action: "DROP", Protocol: "UDP", SrcIP: "192.0.2.88", DstIP: "192.168.1.42", SrcPort: "5353", DstPort: "5353", Size: "128", Direction: "RECEIVE"},
			},
			LastParsedAt: now.Format(time.RFC3339),
		}, 1280
	}
	return DropLogSummary{
		Supported:     false,
		Enabled:       false,
		LogPath:       `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`,
		Message:       "Windows pfirewall.log monitoring runs natively on Windows 10/11.",
		TopRemoteIPs:  []CountItem{},
		TopPorts:      []CountItem{},
		Protocols:     []CountItem{},
		RecentEntries: []DropLogEntry{},
	}, 0
}

func (p *linuxPlatform) SetFirewallDropLogging(enable bool) error {
	if !p.demoMode {
		return errors.New("pfirewall.log toggle is only available on Windows 10/11")
	}
	p.mu.Lock()
	p.dropOn = enable
	p.mu.Unlock()
	return nil
}

func (p *linuxPlatform) OpenFileLocation(path string) error {
	dir := filepath.Dir(path)
	if _, err := exec.LookPath("xdg-open"); err == nil {
		return exec.Command("xdg-open", dir).Start()
	}
	return nil
}

func (p *linuxPlatform) OpenFolder(path string) error {
	if _, err := exec.LookPath("xdg-open"); err == nil {
		return exec.Command("xdg-open", path).Start()
	}
	return nil
}

func (p *linuxPlatform) KillProcess(pid uint32) error {
	proc, err := os.FindProcess(int(pid))
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}

func (p *linuxPlatform) SetStartWithWindows(enable bool, exePath string) error { return nil }
func (p *linuxPlatform) CreateShortcuts(exePath, iconPath string) error       { return nil }
func (p *linuxPlatform) IsReparsePoint(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink != 0
}
func (p *linuxPlatform) HidePath(path string) error { return nil }
func (p *linuxPlatform) ExpandEnvPath(raw string) string {
	home, _ := os.UserHomeDir()
	out := strings.ReplaceAll(raw, "%HOME%", home)
	out = strings.ReplaceAll(out, "$HOME", home)
	return out
}
func (p *linuxPlatform) ProtectedSystemRoots() []string {
	home, _ := os.UserHomeDir()
	roots := []string{"/bin", "/boot", "/etc", "/lib", "/lib64", "/sbin", "/sys", "/proc", "/usr", "/var"}
	if home != "" {
		roots = append(roots, filepath.Join(home, "Documents"), filepath.Join(home, "Desktop"))
	}
	return roots
}
