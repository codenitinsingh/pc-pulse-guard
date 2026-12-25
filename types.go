package main

// Settings holds user-configurable dashboard and tray behavior.
type Settings struct {
	StartWithWindows      bool   `json:"startWithWindows"`
	MinimizeToTray        bool   `json:"minimizeToTray"`
	InternetConnectAlert  bool   `json:"internetConnectAlert"`
	TrayToastAlerts       bool   `json:"trayToastAlerts"`
	EndOfDayReminder      bool   `json:"endOfDayReminder"`
	PollIntervalSec       int    `json:"pollIntervalSec"` // 2, 5, 15, or 0 for manual
	QuarantineRetentionHr int    `json:"quarantineRetentionHr"`
	QuarantineDiskCapMB   int    `json:"quarantineDiskCapMB"`
	Theme                 string `json:"theme"`
	Port                  int    `json:"port"`
	FirstRunCompleted     bool   `json:"firstRunCompleted"`
	AlertsPaused          bool   `json:"alertsPaused"`
}

// RulesConfig maps cleanly to config/rules.json.
type RulesConfig struct {
	SchemaVersion   int             `json:"schemaVersion"`
	Description     string          `json:"description,omitempty"`
	EcosystemRules  []EcosystemRule `json:"ecosystemRules"`
	WindowsCoreApps []string        `json:"windowsCoreApps"`
	CleanerRules    []CleanerRule   `json:"cleanerRules"`
	ProjectPaths    []string        `json:"projectPaths,omitempty"`
	UnusualPorts    []int           `json:"unusualPorts,omitempty"`
}

// EcosystemRule defines a user-editable trusted local tool or temporary dev rule.
type EcosystemRule struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"` // e.g., "ecosystem", "dev", "media-ai"
	Description   string   `json:"description"`
	ProcessNames  []string `json:"processNames"`
	PathContains  []string `json:"pathContains,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	Protocol      string   `json:"protocol"` // TCP, UDP, ANY
	AllowedScopes []string `json:"allowedScopes"` // Loopback, LAN, WAN
	Direction     string   `json:"direction,omitempty"` // Inbound, Outbound, Both
	Enabled       bool     `json:"enabled"`
	Trusted       bool     `json:"trusted"`
	Notes         string   `json:"notes,omitempty"`
	FirewallRef   string   `json:"firewallRef,omitempty"`
	LeaseID       string   `json:"leaseId,omitempty"`
	UpdatedAt     string   `json:"updatedAt,omitempty"`
}

// CleanerRule defines an app-dependency-aware smart cleanup target.
type CleanerRule struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"` // temp, system, creative, browser, recovery
	Risk           string   `json:"risk"`     // low, caution, medium, high
	DefaultAction  string   `json:"defaultAction"` // preview, skip, ask, locked
	LockedByDef    bool     `json:"lockedByDefault"`
	Paths          []string `json:"paths"`
	Extensions     []string `json:"extensions,omitempty"` // optional filter, lowercase with dot
	MinAgeHours    int      `json:"minAgeHours"`
	LinkedApps     []string `json:"linkedApps,omitempty"` // process names triggering Active-App Lock
	AffectedApps   string   `json:"affectedApps"`
	ImpactWarning  string   `json:"impactWarning"`
	RecentCheck    bool     `json:"recentCheck,omitempty"`
	Enabled        bool     `json:"enabled"`
}

// NetworkStatus describes live adapter connectivity state.
type NetworkStatus struct {
	Connected     bool     `json:"connected"`
	AdapterType   string   `json:"adapterType"` // Wi-Fi, Ethernet, Offline, Virtual
	InterfaceName string   `json:"interfaceName"`
	LocalIP       string   `json:"localIp"`
	AllLocalIPs   []string `json:"allLocalIps"`
	RxBytesTotal  uint64   `json:"rxBytesTotal"`
	TxBytesTotal  uint64   `json:"txBytesTotal"`
	RxBps         float64  `json:"rxBps"`
	TxBps         float64  `json:"txBps"`
	UpdatedAt     string   `json:"updatedAt"`
}

// TrafficSample stores one point for the 60-second sparkline.
type TrafficSample struct {
	Timestamp string  `json:"ts"`
	RxBps     float64 `json:"rxBps"`
	TxBps     float64 `json:"txBps"`
}

// ConnectionEntry describes one active TCP/UDP socket with owning process metadata.
type ConnectionEntry struct {
	ID            string  `json:"id"`
	PID           uint32  `json:"pid"`
	ProcessName   string  `json:"processName"`
	ProcessPath   string  `json:"processPath"`
	Protocol      string  `json:"protocol"` // TCP, UDP
	LocalIP       string  `json:"localIp"`
	LocalPort     int     `json:"localPort"`
	RemoteIP      string  `json:"remoteIp"`
	RemotePort    int     `json:"remotePort"`
	RemoteHost    string  `json:"remoteHost"`
	Scope         string  `json:"scope"` // Loopback, LAN, WAN
	State         string  `json:"state"` // ESTABLISHED, LISTENING, etc.
	Direction     string  `json:"direction"` // Inbound, Outbound, Listening
	RxBps         float64 `json:"rxBps"`
	TxBps         float64 `json:"txBps"`
	Category      string  `json:"category"` // ecosystem, windows-core, third-party, unknown
	CategoryLabel string  `json:"categoryLabel"`
	MatchedRule   string  `json:"matchedRule,omitempty"`
	AdminRequired bool    `json:"adminRequired,omitempty"`
	HighTraffic   bool    `json:"highTraffic"`
	UnusualPort   bool    `json:"unusualPort"`
}

// FirewallRuleEntry describes a parsed Windows Firewall rule or listening exposure.
type FirewallRuleEntry struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	DisplayName   string   `json:"displayName"`
	Direction     string   `json:"direction"` // Inbound, Outbound
	Action        string   `json:"action"`    // Allow, Block
	Enabled       bool     `json:"enabled"`
	Profile       string   `json:"profile"` // Domain, Private, Public, Any
	Protocol      string   `json:"protocol"`
	LocalPort     string   `json:"localPort"`
	RemotePort    string   `json:"remotePort"`
	LocalAddress  string   `json:"localAddress"`
	RemoteAddress string   `json:"remoteAddress"`
	Program       string   `json:"program"`
	Scope         string   `json:"scope"` // Loopback, LAN, WAN
	ExposureLevel string   `json:"exposureLevel"` // safe, lan, public
	Bucket        string   `json:"bucket"` // ecosystem, windows-core, third-party, unknown
	MatchedRuleID string   `json:"matchedRuleId,omitempty"`
	Lease         *PortLease `json:"lease,omitempty"`
	Source        string   `json:"source"` // firewall, listening-port, ecosystem-config
	Tags          []string `json:"tags,omitempty"`
}

// PortLease represents a temporary time-limited dev/ecosystem exposure lease.
type PortLease struct {
	ID            string `json:"id"`
	RuleID        string `json:"ruleId,omitempty"`
	FirewallRule  string `json:"firewallRule,omitempty"`
	Label         string `json:"label"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"`
	Scope         string `json:"scope"`
	CreatedAt     string `json:"createdAt"`
	ExpiresAt     string `json:"expiresAt"`
	DurationMin   int    `json:"durationMin"`
	RemainingSec  int64  `json:"remainingSec"`
	Status        string `json:"status"` // active, expiring, expired, revoked, promoted
	AutoRevoked   bool   `json:"autoRevoked,omitempty"`
}

// PersistenceItem describes a Startup/Run entry or Scheduled Task.
type PersistenceItem struct {
	ID          string `json:"id"`
	Type        string `json:"type"` // registry-run, startup-folder, scheduled-task
	Location    string `json:"location"`
	Name        string `json:"name"`
	Command     string `json:"command"`
	Publisher   string `json:"publisher,omitempty"`
	Enabled     bool   `json:"enabled"`
	Suspicious  bool   `json:"suspicious,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// DNSEntry summarizes a cached DNS lookup.
type DNSEntry struct {
	Name      string `json:"name"`
	Record    string `json:"record"`
	Data      string `json:"data"`
	TTL       int    `json:"ttl"`
	Flagged   bool   `json:"flagged,omitempty"`
}

// DropLogSummary summarizes pfirewall.log dropped packet records.
type DropLogSummary struct {
	Supported      bool             `json:"supported"`
	Enabled        bool             `json:"enabled"`
	LogPath        string           `json:"logPath"`
	Readable       bool             `json:"readable"`
	Message        string           `json:"message,omitempty"`
	DropsLast1h    int              `json:"dropsLast1h"`
	DropsLast24h   int              `json:"dropsLast24h"`
	SpikeDetected  bool             `json:"spikeDetected"`
	TopRemoteIPs   []CountItem      `json:"topRemoteIps"`
	TopPorts       []CountItem      `json:"topPorts"`
	Protocols      []CountItem      `json:"protocols"`
	RecentEntries  []DropLogEntry   `json:"recentEntries"`
	LastParsedAt   string           `json:"lastParsedAt,omitempty"`
}

// DropLogEntry represents one dropped connection line from pfirewall.log.
type DropLogEntry struct {
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	Protocol  string `json:"protocol"`
	SrcIP     string `json:"srcIp"`
	DstIP     string `json:"dstIp"`
	SrcPort   string `json:"srcPort"`
	DstPort   string `json:"dstPort"`
	Size      string `json:"size"`
	Direction string `json:"direction"`
	Path      string `json:"path"`
}

// CountItem is a label + count pair for breakdowns.
type CountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// BaselineSnapshot represents saved known-good state in data/baseline.json.
type BaselineSnapshot struct {
	CapturedAt     string            `json:"capturedAt"`
	HostName       string            `json:"hostName"`
	ListeningPorts []string          `json:"listeningPorts"` // proto:ip:port:proc
	FirewallRules  []string          `json:"firewallRules"`  // name|dir|action|proto|port|addr|enabled
	Persistence    []string          `json:"persistence"`    // type|location|name|command
	OutboundApps   []string          `json:"outboundApps"`   // proc|port
	PortScopes     map[string]string `json:"portScopes"`     // proto:port -> Loopback/LAN/WAN
}

// DiffChange represents one detected deviation from baseline.
type DiffChange struct {
	ID          string `json:"id"`
	Category    string `json:"category"` // port, scope-shift, firewall, persistence, outbound, drop-spike, lease
	Severity    string `json:"severity"` // info, amber, red
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Timestamp   string `json:"timestamp"`
	Recommendation string `json:"recommendation"`
}

// DiffReport summarizes live state vs baseline.json.
type DiffReport struct {
	HasBaseline     bool         `json:"hasBaseline"`
	BaselineAt      string       `json:"baselineAt,omitempty"`
	EvaluatedAt     string       `json:"evaluatedAt"`
	Status          string       `json:"status"` // green, amber, red
	Headline        string       `json:"headline"`
	Summary         string       `json:"summary"`
	Changes         []DiffChange `json:"changes"`
	NewPorts        int          `json:"newPorts"`
	ScopeShifts     int          `json:"scopeShifts"`
	NewFirewall     int          `json:"newFirewall"`
	NewPersistence  int          `json:"newPersistence"`
	DropSpikes      int          `json:"dropSpikes"`
	ExpiringLeases  int          `json:"expiringLeases"`
}

// EventLogEntry is a timestamped record shown in the collapsible activity drawer.
type EventLogEntry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"` // INFO, WARN, ALERT, CLEAN, LEASE
	Source    string `json:"source"`
	Message   string `json:"message"`
}

// CleanerScanResult is the dry-run preview returned to the UI.
type CleanerScanResult struct {
	ScannedAt          string          `json:"scannedAt"`
	Mode               string          `json:"mode"` // full, eod
	TotalItems         int             `json:"totalItems"`
	TotalBytes         int64           `json:"totalBytes"`
	SafeBytes          int64           `json:"safeBytes"`
	CautionBytes       int64           `json:"cautionBytes"`
	LockedTargets      int             `json:"lockedTargets"`
	RunningApps        []string        `json:"runningApps"`
	Targets            []CleanerTarget `json:"targets"`
}

// CleanerTarget represents one evaluated rule group in the Cleaner preview.
type CleanerTarget struct {
	RuleID           string             `json:"ruleId"`
	Name             string             `json:"name"`
	Category         string             `json:"category"`
	Risk             string             `json:"risk"` // low, caution, medium, high
	DefaultAction    string             `json:"defaultAction"`
	Locked           bool               `json:"locked"`
	LockReason       string             `json:"lockReason,omitempty"`
	RunningMatched   []string           `json:"runningMatched,omitempty"`
	RequiresUnlock   bool               `json:"requiresUnlock"`
	ItemCount        int                `json:"itemCount"`
	TotalBytes       int64              `json:"totalBytes"`
	NewestFileAge    string             `json:"newestFileAge,omitempty"`
	NewestFileAt     string             `json:"newestFileAt,omitempty"`
	AffectedApps     string             `json:"affectedApps"`
	ImpactWarning    string             `json:"impactWarning"`
	ScannedPaths     []string           `json:"scannedPaths"`
	SampleFiles      []CleanerFileItem  `json:"sampleFiles"`
	SelectedDefault  bool               `json:"selectedDefault"`
}

// CleanerFileItem describes one file found during a dry-run scan.
type CleanerFileItem struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"sizeBytes"`
	ModTime   string `json:"modTime"`
	AgeHours  int    `json:"ageHours"`
	RuleID    string `json:"ruleId"`
	Category  string `json:"category"`
	Risk      string `json:"risk"`
	Recent    bool   `json:"recent"`
}

// QuarantineItem tracks a file moved into _quarantine/.
type QuarantineItem struct {
	ID             string `json:"id"`
	OriginalPath   string `json:"originalPath"`
	QuarantinePath string `json:"quarantinePath"`
	Timestamp      string `json:"timestamp"`
	ExpiresAt      string `json:"expiresAt"`
	SizeBytes      int64  `json:"sizeBytes"`
	Category       string `json:"category"`
	RuleID         string `json:"ruleId"`
	AppTag         string `json:"appTag"`
	Expired        bool   `json:"expired"`
	Missing        bool   `json:"missing"`
}

// QuarantineSummary reports current quarantine usage and items.
type QuarantineSummary struct {
	RetentionHours int              `json:"retentionHours"`
	DiskCapMB      int              `json:"diskCapMb"`
	TotalItems     int              `json:"totalItems"`
	TotalBytes     int64            `json:"totalBytes"`
	ExpiredCount   int              `json:"expiredCount"`
	Items          []QuarantineItem `json:"items"`
}

// ProcessInfo represents minimal info about a running process.
type ProcessInfo struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// SystemMeta describes host OS, privilege level, and live footprint.
type SystemMeta struct {
	AppName         string   `json:"appName"`
	Version         string   `json:"version"`
	Platform        string   `json:"platform"` // windows, linux
	HostName        string   `json:"hostName"`
	OSLabel         string   `json:"osLabel"`
	IsAdmin         bool     `json:"isAdmin"`
	DemoMode        bool     `json:"demoMode"`
	DemoNote        string   `json:"demoNote,omitempty"`
	GoVersion       string   `json:"goVersion"`
	WindowMode      string   `json:"windowMode"`
	WebView2Found   bool     `json:"webView2Found"`
	SelfPID         int      `json:"selfPid"`
	AllocMB         float64  `json:"allocMb"`
	SysMB           float64  `json:"sysMb"`
	RSSMB           float64  `json:"rssMb"`
	UptimeSec       int64    `json:"uptimeSec"`
	ListenAddr      string   `json:"listenAddr"`
	DataDir         string   `json:"dataDir"`
	ConfigFile      string   `json:"configFile"`
	AdminMissingOps []string `json:"adminMissingOps,omitempty"`
}

// OverviewPayload is returned by /api/status for fast polling.
type OverviewPayload struct {
	Meta             SystemMeta        `json:"meta"`
	Settings         Settings          `json:"settings"`
	Network          NetworkStatus     `json:"network"`
	Sparkline        []TrafficSample   `json:"sparkline"`
	TrafficLight     string            `json:"trafficLight"` // green, amber, red
	Headline         string            `json:"headline"`
	Summary          string            `json:"summary"`
	Diff             DiffReport        `json:"diff"`
	KPI              KPISummary        `json:"kpi"`
	ActiveLeases     []PortLease       `json:"activeLeases"`
	ExpiredLeases    []PortLease       `json:"expiredLeases"`
	LastScanAt       string            `json:"lastScanAt"`
	LivePaused       bool              `json:"livePaused"`
	TrayState        string            `json:"trayState"`
	UnreadAlerts     int               `json:"unreadAlerts"`
	DropLogEnabled   bool              `json:"dropLogEnabled"`
	DropLogSupported bool              `json:"dropLogSupported"`
}

// KPISummary holds the 4 dashboard hero metrics.
type KPISummary struct {
	TotalConnections int   `json:"totalConnections"`
	InboundCount     int   `json:"inboundCount"`
	OutboundCount    int   `json:"outboundCount"`
	OpenPorts        int   `json:"openPorts"`
	ExposedPorts     int   `json:"exposedPorts"` // LAN or WAN
	DropsLast1h      int   `json:"dropsLast1h"`
	DropsAvailable   bool  `json:"dropsAvailable"`
	ReclaimSafeBytes int64 `json:"reclaimSafeBytes"`
	ReclaimCautBytes int64 `json:"reclaimCautBytes"`
	CleanerScanned   bool  `json:"cleanerScanned"`
}

// RadarPayload is returned by /api/connections.
type RadarPayload struct {
	UpdatedAt   string            `json:"updatedAt"`
	Connections []ConnectionEntry `json:"connections"`
	Inbound     int               `json:"inbound"`
	Outbound    int               `json:"outbound"`
	Listening   int               `json:"listening"`
	Exposed     int               `json:"exposed"`
}

// FirewallPayload is returned by /api/firewall.
type FirewallPayload struct {
	UpdatedAt string              `json:"updatedAt"`
	Rules     []FirewallRuleEntry `json:"rules"`
	Buckets   map[string]int      `json:"buckets"`
	Leases    []PortLease         `json:"leases"`
	Supported bool                `json:"supported"`
	Note      string              `json:"note,omitempty"`
}

// AttackSignalsPayload is returned by /api/signals.
type AttackSignalsPayload struct {
	UpdatedAt   string            `json:"updatedAt"`
	Diff        DiffReport        `json:"diff"`
	Persistence []PersistenceItem `json:"persistence"`
	DNS         []DNSEntry        `json:"dns"`
	DropLog     DropLogSummary    `json:"dropLog"`
	Note        string            `json:"note,omitempty"`
}

// SnapshotExport bundles data for JSON/HTML report export.
type SnapshotExport struct {
	AppName     string               `json:"appName"`
	Version     string               `json:"version"`
	ExportedAt  string               `json:"exportedAt"`
	Overview    OverviewPayload      `json:"overview"`
	Connections []ConnectionEntry    `json:"connections"`
	Firewall    []FirewallRuleEntry  `json:"firewall"`
	Signals     AttackSignalsPayload `json:"signals"`
	Events      []EventLogEntry      `json:"events"`
}
