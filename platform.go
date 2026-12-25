package main

// Platform abstracts OS-specific monitoring, firewall, tray, and launcher operations.
// platform_windows.go provides native Win32/IP-Helper/Firewall implementations.
// platform_linux.go provides real Linux inspection plus optional demo-mode fixtures
// strictly for non-Windows UI preview/verification.
type Platform interface {
	Name() string
	OSLabel() string
	IsAdmin() bool
	DemoMode() bool
	DemoNote() string
	WebView2Found() bool
	WindowMode() string
	SelfRSSMB() float64
	AdminMissingOps() []string

	// Single-instance & lifecycle
	AcquireSingleInstance() (isFirst bool, err error)
	ReleaseSingleInstance()
	NotifyExistingInstance()
	SetupTray(callbacks TrayCallbacks) error
	UpdateTrayStatus(status string, tooltip string, alertsPaused bool)
	ShowNotification(title, message, level string)
	RunTrayLoop()
	StopTrayLoop()
	OpenDashboardWindow(url string) error
	RestartAsAdmin() error

	// Live telemetry
	GetNetworkStatus() NetworkStatus
	GetConnections(rules RulesConfig) []ConnectionEntry
	GetProcesses() []ProcessInfo
	GetFirewallRules(rules RulesConfig, leases []PortLease) (entries []FirewallRuleEntry, supported bool, note string)
	ToggleFirewallRule(ruleName string, enable bool) error
	CreateBlockRule(displayName, program, remoteIP string, port int, protocol string) error
	GetPersistence() []PersistenceItem
	GetDNSCache() []DNSEntry
	GetDropLog(prevOffset int64) (DropLogSummary, int64)
	SetFirewallDropLogging(enable bool) error

	// System actions
	OpenFileLocation(path string) error
	OpenFolder(path string) error
	KillProcess(pid uint32) error
	SetStartWithWindows(enable bool, exePath string) error
	CreateShortcuts(exePath, iconPath string) error
	IsReparsePoint(path string) bool
	HidePath(path string) error
	ExpandEnvPath(p string) string
	ProtectedSystemRoots() []string
}

// TrayCallbacks wires right-click tray menu clicks back into the app controller.
type TrayCallbacks struct {
	OnOpenDashboard func(hashFragment string)
	OnToggleAlerts  func()
	OnRestartAdmin  func()
	OnQuit          func()
	GetStatusLabel  func() (status string, label string, paused bool)
	CanElevate      func() bool
}
