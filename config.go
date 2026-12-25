package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// AppName is the single configurable constant controlling the product name across
// the backend, window titles, tray tooltip, shortcuts, logs, and exported reports.
const (
	AppName        = "PC Pulse Guard"
	AppShortName   = "PCPulseGuard"
	AppVersion     = "1.0.0"
	AppMutexName   = `Local\PCPulseGuard_SingleInstance_v1`
	AppWindowClass = "PCPulseGuardTrayWnd_v1"
	TokenHeader    = "X-PCPG-Token"
)

//go:embed config/rules.json
var embeddedDefaultRules []byte

// AppPaths holds resolved on-disk locations for config, state, quarantine, and logs.
type AppPaths struct {
	BaseDir        string `json:"baseDir"`
	ConfigDir      string `json:"configDir"`
	DataDir        string `json:"dataDir"`
	QuarantineDir  string `json:"quarantineDir"`
	IconDir        string `json:"iconDir"`
	RulesFile      string `json:"rulesFile"`
	SettingsFile   string `json:"settingsFile"`
	BaselineFile   string `json:"baselineFile"`
	LeasesFile     string `json:"leasesFile"`
	ManifestFile   string `json:"manifestFile"`
	EventLogFile   string `json:"eventLogFile"`
	BrowserProfile string `json:"browserProfile"`
}

// resolvePaths prefers portable mode beside the executable when writable,
// falling back to %LOCALAPPDATA%\PCPulseGuard (Windows) or ~/.local/share (Linux).
func resolvePaths(overrideBase string) (AppPaths, error) {
	var base string
	if overrideBase != "" {
		abs, err := filepath.Abs(overrideBase)
		if err != nil {
			return AppPaths{}, err
		}
		base = abs
	} else {
		exe, err := os.Executable()
		exeDir := "."
		if err == nil {
			exeDir = filepath.Dir(exe)
		}
		// If running out of a dist/ folder or writable portable folder, keep data beside exe.
		if isDirWritable(exeDir) && !strings.Contains(strings.ToLower(exeDir), string(filepath.Separator)+"program files") {
			base = exeDir
		} else if runtime.GOOS == "windows" {
			lad := os.Getenv("LOCALAPPDATA")
			if lad == "" {
				lad = exeDir
			}
			base = filepath.Join(lad, AppShortName)
		} else {
			home, _ := os.UserHomeDir()
			if home == "" {
				home = "/tmp"
			}
			base = filepath.Join(home, ".local", "share", strings.ToLower(AppShortName))
		}
	}

	p := AppPaths{
		BaseDir:        base,
		ConfigDir:      filepath.Join(base, "config"),
		DataDir:        filepath.Join(base, "data"),
		QuarantineDir:  filepath.Join(base, "_quarantine"),
		IconDir:        filepath.Join(base, "data", "icons"),
		RulesFile:      filepath.Join(base, "config", "rules.json"),
		SettingsFile:   filepath.Join(base, "data", "settings.json"),
		BaselineFile:   filepath.Join(base, "data", "baseline.json"),
		LeasesFile:     filepath.Join(base, "data", "leases.json"),
		ManifestFile:   filepath.Join(base, "_quarantine", "manifest.json"),
		EventLogFile:   filepath.Join(base, "data", "events.jsonl"),
		BrowserProfile: filepath.Join(base, "data", "ui-profile"),
	}

	for _, dir := range []string{p.ConfigDir, p.DataDir, p.QuarantineDir, p.IconDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return AppPaths{}, fmt.Errorf("create dir %s: %w", dir, err)
		}
	}
	return p, nil
}

func isDirWritable(dir string) bool {
	testPath := filepath.Join(dir, fmt.Sprintf(".pcpg-write-test-%d", time.Now().UnixNano()))
	f, err := os.OpenFile(testPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(testPath)
	return true
}

// DefaultSettings returns conservative, read-only-first defaults.
func DefaultSettings() Settings {
	return Settings{
		StartWithWindows:      false,
		MinimizeToTray:        true,
		InternetConnectAlert:  true,
		TrayToastAlerts:       true,
		EndOfDayReminder:      false,
		PollIntervalSec:       5,
		QuarantineRetentionHr: 48,
		QuarantineDiskCapMB:   2048,
		Theme:                 "dark",
		Port:                  0, // Ephemeral localhost port
		FirstRunCompleted:     false,
		AlertsPaused:          false,
	}
}

func loadSettings(path string) Settings {
	s := DefaultSettings()
	data, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	_ = json.Unmarshal(data, &s)
	s.Normalize()
	return s
}

func (s *Settings) Normalize() {
	switch s.PollIntervalSec {
	case 0, 2, 5, 15:
	default:
		s.PollIntervalSec = 5
	}
	switch s.QuarantineRetentionHr {
	case 24, 48, 72:
	default:
		s.QuarantineRetentionHr = 48
	}
	if s.QuarantineDiskCapMB < 64 {
		s.QuarantineDiskCapMB = 256
	}
	if s.QuarantineDiskCapMB > 51200 {
		s.QuarantineDiskCapMB = 51200
	}
	if s.Theme != "light" && s.Theme != "dark" {
		s.Theme = "dark"
	}
	if s.Port < 0 || s.Port > 65535 {
		s.Port = 0
	}
}

func saveJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// Windows rename fails if destination exists in rare cases; remove then rename.
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func loadOrInitRules(path string) (RulesConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return RulesConfig{}, err
		}
		var def RulesConfig
		if err := json.Unmarshal(embeddedDefaultRules, &def); err != nil {
			return RulesConfig{}, fmt.Errorf("parse embedded rules: %w", err)
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		_ = os.WriteFile(path, embeddedDefaultRules, 0o600)
		return def, nil
	}
	var cfg RulesConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return RulesConfig{}, fmt.Errorf("invalid rules.json: %w", err)
	}
	if err := validateRules(cfg); err != nil {
		return RulesConfig{}, err
	}
	return cfg, nil
}

func validateRules(cfg RulesConfig) error {
	if cfg.SchemaVersion < 1 {
		return errors.New("schemaVersion must be >= 1")
	}
	seenEco := make(map[string]bool)
	for _, r := range cfg.EcosystemRules {
		if strings.TrimSpace(r.ID) == "" {
			return errors.New("ecosystem rule missing id")
		}
		if seenEco[r.ID] {
			return fmt.Errorf("duplicate ecosystem rule id: %s", r.ID)
		}
		seenEco[r.ID] = true
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("ecosystem rule %s missing name", r.ID)
		}
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("ecosystem rule %s has invalid port %d", r.ID, p)
			}
		}
		proto := strings.ToUpper(strings.TrimSpace(r.Protocol))
		if proto != "" && proto != "TCP" && proto != "UDP" && proto != "ANY" {
			return fmt.Errorf("ecosystem rule %s has invalid protocol %q", r.ID, r.Protocol)
		}
	}
	seenClean := make(map[string]bool)
	for _, c := range cfg.CleanerRules {
		if strings.TrimSpace(c.ID) == "" {
			return errors.New("cleaner rule missing id")
		}
		if seenClean[c.ID] {
			return fmt.Errorf("duplicate cleaner rule id: %s", c.ID)
		}
		seenClean[c.ID] = true
		if strings.TrimSpace(c.Name) == "" {
			return fmt.Errorf("cleaner rule %s missing name", c.ID)
		}
		switch strings.ToLower(c.Risk) {
		case "low", "caution", "medium", "high":
		default:
			return fmt.Errorf("cleaner rule %s has invalid risk %q", c.ID, c.Risk)
		}
		if c.MinAgeHours < 0 {
			return fmt.Errorf("cleaner rule %s minAgeHours cannot be negative", c.ID)
		}
	}
	return nil
}
