package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	var (
		portFlag         = flag.Int("port", 0, "Preferred localhost port (0 = ephemeral)")
		dataDirFlag      = flag.String("data-dir", "", "Override portable data/config directory")
		noWindowFlag     = flag.Bool("no-window", false, "Start tray/server silently without opening dashboard window")
		noTrayFlag       = flag.Bool("no-tray", false, "Run headless without native tray loop (useful for testing)")
		installShortcuts = flag.Bool("install-shortcuts", false, "Generate icons and create Desktop & Start Menu shortcuts, then exit")
		demoWinData      = flag.Bool("demo-win-data", false, "On non-Windows hosts only: include labeled simulated Windows Firewall/Persistence sample data for UI preview")
		tokenOut         = flag.String("print-url", "", "Write authenticated localhost URL to stdout (or file) for automated testing")
	)
	flag.Parse()

	paths, err := resolvePaths(*dataDirFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s startup error: %v\n", AppName, err)
		os.Exit(1)
	}
	_ = writeIconFiles(paths.IconDir)

	platform := newPlatform(paths, *demoWinData)

	if *installShortcuts {
		exe, _ := os.Executable()
		if err := platform.CreateShortcuts(exe, filepath.Join(paths.IconDir, "app.ico")); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create shortcuts: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Single-instance check (ignored when explicitly overriding data-dir in isolated test runs)
	if *dataDirFlag == "" {
		isFirst, err := platform.AcquireSingleInstance()
		if err == nil && !isFirst {
			platform.NotifyExistingInstance()
			return
		}
		defer platform.ReleaseSingleInstance()
	}

	token, err := generateSessionToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Token generation error: %v\n", err)
		os.Exit(1)
	}

	engine, err := newEngine(paths, platform)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Engine init error: %v\n", err)
		os.Exit(1)
	}

	preferredPort := engine.settings.Port
	if *portFlag > 0 {
		preferredPort = *portFlag
	}

	var srv *Server
	quitFn := func() {
		engine.Stop()
		if srv != nil {
			srv.Close()
		}
		platform.StopTrayLoop()
	}

	srv, err = newServer(engine, token, preferredPort, quitFn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Server init error: %v\n", err)
		os.Exit(1)
	}

	srv.Start()
	engine.Start()

	if *tokenOut == "-" {
		fmt.Println(srv.URL(""))
	} else if *tokenOut != "" {
		_ = os.WriteFile(*tokenOut, []byte(srv.URL("")+"\n"), 0o600)
	}

	// Register tray callbacks before entering loop
	callbacks := TrayCallbacks{
		OnOpenDashboard: func(hashFrag string) {
			_ = platform.OpenDashboardWindow(srv.URL(hashFrag))
		},
		OnToggleAlerts: func() {
			engine.ToggleAlertsPaused()
		},
		OnRestartAdmin: func() {
			if err := platform.RestartAsAdmin(); err == nil {
				quitFn()
			}
		},
		OnQuit: quitFn,
		GetStatusLabel: func() (string, string, bool) {
			ov := engine.GetOverview()
			label := "Green — Matches Baseline"
			switch ov.TrafficLight {
			case "red":
				label = "Red — Action Required"
			case "amber":
				label = "Amber — Review Needed"
			}
			return ov.TrafficLight, label, ov.Settings.AlertsPaused
		},
		CanElevate: func() bool {
			return !platform.IsAdmin()
		},
	}

	if !*noTrayFlag {
		_ = platform.SetupTray(callbacks)
	}

	// Open dashboard immediately on launch unless --no-window is supplied
	if !*noWindowFlag {
		go func() {
			time.Sleep(150 * time.Millisecond)
			_ = platform.OpenDashboardWindow(srv.URL(""))
		}()
	}

	// Optional graceful auto-quit when MinimizeToTray is turned OFF and UI stops pinging.
	go func() {
		tk := time.NewTicker(3 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-engine.stopCh:
				return
			case <-tk.C:
				engine.mu.RLock()
				minTray := engine.settings.MinimizeToTray
				engine.mu.RUnlock()
				if minTray {
					continue
				}
				engine.uiSeenMu.Lock()
				seen := engine.uiSeen
				last := engine.uiLastPing
				engine.uiSeenMu.Unlock()
				if seen && time.Since(last) > 12*time.Second {
					engine.LogEvent("INFO", "core", "Dashboard window closed with Minimize to Tray disabled — exiting cleanly")
					quitFn()
					return
				}
			}
		}
	}()

	// Signal handler for clean exit (Ctrl+C / SIGTERM)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		quitFn()
	}()

	if !*noTrayFlag {
		platform.RunTrayLoop()
	} else {
		<-engine.stopCh
	}
	engine.Stop()
	srv.Close()
}
