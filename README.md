<div align="center">

<img src="ui/icon.svg" alt="PC Pulse Guard Logo" width="76" height="76" />

# PC Pulse Guard

**Ultra-Lightweight, 100% Offline Local Security, Ecosystem & Smart-Cleanup Dashboard for Windows 10 / 11**

[![Go 1.24](https://img.shields.io/badge/Backend-Go_1.24_(Pure_Stdlib)-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev)
[![Platform](https://img.shields.io/badge/Platform-Windows_10_%2F_11_(x64)-0078D6?style=flat-square&logo=windows&logoColor=white)](#how-to-run-on-your-pc)
[![Frontend](https://img.shields.io/badge/Frontend-HTML5_%2F_CSS3_%2F_Vanilla_JS-10B981?style=flat-square)](#tech-stack--languages-kya-language-me-bana-hai)
[![Binary](https://img.shields.io/badge/Binary-6.9_MB_Single_.exe-F59E0B?style=flat-square)](#releases--downloads)
[![RAM](https://img.shields.io/badge/Idle_RAM-~11–13_MB_RSS-10B981?style=flat-square)](#why-this-stack-vs-alternatives)
[![License: MIT](https://img.shields.io/badge/License-MIT-38BDF8?style=flat-square)](LICENSE)

*Zero Electron. Zero Node.js runtime. Zero cloud telemetry. Zero console flash. Zero terminal commands for daily use.*

</div>

---

## Animated Workflow — What It Is, Who It's For & How It Works

<p align="center">
  <img src="docs/workflow.gif" alt="PC Pulse Guard animated end-to-end workflow showing what it is, target users, tech stack, tray launch, Dev Port Leases, baseline diff, pfirewall.log, and 48h Soft Quarantine" width="100%" />
</p>

> **Honest Security Framing:** PC Pulse Guard never claims to make any PC "100% attack-proof" or "guaranteed zero attacks." It gives you **clear, factual local visibility** into baseline matches, new/exposed listeners (`127.0.0.1` vs `0.0.0.0` / LAN / Public), Windows Firewall rules, startup persistence entries, dropped-packet spikes, and impact-aware soft-quarantine cleanup.

---

## Table of Contents

- [What Is PC Pulse Guard & Who Is It For?](#what-is-pc-pulse-guard--who-is-it-for)
- [Tech Stack & Languages (Kya Language Me Bana Hai?)](#tech-stack--languages-kya-language-me-bana-hai)
- [Complete System Mind Map](#complete-system-mind-map)
- [Dashboard Preview (Desktop & Portrait)](#dashboard-preview-desktop--portrait)
- [All 6 Core Modules in Detail](#all-6-core-modules-in-detail)
- [Standard User vs Administrator Mode](#standard-user-vs-administrator-mode)
- [How to Run on Your PC (Zero Commands Required)](#how-to-run-on-your-pc-zero-commands-required)
- [Daily Usage Workflow (Step-by-Step)](#daily-usage-workflow-step-by-step)
- [Project Folder Structure](#project-folder-structure)
- [Security & Safety Guardrails](#security--safety-guardrails)
- [Building From Source & Running Tests](#building-from-source--running-tests)
- [Documentation Index & Windows Smoke-Test Checklist](#documentation-index--windows-smoke-test-checklist)

---

## What Is PC Pulse Guard & Who Is It For?

**PC Pulse Guard** is a single-binary, offline-first Windows desktop utility that stays silently in your **System Tray** with a live **Green / Amber / Red traffic-light icon** and opens instantly into a fast, zero-bloat operations dashboard when clicked.

| Who It's Built For | Why It Matters |
| :--- | :--- |
| **Developers & Local AI Builders** | Spot when a dev server accidentally binds to `0.0.0.0` (LAN) instead of `127.0.0.1` (safe loopback). Whitelist Node, Python, Go, Vite, Ollama, Whisper, or FFmpeg and use **timed Dev Port Leases** (`1 hr`, `2 hrs`, `4 hrs`, Custom) so temporary LAN ports aren't forgotten open. |
| **Video Editors & Creative Users** | Uses **Active-App Cache Locks** to block cleanup whenever Adobe Premiere Pro, After Effects, Media Encoder, FFmpeg, or browsers are running. Explains accurately that clearing `Prefetch` (`.pf`) saves minimal space and slows launches slightly, whereas broken Premiere links usually come from `%TEMP%`, Media Cache, Auto-Save, or `Recent`. |
| **Mid-Range & Older/Low-Spec PCs** | Designed to feel snappy on **both** Ryzen 7 / 16 GB gaming laptops **and** older CPUs (Intel Core i5 6th Gen / Pentium G4400). No Electron, no heavy CSS blur/glassmorphism, and renderer RAM drops to `0 MB` whenever the window closes to the tray. |
| **Privacy-Minded & LAN Power Users** | Zero cloud calls, zero login walls, zero ads, zero telemetry. Separates trusted LAN tools (`SutraSwitch`, `AirBridge`) from Windows Core, third-party apps, and unknown executables running out of `Temp` or `Downloads`. |

---

## Tech Stack & Languages (Kya Language Me Bana Hai?)

PC Pulse Guard uses **only standard, compiled, zero-bloat technologies** — zero external Go modules, zero `npm` build pipeline, zero runtime frameworks:

| Layer | Language / Technology | Role in PC Pulse Guard |
| :--- | :--- | :--- |
| **Core Backend & HTTP API** | **Go 1.24** (Pure stdlib, `CGO_ENABLED=0`, zero deps) | Monitoring engine, baseline diff evaluator, Dev Port Lease timers, non-blocking reverse-DNS cache, dry-run cleaner & 48h quarantine manager, crypto-random auth middleware, multi-size `.ico` PNG-in-ICO generator. |
| **Windows Native Layer** | **Win32 API Syscalls** (`syscall.NewLazyDLL`) + **Hidden Parameterized PowerShell** | Native System Tray (`Shell_NotifyIconW`), single-instance lock (`CreateMutexW`), elevation check & UAC `"runas"` relaunch (`ShellExecuteW`), fast socket tables (`iphlpapi.dll` `GetExtendedTcpTable` / `GetExtendedUdpTable` / `GetIfTable`), process paths (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`), `TerminateProcess`, `FILE_ATTRIBUTE_REPARSE_POINT` & hidden `_quarantine/`. PowerShell scripts pass dynamic values **exclusively via env vars** (zero shell injection) with `CREATE_NO_WINDOW`. |
| **Linux Verification Layer** | **Go `!windows` build tag** (`/proc/net/*`, `/proc`) | Enables unit testing, API security verification, and live UI previews on Linux hosts (with optional `--demo-win-data` clearly labeled sample fixtures). Zero demo data runs on Windows. |
| **Frontend UI** | **Pure HTML5, CSS3, Vanilla JavaScript, Inline SVG, JSON** | Embedded directly inside the executable via Go `//go:embed ui/*`. Crisp Dark & Light themes using 1px borders and tabular monospace numbers. **No React, Vue, Next.js, Tailwind, Electron, Node.js, or CSS blur effects.** |
| **Window Wrapper** | **Edge / Chrome / Brave `--app=` Borderless Mode** | Launches the preinstalled Chromium/WebView2-class engine in standalone app mode with an isolated lightweight `--user-data-dir` (default browser fallback). Closing the window frees 100% of renderer RAM while the Go tray daemon stays resident. |
| **Configuration & Data** | **JSON & JSONL** | Editable `config/rules.json`, `data/settings.json`, `data/baseline.json`, `data/leases.json`, `data/events.jsonl`, and `_quarantine/manifest.json`. |
| **Packaging & Helpers** | **Bash** (`build.sh`), **PowerShell** (`Create-Shortcuts.ps1`), **VBScript** (optional silent wrapper) | Cross-compiles `PCPulseGuard.exe` (`-ldflags="-H=windowsgui -s -w"`) and provides optional one-time shortcut setup. |

### Why This Stack vs Alternatives

| Stack Option | Typical Idle Daemon RAM | Installer / Binary Size | End-User Runtime Needed | Console Flash Risk |
| :--- | :---: | :---: | :---: | :---: |
| **PC Pulse Guard (Go 1.24 + Win32 + Pure HTML/JS)** | **~11–13 MB RSS** (measured on Linux) | **6.9 MB single `.exe`** | **None** | **None** (`-H=windowsgui`) |
| Electron / Node.js | 150–400 MB | 80–160 MB | Bundled Chromium + Node | Low |
| Python + Tkinter/WebView | 40–80 MB | 25–60 MB bundled | Python interpreter | Medium unless wrapped |
| Rust + Tauri (unavailable here) | ~15–30 MB | ~6–12 MB | WebView2 + MinGW/MSVC | None |

---

## Complete System Mind Map

<p align="center">
  <img src="docs/mindmap.png" alt="PC Pulse Guard complete system mind map covering modules, languages, zero-command launch, security guardrails, attack signals, and Smart Cleaner" width="100%" />
</p>

### Interactive Mermaid Mind Map (GitHub Native)

```mermaid
mindmap
  root((PC Pulse Guard v1.0.0))
    What & Who For
      Developers & Local AI Builders
      Video Editors (Adobe / FFmpeg)
      Mid-Range & Older PCs
      Privacy & LAN Power Users
      Honest Baseline Framing
    Tech Stack
      Go 1.24 Pure Stdlib (CGO=0)
      Win32 Native Syscalls
      Hidden Env-Var PowerShell
      HTML5 + CSS3 + Vanilla JS
      Inline SVG + JSON Rules
    Zero-Command Launch
      Double-click PCPulseGuard.exe
      Zero CMD Flash (-H=windowsgui)
      Borderless Edge --app Window
      7-Action System Tray Menu
      Single-Instance Mutex Focus
      Non-Admin Banner + UAC Button
    Monitoring Views
      Overview Traffic-Light & KPIs
      60s Live Throughput Sparkline
      TCP/UDP Radar + rDNS Cache
      Firewall 4 Buckets & Scope Guide
      Timed Dev Port Leases
    Attack Signals
      data/baseline.json Diff Engine
      Loopback to LAN/WAN Scope Shifts
      HKCU/HKLM Run & Startup Tasks
      DNS Cache & Unusual Ports
      pfirewall.log Toggle & Drop Feed
      JSON & Standalone HTML Export
    Smart Cleaner
      Dry-Run Impact Preview
      Active-App Cache Lock
      Prefetch vs Media Cache Warnings
      Cache vs Cookies Separate Toggles
      48h Hidden _quarantine/
      Exact-Path Restore & EOD Guard
    Security Guardrails
      127.0.0.1 Binding Only
      256-bit X-PCPG-Token Header
      Host + Origin CSRF & CSP
      Canonical Path & Symlink Block
      Zero Shell Command Injection
```

---

## Dashboard Preview (Desktop & Portrait)

*Captured from the live compiled binary running on the Linux cross-build verification host (`--demo-win-data` sample Windows fixtures merged with real host sockets; zero simulated data runs on Windows).*

| Desktop Landscape (`1366 × 800` — Live Connection Radar) | Narrow Portrait (`768 × 1366` — Responsive Stacked Cards) |
| :---: | :---: |
| <img src="docs/preview-radar-desktop.png" alt="PC Pulse Guard desktop Radar view at 1366x800 showing all 10 columns and action buttons without clipping" width="100%" /> | <img src="docs/preview-radar-portrait.png" alt="PC Pulse Guard portrait Radar view at 768x1366 with bottom navigation bar and stacked cards" width="72%" /> |

---

## All 6 Core Modules in Detail

### 1. Overview (Live Pulse Home)
- **Traffic-Light Hero Banner:**
  - **Green:** *All Clear — Matches Saved Baseline*
  - **Amber:** *Review Needed* (new outbound/inbound app, new firewall rule, expiring lease, or no baseline yet)
  - **Red:** *Action Required* (unexpected `0.0.0.0`/LAN/Public listener, `Loopback → LAN/WAN` scope shift, firewall drop spike, or suspicious startup persistence)
- **Live Connectivity Strip:** Detects Wi-Fi / Ethernet / Offline state changes, adapter name, local IP, last scan timestamp, and current privilege badge.
- **4 Clickable KPI Cards:** Active Connections (In/Out split), Open/Exposed Ports (`LAN/WAN` count), Firewall Drops (last 1 hr or enable prompt), Reclaimable Space (Safe vs Caution dry-run split).
- **Live Throughput Sparkline:** Dual-series inline SVG (`↓ RX` / `↑ TX` bytes/sec over the last 60 seconds).
- **"What Changed Today?" Diff Card:** Quick preview + *Inspect Diff*, *Accept as New Baseline*, *Export Report*.
- **Quick Action Bar:** *Refresh Now*, *Pause Live Feed*, *Quick Safe Clean Preview*, *End-of-Day Check*, *Toggle Log Drawer*.

### 2. Live Process & Connection Radar
- Every active `TCP`/`UDP` socket with EXE/App name, full path (tooltip), PID, protocol, local/remote `IP:Port`, non-blocking cached reverse-DNS hostname, scope badge (`Loopback`, `LAN`, `WAN`), speed, state, and category tag.
- **Search (`Ctrl+K`)**, filter chips (`All`, `LAN/WAN Only`, `Listening`, `My Ecosystem`, `Unknown`, `High Traffic`), sortable headers, poll interval (`2s`, `5s`, `15s`, `Manual`), *Pause/Resume*.
- **Per-row actions:** *Copy IP/Port*, *Folder* (`explorer.exe /select`), *Trust* (opens Ecosystem Rule editor), *Block* (creates outbound firewall block rule with confirm modal), *End* (terminates PID with confirm modal).

### 3. Firewall, Ports & Ecosystem Reporter
- Categorizes active Windows Firewall rules and ecosystem configs into **4 count tabs:** *My Ecosystem (Trusted)*, *Windows Core*, *Third-Party*, *Unknown / Review*.
- **Inline Scope Guide & Tooltips:** Clearly distinguishes `127.0.0.1` (local PC only) vs `0.0.0.0` / `::` / `LocalSubnet` (LAN) vs `Public` (exposed).
- **Editable Starter Whitelist (`config/rules.json`):** Pre-populated editable entries for **SutraSwitch**, **AirBridge**, **Antigravity / Local Dev Servers**, and **FFmpeg / Whisper / Local AI Pipelines** — ports intentionally left editable (never invented hardcoded facts).
- **Visual Add/Edit Rule Modal** + **Raw JSON Editor** with both client-side and server-side schema validation.
- **Temporary Dev Port Leases:** Click *Temporary Lease* → `1 hr`, `2 hrs`, `4 hrs`, or custom minutes. Live ticking 1-second countdown renders on both the rule card and Home view. Expiry triggers a tray/toast alert and urgent banner with one-click *Revoke / Disable Rule*, *Extend +1 hr*, or *Promote to Permanent Trusted*.

### 4. Attack Signals, Persistence & Firewall Drop Feed
- **Baseline Snapshot & Diff (`data/baseline.json`):** First-run invite card + continuous diffing of new/removed listening ports, `Loopback → LAN/WAN` scope shifts, new/edited firewall rules, `HKCU`/`HKLM` `Run` & `RunOnce` registry keys, Startup folders, non-Microsoft Scheduled Tasks, DNS cache summary, and unusual outbound ports.
- **Firewall Dropped-Packet Feed (`pfirewall.log`):** One-click *Enable / Disable Firewall Drop Logging* toggle (Windows keeps it off by default). Incrementally tails the trailing 2 MB window to keep RAM tiny, surfacing 1 hr & 24 hr totals, spike alerts (`>= 30 drops/hr` or `>5×` hourly average), top blocked IPs/ports/protocols, and recent packets.
- **Exports:** One-click *Export JSON Snapshot* and *Export Standalone HTML Report*.

### 5. Smart Impact-Warning Cleaner & 48-Hour Soft Quarantine
Enforces a strict **Scan → Impact Preview → Soft Quarantine → Restore / Purge** pipeline — nothing is ever blindly deleted:
- **Active-App Cache Lock:** Auto-detects running processes (e.g., `Adobe Premiere Pro`, `AfterFX`, `ffmpeg`, `msedge`, `chrome`, `firefox`, `vscode`) and locks linked targets red with disabled checkboxes so active work is never disrupted.
- **App-Dependency Rules (`config/rules.json`):**
  - `%TEMP%` (`>48 hrs`, unlocked) → **Low**
  - `C:\Windows\Prefetch` (`.pf`) → **Caution** (Default: Skip/Ask; explains Premiere Pro link/recent-list issues accurately)
  - Adobe Media Cache & Peak (`.cfa`, `.pek`, `.ims`, `.mcdb`) → **Medium** (Default: Ask; shows newest file age & waveform rebuild warning)
  - Browser Disk Cache (**Low**) vs Cookies & Site Data (**High**, locked by default with explicit logout warning)
  - Windows `Recent` shortcuts & App Auto-Save / Recovery → **High** (locked by default; requires explicit unlock checkbox + confirmation modal)
  - Delivery Optimization / Old Update Cache (`>7 days`) → **Low**
- **48-Hour Soft Quarantine (`_quarantine/`):** Moves approved files into a hidden directory outside scanned temp paths with `manifest.json` (`original_path`, `quarantine_path`, `timestamp`, `expires_at`, `size_bytes`, `category`, `app_tag`). Full *Quarantine & Restore* sub-tab with search, *Restore Selected*, *Restore All* (recreates missing parent directories automatically!), *Open Original Location*, *Purge Expired*, retention (`24h`/`48h`/`72h`), and disk cap enforcement.
- **Daily Exit Guard (`End-of-Day Check`):** Flags only items modified in the last `24–48 hrs` plus read-only warnings for recently active creative/project paths.

### 6. Live Activity Drawer & Settings
- **Bottom-Docked Live Activity Drawer** (closed by default): color-coded `INFO`, `WARN`, `ALERT`, `CLEAN`, `LEASE` stream, filter pills, *Pause Scroll*, *Copy Visible*, *Clear View*, *Export Log*.
- **Settings Screen:** *Start with Windows*, *Minimize to Tray on Close*, *End-of-Day Reminder*, *Internet Connect Auto-Alert*, *Tray Toast Notifications*, *Pause Alerts*, *Polling Interval*, *Quarantine Retention & Cap*, *`pfirewall.log` toggle*, *Dark / Light theme*, *Reset / Capture Baseline*, *Manage `rules.json`*, *Create Desktop & Start Menu Shortcuts*, *Show Data Folder*, *Quit Completely*, and **Live Resource Footprint** (`Alloc MB`, `Sys MB`, `RSS MB`, `PID`, `WebView2`, localhost bind address).
- **Keyboard Shortcuts:** `Esc` closes modals/drawer · `Ctrl+K` focuses Radar search · `Ctrl+R` refreshes telemetry safely.

---

## Standard User vs Administrator Mode

PC Pulse Guard **never crashes or fails silently** without elevation:

| Capability | Standard User Mode | Administrator Mode (UAC) |
| :--- | :---: | :---: |
| Live Dashboard, System Tray, Sparkline, Connectivity | Yes | Yes |
| Readable sockets & own-process EXE paths | Yes | Yes |
| Exact EXE owner mapping for protected/system sockets | Partial (labeled) | **Full** |
| Read firewall rules & edit `config/rules.json` | Yes | Yes |
| Enable / Disable / Create Windows Firewall rules | Disabled (shows prompt) | **Full** |
| Timed Dev Port Lease countdown & expiry prompt | Yes | **Full + auto firewall disable** |
| Enable / disable / read `pfirewall.log` | Disabled (shows prompt) | **Full** |
| Smart Cleaner `%TEMP%`, browser cache, Adobe cache | Yes (unlocked items) | **Full incl. protected Windows folders** |
| Clean 1-click **"Restart as Admin"** (top banner & tray menu) | Available | Hidden when elevated |

---

## How to Run on Your PC (Zero Commands Required)

> **Note:** Nothing has been deployed to your local PC yet — run these steps whenever you're ready on a Windows 10/11 (64-bit) machine.

### Option A: Ready-to-Click Portable Release (Recommended)
1. Open the **[Releases](https://github.com/codenitinsingh/pc-pulse-guard/releases/latest)** page on GitHub.
2. Download **`PCPulseGuard-v1.0.0-win64-portable.zip`** (optional: verify integrity with `SHA256SUMS.txt`).
3. Extract the folder anywhere writable — for example, `C:\Tools\PC Pulse Guard\`.
   *(Avoid `C:\Program Files\` if you want portable `data/` & `config/` beside the `.exe`; otherwise it automatically falls back to `%LOCALAPPDATA%\PCPulseGuard\`.)*
4. **Double-click `PCPulseGuard.exe`.**
   - No black CMD or PowerShell window appears.
   - The dashboard opens immediately in a standalone borderless window.
   - A traffic-light icon appears in the Windows **System Tray** (check the `^` overflow tray chevron if Windows hides new icons).
   - Double-clicking `PCPulseGuard.exe` again focuses the existing window instead of spawning a second instance.
5. *(Optional, one-time)* Open **Settings → Create Desktop & Start Menu Shortcuts** to create both shortcuts with the custom traffic-light `.ico` icon.

> **Windows SmartScreen note:** Because `PCPulseGuard.exe` is an open-source, unsigned community binary, Windows Defender SmartScreen may show *"Windows protected your PC"* on first launch. Click **More info → Run anyway** (or build it yourself from source below).

---

## Daily Usage Workflow (Step-by-Step)

1. **First-Time Setup (2 minutes):**
   - Launch `PCPulseGuard.exe`.
   - When your PC is in a normal known-good state (only trusted apps open), click **Capture Baseline** on the Overview hero banner (saves `data/baseline.json`). The traffic light turns **Green**.
   - Visit **Firewall & Ports → My Ecosystem** to edit starter rules (`SutraSwitch`, `AirBridge`, dev tools) with your real ports or EXE names.
   - *(Optional, Admin)* On **Attack Signals**, click **Enable Firewall Drop Logging** to turn on `pfirewall.log`.
2. **Everyday Monitoring:**
   - Leave the window closed — PC Pulse Guard stays silently in the System Tray monitoring adapter changes, new ports, scope shifts, persistence changes, and lease timers.
   - Click the tray icon anytime (or right-click for the 7 quick actions) to inspect **Green / Amber / Red** status.
3. **Temporary LAN Dev Testing:**
   - When exposing a local dev server to your phone/LAN, start a **Dev Port Lease** (`1 hr` / `2 hrs` / `4 hrs`). When it expires, click **Revoke / Disable**, **Extend +1 hr**, or **Promote to Permanent Trusted**.
4. **End-of-Day Routine:**
   - Right-click the tray icon → **Run End-of-Day Check** (or click the button on Overview).
   - Review recently modified files, check Active-App Locks (close Adobe/browsers if you intend to clear their cache), and move approved leftovers to **48-hour Soft Quarantine** (`_quarantine/`).
   - If you ever need a file back, open **Smart Cleaner → Quarantine & Restore** and click **Restore**.

For a full Hindi/English-friendly walkthrough, schema reference, REST API table, and troubleshooting guide, see **[docs/QUICK_START_GUIDE.md](docs/QUICK_START_GUIDE.md)** and **[docs/RULES_AND_SECURITY.md](docs/RULES_AND_SECURITY.md)**.

---

## Project Folder Structure

```text
pc-pulse-guard/
├── config/
│   └── rules.json                 # Editable starter ecosystem whitelist & cleaner rules
├── docs/
│   ├── workflow.gif               # Animated end-to-end workflow GIF
│   ├── mindmap.png                # High-res complete system mind map
│   ├── preview-radar-desktop.png  # Verified 1366x800 desktop Radar screenshot
│   ├── preview-radar-portrait.png # Verified 768x1366 portrait Radar screenshot
│   ├── QUICK_START_GUIDE.md       # Step-by-step PC setup, usage & troubleshooting
│   └── RULES_AND_SECURITY.md      # rules.json schema, REST API & security deep dive
├── scripts/
│   ├── build.sh                   # Tests + cross-compiles Windows .exe & Linux binary
│   ├── Create-Shortcuts.ps1       # Optional one-time Desktop/Start Menu shortcut helper
│   └── Launch-PCPulseGuard-Silent.vbs  # Optional silent launcher wrapper
├── ui/
│   ├── index.html                 # Pure HTML5 SPA shell (all 6 modules + modals + drawer)
│   ├── styles.css                 # Zero-blur Dark/Light CSS3 theme & responsive rules
│   ├── app.js                     # Vanilla JS client (X-PCPG-Token auth, sparkline, modals)
│   └── icon.svg                   # Crisp inline traffic-light brand icon
├── main.go                        # Entry point, flags, single-instance lock, server & tray
├── config.go                      # Single AppName constant, paths, settings, validation
├── types.go                       # Shared domain & JSON API structs
├── icons.go                       # Pure-Go multi-size PNG-in-ICO generator (16–256px)
├── engine.go                      # Polling loop, rDNS pool, baseline diff, leases, logs
├── cleaner.go                     # Dry-run scanner, Active-App Lock, 48h quarantine/restore
├── droplog.go                     # Shared Windows pfirewall.log W3C parser & spike detector
├── security.go                    # 127.0.0.1 token/Host/Origin/CSP middleware + HTML export
├── server.go                      # Embedded assets + REST API routes
├── platform.go                    # OS abstraction interface
├── platform_windows.go            # Native Win32 tray, IP Helper, Firewall, UAC, shortcuts
├── platform_linux.go              # Linux /proc telemetry + optional --demo-win-data mode
├── guard_test.go                  # 7 Go unit & integration test suites
├── LICENSE                        # MIT License
└── README.md
```

---

## Security & Safety Guardrails

1. **Strict Localhost Binding:** HTTP API binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
2. **Per-Session 256-bit Auth Token:** Generated via `crypto/rand`, passed through URL fragment (`#t=<token>`), stripped immediately from the address bar via `history.replaceState`, held in `sessionStorage`, and validated via constant-time comparison on `X-PCPG-Token` for every `/api/*` call.
3. **DNS-Rebinding, CSRF & XSS Defenses:** Strict `Host` and `Origin` header validation (`403 Forbidden`), strict `Content-Security-Policy` (`default-src 'self'`, zero external CDNs), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and HTML escaping on dynamic fields.
4. **Read-Only Default:** Startup never auto-deletes files, auto-kills processes, or modifies firewall rules.
5. **Canonical Path & Reparse-Point Safety:** Cleaner/quarantine refuse targets outside allowlisted rule roots, skip symlinks & Windows junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), skip files `< MinAgeHours`, and protect critical roots (`System32`, `SysWOW64`, `WinSxS`, `Program Files`, user `Documents`/`Desktop`/`Pictures`/`Videos`).
6. **Zero Shell Injection:** PowerShell helper commands use fixed Base64 UTF-16LE `-EncodedCommand` scripts that read dynamic parameters strictly from environment variables — zero raw filename or rule-name concatenation.
7. **Single-Instance Lock:** Prevents duplicate tray icons; launching a second time focuses the existing window.

---

## Building From Source & Running Tests

Requirements: **Go 1.24+** (no CGo, no MinGW, no Node.js required!).

```bash
git clone https://github.com/codenitinsingh/pc-pulse-guard.git
cd pc-pulse-guard

# Run static checks & unit/integration tests
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
go test -v ./...

# Build Windows 64-bit GUI binary (zero console flash)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build \
  -trimpath -ldflags="-H=windowsgui -s -w" \
  -o dist/PCPulseGuard.exe .

# Or run the full build script (Linux/macOS/WSL)
bash scripts/build.sh
```

To preview on Linux with clearly labeled sample Windows fixtures:
```bash
./dist/pc-pulse-guard-linux --demo-win-data --port 18421 --data-dir /tmp/pcpg-demo --print-url -
```

---

## Documentation Index & Windows Smoke-Test Checklist

- **[docs/QUICK_START_GUIDE.md](docs/QUICK_START_GUIDE.md)** — Complete step-by-step usage guide (setup, daily checks, shortcuts, troubleshooting FAQ)
- **[docs/RULES_AND_SECURITY.md](docs/RULES_AND_SECURITY.md)** — `config/rules.json` full schema, every REST API endpoint, and security verification commands
- **Windows 10/11 Native Smoke-Test Status:** `PCPulseGuard.exe` (`PE32+ executable (GUI) x86-64`) passed `GOOS=windows` `go vet` and cross-compilation from Linux, and all core logic + UI passed automated Go tests (`7/7`), live `127.0.0.1` security tests, and desktop/portrait browser verification on Linux. Final on-device Windows 10/11 checks to confirm after download:
  - [ ] Double-click launch opens Edge `--app` window with zero console flash + System Tray icon
  - [ ] Second double-click focuses existing window instead of creating a duplicate tray icon
  - [ ] Standard User amber banner + *"Restart as Admin"* UAC prompt elevates cleanly
  - [ ] Live Windows Firewall rule toggle & `pfirewall.log` enable/read
  - [ ] Settings → *Create Desktop & Start Menu Shortcuts* generates `.lnk` files with traffic-light `.ico`

---

<div align="center">
  <sub>Licensed under the <a href="LICENSE">MIT License</a> · Built locally with Go 1.24, Win32 APIs, and pure web standards.</sub>
</div>
