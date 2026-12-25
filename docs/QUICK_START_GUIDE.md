# PC Pulse Guard — Quick Start & Daily Usage Guide

Step-by-step guide explaining **how to download, run, configure, and use PC Pulse Guard daily on a Windows 10/11 PC** — with zero command line needed.

---

## 1. Download & Extract (One Time Only)

1. Go to **[Releases](https://github.com/codenitinsingh/pc-pulse-guard/releases/latest)**.
2. Download **`PCPulseGuard-v1.0.0-win64-portable.zip`**.
3. Right-click the ZIP → **Extract All…** → pick a writable folder like:
   ```text
   C:\Tools\PC Pulse Guard\
   ```
   > **Tip:** Putting it in `C:\Tools\PC Pulse Guard\` keeps `config/`, `data/`, and hidden `_quarantine/` neatly inside one portable folder. If placed in a read-only folder (like `C:\Program Files\`), it automatically stores user data under `%LOCALAPPDATA%\PCPulseGuard\`.

---

## 2. First Launch (Zero Commands)

1. Double-click **`PCPulseGuard.exe`**.
   - If Windows SmartScreen appears (*"Windows protected your PC"*), click **More info → Run anyway** (normal for unsigned open-source `.exe` files).
   - No black CMD or PowerShell window will flash.
   - The **Overview** dashboard opens immediately in a standalone borderless window.
   - The **traffic-light icon** appears in the Windows **System Tray** (near the clock — drag it out of the `^` overflow menu if you want it always visible).
2. *(Optional)* Click **Settings → Create Desktop & Start Menu Shortcuts**. Both shortcuts get the custom traffic-light `.ico` icon.
   - Alternative optional script: `scripts\Create-Shortcuts.ps1`.
3. *(Optional)* Toggle **Settings → Start with Windows** if you want silent tray monitoring automatically on login.

---

## 3. Capture Your Clean Baseline (First 2 Minutes)

1. Close any temporary/unusual tools you don't normally keep running.
2. Open **Overview** (or **Attack Signals**).
3. Click **Capture Baseline**.
   - Saves `data/baseline.json` (your known-good ports, scopes, firewall rules, startup entries, and outbound ports).
   - The traffic light turns **Green — All Clear — Matches Saved Baseline**.
4. From now on, PC Pulse Guard highlights any **new** port, **scope widening** (`127.0.0.1` → `0.0.0.0`/LAN), new firewall rule, or suspicious startup/task entry.

---

## 4. Configure Your Ecosystem Rules (`SutraSwitch`, `AirBridge`, Dev, AI)

1. Open **Firewall & Ports → My Ecosystem**.
2. Starter rules are pre-loaded without invented hardcoded ports:
   - **SutraSwitch**
   - **AirBridge**
   - **Antigravity / Local Dev Servers**
   - **FFmpeg / Whisper / Local AI Pipelines**
3. Click **Edit Rule** on any card to add your actual `.exe` name or port(s), choose allowed scopes (`Loopback`, `LAN`, `WAN`), and save.
4. Power users can click **Raw JSON** to edit and validate the entire `config/rules.json` file live.

---

## 5. Using Temporary Dev Port Leases

Whenever you temporarily open a port on your Wi-Fi/LAN (for example, testing a local web app on your phone):
1. Open **Firewall & Ports**, find the rule, and click **Temporary Lease**.
2. Pick **`1 hr`**, **`2 hrs`**, **`4 hrs`**, or enter custom minutes (`1–1440`).
3. Watch the live countdown right on the rule card and Home Overview.
4. When the lease expires, a toast/tray notification + red top banner appear with three one-click choices:
   - **Revoke / Disable Rule** (disables Windows Firewall rule in Admin mode)
   - **Extend +1 hr**
   - **Promote to Permanent Trusted** (adds port to `config/rules.json`)

---

## 6. Safe Cleanup & 48-Hour Soft Quarantine

PC Pulse Guard **never deletes files blindly on one click**.

1. Go to **Smart Cleaner** (or right-click tray icon → **Quick Safe Clean Preview**).
2. Click **Scan Dry-Run Preview** (zero files touched).
3. Inspect each target card:
   - **Risk badge:** `LOW`, `CAUTION`, `MEDIUM`, or `HIGH`.
   - **Active-App Cache Lock:** Red `LOCKED — App Running` badge automatically blocks cleanup if Adobe Premiere Pro, After Effects, Media Encoder, FFmpeg, or a matching browser is running.
   - **High-impact items** (Browser Cookies, Windows `Recent`, App Auto-Save/Recovery) stay locked until you explicitly tick the unlock checkbox and confirm the modal.
4. Click **Move Selected to Quarantine** — approved items move to hidden `_quarantine/` with `manifest.json` (default retention: `48h`, configurable `24h` / `48h` / `72h`).
5. Need a file back? Switch to **Quarantine & Restore**, search, and click **Restore** or **Restore All**. Missing parent folders are recreated automatically.
6. Only click **Purge Expired** when you are sure expired items are no longer needed.

---

## 7. Daily End-of-Day Routine

Before shutting down your PC:
- Right-click the tray icon → **Run End-of-Day Check** (or click **End-of-Day Check** on Overview).
- Flags **only** items modified in the last `24–48 hrs` plus read-only warnings for recently active creative/project folders so you never accidentally clear active work.

---

## 8. Troubleshooting FAQ

| Problem | Fix |
| :--- | :--- |
| **Dashboard says "Session Token Missing"** | Close the browser tab and open the dashboard from the System Tray icon or `PCPulseGuard.exe` shortcut (it supplies the fresh per-session `#t=` token). |
| **Some sockets say "Admin needed for full EXE path"** | Expected in Standard User mode for system/elevated processes. Click **Restart as Admin** in the amber top banner or tray menu. |
| **Firewall Drop Logging shows `OFF`** | Windows keeps `pfirewall.log` disabled by default. Switch to Admin mode and click **Enable Firewall Drop Logging** inside **Attack Signals**. |
| **Adobe Media Cache shows `LOCKED`** | Close Premiere Pro / After Effects / Media Encoder first, then click **Scan Dry-Run Preview** again. |
| **Port / Edge window didn't open** | PC Pulse Guard falls back automatically to Chrome, Brave, or your default browser if Edge is unavailable. You can also right-click the tray icon → **Open Dashboard**. |
| **Want to reset everything cleanly?** | Quit completely from tray menu, delete `data/` (settings/baseline/leases/events). Keep `_quarantine/` until you're sure you don't need restores! |
