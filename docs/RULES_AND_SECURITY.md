# PC Pulse Guard — `rules.json` Schema, REST API & Security Reference

Technical reference for developers and power users inspecting or customizing PC Pulse Guard.

---

## 1. `config/rules.json` Schema

```json
{
  "schemaVersion": 1,
  "description": "Editable whitelist and cleaner rules",
  "ecosystemRules": [
    {
      "id": "sutraswitch",
      "name": "SutraSwitch",
      "category": "ecosystem",
      "description": "Local LAN utility",
      "processNames": ["sutraswitch.exe"],
      "pathContains": ["sutraswitch"],
      "ports": [8443],
      "protocol": "TCP",
      "allowedScopes": ["Loopback", "LAN"],
      "direction": "Both",
      "enabled": true,
      "trusted": true,
      "notes": "Optional guidance"
    }
  ],
  "windowsCoreApps": ["svchost.exe", "system", "lsass.exe"],
  "unusualPorts": [21, 23, 135, 445, 3389, 4444],
  "projectPaths": ["%USERPROFILE%\\Documents\\Adobe"],
  "cleanerRules": [
    {
      "id": "adobe-media-cache",
      "name": "Adobe Media Cache & Peak Files",
      "category": "creative",
      "risk": "medium",
      "defaultAction": "ask",
      "lockedByDefault": false,
      "paths": ["%APPDATA%\\Adobe\\Common\\Media Cache Files"],
      "extensions": [".cfa", ".pek"],
      "minAgeHours": 48,
      "linkedApps": ["adobe premiere pro.exe", "afterfx.exe"],
      "affectedApps": "Adobe Premiere Pro, After Effects",
      "impactWarning": "Waveforms rebuild on reopen.",
      "recentCheck": true,
      "enabled": true
    }
  ]
}
```

### Validation Rules (enforced by `validateRules` in `config.go`)
- `schemaVersion` must be `>= 1`.
- Rule `id` values must be unique and non-empty.
- `ports` must be integers in `1..65535`.
- `protocol` must be `TCP`, `UDP`, `ANY`, or empty.
- Cleaner `risk` must be `low`, `caution`, `medium`, or `high`.
- `minAgeHours` must be `>= 0`.
- Writes are **atomic** (write `.tmp` → rename) so power loss cannot corrupt `rules.json`.

---

## 2. Localhost REST API (All Require `X-PCPG-Token`)

Every `/api/*` route validates:
1. `Host` equals `127.0.0.1:<port>` or `localhost:<port>` (else `403`).
2. `Origin` (when sent) matches `http://127.0.0.1:<port>` or `http://localhost:<port>` (else `403`).
3. `X-PCPG-Token` equals the 256-bit random session token via constant-time compare (else `401`).

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Overview payload (traffic light, KPIs, sparkline, diff, leases, RAM) |
| `POST` | `/api/ping` | UI heartbeat (used when `minimizeToTray` is disabled) |
| `POST` | `/api/refresh` | Trigger immediate telemetry scan cycle |
| `POST` | `/api/pause` | Pause / resume live background polling |
| `GET` | `/api/connections` | Active TCP/UDP sockets, PID, EXE path, cached rDNS, scope, category |
| `GET` | `/api/firewall` | 4-bucketed firewall rules, ecosystem rules, and active/expired leases |
| `POST` | `/api/firewall/toggle` | Enable/disable a Windows Firewall rule (Admin required) |
| `POST` | `/api/firewall/block` | Create an outbound block rule (Admin required) |
| `POST` | `/api/firewall/drop-logging` | Toggle `pfirewall.log` dropped-connection logging (Admin required) |
| `POST` | `/api/leases` | Start a timed Dev Port Lease (`1–1440` min) |
| `POST` | `/api/leases/{id}/{action}` | Lease action: `extend`, `revoke`, or `promote` |
| `GET` | `/api/signals` | Baseline diff, Startup/Run/Tasks persistence, DNS cache, `pfirewall.log` |
| `POST` | `/api/baseline/capture` | Save current snapshot to `data/baseline.json` |
| `GET` | `/api/export/json` | Download full security snapshot JSON |
| `GET` | `/api/export/html` | Download standalone offline HTML report |
| `GET` | `/api/events` | Activity log drawer entries (`INFO`, `WARN`, `ALERT`, `CLEAN`, `LEASE`) |
| `GET` / `PUT` | `/api/rules` | Read or atomically validate & save `config/rules.json` |
| `POST` / `DELETE` | `/api/rules/ecosystem` | Upsert or delete an ecosystem rule by ID |
| `GET` | `/api/cleaner/last` | Last dry-run scan preview |
| `POST` | `/api/cleaner/scan` | Run dry-run scan (`mode: "full"` or `"eod"`) |
| `POST` | `/api/cleaner/quarantine` | Move approved scanned items to `_quarantine/` |
| `GET` | `/api/quarantine` | List quarantine manifest, retention & disk cap usage |
| `POST` | `/api/quarantine/restore` | Restore selected IDs or `restoreAll: true` |
| `POST` | `/api/quarantine/purge` | Permanently delete expired items or selected IDs |
| `POST` | `/api/process/open-location` | Open file location in Explorer / OS file manager |
| `POST` | `/api/process/kill` | Terminate a process PID (confirmation modal in UI) |
| `GET` / `PUT` | `/api/settings` | Read or save `data/settings.json` |
| `POST` | `/api/alerts/toggle` | Pause / resume tray toast alerts |
| `POST` | `/api/system/open-data-dir` | Open portable/data directory |
| `POST` | `/api/system/create-shortcuts` | Generate `.ico` + create Desktop & Start Menu shortcuts |
| `POST` | `/api/system/restart-admin` | Trigger UAC `"runas"` elevation restart |
| `POST` | `/api/system/quit` | Clean shutdown of server, engine, and tray icon |

---

## 3. CLI Flags (Optional — Not Needed for Daily Use)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-port` | `0` | Preferred localhost port (`0` = ephemeral free port) |
| `-data-dir` | auto | Override portable base directory |
| `-no-window` | `false` | Start silently in tray without opening dashboard window (used by Start with Windows) |
| `-no-tray` | `false` | Run headless without tray icon loop (used in automated testing) |
| `-install-shortcuts` | `false` | Generate `.ico` icons & create Desktop/Start Menu shortcuts, then exit |
| `-demo-win-data` | `false` | Non-Windows hosts only: include labeled simulated Windows Firewall/Persistence fixtures |
| `-print-url` | `""` | Write authenticated localhost URL to stdout (`-`) or a file path for automated testing |
