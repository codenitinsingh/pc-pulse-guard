# One-time setup helper: creates Desktop & Start Menu shortcuts for PC Pulse Guard.
# You do NOT need to run this manually if you click "Create Desktop & Start Menu Shortcuts"
# inside PC Pulse Guard -> Settings (or run: PCPulseGuard.exe --install-shortcuts).

$ErrorActionPreference = 'Stop'
$AppName = 'PC Pulse Guard'
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root 'PCPulseGuard.exe'
$Icon = Join-Path $Root 'data\icons\app.ico'

if (-not (Test-Path $Exe)) {
  throw "Could not find $Exe. Place this script inside the PC Pulse Guard folder."
}

# Generate icons once if missing (no console flash)
if (-not (Test-Path $Icon)) {
  Start-Process -FilePath $Exe -ArgumentList '--install-shortcuts' -WindowStyle Hidden -Wait
  exit 0
}

$ws = New-Object -ComObject WScript.Shell
$targets = @(
  [Environment]::GetFolderPath('Desktop'),
  [Environment]::GetFolderPath('Programs')
)

foreach ($dir in $targets) {
  if ($dir) {
    $lnkPath = Join-Path $dir "$AppName.lnk"
    $lnk = $ws.CreateShortcut($lnkPath)
    $lnk.TargetPath = $Exe
    $lnk.WorkingDirectory = $Root
    $lnk.IconLocation = "$Icon,0"
    $lnk.Description = "$AppName — Ultra-Lightweight Local Security & Smart Cleanup"
    $lnk.Save()
    Write-Host "Created shortcut: $lnkPath"
  }
}
