//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	createNoWindow = 0x08000000

	// Win32 tray & window constants
	wmDestroy        = 0x0002
	wmCommand        = 0x0111
	wmRButtonUp      = 0x0205
	wmLButtonDblClk  = 0x0203
	wmLButtonUp      = 0x0202
	wmUser           = 0x0400
	wmTrayCallback   = wmUser + 42
	wmQuit           = 0x0012
	hwndBroadcast    = 0xFFFF
	nimAdd           = 0x00000000
	nimModify        = 0x00000001
	nimDelete        = 0x00000002
	nifMessage       = 0x00000001
	nifIcon          = 0x00000002
	nifTip           = 0x00000004
	nifInfo          = 0x00000010
	niifInfo         = 0x00000001
	niifWarning      = 0x00000002
	niifError        = 0x00000003
	mfString         = 0x00000000
	mfSeparator      = 0x00000800
	mfGrayed         = 0x00000001
	tpmRightButton   = 0x0002
	tpmReturnCmd     = 0x0100
	tpmNonotify      = 0x0080
	swRestore        = 9
	swShow           = 5
	tokenQuery       = 0x0008
	tokenElevation   = 20
	errorAlreadyEx   = 183
	th32csSnapProc   = 0x00000002
	processQryLim    = 0x1000
	processTerminate = 0x0001
	tcpTableOwnerPID = 5
	udpTableOwnerPID = 1
	afInet           = 2
	afInet6          = 23
	fileAttrHidden   = 0x00000002
	fileAttrReparse  = 0x00000400

	// Tray menu command IDs
	cmdOpenDashboard = 1001
	cmdStatusSummary = 1002
	cmdQuickClean    = 1003
	cmdEODCheck      = 1004
	cmdToggleAlerts  = 1005
	cmdRestartAdmin  = 1006
	cmdQuit          = 1007
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")

	procCreateMutexW              = kernel32.NewProc("CreateMutexW")
	procCloseHandle               = kernel32.NewProc("CloseHandle")
	procGetModuleHandleW          = kernel32.NewProc("GetModuleHandleW")
	procCreateToolhelp32Snapshot  = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW           = kernel32.NewProc("Process32FirstW")
	procProcess32NextW            = kernel32.NewProc("Process32NextW")
	procOpenProcess               = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	procTerminateProcess          = kernel32.NewProc("TerminateProcess")
	procGetFileAttributesW        = kernel32.NewProc("GetFileAttributesW")
	procSetFileAttributesW        = kernel32.NewProc("SetFileAttributesW")
	procGetCurrentProcess         = kernel32.NewProc("GetCurrentProcess")

	procRegisterClassExW        = user32.NewProc("RegisterClassExW")
	procCreateWindowExW         = user32.NewProc("CreateWindowExW")
	procDefWindowProcW          = user32.NewProc("DefWindowProcW")
	procGetMessageW             = user32.NewProc("GetMessageW")
	procTranslateMessage        = user32.NewProc("TranslateMessage")
	procDispatchMessageW        = user32.NewProc("DispatchMessageW")
	procPostMessageW            = user32.NewProc("PostMessageW")
	procPostQuitMessage         = user32.NewProc("PostQuitMessage")
	procRegisterWindowMessageW  = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu         = user32.NewProc("CreatePopupMenu")
	procAppendMenuW             = user32.NewProc("AppendMenuW")
	procTrackPopupMenu          = user32.NewProc("TrackPopupMenu")
	procDestroyMenu             = user32.NewProc("DestroyMenu")
	procGetCursorPos            = user32.NewProc("GetCursorPos")
	procSetForegroundWindow     = user32.NewProc("SetForegroundWindow")
	procCreateIconFromResEx     = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon             = user32.NewProc("DestroyIcon")
	procEnumWindows             = user32.NewProc("EnumWindows")
	procGetWindowTextW          = user32.NewProc("GetWindowTextW")
	procIsWindowVisible         = user32.NewProc("IsWindowVisible")
	procShowWindow              = user32.NewProc("ShowWindow")
	procDestroyWindow           = user32.NewProc("DestroyWindow")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW    = shell32.NewProc("ShellExecuteW")

	procOpenProcessToken    = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = advapi32.NewProc("GetTokenInformation")

	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetIfTable          = iphlpapi.NewProc("GetIfTable")
)

var (
	globalWinPlatform *winPlatform
	wmShowDashboard   uintptr
)

type winPlatform struct {
	paths         AppPaths
	mutexHandle   syscall.Handle
	hwnd          uintptr
	trayIcons     map[string]uintptr
	currentIcon   uintptr
	callbacks     TrayCallbacks
	trayReady     bool
	isAdmin       bool
	browserPath   string
	browserKind   string
	webView2Found bool
	mu            sync.Mutex

	// Cache slow PS queries briefly so fast polling stays ultra-light
	fwCacheAt   time.Time
	fwCache     []FirewallRuleEntry
	fwCacheOK   bool
	persCacheAt time.Time
	persCache   []PersistenceItem
	dnsCacheAt  time.Time
	dnsCache    []DNSEntry
	rxTotal64   uint64
	txTotal64   uint64
	prevIfMap   map[uint32][2]uint32
}

func newPlatform(paths AppPaths, _ bool) Platform {
	wp := &winPlatform{
		paths:     paths,
		trayIcons: make(map[string]uintptr),
		prevIfMap: make(map[uint32][2]uint32),
	}
	wp.isAdmin = checkWindowsElevated()
	wp.browserPath, wp.browserKind = findChromiumBrowser()
	wp.webView2Found = checkWebView2Installed()
	globalWinPlatform = wp
	return wp
}

func (p *winPlatform) Name() string          { return "windows" }
func (p *winPlatform) OSLabel() string       { return "Windows 10/11 (64-bit)" }
func (p *winPlatform) IsAdmin() bool         { return p.isAdmin }
func (p *winPlatform) DemoMode() bool        { return false }
func (p *winPlatform) DemoNote() string      { return "" }
func (p *winPlatform) WebView2Found() bool   { return p.webView2Found }
func (p *winPlatform) WindowMode() string {
	if p.browserPath != "" {
		return p.browserKind + " --app window (borderless, zero console flash)"
	}
	return "Default browser fallback"
}
func (p *winPlatform) AdminMissingOps() []string {
	if p.isAdmin {
		return nil
	}
	return []string{
		"Exact EXE owner mapping for protected/system sockets",
		"Enabling, disabling, or creating Windows Firewall rules",
		"Automatic firewall rule revocation when Dev Port Leases expire",
		"Enabling/reading pfirewall.log dropped-packet logging",
		"Cleaning protected Windows Update / Prefetch folders",
	}
}

func (p *winPlatform) SelfRSSMB() float64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return float64(ms.Sys) / (1024 * 1024)
}

func (p *winPlatform) AcquireSingleInstance() (bool, error) {
	namePtr, _ := syscall.UTF16PtrFromString(AppMutexName)
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return true, err
	}
	p.mutexHandle = syscall.Handle(h)
	if errno, ok := err.(syscall.Errno); ok && errno == errorAlreadyEx {
		return false, nil
	}
	return true, nil
}

func (p *winPlatform) ReleaseSingleInstance() {
	if p.mutexHandle != 0 {
		_, _, _ = procCloseHandle.Call(uintptr(p.mutexHandle))
		p.mutexHandle = 0
	}
}

func (p *winPlatform) NotifyExistingInstance() {
	msgName, _ := syscall.UTF16PtrFromString("PCPulseGuard_ShowDashboard_v1")
	msg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(msgName)))
	if msg != 0 {
		_, _, _ = procPostMessageW.Call(hwndBroadcast, msg, 0, 0)
	}
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winMSG struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

type winPoint struct {
	x int32
	y int32
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uTimeoutVersion  uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

func (p *winPlatform) SetupTray(callbacks TrayCallbacks) error {
	p.callbacks = callbacks
	return nil
}

func (p *winPlatform) initTrayIcons() {
	for _, st := range []string{"green", "amber", "red", "paused"} {
		pngBytes := generateTrafficIconPNG(32, st)
		if len(pngBytes) == 0 {
			continue
		}
		hIcon, _, _ := procCreateIconFromResEx.Call(
			uintptr(unsafe.Pointer(&pngBytes[0])),
			uintptr(len(pngBytes)),
			1,
			0x00030000,
			32,
			32,
			0,
		)
		if hIcon != 0 {
			p.trayIcons[st] = hIcon
		}
	}
	p.currentIcon = p.trayIcons["amber"]
}

func (p *winPlatform) RunTrayLoop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	msgName, _ := syscall.UTF16PtrFromString("PCPulseGuard_ShowDashboard_v1")
	wmShowDashboard, _, _ = procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(msgName)))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString(AppWindowClass)
	wndTitle, _ := syscall.UTF16PtrFromString(AppName)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		lpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(wndTitle)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}
	p.mu.Lock()
	p.hwnd = hwnd
	p.initTrayIcons()
	p.trayReady = true
	p.mu.Unlock()

	p.addOrModifyTray(nimAdd, "amber", AppName+" — Initializing", false)

	var m winMSG
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	p.removeTray()
}

func (p *winPlatform) StopTrayLoop() {
	p.mu.Lock()
	h := p.hwnd
	p.mu.Unlock()
	if h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmDestroy, 0, 0)
	}
}

func trayWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	p := globalWinPlatform
	if p == nil {
		ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
		return ret
	}
	if wmShowDashboard != 0 && msg == wmShowDashboard {
		if !focusExistingAppWindow() && p.callbacks.OnOpenDashboard != nil {
			go p.callbacks.OnOpenDashboard("")
		}
		return 0
	}
	switch msg {
	case wmTrayCallback:
		switch lParam {
		case wmLButtonDblClk, wmLButtonUp:
			if !focusExistingAppWindow() && p.callbacks.OnOpenDashboard != nil {
				go p.callbacks.OnOpenDashboard("")
			}
		case wmRButtonUp:
			p.showTrayContextMenu(hwnd)
		}
		return 0
	case wmDestroy:
		p.removeTray()
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func (p *winPlatform) showTrayContextMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	_, statusLabel, paused := "amber", "Status: Monitoring", false
	if p.callbacks.GetStatusLabel != nil {
		_, statusLabel, paused = p.callbacks.GetStatusLabel()
	}

	appendItem := func(flags uintptr, id uintptr, text string) {
		ptr, _ := syscall.UTF16PtrFromString(text)
		_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
	}

	appendItem(mfString, cmdOpenDashboard, "Open Dashboard")
	appendItem(mfString|mfGrayed, cmdStatusSummary, "Status: "+statusLabel)
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(mfString, cmdQuickClean, "Quick Safe Clean Preview")
	appendItem(mfString, cmdEODCheck, "Run End-of-Day Check")
	if paused {
		appendItem(mfString, cmdToggleAlerts, "Resume Alerts")
	} else {
		appendItem(mfString, cmdToggleAlerts, "Pause Alerts")
	}
	if p.callbacks.CanElevate != nil && p.callbacks.CanElevate() {
		appendItem(mfString, cmdRestartAdmin, "Restart as Administrator")
	}
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(mfString, cmdQuit, "Quit Completely")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmReturnCmd|tpmNonotify,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		hwnd,
		0,
	)
	switch cmd {
	case cmdOpenDashboard:
		if !focusExistingAppWindow() && p.callbacks.OnOpenDashboard != nil {
			go p.callbacks.OnOpenDashboard("")
		}
	case cmdQuickClean:
		if p.callbacks.OnOpenDashboard != nil {
			go p.callbacks.OnOpenDashboard("view=cleaner&action=scan")
		}
	case cmdEODCheck:
		if p.callbacks.OnOpenDashboard != nil {
			go p.callbacks.OnOpenDashboard("view=cleaner&action=eod")
		}
	case cmdToggleAlerts:
		if p.callbacks.OnToggleAlerts != nil {
			go p.callbacks.OnToggleAlerts()
		}
	case cmdRestartAdmin:
		if p.callbacks.OnRestartAdmin != nil {
			go p.callbacks.OnRestartAdmin()
		}
	case cmdQuit:
		if p.callbacks.OnQuit != nil {
			go p.callbacks.OnQuit()
		}
	}
}

func (p *winPlatform) addOrModifyTray(action uint32, status, tooltip string, paused bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.trayReady || p.hwnd == 0 {
		return
	}
	key := status
	if paused {
		key = "paused"
	}
	hIcon := p.trayIcons[key]
	if hIcon == 0 {
		hIcon = p.currentIcon
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = p.hwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = hIcon
	copyUTF16(nid.szTip[:], tooltip)
	_, _, _ = procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
}

func (p *winPlatform) removeTray() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = p.hwnd
	nid.uID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	for k, h := range p.trayIcons {
		if h != 0 {
			_, _, _ = procDestroyIcon.Call(h)
		}
		delete(p.trayIcons, k)
	}
	p.trayReady = false
}

func (p *winPlatform) UpdateTrayStatus(status, tooltip string, alertsPaused bool) {
	p.addOrModifyTray(nimModify, status, tooltip, alertsPaused)
}

func (p *winPlatform) ShowNotification(title, message, level string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.trayReady || p.hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = p.hwnd
	nid.uID = 1
	nid.uFlags = nifInfo
	switch strings.ToLower(level) {
	case "warn":
		nid.dwInfoFlags = niifWarning
	case "error", "alert", "red":
		nid.dwInfoFlags = niifError
	default:
		nid.dwInfoFlags = niifInfo
	}
	copyUTF16(nid.szInfoTitle[:], title)
	copyUTF16(nid.szInfo[:], message)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (p *winPlatform) OpenDashboardWindow(targetURL string) error {
	if p.browserPath != "" {
		_ = os.MkdirAll(p.paths.BrowserProfile, 0o700)
		args := []string{
			"--app=" + targetURL,
			"--user-data-dir=" + p.paths.BrowserProfile,
			"--window-size=1360,860",
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-sync",
			"--disable-background-networking",
		}
		cmd := exec.Command(p.browserPath, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
		if err := cmd.Start(); err == nil {
			go func() { _ = cmd.Wait() }()
			return nil
		}
	}
	// Default browser fallback via ShellExecuteW
	verb, _ := syscall.UTF16PtrFromString("open")
	urlPtr, _ := syscall.UTF16PtrFromString(targetURL)
	_, _, _ = procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, swShow)
	return nil
}

var (
	enumWindowFound bool
	enumWindowProc  = syscall.NewCallback(func(hwnd, lParam uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var buf [256]uint16
		n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 {
			title := syscall.UTF16ToString(buf[:n])
			if strings.Contains(title, AppName) {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
				_, _, _ = procSetForegroundWindow.Call(hwnd)
				enumWindowFound = true
				return 0
			}
		}
		return 1
	})
)

func focusExistingAppWindow() bool {
	enumWindowFound = false
	_, _, _ = procEnumWindows.Call(enumWindowProc, 0)
	return enumWindowFound
}

func (p *winPlatform) RestartAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := syscall.UTF16PtrFromString(exe)
	dirPtr, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	ret, _, callErr := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(exePtr)), 0, uintptr(unsafe.Pointer(dirPtr)), swShow)
	if ret <= 32 {
		return fmt.Errorf("UAC elevation declined or failed (code %d: %v)", ret, callErr)
	}
	return nil
}

// --- Network & Interfaces ---

type mibIfRow struct {
	wszName         [256]uint16
	dwIndex         uint32
	dwType          uint32
	dwMtu           uint32
	dwSpeed         uint32
	dwPhysAddrLen   uint32
	bPhysAddr       [8]byte
	dwAdminStatus   uint32
	dwOperStatus    uint32
	dwLastChange    uint32
	dwInOctets      uint32
	dwInUcastPkts   uint32
	dwInNUcastPkts  uint32
	dwInDiscards    uint32
	dwInErrors      uint32
	dwInUnknownProt uint32
	dwOutOctets     uint32
	dwOutUcastPkts  uint32
	dwOutNUcastPkts uint32
	dwOutDiscards   uint32
	dwOutErrors     uint32
	dwOutQLen       uint32
	dwDescrLen      uint32
	bDescr          [256]byte
}

func (p *winPlatform) GetNetworkStatus() NetworkStatus {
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
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
					continue
				}
				ipStr := ip.String()
				ns.AllLocalIPs = append(ns.AllLocalIPs, ipStr)
				if !ns.Connected && ip.To4() != nil {
					ns.Connected = true
					ns.LocalIP = ipStr
					ns.InterfaceName = iface.Name
					low := strings.ToLower(iface.Name)
					switch {
					case strings.Contains(low, "wi-fi") || strings.Contains(low, "wifi") || strings.Contains(low, "wlan") || strings.Contains(low, "wireless"):
						ns.AdapterType = "Wi-Fi"
					case strings.Contains(low, "ethernet") || strings.Contains(low, "eth") || strings.Contains(low, "local area"):
						ns.AdapterType = "Ethernet"
					default:
						ns.AdapterType = "Network"
					}
				}
			}
		}
	}

	// Read live RX/TX counters via IP Helper GetIfTable (no subprocess spawn)
	var size uint32
	_, _, _ = procGetIfTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size > 4 && size < 4*1024*1024 {
		buf := make([]byte, size)
		ret, _, _ := procGetIfTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		if ret == 0 {
			count := binary.LittleEndian.Uint32(buf[0:4])
			rowSize := uint32(unsafe.Sizeof(mibIfRow{}))
			p.mu.Lock()
			for i := uint32(0); i < count; i++ {
				off := 4 + i*rowSize
				if off+rowSize > uint32(len(buf)) {
					break
				}
				row := (*mibIfRow)(unsafe.Pointer(&buf[off]))
				// Ethernet (6) or Wi-Fi (71)
				if row.dwType != 6 && row.dwType != 71 {
					continue
				}
				prev, seen := p.prevIfMap[row.dwIndex]
				if seen {
					var drx, dtx uint64
					if row.dwInOctets >= prev[0] {
						drx = uint64(row.dwInOctets - prev[0])
					} else {
						drx = uint64((^uint32(0) - prev[0]) + row.dwInOctets + 1)
					}
					if row.dwOutOctets >= prev[1] {
						dtx = uint64(row.dwOutOctets - prev[1])
					} else {
						dtx = uint64((^uint32(0) - prev[1]) + row.dwOutOctets + 1)
					}
					p.rxTotal64 += drx
					p.txTotal64 += dtx
				}
				p.prevIfMap[row.dwIndex] = [2]uint32{row.dwInOctets, row.dwOutOctets}
			}
			ns.RxBytesTotal = p.rxTotal64
			ns.TxBytesTotal = p.txTotal64
			p.mu.Unlock()
		}
	}
	return ns
}

// --- Processes & Sockets via IP Helper API ---

type processEntry32W struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

func (p *winPlatform) GetProcesses() []ProcessInfo {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProc, 0)
	if snap == uintptr(syscall.InvalidHandle) || snap == 0 {
		return nil
	}
	defer procCloseHandle.Call(snap)

	var out []ProcessInfo
	var entry processEntry32W
	entry.dwSize = uint32(unsafe.Sizeof(entry))
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		name := syscall.UTF16ToString(entry.szExeFile[:])
		path := queryProcessPath(entry.th32ProcessID)
		out = append(out, ProcessInfo{PID: entry.th32ProcessID, Name: name, Path: path})
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return out
}

func queryProcessPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(processQryLim, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)
	buf := make([]uint16, 1024)
	sz := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if ret == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:sz])
}

type tcpRowOwnerPID struct {
	state      uint32
	localAddr  uint32
	localPort  uint32
	remoteAddr uint32
	remotePort uint32
	owningPID  uint32
}

type tcp6RowOwnerPID struct {
	localAddr     [16]byte
	localScopeID  uint32
	localPort     uint32
	remoteAddr    [16]byte
	remoteScopeID uint32
	remotePort    uint32
	state         uint32
	owningPID     uint32
}

type udpRowOwnerPID struct {
	localAddr uint32
	localPort uint32
	owningPID uint32
}

type udp6RowOwnerPID struct {
	localAddr    [16]byte
	localScopeID uint32
	localPort    uint32
	owningPID    uint32
}

func (p *winPlatform) GetConnections(rules RulesConfig) []ConnectionEntry {
	procMap := make(map[uint32]ProcessInfo)
	for _, pr := range p.GetProcesses() {
		procMap[pr.PID] = pr
	}
	unusualSet := make(map[int]bool)
	for _, up := range rules.UnusualPorts {
		unusualSet[up] = true
	}

	var out []ConnectionEntry
	out = append(out, p.readTCP4(procMap, unusualSet, rules)...)
	out = append(out, p.readTCP6(procMap, unusualSet, rules)...)
	out = append(out, p.readUDP4(procMap, unusualSet, rules)...)
	out = append(out, p.readUDP6(procMap, unusualSet, rules)...)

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

func (p *winPlatform) readTCP4(procMap map[uint32]ProcessInfo, unusual map[int]bool, rules RulesConfig) []ConnectionEntry {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPID, 0)
	if size < 4 {
		return nil
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	ret, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPID, 0)
	if ret != 0 {
		return nil
	}
	num := binary.LittleEndian.Uint32(buf[0:4])
	rowSz := uint32(unsafe.Sizeof(tcpRowOwnerPID{}))
	var res []ConnectionEntry
	for i := uint32(0); i < num; i++ {
		off := 4 + i*rowSz
		if off+rowSz > uint32(len(buf)) {
			break
		}
		row := (*tcpRowOwnerPID)(unsafe.Pointer(&buf[off]))
		lip := ipv4FromDWORD(row.localAddr)
		rip := ipv4FromDWORD(row.remoteAddr)
		lp := ntohs16(row.localPort)
		rp := ntohs16(row.remotePort)
		st := tcpStateName(row.state)
		res = append(res, buildConnEntry("TCP", row.owningPID, lip, lp, rip, rp, st, procMap, unusual, rules, !p.isAdmin))
	}
	return res
}

func (p *winPlatform) readTCP6(procMap map[uint32]ProcessInfo, unusual map[int]bool, rules RulesConfig) []ConnectionEntry {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPID, 0)
	if size < 4 {
		return nil
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	ret, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPID, 0)
	if ret != 0 {
		return nil
	}
	num := binary.LittleEndian.Uint32(buf[0:4])
	rowSz := uint32(unsafe.Sizeof(tcp6RowOwnerPID{}))
	var res []ConnectionEntry
	for i := uint32(0); i < num; i++ {
		off := 4 + i*rowSz
		if off+rowSz > uint32(len(buf)) {
			break
		}
		row := (*tcp6RowOwnerPID)(unsafe.Pointer(&buf[off]))
		lip := net.IP(row.localAddr[:]).String()
		rip := net.IP(row.remoteAddr[:]).String()
		lp := ntohs16(row.localPort)
		rp := ntohs16(row.remotePort)
		st := tcpStateName(row.state)
		res = append(res, buildConnEntry("TCP", row.owningPID, lip, lp, rip, rp, st, procMap, unusual, rules, !p.isAdmin))
	}
	return res
}

func (p *winPlatform) readUDP4(procMap map[uint32]ProcessInfo, unusual map[int]bool, rules RulesConfig) []ConnectionEntry {
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
	if size < 4 {
		return nil
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	ret, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
	if ret != 0 {
		return nil
	}
	num := binary.LittleEndian.Uint32(buf[0:4])
	rowSz := uint32(unsafe.Sizeof(udpRowOwnerPID{}))
	var res []ConnectionEntry
	for i := uint32(0); i < num; i++ {
		off := 4 + i*rowSz
		if off+rowSz > uint32(len(buf)) {
			break
		}
		row := (*udpRowOwnerPID)(unsafe.Pointer(&buf[off]))
		lip := ipv4FromDWORD(row.localAddr)
		lp := ntohs16(row.localPort)
		res = append(res, buildConnEntry("UDP", row.owningPID, lip, lp, "*", 0, "LISTENING", procMap, unusual, rules, !p.isAdmin))
	}
	return res
}

func (p *winPlatform) readUDP6(procMap map[uint32]ProcessInfo, unusual map[int]bool, rules RulesConfig) []ConnectionEntry {
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet6, udpTableOwnerPID, 0)
	if size < 4 {
		return nil
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	ret, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, udpTableOwnerPID, 0)
	if ret != 0 {
		return nil
	}
	num := binary.LittleEndian.Uint32(buf[0:4])
	rowSz := uint32(unsafe.Sizeof(udp6RowOwnerPID{}))
	var res []ConnectionEntry
	for i := uint32(0); i < num; i++ {
		off := 4 + i*rowSz
		if off+rowSz > uint32(len(buf)) {
			break
		}
		row := (*udp6RowOwnerPID)(unsafe.Pointer(&buf[off]))
		lip := net.IP(row.localAddr[:]).String()
		lp := ntohs16(row.localPort)
		res = append(res, buildConnEntry("UDP", row.owningPID, lip, lp, "*", 0, "LISTENING", procMap, unusual, rules, !p.isAdmin))
	}
	return res
}

func buildConnEntry(proto string, pid uint32, lip string, lp int, rip string, rp int, state string, procMap map[uint32]ProcessInfo, unusual map[int]bool, rules RulesConfig, nonAdmin bool) ConnectionEntry {
	pr := procMap[pid]
	name := pr.Name
	if name == "" {
		if pid == 4 {
			name = "System"
		} else if pid == 0 {
			name = "Idle"
		} else {
			name = fmt.Sprintf("PID %d", pid)
		}
	}
	dir := "Outbound"
	if state == "LISTENING" {
		dir = "Listening"
	} else if lp < 1024 || (rp > 49151 && lp < rp) {
		dir = "Inbound"
	}
	scopeIP := rip
	if state == "LISTENING" || rip == "*" || rip == "0.0.0.0" || rip == "::" {
		scopeIP = lip
	}
	scope := classifyIPScope(scopeIP)
	bucket, label, ruleID := classifyProcessBucket(name, pr.Path, lp, rules)
	return ConnectionEntry{
		ID:            fmt.Sprintf("%s-%s-%d-%s-%d-%d", proto, lip, lp, rip, rp, pid),
		PID:           pid,
		ProcessName:   name,
		ProcessPath:   pr.Path,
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
		AdminRequired: nonAdmin && pr.Path == "" && pid > 4,
		UnusualPort:   unusual[lp] || (rp > 0 && unusual[rp]),
	}
}

// --- Windows Firewall, Persistence, DNS via Parameterized Hidden PowerShell ---

func (p *winPlatform) GetFirewallRules(rules RulesConfig, leases []PortLease) ([]FirewallRuleEntry, bool, string) {
	p.mu.Lock()
	stale := time.Since(p.fwCacheAt) > 25*time.Second || p.fwCacheAt.IsZero()
	cached := p.fwCache
	cachedOK := p.fwCacheOK
	p.mu.Unlock()

	if stale {
		script := `
$ErrorActionPreference = 'SilentlyContinue'
$portMap = @{}; Get-NetFirewallPortFilter | ForEach-Object { $portMap[$_.InstanceID] = $_ }
$addrMap = @{}; Get-NetFirewallAddressFilter | ForEach-Object { $addrMap[$_.InstanceID] = $_ }
$appMap  = @{}; Get-NetFirewallApplicationFilter | ForEach-Object { $appMap[$_.InstanceID] = $_ }
$items = Get-NetFirewallRule | Select-Object -First 300 | ForEach-Object {
  $id = $_.Name
  $pf = $portMap[$id]; $af = $addrMap[$id]; $ap = $appMap[$id]
  [PSCustomObject]@{
    name = [string]$_.Name
    displayName = [string]$_.DisplayName
    direction = [string]$_.Direction
    action = [string]$_.Action
    enabled = [bool]($_.Enabled -eq 'True' -or $_.Enabled -eq 1)
    profile = [string]$_.Profile
    protocol = if ($pf) { [string]$pf.Protocol } else { 'Any' }
    localPort = if ($pf) { [string]($pf.LocalPort -join ',') } else { 'Any' }
    remotePort = if ($pf) { [string]($pf.RemotePort -join ',') } else { 'Any' }
    localAddress = if ($af) { [string]($af.LocalAddress -join ',') } else { 'Any' }
    remoteAddress = if ($af) { [string]($af.RemoteAddress -join ',') } else { 'Any' }
    program = if ($ap) { [string]$ap.Program } else { '' }
  }
}
@($items) | ConvertTo-Json -Depth 3 -Compress
`
		out, err := runHiddenPowerShell(script, nil, 15*time.Second)
		if err == nil && len(bytes.TrimSpace(out)) > 0 {
			var raw []struct {
				Name          string `json:"name"`
				DisplayName   string `json:"displayName"`
				Direction     string `json:"direction"`
				Action        string `json:"action"`
				Enabled       bool   `json:"enabled"`
				Profile       string `json:"profile"`
				Protocol      string `json:"protocol"`
				LocalPort     string `json:"localPort"`
				RemotePort    string `json:"remotePort"`
				LocalAddress  string `json:"localAddress"`
				RemoteAddress string `json:"remoteAddress"`
				Program       string `json:"program"`
			}
			if json.Unmarshal(out, &raw) == nil {
				var parsed []FirewallRuleEntry
				for _, r := range raw {
					progName := filepath.Base(r.Program)
					portNum, _ := strconv.Atoi(strings.Split(r.LocalPort, ",")[0])
					bucket, _, matchedID := classifyProcessBucket(progName, r.Program, portNum, rules)
					if bucket == "third-party" && strings.Contains(strings.ToLower(r.DisplayName), "windows") {
						bucket = "windows-core"
					}
					scope, exposure := evaluateFirewallScope(r.LocalAddress, r.RemoteAddress, r.Profile)
					parsed = append(parsed, FirewallRuleEntry{
						ID:            r.Name,
						Name:          r.Name,
						DisplayName:   r.DisplayName,
						Direction:     r.Direction,
						Action:        r.Action,
						Enabled:       r.Enabled,
						Profile:       r.Profile,
						Protocol:      r.Protocol,
						LocalPort:     r.LocalPort,
						RemotePort:    r.RemotePort,
						LocalAddress:  r.LocalAddress,
						RemoteAddress: r.RemoteAddress,
						Program:       r.Program,
						Scope:         scope,
						ExposureLevel: exposure,
						Bucket:        bucket,
						MatchedRuleID: matchedID,
						Source:        "firewall",
					})
				}
				cached = parsed
				cachedOK = true
			}
		}
		p.mu.Lock()
		p.fwCache = cached
		p.fwCacheOK = cachedOK
		p.fwCacheAt = time.Now()
		p.mu.Unlock()
	}

	// Merge live config ecosystem rules so user edits appear even if no Windows Firewall rule exists yet
	entries := append([]FirewallRuleEntry(nil), cached...)
	for _, er := range rules.EcosystemRules {
		ports := "*"
		if len(er.Ports) > 0 {
			var ps []string
			for _, pt := range er.Ports {
				ps = append(ps, strconv.Itoa(pt))
			}
			ports = strings.Join(ps, ",")
		}
		scopeStr := strings.Join(er.AllowedScopes, "/")
		if scopeStr == "" {
			scopeStr = "Loopback"
		}
		exposure := "safe"
		if strings.Contains(scopeStr, "WAN") {
			exposure = "public"
		} else if strings.Contains(scopeStr, "LAN") {
			exposure = "lan"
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
			LocalAddress:  scopeStr,
			Program:       strings.Join(er.ProcessNames, ", "),
			Scope:         scopeStr,
			ExposureLevel: exposure,
			Bucket:        "ecosystem",
			MatchedRuleID: er.ID,
			Source:        "ecosystem-config",
		})
	}
	note := ""
	if !cachedOK {
		note = "Could not query Windows Firewall rules (check permissions or PowerShell policy)."
	}
	return entries, cachedOK, note
}

func evaluateFirewallScope(localAddr, remoteAddr, profile string) (scope, exposure string) {
	la := strings.ToLower(localAddr)
	ra := strings.ToLower(remoteAddr)
	prof := strings.ToLower(profile)
	if strings.Contains(la, "127.0.0.1") || strings.Contains(la, "::1") {
		return "Loopback", "safe"
	}
	if strings.Contains(prof, "public") || strings.Contains(ra, "any") || strings.Contains(ra, "0.0.0.0") || la == "any" {
		if strings.Contains(prof, "public") {
			return "WAN", "public"
		}
		return "LAN", "lan"
	}
	return "LAN", "lan"
}

func (p *winPlatform) ToggleFirewallRule(ruleName string, enable bool) error {
	if !p.isAdmin {
		return errors.New("Administrator privileges required to modify Windows Firewall rules")
	}
	script := `
$ErrorActionPreference = 'Stop'
if ($env:PCPG_ENABLE -eq 'true') {
  Enable-NetFirewallRule -Name $env:PCPG_RULE_NAME
} else {
  Disable-NetFirewallRule -Name $env:PCPG_RULE_NAME
}
`
	val := "false"
	if enable {
		val = "true"
	}
	_, err := runHiddenPowerShell(script, []string{
		"PCPG_RULE_NAME=" + ruleName,
		"PCPG_ENABLE=" + val,
	}, 10*time.Second)
	p.mu.Lock()
	p.fwCacheAt = time.Time{}
	p.mu.Unlock()
	return err
}

func (p *winPlatform) CreateBlockRule(displayName, program, remoteIP string, port int, protocol string) error {
	if !p.isAdmin {
		return errors.New("Administrator privileges required to create Windows Firewall block rules")
	}
	proto := strings.ToUpper(strings.TrimSpace(protocol))
	if proto != "TCP" && proto != "UDP" {
		proto = "Any"
	}
	// Safely pass all dynamic fields through environment variables (zero injection risk).
	script := `
$ErrorActionPreference = 'Stop'
$params = @{
  DisplayName = $env:PCPG_NAME
  Direction   = 'Outbound'
  Action      = 'Block'
  Enabled     = 'True'
  Protocol    = $env:PCPG_PROTO
}
if ($env:PCPG_PROGRAM) { $params['Program'] = $env:PCPG_PROGRAM }
if ($env:PCPG_REMOTE_IP -and $env:PCPG_REMOTE_IP -ne '*') { $params['RemoteAddress'] = $env:PCPG_REMOTE_IP }
if ($env:PCPG_PORT -and $env:PCPG_PORT -ne '0') { $params['RemotePort'] = $env:PCPG_PORT }
New-NetFirewallRule @params | Out-Null
`
	_, err := runHiddenPowerShell(script, []string{
		"PCPG_NAME=" + displayName,
		"PCPG_PROGRAM=" + program,
		"PCPG_REMOTE_IP=" + remoteIP,
		"PCPG_PORT=" + strconv.Itoa(port),
		"PCPG_PROTO=" + proto,
	}, 10*time.Second)
	p.mu.Lock()
	p.fwCacheAt = time.Time{}
	p.mu.Unlock()
	return err
}

func (p *winPlatform) GetPersistence() []PersistenceItem {
	p.mu.Lock()
	if !p.persCacheAt.IsZero() && time.Since(p.persCacheAt) < 45*time.Second {
		cached := p.persCache
		p.mu.Unlock()
		return cached
	}
	p.mu.Unlock()

	script := `
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$keys = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($k in $keys) {
  if (Test-Path $k) {
    $props = Get-ItemProperty -Path $k
    foreach ($p in $props.PSObject.Properties) {
      if ($p.Name -notlike 'PS*') {
        $out += [PSCustomObject]@{ type='registry-run'; location=$k; name=$p.Name; command=[string]$p.Value; enabled=$true }
      }
    }
  }
}
$folders = @(
  [Environment]::GetFolderPath('Startup'),
  [Environment]::GetFolderPath('CommonStartup')
)
foreach ($f in $folders) {
  if ($f -and (Test-Path $f)) {
    Get-ChildItem -Path $f -File | ForEach-Object {
      $out += [PSCustomObject]@{ type='startup-folder'; location=$f; name=$_.Name; command=$_.FullName; enabled=$true }
    }
  }
}
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | Select-Object -First 80 | ForEach-Object {
  $act = ($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; '
  $out += [PSCustomObject]@{ type='scheduled-task'; location=$_.TaskPath; name=$_.TaskName; command=$act.Trim(); enabled=($_.State -ne 'Disabled') }
}
@($out) | ConvertTo-Json -Depth 3 -Compress
`
	var items []PersistenceItem
	out, err := runHiddenPowerShell(script, nil, 15*time.Second)
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		var raw []PersistenceItem
		if json.Unmarshal(out, &raw) == nil {
			for i := range raw {
				raw[i].ID = fmt.Sprintf("pers-%d-%s", i, raw[i].Name)
				cmdLow := strings.ToLower(raw[i].Command)
				if strings.Contains(cmdLow, `\temp\`) || strings.Contains(cmdLow, `\appdata\local\temp\`) ||
					strings.Contains(cmdLow, "powershell") && strings.Contains(cmdLow, "-enc") {
					raw[i].Suspicious = true
					raw[i].Reason = "Launches from Temp directory or uses encoded PowerShell"
				}
			}
			items = raw
		}
	}
	p.mu.Lock()
	p.persCache = items
	p.persCacheAt = time.Now()
	p.mu.Unlock()
	return items
}

func (p *winPlatform) GetDNSCache() []DNSEntry {
	p.mu.Lock()
	if !p.dnsCacheAt.IsZero() && time.Since(p.dnsCacheAt) < 30*time.Second {
		cached := p.dnsCache
		p.mu.Unlock()
		return cached
	}
	p.mu.Unlock()

	script := `
$ErrorActionPreference = 'SilentlyContinue'
@(Get-DnsClientCache | Select-Object -First 100 | ForEach-Object {
  [PSCustomObject]@{ name=[string]$_.Entry; record=[string]$_.Type; data=[string]$_.Data; ttl=[int]$_.TimeToLive }
}) | ConvertTo-Json -Depth 2 -Compress
`
	var entries []DNSEntry
	out, err := runHiddenPowerShell(script, nil, 10*time.Second)
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		_ = json.Unmarshal(out, &entries)
	}
	p.mu.Lock()
	p.dnsCache = entries
	p.dnsCacheAt = time.Now()
	p.mu.Unlock()
	return entries
}

func (p *winPlatform) GetDropLog(prevOffset int64) (DropLogSummary, int64) {
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	logPath := filepath.Join(sysRoot, "System32", "LogFiles", "Firewall", "pfirewall.log")
	return parseFirewallDropLog(logPath, prevOffset, time.Now())
}

func (p *winPlatform) SetFirewallDropLogging(enable bool) error {
	if !p.isAdmin {
		return errors.New("Administrator privileges required to toggle Windows Firewall drop logging")
	}
	mode := "disable"
	if enable {
		mode = "enable"
	}
	cmd := exec.Command("netsh", "advfirewall", "set", "allprofiles", "logging", "droppedconnections", mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	if enable {
		// Ensure log filename and reasonable max size (4096 KB) are set
		cmd2 := exec.Command("netsh", "advfirewall", "set", "allprofiles", "logging", "maxfilesize", "4096")
		cmd2.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
		_ = cmd2.Run()
	}
	return nil
}

// --- OS Actions ---

func (p *winPlatform) OpenFileLocation(targetPath string) error {
	if _, err := os.Stat(targetPath); err != nil {
		return err
	}
	cmd := exec.Command("explorer.exe", "/select,"+targetPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	return cmd.Start()
}

func (p *winPlatform) OpenFolder(dir string) error {
	cmd := exec.Command("explorer.exe", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	return cmd.Start()
}

func (p *winPlatform) KillProcess(pid uint32) error {
	h, _, err := procOpenProcess.Call(processTerminate, 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("cannot open PID %d (may require Admin): %v", pid, err)
	}
	defer procCloseHandle.Call(h)
	ret, _, err2 := procTerminateProcess.Call(h, 1)
	if ret == 0 {
		return fmt.Errorf("failed to terminate PID %d: %v", pid, err2)
	}
	return nil
}

func (p *winPlatform) SetStartWithWindows(enable bool, exePath string) error {
	if enable {
		cmd := exec.Command("reg.exe", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"/v", AppShortName, "/t", "REG_SZ", "/d", `"`+exePath+`" --no-window`, "/f")
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
		return cmd.Run()
	}
	cmd := exec.Command("reg.exe", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
		"/v", AppShortName, "/f")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	_ = cmd.Run()
	return nil
}

func (p *winPlatform) CreateShortcuts(exePath, iconPath string) error {
	script := `
$ErrorActionPreference = 'Stop'
$ws = New-Object -ComObject WScript.Shell
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
foreach ($dir in @($desktop, $programs)) {
  if ($dir) {
    $lnk = $ws.CreateShortcut((Join-Path $dir ($env:PCPG_NAME + '.lnk')))
    $lnk.TargetPath = $env:PCPG_EXE
    $lnk.WorkingDirectory = Split-Path -Parent $env:PCPG_EXE
    if (Test-Path $env:PCPG_ICON) { $lnk.IconLocation = $env:PCPG_ICON + ',0' }
    $lnk.Description = $env:PCPG_NAME + ' — Local Security & Smart Cleanup'
    $lnk.Save()
  }
}
`
	_, err := runHiddenPowerShell(script, []string{
		"PCPG_NAME=" + AppName,
		"PCPG_EXE=" + exePath,
		"PCPG_ICON=" + iconPath,
	}, 15*time.Second)
	return err
}

func (p *winPlatform) IsReparsePoint(path string) bool {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attr, _, _ := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(ptr)))
	if attr == ^uintptr(0) {
		return false
	}
	return attr&fileAttrReparse != 0
}

func (p *winPlatform) HidePath(path string) error {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attr, _, _ := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(ptr)))
	if attr == ^uintptr(0) {
		return nil
	}
	_, _, _ = procSetFileAttributesW.Call(uintptr(unsafe.Pointer(ptr)), attr|fileAttrHidden)
	return nil
}

func (p *winPlatform) ExpandEnvPath(raw string) string {
	out := raw
	for _, key := range []string{"TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)"} {
		val := os.Getenv(key)
		if val != "" {
			out = replaceInsensitive(out, "%"+key+"%", val)
		}
	}
	return out
}

func (p *winPlatform) ProtectedSystemRoots() []string {
	sys := os.Getenv("SystemRoot")
	if sys == "" {
		sys = `C:\Windows`
	}
	up := os.Getenv("USERPROFILE")
	roots := []string{
		filepath.Join(sys, "System32"),
		filepath.Join(sys, "SysWOW64"),
		filepath.Join(sys, "WinSxS"),
		os.Getenv("ProgramFiles"),
		os.Getenv("ProgramFiles(x86)"),
	}
	if up != "" {
		roots = append(roots,
			filepath.Join(up, "Documents"),
			filepath.Join(up, "Desktop"),
			filepath.Join(up, "Pictures"),
			filepath.Join(up, "Videos"),
		)
	}
	return roots
}

// --- Helpers ---

func runHiddenPowerShell(script string, extraEnv []string, timeout time.Duration) ([]byte, error) {
	encoded := encodeUTF16LEBase64(script)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	cmd.Env = append(os.Environ(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return stdout.Bytes(), fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.Bytes(), nil
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return nil, errors.New("PowerShell helper timed out")
	}
}

func encodeUTF16LEBase64(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func checkWindowsElevated() bool {
	var token syscall.Handle
	hProc, _, _ := procGetCurrentProcess.Call()
	r, _, _ := procOpenProcessToken.Call(hProc, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return false
	}
	defer procCloseHandle.Call(uintptr(token))
	var elev uint32
	var retLen uint32
	r2, _, _ := procGetTokenInformation.Call(uintptr(token), tokenElevation, uintptr(unsafe.Pointer(&elev)), 4, uintptr(unsafe.Pointer(&retLen)))
	return r2 != 0 && elev != 0
}

func findChromiumBrowser() (string, string) {
	candidates := []struct {
		kind string
		path string
	}{
		{"Edge", filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe")},
		{"Edge", filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe")},
		{"Chrome", filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe")},
		{"Chrome", filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe")},
		{"Chrome", filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe")},
		{"Brave", filepath.Join(os.Getenv("ProgramFiles"), "BraveSoftware", "Brave-Browser", "Application", "brave.exe")},
	}
	for _, c := range candidates {
		if c.path != "" {
			if _, err := os.Stat(c.path); err == nil {
				return c.path, c.kind
			}
		}
	}
	return "", ""
}

func checkWebView2Installed() bool {
	cmd := exec.Command("reg.exe", "query", `HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`, "/v", "pv")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	if err := cmd.Run(); err == nil {
		return true
	}
	cmd2 := exec.Command("reg.exe", "query", `HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`, "/v", "pv")
	cmd2.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	return cmd2.Run() == nil
}

func copyUTF16(dst []uint16, src string) {
	u := syscall.StringToUTF16(src)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func ipv4FromDWORD(v uint32) string {
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)).String()
}

func ntohs16(v uint32) int {
	return int(((v & 0xFF) << 8) | ((v >> 8) & 0xFF))
}

func tcpStateName(st uint32) string {
	switch st {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTENING"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return "UNKNOWN"
	}
}

func replaceInsensitive(s, oldSub, newSub string) string {
	lowS := strings.ToLower(s)
	lowO := strings.ToLower(oldSub)
	idx := strings.Index(lowS, lowO)
	if idx < 0 {
		return s
	}
	return s[:idx] + newSub + s[idx+len(oldSub):]
}
