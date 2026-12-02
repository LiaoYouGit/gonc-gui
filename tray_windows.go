//go:build windows

package main

// tray_windows.go keeps the app resident in the notification area. The main
// window is owned by Wails on the main thread; the tray runs on its own locked
// OS thread with a message-only window, and talks back to the app exclusively
// through the callbacks in trayHooks (never by touching Wails state).

import (
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	trayUser32  = windows.NewLazySystemDLL("user32.dll")
	trayShell32 = windows.NewLazySystemDLL("shell32.dll")
	trayKernel  = windows.NewLazySystemDLL("kernel32.dll")

	tProcRegisterClassExW    = trayUser32.NewProc("RegisterClassExW")
	tProcCreateWindowExW     = trayUser32.NewProc("CreateWindowExW")
	tProcDefWindowProcW      = trayUser32.NewProc("DefWindowProcW")
	tProcGetMessageW         = trayUser32.NewProc("GetMessageW")
	tProcTranslateMessage    = trayUser32.NewProc("TranslateMessage")
	tProcDispatchMessageW    = trayUser32.NewProc("DispatchMessageW")
	tProcPostQuitMessage     = trayUser32.NewProc("PostQuitMessage")
	tProcPostMessageW        = trayUser32.NewProc("PostMessageW")
	tProcDestroyWindow       = trayUser32.NewProc("DestroyWindow")
	tProcSetForegroundWindow = trayUser32.NewProc("SetForegroundWindow")
	tProcGetCursorPos        = trayUser32.NewProc("GetCursorPos")
	tProcCreatePopupMenu     = trayUser32.NewProc("CreatePopupMenu")
	tProcAppendMenuW         = trayUser32.NewProc("AppendMenuW")
	tProcTrackPopupMenu      = trayUser32.NewProc("TrackPopupMenu")
	tProcDestroyMenu         = trayUser32.NewProc("DestroyMenu")
	tProcLoadIconW           = trayUser32.NewProc("LoadIconW")
	tProcGetModuleHandleW    = trayKernel.NewProc("GetModuleHandleW")

	tProcExtractIconExW  = trayShell32.NewProc("ExtractIconExW")
	tProcShellNotifyIcon = trayShell32.NewProc("Shell_NotifyIconW")
)

const (
	tWM_CLOSE = 0x0010
	tWM_NULL  = 0x0000
	tWM_QUIT  = 0x0012
	tWM_APP   = 0x8000
	trayMsg   = tWM_APP + 1

	tWM_LBUTTONDBLCLK = 0x0203
	tWM_RBUTTONUP     = 0x0205

	tNIM_ADD        = 0
	tNIM_MODIFY     = 1
	tNIM_DELETE     = 2
	tNIM_SETVERSION = 4

	tNIF_MESSAGE = 0x00000001
	tNIF_ICON    = 0x00000002
	tNIF_TIP     = 0x00000004
	tNIF_INFO    = 0x00000010

	tNIIF_INFO = 0x00000001

	tTPM_RIGHTBUTTON = 0x0002
	tTPM_NONOTIFY    = 0x0080
	tTPM_RETURNCMD   = 0x0100

	trayCmdOpen = 1
	trayCmdQuit = 2

	tIDI_APPLICATION = 32512
)

type trayMsgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      trayPoint
}

type trayPoint struct {
	x, y int32
}

type trayWndClassExW struct {
	cbSize, style uint32
	wndProc       uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	menuName      uintptr
	className     uintptr
	iconSm        uintptr
}

type trayNotifyDataW struct {
	cbSize            uint32
	hWnd              uintptr
	uID               uint32
	uFlags            uint32
	uCallbackMessage  uint32
	hIcon             uintptr
	szTip             [128]uint16
	dwState           uint32
	dwStateMask       uint32
	szInfo            [256]uint16
	uTimeoutOrVersion uint32 // union { UINT uTimeout; UINT uVersion; }
	szInfoTitle       [64]uint16
	dwInfoFlags       uint32
	guidItem          [16]byte
	hBalloonIcon      uintptr
}

func init() {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if unsafe.Sizeof(trayMsgStruct{}) != 48 ||
			unsafe.Sizeof(trayWndClassExW{}) != 80 ||
			unsafe.Sizeof(trayNotifyDataW{}) != 976 {
			panic("tray win32 struct sizes do not match the Win64 ABI")
		}
	}
}

// trayHooks wires tray interactions back into the application. menuLabels and
// tooltip are evaluated at click time so a live language switch is reflected.
type trayHooks struct {
	tooltip    func() string
	menuLabels func() (open, quit string)
	onShow     func()
	onQuit     func()
}

var (
	trayMu       sync.Mutex
	trayHooksRef trayHooks
	trayHwnd     uintptr
	trayIcon     uintptr
	trayWndProc  = windows.NewCallback(trayWndProcHandler)
)

// startTray launches the tray on a dedicated OS thread. It is best effort:
// when the shell refuses the icon the goroutine exits and the app simply has
// no tray (closing the window then quits as before).
func startTray(hooks trayHooks) {
	trayMu.Lock()
	trayHooksRef = hooks
	trayMu.Unlock()
	go func() {
		runtime.LockOSThread()
		runTrayLoop()
	}()
}

// stopTray removes the icon and ends the tray loop. Safe from any thread and
// safe to call more than once.
func stopTray() {
	trayMu.Lock()
	hwnd := trayHwnd
	trayMu.Unlock()
	if hwnd != 0 {
		tProcPostMessageW.Call(hwnd, tWM_CLOSE, 0, 0)
	}
}

// trayNotify shows a balloon above the tray icon. Best effort no-op when the
// tray is not running.
func trayNotify(title, text string) {
	trayMu.Lock()
	hwnd := trayHwnd
	trayMu.Unlock()
	if hwnd == 0 {
		return
	}
	nid := trayNotifyDataW{}
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	nid.uFlags = tNIF_INFO
	copyToUTF16Fixed(nid.szInfoTitle[:], title)
	copyToUTF16Fixed(nid.szInfo[:], text)
	nid.dwInfoFlags = tNIIF_INFO
	tProcShellNotifyIcon.Call(tNIM_MODIFY, uintptr(unsafe.Pointer(&nid)))
}

func runTrayLoop() {
	hInstance, _, _ := tProcGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("GoncTransferTray")
	if err != nil {
		return
	}

	var wcex trayWndClassExW
	wcex.cbSize = uint32(unsafe.Sizeof(wcex))
	wcex.wndProc = trayWndProc
	wcex.hInstance = hInstance
	wcex.className = uintptr(unsafe.Pointer(className))
	if r, _, _ := tProcRegisterClassExW.Call(uintptr(unsafe.Pointer(&wcex))); r == 0 {
		return
	}

	// HWND_MESSAGE parent: a message-only window; the shell delivers tray
	// callbacks to it regardless.
	hwnd, _, _ := tProcCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, ^uintptr(2), 0, hInstance, 0)
	if hwnd == 0 {
		return
	}

	icon := trayLoadIcon(hInstance)

	trayMu.Lock()
	trayHwnd = hwnd
	trayIcon = icon
	trayMu.Unlock()

	nid := trayNotifyDataW{}
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	nid.uFlags = tNIF_MESSAGE | tNIF_ICON | tNIF_TIP
	nid.uCallbackMessage = trayMsg
	nid.hIcon = icon
	copyToUTF16Fixed(nid.szTip[:], "Gonc Transfer")
	if r, _, _ := tProcShellNotifyIcon.Call(tNIM_ADD, uintptr(unsafe.Pointer(&nid))); r == 0 {
		trayMu.Lock()
		trayHwnd, trayIcon = 0, 0
		trayMu.Unlock()
		return
	}
	v := uint32(4) // NOTIFYICON_VERSION_FOUR: wParam carries the x/y, lParam the event
	nid.uTimeoutOrVersion = v
	tProcShellNotifyIcon.Call(tNIM_SETVERSION, uintptr(unsafe.Pointer(&nid)))

	var m trayMsgStruct
	for {
		ret, _, _ := tProcGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 { // 0 = WM_QUIT, -1 = error
			break
		}
		tProcTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		tProcDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	trayMu.Lock()
	trayHwnd, trayIcon = 0, 0
	trayMu.Unlock()
}

// trayLoadIcon prefers the icon resource embedded in the running exe (the
// Wails build embeds it); dev builds without resources get the generic icon.
func trayLoadIcon(hInstance uintptr) uintptr {
	if exe, err := os.Executable(); err == nil {
		if p, err := windows.UTF16PtrFromString(exe); err == nil {
			var hIconLarge, hIconSmall uintptr
			r, _, _ := tProcExtractIconExW.Call(uintptr(unsafe.Pointer(p)), 0,
				uintptr(unsafe.Pointer(&hIconLarge)), uintptr(unsafe.Pointer(&hIconSmall)), 1)
			if r != 0 && hIconLarge != 0 {
				return hIconLarge
			}
			if r != 0 && hIconSmall != 0 {
				return hIconSmall
			}
		}
	}
	h, _, _ := tProcLoadIconW.Call(0, uintptr(tIDI_APPLICATION))
	return h
}

func trayWndProcHandler(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case trayMsg:
		// NOTIFYICON_VERSION_FOUR: low word of lParam is the event, low word
		// of wParam the icon id, high word of wParam the point.
		event := uint32(lParam) & 0xFFFF
		switch event {
		case tWM_LBUTTONDBLCLK, 0x0201 /* WM_LBUTTONUP */ :
			trayInvokeShow()
		case tWM_RBUTTONUP:
			trayShowMenu(hwnd)
		}
		return 0
	case tWM_CLOSE:
		tProcDestroyWindow.Call(hwnd)
		return 0
	case 0x0002 /* WM_DESTROY */ :
		nid := trayNotifyDataW{}
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		trayMu.Lock()
		nid.hWnd = trayHwnd
		trayHwnd = 0
		trayMu.Unlock()
		nid.uID = 1
		tProcShellNotifyIcon.Call(tNIM_DELETE, uintptr(unsafe.Pointer(&nid)))
		tProcPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := tProcDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

func trayInvokeShow() {
	trayMu.Lock()
	hooks := trayHooksRef
	trayMu.Unlock()
	if hooks.onShow != nil {
		hooks.onShow()
	}
}

func trayShowMenu(hwnd uintptr) {
	trayMu.Lock()
	hooks := trayHooksRef
	trayMu.Unlock()
	if hooks.menuLabels == nil || (hooks.onShow == nil && hooks.onQuit == nil) {
		return
	}
	open, quit := hooks.menuLabels()

	// SetForegroundWindow before the menu so it dismisses on outside clicks;
	// the WM_NULL afterwards un-sticks the foreground state.
	tProcSetForegroundWindow.Call(hwnd)
	hm, _, _ := tProcCreatePopupMenu.Call()
	if hm == 0 {
		return
	}
	openPtr, err1 := windows.UTF16PtrFromString(open)
	quitPtr, err2 := windows.UTF16PtrFromString(quit)
	if err1 == nil {
		tProcAppendMenuW.Call(hm, 0, trayCmdOpen, uintptr(unsafe.Pointer(openPtr)))
	}
	if err2 == nil {
		tProcAppendMenuW.Call(hm, 0, trayCmdQuit, uintptr(unsafe.Pointer(quitPtr)))
	}
	var pt trayPoint
	tProcGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	cmd, _, _ := tProcTrackPopupMenu.Call(hm,
		uintptr(tTPM_RIGHTBUTTON|tTPM_NONOTIFY|tTPM_RETURNCMD),
		uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	tProcDestroyMenu.Call(hm)
	tProcPostMessageW.Call(hwnd, tWM_NULL, 0, 0)
	_ = pt
	switch cmd {
	case trayCmdOpen:
		if hooks.onShow != nil {
			hooks.onShow()
		}
	case trayCmdQuit:
		if hooks.onQuit != nil {
			hooks.onQuit()
		}
	}
}

// copyToUTF16Fixed copies s into a fixed-size UTF-16 buffer, truncating when
// needed and always leaving room for the NUL terminator.
func copyToUTF16Fixed(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		u = u[:0] // interior NUL: leave the buffer empty
	}
	if len(u) > len(dst)-1 {
		u = u[:len(dst)-1]
	}
	copy(dst, u)
}
