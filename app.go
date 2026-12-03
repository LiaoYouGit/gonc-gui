package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"gonc-gui/internal/appupdate"
	"gonc-gui/internal/goncrunner"
	"gonc-gui/internal/httpdownload"
	"gonc-gui/internal/nearbyapp"
	"gonc-gui/internal/receivecompare"
	"gonc-gui/internal/receivedfile"
	"gonc-gui/internal/sharecontent"
	"gonc-gui/internal/taskbar"
	"gonc-gui/internal/vpnprofile"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const updateManifestURL = "https://www.gonc.cc/gui/manifest.json"

type App struct {
	ctx context.Context

	mu                    sync.Mutex
	uiLanguage            string
	quitting              bool
	closeBehavior         string
	sendRunner            *goncrunner.Runner
	receiveRunner         *goncrunner.Runner
	vpnServerRunner       *goncrunner.Runner
	vpnClientRunner       *goncrunner.Runner
	receiveLocalHTTPURL   string
	vpnReceiveHTTPURL     string
	downloadCancel        context.CancelFunc
	downloadDone          chan struct{}
	downloadID            int64
	compareJob            *receivecompare.Job
	compareCancel         context.CancelFunc
	compareDone           chan struct{}
	compareSequence       uint64
	compareURL            string
	startupSharePaths     []string
	shareContent          *sharecontent.Manager
	importNativeClipboard func() (sharecontent.ClipboardResult, error)
	clipboardGetText      func(context.Context) (string, error)
	createShareText       func(string, string) (string, error)
	nearby                *nearbyapp.Manager
	autostartVPN          bool // dev aid: -autostart-vpn starts the selected VPN profile on launch
}

type TransferRequest struct {
	DisconnectProtection bool     `json:"disconnectProtection"`
	ReconnectDNS         string   `json:"reconnectDns"`
	Mode                 string   `json:"mode"`
	ClientRunID          int64    `json:"clientRunId,omitempty"`
	Password             string   `json:"password"`
	SharePaths           []string `json:"sharePaths"`
	SaveDir              string   `json:"saveDir"`
	DownloadSubPath      string   `json:"downloadSubPath"`
	UseUDP               bool     `json:"useUDP"`
	P2PWithLAN           bool     `json:"p2pWithLan"`
	Upstream             string   `json:"upstream"`
	DNSForward           string   `json:"dnsForward"`
	DNSServers           string   `json:"dnsServers"`
	RouteCIDRs           string   `json:"routeCidrs"`
	LinkConfig           string   `json:"linkConfig"`
	MTU                  int      `json:"mtu"`
	RouteMetric          int      `json:"routeMetric"`
	BlockDNSLeak         bool     `json:"blockDnsLeak"`
	EnableIPv6           bool     `json:"enableIpv6"`
	TunnelOnly           bool     `json:"tunnelOnly"`
	// 服务端反向访问（访问客户端网络）与客户端授权（允许服务端访问我的网络）。
	ReverseAccess bool `json:"reverseAccess"`
	AllowReverse  bool `json:"allowReverse"`
	ExtraArgs     string `json:"extraArgs"`
}

type ClientP2PStatusReport struct {
	goncrunner.P2PStatusReport
	ClientRunID int64 `json:"clientRunId"`
}

func tagClientP2PReport(clientRunID int64, report goncrunner.P2PStatusReport) ClientP2PStatusReport {
	return ClientP2PStatusReport{P2PStatusReport: report, ClientRunID: clientRunID}
}

func validateTransferClientRunID(mode goncrunner.Mode, clientRunID int64) error {
	if (mode == goncrunner.ModeSend || mode == goncrunner.ModeReceive) && clientRunID <= 0 {
		return errors.New("client run ID is required for file transfer")
	}
	return nil
}

type AppStatus struct {
	Running          bool   `json:"running"`
	SendRunning      bool   `json:"sendRunning"`
	ReceiveRunning   bool   `json:"receiveRunning"`
	VPNServerRunning bool   `json:"vpnServerRunning"`
	VPNClientRunning bool   `json:"vpnClientRunning"`
	LocalHTTPURL     string `json:"localHTTPUrl"`
	Downloading      bool   `json:"downloading"`
	DefaultSaveDir   string `json:"defaultSaveDir"`
}

type RemoteListResponse struct {
	ServerURL string                  `json:"serverUrl"`
	Files     []httpdownload.FileInfo `json:"files"`
	FileCount int                     `json:"fileCount"`
	DirCount  int                     `json:"dirCount"`
	TotalSize int64                   `json:"totalSize"`
}

type ReceivedFileState struct {
	RemotePath string `json:"remotePath"`
	Available  bool   `json:"available"`
}

type ReceivedFileActionResult struct {
	Unavailable bool   `json:"unavailable"`
	Error       string `json:"error"`
}

type VPNProfile = vpnprofile.Profile
type VPNProfileStore = vpnprofile.Store

func NewApp(startupSharePaths []string) *App {
	shareContent := sharecontent.NewManager()
	return &App{
		uiLanguage:            "en",
		sendRunner:            goncrunner.New(),
		receiveRunner:         goncrunner.New(),
		vpnServerRunner:       goncrunner.New(),
		vpnClientRunner:       goncrunner.New(),
		startupSharePaths:     append([]string(nil), startupSharePaths...),
		shareContent:          shareContent,
		importNativeClipboard: shareContent.ImportNativeClipboard,
		clipboardGetText:      wailsruntime.ClipboardGetText,
		createShareText:       shareContent.CreateText,
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	startRunLog()
	a.closeBehavior = loadCloseBehavior()
	a.startNearby()
	startTray(trayHooks{
		tooltip: func() string { return "Gonc Transfer" },
		menuLabels: func() (open, quit string) {
			if a.currentUILanguage() == "zh" {
				return "打开主窗口", "退出"
			}
			return "Open Gonc Transfer", "Quit"
		},
		onShow: func() {
			if a.ctx == nil {
				return
			}
			wailsruntime.WindowUnminimise(a.ctx)
			wailsruntime.WindowShow(a.ctx)
		},
		onQuit: a.requestQuit,
	})
	if a.autostartVPN {
		go a.autostartVPNClient()
	}
}

// autostartVPNClient is a development aid (-autostart-vpn): start the
// selected VPN client profile right after launch so tunnel sessions can be
// exercised and diagnosed without clicking through the UI.
func (a *App) autostartVPNClient() {
	time.Sleep(1500 * time.Millisecond)
	store, err := vpnprofile.Load()
	if err != nil {
		appRunLog.logf("autostart vpn: load profiles failed: %v", err)
		return
	}
	if len(store.Profiles) == 0 {
		appRunLog.logf("autostart vpn: no saved profiles")
		return
	}
	selected := store.Selected
	if selected < 0 || selected >= len(store.Profiles) {
		selected = 0
	}
	p := store.Profiles[selected]
	appRunLog.logf("autostart vpn: profile %q useUDP=%v tunnelOnly=%v dp=%v mtu=%d metric=%d dns=%q routes=%q extra=%q",
		p.Name, p.UseUDP, p.TunnelOnly, p.DisconnectProtection, p.MTU, p.RouteMetric, p.DNSServers, p.RouteCIDRs, p.ExtraArgs)
	err = a.StartTransfer(TransferRequest{
		Mode:                 string(goncrunner.ModeVPNClient),
		Password:             p.Passphrase,
		UseUDP:               p.UseUDP,
		P2PWithLAN:           p.P2PWithLAN,
		DNSServers:           p.DNSServers,
		RouteCIDRs:           p.RouteCIDRs,
		LinkConfig:           p.LinkConfig,
		MTU:                  p.MTU,
		RouteMetric:          p.RouteMetric,
		BlockDNSLeak:         p.BlockDNSLeak,
		DisconnectProtection: p.DisconnectProtection,
		ReconnectDNS:         p.ReconnectDNS,
		EnableIPv6:           p.RouteIPv6,
		TunnelOnly:           p.TunnelOnly,
		AllowReverse:         p.AllowReverse,
		ExtraArgs:            p.ExtraArgs,
	})
	if err != nil {
		appRunLog.logf("autostart vpn failed: %v", err)
	} else {
		appRunLog.logf("autostart vpn: started")
	}
}

// requestQuit performs the real exit behind the tray menu: mark quitting so
// beforeClose lets the close through, stop transfers without dialogs, and let
// Wails unwind into shutdown() for the rest of the cleanup.
func (a *App) requestQuit() {
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()
	if a.ctx == nil {
		os.Exit(0)
	}
	go func() {
		_ = a.stopAllTransfers(false) // best effort; shutdown() cleans up again
		wailsruntime.Quit(a.ctx)
	}()
}

func (a *App) shutdown(ctx context.Context) {
	appRunLog.logf("app shutdown")
	stopTray()
	if a.nearby != nil {
		a.nearby.Close()
	}
	if err := a.cleanup(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Application cleanup failed:", err)
	}
	stopRunLog()
}

func (a *App) SetUILanguage(language string) {
	if language != "zh" {
		language = "en"
	}
	a.mu.Lock()
	a.uiLanguage = language
	a.mu.Unlock()
}

func (a *App) currentUILanguage() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.uiLanguage
}

type closeDialogFunc func(context.Context, wailsruntime.MessageDialogOptions) (string, error)

// Close-behavior persistence. The first click on the window close button
// asks the user what future clicks should do; the answer is stored here so
// it survives restarts. "minimize" hides to the notification area, "quit"
// exits the application, "ask" shows the prompt again.
type closeBehaviorStore struct {
	Behavior string `json:"behavior"`
}

func appConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "Gonc", "gonc-gui"), nil
}

func loadCloseBehavior() string {
	dir, err := appConfigDir()
	if err != nil {
		return "ask"
	}
	data, err := os.ReadFile(filepath.Join(dir, "close-behavior.json"))
	if err != nil {
		return "ask"
	}
	var store closeBehaviorStore
	if err := json.Unmarshal(data, &store); err != nil {
		return "ask"
	}
	switch store.Behavior {
	case "minimize", "quit", "ask":
		return store.Behavior
	}
	return "ask"
}

func saveCloseBehavior(behavior string) error {
	dir, err := appConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(closeBehaviorStore{Behavior: behavior})
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "close-behavior.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SetCloseBehavior records what the window close button should do from now
// on. Called by the frontend after the user answers the one-time prompt.
func (a *App) SetCloseBehavior(behavior string) error {
	switch behavior {
	case "minimize", "quit", "ask":
	default:
		return fmt.Errorf("unknown close behavior %q", behavior)
	}
	a.mu.Lock()
	a.closeBehavior = behavior
	a.mu.Unlock()
	return saveCloseBehavior(behavior)
}

// GetCloseBehavior returns the stored close button behavior ("minimize",
// "quit" or "ask") so the About dialog can show and change it later; an
// empty value means the user has not decided yet (same as "ask").
func (a *App) GetCloseBehavior() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closeBehavior
}

// QuitApp exits the whole application. Used by the close-behavior prompt
// when the user picks "quit" and by nothing else; the tray menu calls
// requestQuit directly.
func (a *App) QuitApp() {
	a.requestQuit()
}

// beforeClose decides what a close request means. Closing the window (X
// button, taskbar close, programmatic close) follows the stored close
// behavior: minimize to the notification area, exit, or — until the user
// has chosen — emit "app:ask-close-behavior" once and keep the window open
// so the frontend can ask. Only requestQuit() (tray menu, stored "quit"
// behavior, quitting == true) lets the real close through.
func (a *App) beforeClose(ctx context.Context) bool {
	a.mu.Lock()
	quitting := a.quitting
	behavior := a.closeBehavior
	a.mu.Unlock()
	if quitting {
		return false
	}
	switch behavior {
	case "quit":
		a.requestQuit()
		return true
	case "minimize":
		wailsruntime.WindowHide(ctx)
		return true
	default:
		// No choice recorded yet: abort this close and let the frontend
		// prompt. If the frontend never came up, fall back to hiding.
		if a.ctx != nil {
			wailsruntime.EventsEmit(a.ctx, "app:ask-close-behavior")
			return true
		}
		wailsruntime.WindowHide(ctx)
		return true
	}
}

func cleanupBeforeClose(ctx context.Context, language string, cleanup func() error, show closeDialogFunc) bool {
	if err := cleanup(); err != nil {
		title, message := "VPN cleanup failed", "Network cleanup did not complete. The app will remain open; retry Stop VPN.\n\n"
		if language == "zh" {
			title, message = "VPN 清理失败", "网络配置未能完全恢复，程序将保持打开。请重试停止 VPN。\n\n"
		}
		_, _ = show(ctx, wailsruntime.MessageDialogOptions{Type: wailsruntime.ErrorDialog, Title: title, Message: message + err.Error()})
		return true
	}
	return false
}

func preventCloseForStatus(ctx context.Context, status AppStatus, language string, show closeDialogFunc) bool {
	var modules []string
	if language == "zh" {
		if status.SendRunning {
			modules = append(modules, "文件发送")
		}
		if status.ReceiveRunning {
			modules = append(modules, "文件接收")
		}
		if status.VPNServerRunning {
			modules = append(modules, "VPN 服务端")
		}
		if status.VPNClientRunning {
			modules = append(modules, "VPN 客户端")
		}
	} else {
		if status.SendRunning {
			modules = append(modules, "File sending")
		}
		if status.ReceiveRunning {
			modules = append(modules, "File receiving")
		}
		if status.VPNServerRunning {
			modules = append(modules, "VPN server")
		}
		if status.VPNClientRunning {
			modules = append(modules, "VPN client")
		}
	}
	if len(modules) == 0 {
		return false
	}

	title := "Confirm exit"
	message := "The following modules are running:\n\n• " + strings.Join(modules, "\n• ") + "\n\nExiting will stop them. Are you sure you want to exit?"
	if language == "zh" {
		title = "确认退出"
		message = "以下功能模块正在运行：\n\n• " + strings.Join(modules, "\n• ") + "\n\n退出将停止这些模块，确定退出吗？"
	}
	answer, err := show(ctx, wailsruntime.MessageDialogOptions{
		Type:          wailsruntime.QuestionDialog,
		Title:         title,
		Message:       message,
		Buttons:       []string{"Yes", "No"},
		DefaultButton: "No",
		CancelButton:  "No",
	})
	return err != nil || answer != "Yes"
}

func (a *App) SelectFiles() ([]string, error) {
	return wailsruntime.OpenMultipleFilesDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: "Select files to send",
	})
}

func (a *App) SelectFolder(title string) (string, error) {
	if title == "" {
		title = "Select folder"
	}
	return wailsruntime.OpenDirectoryDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: title,
	})
}

func (a *App) StartupSharePaths() []string {
	return append([]string(nil), a.startupSharePaths...)
}

func (a *App) CreateTextShare(text string) (string, error) {
	if text == "" {
		return "", errors.New("text content is empty")
	}
	return a.createShareText("text", text)
}

func (a *App) ImportClipboard() (sharecontent.ClipboardResult, error) {
	result, err := a.importNativeClipboard()
	if err == nil {
		return result, nil
	}
	if !errors.Is(err, sharecontent.ErrClipboardUnsupported) {
		return sharecontent.ClipboardResult{}, err
	}
	text, err := a.clipboardGetText(a.ctx)
	if err != nil {
		return sharecontent.ClipboardResult{}, fmt.Errorf("%w: read clipboard text: %w", sharecontent.ErrClipboardAccess, err)
	}
	if text == "" {
		return sharecontent.ClipboardResult{}, sharecontent.ErrClipboardUnsupported
	}
	path, err := a.createShareText("clipboard-text", text)
	if err != nil {
		return sharecontent.ClipboardResult{}, fmt.Errorf("%w: create clipboard text: %w", sharecontent.ErrClipboardTemporaryFile, err)
	}
	return sharecontent.ClipboardResult{Paths: []string{path}, Kind: sharecontent.ClipboardText}, nil
}

func (a *App) ReleaseGeneratedSharePaths(paths []string) error {
	return a.shareContent.Release(paths)
}

func (a *App) CheckForUpdate(currentVersion string) (appupdate.Result, error) {
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	client := &http.Client{Timeout: 10 * time.Second}
	return appupdate.Check(ctx, client, updateManifestURL, currentVersion, runtime.GOOS, runtime.GOARCH)
}

func (a *App) OpenSaveDir(saveDir string) (string, error) {
	if strings.TrimSpace(saveDir) == "" {
		saveDir = defaultSaveDir()
	}
	dir, err := filepath.Abs(saveDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer.exe", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		cmd = exec.Command("xdg-open", dir)
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return dir, nil
}

func (a *App) CheckReceivedFiles(saveDir string, files []httpdownload.FileInfo) []ReceivedFileState {
	checked := receivedfile.Check(saveDir, files)
	out := make([]ReceivedFileState, len(checked))
	for i, state := range checked {
		out[i] = ReceivedFileState(state)
	}
	return out
}

func (a *App) RevealReceivedFile(saveDir string, file httpdownload.FileInfo) ReceivedFileActionResult {
	return classifyRevealError(receivedfile.Reveal(saveDir, file))
}

func (a *App) RevealSharePath(path string) ReceivedFileActionResult {
	return classifyRevealError(receivedfile.RevealPath(path))
}

func classifyRevealError(err error) ReceivedFileActionResult {
	if err == nil {
		return ReceivedFileActionResult{}
	}
	return ReceivedFileActionResult{
		Unavailable: errors.Is(err, receivedfile.ErrUnavailable),
		Error:       err.Error(),
	}
}

func (a *App) GeneratePassword() (string, error) {
	return generateSecureRandomString(24)
}

func (a *App) IsAdministrator() bool {
	return isAdministrator()
}

func (a *App) LoadVPNProfiles() (VPNProfileStore, error) {
	return vpnprofile.Load()
}

// LocalNetDiagnosisInfo 汇总 UDP 开关相关的本机网络状况，供 UI 提示。
type LocalNetDiagnosisInfo struct {
	// HasGlobalIPv6：本机任一已启用、非回环接口上存在 2000::/3 全球单播
	// IPv6 地址。没有它不代表 UDP 不可用（NAT 兼容时 IPv4 打洞即可），
	// 但它是穿透对称型 NAT 的主要途径。
	HasGlobalIPv6 bool `json:"hasGlobalIPv6"`
}

func (a *App) LocalNetDiagnosis() LocalNetDiagnosisInfo {
	return LocalNetDiagnosisInfo{HasGlobalIPv6: hasGlobalIPv6Address()}
}

// hasGlobalIPv6Address 报告本机是否有可出公网的 IPv6 地址（2000::/3）。
// 排除链路本地 fe80::/10、ULA fc00::/7、回环与未启用接口。
func hasGlobalIPv6Address() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagUp == 0 || ifaces[i].Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip6 := ip.To16()
			if ip6 == nil || ip.To4() != nil {
				continue // IPv4 或 IPv4-mapped
			}
			if ip.IsLinkLocalUnicast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
				continue
			}
			if ip6[0]&0xE0 == 0x20 { // 2000::/3 全球单播
				return true
			}
		}
	}
	return false
}

func (a *App) SaveVPNProfiles(store VPNProfileStore) error {
	return vpnprofile.Save(store)
}

func (a *App) SetTaskbarProgress(doneBytes, totalBytes int64) {
	if doneBytes <= 0 || totalBytes <= 0 || doneBytes >= totalBytes {
		taskbar.Clear()
		return
	}
	taskbar.SetProgress(uint64(doneBytes), uint64(totalBytes))
}

func (a *App) ClearTaskbarProgress() {
	taskbar.Clear()
}

func (a *App) Status() AppStatus {
	sendRunning := a.sendRunner.IsRunning()
	receiveRunning := a.receiveRunner.IsRunning()
	vpnServerRunning := a.vpnServerRunner.IsRunning()
	vpnClientRunning := a.vpnClientRunner.IsRunning()
	a.mu.Lock()
	localURL := a.receiveLocalHTTPURL
	downloading := a.downloadCancel != nil
	a.mu.Unlock()
	return AppStatus{
		Running:          sendRunning || receiveRunning || vpnServerRunning || vpnClientRunning,
		SendRunning:      sendRunning,
		ReceiveRunning:   receiveRunning,
		VPNServerRunning: vpnServerRunning,
		VPNClientRunning: vpnClientRunning,
		LocalHTTPURL:     localURL,
		Downloading:      downloading,
		DefaultSaveDir:   defaultSaveDir(),
	}
}

func (a *App) StartTransfer(req TransferRequest) error {
	appRunLog.logf("StartTransfer mode=%s tunnelOnly=%v dp=%v udp=%v mtu=%d metric=%d blockDNSLeak=%v ipv6=%v dns=%q routes=%q link=%q extra=%q passLen=%d",
		req.Mode, req.TunnelOnly, req.DisconnectProtection, req.UseUDP, req.MTU, req.RouteMetric, req.BlockDNSLeak, req.EnableIPv6,
		req.DNSServers, req.RouteCIDRs, req.LinkConfig, req.ExtraArgs, len(req.Password))
	if a.ctx == nil {
		return errors.New("application is not ready")
	}
	req.Password = strings.TrimSpace(req.Password)
	if isWeakPassword(req.Password) {
		return errors.New("password is too weak; use at least 8 characters with letters and digits")
	}

	mode := goncrunner.Mode(req.Mode)
	confirmed := false
	if mode == goncrunner.ModeVPNClient && req.DisconnectProtection && !req.TunnelOnly {
		plan, err := goncrunner.PlanProtection(goncrunner.Request{ReconnectDNS: req.ReconnectDNS, ExtraArgs: req.ExtraArgs})
		if err != nil {
			return err
		}
		if len(plan.Overrides) > 0 {
			confirmed, err = confirmVPNBypassOverrides(a.ctx, plan, a.currentUILanguage(), wailsruntime.MessageDialog)
			if err != nil {
				return err
			}
			if !confirmed {
				return errors.New("VPN_START_CANCELLED")
			}
		}
	}
	if err := validateTransferClientRunID(mode, req.ClientRunID); err != nil {
		return err
	}
	if mode == goncrunner.ModeReceive {
		if err := a.stopReceivedComparison(); err != nil {
			return err
		}
		a.mu.Lock()
		a.receiveLocalHTTPURL = ""
		a.mu.Unlock()
	}

	runner, err := a.runnerForMode(mode)
	if err != nil {
		return err
	}

	err = runner.Start(a.ctx, goncrunner.Request{
		Mode:                    mode,
		Password:                req.Password,
		SharePaths:              req.SharePaths,
		SaveDir:                 req.SaveDir,
		DownloadSubPath:         req.DownloadSubPath,
		UseUDP:                  req.UseUDP,
		P2PWithLAN:              req.P2PWithLAN,
		Upstream:                req.Upstream,
		DNSForward:              req.DNSForward,
		DNSServers:              req.DNSServers,
		RouteCIDRs:              req.RouteCIDRs,
		LinkConfig:              req.LinkConfig,
		MTU:                     req.MTU,
		RouteMetric:             req.RouteMetric,
		BlockDNSLeak:            req.BlockDNSLeak,
		DisconnectProtection:    req.DisconnectProtection,
		ReconnectDNS:            req.ReconnectDNS,
		BypassOverrideConfirmed: confirmed,
		EnableIPv6:              req.EnableIPv6,
		TunnelOnly:              req.TunnelOnly,
		VPNReverseAccess:        req.ReverseAccess,
		VPNAllowReverse:         req.AllowReverse,
		// VPN 双向文件互传：两端都要起共享服务与通告（路径可为空，稍后在
		// UI 里添加）；非 VPN 模式不启用。
		VPNTransfer: mode == goncrunner.ModeVPNServer || mode == goncrunner.ModeVPNClient,
		ExtraArgs:   req.ExtraArgs,
	}, func(event goncrunner.Event) {
		event.Mode = string(mode)
		event.ClientRunID = req.ClientRunID
		appRunLog.logEvent(string(mode), event)
		if mode == goncrunner.ModeReceive && event.Type == "local_http" && event.LocalURL != "" {
			a.mu.Lock()
			a.receiveLocalHTTPURL = event.LocalURL
			a.mu.Unlock()
		}
		if (mode == goncrunner.ModeVPNServer || mode == goncrunner.ModeVPNClient) && event.Type == "vpn_receive_ready" && event.LocalURL != "" {
			a.mu.Lock()
			a.vpnReceiveHTTPURL = event.LocalURL
			a.mu.Unlock()
		}
		wailsruntime.EventsEmit(a.ctx, "gonc:event", event)
	}, func(report goncrunner.P2PStatusReport) {
		wailsruntime.EventsEmit(a.ctx, "p2p:report", tagClientP2PReport(req.ClientRunID, report))
	})
	return err
}

func (a *App) StopTransfer(mode string) error {
	appRunLog.logf("StopTransfer mode=%s", mode)
	return a.stopTransfer(goncrunner.Mode(mode), true)
}

func (a *App) UpdateSharePaths(paths []string) error {
	return a.sendRunner.UpdateSharePaths(paths)
}

func (a *App) stopTransfer(mode goncrunner.Mode, requireRunning bool) error {
	runner, err := a.runnerForMode(mode)
	if err != nil {
		return err
	}
	if mode == goncrunner.ModeReceive {
		if err := a.stopReceivedComparison(); err != nil {
			return err
		}
		a.StopHTTPDownload()
		a.mu.Lock()
		a.receiveLocalHTTPURL = ""
		a.mu.Unlock()
	}
	if mode == goncrunner.ModeVPNServer || mode == goncrunner.ModeVPNClient {
		a.StopHTTPDownload()
		a.mu.Lock()
		a.vpnReceiveHTTPURL = ""
		a.mu.Unlock()
	}
	stopped, err := runner.StopWait(5 * time.Second)
	if err != nil {
		if !requireRunning && errors.Is(err, goncrunner.ErrNoTask) {
			return nil
		}
		return err
	}
	if !stopped {
		return errors.New("gonc embedded session did not exit within 5 seconds")
	}
	return nil
}

func (a *App) stopAllTransfers(requireRunning bool) error {
	var firstErr error
	for _, mode := range []goncrunner.Mode{goncrunner.ModeSend, goncrunner.ModeReceive, goncrunner.ModeVPNServer, goncrunner.ModeVPNClient} {
		if err := a.stopTransfer(mode, requireRunning); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	return firstErr
}

func (a *App) cleanup(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		done <- cleanupTransfersThenContent(
			func() error { return a.stopAllTransfers(false) },
			a.shareContent.Cleanup,
		)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(6 * time.Second):
		return errors.New("timed out waiting for gonc embedded session cleanup")
	}
}

func cleanupTransfersThenContent(stopTransfers, cleanupContent func() error) error {
	transferErr := stopTransfers()
	contentErr := cleanupContent()
	return errors.Join(transferErr, contentErr)
}

func (a *App) RemoteFiles(subPath string) (RemoteListResponse, error) {
	localURL := a.getActiveHTTPURL()
	if localURL == "" {
		return RemoteListResponse{}, errors.New("local HTTP endpoint is not ready")
	}
	ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
	defer cancel()
	files, err := httpdownload.List(ctx, localURL, subPath)
	if err != nil {
		return RemoteListResponse{}, err
	}
	resp := RemoteListResponse{
		ServerURL: localURL,
		Files:     files,
	}
	for _, file := range files {
		if file.IsDir {
			resp.DirCount++
		} else {
			resp.FileCount++
			if file.Size > 0 {
				resp.TotalSize += file.Size
			}
		}
	}
	return resp, nil
}

func clientTaskDownloadSink(clientTaskID int64, sink httpdownload.Sink) httpdownload.Sink {
	return func(event httpdownload.Event) {
		event.ClientTaskID = clientTaskID
		sink(event)
	}
}

func (a *App) StartHTTPDownload(saveDir, subPath string, includePaths []string, excludePaths []string, cachedFiles []httpdownload.FileInfo, resume bool, clientTaskID int64) error {
	if clientTaskID <= 0 {
		return errors.New("client task ID is required")
	}
	if saveDir == "" {
		saveDir = defaultSaveDir()
	}
	localURL := a.getActiveHTTPURL()
	if localURL == "" {
		return errors.New("local HTTP endpoint is not ready")
	}

	a.mu.Lock()
	if a.downloadCancel != nil {
		a.mu.Unlock()
		return errors.New("download is already running")
	}
	if a.compareCancel != nil {
		a.mu.Unlock()
		return errors.New("comparison or deletion is running")
	}
	if localURL != a.getActiveHTTPURL() {
		a.mu.Unlock()
		return errors.New("sender connection changed")
	}
	// A download can change the files held in a previous comparison snapshot.
	a.compareJob = nil
	a.compareURL = ""
	ctx, cancel := context.WithCancel(a.ctx)
	done := make(chan struct{})
	a.downloadCancel = cancel
	a.downloadDone = done
	a.downloadID++
	downloadID := a.downloadID
	a.mu.Unlock()

	d, err := httpdownload.New(httpdownload.Config{
		ServerURL:    localURL,
		SubPath:      subPath,
		SaveDir:      saveDir,
		IncludePaths: includePaths,
		ExcludePaths: excludePaths,
		CachedFiles:  cachedFiles,
		Concurrency:  4,
		Resume:       resume,
	})
	if err != nil {
		a.clearDownload(downloadID, done)
		return err
	}

	go func() {
		emit := clientTaskDownloadSink(clientTaskID, func(event httpdownload.Event) {
			wailsruntime.EventsEmit(a.ctx, "download:event", event)
		})
		err := d.Start(ctx, emit)
		if err != nil && !errors.Is(err, context.Canceled) {
			emit(httpdownload.Event{
				Type:    "status",
				Level:   "error",
				Message: err.Error(),
				Time:    time.Now().Format(time.RFC3339),
			})
		}
		a.clearDownload(downloadID, done)
	}()
	return nil
}

func (a *App) StopHTTPDownload() error {
	a.mu.Lock()
	cancel := a.downloadCancel
	done := a.downloadDone
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		// ctx cancel aborts the in-flight HTTP reads, but a downloader stuck in
		// a retry backoff could delay `done` arbitrarily; never let a stuck
		// download block the stop/quit path (field symptom: unresponsive app
		// when the peer quits mid-download).
		select {
		case <-done:
		case <-time.After(8 * time.Second):
		}
	}
	return nil
}

func (a *App) getLocalHTTPURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.receiveLocalHTTPURL
}

// getActiveHTTPURL prefers the receive-mode UI URL and falls back to the VPN
// file-transfer browse URL, so the remote list/download bindings work in both.
func (a *App) getActiveHTTPURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.receiveLocalHTTPURL != "" {
		return a.receiveLocalHTTPURL
	}
	return a.vpnReceiveHTTPURL
}

// ---- VPN 客户端详情与双向文件传输 ----

// VpnServerClients returns the VPN server's connected-client snapshot.
func (a *App) VpnServerClients(mode string) ([]goncrunner.LinkClientInfo, error) {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return nil, err
	}
	return runner.VpnServerClients(), nil
}

// VpnServerShareInfo returns what the VPN server announced (client side).
func (a *App) VpnServerShareInfo(mode string) (map[string]string, error) {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return nil, err
	}
	share, app, hostname := runner.VpnServerShare()
	return map[string]string{"share": share, "app": app, "hostname": hostname}, nil
}

// VpnTransferSetSharePaths updates the files this end offers to the peer.
func (a *App) VpnTransferSetSharePaths(mode string, paths []string) error {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return err
	}
	return runner.VpnTransferSetPaths(paths)
}

// VpnTransferSummary describes this end's share list.
func (a *App) VpnTransferSummary(mode string) string {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return ""
	}
	return runner.VpnTransferSummary()
}

// VpnTransferBrowse opens the peer's file list (downloads then reuse the
// receive bindings against the browse endpoint). ownerId selects a specific
// connected client on the server side; empty keeps the previous behaviour.
func (a *App) VpnTransferBrowse(mode string, ownerId string) error {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return err
	}
	return runner.VpnTransferBrowsePeer(ownerId)
}

// VpnTransferStopBrowse closes the peer browse session.
func (a *App) VpnTransferStopBrowse(mode string) error {
	runner, err := a.runnerForMode(goncrunner.Mode(mode))
	if err != nil {
		return err
	}
	runner.VpnTransferStopBrowse()
	a.mu.Lock()
	a.vpnReceiveHTTPURL = ""
	a.mu.Unlock()
	return nil
}

func (a *App) clearDownload(downloadID int64, done chan struct{}) {
	a.mu.Lock()
	if a.downloadID == downloadID && a.downloadDone == done {
		a.downloadCancel = nil
		a.downloadDone = nil
	}
	a.mu.Unlock()
	close(done)
}

func (a *App) runnerForMode(mode goncrunner.Mode) (*goncrunner.Runner, error) {
	switch mode {
	case goncrunner.ModeSend:
		return a.sendRunner, nil
	case goncrunner.ModeReceive:
		return a.receiveRunner, nil
	case goncrunner.ModeVPNServer:
		return a.vpnServerRunner, nil
	case goncrunner.ModeVPNClient:
		return a.vpnClientRunner, nil
	default:
		return nil, errors.New("unknown mode: " + string(mode))
	}
}

func defaultSaveDir() string {
	return defaultSaveDirFrom(platformDownloadsDir, os.UserHomeDir, os.Getwd)
}

func defaultSaveDirFrom(
	downloadsDir func() (string, error),
	homeDir func() (string, error),
	workingDir func() (string, error),
) string {
	downloads, err := downloadsDir()
	if err == nil && strings.TrimSpace(downloads) != "" {
		return filepath.Join(downloads, "GoncTransfer")
	}
	home, err := homeDir()
	if err == nil && home != "" {
		return filepath.Join(home, "Downloads", "GoncTransfer")
	}
	wd, err := workingDir()
	if err == nil && wd != "" {
		return filepath.Join(wd, "GoncTransfer")
	}
	return "GoncTransfer"
}

const passwordCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func generateSecureRandomString(length int) (string, error) {
	for {
		result, err := generateRandomString(length)
		if err != nil {
			return "", err
		}
		if !isWeakPassword(result) {
			return result, nil
		}
	}
}

func generateRandomString(length int) (string, error) {
	result := make([]byte, length)
	max := big.NewInt(int64(len(passwordCharset)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		result[i] = passwordCharset[n.Int64()]
	}
	return string(result), nil
}

func isWeakPassword(password string) bool {
	if len(password) < 8 {
		return true
	}

	lowerPassword := strings.ToLower(password)
	weakList := []string{
		"123456", "password", "12345678", "qwerty", "abc123", "111111", "123123",
	}
	for _, weak := range weakList {
		if lowerPassword == weak {
			return true
		}
	}

	var hasLetter, hasDigit bool
	for _, c := range password {
		if unicode.IsLetter(c) {
			hasLetter = true
		}
		if unicode.IsDigit(c) {
			hasDigit = true
		}
	}
	return !hasLetter || !hasDigit
}
