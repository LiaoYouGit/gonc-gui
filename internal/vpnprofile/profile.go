package vpnprofile

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	defaultName        = "Default"
	defaultDNS         = "8.8.8.8\n2001:4860:4860::8888"
	defaultRoutes      = "0.0.0.0/1\n128.0.0.0/1\n::/0"
	defaultMTU         = 1400
	defaultRouteMetric = 1
)

type Profile struct {
	DisconnectProtection bool   `json:"disconnectProtection"`
	ReconnectDNS         string `json:"reconnectDns"`
	Name                 string `json:"name"`
	Passphrase           string `json:"passphrase"`
	UseUDP               bool   `json:"useUdp"`
	// UDPAutoDefault 标记该配置已经历"UDP 默认开启"迁移（引擎 -u 已是
	// UDP 优先 + TCP 自动回退，VPN 模式默认启用）。为 false 时 Load 会
	// 一次性置 UseUDP=true 并打上标记；此后用户显式关闭的选择原样保留。
	UDPAutoDefault bool   `json:"udpAutoDefault,omitempty"`
	P2PWithLAN     bool   `json:"p2pWithLan"`
	RouteIPv6      bool   `json:"routeIpv6"`
	DNSServers     string `json:"dnsServers"`
	RouteCIDRs     string `json:"routeCidrs"`
	LinkConfig     string `json:"linkConfig"`
	MTU            int    `json:"mtu"`
	RouteMetric    int    `json:"routeMetric"`
	BlockDNSLeak   bool   `json:"blockDnsLeak"`
	ExtraArgs      string `json:"extraArgs"`
	TunnelOnly     bool   `json:"tunnelOnly"`
	// ReverseAccess（服务端角色）开启"访问客户端网络"：服务端本机可触达
	// 已授权客户端的自身网络。
	ReverseAccess bool `json:"reverseAccess,omitempty"`
	// AllowReverse（客户端角色）开启"允许服务端访问我的网络"：随 hello 通告
	// allow_reverse，服务端按此授权装路由。
	AllowReverse bool `json:"allowReverse,omitempty"`
}

type Store struct {
	Version  int       `json:"version"`
	Selected int       `json:"selected"`
	Profiles []Profile `json:"profiles"`
}

func DefaultStore() Store {
	return Store{
		Version:  1,
		Selected: 0,
		Profiles: []Profile{DefaultProfile(defaultName)},
	}
}

func DefaultProfile(name string) Profile {
	if strings.TrimSpace(name) == "" {
		name = defaultName
	}
	return Profile{
		Name:           name,
		UseUDP:         true,
		UDPAutoDefault: true,
		DNSServers:     defaultDNS,
		RouteCIDRs:     defaultRoutes,
		MTU:            defaultMTU,
		RouteMetric:    defaultRouteMetric,
	}
}

func Load() (Store, error) {
	path, err := filePath()
	if err != nil {
		return DefaultStore(), err
	}
	encrypted, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return DefaultStore(), nil
	}
	if err != nil {
		return DefaultStore(), err
	}
	data, err := unprotect(encrypted)
	if err != nil {
		return DefaultStore(), err
	}
	var store Store
	if err := json.Unmarshal(data, &store); err != nil {
		return DefaultStore(), err
	}
	migrateUDPDDefault(&store)
	normalize(&store)
	return store, nil
}

// migrateUDPDDefault 一次性把旧版本配置迁到"UDP 默认开启"：无标记的配置
// 置 UseUDP=true 并打标记。标记一旦存在，用户显式关闭的选择不再被覆盖。
// 迁移只改内存中的返回值，落盘由下一次 Save 自然完成。
func migrateUDPDDefault(store *Store) {
	for i := range store.Profiles {
		if !store.Profiles[i].UDPAutoDefault {
			store.Profiles[i].UseUDP = true
			store.Profiles[i].UDPAutoDefault = true
		}
	}
}

func Save(store Store) error {
	normalize(&store)
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	encrypted, err := protect(data)
	if err != nil {
		return err
	}
	path, err := filePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, encrypted, 0o600)
}

func filePath() (string, error) {
	dir, err := userConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "Gonc", "gonc-gui", "vpn-profiles.json.enc"), nil
}

func userConfigDir() (string, error) {
	if runtime.GOOS == "windows" {
		return os.UserConfigDir()
	}
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))
	if sudoUser == "" || sudoUser == "root" {
		return os.UserConfigDir()
	}
	u, err := user.Lookup(sudoUser)
	if err != nil || strings.TrimSpace(u.HomeDir) == "" {
		return os.UserConfigDir()
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(u.HomeDir, "Library", "Application Support"), nil
	}
	if configHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); configHome != "" && !strings.HasPrefix(configHome, "/root/") {
		return configHome, nil
	}
	return filepath.Join(u.HomeDir, ".config"), nil
}

func normalize(store *Store) {
	if store.Version <= 0 {
		store.Version = 1
	}
	if len(store.Profiles) == 0 {
		store.Profiles = []Profile{DefaultProfile(defaultName)}
	}
	for i := range store.Profiles {
		profile := &store.Profiles[i]
		profile.Name = strings.TrimSpace(profile.Name)
		if profile.Name == "" {
			profile.Name = defaultName
		}
		profile.Passphrase = strings.TrimSpace(profile.Passphrase)
		profile.LinkConfig = strings.TrimSpace(profile.LinkConfig)
		profile.ExtraArgs = strings.TrimSpace(profile.ExtraArgs)
		profile.ReconnectDNS = strings.TrimSpace(profile.ReconnectDNS)
		profile.MTU = normalizeMTU(profile.MTU)
		profile.RouteMetric = normalizeRouteMetric(profile.RouteMetric)
		profile.DNSServers = normalizeLines(profile.DNSServers)
		if profile.DNSServers == "" {
			profile.DNSServers = defaultDNS
		}
		profile.RouteCIDRs = normalizeLines(profile.RouteCIDRs)
		if profile.RouteCIDRs == "" {
			profile.RouteCIDRs = defaultRoutes
		}
	}
	if store.Selected < 0 {
		store.Selected = 0
	}
	if store.Selected >= len(store.Profiles) {
		store.Selected = len(store.Profiles) - 1
	}
}

func normalizeMTU(value int) int {
	if value < 576 || value > 9000 {
		return defaultMTU
	}
	return value
}

func normalizeRouteMetric(value int) int {
	if value < 1 || value > 9999 {
		return defaultRouteMetric
	}
	return value
}

func normalizeLines(value string) string {
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}
