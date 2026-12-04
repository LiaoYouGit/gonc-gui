// revsrv — 诊断 harness：以 GUI 完全相同的方式起 VPN 服务端
// （StartP2PLinkAgentWithOptions + ReverseHub + UseUDP + P2PWithLAN），
// 并复刻 goncrunner 的反向访问管理器（轮询授权客户端网段 → 提权
// helper 装 GoncR 反向 TUN 路由）。仅用于现场诊断，不属于产品代码。
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v2/goncembed"

	"gonc-gui/internal/vpnhelper"
)

type printCB struct{}

func (printCB) Event(level string, message string) { fmt.Printf("[evt/%s] %s\n", level, message) }
func (printCB) P2PReport(topic string, side string, status string, network string, mode string, peer string, timestamp int64, pid int) {
	fmt.Printf("[p2p] %s %s %s %s %s %s\n", topic, side, status, network, mode, peer)
}
func (printCB) Ready(endpoint string) { fmt.Printf("[ready] %s\n", endpoint) }
func (printCB) Stopped(exitCode int)  { fmt.Printf("[stopped] code=%d\n", exitCode) }
func (printCB) Error(message string)  { fmt.Printf("[ERR] %s\n", message) }

func main() {
	// 提权 helper 自重启入口：StartElevated 会带 --vpn-helper 再次运行本
	// exe，必须先于 linkagent 逻辑分发，否则提权进程起来后不会回连而超时。
	if len(os.Args) >= 2 && os.Args[1] == "--vpn-helper" {
		fs := flag.NewFlagSet("vpn-helper", flag.ContinueOnError)
		connectAddr := fs.String("connect", "", "helper callback address")
		token := fs.String("token", "", "helper authentication token")
		if err := fs.Parse(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := vpnhelper.Run(*connectAddr, *token); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Println("usage: revsrv <passphrase>")
		os.Exit(2)
	}
	pass := os.Args[1]
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	session, err := goncembed.StartP2PLinkAgentWithOptions(pass, true, "", "", "-p2p-with-lan", goncembed.LinkAgentOptions{
		ReverseHub: true,
		App:        "gonc-gui",
		Hostname:   "WIN-20240628OYS",
	}, printCB{})
	if err != nil {
		fmt.Println("start failed:", err)
		os.Exit(1)
	}

	var (
		helper *vpnhelper.Client
		active bool
		cur    []string
	)
	ensure := func() (*vpnhelper.Client, error) {
		if helper != nil {
			return helper, nil
		}
		h, err := vpnhelper.StartElevated(ctx)
		if err != nil {
			return nil, err
		}
		helper = h
		return h, nil
	}
	cleanup := func() {
		if helper != nil {
			if active {
				_ = helper.ReverseStop()
			}
			_ = helper.Close()
			helper = nil
		}
		active = false
		cur = nil
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	fmt.Println("[revsrv] running; polling reverse routes every 3s")
	for {
		select {
		case <-session.Done():
			cleanup()
			fmt.Println("[revsrv] session ended")
			return
		case <-ctx.Done():
			session.Stop()
			cleanup()
			fmt.Println("[revsrv] interrupted")
			return
		case <-ticker.C:
		}
		hub := session.LinkReverseHubAddr()
		if hub == "" {
			continue
		}
		want := planRoutes()
		if len(want) == 0 {
			continue
		}
		h, err := ensure()
		if err != nil {
			fmt.Println("[revsrv] helper err:", err)
			continue
		}
		if !active {
			fmt.Println("[revsrv] ReverseStart hub=", hub, "routes=", strings.Join(want, ","))
			if err := h.ReverseStart(hub, want); err != nil {
				fmt.Println("[revsrv] ReverseStart err:", err)
				continue
			}
			active = true
			cur = want
			continue
		}
		if strings.Join(want, ",") != strings.Join(cur, ",") {
			fmt.Println("[revsrv] ReverseRoutes", strings.Join(want, ","))
			if err := h.ReverseRoutes(want); err == nil {
				cur = want
			}
		}
	}
}

// planRoutes 简化版 planReverseRoutes：取 allow_reverse 客户端 IPv4 网段
// 并集。诊断 harness 不做保护地址剔除（正式 GUI 会整段剔除覆盖本机接口
// 或打洞端点的网段）；本环境客户端 192.168.2.0/24 与服务端不重叠。
func planRoutes() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, c := range goncembed.LinkClientsSnapshot() {
		if !c.AllowReverse {
			continue
		}
		for _, n := range c.Networks {
			p, err := netip.ParsePrefix(n)
			if err != nil || p.Addr().Is6() {
				continue
			}
			if _, dup := seen[p.String()]; dup {
				continue
			}
			seen[p.String()] = struct{}{}
			out = append(out, p.String())
		}
	}
	sort.Strings(out)
	return out
}
