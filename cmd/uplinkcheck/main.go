// Command uplinkcheck prints what the VPN client would detect as the physical
// uplink interface for engine -local binding (dev diagnostic).
package main

import (
	"fmt"

	"gonc-gui/internal/winvpn"
)

func main() {
	iface := winvpn.UplinkInterfaceName()
	if iface == "" {
		fmt.Println("uplink: NOT DETECTED (empty)")
		return
	}
	fmt.Printf("uplink: %q\n", iface)
}
