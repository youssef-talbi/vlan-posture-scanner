// Package vantage records where a scan ran from.
package vantage

import (
	"net"
	"os"
)

// Info describes the machine that performed the scan.
type Info struct {
	Hostname  string   `json:"hostname"`
	Addresses []string `json:"addresses"`
	// Position: "inside-segment", "routed", or "unknown".
	Position string `json:"position"`
	Note     string `json:"note"`
}

const (
	PositionInside  = "inside-segment"
	PositionRouted  = "routed"
	PositionUnknown = "unknown"
)

// Detect inspects the local interfaces and determines whether this machine sits inside the CIDR it is about to scan.
func Detect(targetCIDR string) Info {
	info := classify(targetCIDR, localAddresses())
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	return info
}

// classify is split out from interface enumeration so tests can pass known addresses instead of relying on the host's real ones.
func classify(targetCIDR string, addresses []string) Info {
	info := Info{Position: PositionUnknown, Addresses: addresses}

	_, network, err := net.ParseCIDR(targetCIDR)
	if err != nil {
		info.Note = "Target range could not be parsed; scan coverage cannot be assessed."
		return info
	}

	for _, addr := range addresses {
		ip := net.ParseIP(addr)
		if ip != nil && network.Contains(ip) {
			info.Position = PositionInside
			info.Note = "Scanner held an address within the scanned range, so no " +
				"inter-segment filtering could hide a service. Absent findings " +
				"can be read as genuinely absent."
			return info
		}
	}

	info.Position = PositionRouted
	info.Note = "Scanner reached the segment across a router. Any firewall or ACL " +
		"between the two may have blocked ports silently, so an absent finding " +
		"may mean the port was unreachable rather than compliant. For a complete " +
		"inventory, scan from within the segment or confirm the scanner host is " +
		"permitted to reach every port in the configured list."
	return info
}

// localAddresses returns the machine's non-loopback IPv4 addresses.
func localAddresses() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipnet.IP.To4(); v4 != nil {
				out = append(out, v4.String())
			}
		}
	}
	return out
}
