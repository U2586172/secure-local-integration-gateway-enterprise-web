package main

import (
	"net"
	"os"
	"os/user"
	"sort"
	"strings"
)

// TerminalInfo describes the workstation the gateway runs on.
type TerminalInfo struct {
	TerminalID   string   `json:"terminal_id"`
	Hostname     string   `json:"hostname"`
	MACAddresses []string `json:"mac_addresses"`
	IPAddresses  []string `json:"ip_addresses"`
	OSUser       string   `json:"os_user"`
}

// CollectTerminalInfo reads the host name, network interfaces and the
// operating system user. The terminal ID is the upper-case host name,
// which the enterprise server matches against its terminal registry.
func CollectTerminalInfo() (TerminalInfo, error) {
	host, err := os.Hostname()
	if err != nil {
		return TerminalInfo{}, err
	}
	info := TerminalInfo{
		TerminalID: strings.ToUpper(host),
		Hostname:   host,
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) == 0 {
				continue
			}
			info.MACAddresses = append(info.MACAddresses, strings.ToUpper(iface.HardwareAddr.String()))
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
					info.IPAddresses = append(info.IPAddresses, ipnet.IP.String())
				}
			}
		}
	}
	sort.Strings(info.MACAddresses)
	sort.Strings(info.IPAddresses)

	if u, err := user.Current(); err == nil {
		info.OSUser = u.Username
	}
	return info, nil
}
