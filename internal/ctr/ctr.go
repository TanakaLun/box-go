package ctr

import (
	"strings"

	"box-for-root/internal/exec"
)

func GetWifiIface() string {
	out, err := exec.Run("ip", "route")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 5 && fields[0] == "default" {
				iface := fields[4]
				if _, err := exec.Run("ip", "link", "show", iface); err == nil {
					return iface
				}
			}
		}
	}

	out, err = exec.Run("ip", "link")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "wlan") || strings.Contains(line, "swlan") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					iface := strings.TrimSpace(parts[1])
					if strings.HasPrefix(iface, "wlan") || strings.HasPrefix(iface, "swlan") {
						return iface
					}
				}
			}
		}
	}

	return "wlan0"
}

func GetCurrentSSID() string {
	iface := GetWifiIface()

	out, _ := exec.Run("cmd", "wifi", "status")
	if out != "" {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "SSID:") {
				parts := strings.SplitN(line, "\"", 2)
				if len(parts) == 2 {
					ssid := strings.TrimSuffix(parts[1], "\"")
					if ssid != "<unknown ssid>" {
						return ssid
					}
				}
			}
		}
	}

	out, _ = exec.Run("iwconfig", iface)
	if out != "" {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "ESSID:") {
				parts := strings.SplitN(line, "\"", 2)
				if len(parts) == 2 {
					ssid := strings.TrimSuffix(parts[1], "\"")
					if ssid != "off/any" {
						return ssid
					}
				}
			}
		}
	}

	return "unknown"
}

func GetCurrentBSSID() string {
	iface := GetWifiIface()

	out, _ := exec.Run("cmd", "wifi", "status")
	if out != "" {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "BSSID:") {
				parts := strings.Fields(line)
				for _, part := range parts {
					if len(part) == 17 && strings.Count(part, ":") == 5 {
						return strings.ToLower(part)
					}
				}
			}
		}
	}

	out, _ = exec.Run("iw", "dev", iface, "link")
	if out != "" {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "Connected to") {
				parts := strings.Fields(line)
				if len(parts) >= 3 {
					return strings.ToLower(parts[2])
				}
			}
		}
	}

	return "unknown"
}

func IsWifiConnected() string {
	iface := GetWifiIface()
	out, _ := exec.Run("ip", "addr", "show", iface)
	if strings.Contains(out, "inet ") || strings.Contains(out, "inet6 ") {
		return "wifi"
	}
	return "not_wifi"
}

func GetWifiIP() string {
	iface := GetWifiIface()
	out, _ := exec.Run("ip", "addr", "show", iface)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "inet ") {
			parts := strings.Fields(line)
			for _, part := range parts {
				if strings.Contains(part, ".") && !strings.HasPrefix(part, "127.") {
					parts2 := strings.Split(part, "/")
					return parts2[0]
				}
			}
		}
	}
	return ""
}

func IsSsidInList(ssid string, list []string) bool {
	for _, item := range list {
		if ssid == item {
			return true
		}
	}
	return false
}

func IsBssidInList(bssid string, list []string) bool {
	for _, item := range list {
		if strings.ToLower(bssid) == strings.ToLower(item) {
			return true
		}
	}
	return false
}

type NetworkPolicy struct {
	EnableOnWifi       bool
	EnableOnDisconnect bool
	UseSsidMatching    bool
	WifiListMode       string
	WifiSsidList       []string
	WifiBssidList      []string
}

func ShouldEnableService(wifiStatus, ssid, bssid string, policy *NetworkPolicy) bool {
	if wifiStatus == "not_wifi" {
		return policy.EnableOnDisconnect
	}

	if !policy.EnableOnWifi {
		return false
	}

	if policy.UseSsidMatching {
		var matched bool
		if len(policy.WifiBssidList) > 0 && bssid != "unknown" {
			matched = IsBssidInList(bssid, policy.WifiBssidList)
		} else {
			matched = IsSsidInList(ssid, policy.WifiSsidList)
		}

		if matched {
			return policy.WifiListMode == "whitelist"
		}
		return policy.WifiListMode != "whitelist"
	}

	return true
}