package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	BoxDir      string
	BoxRun      string
	BoxRunState string
	BinDir      string
	BinName     string
	BinPath     string
	ScriptsDir  string

	BoxUser      string
	BoxGroup     string
	BoxUserGroup string
	BoxPid       string

	NetworkMode       string
	ProxyMode         string
	IPv6              string
	Quic              string
	PerformanceMode   string
	ProxyTCP          string
	ProxyUDP          string
	DNSHijackMode     string
	DNSHijackTCP      string
	DNSHijackUDP      string
	MihomoDNSForward  string

	TproxyPort    string
	RedirPort     string
	MihomoDNSPort string
	TunDevice     string
	Stack         string

	BypassCnIP   string
	BypassCnIPv4 string
	BypassCnIPv6 string

	AutoModifyConfig   string
	RunCrontab         string
	UpdateSubscription string
	UpdateGeo          string
	BootAutoStart      string
	LogMaskURL         string

	MihomoConfig    string
	SingConfig      string
	XrayConfig      string
	V2flyConfig     string
	HysteriaConfig  string

	MihomoProvidePath       string
	SubscriptionURLMihomo   []string
	NameProvideMihomoConfig []string
	SubscriptionURLSingbox  string
	CustomRulesSubs         string

	CgroupMemcg   string
	CgroupCpuset  string
	CgroupBlkio   string
	MemcgLimit    string
	AllowCPU      string
	Weight        string

	Intranet  []string
	Intranet6 []string

	UIDList        string
	PackagesList   []string
	GIDList        []string
	CnIPForceProxyApps []string

	CnIPURL    string
	CnIPFile   string
	CnIPv6URL  string
	CnIPv6File string

	APList      []string
	IgnoreAPList []string
	MacFilter   string
	MacMode     string
	MacsList    []string

	UseWifiListMode        string
	UseSsidMatching        string
	WifiSsidList           []string
	WifiBssidList          []string
	UseModuleOnWifi        string
	UseModuleOnWifiDisconnect string
	EnableNetworkServiceControl string
	InotifyLogEnabled      string

	MihomoStable    string
	SingboxStable   string
	RunWithCron     string
	IntervaUpdate   string
	Renew           string

	LogFile     string
	SystemPackagesFile string
}

var defaultIntranet = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4", "255.0.0.0/4", "255.255.255.0/24", "255.255.255.255/32",
}

var defaultIntranet6 = []string{
	"::/128", "::1/128", "::ffff:0:0/96", "100::/64", "64:ff9b::/96",
	"2001::/32", "2001:10::/28", "2001:20::/28", "2001:db8::/32",
	"2002::/16", "fe80::/10", "ff00::/8",
}

func Load(path string) (*Config, error) {
	cfg := &Config{}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, fmt.Errorf("config file not found: %s", path)
	}

	values, err := parseIni(path)
	if err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	cfg.BoxDir = "/data/adb/box"
	cfg.BoxRun = filepath.Join(cfg.BoxDir, "run")
	cfg.BoxRunState = filepath.Join(cfg.BoxRun, "state")
	cfg.BinDir = filepath.Join(cfg.BoxDir, "bin")
	cfg.ScriptsDir = filepath.Join(cfg.BoxDir, "scripts")
	cfg.LogFile = filepath.Join(cfg.BoxRun, "box.log")
	cfg.SystemPackagesFile = gOr(values, "system_packages_file", "/data/system/packages.list")

	cfg.BoxUser = gOr(values, "box_user", "root")
	cfg.BoxGroup = gOr(values, "box_group", "net_admin")
	cfg.BoxUserGroup = cfg.BoxUser + ":" + cfg.BoxGroup
	cfg.BoxPid = filepath.Join(cfg.BoxRun, "box.pid")

	cfg.BinName = gOr(values, "bin_name", "mihomo")
	cfg.BinPath = filepath.Join(cfg.BinDir, cfg.BinName)

	cfg.NetworkMode = gOr(values, "network_mode", "tproxy")
	cfg.ProxyMode = gOr(values, "proxy_mode", "white")
	cfg.IPv6 = gOr(values, "ipv6", "false")
	cfg.Quic = gOr(values, "quic", "enable")
	cfg.PerformanceMode = gOr(values, "performance_mode", "false")
	cfg.ProxyTCP = gOr(values, "proxy_tcp", "true")
	cfg.ProxyUDP = gOr(values, "proxy_udp", "true")
	cfg.DNSHijackMode = gOr(values, "dns_hijack_mode", "redirect")
	cfg.DNSHijackTCP = gOr(values, "dns_hijack_tcp", "true")
	cfg.DNSHijackUDP = gOr(values, "dns_hijack_udp", "true")
	cfg.MihomoDNSForward = gOr(values, "mihomo_dns_forward", "disable")

	cfg.TproxyPort = gOr(values, "tproxy_port", "7890")
	cfg.RedirPort = gOr(values, "redir_port", "7892")
	cfg.MihomoDNSPort = gOr(values, "mihomo_dns_port", "1053")
	cfg.TunDevice = gOr(values, "tun_device", "meta")
	cfg.Stack = gOr(values, "stack", "gvisor")

	cfg.BypassCnIP = gOr(values, "bypass_cn_ip", "false")
	cfg.BypassCnIPv4 = gOr(values, "bypass_cn_ip_v4", "false")
	cfg.BypassCnIPv6 = gOr(values, "bypass_cn_ip_v6", "false")

	cfg.AutoModifyConfig = gOr(values, "auto_modify_config", "true")
	cfg.RunCrontab = gOr(values, "run_crontab", "false")
	cfg.UpdateSubscription = gOr(values, "update_subscription", "false")
	cfg.UpdateGeo = gOr(values, "update_geo", "false")
	cfg.BootAutoStart = gOr(values, "boot_auto_start", "true")
	cfg.LogMaskURL = gOr(values, "LOG_MASK_URL", "mask")
	cfg.Renew = gOr(values, "renew", "false")

	cfg.MihomoConfig = filepath.Join(cfg.BoxDir, "mihomo", "config.yaml")
	cfg.SingConfig = filepath.Join(cfg.BoxDir, "sing-box", "config.json")
	cfg.XrayConfig = filepath.Join(cfg.BoxDir, "xray", "config.json")
	cfg.V2flyConfig = filepath.Join(cfg.BoxDir, "v2fly", "config.json")
	cfg.HysteriaConfig = filepath.Join(cfg.BoxDir, "hysteria", "config.yaml")

	cfg.MihomoProvidePath = filepath.Join(cfg.BoxDir, "mihomo", "proxy_providers")
	cfg.CustomRulesSubs = gOr(values, "custom_rules_subs", "false")

	cfg.CgroupMemcg = gOr(values, "cgroup_memcg", "false")
	cfg.CgroupCpuset = gOr(values, "cgroup_cpuset", "false")
	cfg.CgroupBlkio = gOr(values, "cgroup_blkio", "false")
	cfg.MemcgLimit = gOr(values, "memcg_limit", "256M")
	cfg.AllowCPU = gOr(values, "allow_cpu", "")
	cfg.Weight = gOr(values, "weight", "900")

	cfg.UIDList = filepath.Join(cfg.BoxRunState, "appuid.list")

	cfg.Intranet = parseList(gOr(values, "intranet", ""))
	if len(cfg.Intranet) == 0 {
		cfg.Intranet = defaultIntranet
	}
	cfg.Intranet6 = parseList(gOr(values, "intranet6", ""))
	if len(cfg.Intranet6) == 0 {
		cfg.Intranet6 = defaultIntranet6
	}

	cfg.PackagesList = parseList(gOr(values, "packages_list", ""))
	cfg.GIDList = parseList(gOr(values, "gid_list", ""))
	cfg.CnIPForceProxyApps = parseList(gOr(values, "cnip_force_proxy_apps", ""))

	cfg.CnIPURL = gOr(values, "cn_ip_url", "")
	cfg.CnIPFile = gOr(values, "cn_ip_file", filepath.Join(cfg.BoxDir, "cnip", "cnip.txt"))
	cfg.CnIPv6URL = gOr(values, "cn_ipv6_url", "")
	cfg.CnIPv6File = gOr(values, "cn_ipv6_file", filepath.Join(cfg.BoxDir, "cnip", "cnip6.txt"))

	cfg.APList = parseList(gOr(values, "ap_list", ""))
	cfg.IgnoreAPList = parseList(gOr(values, "ignore_ap_list", ""))
	cfg.MacFilter = gOr(values, "mac_filter", "false")
	cfg.MacMode = gOr(values, "mac_mode", "blacklist")
	cfg.MacsList = parseList(gOr(values, "macs_list", ""))

	cfg.UseWifiListMode = gOr(values, "use_wifi_list_mode", "blacklist")
	cfg.UseSsidMatching = gOr(values, "use_ssid_matching", "false")
	cfg.WifiSsidList = parseList(gOr(values, "wifi_ssids_list", ""))
	cfg.WifiBssidList = parseList(gOr(values, "wifi_bssids_list", ""))
	cfg.UseModuleOnWifi = gOr(values, "use_module_on_wifi", "true")
	cfg.UseModuleOnWifiDisconnect = gOr(values, "use_module_on_wifi_disconnect", "true")
	cfg.EnableNetworkServiceControl = gOr(values, "enable_network_service_control", "false")
	cfg.InotifyLogEnabled = gOr(values, "inotify_log_enabled", "false")

	cfg.MihomoStable = gOr(values, "mihomo_stable", "enable")
	cfg.SingboxStable = gOr(values, "singbox_stable", "enable")
	cfg.RunWithCron = gOr(values, "run_crontab", "false")
	cfg.IntervaUpdate = gOr(values, "interva_update", "0 4 * * *")

	cfg.SubscriptionURLMihomo = parseList(gOr(values, "subscription_url_mihomo", ""))
	cfg.NameProvideMihomoConfig = parseList(gOr(values, "name_provide_mihomo_config", ""))
	cfg.SubscriptionURLSingbox = gOr(values, "subscription_url_singbox", "")

	return cfg, nil
}

func IsMixedOrTun(cfg *Config) bool {
	return cfg.NetworkMode == "mixed" || cfg.NetworkMode == "tun"
}

func ModeNeedsTproxy(cfg *Config) bool {
	return cfg.NetworkMode == "tproxy" || cfg.NetworkMode == "enhance"
}

func ModeNeedsRedirect(cfg *Config) bool {
	return cfg.NetworkMode == "redirect" || cfg.NetworkMode == "mixed" || cfg.NetworkMode == "enhance"
}

func parseIni(path string) (map[string]string, error) {
	values := make(map[string]string)
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			value := strings.TrimSpace(line[idx+1:])
			value = strings.Trim(value, "\"'")
			values[key] = value
		}
	}
	return values, scanner.Err()
}

func gOr(values map[string]string, key, defaultVal string) string {
	if v, ok := values[key]; ok && v != "" {
		return v
	}
	return defaultVal
}

func parseList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

func ParseBool(s string) bool {
	return s == "true" || s == "1" || s == "yes"
}

func ParseInt(s string, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}