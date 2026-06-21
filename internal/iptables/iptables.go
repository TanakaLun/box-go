package iptables

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"box-for-root/internal/config"
	"box-for-root/internal/log"
)

const (
	fwmark          = "16777216/16777216"
	tableID         = "2024"
	prefID          = "100"
	tunBypassMark   = "33554432/33554432"
	tunBypassPref   = "98"
	tunRouteMark    = "50331648/50331648"
	tunRouteTable   = "2025"
	tunRoutePref    = "99"
)

var (
	ipv4Cmd = []string{"iptables"}
	ipv6Cmd = []string{"ip6tables"}
	activeIPv6 = false
)

func iptCmd() []string {
	if activeIPv6 {
		return ipv6Cmd
	}
	return ipv4Cmd
}

func isIPv6() bool { return activeIPv6 }

func init() {
	out, _ := run("getprop", "ro.build.version.release")
	if out != "" {
		major := strings.Split(out, ".")[0]
		if major >= "11" {
			ipv4Cmd = []string{"iptables", "-w", "100"}
			ipv6Cmd = []string{"ip6tables", "-w", "100"}
		}
	}
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runQ(name string, args ...string) {
	exec.Command(name, args...).Run()
}

func iptRun(args ...string) (string, error) {
	return run(iptCmd()[0], append(iptCmd()[1:], args...)...)
}

func iptRunQ(args ...string) {
	runQ(iptCmd()[0], append(iptCmd()[1:], args...)...)
}

func ensureChain(table, chain string) {
	iptRunQ("-t", table, "-N", chain)
	iptRunQ("-t", table, "-F", chain)
}

func chainExists(table, chain string) bool {
	_, err := iptRun("-t", table, "-L", chain)
	return err == nil
}

func cleanupChainFast(table, chain string) {
	iptRunQ("-t", table, "-F", chain)
	iptRunQ("-t", table, "-X", chain)
}

func ensureJump(table, parent, target string) {
	out, _ := iptRun("-t", table, "-C", parent, "-j", target)
	if out != "" || len(out) == 0 {
		check, _ := iptRun("-t", table, "-C", parent, "-j", target)
		if check == "" {
			iptRunQ("-t", table, "-I", parent, "-j", target)
		}
	}
}

func delJumpSilent(table, parent, target string) {
	iptRunQ("-t", table, "-D", parent, "-j", target)
}

func ensureRuleAppend(table, chain string, args ...string) {
	iptRunQ(append([]string{"-t", table, "-A", chain}, args...)...)
}

func ensureRuleInsert(table, chain string, args ...string) {
	iptRunQ(append([]string{"-t", table, "-I", chain}, args...)...)
}

func delRuleSilent(table, chain string, args ...string) {
	iptRunQ(append([]string{"-t", table, "-D", chain}, args...)...)
}

func delRuleIfExists(table, chain string, args ...string) {
	iptRunQ(append([]string{"-t", table, "-D", chain}, args...)...)
}

func fileHasEntries(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}

func capHasTarget(family, target string) bool {
	f := "/proc/net/ip_tables_targets"
	if family == "6" {
		f = "/proc/net/ip6_tables_targets"
	}
	data, err := os.ReadFile(f)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == target {
			return true
		}
	}
	return false
}

func capHasMatch(family, match string) bool {
	f := "/proc/net/ip_tables_matches"
	if family == "6" {
		f = "/proc/net/ip6_tables_matches"
	}
	data, err := os.ReadFile(f)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == match {
			return true
		}
	}
	return false
}

type Capabilities struct {
	TPROXY4            bool
	TPROXY6            bool
	SocketMatch        bool
	SocketTransparent  bool
	ConntrackMatch     bool
	ConnmarkMatch      bool
	ConnmarkTarget     bool
	IPset              bool
	IP6NAT             bool
}

func ip6NATSsupported() bool {
	_, err := run("ip6tables", "-t", "nat", "-L")
	return err == nil
}

func probeCapabilities(cfg *config.Config) *Capabilities {
	cap := &Capabilities{}

	if capHasTarget("4", "TPROXY") {
		cap.TPROXY4 = true
	}
	if capHasTarget("6", "TPROXY") {
		cap.TPROXY6 = true
	}
	if capHasMatch("4", "socket") || capHasMatch("6", "socket") {
		cap.SocketMatch = true
		ensureChain("mangle", "BOX_SOCKET_PROBE")
		_, err := iptRun("-t", "mangle", "-A", "BOX_SOCKET_PROBE", "-p", "tcp", "-m", "socket", "--transparent", "-j", "RETURN")
		if err == nil {
			cap.SocketTransparent = true
		}
		cleanupChainFast("mangle", "BOX_SOCKET_PROBE")
	}
	if capHasMatch("4", "conntrack") || capHasMatch("6", "conntrack") {
		cap.ConntrackMatch = true
	}
	if capHasMatch("4", "connmark") || capHasMatch("6", "connmark") {
		cap.ConnmarkMatch = true
	}
	if capHasTarget("4", "CONNMARK") || capHasTarget("6", "CONNMARK") {
		cap.ConnmarkTarget = true
	}
	if _, err := exec.LookPath("ipset"); err == nil {
		cap.IPset = true
	}
	if ip6NATSsupported() {
		cap.IP6NAT = true
	}

	log.Debug("Capabilities: TPROXY(v4=%v,v6=%v) socket=%v/%v conntrack=%v connmark=%v/%v ipset=%v ip6nat=%v",
		cap.TPROXY4, cap.TPROXY6, cap.SocketMatch, cap.SocketTransparent,
		cap.ConntrackMatch, cap.ConnmarkMatch, cap.ConnmarkTarget, cap.IPset, cap.IP6NAT)

	return cap
}

func applyCapabilityDowngrades(cfg *config.Config, cap *Capabilities) {
	if config.ModeNeedsTproxy(cfg) && !cap.TPROXY4 {
		log.Warn("Downgrade: TPROXY not supported, %s -> redirect", cfg.NetworkMode)
		cfg.NetworkMode = "redirect"
	}
	if cfg.DNSHijackMode == "tproxy" && !cap.TPROXY4 {
		log.Warn("Downgrade: TPROXY not supported, DNS hijack tproxy -> redirect")
		cfg.DNSHijackMode = "redirect"
	}
	if cfg.BypassCnIP == "true" && !cap.IPset {
		log.Warn("Downgrade: ipset unavailable, bypass_cn_ip -> false")
		cfg.BypassCnIP = "false"
		cfg.BypassCnIPv4 = "false"
		cfg.BypassCnIPv6 = "false"
	}
}

func addCoreBypassRule(table, chain, insertAction string) bool {
	if insertAction == "" {
		insertAction = "-A"
	}
	args := []string{"-t", table, insertAction, chain, "-m", "owner", "--uid-owner", cfg_box_user, "--gid-owner", cfg_box_group, "-j", "RETURN"}
	if _, err := iptRun(args...); err == nil {
		return true
	}
	args = []string{"-t", table, insertAction, chain, "-m", "owner", "--uid-owner", cfg_box_user, "-j", "RETURN"}
	if _, err := iptRun(args...); err == nil {
		return true
	}
	args = []string{"-t", table, insertAction, chain, "-m", "owner", "--gid-owner", cfg_box_group, "-j", "RETURN"}
	_, err := iptRun(args...)
	return err == nil
}

var cfg_box_user = ""
var cfg_box_group = ""

func setCoreUserGroup(user, group string) {
	cfg_box_user = user
	cfg_box_group = group
}

func appendCommonBypassRules(cfg *config.Config, table, chain string) {
	ensureLocalIPChain(table)
	if !activeIPv6 {
		for _, subnet := range cfg.Intranet {
			ensureRuleAppend(table, chain, "-d", subnet, "-j", "RETURN")
		}
		if cfg.BypassCnIP == "true" && cfg.BypassCnIPv4 == "true" && capIPset {
			ensureRuleAppend(table, chain, "-m", "set", "--match-set", "cnip", "dst", "-j", "RETURN")
		}
		ensureRuleAppend(table, chain, "-j", "LOCAL_IP_V4")
	} else {
		for _, subnet := range cfg.Intranet6 {
			ensureRuleAppend(table, chain, "-d", subnet, "-j", "RETURN")
		}
		if cfg.BypassCnIP == "true" && cfg.BypassCnIPv6 == "true" && capIPset {
			ensureRuleAppend(table, chain, "-m", "set", "--match-set", "cnip6", "dst", "-j", "RETURN")
		}
		ensureRuleAppend(table, chain, "-j", "LOCAL_IP_V6")
	}
}

func ensureLocalIPChain(table string) {
	chain := "LOCAL_IP_V4"
	if activeIPv6 {
		chain = "LOCAL_IP_V6"
	}
	ensureChain(table, chain)
}

var capIPset = false

func setupNATDNSHijack(cfg *config.Config, chain, dnsPort string) {
	ensureChain("nat", chain)
	addCoreBypassRule("nat", chain, "I")
	for _, ignore := range cfg.IgnoreAPList {
		ensureRuleAppend("nat", chain, "-i", ignore, "-j", "RETURN")
	}
	if cfg.DNSHijackTCP == "true" {
		ensureRuleAppend("nat", chain, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPort)
	}
	if cfg.DNSHijackUDP == "true" {
		ensureRuleAppend("nat", chain, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPort)
	}
	ensureJump("nat", "PREROUTING", chain)
	ensureJump("nat", "OUTPUT", chain)
}

func ensureDNSNATHijack(cfg *config.Config) {
	if cfg.DNSHijackMode != "redirect" {
		return
	}
	port := cfg.MihomoDNSPort
	if port == "" {
		port = "1053"
	}
	chain := "NAT_DNS_HIJACK"
	if activeIPv6 {
		chain = "NAT_DNS_HIJACK6"
	}
	setupNATDNSHijack(cfg, chain, port)
}

func cleanupDNSNATHijackChains(cfg *config.Config) {
	if !activeIPv6 {
		delJumpSilent("nat", "PREROUTING", "NAT_DNS_HIJACK")
		delJumpSilent("nat", "OUTPUT", "NAT_DNS_HIJACK")
		cleanupChainFast("nat", "NAT_DNS_HIJACK")
		delJumpSilent("nat", "PREROUTING", "NAT_DNS_FORWARD")
		delJumpSilent("nat", "OUTPUT", "NAT_DNS_FORWARD")
		cleanupChainFast("nat", "NAT_DNS_FORWARD")
	} else {
		delJumpSilent("nat", "PREROUTING", "NAT_DNS_HIJACK6")
		delJumpSilent("nat", "OUTPUT", "NAT_DNS_HIJACK6")
		cleanupChainFast("nat", "NAT_DNS_HIJACK6")
		delJumpSilent("nat", "PREROUTING", "NAT_DNS_FORWARD6")
		delJumpSilent("nat", "OUTPUT", "NAT_DNS_FORWARD6")
		cleanupChainFast("nat", "NAT_DNS_FORWARD6")
	}
}

func cleanupLegacyMihomoDNSChains() {
	if activeIPv6 {
		return
	}
	delJumpSilent("nat", "PREROUTING", "MIHOMO_DNS_EXTERNAL")
	delJumpSilent("nat", "OUTPUT", "MIHOMO_DNS_LOCAL")
	cleanupChainFast("nat", "MIHOMO_DNS_EXTERNAL")
	cleanupChainFast("nat", "MIHOMO_DNS_LOCAL")
}

func setupFakeIPICMPrules(cfg *config.Config) {
	if activeIPv6 {
		return
	}
	if cfg.BinName != "mihomo" && cfg.BinName != "sing-box" {
		return
	}
	fakeRange := getFakeIPRange(cfg)
	if fakeRange == "" {
		return
	}
	ensureRuleInsert("nat", "OUTPUT", "-d", fakeRange, "-p", "icmp", "-j", "DNAT", "--to-destination", "127.0.0.1")
	ensureRuleInsert("nat", "PREROUTING", "-d", fakeRange, "-p", "icmp", "-j", "DNAT", "--to-destination", "127.0.0.1")
}

func cleanupFakeIPICMPrules(cfg *config.Config) {
	if activeIPv6 {
		return
	}
	fakeRange := getFakeIPRange(cfg)
	if fakeRange == "" {
		return
	}
	delRuleSilent("nat", "OUTPUT", "-p", "icmp", "-d", fakeRange, "-j", "DNAT", "--to-destination", "127.0.0.1")
	delRuleSilent("nat", "PREROUTING", "-p", "icmp", "-d", fakeRange, "-j", "DNAT", "--to-destination", "127.0.0.1")
	delRuleSilent("nat", "OUTPUT", "-d", fakeRange, "-p", "icmp", "-j", "DNAT", "--to-destination", "127.0.0.1")
	delRuleSilent("nat", "PREROUTING", "-d", fakeRange, "-p", "icmp", "-j", "DNAT", "--to-destination", "127.0.0.1")
}

func getFakeIPRange(cfg *config.Config) string {
	switch cfg.BinName {
	case "mihomo":
		out, _ := run("awk", "!/^ *#/ && /fake-ip-range:/ { print $2; found=1; exit } END { if (!found) print \"198.18.0.1/16\" }", cfg.MihomoConfig)
		if out != "" {
			return out
		}
		return "198.18.0.1/16"
	case "sing-box":
		out, _ := run("awk", "-F'\"'", "/inet4_range/ {print $4}", cfg.SingConfig)
		return out
	}
	return ""
}

func setupTproxyPolicyRouting(cfg *config.Config) {
	if !activeIPv6 {
		runQ("ip", "rule", "add", "fwmark", fwmark, "table", tableID, "pref", prefID)
		runQ("ip", "route", "add", "local", "default", "dev", "lo", "table", tableID)
	} else {
		runQ("ip", "-6", "rule", "add", "fwmark", fwmark, "table", tableID, "pref", prefID)
		runQ("ip", "-6", "route", "add", "local", "default", "dev", "lo", "table", tableID)
	}
}

func cleanupTproxyPolicyRouting() {
	if !activeIPv6 {
		runQ("ip", "rule", "del", "fwmark", fwmark, "table", tableID, "pref", prefID)
		runQ("ip", "route", "flush", "table", tableID)
		runQ("ip", "rule", "del", "pref", prefID)
	} else {
		runQ("ip", "-6", "rule", "del", "fwmark", fwmark, "table", tableID, "pref", prefID)
		runQ("ip", "-6", "route", "flush", "table", tableID)
		runQ("ip", "-6", "rule", "del", "pref", prefID)
	}
}

func setupTunRouteRules(cfg *config.Config) error {
	if !activeIPv6 {
		runQ("ip", "rule", "add", "fwmark", tunBypassMark, "table", "main", "pref", tunBypassPref)
		runQ("ip", "rule", "add", "fwmark", tunRouteMark, "table", tunRouteTable, "pref", tunRoutePref)
		runQ("ip", "route", "replace", "default", "dev", cfg.TunDevice, "table", tunRouteTable)
	} else {
		runQ("ip", "-6", "rule", "add", "fwmark", tunBypassMark, "table", "main", "pref", tunBypassPref)
		runQ("ip", "-6", "rule", "add", "fwmark", tunRouteMark, "table", tunRouteTable, "pref", tunRoutePref)
		runQ("ip", "-6", "route", "replace", "default", "dev", cfg.TunDevice, "table", tunRouteTable)
	}
	return nil
}

func cleanupTunRouteRules(cfg *config.Config) {
	if !activeIPv6 {
		runQ("ip", "rule", "del", "fwmark", tunBypassMark, "table", "main", "pref", tunBypassPref)
		runQ("ip", "rule", "del", "fwmark", tunRouteMark, "table", tunRouteTable, "pref", tunRoutePref)
		runQ("ip", "route", "flush", "table", tunRouteTable)
	} else {
		runQ("ip", "-6", "rule", "del", "fwmark", tunBypassMark, "table", "main", "pref", tunBypassPref)
		runQ("ip", "-6", "rule", "del", "fwmark", tunRouteMark, "table", tunRouteTable, "pref", tunRoutePref)
		runQ("ip", "-6", "route", "flush", "table", tunRouteTable)
	}
}

func applyQuicBlockRules(cfg *config.Config) {
	if cfg.Quic != "disable" || cfg.ProxyUDP != "true" {
		return
	}
	ensureRuleAppend("filter", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "REJECT")
	ensureRuleAppend("filter", "OUTPUT", "-p", "udp", "--dport", "80", "-j", "REJECT")
}

func cleanupQuicBlockRules() {
	delRuleSilent("filter", "OUTPUT", "-p", "udp", "-m", "multiport", "--dport", "443,80", "-j", "REJECT")
	delRuleSilent("filter", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "REJECT")
	delRuleSilent("filter", "OUTPUT", "-p", "udp", "--dport", "80", "-j", "REJECT")
}

func applyLoopbackRejectRule(port string) {
	loopback := "127.0.0.1"
	if activeIPv6 {
		loopback = "::1"
	}
	ensureRuleAppend("filter", "OUTPUT", "-d", loopback, "-p", "tcp", "-m", "owner", "--uid-owner", cfg_box_user, "--gid-owner", cfg_box_group, "-m", "tcp", "--dport", port, "-j", "REJECT")
}

func cleanupLoopbackRejectRule(port string) {
	loopback := "127.0.0.1"
	if activeIPv6 {
		loopback = "::1"
	}
	delRuleSilent("filter", "OUTPUT", "-d", loopback, "-p", "tcp", "-m", "owner", "--uid-owner", cfg_box_user, "--gid-owner", cfg_box_group, "-m", "tcp", "--dport", port, "-j", "REJECT")
}

func appendTproxyDispatchRule(chain string, args ...string) {
	ensureRuleAppend("mangle", chain, append(args, "-j", "TPROXY", "--on-port", cfg_tproxy_port, "--tproxy-mark", fwmark)...)
}

var cfg_tproxy_port = "7890"
var cfg_redir_port = "7892"

func appendRedirectDispatchRule(chain string, args ...string) {
	ensureRuleAppend("nat", chain, append(args, "-j", "REDIRECT", "--to-ports", cfg_redir_port)...)
}

func performanceConnmarkEnabled(cfg *config.Config, cap *Capabilities) bool {
	return cfg.PerformanceMode == "true" && cap.ConntrackMatch && cap.ConnmarkMatch && cap.ConnmarkTarget
}

func tproxyPerformanceChainEnabled(cfg *config.Config, cap *Capabilities) bool {
	if !performanceConnmarkEnabled(cfg, cap) {
		return false
	}
	if cfg.NetworkMode != "enhance" && !cap.SocketTransparent {
		return false
	}
	if cfg.NetworkMode == "enhance" && cfg.ProxyUDP != "true" {
		return false
	}
	return true
}

func applyMangleDNSRules(chain, ruleMode string, cfg *config.Config) {
	if cfg.DNSHijackMode == "redirect" || cfg.DNSHijackMode == "disable" {
		if cfg.NetworkMode != "enhance" && cfg.DNSHijackTCP == "true" {
			ensureRuleAppend("mangle", chain, "-p", "tcp", "--dport", "53", "-j", "RETURN")
		}
		if cfg.DNSHijackUDP == "true" {
			ensureRuleAppend("mangle", chain, "-p", "udp", "--dport", "53", "-j", "RETURN")
		}
		return
	}
	if ruleMode == "tproxy" {
		if cfg.NetworkMode != "enhance" && cfg.DNSHijackTCP == "true" && cfg.ProxyTCP == "true" {
			appendTproxyDispatchRule(chain, "-p", "tcp", "--dport", "53")
		}
		if cfg.DNSHijackUDP == "true" && cfg.ProxyUDP == "true" {
			appendTproxyDispatchRule(chain, "-p", "udp", "--dport", "53")
		}
	} else {
		if cfg.NetworkMode != "enhance" && cfg.DNSHijackTCP == "true" && cfg.ProxyTCP == "true" {
			ensureRuleAppend("mangle", chain, "-p", "tcp", "--dport", "53", "-j", "MARK", "--set-xmark", fwmark)
		}
		if cfg.DNSHijackUDP == "true" && cfg.ProxyUDP == "true" {
			ensureRuleAppend("mangle", chain, "-p", "udp", "--dport", "53", "-j", "MARK", "--set-xmark", fwmark)
		}
	}
}

func applyLocalProxyRules(cfg *config.Config, table, chain, action string) {
	switch cfg.ProxyMode {
	case "core":
		appendLocalProtocolRule(cfg, table, chain, "tcp", action, "", "")
		appendLocalProtocolRule(cfg, table, chain, "udp", action, "", "")
	case "blacklist", "black":
		if fileHasEntries(cfg.UIDList) {
			scanner := bufio.NewScanner(strings.NewReader(readFileStr(cfg.UIDList)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line != "" {
					ensureRuleAppend(table, chain, "-m", "owner", "--uid-owner", line, "-j", "RETURN")
				}
			}
		}
		for _, gid := range cfg.GIDList {
			ensureRuleAppend(table, chain, "-m", "owner", "--gid-owner", gid, "-j", "RETURN")
		}
		appendLocalProtocolRule(cfg, table, chain, "tcp", action, "", "")
		appendLocalProtocolRule(cfg, table, chain, "udp", action, "", "")
	case "whitelist", "white":
		if fileHasEntries(cfg.UIDList) {
			scanner := bufio.NewScanner(strings.NewReader(readFileStr(cfg.UIDList)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line != "" {
					appendLocalProtocolRule(cfg, table, chain, "tcp", action, "uid-owner", line)
					appendLocalProtocolRule(cfg, table, chain, "udp", action, "uid-owner", line)
				}
			}
		}
		for _, gid := range cfg.GIDList {
			appendLocalProtocolRule(cfg, table, chain, "tcp", action, "gid-owner", gid)
			appendLocalProtocolRule(cfg, table, chain, "udp", action, "gid-owner", gid)
		}
	default:
		appendLocalProtocolRule(cfg, table, chain, "tcp", action, "", "")
		appendLocalProtocolRule(cfg, table, chain, "udp", action, "", "")
	}
}

func appendLocalProtocolRule(cfg *config.Config, table, chain, proto, action, ownerKind, ownerValue string) {
	if proto == "tcp" && cfg.ProxyTCP != "true" {
		return
	}
	if proto == "udp" && cfg.ProxyUDP != "true" {
		return
	}
	args := []string{"-p", proto}
	if ownerKind != "" && ownerValue != "" {
		args = append(args, "-m", "owner", "--"+ownerKind, ownerValue)
	}
	switch action {
	case "redirect":
		if proto == "tcp" {
			appendRedirectDispatchRule(chain, args...)
		}
	case "mark", "tproxy":
		if action == "tproxy" {
			appendTproxyDispatchRule(chain, args...)
		} else {
			if proto == "tcp" && cfg.NetworkMode == "enhance" {
				return
			}
			ensureRuleAppend(table, chain, append(args, "-j", "MARK", "--set-xmark", fwmark)...)
		}
	}
}

func appendCNIPForceProxyLocalRules(cfg *config.Config, table, chain, action string) {
	if cfg.BypassCnIP != "true" || len(cfg.CnIPForceProxyApps) == 0 || !capIPset {
		return
	}
	setName := "cnip"
	if activeIPv6 {
		setName = "cnip6"
	}

	packagesFile := cfg.SystemPackagesFile
	for _, entry := range cfg.CnIPForceProxyApps {
		parts := strings.SplitN(entry, ":", 2)
		pkgName := entry
		if len(parts) == 2 {
			pkgName = parts[1]
		}
		out, _ := run("awk", "-v", "pkg="+pkgName, "$1 == pkg {print $2; exit}", packagesFile)
		uid := strings.TrimSpace(out)
		if uid == "" {
			continue
		}
		switch action {
		case "redirect":
			if cfg.ProxyTCP == "true" {
				appendRedirectDispatchRule(chain, "-p", "tcp", "-m", "owner", "--uid-owner", uid, "-m", "set", "--match-set", setName, "dst")
			}
		case "mark":
			if cfg.NetworkMode != "enhance" && cfg.ProxyTCP == "true" {
				ensureRuleAppend(table, chain, "-p", "tcp", "-m", "owner", "--uid-owner", uid, "-m", "set", "--match-set", setName, "dst", "-j", "MARK", "--set-xmark", fwmark)
				ensureRuleAppend(table, chain, "-p", "tcp", "-m", "owner", "--uid-owner", uid, "-m", "set", "--match-set", setName, "dst", "-j", "RETURN")
			}
			if cfg.ProxyUDP == "true" {
				ensureRuleAppend(table, chain, "-p", "udp", "-m", "owner", "--uid-owner", uid, "-m", "set", "--match-set", setName, "dst", "-j", "MARK", "--set-xmark", fwmark)
				ensureRuleAppend(table, chain, "-p", "udp", "-m", "owner", "--uid-owner", uid, "-m", "set", "--match-set", setName, "dst", "-j", "RETURN")
			}
		}
	}
}

func setupExternalChainCommon(table, chain string) {
	ensureChain(table, chain)
}

func finishExternalChain(table, chain string, parent string) {
	if parent == "" {
		parent = "PREROUTING"
	}
	ensureJump(table, parent, chain)
}

func cleanupExternalChainCommon(table, chain, parent string) {
	if parent == "" {
		parent = "PREROUTING"
	}
	delJumpSilent(table, parent, chain)
	cleanupChainFast(table, chain)
}

func setupLocalChainCommon(table, chain string) {
	ensureChain(table, chain)
	if !addCoreBypassRule(table, chain, "I") {
		ensureRuleInsert(table, chain, "-m", "mark", "--mark", fwmark, "-j", "RETURN")
		if !activeIPv6 {
			log.Warn("owner match unavailable, core bypass degraded to mark rule")
		}
	}
}

func finishLocalChain(table, chain string, parent string) {
	if parent == "" {
		parent = "OUTPUT"
	}
	ensureJump(table, parent, chain)
}

func cleanupLocalChainCommon(table, chain, parent string) {
	if parent == "" {
		parent = "OUTPUT"
	}
	delJumpSilent(table, parent, chain)
	cleanupChainFast(table, chain)
	ipChain := "LOCAL_IP_V4"
	if activeIPv6 {
		ipChain = "LOCAL_IP_V6"
	}
	cleanupChainFast(table, ipChain)
}

func applyIgnoredExternalInterfaces(table, chain string, cfg *config.Config) {
	for _, ignore := range cfg.IgnoreAPList {
		ensureRuleAppend(table, chain, "-i", ignore, "-j", "RETURN")
	}
}

func applyExternalLoopbackRule(table, chain, action string, cfg *config.Config) {
	switch action {
	case "redirect":
		if cfg.ProxyTCP == "true" {
			appendRedirectDispatchRule(chain, "-p", "tcp", "-i", "lo")
		}
	case "tproxy":
		if cfg.ProxyTCP == "true" && cfg.NetworkMode != "enhance" {
			appendTproxyDispatchRule(chain, "-p", "tcp", "-i", "lo")
		}
		if cfg.ProxyUDP == "true" {
			appendTproxyDispatchRule(chain, "-p", "udp", "-i", "lo")
		}
	}
}

func applyExternalAPRules(table, chain, action string, cfg *config.Config) {
	if len(cfg.APList) == 0 {
		return
	}
	for _, ap := range cfg.APList {
		if cfg.MacFilter == "true" && cfg.MacMode == "blacklist" {
			for _, macItem := range cfg.MacsList {
				mac := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(macItem), " ", ""))
				if len(mac) != 17 {
					continue
				}
				delRuleSilent(table, chain, "-i", ap, "-m", "mac", "--mac-source", mac, "-j", "RETURN")
			}
			if cfg.ProxyTCP == "true" && cfg.NetworkMode != "enhance" {
				appendTproxyDispatchRule(chain, "-p", "tcp", "-i", ap)
			}
			if cfg.ProxyUDP == "true" {
				appendTproxyDispatchRule(chain, "-p", "udp", "-i", ap)
			}
		} else {
			if cfg.ProxyTCP == "true" && cfg.NetworkMode != "enhance" {
				appendTproxyDispatchRule(chain, "-p", "tcp", "-i", ap)
			}
			if cfg.ProxyUDP == "true" {
				appendTproxyDispatchRule(chain, "-p", "udp", "-i", ap)
			}
		}
	}
}

func setupPerfDestChain(table, chain string, cfg *config.Config) {
	ensureChain(table, chain)
	if !activeIPv6 {
		for _, subnet := range cfg.Intranet {
			ensureRuleAppend(table, chain, "-d", subnet, "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
			ensureRuleAppend(table, chain, "-d", subnet, "!", "-p", "udp", "-j", "ACCEPT")
		}
		if cfg.BypassCnIP == "true" && cfg.BypassCnIPv4 == "true" && capIPset {
			ensureRuleAppend(table, chain, "-m", "set", "--match-set", "cnip", "dst", "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
			ensureRuleAppend(table, chain, "-m", "set", "--match-set", "cnip", "dst", "!", "-p", "udp", "-j", "ACCEPT")
		}
	} else {
		for _, subnet := range cfg.Intranet6 {
			ensureRuleAppend(table, chain, "-d", subnet, "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
			ensureRuleAppend(table, chain, "-d", subnet, "!", "-p", "udp", "-j", "ACCEPT")
		}
	}
	ensureRuleAppend(table, chain, "-m", "addrtype", "--dst-type", "LOCAL", "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
	ensureRuleAppend(table, chain, "-m", "addrtype", "--dst-type", "LOCAL", "!", "-p", "udp", "-j", "ACCEPT")
	if !activeIPv6 {
		ensureRuleAppend(table, chain, "-d", "127.0.0.0/8", "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
		ensureRuleAppend(table, chain, "-d", "127.0.0.0/8", "!", "-p", "udp", "-j", "ACCEPT")
	} else {
		ensureRuleAppend(table, chain, "-d", "::1/128", "-p", "udp", "!", "--dport", "53", "-j", "ACCEPT")
		ensureRuleAppend(table, chain, "-d", "::1/128", "!", "-p", "udp", "-j", "ACCEPT")
	}
}

func setupPerfPreIfChain(table, chain string, cfg *config.Config) {
	ensureChain(table, chain)
	for _, ignore := range cfg.IgnoreAPList {
		ensureRuleAppend(table, chain, "-i", ignore, "-j", "ACCEPT")
	}
	ensureRuleAppend(table, chain, "-i", "lo", "-j", "RETURN")
	if len(cfg.APList) == 0 {
		ensureRuleAppend(table, chain, "-j", "ACCEPT")
		return
	}
	for _, ap := range cfg.APList {
		ensureRuleAppend(table, chain, "-i", ap, "-j", "RETURN")
	}
	ensureRuleAppend(table, chain, "-j", "ACCEPT")
}

func setupPerfOutAppChain(table, chain string, cfg *config.Config) {
	ensureChain(table, chain)
	switch cfg.ProxyMode {
	case "blacklist", "black":
		if fileHasEntries(cfg.UIDList) {
			scanner := bufio.NewScanner(strings.NewReader(readFileStr(cfg.UIDList)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line != "" {
					ensureRuleAppend(table, chain, "-m", "owner", "--uid-owner", line, "-j", "ACCEPT")
				}
			}
		}
		for _, gid := range cfg.GIDList {
			ensureRuleAppend(table, chain, "-m", "owner", "--gid-owner", gid, "-j", "ACCEPT")
		}
	case "whitelist", "white":
		if fileHasEntries(cfg.UIDList) {
			scanner := bufio.NewScanner(strings.NewReader(readFileStr(cfg.UIDList)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line != "" {
					ensureRuleAppend(table, chain, "-m", "owner", "--uid-owner", line, "-j", "RETURN")
				}
			}
			ensureRuleAppend(table, chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN")
			ensureRuleAppend(table, chain, "-m", "owner", "--uid-owner", "1052", "-j", "RETURN")
		}
		for _, gid := range cfg.GIDList {
			ensureRuleAppend(table, chain, "-m", "owner", "--gid-owner", gid, "-j", "RETURN")
		}
		ensureRuleAppend(table, chain, "-j", "ACCEPT")
	}
}

func addPerfChainJumps(table, parent string, targets ...string) {
	for _, target := range targets {
		if cfg_proxy_tcp == "true" {
			if table != "mangle" || cfg_network_mode != "enhance" {
				ensureRuleAppend(table, parent, "-p", "tcp", "--syn", "-j", target)
			}
		}
		if table == "mangle" && cfg_proxy_udp == "true" {
			ensureRuleAppend(table, parent, "-p", "udp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", target)
		}
	}
}

var cfg_proxy_tcp = "true"
var cfg_proxy_udp = "true"
var cfg_network_mode = "tproxy"

func setupTproxyExternalChain(cfg *config.Config, cap *Capabilities) {
	if tproxyPerformanceChainEnabled(cfg, cap) {
		setupTproxyPerfExternalChain(cfg, cap)
		return
	}
	setupExternalChainCommon("mangle", "BOX_EXTERNAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	applyMangleDNSRules("BOX_EXTERNAL", "tproxy", cfg)
	applyIgnoredExternalInterfaces("mangle", "BOX_EXTERNAL", cfg)
	applyExternalLoopbackRule("mangle", "BOX_EXTERNAL", "tproxy", cfg)
	applyExternalAPRules("mangle", "BOX_EXTERNAL", "tproxy", cfg)
	appendCommonBypassRules(cfg, "mangle", "BOX_EXTERNAL")
	finishExternalChain("mangle", "BOX_EXTERNAL", "")
}

func setupTproxyLocalChain(cfg *config.Config, cap *Capabilities) {
	if tproxyPerformanceChainEnabled(cfg, cap) {
		setupTproxyPerfLocalChain(cfg, cap)
		return
	}
	setupLocalChainCommon("mangle", "BOX_LOCAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("mangle", "BOX_LOCAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	applyMangleDNSRules("BOX_LOCAL", "mark", cfg)
	appendCNIPForceProxyLocalRules(cfg, "mangle", "BOX_LOCAL", "mark")
	appendCommonBypassRules(cfg, "mangle", "BOX_LOCAL")
	applyLocalProxyRules(cfg, "mangle", "BOX_LOCAL", "mark")
	finishLocalChain("mangle", "BOX_LOCAL", "")
}

func setupTproxyPerfExternalChain(cfg *config.Config, cap *Capabilities) {
	setupExternalChainCommon("mangle", "BOX_EXTERNAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	setupPerfDestChain("mangle", "BOX_TP_PRE_IP", cfg)
	setupPerfPreIfChain("mangle", "BOX_TP_PRE_IF", cfg)
	applyMangleDNSRules("BOX_EXTERNAL", "tproxy", cfg)
	addPerfChainJumps("mangle", "BOX_EXTERNAL", "BOX_TP_PRE_IP", "BOX_TP_PRE_IF")

	if cfg.NetworkMode != "enhance" && cfg.ProxyTCP == "true" {
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", "CONNMARK", "--set-xmark", fwmark)
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-p", "tcp", "-m", "connmark", "--mark", fwmark, "-j", "TPROXY", "--on-port", cfg.TproxyPort, "--tproxy-mark", fwmark)
	}
	if cfg.ProxyUDP == "true" {
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-p", "udp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", "CONNMARK", "--set-xmark", fwmark)
		ensureRuleAppend("mangle", "BOX_EXTERNAL", "-p", "udp", "-m", "connmark", "--mark", fwmark, "-j", "TPROXY", "--on-port", cfg.TproxyPort, "--tproxy-mark", fwmark)
	}
	finishExternalChain("mangle", "BOX_EXTERNAL", "")
}

func setupTproxyPerfLocalChain(cfg *config.Config, cap *Capabilities) {
	setupLocalChainCommon("mangle", "BOX_LOCAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("mangle", "BOX_LOCAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	setupPerfDestChain("mangle", "BOX_TP_OUT_IP", cfg)
	setupPerfOutAppChain("mangle", "BOX_TP_OUT_APP", cfg)
	applyMangleDNSRules("BOX_LOCAL", "mark", cfg)
	appendCNIPForceProxyLocalRules(cfg, "mangle", "BOX_LOCAL", "mark")
	addPerfChainJumps("mangle", "BOX_LOCAL", "BOX_TP_OUT_APP", "BOX_TP_OUT_IP")

	if cfg.NetworkMode != "enhance" && cfg.ProxyTCP == "true" {
		ensureRuleAppend("mangle", "BOX_LOCAL", "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", "CONNMARK", "--set-xmark", fwmark)
		ensureRuleAppend("mangle", "BOX_LOCAL", "-p", "tcp", "-m", "connmark", "--mark", fwmark, "-j", "MARK", "--set-xmark", fwmark)
	}
	if cfg.ProxyUDP == "true" {
		ensureRuleAppend("mangle", "BOX_LOCAL", "-p", "udp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", "CONNMARK", "--set-xmark", fwmark)
		ensureRuleAppend("mangle", "BOX_LOCAL", "-p", "udp", "-m", "connmark", "--mark", fwmark, "-j", "MARK", "--set-xmark", fwmark)
	}
	finishLocalChain("mangle", "BOX_LOCAL", "")
}

func setupRedirectExternalChain(cfg *config.Config, cap *Capabilities) {
	setupExternalChainCommon("nat", "BOX_EXTERNAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("nat", "BOX_EXTERNAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	ensureDNSNATHijack(cfg)
	appendCommonBypassRules(cfg, "nat", "BOX_EXTERNAL")
	applyIgnoredExternalInterfaces("nat", "BOX_EXTERNAL", cfg)
	if performanceConnmarkEnabled(cfg, cap) && cfg.ProxyTCP == "true" {
		ensureRuleAppend("nat", "BOX_EXTERNAL", "-p", "tcp", "-m", "conntrack", "--ctstate", "NEW,RELATED", "-j", "CONNMARK", "--set-xmark", fwmark)
		ensureRuleAppend("nat", "BOX_EXTERNAL", "-p", "tcp", "-m", "connmark", "--mark", fwmark, "-j", "REDIRECT", "--to-ports", cfg.RedirPort)
	}
	applyExternalLoopbackRule("nat", "BOX_EXTERNAL", "redirect", cfg)
	applyExternalAPRules("nat", "BOX_EXTERNAL", "redirect", cfg)
	finishExternalChain("nat", "BOX_EXTERNAL", "")
}

func setupRedirectLocalChain(cfg *config.Config, cap *Capabilities) {
	setupLocalChainCommon("nat", "BOX_LOCAL")
	if performanceConnmarkEnabled(cfg, cap) {
		ensureRuleAppend("nat", "BOX_LOCAL", "-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN")
	}
	appendCNIPForceProxyLocalRules(cfg, "nat", "BOX_LOCAL", "redirect")
	appendCommonBypassRules(cfg, "nat", "BOX_LOCAL")
	if performanceConnmarkEnabled(cfg, cap) && cfg.ProxyTCP == "true" {
		ensureRuleAppend("nat", "BOX_LOCAL", "-p", "tcp", "-m", "connmark", "--mark", fwmark, "-j", "REDIRECT", "--to-ports", cfg.RedirPort)
	}
	applyLocalProxyRules(cfg, "nat", "BOX_LOCAL", "redirect")
	finishLocalChain("nat", "BOX_LOCAL", "")
}

func setupTproxyDivertChain(cfg *config.Config, cap *Capabilities) {
	if cfg.NetworkMode == "enhance" || !cap.SocketMatch || !tproxyPerformanceChainEnabled(cfg, cap) {
		cleanupTproxyDivertChain()
		return
	}
	ensureChain("mangle", "DIVERT")
	ensureRuleAppend("mangle", "DIVERT", "-j", "MARK", "--set-xmark", fwmark)
	ensureRuleAppend("mangle", "DIVERT", "-j", "ACCEPT")
	ensureRuleInsert("mangle", "PREROUTING", "-p", "tcp", "-m", "socket", "--transparent", "-j", "DIVERT")
}

func cleanupTproxyDivertChain() {
	delRuleSilent("mangle", "PREROUTING", "-p", "tcp", "-m", "socket", "--transparent", "-j", "DIVERT")
	delRuleSilent("mangle", "PREROUTING", "-p", "tcp", "-m", "socket", "-j", "DIVERT")
	cleanupChainFast("mangle", "DIVERT")
}

func startRedirect(cfg *config.Config, cap *Capabilities) {
	setupRedirectExternalChain(cfg, cap)
	setupRedirectLocalChain(cfg, cap)
	applyLoopbackRejectRule(cfg.RedirPort)
}

func stopRedirect(cfg *config.Config) {
	cleanupLoopbackRejectRule(cfg.RedirPort)
	cleanupExternalChainCommon("nat", "BOX_EXTERNAL", "")
	cleanupLocalChainCommon("nat", "BOX_LOCAL", "")
	cleanupChainFast("nat", "BOX_RD_PRE_IP")
	cleanupChainFast("nat", "BOX_RD_PRE_IF")
	cleanupChainFast("nat", "BOX_RD_OUT_IP")
	cleanupChainFast("nat", "BOX_RD_OUT_APP")
	cleanupDNSNATHijackChains(cfg)
}

func startTproxy(cfg *config.Config, cap *Capabilities) {
	setupTproxyPolicyRouting(cfg)
	setupTproxyExternalChain(cfg, cap)
	setupTproxyLocalChain(cfg, cap)
	setupTproxyDivertChain(cfg, cap)
	applyQuicBlockRules(cfg)
	if cfg.NetworkMode != "enhance" {
		applyLoopbackRejectRule(cfg.TproxyPort)
	}
	ensureDNSNATHijack(cfg)
	setupFakeIPICMPrules(cfg)
}

func stopTproxy(cfg *config.Config) {
	cleanupTproxyPolicyRouting()
	cleanupExternalChainCommon("mangle", "BOX_EXTERNAL", "")
	cleanupLocalChainCommon("mangle", "BOX_LOCAL", "")
	cleanupChainFast("mangle", "BOX_TP_PRE_IP")
	cleanupChainFast("mangle", "BOX_TP_PRE_IF")
	cleanupChainFast("mangle", "BOX_TP_OUT_IP")
	cleanupChainFast("mangle", "BOX_TP_OUT_APP")
	cleanupTproxyDivertChain()
	cleanupQuicBlockRules()
	cleanupLoopbackRejectRule(cfg.TproxyPort)
	if !activeIPv6 {
		cleanupLegacyMihomoDNSChains()
		cleanupFakeIPICMPrules(cfg)
	}
	cleanupDNSNATHijackChains(cfg)
}

func forward(action string, cfg *config.Config) {
	if action == "-D" {
		delRuleIfExists("filter", "FORWARD", "-i", cfg.TunDevice, "-j", "ACCEPT")
		delRuleIfExists("filter", "FORWARD", "-o", cfg.TunDevice, "-j", "ACCEPT")
	} else {
		ensureRuleInsert("filter", "FORWARD", "-i", cfg.TunDevice, "-j", "ACCEPT")
		ensureRuleInsert("filter", "FORWARD", "-o", cfg.TunDevice, "-j", "ACCEPT")
	}
	runQ("sysctl", "-w", "net.ipv4.ip_forward=1")
	runQ("sysctl", "-w", "net.ipv4.conf.default.rp_filter=2")
	runQ("sysctl", "-w", "net.ipv4.conf.all.rp_filter=2")
}

func startTunBypass(cfg *config.Config) {
	preChain := "BOX_TUN_BYPASS_PRE"
	outChain := "BOX_TUN_BYPASS_OUT"
	if activeIPv6 {
		preChain = "BOX_TUN_BYPASS6_PRE"
		outChain = "BOX_TUN_BYPASS6_OUT"
	}
	ensureChain("mangle", preChain)
	ensureChain("mangle", outChain)
	ensureRuleAppend("mangle", preChain, "-i", cfg.TunDevice, "-j", "RETURN")
	ensureRuleAppend("mangle", outChain, "-j", "MARK", "--set-xmark", tunRouteMark)

	ensureJump("mangle", "PREROUTING", preChain)
	ensureJump("mangle", "OUTPUT", outChain)
	setupTunRouteRules(cfg)
}

func stopTunBypass(cfg *config.Config) {
	cleanupTunRouteRules(cfg)
	preChain := "BOX_TUN_BYPASS_PRE"
	outChain := "BOX_TUN_BYPASS_OUT"
	if activeIPv6 {
		preChain = "BOX_TUN_BYPASS6_PRE"
		outChain = "BOX_TUN_BYPASS6_OUT"
	}
	delJumpSilent("mangle", "PREROUTING", preChain)
	delJumpSilent("mangle", "OUTPUT", outChain)
	cleanupChainFast("mangle", preChain)
	cleanupChainFast("mangle", outChain)
}

func ip6Enable() {
	runQ("sysctl", "-w", "net.ipv4.ip_forward=1")
	runQ("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
	for _, p := range []string{"disable_ipv6", "autoconf", "accept_ra", "accept_ra_defrtr", "accept_ra_pinfo"} {
		val := "1"
		if p == "accept_ra" {
			val = "2"
		}
		if p == "disable_ipv6" {
			val = "0"
		}
		matches, _ := filepath.Glob("/proc/sys/net/ipv6/conf/*/" + p)
		for _, mp := range matches {
			os.WriteFile(mp, []byte(val), 0644)
		}
	}
	runQ("ip", "-6", "rule", "del", "unreachable", "pref", prefID)
	delRuleSilent("filter", "OUTPUT", "-p", "udp", "--destination-port", "53", "-j", "DROP")
}

func disableIPv6() {
	runQ("sysctl", "-w", "net.ipv4.ip_forward=1")
	runQ("sysctl", "-w", "net.ipv6.conf.all.forwarding=0")
	for _, p := range []string{"accept_ra", "disable_ipv6"} {
		val := "0"
		if p == "disable_ipv6" {
			val = "1"
		}
		matches, _ := filepath.Glob("/proc/sys/net/ipv6/conf/*/" + p)
		for _, mp := range matches {
			os.WriteFile(mp, []byte(val), 0644)
		}
	}
	out, _ := run("ip", "-6", "rule", "show", "pref", prefID)
	if !strings.Contains(out, "unreachable") {
		runQ("ip", "-6", "rule", "add", "unreachable", "pref", prefID)
	}
}

func setupCnIPset(cfg *config.Config) {
	if cfg.BypassCnIP != "true" {
		return
	}
	if _, err := exec.LookPath("ipset"); err != nil {
		log.Warn("ipset not available, skipping CN IP bypass")
		return
	}
	if cfg.BypassCnIPv4 == "true" && fileHasEntries(cfg.CnIPFile) {
		loadCnIPSet("cnip", "inet", cfg.CnIPFile)
	}
	if cfg.IPv6 == "true" && cfg.BypassCnIPv6 == "true" && fileHasEntries(cfg.CnIPv6File) {
		loadCnIPSet("cnip6", "inet6", cfg.CnIPv6File)
	}
}

func loadCnIPSet(setName, family, sourceFile string) {
	entries, _ := run("awk", "!/^[[:space:]]*#/ && NF > 0 {count++} END {print count+0}", sourceFile)
	log.Info("Loading %s (%s) entries=%s", setName, family, entries)

	var sb strings.Builder
	fmt.Fprintf(&sb, "create %s hash:net family %s hashsize 8192 maxelem 65536 -exist\n", setName, family)
	fmt.Fprintf(&sb, "flush %s\n", setName)
	lines, _ := run("awk", "-v", "set="+setName, "!/^[[:space:]]*#/ && NF > 0 {printf \"add %s %s\\n\", set, $0}", sourceFile)
	sb.WriteString(lines)
	sb.WriteString("\n")

	cmd := exec.Command("ipset", "restore", "-exist")
	cmd.Stdin = strings.NewReader(sb.String())
	cmd.Run()
}

func cleanupCnIPset() {
	if _, err := exec.LookPath("ipset"); err != nil {
		return
	}
	runQ("ipset", "flush", "cnip")
	runQ("ipset", "flush", "cnip6")
}

func saveRuntimeEnv(cfg *config.Config) {
	content := fmt.Sprintf(`network_mode="%s"
bin_name="%s"
ipv6="%s"
dns_hijack_mode="%s"
performance_mode="%s"
quic="%s"
proxy_tcp="%s"
proxy_udp="%s"
dns_hijack_tcp="%s"
dns_hijack_udp="%s"
tproxy_port="%s"
redir_port="%s"
tun_device="%s"
mihomo_dns_port="%s"
`, cfg.NetworkMode, cfg.BinName, cfg.IPv6, cfg.DNSHijackMode,
		cfg.PerformanceMode, cfg.Quic, cfg.ProxyTCP, cfg.ProxyUDP,
		cfg.DNSHijackTCP, cfg.DNSHijackUDP, cfg.TproxyPort, cfg.RedirPort,
		cfg.TunDevice, cfg.MihomoDNSPort)
	os.MkdirAll(cfg.BoxRunState, 0755)
	os.WriteFile(filepath.Join(cfg.BoxRunState, "runtime.iptables.env"), []byte(content), 0644)
}

func runtimeLoad(cfg *config.Config) string {
	f := filepath.Join(cfg.BoxRunState, "runtime.iptables.env")
	data, err := os.ReadFile(f)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.Trim(strings.TrimSpace(parts[1]), "\"")
			if key == "network_mode" {
				return val
			}
		}
	}
	return ""
}

func cleanupIptablesForMode(cfg *config.Config, mode string) {
	for _, isV6 := range []bool{false, true} {
		activeIPv6 = isV6
		switch mode {
		case "redirect":
			stopRedirect(cfg)
		case "tproxy":
			stopTproxy(cfg)
		case "enhance":
			stopRedirect(cfg)
			stopTproxy(cfg)
		case "mixed":
			stopRedirect(cfg)
			forward("-D", cfg)
		case "tun":
			stopTunBypass(cfg)
			forward("-D", cfg)
		default:
			stopRedirect(cfg)
			stopTproxy(cfg)
			stopTunBypass(cfg)
			forward("-D", cfg)
		}
	}
	activeIPv6 = false
}

func readFileStr(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func Enable(cfg *config.Config) error {
	log.Info("=== iptables enable ===")
	setCoreUserGroup(cfg.BoxUser, cfg.BoxGroup)
	capIPset = false
	if _, err := exec.LookPath("ipset"); err == nil {
		capIPset = true
	}

	cap := probeCapabilities(cfg)
	applyCapabilityDowngrades(cfg, cap)

	cfg_tproxy_port = cfg.TproxyPort
	cfg_redir_port = cfg.RedirPort
	cfg_proxy_tcp = cfg.ProxyTCP
	cfg_proxy_udp = cfg.ProxyUDP
	cfg_network_mode = cfg.NetworkMode

	setupCnIPset(cfg)

	activeIPv6 = false
	switch cfg.NetworkMode {
	case "tproxy":
		log.Info("TPROXY: creating rules")
		startTproxy(cfg, cap)
	case "redirect":
		log.Info("Redirect: creating rules")
		startRedirect(cfg, cap)
	case "mixed":
		log.Info("Mixed: creating rules")
		forward("-I", cfg)
		startRedirect(cfg, cap)
	case "enhance":
		log.Info("Enhance: creating rules")
		startRedirect(cfg, cap)
		startTproxy(cfg, cap)
	case "tun":
		log.Info("TUN: creating rules")
		forward("-I", cfg)
		if cfg.BypassCnIP == "true" {
			startTunBypass(cfg)
		}
	}

	if cfg.IPv6 == "true" {
		ip6Enable()
		activeIPv6 = true
		switch cfg.NetworkMode {
		case "tproxy":
			startTproxy(cfg, cap)
		case "redirect":
			startRedirect(cfg, cap)
		case "mixed":
			forward("-I", cfg)
			startRedirect(cfg, cap)
		case "enhance":
			startRedirect(cfg, cap)
			startTproxy(cfg, cap)
		case "tun":
			forward("-I", cfg)
			if cfg.BypassCnIP == "true" {
				startTunBypass(cfg)
			}
		}
	} else {
		disableIPv6()
	}
	activeIPv6 = false

	saveRuntimeEnv(cfg)
	log.Info("iptables rules applied for mode: %s", cfg.NetworkMode)
	return nil
}

func Disable(cfg *config.Config) error {
	log.Info("=== iptables disable ===")
	setCoreUserGroup(cfg.BoxUser, cfg.BoxGroup)
	cleanupMode := runtimeLoad(cfg)
	if cleanupMode == "" {
		cleanupMode = "all"
	}
	ip6Enable()
	cleanupIptablesForMode(cfg, cleanupMode)
	cleanupCnIPset()
	os.Remove(filepath.Join(cfg.BoxRunState, "runtime.iptables.env"))
	log.Info("iptables rules cleaned")
	return nil
}

func Renew(cfg *config.Config) error {
	log.Info("=== iptables renew ===")
	Disable(cfg)
	return Enable(cfg)
}