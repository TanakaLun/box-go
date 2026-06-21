package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"box-for-root/internal/config"
	"box-for-root/internal/iptables"
	"box-for-root/internal/inotify"
	"box-for-root/internal/log"
	"box-for-root/internal/service"
	"box-for-root/internal/tool"
)

const (
	version   = "1.0.0"
	boxDir    = "/data/adb/box"
	moduleDir = "/data/adb/modules/box_for_root"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "boot", "init":
		runBoot()
	case "start":
		runStart()
	case "stop":
		runStop()
	case "restart":
		runRestart()
	case "status":
		runStatus()
	case "enable":
		runEnable()
	case "disable":
		runDisable()
	case "renew":
		runRenew()
	case "upkernel":
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "Usage: box upkernel <kernel>")
			os.Exit(1)
		}
		runToolCmd(func(cfg *config.Config) error { return tool.UpdateKernel(cfg, args[0]) })
	case "upgeox":
		runToolCmd(tool.UpdateGeoX)
	case "upsubs":
		runToolCmd(tool.UpdateSubscriptions)
	case "check":
		runToolCmd(service.CheckConfig)
	case "reload":
		runToolCmd(service.Reload)
	case "webroot":
		runToolCmd(tool.Webroot)
	case "memcg":
		runToolCmd(tool.CgroupMemcg)
	case "cpuset":
		runToolCmd(tool.CgroupCpuset)
	case "blkio":
		runToolCmd(tool.CgroupBlkio)
	case "version":
		fmt.Printf("box-for-root v%s\n", version)
	case "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("box-for-root v" + version + " (Go)")
	fmt.Println()
	fmt.Println("Usage: box <command> [args]")
	fmt.Println()
	fmt.Println("Service:  boot | start | stop | restart | status")
	fmt.Println("Iptables: enable | disable | renew")
	fmt.Println("Tools:    upkernel | upgeox | upsubs | check | reload | webroot")
	fmt.Println("Cgroup:   memcg | cpuset | blkio")
	fmt.Println("Other:    version | help")
}

func loadConfig() *config.Config {
	cfg, err := config.Load(filepath.Join(boxDir, "settings.ini"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Config error: %v\n", err)
		os.Exit(1)
	}
	log.Init(filepath.Join(cfg.BoxRun, "box.log"))
	return cfg
}

func runToolCmd(fn func(*config.Config) error) {
	cfg := loadConfig()
	defer log.Close()
	if err := fn(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func isModuleDisabled() bool {
	_, err := os.Stat(filepath.Join(moduleDir, "disable"))
	return err == nil
}

func waitForDataReady() {
	for {
		if _, err := os.Stat("/data/system/packages.xml"); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

func refreshBox(cfg *config.Config) {
	if _, err := os.Stat(cfg.BoxPid); err == nil {
		log.Info("Stopping existing service")
		service.Stop(cfg)
		iptables.Disable(cfg)
	}
}

func isProcessRunningByName(name string) bool {
	out, err := exec.Command("pidof", name).Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

func runBoot() {
	cfg := loadConfig()
	defer log.Close()
	log.Info("=== box boot v%s ===", version)

	if isModuleDisabled() {
		log.Info("Module disabled, skipping")
		return
	}
	waitForDataReady()
	refreshBox(cfg)

	if cfg.BootAutoStart == "true" {
		service.Start(cfg)
		if isProcessRunningByName(cfg.BinName) {
			iptables.Enable(cfg)
		}
	}

	go inotify.WatchSettings(cfg)
	go inotify.WatchDisableFlag(cfg)
	select {}
}

func runStart() {
	cfg := loadConfig()
	defer log.Close()
	log.Info("=== box start ===")

	if _, err := os.Stat(filepath.Join(boxDir, "manual")); err == nil {
		log.Info("Manual mode, skipping auto-start")
		os.Remove(cfg.BoxPid)
		return
	}
	waitForDataReady()
	if isModuleDisabled() {
		log.Info("Module disabled, skipping")
		return
	}
	refreshBox(cfg)
	if cfg.BootAutoStart == "true" {
		service.Start(cfg)
		if isProcessRunningByName(cfg.BinName) {
			iptables.Enable(cfg)
		}
	}
	go inotify.WatchSettings(cfg)
	go inotify.WatchDisableFlag(cfg)
	select {}
}

func runStop() {
	cfg := loadConfig()
	defer log.Close()
	log.Info("=== box stop ===")
	iptables.Disable(cfg)
	service.Stop(cfg)
}

func runRestart() {
	cfg := loadConfig()
	defer log.Close()
	log.Info("=== box restart ===")
	iptables.Disable(cfg)
	service.Stop(cfg)
	service.Start(cfg)
	if isProcessRunningByName(cfg.BinName) {
		iptables.Enable(cfg)
	}
}

func runStatus() {
	cfg := loadConfig()
	defer log.Close()
	service.Status(cfg)
}

func runEnable() {
	cfg := loadConfig()
	defer log.Close()
	iptables.Enable(cfg)
}

func runDisable() {
	cfg := loadConfig()
	defer log.Close()
	iptables.Disable(cfg)
}

func runRenew() {
	cfg := loadConfig()
	defer log.Close()
	iptables.Renew(cfg)
}