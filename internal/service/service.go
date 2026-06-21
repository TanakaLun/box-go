package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"box-for-root/internal/config"
	"box-for-root/internal/log"
)

func isServiceRunning(cfg *config.Config) bool {
	data, err := os.ReadFile(cfg.BoxPid)
	if err != nil {
		return false
	}
	pidStr := strings.TrimSpace(string(data))
	if pidStr == "" {
		return false
	}
	var pid int
	fmt.Sscanf(pidStr, "%d", &pid)
	return pid > 0 && isProcessRunning(pid)
}

func killProcess(name string) {
	exec.Command("killall", "-15", name).Run()
	time.Sleep(500 * time.Millisecond)
	exec.Command("killall", "-9", name).Run()
}

func findPackagesUID(cfg *config.Config) error {
	if cfg.ProxyMode == "core" {
		log.Info("Core mode, skipping UID processing")
		os.WriteFile(cfg.UIDList, []byte(""), 0644)
		return nil
	}

	packagesFile := cfg.SystemPackagesFile
	if _, err := os.Stat(packagesFile); os.IsNotExist(err) {
		log.Warn("packages.list not found: %s", packagesFile)
		return nil
	}

	uidSet := make(map[string]bool)
	for _, entry := range cfg.PackagesList {
		parts := strings.SplitN(entry, ":", 2)
		prefix := "0"
		pkgName := entry
		if len(parts) == 2 {
			prefix = parts[0]
			pkgName = parts[1]
		}
		if prefix == "" {
			prefix = "0"
		}

		cmd := exec.Command("awk", "-v", "pkg="+pkgName, "$1 == pkg {print $2; exit}", packagesFile)
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		baseUID := strings.TrimSpace(string(out))
		if baseUID == "" {
			continue
		}
		var baseUIDNum, prefixNum int
		fmt.Sscanf(baseUID, "%d", &baseUIDNum)
		fmt.Sscanf(prefix, "%d", &prefixNum)
		uid := fmt.Sprintf("%d", baseUIDNum+prefixNum*100000)
		uidSet[uid] = true
	}

	for _, gid := range cfg.GIDList {
		uidSet[gid] = true
	}

	var uidList []string
	for uid := range uidSet {
		uidList = append(uidList, uid)
	}
	content := strings.Join(uidList, "\n") + "\n"
	os.MkdirAll(cfg.BoxRunState, 0755)
	os.WriteFile(cfg.UIDList, []byte(content), 0644)
	log.Info("UID list: %d entries", len(uidList))
	return nil
}

func getDNSMode(cfg *config.Config) string {
	switch cfg.BinName {
	case "mihomo":
		data, _ := os.ReadFile(cfg.MihomoConfig)
		if data != nil {
			content := string(data)
			if strings.Contains(content, "enhanced-mode: redir-host") {
				return "redir-host"
			}
			if strings.Contains(content, "enhanced-mode: fake-ip") {
				return "fake-ip"
			}
		}
	case "sing-box":
		data, _ := os.ReadFile(cfg.SingConfig)
		if data != nil {
			if strings.Contains(string(data), `"type": "fakeip"`) {
				return "fake-ip"
			}
		}
	}
	return "redir-host"
}

func checkBinary(cfg *config.Config) error {
	if _, err := os.Stat(cfg.BinPath); os.IsNotExist(err) {
		return fmt.Errorf("binary not found: %s\nPlease download the kernel and place it in %s/", cfg.BinPath, cfg.BinDir)
	}
	info, err := os.Stat(cfg.BinPath)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("binary not executable: %s", cfg.BinPath)
	}
	return nil
}

func sedFileIfChanged(path, old, new string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	content := string(data)
	newContent := strings.ReplaceAll(content, old, new)
	if newContent != content {
		os.WriteFile(path, []byte(newContent), 0644)
	}
}

func prepareMihomo(cfg *config.Config) {
	if _, err := os.Stat(cfg.MihomoConfig); os.IsNotExist(err) {
		log.Error("Config not found: %s", cfg.MihomoConfig)
		return
	}
	log.Info("Preparing mihomo config")

	if cfg.TproxyPort != "" {
		sedFileIfChanged(cfg.MihomoConfig, "tproxy-port: ", "tproxy-port: "+cfg.TproxyPort)
	}
	if cfg.RedirPort != "" {
		sedFileIfChanged(cfg.MihomoConfig, "redir-port: ", "redir-port: "+cfg.RedirPort)
	}
}

func prepareSingbox(cfg *config.Config) {
	if _, err := os.Stat(cfg.SingConfig); os.IsNotExist(err) {
		log.Error("Config not found: %s", cfg.SingConfig)
		return
	}
	log.Info("Preparing sing-box config")
}

func startBox(cfg *config.Config) error {
	log.Info("Starting %s", cfg.BinName)

	if err := findPackagesUID(cfg); err != nil {
		return err
	}
	if err := checkBinary(cfg); err != nil {
		return err
	}

	os.MkdirAll(cfg.BoxRun, 0755)

	if cfg.AutoModifyConfig == "true" {
		switch cfg.BinName {
		case "mihomo":
			prepareMihomo(cfg)
		case "sing-box":
			prepareSingbox(cfg)
		}
	}

	logFile, err := os.Create(filepath.Join(cfg.BoxRun, cfg.BinName+".log"))
	if err != nil {
		return err
	}
	defer logFile.Close()

	var cmd *exec.Cmd
	switch cfg.BinName {
	case "mihomo":
		cmd = exec.Command(cfg.BinPath, "-d", filepath.Join(cfg.BoxDir, "mihomo"), "-f", cfg.MihomoConfig)
	case "sing-box":
		cmd = exec.Command(cfg.BinPath, "run", "-c", cfg.SingConfig, "-D", filepath.Join(cfg.BoxDir, "sing-box"))
	case "xray":
		os.Setenv("XRAY_LOCATION_ASSET", filepath.Join(cfg.BoxDir, "xray"))
		cmd = exec.Command(cfg.BinPath, "run", "-confdir", filepath.Join(cfg.BoxDir, "xray"))
	case "v2fly":
		os.Setenv("V2RAY_LOCATION_ASSET", filepath.Join(cfg.BoxDir, "v2fly"))
		cmd = exec.Command(cfg.BinPath, "run", "-d", filepath.Join(cfg.BoxDir, "v2fly"))
	case "hysteria":
		cmd = exec.Command(cfg.BinPath, "-c", cfg.HysteriaConfig)
	default:
		return fmt.Errorf("unknown binary: %s", cfg.BinName)
	}

	cmd.Stdout = logFile
	cmd.Stderr = logFile
	setCredential(cmd)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start %s: %w", cfg.BinName, err)
	}

	pid := cmd.Process.Pid
	os.WriteFile(cfg.BoxPid, []byte(fmt.Sprintf("%d", pid)), 0644)
	log.Info("Started with PID %d", pid)

	go func() {
		cmd.Wait()
	}()

	return nil
}

func Start(cfg *config.Config) error {
	if isServiceRunning(cfg) {
		log.Info("Service already running, restarting")
		Stop(cfg)
	}
	return startBox(cfg)
}

func Stop(cfg *config.Config) error {
	log.Info("Stopping service")
	binaries := []string{"mihomo", "xray", "sing-box", "v2fly", "hysteria"}
	for _, bin := range binaries {
		exec.Command("pidof", bin).Run()
		killProcess(bin)
	}
	time.Sleep(time.Second)
	if _, err := os.Stat(cfg.BoxPid); err == nil {
		os.Remove(cfg.BoxPid)
	}
	log.Info("Service stopped")
	return nil
}

func Restart(cfg *config.Config) error {
	log.Info("Restarting service")
	Stop(cfg)
	return Start(cfg)
}

func Status(cfg *config.Config) error {
	if !isServiceRunning(cfg) {
		log.Info("%s is not running", cfg.BinName)
		return nil
	}
	data, _ := os.ReadFile(cfg.BoxPid)
	pid := strings.TrimSpace(string(data))
	log.Info("%s running (PID: %s)", cfg.BinName, pid)
	log.Info("Mode: %s/%s DNS: %s", cfg.NetworkMode, cfg.ProxyMode, getDNSMode(cfg))
	return nil
}

func CheckConfig(cfg *config.Config) error {
	log.Info("Checking configuration for %s", cfg.BinName)
	switch cfg.BinName {
	case "mihomo":
		if _, err := os.Stat(cfg.MihomoConfig); os.IsNotExist(err) {
			return fmt.Errorf("config not found: %s", cfg.MihomoConfig)
		}
		out, err := exec.Command(cfg.BinPath, "-t", "-d", filepath.Join(cfg.BoxDir, "mihomo"), "-f", cfg.MihomoConfig).CombinedOutput()
		if err != nil {
			return fmt.Errorf("config check failed: %s", string(out))
		}
		log.Info("mihomo config OK")
	case "sing-box":
		if _, err := os.Stat(cfg.SingConfig); os.IsNotExist(err) {
			return fmt.Errorf("config not found: %s", cfg.SingConfig)
		}
		out, err := exec.Command(cfg.BinPath, "check", "-c", cfg.SingConfig).CombinedOutput()
		if err != nil {
			return fmt.Errorf("config check failed: %s", string(out))
		}
		log.Info("sing-box config OK")
	case "xray":
		os.Setenv("XRAY_LOCATION_ASSET", filepath.Join(cfg.BoxDir, "xray"))
		out, err := exec.Command(cfg.BinPath, "-test", "-confdir", filepath.Join(cfg.BoxDir, "xray")).CombinedOutput()
		if err != nil {
			return fmt.Errorf("config check failed: %s", string(out))
		}
		log.Info("xray config OK")
	}
	return nil
}

func Reload(cfg *config.Config) error {
	if err := CheckConfig(cfg); err != nil {
		return err
	}
	switch cfg.BinName {
	case "mihomo", "sing-box":
		cmd := exec.Command("curl", "-X", "PUT", "-H", "Authorization: Bearer ", "http://127.0.0.1:9090/configs?force=true", "-d", `{"path": "", "payload": ""}`)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("reload failed: %s", string(out))
		}
		log.Info("Configuration reloaded")
	default:
		return Restart(cfg)
	}
	return nil
}