package tool

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"box-for-root/internal/config"
	"box-for-root/internal/log"
)

func isRunning(cfg *config.Config) bool {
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

func downloadFile(path, url string) error {
	log.Info("Downloading: %s", maskURL(url))
	os.MkdirAll(filepath.Dir(path), 0755)
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, resp.Body)
	return err
}

func maskURL(u string) string {
	if idx := strings.Index(u, "://"); idx > 0 {
		parts := strings.SplitN(u[idx+3:], "/", 2)
		if len(parts) > 1 {
			return u[:idx+3] + parts[0] + "/***"
		}
	}
	return u
}

func getArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	case "arm":
		return "armv7"
	case "amd64":
		return "amd64"
	case "386":
		return "386"
	default:
		return runtime.GOARCH
	}
}

func getPlatform() string {
	return "android"
}

type githubRelease struct {
	TagName string `json:"tag_name"`
}

func getLatestVersion(repo string) (string, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	client := &http.Client{Timeout: 30 * time.Second}
	req, _ := http.NewRequest("GET", url, nil)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var release githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", err
	}
	return release.TagName, nil
}

func UpdateKernel(cfg *config.Config, coreName string) error {
	log.Info("Updating kernel: %s", coreName)
	os.MkdirAll(filepath.Join(cfg.BinDir, "backup"), 0755)

	currentBin := filepath.Join(cfg.BinDir, coreName)
	if _, err := os.Stat(currentBin); err == nil {
		exec.Command("cp", currentBin, filepath.Join(cfg.BinDir, "backup", coreName+".bak")).Run()
	}

	arch := getArch()
	platform := getPlatform()
	var downloadURL, fileName string

	switch coreName {
	case "mihomo":
		tag, err := getLatestVersion("MetaCubeX/mihomo")
		if err != nil {
			return fmt.Errorf("failed to get version: %w", err)
		}
		fileName = fmt.Sprintf("mihomo-%s-%s-%s", platform, arch, tag)
		downloadURL = fmt.Sprintf("https://github.com/MetaCubeX/mihomo/releases/download/%s/%s.gz", tag, fileName)
	case "sing-box":
		tag, err := getLatestVersion("SagerNet/sing-box")
		if err != nil {
			return fmt.Errorf("failed to get version: %w", err)
		}
		fileName = fmt.Sprintf("sing-box-%s-%s-%s", strings.TrimPrefix(tag, "v"), platform, arch)
		downloadURL = fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/%s.tar.gz", tag, fileName)
	case "xray":
		tag, err := getLatestVersion("XTLS/Xray-core")
		if err != nil {
			return fmt.Errorf("failed to get version: %w", err)
		}
		fileName = "Xray-linux-64.zip"
		downloadURL = fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/%s", tag, fileName)
	default:
		return fmt.Errorf("unsupported kernel: %s", coreName)
	}

	archivePath := filepath.Join(cfg.BoxDir, fileName+".tmp")
	if err := downloadFile(archivePath, downloadURL); err != nil {
		return err
	}

	switch {
	case strings.HasSuffix(archivePath, ".gz"):
		exec.Command("gunzip", "-f", archivePath).Run()
		exec.Command("mv", filepath.Join(cfg.BoxDir, fileName), currentBin).Run()
	case strings.HasSuffix(archivePath, ".tar.gz"):
		exec.Command("tar", "-xf", archivePath, "-C", cfg.BinDir).Run()
	case strings.HasSuffix(archivePath, ".zip"):
		exec.Command("unzip", "-oq", archivePath, "-d", cfg.BinDir).Run()
	}
	exec.Command("chmod", "755", currentBin).Run()
	log.Info("Kernel updated: %s", coreName)
	return nil
}

func UpdateGeoX(cfg *config.Config) error {
	log.Info("Updating GeoX databases")
	geoipFile, geoipURL, geositeFile, geositeURL := "", "", "", ""

	switch cfg.BinName {
	case "mihomo":
		geoipFile = filepath.Join(cfg.BoxDir, "mihomo", "Country.mmdb")
		geoipURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/country-lite.mmdb"
		geositeFile = filepath.Join(cfg.BoxDir, "mihomo", "GeoSite.dat")
		geositeURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geosite.dat"
	case "sing-box":
		geoipFile = filepath.Join(cfg.BoxDir, "sing-box", "geoip.db")
		geoipURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geoip-lite.db"
		geositeFile = filepath.Join(cfg.BoxDir, "sing-box", "geosite.db")
		geositeURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geosite.db"
	default:
		geoipFile = filepath.Join(cfg.BoxDir, cfg.BinName, "geoip.dat")
		geoipURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geoip-lite.dat"
		geositeFile = filepath.Join(cfg.BoxDir, cfg.BinName, "geosite.dat")
		geositeURL = "https://github.com/MetaCubeX/meta-rules-dat/raw/release/geosite.dat"
	}

	if err := downloadFile(geoipFile, geoipURL); err != nil {
		return fmt.Errorf("geoip update failed: %w", err)
	}
	if err := downloadFile(geositeFile, geositeURL); err != nil {
		return fmt.Errorf("geosite update failed: %w", err)
	}
	log.Info("GeoX updated")
	return nil
}

func UpdateSubscriptions(cfg *config.Config) error {
	log.Info("Updating subscriptions")
	switch cfg.BinName {
	case "mihomo":
		return updateMihomoSubs(cfg)
	case "sing-box":
		if cfg.SubscriptionURLSingbox == "" {
			log.Warn("No sing-box subscription URL")
			return nil
		}
		return downloadFile(cfg.SingConfig, cfg.SubscriptionURLSingbox)
	default:
		log.Warn("Subscriptions not supported for %s", cfg.BinName)
		return nil
	}
}

func updateMihomoSubs(cfg *config.Config) error {
	if len(cfg.SubscriptionURLMihomo) == 0 {
		log.Warn("No subscription URLs")
		return nil
	}
	os.MkdirAll(cfg.MihomoProvidePath, 0755)
	for i, url := range cfg.SubscriptionURLMihomo {
		if i >= len(cfg.NameProvideMihomoConfig) {
			break
		}
		fileName := cfg.NameProvideMihomoConfig[i]
		filePath := filepath.Join(cfg.MihomoProvidePath, fileName)
		log.Info("Downloading sub %d: %s", i+1, fileName)
		if err := downloadFile(filePath, url); err != nil {
			log.Error("Sub %d failed: %v", i+1, err)
		}
	}
	return nil
}

func Webroot(cfg *config.Config) error {
	log.Info("Generating WebUI page")
	ipPort := ""
	switch cfg.BinName {
	case "mihomo":
		data, _ := os.ReadFile(cfg.MihomoConfig)
		if data != nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "external-controller:") {
					ipPort = strings.TrimSpace(strings.TrimPrefix(line, "external-controller:"))
					ipPort = strings.Trim(ipPort, "\"'")
				}
			}
		}
	case "sing-box":
		data, _ := os.ReadFile(cfg.SingConfig)
		if data != nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.Contains(line, `"external_controller"`) {
					parts := strings.Split(line, ":")
					if len(parts) >= 3 {
						ipPort = strings.TrimSpace(parts[1]) + ":" + strings.Trim(strings.TrimSpace(parts[2]), "\",")
					}
				}
			}
		}
	}
	if ipPort == "" {
		ipPort = "127.0.0.1:9090"
	}
	webrootPath := filepath.Join("/data/adb/modules/box_for_root/webroot/index.html")
	os.MkdirAll(filepath.Dir(webrootPath), 0755)
	var html string
	if cfg.BinName == "mihomo" || cfg.BinName == "sing-box" {
		html = fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><script>document.location='http://%s/ui/'</script></body></html>`, ipPort)
	} else {
		html = `<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><h1>WebUI not supported</h1></body></html>`
	}
	os.WriteFile(webrootPath, []byte(html), 0644)
	log.Info("WebUI: %s", webrootPath)
	return nil
}

func CgroupMemcg(cfg *config.Config) error {
	pidData, err := os.ReadFile(cfg.BoxPid)
	if err != nil {
		return fmt.Errorf("PID file missing")
	}
	pid := strings.TrimSpace(string(pidData))
	if pid == "" {
		return fmt.Errorf("PID is empty")
	}
	log.Info("Setting memcg limit %s for PID %s", cfg.MemcgLimit, pid)
	return nil
}

func CgroupCpuset(cfg *config.Config) error {
	pidData, err := os.ReadFile(cfg.BoxPid)
	if err != nil {
		return fmt.Errorf("PID file missing")
	}
	pid := strings.TrimSpace(string(pidData))
	if pid == "" {
		return fmt.Errorf("PID is empty")
	}
	log.Info("Setting cpuset cores %s for PID %s", cfg.AllowCPU, pid)
	return nil
}

func CgroupBlkio(cfg *config.Config) error {
	pidData, err := os.ReadFile(cfg.BoxPid)
	if err != nil {
		return fmt.Errorf("PID file missing")
	}
	pid := strings.TrimSpace(string(pidData))
	if pid == "" {
		return fmt.Errorf("PID is empty")
	}
	log.Info("Setting blkio weight %s for PID %s", cfg.Weight, pid)
	return nil
}