package inotify

import (
	"os"
	"path/filepath"

	"box-for-root/internal/config"
	"box-for-root/internal/iptables"
	"box-for-root/internal/log"
	"box-for-root/internal/service"

	"github.com/fsnotify/fsnotify"
)

func WatchSettings(cfg *config.Config) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()

	settingsPath := filepath.Join(cfg.BoxDir, "settings.ini")
	err = watcher.Add(filepath.Dir(settingsPath))
	if err != nil {
		return err
	}

	log.Info("Watching for settings changes: %s", settingsPath)

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if filepath.Base(event.Name) == "settings.ini" {
				if event.Op&fsnotify.Write == fsnotify.Write || event.Op&fsnotify.Create == fsnotify.Create {
					log.Info("Settings changed, reloading config")
					newCfg, err := config.Load(settingsPath)
					if err != nil {
						log.Error("Failed to reload config: %v", err)
						continue
					}
					*cfg = *newCfg
				}
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			log.Error("Watcher error: %v", err)
		}
	}
}

func WatchDisableFlag(cfg *config.Config) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()

	modDir := "/data/adb/modules/box_for_root"
	disableFile := filepath.Join(modDir, "disable")

	watcher.Add(modDir)

	log.Info("Watching module disable flag: %s", disableFile)

	var wasDisabled bool

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if filepath.Base(event.Name) == "disable" {
				_, statErr := os.Stat(disableFile)
				isDisabled := statErr == nil

				if isDisabled && !wasDisabled {
					log.Info("Module disabled, stopping service")
					service.Stop(cfg)
					iptables.Disable(cfg)
				} else if !isDisabled && wasDisabled {
					log.Info("Module enabled, starting service")
					service.Start(cfg)
					iptables.Enable(cfg)
				}

				wasDisabled = isDisabled
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			log.Error("Watcher error: %v", err)
		}
	}
}