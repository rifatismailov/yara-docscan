//go:build darwin

package main

// macOS: служби — launchd (deploy/macos/install-macos.sh): DocScanWatcher -> ua.docscan.watcher і т.д. Updater від
// root — домен system і /Library/LaunchDaemons; від користувача (install-macos.sh --user) — gui/<uid> і
// ~/Library/LaunchAgents. Служба з KeepAlive: зупинити — bootout (інакше launchd одразу запустить знову),
// запустити — bootstrap того самого plist.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type launchd struct{ domain, dir string }

func newServices() services {
	if os.Geteuid() == 0 {
		return launchd{"system", "/Library/LaunchDaemons"}
	}
	home, _ := os.UserHomeDir()
	return launchd{fmt.Sprintf("gui/%d", os.Getuid()), filepath.Join(home, "Library", "LaunchAgents")}
}

// launchdLabel — DocScanWatcher -> ua.docscan.watcher
func launchdLabel(name string) string {
	return "ua.docscan." + strings.ToLower(strings.TrimPrefix(name, "DocScan"))
}

func (l launchd) run(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (l launchd) Stop(name string) error {
	t := l.domain + "/" + launchdLabel(name)
	if exec.Command("launchctl", "print", t).Run() != nil {
		return nil // не завантажена — вже зупинена
	}
	return l.run("bootout", t)
}

func (l launchd) Start(name string) error {
	lb := launchdLabel(name)
	if exec.Command("launchctl", "print", l.domain+"/"+lb).Run() == nil {
		return l.run("kickstart", l.domain+"/"+lb)
	}
	return l.run("bootstrap", l.domain, filepath.Join(l.dir, lb+".plist"))
}
