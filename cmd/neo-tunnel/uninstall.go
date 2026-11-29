package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func uninstall(ctx context.Context, in *bufio.Reader) (bool, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return false, errors.New("run uninstall with sudo on Linux")
	}
	receipt := filepath.Join(templateHome, "install-version")
	if info, err := os.Lstat(receipt); err != nil || !info.Mode().IsRegular() {
		return false, errors.New("installer receipt missing or invalid")
	}
	fmt.Println("Uninstalling this host will interrupt the tunnel and delete local settings, keys, and pilot reports.")
	answer, err := ask(in, "Type UNINSTALL to continue", "")
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if err != nil || answer != "UNINSTALL" {
		fmt.Println("Uninstall cancelled.")
		return false, nil
	}
	unlock, err := lock(adminHome)
	if err != nil {
		return false, err
	}
	defer unlock()

	const unitDir = "/etc/systemd/system"
	var services, unitFiles []string
	var hasSlice bool
	for _, name := range []string{
		"neo-watch.service", "neo-dashboard.service", "neo-report.service", "neo-telegram.service",
		"neo-udp.service", "neo-haproxy.service", "neo-agent.service", "neo-probe.service",
		"neo-frp@.service", "neo.slice",
	} {
		path := filepath.Join(unitDir, name)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return false, err
		}
		unitFiles = append(unitFiles, path)
		switch name {
		case "neo-frp@.service":
			services = append(services, "neo-frp@frps-primary.service", "neo-frp@frps-standby.service",
				"neo-frp@frpc-primary.service", "neo-frp@frpc-standby.service")
		case "neo.slice":
			hasSlice = true
		default:
			services = append(services, name)
		}
	}
	// Enrollment is a transient service, so it has no installed unit file.
	enrollment, err := exec.CommandContext(ctx, "systemctl", "list-units", "--all", "--plain", "--no-legend", "neo-enrollment.service").Output()
	if err != nil {
		return false, fmt.Errorf("check enrollment service: %w", err)
	}
	if len(enrollment) > 0 {
		if err := tool(ctx, "systemctl", "stop", "neo-enrollment.service"); err != nil {
			return false, err
		}
	}
	if len(services) > 0 {
		if err := tool(ctx, "systemctl", append([]string{"disable", "--now"}, services...)...); err != nil {
			return false, err
		}
	}
	if hasSlice {
		if err := tool(ctx, "systemctl", "stop", "neo.slice"); err != nil {
			return false, err
		}
	}
	for _, path := range unitFiles {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	if err := tool(ctx, "systemctl", "daemon-reload"); err != nil {
		return false, err
	}
	for _, path := range []string{
		configHome, "/var/lib/neo-tunnel", "/run/neo-tunnel", "/usr/local/libexec/neo-tunnel",
		"/usr/local/libexec/neo-frp-run", "/usr/local/bin/backhaul-probe", adminHome,
		"/usr/local/bin/neo-tunnel", templateHome,
	} {
		if err := os.RemoveAll(path); err != nil {
			return false, err
		}
	}
	fmt.Println("NEO Tunnel was uninstalled from this host.")
	return true, nil
}
