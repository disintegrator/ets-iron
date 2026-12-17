// Package service renders and installs the per-user service definition that
// keeps `gh ets-iron serve` running: a systemd user unit on Linux and a
// launchd agent on macOS.
package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// SystemdUnit is the name of the systemd user unit.
	SystemdUnit = "gh-ets-iron.service"
	// LaunchdLabel is the label of the launchd agent.
	LaunchdLabel = "io.github.disintegrator.gh-ets-iron"
)

// Definition is a rendered service file.
type Definition struct {
	Path    string
	Content string
}

// Render builds the service definition for goos. command is the full
// command line of the service, starting with an absolute executable path.
func Render(goos, home string, command []string) (Definition, error) {
	if len(command) == 0 || !filepath.IsAbs(command[0]) {
		return Definition{}, errors.New("service command must start with an absolute path")
	}
	switch goos {
	case "linux":
		return Definition{
			Path:    filepath.Join(configHome(home), "systemd", "user", SystemdUnit),
			Content: systemdUnit(command),
		}, nil
	case "darwin":
		return Definition{
			Path:    filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel+".plist"),
			Content: launchdPlist(command, filepath.Join(home, "Library", "Logs", "gh-ets-iron.log")),
		}, nil
	default:
		return Definition{}, fmt.Errorf("installing a service is not supported on %s; run `gh ets-iron serve` under a supervisor of your choice", goos)
	}
}

func configHome(home string) string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(home, ".config")
}

func systemdUnit(command []string) string {
	quoted := make([]string, len(command))
	for i, arg := range command {
		quoted[i] = systemdQuote(arg)
	}
	return `[Unit]
Description=GitHub token transform for iron-proxy (gh ets-iron)
Documentation=https://github.com/disintegrator/gh-ets-iron

[Service]
ExecStart=` + strings.Join(quoted, " ") + `
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
`
}

// systemdQuote quotes one ExecStart argument, neutralising systemd's
// specifier (%) and variable ($) expansion.
func systemdQuote(arg string) string {
	arg = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(arg)
	if arg == "" || strings.ContainsAny(arg, " \t'\";") {
		return `"` + arg + `"`
	}
	return arg
}

func launchdPlist(command []string, logPath string) string {
	var b strings.Builder
	esc := func(s string) string {
		var buf bytes.Buffer
		_ = xml.EscapeText(&buf, []byte(s))
		return buf.String()
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + LaunchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, arg := range command {
		b.WriteString("\t\t<string>" + esc(arg) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>30</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>` + esc(logPath) + `</string>
	<key>StandardErrorPath</key>
	<string>` + esc(logPath) + `</string>
</dict>
</plist>
`)
	return b.String()
}

// Install writes the definition and (re)starts the service.
func Install(goos string, def Definition, out io.Writer) error {
	if err := os.MkdirAll(filepath.Dir(def.Path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(def.Path, []byte(def.Content), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s\n", def.Path)

	switch goos {
	case "linux":
		for _, args := range [][]string{
			{"--user", "daemon-reload"},
			{"--user", "enable", SystemdUnit},
			{"--user", "restart", SystemdUnit},
		} {
			if err := run(out, "systemctl", args...); err != nil {
				return err
			}
		}
	case "darwin":
		// Unload a previous version first; failure just means it was not loaded.
		_ = exec.Command("launchctl", "bootout", launchdTarget()).Run()
		if err := run(out, "launchctl", "bootstrap", launchdDomain(), def.Path); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall stops the service and removes its definition.
func Uninstall(goos string, def Definition, out io.Writer) error {
	switch goos {
	case "linux":
		if _, err := os.Stat(def.Path); err == nil {
			if err := run(out, "systemctl", "--user", "disable", "--now", SystemdUnit); err != nil {
				return err
			}
		}
	case "darwin":
		_ = exec.Command("launchctl", "bootout", launchdTarget()).Run()
	}
	if err := os.Remove(def.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintf(out, "removed %s\n", def.Path)
	if goos == "linux" {
		return run(out, "systemctl", "--user", "daemon-reload")
	}
	return nil
}

// LogHint tells the user where the service's logs go.
func LogHint(goos, home string) string {
	if goos == "darwin" {
		return "tail -f " + filepath.Join(home, "Library", "Logs", "gh-ets-iron.log")
	}
	return "journalctl --user -u " + SystemdUnit + " -f"
}

func launchdDomain() string { return "gui/" + strconv.Itoa(os.Getuid()) }
func launchdTarget() string { return launchdDomain() + "/" + LaunchdLabel }

func run(out io.Writer, name string, args ...string) error {
	fmt.Fprintf(out, "+ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
