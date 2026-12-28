package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/daemon"
	"github.com/disintegrator/ets-iron/internal/service"
)

const serviceUsage = `Manage the per-user service that keeps '` + app.Name + ` serve' running:
a systemd user unit on Linux, a launchd agent on macOS.

USAGE
  ` + app.Name + ` service install [--config path] [--exe path]   Write the service definition and (re)start it
  ` + app.Name + ` service print [--config path] [--exe path]     Print the service definition without installing
  ` + app.Name + ` service uninstall                              Stop the service and remove its definition

The service runs '` + app.Name + ` serve --config <absolute config path>' with the PATH of
the shell you install it from, so that provider commands given by name (gh,
gcloud) are found as they are in your shell. Run 'install' again after
upgrading, to restart the service; it picks up edits to the config by itself.
`

func runService(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, serviceUsage)
		return flag.ErrHelp
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}

	switch args[0] {
	case "install", "print":
		spec, cfgPath, err := serviceSpec(args[1:], os.Stderr)
		if err != nil {
			return err
		}
		def, err := service.Render(runtime.GOOS, home, spec)
		if err != nil {
			return err
		}
		if args[0] == "print" {
			fmt.Printf("# %s\n%s", def.Path, def.Content)
			return nil
		}
		if err := service.Install(runtime.GOOS, def, os.Stdout); err != nil {
			return err
		}
		check := app.Name + " status"
		if def, _ := config.DefaultPath(); def != cfgPath {
			check += " --config " + cfgPath
		}
		fmt.Printf("\ninstalled. Check it with:\n  %s\n  %s\n", check, service.LogHint(runtime.GOOS, home))
		return nil

	case "uninstall":
		// Any absolute path will do: only the definition's location matters here.
		def, err := service.Render(runtime.GOOS, home, service.Spec{Command: []string{"/unused"}})
		if err != nil {
			return err
		}
		return service.Uninstall(runtime.GOOS, def, os.Stdout)

	case "help", "-h", "--help":
		fmt.Print(serviceUsage)
		return nil
	default:
		return fmt.Errorf("unknown service command %q; run '%s service help'", args[0], app.Name)
	}
}

// serviceSpec builds what the service manager will run: this executable,
// with the config file pinned by absolute path, and the current PATH.
func serviceSpec(args []string, warn io.Writer) (service.Spec, string, error) {
	fs := flag.NewFlagSet(app.Name+" service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "config file")
	exePath := fs.String("exe", "", "the "+app.Name+" executable the service runs (default: this one)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(serviceUsage)
		}
		return service.Spec{}, "", err
	}
	if fs.NArg() > 0 {
		return service.Spec{}, "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	// Refuse to install a service that would fail to start.
	cfg, err := config.Load(*configPath)
	if err != nil {
		return service.Spec{}, "", err
	}

	exe := *exePath
	if exe == "" {
		if exe, err = os.Executable(); err != nil {
			return service.Spec{}, "", err
		}
		if strings.Contains(filepath.ToSlash(exe), "/mise/installs/") {
			fmt.Fprintf(warn, "note: the service will run %s, which belongs to one mise-installed version; "+
				"run `%s service install` again after upgrading, or pass --exe with a path that follows upgrades\n", exe, app.Name)
		}
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return service.Spec{}, "", err
	}

	path := servicePath(os.Getenv("PATH"))
	for _, p := range cfg.Providers {
		if p.Source.Env != "" {
			fmt.Fprintf(warn, "warning: provider %q reads the environment variable %s, which the service does not get from your shell; "+
				"use a file or command source, or set it in the service manager's environment\n", p.Name, p.Source.Env)
		}
		if len(p.Source.Command) == 0 {
			continue
		}
		cmd := daemon.Command(cfg, p)
		env := withPath(os.Environ(), path)
		if err := cmd.Resolve(env); err != nil {
			fmt.Fprintf(warn, "warning: provider %q: %v\nthe service starts anyway and keeps retrying; fix it and the provider recovers without a restart\n", p.Name, err)
		}
	}

	return service.Spec{
		Command: []string{exe, "serve", "--config", cfg.File},
		Path:    path,
	}, cfg.File, nil
}

// servicePath is the PATH recorded in the service definition: the absolute
// entries of the current PATH, without duplicates, followed by the standard
// system directories when they are missing.
func servicePath(current string) string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		if filepath.IsAbs(d) && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, d := range filepath.SplitList(current) {
		add(d)
	}
	for _, d := range []string{"/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		add(d)
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

func withPath(env []string, path string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "PATH=") {
			out = append(out, kv)
		}
	}
	return append(out, "PATH="+path)
}
