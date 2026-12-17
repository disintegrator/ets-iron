package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/cli/go-gh/v2"

	"github.com/disintegrator/gh-ets-iron/internal/service"
)

const serviceUsage = `Manage the per-user service that keeps 'gh ets-iron serve' running:
a systemd user unit on Linux, a launchd agent on macOS.

USAGE
  gh ets-iron service install [serve flags]    Write the service definition and (re)start it
  gh ets-iron service print [serve flags]      Print the service definition without installing
  gh ets-iron service uninstall                Stop the service and remove its definition

Flags after 'install' or 'print' are passed to 'gh ets-iron serve', e.g.
  gh ets-iron service install --socket-mode 0660 --log-level debug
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
		command, err := serviceCommand(args[1:])
		if err != nil {
			return err
		}
		def, err := service.Render(runtime.GOOS, home, command)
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
		fmt.Printf("\ninstalled. Check it with:\n  gh ets-iron status\n  %s\n", service.LogHint(runtime.GOOS, home))
		return nil

	case "uninstall":
		// Any absolute path will do: only the definition's location matters here.
		def, err := service.Render(runtime.GOOS, home, []string{"/unused"})
		if err != nil {
			return err
		}
		return service.Uninstall(runtime.GOOS, def, os.Stdout)

	case "help", "-h", "--help":
		fmt.Print(serviceUsage)
		return nil
	default:
		return fmt.Errorf("unknown service command %q; run 'gh ets-iron service help'", args[0])
	}
}

// serviceCommand builds the command line the service manager will run. It
// runs this executable directly and pins the gh it was installed with,
// because service managers start with a minimal PATH.
func serviceCommand(serveArgs []string) ([]string, error) {
	var cfg serveConfig
	fs := serveFlags(&cfg)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(serveArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(serviceUsage)
			return nil, err
		}
		return nil, fmt.Errorf("%w (flags after the subcommand are passed to 'gh ets-iron serve')", err)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return nil, err
	}

	command := []string{exe, "serve"}
	if cfg.ghPath == "" {
		ghPath, err := gh.Path()
		if err != nil {
			return nil, fmt.Errorf("cannot find gh; pass --gh-path: %w", err)
		}
		if ghPath, err = filepath.Abs(ghPath); err != nil {
			return nil, err
		}
		command = append(command, "--gh-path", ghPath)
	}
	return append(command, serveArgs...), nil
}
