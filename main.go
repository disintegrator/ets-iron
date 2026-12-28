// ets-iron keeps tools behind iron-proxy working with only placeholder
// credentials. It serves an iron-proxy gRPC transform that swaps each
// configured provider's placeholder for the real, short-lived token that the
// provider's CLI (gh, gcloud, ...) prints on the host, re-reading it in the
// background so a fresh login is picked up without a restart.
package main

//go:generate buf generate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/disintegrator/ets-iron/internal/app"
)

// version is set by the release build (scripts/build.sh).
var version = "dev"

const usage = `Swap placeholder credentials for real CLI tokens in requests passing through iron-proxy.

Sandboxed tools authenticate with placeholders. iron-proxy sends each request
for a configured host to this service, which swaps the placeholder for the
token a CLI on the host prints (gh auth token, gcloud auth print-access-token,
...). The real tokens never enter the sandbox.

USAGE
  ` + app.Name + ` <command> [flags]

COMMANDS
  serve      Run the transform service in the foreground
  status     Check that a running service swaps each provider's placeholder
  config     Check the config file and show who can use what, or print its schema (check, schema)
  service    Manage the launchd agent / systemd user unit (install, uninstall, print)
  version    Print the version

Providers are declared in a CUE config file, by default
$XDG_CONFIG_HOME/` + app.Name + `/config.cue (~/.config/` + app.Name + `/config.cue).
See ` + app.URL + `#configuration.

Run '` + app.Name + ` <command> --help' for the flags of a command.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, app.Name+":", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return flag.ErrHelp
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:])
	case "status":
		return runStatus(ctx, args[1:])
	case "config":
		return runConfig(args[1:], os.Stdout)
	case "service":
		return runService(args[1:])
	case "version", "--version":
		fmt.Println(app.Name, version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q; run '%s help'", args[0], app.Name)
	}
}
