// gh-ets-iron is a GitHub CLI extension that lets tools behind iron-proxy
// call GitHub with only a placeholder token. It serves an iron-proxy gRPC
// transform that swaps the placeholder for the real, expiring token held by
// the GitHub CLI.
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
)

// version is set by the release build (scripts/build.sh).
var version = "dev"

const usage = `Inject GitHub CLI's expiring token into requests passing through iron-proxy.

Sandboxed tools authenticate to GitHub with a placeholder. iron-proxy sends
each GitHub request to this service, which swaps the placeholder for the
token from ` + "`gh auth token`" + `. The real token never enters the sandbox.

USAGE
  gh ets-iron <command> [flags]

COMMANDS
  serve      Run the transform service in the foreground
  status     Check that a running service is injecting tokens
  service    Manage the launchd agent / systemd user unit (install, uninstall, print)
  version    Print the version

Run 'gh ets-iron <command> --help' for the flags of a command.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "gh ets-iron:", err)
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
	case "service":
		return runService(args[1:])
	case "version", "--version":
		fmt.Println("gh-ets-iron", version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q; run 'gh ets-iron help'", args[0])
	}
}
