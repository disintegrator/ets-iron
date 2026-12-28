package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/daemon"
)

const configUsage = `Work with the config file.

USAGE
  ` + app.Name + ` config check [--config path]   Validate it and show what each profile can use
  ` + app.Name + ` config schema                  Print the schema: every field, its default and its rules

To edit the config, by hand or with a coding agent: read the schema, write a
draft, check the draft, then replace the file. A running service picks it up.

The check reads the file only: it fetches no token and does not contact a
running service ('` + app.Name + ` status' does).
`

func runConfig(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, configUsage)
		return flag.ErrHelp
	}
	switch args[0] {
	case "check":
	case "schema":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q", args[1])
		}
		fmt.Fprint(out, config.Schema())
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, configUsage)
		return nil
	default:
		return fmt.Errorf("unknown config command %q; run '%s config help'", args[0], app.Name)
	}
	fs := flag.NewFlagSet(app.Name+" config check", flag.ContinueOnError)
	configPath := fs.String("config", "", "config file (default $XDG_CONFIG_HOME/"+app.Name+"/config.cue)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	describeConfig(out, cfg)
	return nil
}

// describeConfig prints the access that results from the config once CUE has
// put it together.
func describeConfig(out io.Writer, cfg *config.Config) {
	fmt.Fprintf(out, "%s is valid\n\nproviders\n", cfg.File)
	for _, p := range cfg.Providers {
		hosts := make([]string, len(p.Hosts))
		for i, h := range p.Hosts {
			hosts[i] = h.String()
		}
		fmt.Fprintf(out, "  %s\n    %s\n    placeholder %s in %s\n    hosts: %s\n", p.Name, daemon.DescribeSource(cfg, p),
			p.Placeholder, strings.Join(p.Headers, ", "), strings.Join(hosts, ", "))
	}
	if cfg.Access.Open() {
		fmt.Fprint(out, "\nno profiles: every caller can use every provider for every request\n")
		return
	}
	for _, pr := range cfg.Access.Profiles {
		fmt.Fprintf(out, "\nprofile %s\n", pr.Name)
		used := false
		for _, c := range cfg.Access.Callers {
			if c.Profile == pr.Name {
				fmt.Fprintf(out, "  caller %s (%s)\n", c.Name, c.AddressList())
				used = true
			}
		}
		if cfg.Access.Default == pr.Name {
			fmt.Fprint(out, "  every caller that is not listed (default_profile)\n")
			used = true
		}
		if !used {
			fmt.Fprint(out, "  no caller has it\n")
		}
		if len(pr.Grants) == 0 {
			fmt.Fprint(out, "  can use nothing\n")
		}
		for _, g := range pr.Grants {
			if len(g.Only) == 0 {
				fmt.Fprintf(out, "  can use %s for every request\n", g.Provider)
				continue
			}
			fmt.Fprintf(out, "  can use %s for only\n", g.Provider)
			for _, l := range g.Only {
				fmt.Fprintf(out, "    %s\n", l)
			}
		}
	}
	if cfg.Access.Default == "" {
		fmt.Fprint(out, "\nevery other caller can use nothing\n")
	}
}
