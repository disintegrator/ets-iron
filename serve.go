package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/daemon"
)

// watchInterval is how often the config file is checked for changes.
const watchInterval = 2 * time.Second

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(app.Name+" serve", flag.ContinueOnError)
	configPath := fs.String("config", "", "config file (default $XDG_CONFIG_HOME/"+app.Name+"/config.cue)")
	logLevel := fs.String("log-level", "", "override the config's log_level: debug, info, warn or error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	level := &slog.LevelVar{}
	level.Set(cfg.LogLevel)
	if *logLevel != "" {
		if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
			return fmt.Errorf("--log-level: %w", err)
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	d, err := daemon.New(cfg, log)
	if err != nil {
		return err
	}
	lis, opts, err := daemon.Listen(cfg, log)
	if err != nil {
		return err
	}
	defer lis.Close()

	log.Info("serving the credential transform",
		"version", version,
		"listen", lis.Addr().Network()+"://"+lis.Addr().String(),
		"config", cfg.File)
	logConfig(log, cfg)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go d.Watch(ctx, watchInterval, hup, func(cfg *config.Config) {
		if *logLevel == "" {
			level.Set(cfg.LogLevel)
		}
		logConfig(log, cfg)
	})
	err = d.Serve(ctx, lis, opts...)
	log.Info("stopped")
	return err
}

// logConfig says what the config declares.
func logConfig(log *slog.Logger, cfg *config.Config) {
	for _, p := range cfg.Providers {
		hosts := make([]string, len(p.Hosts))
		for i, h := range p.Hosts {
			hosts[i] = h.String()
		}
		attrs := []any{
			"provider", p.Name,
			"source", daemon.DescribeSource(cfg, p),
			"hosts", strings.Join(hosts, ","),
			"refresh_interval", p.RefreshInterval.String(),
		}
		if len(p.Stubs) > 0 {
			stubs := make([]string, len(p.Stubs))
			for i, s := range p.Stubs {
				stubs[i] = s.Host.String() + s.Path
			}
			attrs = append(attrs, "stubs", strings.Join(stubs, ","))
		}
		log.Info("provider", attrs...)
	}
	if cfg.Access.Open() {
		log.Info("no profiles: every caller can use every provider")
		return
	}
	for _, p := range cfg.Access.Profiles {
		names := make([]string, len(p.Grants))
		for i, g := range p.Grants {
			names[i] = g.Provider
		}
		log.Info("profile", "profile", p.Name, "providers", strings.Join(names, ","))
	}
	for _, c := range cfg.Access.Callers {
		log.Info("caller", "caller", c.Name, "addresses", c.AddressList(), "profile", c.Profile)
	}
}
