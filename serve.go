package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cli/go-gh/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transformv1 "github.com/disintegrator/gh-ets-iron/gen/transform/v1"
	"github.com/disintegrator/gh-ets-iron/internal/listen"
	"github.com/disintegrator/gh-ets-iron/internal/rewrite"
	"github.com/disintegrator/gh-ets-iron/internal/server"
	"github.com/disintegrator/gh-ets-iron/internal/token"
)

const (
	defaultPlaceholder = "iron-github-placeholder"
	defaultGHHost      = "github.com"
)

var githubDotComHosts = []string{"api.github.com", "github.com", "uploads.github.com"}

type serveConfig struct {
	listen          string
	socketMode      string
	placeholder     string
	allowedHosts    string
	ghPath          string
	ghHost          string
	refreshInterval time.Duration
	maxTokenAge     time.Duration
	allowForeign    bool
	tlsCert         string
	tlsKey          string
	clientCA        string
	logLevel        string
}

func serveFlags(cfg *serveConfig) *flag.FlagSet {
	fs := flag.NewFlagSet("gh ets-iron serve", flag.ContinueOnError)
	fs.StringVar(&cfg.listen, "listen", listen.DefaultAddress(), "address to serve gRPC on: unix:///path or host:port")
	fs.StringVar(&cfg.socketMode, "socket-mode", "0600", "permissions of the Unix socket; use 0660 if iron-proxy runs as another user in your group")
	fs.StringVar(&cfg.placeholder, "placeholder", defaultPlaceholder, "placeholder token that sandboxed tools authenticate with")
	fs.StringVar(&cfg.allowedHosts, "allowed-hosts", "", "comma-separated hosts the real token may be sent to (default "+strings.Join(githubDotComHosts, ",")+", or --gh-host when that is not github.com)")
	fs.StringVar(&cfg.ghPath, "gh-path", "", "path to the gh executable (default: $GH_PATH, then PATH)")
	fs.StringVar(&cfg.ghHost, "gh-host", defaultGHHost, "GitHub host whose gh login provides the token")
	fs.DurationVar(&cfg.refreshInterval, "refresh-interval", 2*time.Minute, "how often to ask gh for the current token")
	fs.DurationVar(&cfg.maxTokenAge, "max-token-age", 8*time.Hour, "stop injecting a token that gh has not confirmed for this long")
	fs.BoolVar(&cfg.allowForeign, "allow-foreign-credentials", false, "forward requests that authenticate with something other than the placeholder instead of rejecting them with 403")
	fs.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate for the gRPC server (TCP only)")
	fs.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key for the gRPC server (TCP only)")
	fs.StringVar(&cfg.clientCA, "client-ca", "", "CA that client certificates must be signed by (enables mTLS)")
	fs.StringVar(&cfg.logLevel, "log-level", "info", "log level: debug, info, warn or error")
	return fs
}

func runServe(ctx context.Context, args []string) error {
	var cfg serveConfig
	if err := serveFlags(&cfg).Parse(args); err != nil {
		return err
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.logLevel)); err != nil {
		return fmt.Errorf("--log-level: %w", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if cfg.refreshInterval <= 0 || cfg.maxTokenAge <= 0 {
		return errors.New("--refresh-interval and --max-token-age must be positive")
	}
	hosts := githubDotComHosts
	if cfg.allowedHosts != "" {
		hosts = strings.Split(cfg.allowedHosts, ",")
	} else if !strings.EqualFold(cfg.ghHost, defaultGHHost) {
		hosts = []string{cfg.ghHost}
	}
	rewriter, err := rewrite.New(cfg.placeholder, hosts, cfg.allowForeign)
	if err != nil {
		return err
	}

	lis, opts, err := openListener(cfg, log)
	if err != nil {
		return err
	}
	defer lis.Close()

	ghPath := cfg.ghPath
	if ghPath == "" {
		if ghPath, err = gh.Path(); err != nil {
			return fmt.Errorf("cannot find gh; pass --gh-path: %w", err)
		}
	}
	tokens := token.NewSource(token.GHFetcher(ghPath, cfg.ghHost), cfg.refreshInterval, cfg.maxTokenAge, log)
	if err := tokens.Refresh(ctx); err != nil {
		return fmt.Errorf("%w\nrun `gh auth login --hostname %s` and try again", err, cfg.ghHost)
	}
	go tokens.Run(ctx)

	srv := grpc.NewServer(opts...)
	transformv1.RegisterTransformServiceServer(srv, server.New(rewriter, tokens, log))

	go func() {
		<-ctx.Done()
		log.Info("shutting down")
		stopped := make(chan struct{})
		go func() { srv.GracefulStop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			srv.Stop()
		}
	}()

	log.Info("serving github token transform",
		"listen", lis.Addr().Network()+"://"+lis.Addr().String(),
		"hosts", strings.Join(hosts, ","),
		"gh", ghPath, "gh_host", cfg.ghHost,
		"refresh_interval", cfg.refreshInterval.String())
	return srv.Serve(lis)
}

// openListener opens the configured socket. Anyone who can reach it can
// obtain the real token, so a Unix socket is restricted by file mode and a
// TCP socket beyond loopback must use mTLS.
func openListener(cfg serveConfig, log *slog.Logger) (net.Listener, []grpc.ServerOption, error) {
	network, address, err := listen.Parse(cfg.listen)
	if err != nil {
		return nil, nil, err
	}
	tlsCfg, err := listen.ServerTLS(cfg.tlsCert, cfg.tlsKey, cfg.clientCA)
	if err != nil {
		return nil, nil, err
	}

	if network == "unix" {
		if tlsCfg != nil {
			return nil, nil, errors.New("TLS flags only apply to TCP listeners")
		}
		mode, err := strconv.ParseUint(cfg.socketMode, 8, 32)
		if err != nil || mode > 0o777 {
			return nil, nil, fmt.Errorf("--socket-mode %q is not an octal file mode", cfg.socketMode)
		}
		if mode&0o007 != 0 {
			return nil, nil, errors.New("--socket-mode must not grant access to other users")
		}
		lis, err := listen.Unix(address, fs.FileMode(mode))
		return lis, nil, err
	}

	mutual := tlsCfg != nil && tlsCfg.ClientCAs != nil
	switch {
	case mutual:
	case !listen.IsLoopback(address):
		return nil, nil, fmt.Errorf("refusing to listen on %s without mTLS: any host that can connect could obtain the token; set --tls-cert, --tls-key and --client-ca", address)
	default:
		log.Warn("listening on loopback TCP without mTLS: every local process, and any sandbox sharing this network namespace, can obtain the token; prefer a unix socket", "listen", address)
	}
	var opts []grpc.ServerOption
	if tlsCfg != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	lis, err := net.Listen("tcp", address)
	return lis, opts, err
}
