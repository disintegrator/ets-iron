// Package daemon assembles the transform service from a config: one token
// source per provider, one gRPC server for all of them.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/listen"
	"github.com/disintegrator/ets-iron/internal/rewrite"
	"github.com/disintegrator/ets-iron/internal/server"
	"github.com/disintegrator/ets-iron/internal/token"
)

// Daemon is a configured, not yet running, transform service.
type Daemon struct {
	cfg     *config.Config
	server  *server.Server
	sources []*token.Source
	log     *slog.Logger
}

// New builds the service for cfg. Nothing runs until Serve.
func New(cfg *config.Config, log *slog.Logger) (*Daemon, error) {
	d := &Daemon{cfg: cfg, log: log}
	var providers []*server.Provider
	for _, p := range cfg.Providers {
		rw, err := rewrite.New(p.Placeholder, p.Headers, p.Schemes, p.AllowForeignCredentials)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", p.Name, err)
		}
		cmd := Command(cfg, p)
		src := token.NewSource(placeholderGuard(cmd, p.Placeholder), p.RefreshInterval, p.MaxTokenAge,
			log.With("provider", p.Name))
		d.sources = append(d.sources, src)

		stubs := make([]server.Stub, len(p.Stubs))
		for i, s := range p.Stubs {
			stubs[i] = server.Stub{Host: s.Host, Path: s.Path}
		}
		providers = append(providers, &server.Provider{
			Name:     p.Name,
			Hosts:    p.Hosts,
			Stubs:    stubs,
			Rewriter: rw,
			Tokens:   src,
			FixHint: "On the host, make sure `" + cmd.Display() + "` prints a token (log in again if it does not); " +
				"requests work again within seconds of that, without restarting anything.",
		})
	}
	d.server = server.New(&server.Policy{Providers: providers, Access: &cfg.Access}, config.StubExpiresIn, log)
	return d, nil
}

// Command is the token command of provider p.
func Command(cfg *config.Config, p config.Provider) token.Command {
	return token.Command{
		Argv:     p.Source.Command,
		UnsetEnv: p.Source.UnsetEnv,
		Env:      p.Source.SetEnv,
		Path:     cfg.Path,
		Timeout:  p.Source.Timeout,
		NotFoundHint: "install it, give its absolute path as the first element of command, or add its directory to the top-level path setting in " +
			cfg.File + " (a service gets the PATH recorded by `" + app.Name + " service install`)",
	}
}

// DescribeSource says where provider p's token comes from.
func DescribeSource(cfg *config.Config, p config.Provider) string {
	return "command: " + Command(cfg, p).Display()
}

// placeholderGuard refuses a "token" that is the placeholder itself, which is
// what a CLI prints when the placeholder reaches it through an environment
// variable that unset_env does not cover.
func placeholderGuard(cmd token.Command, placeholder string) token.Fetcher {
	return func(ctx context.Context) (string, error) {
		tok, err := cmd.Fetch(ctx)
		if err == nil && tok == placeholder {
			return "", fmt.Errorf("%s printed the placeholder, not a real token: it probably reads it from an environment variable; add that variable to unset_env", cmd.Display())
		}
		return tok, err
	}
}

// Server returns the gRPC service implementation.
func (d *Daemon) Server() *server.Server { return d.server }

// Serve starts the token sources and serves on lis until ctx is done. The
// sources start fetching at once and independently: a provider whose command
// fails does not hold up the others, and keeps being retried.
func (d *Daemon) Serve(ctx context.Context, lis net.Listener, opts ...grpc.ServerOption) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, src := range d.sources {
		go src.Run(ctx)
	}

	srv := grpc.NewServer(opts...)
	transformv1.RegisterTransformServiceServer(srv, d.server)
	go func() {
		<-ctx.Done()
		stopped := make(chan struct{})
		go func() { srv.GracefulStop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			srv.Stop()
		}
	}()
	err := srv.Serve(lis)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Listen opens the configured socket. Anyone who can reach it can obtain the
// real tokens, so a Unix socket is restricted by file mode and a TCP socket
// beyond loopback must use mTLS.
func Listen(cfg *config.Config, log *slog.Logger) (net.Listener, []grpc.ServerOption, error) {
	addr := cfg.Listen
	if addr == "" {
		addr = listen.DefaultAddress()
	}
	network, address, err := listen.Parse(addr)
	if err != nil {
		return nil, nil, err
	}
	tlsCfg, err := listen.ServerTLS(cfg.TLSCert, cfg.TLSKey, cfg.ClientCA)
	if err != nil {
		return nil, nil, err
	}

	if network == "unix" {
		if tlsCfg != nil {
			return nil, nil, errors.New("tls_cert, tls_key and client_ca only apply to TCP listeners")
		}
		if cfg.SocketMode&0o007 != 0 {
			return nil, nil, errors.New("socket_mode must not grant access to other users")
		}
		lis, err := listen.Unix(address, fs.FileMode(cfg.SocketMode))
		return lis, nil, err
	}

	mutual := tlsCfg != nil && tlsCfg.ClientCAs != nil
	switch {
	case mutual:
	case !listen.IsLoopback(address):
		return nil, nil, fmt.Errorf("refusing to listen on %s without mTLS: any host that can connect could obtain the tokens; set tls_cert, tls_key and client_ca", address)
	default:
		log.Warn("listening on loopback TCP without mTLS: every local process, and any sandbox sharing this network namespace, can obtain the tokens; prefer a unix socket", "listen", address)
	}
	var opts []grpc.ServerOption
	if tlsCfg != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
	}
	lis, err := net.Listen("tcp", address)
	return lis, opts, err
}
