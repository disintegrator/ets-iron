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
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/listen"
	"github.com/disintegrator/ets-iron/internal/rewrite"
	"github.com/disintegrator/ets-iron/internal/server"
	"github.com/disintegrator/ets-iron/internal/tailnet"
	"github.com/disintegrator/ets-iron/internal/token"
)

// Daemon is a configured, not yet running, transform service.
type Daemon struct {
	server  *server.Server
	log     *slog.Logger
	tailnet *tailnet.Tailnet

	mu      sync.Mutex // guards the fields below
	cfg     *config.Config
	sources map[string]*source // by provider name
	ctx     context.Context    // the sources run in it; nil before Serve
	// stopTailnet is not nil while the tailnet is kept up to date.
	stopTailnet context.CancelFunc
}

// source is a provider's token source and what it was made from.
type source struct {
	*token.Source
	key  sourceKey
	stop context.CancelFunc // nil until it runs
}

// New builds the service for cfg. Nothing runs until Serve.
func New(cfg *config.Config, log *slog.Logger) (*Daemon, error) {
	d := &Daemon{cfg: cfg, log: log, tailnet: tailnet.New(log)}
	policy, sources, err := d.build(cfg)
	if err != nil {
		return nil, err
	}
	d.sources = sources
	d.server = server.New(policy, config.StubExpiresIn, log)
	return d, nil
}

// build makes the server's policy for cfg, reusing the sources whose
// settings are the same.
func (d *Daemon) build(cfg *config.Config) (*server.Policy, map[string]*source, error) {
	sources := make(map[string]*source, len(cfg.Providers))
	policy := &server.Policy{Access: &cfg.Access, Digest: cfg.Digest()}
	if cfg.Access.UsesTags() {
		policy.Tags = d.tailnet.Tags
		policy.Tailnet = d.tailnet.Machines
	}
	for _, p := range cfg.Providers {
		rw, err := rewrite.New(p.Placeholder, p.Headers, p.Schemes, p.AllowForeignCredentials)
		if err != nil {
			return nil, nil, fmt.Errorf("provider %q: %w", p.Name, err)
		}
		src, key := d.sources[p.Name], keyOf(cfg, p)
		if src == nil || !src.key.equal(key) {
			src = &source{key: key, Source: token.NewSource(placeholderGuard(cfg, p), p.RefreshInterval, p.MaxTokenAge, d.log.With("provider", p.Name))}
		}
		sources[p.Name] = src

		stubs := make([]server.Stub, len(p.Stubs))
		for i, s := range p.Stubs {
			stubs[i] = server.Stub{Host: s.Host, Path: s.Path}
		}
		policy.Providers = append(policy.Providers, &server.Provider{
			Name:     p.Name,
			Hosts:    p.Hosts,
			Stubs:    stubs,
			Rewriter: rw,
			Tokens:   src,
			FixHint:  "On the host, make sure " + SourceCheck(cfg, p) + ".",
		})
	}
	return policy, sources, nil
}

// start runs a source, once there is a context to run it in.
func (d *Daemon) start(src *source) {
	if d.ctx == nil {
		return
	}
	ctx, stop := context.WithCancel(d.ctx)
	src.stop = stop
	go src.Run(ctx)
}

// watchTailnet keeps the tailnet up to date while a caller is recognised by
// tag, and only then: other setups need no Tailscale.
func (d *Daemon) watchTailnet(cfg *config.Config) {
	switch needed := cfg.Access.UsesTags(); {
	case needed && d.stopTailnet == nil && d.ctx != nil:
		ctx, stop := context.WithCancel(d.ctx)
		d.stopTailnet = stop
		go d.tailnet.Run(ctx)
	case !needed && d.stopTailnet != nil:
		d.stopTailnet()
		d.stopTailnet = nil
	}
}

// Command is the token command of provider p.
func Command(cfg *config.Config, p config.Provider) token.Command {
	return token.Command{
		Argv:     p.Source.Command,
		UnsetEnv: p.Source.UnsetEnv,
		Env:      p.Source.SetEnv,
		Path:     cfg.Path,
		Timeout:  p.Source.Timeout,
		JSON:     (*token.JSONFields)(p.Source.JSON),
		NotFoundHint: "install it, give its absolute path as the first element of command, or add its directory to the top-level path setting in " +
			cfg.File + " (a service gets the PATH recorded by `" + app.Name + " service install`)",
	}
}

func fetcher(cfg *config.Config, p config.Provider) token.Fetcher {
	switch src := p.Source; {
	case src.File != "":
		return token.File{Path: src.File, JSON: (*token.JSONFields)(src.JSON)}.Fetch
	case src.Env != "":
		return token.Env{Name: src.Env}.Fetch
	default:
		return Command(cfg, p).Fetch
	}
}

// DescribeSource says where provider p's token comes from.
func DescribeSource(cfg *config.Config, p config.Provider) string {
	switch src := p.Source; {
	case src.File != "":
		return "file: " + src.File
	case src.Env != "":
		return "environment variable: " + src.Env
	default:
		return "command: " + Command(cfg, p).Display()
	}
}

// SourceCheck finishes "make sure ..." for a provider without a token.
func SourceCheck(cfg *config.Config, p config.Provider) string {
	switch src := p.Source; {
	case src.File != "":
		return src.File + " contains a valid token; requests work again within seconds of that"
	case src.Env != "":
		return "the service was started with " + src.Env + " set to a valid token"
	default:
		return "`" + Command(cfg, p).Display() + "` prints a valid token (log in again if it does not); requests work again within seconds of that"
	}
}

// placeholderGuard refuses a "token" that is the placeholder itself, which is
// what a CLI prints when the placeholder reaches it through an environment
// variable that unset_env does not cover.
func placeholderGuard(cfg *config.Config, p config.Provider) token.Fetcher {
	fetch := fetcher(cfg, p)
	return func(ctx context.Context) (token.Fetched, error) {
		got, err := fetch(ctx)
		if err == nil && got.Token == p.Placeholder {
			return token.Fetched{}, fmt.Errorf("%s gave the placeholder, not a real token; if it is a command that reads it from an environment variable, add that variable to unset_env", DescribeSource(cfg, p))
		}
		return got, err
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
	d.mu.Lock()
	d.ctx = ctx
	for _, src := range d.sources {
		d.start(src)
	}
	d.watchTailnet(d.cfg)
	d.mu.Unlock()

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
