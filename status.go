package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	grpcstatus "google.golang.org/grpc/status"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/daemon"
	"github.com/disintegrator/ets-iron/internal/hostmatch"
	"github.com/disintegrator/ets-iron/internal/listen"
	"github.com/disintegrator/ets-iron/internal/rewrite"
	"github.com/disintegrator/ets-iron/internal/server"
)

// runStatus sends the service, for each provider, the same kind of request
// iron-proxy would, and reports what it did with it. Tokens in the replies are
// never printed. It succeeds only when every provider checked swaps its
// placeholder and every stub answers with it.
func runStatus(ctx context.Context, args []string) error {
	return status(ctx, args, os.Stdout)
}

func status(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(app.Name+" status", flag.ContinueOnError)
	configPath := fs.String("config", "", "config file (default $XDG_CONFIG_HOME/"+app.Name+"/config.toml)")
	only := fs.String("provider", "", "check this provider only")
	addr := fs.String("listen", "", "address the service listens on (default: the config's)")
	tlsCA := fs.String("tls-ca", "", "CA to verify the server with (enables TLS)")
	tlsCert := fs.String("tls-cert", "", "client certificate for mTLS")
	tlsKey := fs.String("tls-key", "", "client key for mTLS")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to wait for the service")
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
	providers := cfg.Providers
	if *only != "" {
		p, ok := cfg.Provider(*only)
		if !ok {
			names := make([]string, len(cfg.Providers))
			for i, p := range cfg.Providers {
				names[i] = p.Name
			}
			return fmt.Errorf("no provider %q in %s; it has %s", *only, cfg.File, strings.Join(names, ", "))
		}
		providers = []config.Provider{*p}
	}

	target := *addr
	if target == "" {
		target = cfg.Listen
	}
	if target == "" {
		target = listen.DefaultAddress()
	}
	dial, err := listen.DialTarget(target)
	if err != nil {
		return err
	}
	creds := insecure.NewCredentials()
	if *tlsCA != "" || *tlsCert != "" || *tlsKey != "" {
		tlsCfg, err := listen.ClientTLS(*tlsCA, *tlsCert, *tlsKey)
		if err != nil {
			return err
		}
		creds = credentials.NewTLS(tlsCfg)
	}
	conn, err := grpc.NewClient(dial, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer conn.Close()
	client := transformv1.NewTransformServiceClient(conn)

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	results := make([][]check, len(providers))
	var wg sync.WaitGroup
	for i, p := range providers {
		wg.Go(func() { results[i] = probeProvider(ctx, client, cfg, p) })
	}
	wg.Wait()

	failed := 0
	for i, checks := range results {
		ok := true
		for _, c := range checks {
			if errors.Is(c.err, errUnreachable) {
				return fmt.Errorf("the service at %s is not reachable: %v\nstart it with `%s service install`, or run `%s serve` in a terminal", target, c.detail, app.Name, app.Name)
			}
			printCheck(out, providers[i].Name, c)
			ok = ok && c.err == nil
		}
		if !ok {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d providers checked are not working", failed, len(providers))
	}
	return nil
}

type check struct {
	what   string // what was checked, for the "ok" line
	err    error  // nil when the check passed
	detail string
	fix    string
}

var errUnreachable = errors.New("unreachable")

func printCheck(w io.Writer, provider string, c check) {
	if c.err == nil {
		fmt.Fprintf(w, "ok    %s: %s\n", provider, c.what)
		return
	}
	fmt.Fprintf(w, "FAIL  %s: %v\n", provider, c.err)
	if c.detail != "" {
		// A command's stderr can span lines; keep them under the FAIL line.
		fmt.Fprintf(w, "      %s\n", strings.ReplaceAll(strings.TrimSpace(c.detail), "\n", "\n      "))
	}
	if c.fix != "" {
		fmt.Fprintf(w, "      fix: %s\n", c.fix)
	}
}

func probeProvider(ctx context.Context, client transformv1.TransformServiceClient, cfg *config.Config, p config.Provider) []check {
	checks := []check{probeSwap(ctx, client, cfg, p)}
	for _, s := range p.Stubs {
		if hostmatch.IsLiteralPath(s.Path) {
			checks = append(checks, probeStub(ctx, client, p, s))
		}
	}
	return checks
}

// probeHost is a host the provider's token may be sent to: its first exact
// host, or the apex of its first wildcard (which the wildcard matches).
func probeHost(p config.Provider) string {
	for _, h := range p.Hosts {
		if !h.Wildcard() {
			return h.Example()
		}
	}
	return p.Hosts[0].Example()
}

func probeAuthorization(scheme rewrite.Scheme, placeholder string) string {
	switch scheme {
	case rewrite.Token:
		return "token " + placeholder
	case rewrite.Basic:
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+placeholder))
	default:
		return "Bearer " + placeholder
	}
}

func probeSwap(ctx context.Context, client transformv1.TransformServiceClient, cfg *config.Config, p config.Provider) check {
	host := probeHost(p)
	c := check{what: "swaps its placeholder on " + host}
	resp, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{
		// As iron-proxy does for a request it intercepted over TLS: the
		// service only swaps placeholders on those.
		Context: &transformv1.TransformContext{Sni: host},
		Request: &transformv1.HttpRequest{
			Method: "GET",
			Url:    "https://" + host + "/",
			Host:   host,
			Headers: map[string]*transformv1.HeaderValues{
				"Authorization": {Values: []string{probeAuthorization(p.Schemes[0], p.Placeholder)}},
			},
		},
	})
	if err != nil {
		return rpcFailure(c, err)
	}

	outcome := resp.GetAnnotations()[server.AnnotationOutcome]
	got := resp.GetAnnotations()[server.AnnotationProvider]
	auth := resp.GetModifiedRequest().GetHeaders()["Authorization"].GetValues()
	switch {
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE && outcome == server.OutcomeInjected &&
		got == p.Name && len(auth) == 1 && !strings.Contains(auth[0], p.Placeholder):
		return c
	case outcome == server.OutcomePassthrough:
		c.err = fmt.Errorf("the service left a request to %s untouched", host)
		c.fix = "the running service has a different config; restart it after editing " + cfg.File + " (`" + app.Name + " service install` does)"
	case outcome == server.OutcomeRejected+rewrite.ReasonTokenUnavailable:
		c.err = errors.New("no token")
		c.detail = resp.GetAnnotations()[server.AnnotationError]
		c.fix = "make sure `" + daemon.Command(cfg, p).Display() + "` prints a token on the host; the service picks it up without a restart"
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_REJECT:
		c.err = fmt.Errorf("the service rejected the probe with HTTP %d (%s)", resp.GetResponse().GetStatusCode(), outcome)
		c.fix = "the running service may have a different config; restart it after editing " + cfg.File
	default:
		c.err = fmt.Errorf("unexpected reply from the service (outcome %q, provider %q)", outcome, got)
	}
	return c
}

func probeStub(ctx context.Context, client transformv1.TransformServiceClient, p config.Provider, s config.Stub) check {
	host := s.Host.Example()
	c := check{what: "answers " + host + s.Path + " with its placeholder"}
	resp, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{
		Context: &transformv1.TransformContext{Sni: host},
		Request: &transformv1.HttpRequest{
			Method: "POST",
			Url:    "https://" + host + s.Path,
			Host:   host,
			Headers: map[string]*transformv1.HeaderValues{
				"Content-Type": {Values: []string{"application/x-www-form-urlencoded"}},
			},
		},
	})
	if err != nil {
		return rpcFailure(c, err)
	}
	var tok server.StubToken
	outcome := resp.GetAnnotations()[server.AnnotationOutcome]
	if resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_REJECT && outcome == server.OutcomeStubbed &&
		resp.GetResponse().GetStatusCode() == 200 &&
		json.Unmarshal(resp.GetResponse().GetBody(), &tok) == nil && tok.AccessToken == p.Placeholder {
		return c
	}
	c.err = fmt.Errorf("the service did not answer %s%s with the placeholder (outcome %q)", host, s.Path, outcome)
	c.fix = "the running service has a different config; restart it after editing the config"
	return c
}

func rpcFailure(c check, err error) check {
	if st, ok := grpcstatus.FromError(err); ok && st.Code() == codes.Unavailable {
		c.err = errUnreachable
		c.detail = st.Message()
		return c
	}
	c.err = fmt.Errorf("probe failed: %w", err)
	return c
}
