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
	"google.golang.org/grpc/metadata"
	grpcstatus "google.golang.org/grpc/status"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/access"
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
	configPath := fs.String("config", "", "config file (default $XDG_CONFIG_HOME/"+app.Name+"/config.cue)")
	only := fs.String("provider", "", "check this provider only")
	profile := fs.String("profile", "", "check what this profile can use, as one of its callers")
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
	probes, unused, err := selectProbes(cfg, *only, *profile)
	if err != nil {
		return err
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

	tailnet, err := checkConfig(ctx, client, cfg, out)
	if errors.Is(err, errUnreachable) {
		return fmt.Errorf("the service at %s is not reachable: %w\nstart it with `%s service install`, or run `%s serve` in a terminal", target, err, app.Name, app.Name)
	} else if err != nil {
		return err
	}

	tailnetErr := printTailnet(out, cfg, tailnet)

	results := make([][]check, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Go(func() { results[i] = p.run(ctx, client, cfg) })
	}
	wg.Wait()

	failed := 0
	for i, checks := range results {
		ok := true
		for _, c := range checks {
			printCheck(out, probes[i].label(), c)
			ok = ok && c.err == nil
		}
		if !ok {
			failed++
		}
	}
	for _, name := range unused {
		fmt.Fprintf(out, "--    %s: not checked, no profile grants it\n", name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d providers checked are not working", failed, len(probes))
	}
	return tailnetErr
}

// printTailnet says which machines the tags of each caller stand for.
func printTailnet(out io.Writer, cfg *config.Config, s *server.TailnetStatus) error {
	if s == nil {
		return nil
	}
	var err error
	if s.Error != "" {
		fmt.Fprintf(out, "FAIL  tailscale: %s\n      callers recognised by tag get no token while it does not answer\n", s.Error)
		err = errors.New("callers cannot be recognised by their Tailscale tags")
	}
	machines := map[string][]string{}
	for _, m := range s.Machines {
		if m.Error != "" {
			fmt.Fprintf(out, "FAIL  %s: %s\n", m.Name, m.Error)
			err = errors.New("a machine matches several callers")
			continue
		}
		machines[m.Caller] = append(machines[m.Caller], m.Name)
	}
	for _, c := range cfg.Access.Callers {
		switch names := machines[c.Name]; {
		case len(c.Tags) == 0 || s.Error != "" && len(names) == 0:
		case len(names) == 0:
			fmt.Fprintf(out, "--    caller %s: no machine in the tailnet has %s\n", c.Name, strings.Join(c.Tags, " or "))
		default:
			fmt.Fprintf(out, "ok    caller %s (profile %s): %s\n", c.Name, c.Profile, strings.Join(names, ", "))
		}
	}
	return err
}

// checkConfig asks the service which config it runs with, and what it knows
// of the tailnet. A service that has not picked up the file yet is given a
// moment to.
func checkConfig(ctx context.Context, client transformv1.TransformServiceClient, cfg *config.Config, out io.Writer) (*server.TailnetStatus, error) {
	ctx = metadata.AppendToOutgoingContext(ctx, server.StatusMetadata, "1")
	deadline := time.Now().Add(watchInterval + time.Second)
	for {
		var header metadata.MD
		_, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{}, grpc.Header(&header))
		if st, ok := grpcstatus.FromError(err); ok && st.Code() == codes.Unavailable {
			return nil, fmt.Errorf("%w: %s", errUnreachable, st.Message())
		} else if err != nil {
			return nil, fmt.Errorf("asking the service for its config: %w", err)
		}
		if v := header.Get(server.DigestMetadata); len(v) == 1 && v[0] == cfg.Digest() {
			var s *server.TailnetStatus
			if v := header.Get(server.TailnetMetadata); len(v) == 1 {
				s = &server.TailnetStatus{}
				if err := json.Unmarshal([]byte(v[0]), s); err != nil {
					return nil, fmt.Errorf("reading what the service knows of the tailnet: %w", err)
				}
				// Just started, it may not have asked yet.
				if s.Error == "" && len(s.Machines) == 0 && time.Now().Before(deadline) {
					time.Sleep(200 * time.Millisecond)
					continue
				}
			}
			return s, nil
		}
		reason := header.Get(server.ReloadErrorMetadata)
		if len(reason) == 0 && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		fmt.Fprintf(out, "FAIL  config: the running service does not use %s as it is now\n", cfg.File)
		if len(reason) == 1 {
			fmt.Fprintf(out, "      it could not load an edit: %s\n", strings.ReplaceAll(reason[0], "\n", "\n      "))
		} else {
			fmt.Fprintf(out, "      fix: check that it was started with this config file, and restart it\n")
		}
		return nil, errors.New("the service runs with a different config")
	}
}

// probe checks one provider as a caller with some profile would use it.
type probe struct {
	provider config.Provider
	grant    access.Grant
	profile  string // "" when the config has no profiles
}

func (p probe) label() string {
	if p.profile == "" {
		return p.provider.Name
	}
	return p.provider.Name + " (profile " + p.profile + ")"
}

// selectProbes picks what to check: the providers of one profile, or every
// provider through the first profile that grants it. unused lists providers
// that no profile grants.
func selectProbes(cfg *config.Config, provider, profile string) (probes []probe, unused []string, err error) {
	if provider != "" {
		if _, ok := cfg.Provider(provider); !ok {
			names := make([]string, len(cfg.Providers))
			for i, p := range cfg.Providers {
				names[i] = p.Name
			}
			return nil, nil, fmt.Errorf("no provider %q in %s; it has %s", provider, cfg.File, strings.Join(names, ", "))
		}
	}
	profiles := cfg.Access.Profiles
	if profile != "" {
		p := cfg.Access.Profile(profile)
		if p == nil {
			return nil, nil, fmt.Errorf("no profile %q in %s", profile, cfg.File)
		}
		profiles = []access.Profile{*p}
	}
	for _, p := range cfg.Providers {
		if provider != "" && p.Name != provider {
			continue
		}
		if cfg.Access.Open() {
			probes = append(probes, probe{provider: p})
			continue
		}
		found := false
		for _, pr := range profiles {
			if grant, ok := cfg.Access.As(pr.Name).Grant(p.Name); ok {
				probes = append(probes, probe{provider: p, grant: grant, profile: pr.Name})
				found = true
				break
			}
		}
		if !found && (profile == "" || provider != "") {
			unused = append(unused, p.Name)
		}
	}
	if len(probes) == 0 {
		return nil, nil, errors.New("nothing to check: no profile selected grants a provider selected")
	}
	return probes, unused, nil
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

func (p probe) run(ctx context.Context, client transformv1.TransformServiceClient, cfg *config.Config) []check {
	if p.profile != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, server.ProfileMetadata, p.profile)
	}
	checks := []check{p.swap(ctx, client, cfg)}
	for _, s := range p.provider.Stubs {
		if hostmatch.IsLiteralPath(s.Path) {
			checks = append(checks, probeStub(ctx, client, p.provider, s))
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

// probeHeader is the header, and its value, that the provider's client would
// authenticate with.
func probeHeader(p config.Provider) (name, value string) {
	name = p.Headers[0]
	if strings.EqualFold(name, rewrite.Authorization) {
		return name, probeAuthorization(p.Schemes[0], p.Placeholder)
	}
	return name, p.Placeholder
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

func (pr probe) swap(ctx context.Context, client transformv1.TransformServiceClient, cfg *config.Config) check {
	p := pr.provider
	host := probeHost(p)
	c := check{what: "swaps its placeholder on " + host}
	method, path, ok := pr.grant.Example()
	if !ok {
		c.err = errors.New("no request to probe with could be made from the profile's paths")
		return c
	}
	header, value := probeHeader(p)
	resp, err := client.TransformRequest(ctx, &transformv1.TransformRequestRequest{
		// As iron-proxy does for a request it intercepted over TLS: the
		// service only swaps placeholders on those.
		Context: &transformv1.TransformContext{Sni: host},
		Request: &transformv1.HttpRequest{
			Method: method,
			Url:    "https://" + host + path,
			Host:   host,
			Headers: map[string]*transformv1.HeaderValues{
				header: {Values: []string{value}},
			},
		},
	})
	if err != nil {
		return rpcFailure(c, err)
	}

	outcome := resp.GetAnnotations()[server.AnnotationOutcome]
	got := resp.GetAnnotations()[server.AnnotationProvider]
	auth := resp.GetModifiedRequest().GetHeaders()[header].GetValues()
	switch {
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE && outcome == server.OutcomeInjected &&
		got == p.Name && len(auth) == 1 && !strings.Contains(auth[0], p.Placeholder):
		return c
	case outcome == server.OutcomePassthrough:
		c.err = fmt.Errorf("the service left a request to %s untouched", host)
		c.fix = "the running service has a different config; check that it was started with " + cfg.File
	case outcome == server.OutcomeRejected+server.ReasonTokenUnavailable:
		c.err = errors.New("no token")
		c.detail = resp.GetAnnotations()[server.AnnotationError]
		c.fix = "make sure " + daemon.SourceCheck(cfg, p)
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_REJECT:
		c.err = fmt.Errorf("the service rejected the probe with HTTP %d (%s)", resp.GetResponse().GetStatusCode(), outcome)
		c.fix = "the running service may have a different config; check that it was started with " + cfg.File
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
	c.fix = "the running service has a different config; check which file it was started with"
	return c
}

func rpcFailure(c check, err error) check {
	c.err = fmt.Errorf("probe failed: %w", err)
	return c
}
