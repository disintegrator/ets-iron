// Package server implements iron-proxy's transform.v1.TransformService for a
// set of providers.
//
// For each request it:
//
//  1. works out who is calling, from the address iron-proxy saw, and so which
//     providers the request may use;
//  2. answers the request itself when it is for a provider's stub endpoint
//     (an OAuth token endpoint), with that provider's placeholder as the
//     access token;
//  3. otherwise swaps the placeholder of a provider that claims the request's
//     host for its real token, if the caller's profile grants that provider
//     for this request, and only on a request that reached iron-proxy over
//     TLS: a real token never goes upstream in clear text, whatever
//     iron-proxy's rules let through.
//
// Stubs come before the swap because a token endpoint such as
// oauth2.googleapis.com usually also matches the provider's hosts
// (*.googleapis.com).
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/access"
	"github.com/disintegrator/ets-iron/internal/hostmatch"
	"github.com/disintegrator/ets-iron/internal/redact"
	"github.com/disintegrator/ets-iron/internal/rewrite"
	"github.com/disintegrator/ets-iron/internal/tailnet"
)

// StatusMetadata is a gRPC metadata key with which `status` asks what config
// the service runs with. The reply's header has DigestMetadata, and
// ReloadErrorMetadata when the config file was edited but not accepted.
const (
	StatusMetadata      = "ets-iron-status"
	DigestMetadata      = "ets-iron-config-digest"
	ReloadErrorMetadata = "ets-iron-reload-error-bin"
	// TailnetMetadata has a TailnetStatus as JSON when a caller is
	// recognised by tag.
	TailnetMetadata = "ets-iron-tailnet-bin"
)

// TailnetStatus says what the service knows of the tailnet.
type TailnetStatus struct {
	// Error is why tailscale could not be asked the last time.
	Error string `json:"error,omitempty"`
	// Machines are those that tags give a caller, at most maxMachines.
	Machines []TailnetMachine `json:"machines"`
}

// TailnetMachine is a machine and the caller it is, or why it is none.
type TailnetMachine struct {
	Name   string `json:"name"`
	Caller string `json:"caller,omitempty"`
	Error  string `json:"error,omitempty"`
}

const maxMachines = 100

// Annotations recorded in iron-proxy's audit log, under the transform's name.
const (
	// AnnotationOutcome is what the service did with the request; see the
	// Outcome constants.
	AnnotationOutcome = "outcome"
	// AnnotationProvider names the provider the request was matched to.
	AnnotationProvider = "provider"
	// AnnotationCaller and AnnotationProfile say who made the request, when
	// the config has profiles.
	AnnotationCaller  = "caller"
	AnnotationProfile = "profile"
	// AnnotationError explains a token-unavailable rejection. It is redacted
	// and only ever reaches iron-proxy, never the client.
	AnnotationError = "error"
)

// Values of AnnotationOutcome.
const (
	OutcomeInjected    = "injected"
	OutcomePassthrough = "passthrough"
	OutcomeStubbed     = "stubbed"
	OutcomeRejected    = "rejected:" // followed by one of the reasons below
)

// Reasons that follow OutcomeRejected.
const (
	// ReasonForeignCredential: the request authenticates with something that
	// is not a placeholder.
	ReasonForeignCredential = "foreign-credential"
	// ReasonNotGranted: the caller's profile does not let this request use
	// the provider.
	ReasonNotGranted = "not-granted"
	// ReasonCallerUnknown: which machine is calling could not be found out.
	ReasonCallerUnknown = "caller-unknown"
	// ReasonPlaintext: the request carries a placeholder but did not reach
	// iron-proxy over TLS.
	ReasonPlaintext = "plaintext"
	// ReasonTokenUnavailable: there is no usable token.
	ReasonTokenUnavailable = "token-unavailable"
)

// ProfileMetadata is a gRPC metadata key with which `status` asks to be
// treated as a caller with the named profile. It gives nothing away: whoever
// can call the service can already claim any caller's address.
const ProfileMetadata = "ets-iron-profile"

// TokenSource provides a provider's real token.
type TokenSource interface {
	// Token returns the current token, or an error when there is none.
	Token(ctx context.Context) (string, error)
	// Cached returns the cached token, whatever its age, without waiting.
	Cached() (string, bool)
	// ReportRejected says upstream refused token.
	ReportRejected(token string)
}

// Provider is one configured provider as the server sees it.
type Provider struct {
	Name     string
	Hosts    []hostmatch.Pattern
	Stubs    []Stub
	Rewriter *rewrite.Rewriter
	Tokens   TokenSource
	// FixHint is appended to the 503 sent when there is no token, to tell
	// whoever reads it what to do on the host.
	FixHint string
}

// Stub is an endpoint answered with the provider's placeholder.
type Stub struct {
	Host hostmatch.Pattern
	Path string
}

// StubToken is the body of a stubbed token endpoint's response: an OAuth 2
// token response (RFC 6749 §5.1) whose access token is the placeholder.
type StubToken struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

// Policy is everything the server decides with. It is replaced as a whole.
type Policy struct {
	Providers []*Provider
	Access    *access.Policy
	// Tags is how callers are recognised by tag; nil when none is.
	Tags access.TagLookup
	// Tailnet lists the machines known, with Tags; for StatusMetadata.
	Tailnet func() ([]tailnet.Machine, error)
	// Digest identifies the config this is, for StatusMetadata.
	Digest string
}

// Server swaps placeholders for real tokens on matching requests.
type Server struct {
	transformv1.UnimplementedTransformServiceServer

	policy    atomic.Pointer[Policy]
	reloadErr atomic.Pointer[string]
	expiresIn int
	log       *slog.Logger
}

// New builds a Server. Config validation ensures that the providers a caller
// may use can be told apart. expiresIn is the lifetime stubbed token
// endpoints report.
func New(policy *Policy, expiresIn int, log *slog.Logger) *Server {
	s := &Server{expiresIn: expiresIn, log: log}
	s.policy.Store(policy)
	return s
}

// SetPolicy replaces the policy for the requests that follow.
func (s *Server) SetPolicy(p *Policy) { s.policy.Store(p) }

// SetReloadError records why the config file on disk is not the one in use,
// or "" when it is.
func (s *Server) SetReloadError(msg string) { s.reloadErr.Store(&msg) }

func (s *Server) sendStatus(ctx context.Context, p *Policy) {
	md := metadata.Pairs(DigestMetadata, p.Digest)
	if msg := s.reloadErr.Load(); msg != nil && *msg != "" {
		md.Set(ReloadErrorMetadata, redact.Truncate(*msg, 2048))
	}
	if p.Tailnet != nil {
		data, _ := json.Marshal(p.tailnetStatus())
		md.Set(TailnetMetadata, string(data))
	}
	_ = grpc.SetHeader(ctx, md)
}

func (p *Policy) tailnetStatus() TailnetStatus {
	machines, err := p.Tailnet()
	var s TailnetStatus
	if err != nil {
		s.Error = err.Error()
	}
	for _, m := range machines {
		if len(m.Addresses) == 0 || len(s.Machines) == maxMachines {
			continue
		}
		byTag := false
		subject := p.Access.Identify(m.Addresses[0].String(), func(netip.Addr) ([]string, error) {
			byTag = true // not listed by address
			return m.Tags, nil
		})
		switch {
		case subject.Err != nil:
			s.Machines = append(s.Machines, TailnetMachine{Name: m.Name, Error: subject.Err.Error()})
		case byTag && subject.Caller != "":
			s.Machines = append(s.Machines, TailnetMachine{Name: m.Name, Caller: subject.Caller})
		}
	}
	slices.SortFunc(s.Machines, func(a, b TailnetMachine) int { return strings.Compare(a.Name, b.Name) })
	return s
}

// decision is one request being decided on.
type decision struct {
	*Server
	policy  *Policy
	subject access.Subject
	req     *transformv1.HttpRequest
	host    string
}

// TransformRequest implements transform.v1.TransformService.
func (s *Server) TransformRequest(ctx context.Context, in *transformv1.TransformRequestRequest) (*transformv1.TransformRequestResponse, error) {
	c := &decision{Server: s, policy: s.policy.Load(), req: in.GetRequest()}
	if len(metadata.ValueFromIncomingContext(ctx, StatusMetadata)) > 0 {
		s.sendStatus(ctx, c.policy)
	}
	c.subject = c.policy.Access.Identify(c.req.GetRemoteAddr(), c.policy.Tags)
	if v := metadata.ValueFromIncomingContext(ctx, ProfileMetadata); len(v) == 1 {
		c.subject = c.policy.Access.As(v[0])
	}
	var ok bool
	if c.host, ok = hostmatch.Normalize(c.req.GetHost()); !ok {
		return c.passthrough(""), nil
	}
	if c.req.GetMethod() == http.MethodConnect {
		// iron-proxy asks before it opens a tunnel. The requests inside it
		// are what gets judged; this one is never forwarded.
		return c.passthrough(""), nil
	}

	if resp := c.stub(); resp != nil {
		return resp, nil
	}

	// The providers the caller may use come first, so that a placeholder
	// shared by several providers means the caller's.
	claimants, granted := c.claimants()
	if len(claimants) == 0 {
		return c.passthrough(""), nil
	}
	rws := make([]*rewrite.Rewriter, len(claimants))
	byRewriter := make(map[*rewrite.Rewriter]*Provider, len(claimants))
	for i, p := range claimants {
		rws[i] = p.Rewriter
		byRewriter[p.Rewriter] = p
	}
	headers := fromProto(c.req.GetHeaders())
	used, foreign := rewrite.Inspect(headers, rws)

	if foreign != nil {
		return c.rejectForeign(byRewriter[foreign]), nil
	}
	if len(used) == 0 {
		return c.passthrough(claimants[0].Name), nil
	}

	for _, rw := range used {
		p := byRewriter[rw]
		if !slices.Contains(granted, p) {
			return c.rejectNotGranted(p), nil
		}
		if grant, _ := c.subject.Grant(p.Name); !grant.Allows(c.accessRequest(headers)) {
			return c.rejectNotGranted(p), nil
		}
	}
	if !overTLS(in.GetContext(), c.host) {
		return c.rejectPlaintext(byRewriter[used[0]], in.GetContext().GetSni()), nil
	}

	tokens := make(map[*rewrite.Rewriter]string, len(used))
	names := make([]string, len(used))
	for i, rw := range used {
		p := byRewriter[rw]
		names[i] = p.Name
		tok, err := p.Tokens.Token(ctx)
		if err == nil && tok == "" {
			err = errors.New("empty token")
		}
		if err != nil {
			return c.rejectUnavailable(p, err), nil
		}
		tokens[rw] = tok
	}
	provider := strings.Join(names, ",")
	s.log.Debug("injected token", c.attrs(provider)...)
	return &transformv1.TransformRequestResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
		// Only headers are set: iron-proxy leaves the method, URL, host
		// and body alone when they are empty here.
		ModifiedRequest: &transformv1.HttpRequest{Headers: toProto(rewrite.Swap(headers, rws, tokens))},
		Annotations:     c.annotations(OutcomeInjected, provider),
	}, nil
}

// TransformResponse implements transform.v1.TransformService. Responses are
// never modified; a 401 for a request carrying a provider's cached token only
// prompts an early refresh of that provider.
func (s *Server) TransformResponse(_ context.Context, in *transformv1.TransformResponseRequest) (*transformv1.TransformResponseResponse, error) {
	if in.GetResponse().GetStatusCode() == http.StatusUnauthorized {
		if host, ok := hostmatch.Normalize(in.GetRequest().GetHost()); ok {
			headers := fromProto(in.GetRequest().GetHeaders())
			for _, p := range s.policy.Load().Providers {
				if !p.claims(host) {
					continue
				}
				if tok, ok := p.Tokens.Cached(); ok && p.Rewriter.Uses(headers, tok) {
					p.Tokens.ReportRejected(tok)
				}
			}
		}
	}
	return &transformv1.TransformResponseResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
	}, nil
}

func (p *Provider) claims(host string) bool {
	return slices.ContainsFunc(p.Hosts, func(h hostmatch.Pattern) bool { return h.Match(host) })
}

// claimants returns the providers that claim the request's host, those the
// caller may use first, and those alone.
func (c *decision) claimants() (all, granted []*Provider) {
	var rest []*Provider
	for _, p := range c.policy.Providers {
		if !p.claims(c.host) {
			continue
		}
		if _, ok := c.subject.Grant(p.Name); ok {
			granted = append(granted, p)
		} else {
			rest = append(rest, p)
		}
	}
	return slices.Concat(granted, rest), granted
}

// overrideHeaders ask an upstream to treat a request as having another method.
var overrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

func (c *decision) accessRequest(headers map[string][]string) access.Request {
	r := access.Request{Method: c.req.GetMethod(), URL: c.req.GetUrl()}
	for k, vs := range headers {
		if slices.ContainsFunc(overrideHeaders, func(h string) bool { return strings.EqualFold(h, k) }) {
			r.Overrides = append(r.Overrides, vs...)
		}
	}
	return r
}

// overTLS reports whether iron-proxy received the request over TLS for host.
// iron-proxy puts the TLS server name (SNI) of a request it intercepted in the
// transform context and leaves it empty for plain HTTP, and it refuses TLS
// without a server name or with one that differs from the Host header. The
// comparison here repeats that last check rather than rely on it.
func overTLS(c *transformv1.TransformContext, host string) bool {
	sni, ok := hostmatch.Normalize(c.GetSni())
	return ok && sni == host
}

// stub answers a request for a provider's stub endpoint, or returns nil when
// it is not one. A caller that may not use the provider is refused, so that
// whatever it was going to exchange does not go upstream either.
//
// As in iron-proxy's gcp_auth, a JWT-bearer exchange for an ID token is not
// stubbed: the placeholder is an access token, and the client needs a real
// ID token. That check needs the body, which iron-proxy sends only with
// send_request_body; without it every request to the endpoint is stubbed.
func (c *decision) stub() *transformv1.TransformRequestResponse {
	u, err := url.Parse(c.req.GetUrl())
	if err != nil {
		return nil
	}
	var denied *Provider
	for _, p := range c.policy.Providers {
		if !slices.ContainsFunc(p.Stubs, func(st Stub) bool {
			return st.Host.Match(c.host) && hostmatch.MatchPath(st.Path, u.Path)
		}) {
			continue
		}
		if isIDTokenRequest(c.req.GetBody()) {
			return nil
		}
		if _, ok := c.subject.Grant(p.Name); !ok {
			denied = p
			continue
		}
		c.log.Debug("answered token endpoint with the placeholder", c.attrs(p.Name)...)
		return c.stubResponse(p)
	}
	if denied != nil {
		return c.rejectNotGranted(denied)
	}
	return nil
}

func (c *decision) stubResponse(p *Provider) *transformv1.TransformRequestResponse {
	body, _ := json.Marshal(StubToken{AccessToken: p.Rewriter.Placeholder(), ExpiresIn: c.expiresIn, TokenType: "Bearer"})
	return &transformv1.TransformRequestResponse{
		// REJECT is how a transform answers a request itself: iron-proxy
		// sends this response, status included, to the client, and the
		// request never leaves the proxy.
		Action: transformv1.TransformAction_TRANSFORM_ACTION_REJECT,
		Response: &transformv1.HttpResponse{
			StatusCode: http.StatusOK,
			Headers: map[string]*transformv1.HeaderValues{
				"Content-Type":  {Values: []string{"application/json; charset=utf-8"}},
				"Cache-Control": {Values: []string{"no-store"}},
			},
			Body: body,
		},
		Annotations: c.annotations(OutcomeStubbed, p.Name),
	}
}

func (c *decision) rejectForeign(p *Provider) *transformv1.TransformRequestResponse {
	c.log.Warn("rejected request with a foreign credential", c.attrs(p.Name)...)
	return c.reject(http.StatusForbidden, p.Name, ReasonForeignCredential,
		"Requests to "+c.host+" through this proxy must authenticate with the placeholder for provider \""+p.Name+"\", not a real credential.", "")
}

func (c *decision) rejectNotGranted(p *Provider) *transformv1.TransformRequestResponse {
	if err := c.subject.Err; err != nil {
		c.log.Warn("rejected request: it is not clear which caller it comes from", append(c.attrs(p.Name), "error", err)...)
		if errors.Is(err, access.ErrSeveralCallers) {
			return c.reject(http.StatusForbidden, p.Name, ReasonNotGranted,
				"This machine's Tailscale tags match callers with different profiles, so it can use none. This has to be fixed in the config on the host.", err.Error())
		}
		return c.reject(http.StatusServiceUnavailable, p.Name, ReasonCallerUnknown,
			"The host could not find out which machine this request comes from, because Tailscale did not answer there. Try again shortly.", err.Error())
	}
	c.log.Warn("rejected request the caller's profile does not cover", c.attrs(p.Name)...)
	msg := "This machine has no profile that lets it use provider \"" + p.Name + "\"."
	if c.subject.Profile != nil {
		path := ""
		if u, err := url.Parse(c.req.GetUrl()); err == nil {
			path = u.Path
		}
		msg = "Profile \"" + c.subject.Profile.Name + "\" does not let this request (" + c.req.GetMethod() + " " + c.host + path + ") use provider \"" + p.Name + "\"."
	}
	return c.reject(http.StatusForbidden, p.Name, ReasonNotGranted, msg+" This is a policy on the host, not a problem with the credential.", "")
}

func (c *decision) rejectPlaintext(p *Provider, sni string) *transformv1.TransformRequestResponse {
	c.log.Warn("refused to put a token on a request that did not arrive over TLS", append(c.attrs(p.Name), "sni", sni)...)
	return c.reject(http.StatusForbidden, p.Name, ReasonPlaintext,
		"Refusing to send the real token for provider \""+p.Name+"\" to "+c.host+" over plain HTTP: use https://.", "")
}

func (c *decision) rejectUnavailable(p *Provider, err error) *transformv1.TransformRequestResponse {
	msg := redact.Truncate(redact.Text(err.Error()), 1024)
	c.log.Warn("no token available", append(c.attrs(p.Name), "error", msg)...)
	return c.reject(http.StatusServiceUnavailable, p.Name, ReasonTokenUnavailable,
		"The token service on the host has no valid token for provider \""+p.Name+"\". "+p.FixHint, msg)
}

// attrs describes the request for the log.
func (c *decision) attrs(provider string) []any {
	a := []any{"provider", provider, "method", c.req.GetMethod(), "host", c.host, "remote", c.req.GetRemoteAddr()}
	if c.subject.Caller != "" {
		a = append(a, "caller", c.subject.Caller)
	}
	if name := c.subject.ProfileName(); name != "" {
		a = append(a, "profile", name)
	}
	return a
}

const jwtBearerGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// isIDTokenRequest reports whether a token request body asks for an ID token:
// a JWT-bearer grant whose assertion carries a target_audience claim.
func isIDTokenRequest(body []byte) bool {
	if len(body) == 0 || len(body) > 1<<20 {
		return false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil || values.Get("grant_type") != jwtBearerGrant {
		return false
	}
	parts := strings.Split(values.Get("assertion"), ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		TargetAudience string `json:"target_audience"`
	}
	return json.Unmarshal(raw, &claims) == nil && claims.TargetAudience != ""
}

func (c *decision) passthrough(provider string) *transformv1.TransformRequestResponse {
	return &transformv1.TransformRequestResponse{
		Action:      transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
		Annotations: c.annotations(OutcomePassthrough, provider),
	}
}

func (c *decision) annotations(outcome, provider string) map[string]string {
	a := map[string]string{AnnotationOutcome: outcome}
	for k, v := range map[string]string{
		AnnotationProvider: provider, AnnotationCaller: c.subject.Caller, AnnotationProfile: c.subject.ProfileName(),
	} {
		if v != "" {
			a[k] = v
		}
	}
	return a
}

// reject builds the response iron-proxy sends instead of forwarding the
// request. The body carries the message both where GitHub clients look
// ("message") and where Google clients look ("error.message").
func (c *decision) reject(status int, provider, reason, message, detail string) *transformv1.TransformRequestResponse {
	body, _ := json.Marshal(map[string]any{
		"message": message,
		"reason":  reason,
		"error": map[string]any{
			"code":    status,
			"message": message,
			"status":  googleStatus(status),
		},
	})
	a := c.annotations(OutcomeRejected+reason, provider)
	if detail != "" {
		a[AnnotationError] = detail
	}
	return &transformv1.TransformRequestResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_REJECT,
		Response: &transformv1.HttpResponse{
			StatusCode: int32(status),
			Headers: map[string]*transformv1.HeaderValues{
				"Content-Type": {Values: []string{"application/json; charset=utf-8"}},
			},
			Body: body,
		},
		Annotations: a,
	}
}

func googleStatus(code int) string {
	if code == http.StatusForbidden {
		return "PERMISSION_DENIED"
	}
	return "UNAVAILABLE"
}

func fromProto(h map[string]*transformv1.HeaderValues) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = v.GetValues()
	}
	return out
}

func toProto(h map[string][]string) map[string]*transformv1.HeaderValues {
	out := make(map[string]*transformv1.HeaderValues, len(h))
	for k, v := range h {
		out[k] = &transformv1.HeaderValues{Values: v}
	}
	return out
}
