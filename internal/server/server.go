// Package server implements iron-proxy's transform.v1.TransformService for a
// set of providers.
//
// For each request it:
//
//  1. answers the request itself when it is for a provider's stub endpoint
//     (an OAuth token endpoint), with that provider's placeholder as the
//     access token;
//  2. otherwise picks the provider whose hosts match the request's host, if
//     any, and swaps that provider's placeholder for its real token, but only
//     on a request that reached iron-proxy over TLS: a real token never goes
//     upstream in clear text, whatever iron-proxy's rules let through.
//
// Stubs come first because a token endpoint such as oauth2.googleapis.com
// usually also matches the provider's hosts (*.googleapis.com).
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/hostmatch"
	"github.com/disintegrator/ets-iron/internal/redact"
	"github.com/disintegrator/ets-iron/internal/rewrite"
)

// Annotations recorded in iron-proxy's audit log, under the transform's name.
const (
	// AnnotationOutcome is what the service did with the request; see the
	// Outcome constants.
	AnnotationOutcome = "outcome"
	// AnnotationProvider names the provider the request was matched to.
	AnnotationProvider = "provider"
	// AnnotationError explains a token-unavailable rejection. It is redacted
	// and only ever reaches iron-proxy, never the client.
	AnnotationError = "error"
)

// Values of AnnotationOutcome.
const (
	OutcomeInjected    = "injected"
	OutcomePassthrough = "passthrough"
	OutcomeStubbed     = "stubbed"
	OutcomeRejected    = "rejected:" // followed by the rewrite reason
)

// ReasonPlaintext follows OutcomeRejected when a request carrying a
// placeholder did not reach iron-proxy over TLS.
const ReasonPlaintext = "plaintext"

// errPlaintext stands in for the token on a request that did not arrive over
// TLS, so that Rewrite never asks the token source for it.
var errPlaintext = errors.New("request did not arrive over TLS")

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

// Server swaps placeholders for real tokens on matching requests.
type Server struct {
	transformv1.UnimplementedTransformServiceServer

	providers []*Provider
	expiresIn int
	log       *slog.Logger
}

// New builds a Server. The providers' hosts must not overlap; config
// validation ensures they do not. expiresIn is the lifetime stubbed token
// endpoints report.
func New(providers []*Provider, expiresIn int, log *slog.Logger) *Server {
	return &Server{providers: providers, expiresIn: expiresIn, log: log}
}

// TransformRequest implements transform.v1.TransformService.
func (s *Server) TransformRequest(ctx context.Context, in *transformv1.TransformRequestRequest) (*transformv1.TransformRequestResponse, error) {
	req := in.GetRequest()
	host, ok := hostmatch.Normalize(req.GetHost())
	if !ok {
		return passthrough(""), nil
	}

	if p := s.stubFor(host, req); p != nil {
		s.log.Debug("answered token endpoint with the placeholder", "provider", p.Name, "method", req.GetMethod(), "host", host)
		return s.stub(p), nil
	}

	p := s.providerFor(host)
	if p == nil {
		return passthrough(""), nil
	}
	tls := overTLS(in.GetContext(), host)
	res := p.Rewriter.Rewrite(fromProto(req.GetHeaders()), func() (string, error) {
		if !tls {
			return "", errPlaintext
		}
		return p.Tokens.Token(ctx)
	})

	switch res.Outcome {
	case rewrite.Injected:
		s.log.Debug("injected token", "provider", p.Name, "method", req.GetMethod(), "host", host)
		return &transformv1.TransformRequestResponse{
			Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
			// Only headers are set: iron-proxy leaves the method, URL, host
			// and body alone when they are empty here.
			ModifiedRequest: &transformv1.HttpRequest{Headers: toProto(res.Headers)},
			Annotations:     annotations(OutcomeInjected, p.Name),
		}, nil

	case rewrite.Rejected:
		s.log.Warn("rejected request with a foreign credential", "provider", p.Name, "method", req.GetMethod(), "host", host, "remote", req.GetRemoteAddr())
		return reject(http.StatusForbidden, p.Name, res.Reason,
			"Requests to "+host+" through this proxy must authenticate with the placeholder for provider \""+p.Name+"\", not a real credential.", ""), nil

	case rewrite.Unavailable:
		if errors.Is(res.Err, errPlaintext) {
			s.log.Warn("refused to put a token on a request that did not arrive over TLS", "provider", p.Name, "method", req.GetMethod(), "host", host,
				"sni", in.GetContext().GetSni(), "remote", req.GetRemoteAddr())
			return reject(http.StatusForbidden, p.Name, ReasonPlaintext,
				"Refusing to send the real token for provider \""+p.Name+"\" to "+host+" over plain HTTP: use https://.", ""), nil
		}
		msg := redact.Truncate(redact.Text(res.Err.Error()), 1024)
		s.log.Warn("no token available", "provider", p.Name, "host", host, "error", msg)
		return reject(http.StatusServiceUnavailable, p.Name, res.Reason,
			"The token service on the host has no valid token for provider \""+p.Name+"\". "+p.FixHint, msg), nil

	default:
		return passthrough(p.Name), nil
	}
}

// TransformResponse implements transform.v1.TransformService. Responses are
// never modified; a 401 for a request carrying a provider's cached token only
// prompts an early refresh of that provider.
func (s *Server) TransformResponse(_ context.Context, in *transformv1.TransformResponseRequest) (*transformv1.TransformResponseResponse, error) {
	if in.GetResponse().GetStatusCode() == http.StatusUnauthorized {
		if host, ok := hostmatch.Normalize(in.GetRequest().GetHost()); ok {
			if p := s.providerFor(host); p != nil {
				if tok, ok := p.Tokens.Cached(); ok && p.Rewriter.Uses(fromProto(in.GetRequest().GetHeaders()), tok) {
					p.Tokens.ReportRejected(tok)
				}
			}
		}
	}
	return &transformv1.TransformResponseResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
	}, nil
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

func (s *Server) providerFor(host string) *Provider {
	for _, p := range s.providers {
		for _, h := range p.Hosts {
			if h.Match(host) {
				return p
			}
		}
	}
	return nil
}

// stubFor returns the provider whose stub endpoint req is for. As in
// iron-proxy's gcp_auth, a JWT-bearer exchange for an ID token is not
// stubbed: the placeholder is an access token, and the client needs a real
// ID token. That check needs the body, which iron-proxy sends only with
// send_request_body; without it every request to the endpoint is stubbed.
func (s *Server) stubFor(host string, req *transformv1.HttpRequest) *Provider {
	u, err := url.Parse(req.GetUrl())
	if err != nil {
		return nil
	}
	for _, p := range s.providers {
		for _, st := range p.Stubs {
			if st.Host.Match(host) && hostmatch.MatchPath(st.Path, u.Path) {
				if isIDTokenRequest(req.GetBody()) {
					return nil
				}
				return p
			}
		}
	}
	return nil
}

func (s *Server) stub(p *Provider) *transformv1.TransformRequestResponse {
	body, _ := json.Marshal(StubToken{AccessToken: p.Rewriter.Placeholder(), ExpiresIn: s.expiresIn, TokenType: "Bearer"})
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
		Annotations: annotations(OutcomeStubbed, p.Name),
	}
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

func passthrough(provider string) *transformv1.TransformRequestResponse {
	return &transformv1.TransformRequestResponse{
		Action:      transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
		Annotations: annotations(OutcomePassthrough, provider),
	}
}

func annotations(outcome, provider string) map[string]string {
	a := map[string]string{AnnotationOutcome: outcome}
	if provider != "" {
		a[AnnotationProvider] = provider
	}
	return a
}

// reject builds the response iron-proxy sends instead of forwarding the
// request. The body carries the message both where GitHub clients look
// ("message") and where Google clients look ("error.message").
func reject(status int, provider, reason, message, detail string) *transformv1.TransformRequestResponse {
	body, _ := json.Marshal(map[string]any{
		"message": message,
		"reason":  reason,
		"error": map[string]any{
			"code":    status,
			"message": message,
			"status":  googleStatus(status),
		},
	})
	a := annotations(OutcomeRejected+reason, provider)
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
