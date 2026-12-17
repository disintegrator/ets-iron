// Package rewrite holds the pure header-rewriting logic: it swaps a
// placeholder credential for the real GitHub token in Authorization headers.
package rewrite

import (
	"encoding/base64"
	"errors"
	"net"
	"strings"
)

// Outcome is what the rewriter decided to do with a request.
type Outcome int

const (
	// Passthrough means the request is forwarded untouched.
	Passthrough Outcome = iota
	// Injected means the placeholder was replaced; Result.Headers holds the
	// complete header set to forward.
	Injected
	// Rejected means the request carries a credential that is not the
	// placeholder and must not reach GitHub.
	Rejected
	// Unavailable means the placeholder was present but no real token could
	// be obtained.
	Unavailable
)

// Reasons reported in Result.Reason.
const (
	ReasonForeignCredential = "foreign-credential"
	ReasonTokenUnavailable  = "token-unavailable"
)

// Result is the outcome of rewriting one request.
type Result struct {
	Outcome Outcome
	// Headers is set only when Outcome is Injected. It is a copy of every
	// incoming header with only the Authorization values changed, because
	// iron-proxy replaces the whole header map with what a transform returns.
	Headers map[string][]string
	// Reason is set when Outcome is Rejected or Unavailable.
	Reason string
	// Err is the token lookup error when Outcome is Unavailable.
	Err error
}

// Rewriter swaps a placeholder for a real token on requests to allowed hosts.
type Rewriter struct {
	placeholder  string
	allowed      map[string]struct{}
	allowForeign bool
}

// New builds a Rewriter. allowForeign disables the rejection of requests that
// authenticate with anything other than the placeholder.
func New(placeholder string, allowedHosts []string, allowForeign bool) (*Rewriter, error) {
	if placeholder == "" {
		return nil, errors.New("placeholder must not be empty")
	}
	if strings.ContainsAny(placeholder, " \t\r\n:") {
		return nil, errors.New("placeholder must not contain whitespace or ':'")
	}
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		if h = normalizeHost(h); h != "" {
			allowed[h] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("at least one allowed host is required")
	}
	return &Rewriter{placeholder: placeholder, allowed: allowed, allowForeign: allowForeign}, nil
}

// HostAllowed reports whether the real token may be sent to host.
func (r *Rewriter) HostAllowed(host string) bool {
	_, ok := r.allowed[normalizeHost(host)]
	return ok
}

// Rewrite inspects the Authorization headers of a request to host. token is
// called at most once, and only when the placeholder is actually present, so
// unauthenticated requests keep working while no token is available.
func (r *Rewriter) Rewrite(host string, headers map[string][]string, token func() (string, error)) Result {
	if !r.HostAllowed(host) {
		return Result{Outcome: Passthrough}
	}

	found := false
	for k, vs := range headers {
		if !isAuthorization(k) {
			continue
		}
		for _, v := range vs {
			switch kind, _ := classify(v, r.placeholder); kind {
			case kindSecret:
				found = true
			case kindForeign:
				if !r.allowForeign {
					return Result{Outcome: Rejected, Reason: ReasonForeignCredential}
				}
			}
		}
	}
	if !found {
		return Result{Outcome: Passthrough}
	}

	tok, err := token()
	if err != nil || tok == "" {
		if err == nil {
			err = errors.New("empty token")
		}
		return Result{Outcome: Unavailable, Reason: ReasonTokenUnavailable, Err: err}
	}

	out := make(map[string][]string, len(headers))
	for k, vs := range headers {
		cp := append([]string(nil), vs...)
		if isAuthorization(k) {
			for i, v := range cp {
				if kind, swap := classify(v, r.placeholder); kind == kindSecret {
					cp[i] = swap(tok)
				}
			}
		}
		out[k] = cp
	}
	return Result{Outcome: Injected, Headers: out}
}

// Uses reports whether any Authorization header in headers authenticates
// with secret, in any of the forms Rewrite understands.
func Uses(headers map[string][]string, secret string) bool {
	if secret == "" {
		return false
	}
	for k, vs := range headers {
		if !isAuthorization(k) {
			continue
		}
		for _, v := range vs {
			if kind, _ := classify(v, secret); kind == kindSecret {
				return true
			}
		}
	}
	return false
}

type kind int

const (
	kindNone    kind = iota // no credential at all
	kindSecret              // authenticates with the secret we are looking for
	kindForeign             // authenticates with something else
)

// classify inspects one Authorization header value. When it authenticates
// with secret, the returned function rebuilds the value around a replacement.
func classify(value, secret string) (kind, func(string) string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return kindNone, nil
	}
	scheme, cred, _ := strings.Cut(value, " ")
	cred = strings.TrimSpace(cred)

	switch strings.ToLower(scheme) {
	case "token", "bearer":
		// What gh and most API clients send.
		if cred == secret {
			return kindSecret, func(repl string) string { return scheme + " " + repl }
		}
	case "basic":
		// What git sends: base64("<username>:<password>").
		raw, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(cred)
		}
		if err != nil {
			break
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok {
			break
		}
		switch {
		case pass == secret:
			return kindSecret, func(repl string) string { return scheme + " " + basic(user, repl) }
		case user == secret:
			return kindSecret, func(repl string) string { return scheme + " " + basic(repl, pass) }
		}
	}
	return kindForeign, nil
}

func basic(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func isAuthorization(key string) bool {
	return strings.EqualFold(key, "Authorization")
}

// normalizeHost lower-cases host and strips any port and trailing dot.
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return strings.TrimSuffix(host, ".")
}
