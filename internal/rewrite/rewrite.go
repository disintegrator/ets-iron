// Package rewrite holds the pure header-rewriting logic: it swaps a
// placeholder credential for a real token in Authorization headers. Which
// hosts a rewriter applies to is decided by the caller.
package rewrite

import (
	"encoding/base64"
	"errors"
	"fmt"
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
	// placeholder and must not be forwarded.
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

// Scheme is an Authorization scheme the placeholder is accepted in.
type Scheme string

// The schemes a rewriter understands.
const (
	// Bearer is "Authorization: Bearer <placeholder>", what OAuth clients and
	// Google's SDKs send.
	Bearer Scheme = "bearer"
	// Token is "Authorization: token <placeholder>", what gh sends.
	Token Scheme = "token"
	// Basic is "Authorization: Basic base64(user:pass)" with the placeholder
	// as the password or the username, what git sends.
	Basic Scheme = "basic"
)

// ParseScheme parses a scheme name from the config file, ignoring case.
func ParseScheme(s string) (Scheme, error) {
	switch sc := Scheme(strings.ToLower(strings.TrimSpace(s))); sc {
	case Bearer, Token, Basic:
		return sc, nil
	}
	return "", fmt.Errorf("unknown scheme %q: use bearer, token or basic", s)
}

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

// Rewriter swaps one placeholder for a real token.
type Rewriter struct {
	placeholder  string
	schemes      map[Scheme]bool
	allowForeign bool
}

// New builds a Rewriter that accepts the placeholder in the given schemes.
// allowForeign disables the rejection of requests that authenticate with
// anything other than the placeholder.
func New(placeholder string, schemes []Scheme, allowForeign bool) (*Rewriter, error) {
	if err := ValidatePlaceholder(placeholder); err != nil {
		return nil, err
	}
	if len(schemes) == 0 {
		return nil, errors.New("at least one scheme is required")
	}
	set := make(map[Scheme]bool, len(schemes))
	for _, s := range schemes {
		if _, err := ParseScheme(string(s)); err != nil {
			return nil, err
		}
		set[s] = true
	}
	return &Rewriter{placeholder: placeholder, schemes: set, allowForeign: allowForeign}, nil
}

// ValidatePlaceholder checks that a placeholder can be recognised in every
// scheme: it must be non-empty and free of whitespace and ':' (the Basic
// separator).
func ValidatePlaceholder(p string) error {
	if p == "" {
		return errors.New("placeholder must not be empty")
	}
	if strings.ContainsAny(p, " \t\r\n:") {
		return errors.New("placeholder must not contain whitespace or ':'")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x21 || p[i] > 0x7e {
			return errors.New("placeholder must be printable ASCII")
		}
	}
	return nil
}

// Placeholder returns the placeholder the rewriter looks for.
func (r *Rewriter) Placeholder() string { return r.placeholder }

// Rewrite inspects the Authorization headers of a request. token is called at
// most once, and only when the placeholder is actually present, so
// unauthenticated requests keep working while no token is available.
func (r *Rewriter) Rewrite(headers map[string][]string, token func() (string, error)) Result {
	found := false
	for k, vs := range headers {
		if !isAuthorization(k) {
			continue
		}
		for _, v := range vs {
			switch kind, _ := r.classify(v, r.placeholder); kind {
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
				if kind, swap := r.classify(v, r.placeholder); kind == kindSecret {
					cp[i] = swap(tok)
				}
			}
		}
		out[k] = cp
	}
	return Result{Outcome: Injected, Headers: out}
}

// Uses reports whether any Authorization header authenticates with secret in
// one of the rewriter's schemes.
func (r *Rewriter) Uses(headers map[string][]string, secret string) bool {
	if secret == "" {
		return false
	}
	for k, vs := range headers {
		if !isAuthorization(k) {
			continue
		}
		for _, v := range vs {
			if kind, _ := r.classify(v, secret); kind == kindSecret {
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
// with secret in an accepted scheme, the returned function rebuilds the value
// around a replacement. The placeholder in a scheme that is not accepted
// counts as foreign.
func (r *Rewriter) classify(value, secret string) (kind, func(string) string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return kindNone, nil
	}
	scheme, cred, _ := strings.Cut(value, " ")
	cred = strings.TrimSpace(cred)

	switch s := Scheme(strings.ToLower(scheme)); s {
	case Token, Bearer:
		if r.schemes[s] && cred == secret {
			return kindSecret, func(repl string) string { return scheme + " " + repl }
		}
	case Basic:
		if !r.schemes[s] {
			break
		}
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
