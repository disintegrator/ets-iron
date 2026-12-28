// Package rewrite holds the pure header-rewriting logic: it finds placeholder
// credentials in a request's headers and swaps them for real tokens. Which
// rewriters apply to a request is decided by the caller.
package rewrite

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// Authorization is the header credentials are carried in unless a provider
// names others.
const Authorization = "Authorization"

// Rewriter recognises one placeholder in a request's headers.
type Rewriter struct {
	placeholder  string
	headers      []string
	schemes      map[Scheme]bool
	allowForeign bool
}

// New builds a Rewriter that accepts the placeholder in the given headers: in
// Authorization with one of the given schemes, in any other header as the
// whole value. allowForeign tolerates requests that authenticate with
// anything else.
func New(placeholder string, headers []string, schemes []Scheme, allowForeign bool) (*Rewriter, error) {
	if err := ValidatePlaceholder(placeholder); err != nil {
		return nil, err
	}
	if len(headers) == 0 {
		return nil, errors.New("at least one header is required")
	}
	r := &Rewriter{placeholder: placeholder, headers: headers, schemes: map[Scheme]bool{}, allowForeign: allowForeign}
	for _, h := range headers {
		if err := ValidateHeader(h); err != nil {
			return nil, err
		}
	}
	if r.carries(Authorization) && len(schemes) == 0 {
		return nil, errors.New("at least one scheme is required")
	}
	for _, s := range schemes {
		if _, err := ParseScheme(string(s)); err != nil {
			return nil, err
		}
		r.schemes[s] = true
	}
	return r, nil
}

// reserved are headers that carry something other than a credential for the
// upstream, or that hold more than one value.
var reserved = []string{
	"Host", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade", "Te", "Trailer",
	"Proxy-Authorization", "Proxy-Connection", "Cookie",
}

// ValidateHeader checks the name of a header to look for a placeholder in.
func ValidateHeader(name string) error {
	if name == "" {
		return errors.New("a header name must not be empty")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return fmt.Errorf("%q is not a header name", name)
		}
	}
	for _, r := range reserved {
		if strings.EqualFold(name, r) {
			return fmt.Errorf("a token cannot be carried in the %s header", r)
		}
	}
	return nil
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

// Inspect looks for credentials in a request's headers, on behalf of every
// provider that claims the request's host. used holds the rewriters whose
// placeholder is present; when several share a placeholder the first in rws
// is taken. foreign is a rewriter that does not tolerate some other
// credential in the request, or nil.
//
// Every rewriter guards Authorization, besides its own headers: a provider
// that takes its token in x-api-key does not let a real one through there.
func Inspect(headers map[string][]string, rws []*Rewriter) (used []*Rewriter, foreign *Rewriter) {
	for k, vs := range headers {
		for _, v := range vs {
			if strings.TrimSpace(v) == "" {
				continue
			}
			if r := find(k, v, rws); r != nil {
				if !slices.Contains(used, r) {
					used = append(used, r)
				}
				continue
			}
			for _, r := range rws {
				if foreign == nil && !r.allowForeign && r.guards(k) {
					foreign = r
				}
			}
		}
	}
	return used, foreign
}

// Swap returns a copy of every header with the placeholders in it replaced:
// each rewriter's by its token. The copy is complete because iron-proxy
// replaces the whole header map with what a transform returns. rws must be
// the list given to Inspect.
func Swap(headers map[string][]string, rws []*Rewriter, tokens map[*Rewriter]string) map[string][]string {
	out := make(map[string][]string, len(headers))
	for k, vs := range headers {
		cp := append([]string(nil), vs...)
		for i, v := range cp {
			if r := find(k, v, rws); r != nil && tokens[r] != "" {
				_, swap := r.classify(k, v, r.placeholder)
				cp[i] = swap(tokens[r])
			}
		}
		out[k] = cp
	}
	return out
}

func find(header, value string, rws []*Rewriter) *Rewriter {
	for _, r := range rws {
		if kind, _ := r.classify(header, value, r.placeholder); kind == kindSecret {
			return r
		}
	}
	return nil
}

// Uses reports whether any header authenticates with secret the way the
// rewriter would have written it.
func (r *Rewriter) Uses(headers map[string][]string, secret string) bool {
	if secret == "" {
		return false
	}
	for k, vs := range headers {
		for _, v := range vs {
			if kind, _ := r.classify(k, v, secret); kind == kindSecret {
				return true
			}
		}
	}
	return false
}

func (r *Rewriter) carries(header string) bool {
	return slices.ContainsFunc(r.headers, func(h string) bool { return strings.EqualFold(h, header) })
}

func (r *Rewriter) guards(header string) bool {
	return isAuthorization(header) || r.carries(header)
}

type kind int

const (
	kindNone    kind = iota // no credential at all
	kindSecret              // authenticates with the secret we are looking for
	kindForeign             // authenticates with something else
)

// classify inspects one header value. When it authenticates with secret in an
// accepted way, the returned function rebuilds the value around a
// replacement. The placeholder in a scheme that is not accepted counts as
// foreign.
func (r *Rewriter) classify(header, value, secret string) (kind, func(string) string) {
	value = strings.TrimSpace(value)
	if value == "" || !r.guards(header) {
		return kindNone, nil
	}
	if !r.carries(header) {
		return kindForeign, nil
	}
	if !isAuthorization(header) {
		if value == secret {
			return kindSecret, func(repl string) string { return repl }
		}
		return kindForeign, nil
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
	return strings.EqualFold(key, Authorization)
}
