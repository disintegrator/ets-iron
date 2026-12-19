// Package hostmatch matches request hosts and paths against the patterns in
// the config file. It follows iron-proxy's internal/hostmatch, so that a
// provider's hosts mean the same thing as the rules iron-proxy routes to the
// transform with:
//
//   - "api.github.com" matches that host only.
//   - "*.googleapis.com" matches every subdomain, at any depth, and the apex
//     "googleapis.com" itself.
//   - Matching is ASCII case-insensitive. A host with non-ASCII bytes or a
//     "%" (an IPv6 zone) never matches.
//
// Unlike iron-proxy, which also accepts arbitrary path.Match globs and a bare
// "*", a host pattern here is either exact or a "*." wildcard: these patterns
// decide where a real credential may be sent, so anything broader is refused
// when the config is loaded.
package hostmatch

import (
	"errors"
	"fmt"
	"net"
	"path"
	"strings"
	"unicode/utf8"
)

// Pattern is a parsed host pattern.
type Pattern struct {
	// host is the exact host, or for a wildcard the suffix after "*.".
	host     string
	wildcard bool
}

// Parse parses a host pattern from the config file.
func Parse(s string) (Pattern, error) {
	raw := s
	s = strings.TrimSuffix(ASCIILower(strings.TrimSpace(s)), ".")
	if s == "" {
		return Pattern{}, errors.New("empty host")
	}
	p := Pattern{host: s}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		p = Pattern{host: rest, wildcard: true}
		if !strings.Contains(rest, ".") {
			return Pattern{}, fmt.Errorf("host %q: a wildcard must name a domain with at least two labels, such as *.example.com", raw)
		}
	}
	if err := validHostname(p.host); err != nil {
		return Pattern{}, fmt.Errorf("host %q: %w", raw, err)
	}
	return p, nil
}

func validHostname(h string) error {
	if strings.ContainsAny(h, "*?[]") {
		return errors.New(`only exact hosts and "*.domain" wildcards are supported`)
	}
	if strings.Contains(h, ":") {
		return errors.New("hosts are matched without a port, and IPv6 literals are not supported")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" {
			return errors.New("empty label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("invalid character %q", c)
			}
		}
	}
	return nil
}

// String returns the pattern as written in the config file, normalised.
func (p Pattern) String() string {
	if p.wildcard {
		return "*." + p.host
	}
	return p.host
}

// Wildcard reports whether the pattern is a "*." wildcard.
func (p Pattern) Wildcard() bool { return p.wildcard }

// Example returns a host the pattern matches: the host itself, or for a
// wildcard its apex.
func (p Pattern) Example() string { return p.host }

// Match reports whether host, as it appears in a request (possibly with a
// port), matches the pattern.
func (p Pattern) Match(host string) bool {
	h, ok := Normalize(host)
	return ok && p.matchNormalized(h)
}

func (p Pattern) matchNormalized(h string) bool {
	if h == p.host {
		return true
	}
	return p.wildcard && strings.HasSuffix(h, "."+p.host)
}

// Overlaps reports whether some host matches both patterns.
func Overlaps(a, b Pattern) bool {
	switch {
	case !a.wildcard && !b.wildcard:
		return a.host == b.host
	case !a.wildcard:
		return b.matchNormalized(a.host)
	case !b.wildcard:
		return a.matchNormalized(b.host)
	default:
		return a.matchNormalized(b.host) || b.matchNormalized(a.host)
	}
}

// Normalize turns a request host into the form patterns are compared with:
// ASCII lower case, without a port, brackets or a trailing dot. It reports
// false for hosts that must never match (see IsCanonical).
func Normalize(host string) (string, bool) {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" || !IsCanonical(host) {
		return "", false
	}
	return ASCIILower(host), true
}

// IsCanonical reports whether host (port already stripped) is in the ASCII
// form the network stack dials. As in iron-proxy, non-ASCII names never match
// because they would compare differently than their IDNA encoding, and "%" is
// refused because an IPv6 zone could carry a domain-like suffix.
func IsCanonical(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf || host[i] == '%' {
			return false
		}
	}
	return true
}

// ASCIILower lower-cases ASCII letters only; Unicode case folding is
// deliberately not applied.
func ASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ValidatePath checks a path pattern from the config file.
func ValidatePath(pattern string) error {
	if !strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("path %q must start with /", pattern)
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("path %q: %w", pattern, err)
	}
	return nil
}

// MatchPath reports whether reqPath matches a path pattern, with iron-proxy's
// semantics: a pattern ending in "/*" matches everything under that prefix
// and the prefix itself ("/v1/*" matches "/v1" and "/v1/models"); any other
// pattern is a path.Match glob, so "/token" matches only "/token".
func MatchPath(pattern, reqPath string) bool {
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-1]
		return strings.HasPrefix(reqPath, prefix) || reqPath == pattern[:len(pattern)-2]
	}
	ok, _ := path.Match(pattern, reqPath)
	return ok
}

// IsLiteralPath reports whether a path pattern matches exactly one path.
func IsLiteralPath(pattern string) bool {
	return !strings.ContainsAny(pattern, `*?[\`)
}
