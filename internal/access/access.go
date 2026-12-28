// Package access decides which providers' tokens a request may use. A caller,
// recognised by its address, has one profile; a profile grants providers, each
// of them for every request or only for some methods and paths.
package access

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
)

// Limit describes some of the requests a provider may be used for. An empty
// field does not limit anything.
type Limit struct {
	Methods []string
	Paths   []string
}

// Grant lets a profile use one provider.
type Grant struct {
	Provider string
	// Only lists the requests the grant covers: those matching any of its
	// limits. Empty means every request to the provider's hosts.
	Only []Limit
}

// Profile is a named set of grants.
type Profile struct {
	Name   string
	Grants []Grant
}

// Caller is a machine, or a network of them, that uses a profile.
type Caller struct {
	Name      string
	Addresses []netip.Prefix
	Profile   string
}

// AddressList returns the caller's addresses, for messages.
func (c Caller) AddressList() string {
	s := make([]string, len(c.Addresses))
	for i, a := range c.Addresses {
		if s[i] = a.String(); a.IsSingleIP() {
			s[i] = a.Addr().String()
		}
	}
	return strings.Join(s, ", ")
}

// Policy maps callers to profiles. A policy without profiles is open: every
// caller may use every provider.
type Policy struct {
	Profiles []Profile
	Callers  []Caller
	// Default is the profile of callers that are not listed; empty means
	// they may use nothing.
	Default string
}

// Subject is who a request comes from and what that lets it use.
type Subject struct {
	// Caller is the caller's name, or "" when it is not listed.
	Caller string
	// Profile is nil for a caller that has none.
	Profile *Profile
	open    bool
}

// Open reports whether the policy has no profiles, and so grants everything.
func (p *Policy) Open() bool { return len(p.Profiles) == 0 }

// Profile returns the profile called name, or nil.
func (p *Policy) Profile(name string) *Profile {
	for i := range p.Profiles {
		if p.Profiles[i].Name == name {
			return &p.Profiles[i]
		}
	}
	return nil
}

// Identify returns the subject for a request's remote address, with or
// without a port.
func (p *Policy) Identify(remote string) Subject {
	if addr, ok := parseRemote(remote); ok {
		for _, c := range p.Callers {
			for _, prefix := range c.Addresses {
				if prefix.Contains(addr) {
					return Subject{Caller: c.Name, Profile: p.Profile(c.Profile), open: p.Open()}
				}
			}
		}
	}
	return Subject{Profile: p.Profile(p.Default), open: p.Open()}
}

// As returns a subject with the named profile, whoever is calling.
func (p *Policy) As(profile string) Subject {
	return Subject{Profile: p.Profile(profile), open: p.Open()}
}

func parseRemote(remote string) (netip.Addr, bool) {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

// ProfileName returns the name of the subject's profile, or "".
func (s Subject) ProfileName() string {
	if s.Profile == nil {
		return ""
	}
	return s.Profile.Name
}

// Grant returns the subject's grant for a provider.
func (s Subject) Grant(provider string) (Grant, bool) {
	if s.open {
		return Grant{Provider: provider}, true
	}
	if s.Profile != nil {
		for _, g := range s.Profile.Grants {
			if g.Provider == provider {
				return g, true
			}
		}
	}
	return Grant{}, false
}

// Request is what limits are compared with.
type Request struct {
	Method string
	// URL is the request's URL as iron-proxy sends it.
	URL string
	// Overrides holds the values of the headers that ask the upstream to
	// treat the request as having another method.
	Overrides []string
}

// Allows reports whether the grant covers a request. It is conservative: a
// path that an upstream could read in more than one way is not covered by a
// limit on paths.
func (g Grant) Allows(r Request) bool {
	if len(g.Only) == 0 {
		return true
	}
	for _, l := range g.Only {
		if l.allows(r) {
			return true
		}
	}
	return false
}

// Example returns a method and path the grant covers, for a probe. It reports
// false when it cannot make one up from the patterns.
func (g Grant) Example() (method, path string, ok bool) {
	if len(g.Only) == 0 {
		return "GET", "/", true
	}
	for _, l := range g.Only {
		method, path = "GET", "/"
		if len(l.Methods) > 0 {
			method = l.Methods[0]
		}
		if len(l.Paths) > 0 {
			path = strings.ReplaceAll(l.Paths[0], "*", "x")
		}
		if g.Allows(Request{Method: method, URL: path}) {
			return method, path, true
		}
	}
	return "", "", false
}

// String describes the requests a limit covers.
func (l Limit) String() string {
	methods, paths := "any method", "any path"
	if len(l.Methods) > 0 {
		methods = strings.Join(l.Methods, ", ")
	}
	if len(l.Paths) > 0 {
		paths = strings.Join(l.Paths, ", ")
	}
	return methods + " on " + paths
}

func (l Limit) allows(r Request) bool {
	if len(l.Methods) > 0 {
		// A method override must be allowed as well as the method itself,
		// or "GET" would let a DELETE through on APIs that honour it.
		for _, m := range append([]string{r.Method}, r.Overrides...) {
			if !slices.Contains(l.Methods, strings.ToUpper(strings.TrimSpace(m))) {
				return false
			}
		}
	}
	if len(l.Paths) == 0 {
		return true
	}
	forms, ok := pathForms(r.URL)
	if !ok {
		return false
	}
	for _, pattern := range l.Paths {
		if MatchPath(pattern, forms[0]) && MatchPath(pattern, forms[1]) {
			return true
		}
	}
	return false
}

// pathForms returns the path fully decoded, and with encoded slashes left
// encoded. Upstreams differ in how they read %2F, so a pattern has to match
// both. Paths with empty, "." or ".." segments are refused.
func pathForms(rawURL string) (forms [2]string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return forms, false
	}
	decoded := strings.Split(u.Path[1:], "/")
	for i, seg := range decoded {
		last := i == len(decoded)-1
		if seg == "." || seg == ".." || (seg == "" && !last) || strings.ContainsAny(seg, "\\\x00") {
			return forms, false
		}
	}
	segments := strings.Split(u.EscapedPath(), "/")
	for i, seg := range segments {
		s, err := url.PathUnescape(seg)
		if err != nil {
			return forms, false
		}
		segments[i] = strings.ReplaceAll(s, "/", "%2F")
	}
	return [2]string{u.Path, strings.Join(segments, "/")}, true
}

// ValidatePath checks a path pattern.
func ValidatePath(pattern string) error {
	if !strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("path %q must start with /", pattern)
	}
	if strings.ContainsAny(pattern, "?#") {
		return fmt.Errorf("path %q: only the path is matched, not a query or fragment, and ? is not a wildcard", pattern)
	}
	if strings.Contains(pattern, "**") {
		return fmt.Errorf("path %q: use a single *; at the end it already matches everything below", pattern)
	}
	segments := strings.Split(pattern[1:], "/")
	for i, seg := range segments {
		if seg == "." || seg == ".." || (seg == "" && i < len(segments)-1) {
			return fmt.Errorf("path %q has an empty, . or .. segment, which never matches", pattern)
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("path %q: %w", pattern, err)
		}
	}
	return nil
}

// MatchPath reports whether a path matches a pattern, segment by segment: "*"
// stands for anything within a segment, and as the whole last segment for
// everything below, and the parent itself. "/repos/acme/*" matches
// "/repos/acme", "/repos/acme/x" and "/repos/acme/x/pulls";
// "/repos/acme/*/pulls" matches only "/repos/acme/<one segment>/pulls".
func MatchPath(pattern, reqPath string) bool {
	want := strings.Split(pattern, "/")
	got := strings.Split(reqPath, "/")
	if n := len(want) - 1; want[n] == "*" {
		want = want[:n]
		if len(got) < n {
			return false
		}
		got = got[:n]
	}
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if ok, err := path.Match(want[i], got[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// ParseAddress parses an IP address or a CIDR prefix.
func ParseAddress(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or a network such as 10.0.0.0/8", s)
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or a network such as 10.0.0.0/8", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("write IPv4 networks as IPv4, not mapped into IPv6")
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("%q has address bits outside the network; did you mean %s?", s, p.Masked())
	}
	return p, nil
}
