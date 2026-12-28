// Package config loads and validates the CUE config file that declares the
// providers and who may use them.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"cuelang.org/go/cue"

	"github.com/disintegrator/ets-iron/internal/access"
	"github.com/disintegrator/ets-iron/internal/app"
	"github.com/disintegrator/ets-iron/internal/hostmatch"
	"github.com/disintegrator/ets-iron/internal/rewrite"
)

// Defaults for optional settings.
const (
	DefaultSocketMode      fs.FileMode = 0o600
	DefaultRefreshInterval             = 2 * time.Minute
	DefaultMaxTokenAge                 = 8 * time.Hour
	DefaultCommandTimeout              = 30 * time.Second
	// StubExpiresIn is the lifetime, in seconds, a stubbed token endpoint
	// reports for the placeholder it hands out.
	StubExpiresIn = 3600
)

// DefaultSchemes are the Authorization schemes accepted when a provider sets
// none.
var DefaultSchemes = []rewrite.Scheme{rewrite.Bearer}

// Config is a loaded, validated config file.
type Config struct {
	// File is the absolute path the config was loaded from.
	File string
	// Source is the content it was parsed from.
	Source []byte
	// Listen is the address to serve on; empty means the default socket.
	Listen     string
	SocketMode fs.FileMode
	LogLevel   slog.Level
	TLSCert    string
	TLSKey     string
	ClientCA   string
	// Path is searched for provider commands before PATH.
	Path      []string
	Providers []Provider
	// Access says which callers may use which providers.
	Access access.Policy
}

// Provider is one source of tokens and the hosts they are for.
type Provider struct {
	Name        string
	Source      Source
	Placeholder string
	Hosts       []hostmatch.Pattern
	// Headers are the headers the placeholder is accepted in.
	Headers []string
	// Schemes are the Authorization schemes it is accepted in.
	Schemes []rewrite.Scheme
	// RefreshInterval is how often the source is read.
	RefreshInterval time.Duration
	// MaxTokenAge is how long a token is used without a successful fetch
	// confirming it.
	MaxTokenAge             time.Duration
	AllowForeignCredentials bool
	Stubs                   []Stub
}

// Source is where a provider's token comes from: one of Command, File and Env.
type Source struct {
	// File is a file that contains the token.
	File string
	// Env is an environment variable of the service that holds it.
	Env string
	// JSON says where the token is in a command's output or a file, when
	// that is JSON.
	JSON *JSONFields
	// Command prints the token. The fields below apply to it.
	Command  []string
	UnsetEnv []string
	SetEnv   map[string]string
	Timeout  time.Duration
}

// JSONFields are dotted paths into a JSON document.
type JSONFields struct {
	Token  string `json:"token"`
	Expiry string `json:"expiry"`
}

// Stub is a token endpoint the service answers itself, with the provider's
// placeholder as the access token.
type Stub struct {
	Host hostmatch.Pattern
	// Path is matched with iron-proxy's rules: exact, a path.Match glob, or
	// a prefix ending in "/*".
	Path string
}

// Provider returns the provider called name.
func (c *Config) Provider(name string) (*Provider, bool) {
	for i := range c.Providers {
		if c.Providers[i].Name == name {
			return &c.Providers[i], true
		}
	}
	return nil, false
}

// Digest identifies the content the config was parsed from.
func (c *Config) Digest() string {
	sum := sha256.Sum256(c.Source)
	return hex.EncodeToString(sum[:])
}

// DefaultPath is $XDG_CONFIG_HOME/ets-iron/config.cue, or
// ~/.config/ets-iron/config.cue when XDG_CONFIG_HOME is unset, on Linux and
// macOS alike.
func DefaultPath() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, app.Name, "config.cue"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding the config file: %w", err)
	}
	return filepath.Join(home, ".config", app.Name, "config.cue"), nil
}

// Resolve returns path made absolute, or the default path when it is empty.
func Resolve(path string) (string, error) {
	if path == "" {
		return DefaultPath()
	}
	path, err := expandHome(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}

// Load reads and validates the config file at path (the default path when
// empty).
func Load(path string) (*Config, error) {
	path, err := Resolve(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if old := filepath.Join(filepath.Dir(path), "config.toml"); isFile(old) {
			return nil, fmt.Errorf("no config file at %s: the config file is written in CUE now, so %s is no longer read; see %s#upgrading-from-toml", path, old, app.URL)
		}
		return nil, fmt.Errorf("no config file at %s: create one (see %s#configuration) or pass --config", path, app.URL)
	}
	if err != nil {
		return nil, err
	}
	return Parse(data, path)
}

// The types below mirror schema.cue.
type settingsFile struct {
	Listen         string   `json:"listen"`
	SocketMode     string   `json:"socket_mode"`
	LogLevel       string   `json:"log_level"`
	Path           []string `json:"path"`
	TLSCert        string   `json:"tls_cert"`
	TLSKey         string   `json:"tls_key"`
	ClientCA       string   `json:"client_ca"`
	DefaultProfile string   `json:"default_profile"`
}

type providerFile struct {
	Placeholder             string     `json:"placeholder"`
	Hosts                   []string   `json:"hosts"`
	Source                  sourceFile `json:"source"`
	Headers                 []string   `json:"headers"`
	Schemes                 []string   `json:"schemes"`
	RefreshInterval         string     `json:"refresh_interval"`
	MaxTokenAge             string     `json:"max_token_age"`
	AllowForeignCredentials bool       `json:"allow_foreign_credentials"`
	Stubs                   []struct {
		Host string `json:"host"`
		Path string `json:"path"`
	} `json:"stubs"`
}

type sourceFile struct {
	File     string            `json:"file"`
	Env      string            `json:"env"`
	JSON     *JSONFields       `json:"json"`
	Command  []string          `json:"command"`
	UnsetEnv []string          `json:"unset_env"`
	SetEnv   map[string]string `json:"set_env"`
	Timeout  string            `json:"timeout"`
}

type limitFile struct {
	Methods *[]string `json:"methods"`
	Paths   *[]string `json:"paths"`
}

type callerFile struct {
	Addresses []string `json:"addresses"`
	Tailscale *struct {
		Tags []string `json:"tags"`
	} `json:"tailscale"`
	Profile string `json:"profile"`
}

// Parse validates a config document. path is where it came from, for
// messages.
func Parse(data []byte, path string) (*Config, error) {
	if filepath.Ext(path) == ".toml" {
		return nil, fmt.Errorf("%s: the config file is written in CUE now, not TOML: see %s#upgrading-from-toml", path, app.URL)
	}
	doc, err := evaluate(data, path)
	if err != nil {
		return nil, err
	}

	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	decode := func(v cue.Value, out any) {
		if err := v.Decode(out); err != nil {
			fail("%v", err)
		}
	}

	var f settingsFile
	decode(doc, &f)
	cfg := &Config{File: path, Source: data, Listen: strings.TrimSpace(f.Listen), SocketMode: DefaultSocketMode}
	if f.SocketMode != "" {
		mode, err := parseMode(f.SocketMode)
		switch {
		case err != nil:
			fail("%v", err)
		case mode&0o007 != 0:
			fail("socket_mode %04o must not grant access to other users; use 0660 to share the socket with your group", mode)
		}
		cfg.SocketMode = mode
	}
	if f.LogLevel != "" {
		if err := cfg.LogLevel.UnmarshalText([]byte(f.LogLevel)); err != nil {
			fail("log_level %q: use debug, info, warn or error", f.LogLevel)
		}
	}
	for _, p := range []struct {
		key string
		in  string
		out *string
	}{{"tls_cert", f.TLSCert, &cfg.TLSCert}, {"tls_key", f.TLSKey, &cfg.TLSKey}, {"client_ca", f.ClientCA, &cfg.ClientCA}} {
		if p.in == "" {
			continue
		}
		v, err := absPath(p.in)
		if err != nil {
			fail("%s: %v", p.key, err)
		}
		*p.out = v
	}
	for _, dir := range f.Path {
		v, err := absPath(dir)
		if err != nil {
			fail("path: %v", err)
			continue
		}
		cfg.Path = append(cfg.Path, v)
	}

	for _, e := range entries(doc, "providers") {
		var pf providerFile
		decode(e.value, &pf)
		p, perrs := parseProvider(e.name, pf)
		for _, err := range perrs {
			fail("providers.%s: %v", e.name, err)
		}
		cfg.Providers = append(cfg.Providers, p)
	}
	if len(cfg.Providers) == 0 {
		fail("no providers: add at least one under providers")
	}

	parseAccess(cfg, doc, f.DefaultProfile, decode, fail)

	if len(errs) > 0 {
		return nil, invalid(path, errs)
	}
	return cfg, nil
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func validName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("name %q: use letters, digits, '.', '_' and '-'", name)
	}
	return nil
}

// methods are the request methods a limit can name.
var methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// parseAccess reads the profiles and callers, and checks that within what
// any one caller may use a placeholder means one provider.
func parseAccess(cfg *Config, doc cue.Value, defaultProfile string, decode func(cue.Value, any), fail func(string, ...any)) {
	for _, e := range entries(doc, "profiles") {
		if err := validName(e.name); err != nil {
			fail("profiles: %v", err)
		}
		profile := access.Profile{Name: e.name}
		var granted []*Provider
		for _, g := range entries(e.value, "") {
			where := fmt.Sprintf("profiles.%s.%s", e.name, g.name)
			p, ok := cfg.Provider(g.name)
			if !ok {
				fail("%s: there is no provider %q", where, g.name)
				continue
			}
			granted = append(granted, p)
			profile.Grants = append(profile.Grants, parseGrant(where, g, decode, fail))
		}
		checkConflicts(fmt.Sprintf("profiles.%s", e.name), granted, fail)
		cfg.Access.Profiles = append(cfg.Access.Profiles, profile)
	}

	callers := entries(doc, "callers")
	if len(cfg.Access.Profiles) == 0 {
		// Every caller may use every provider.
		all := make([]*Provider, len(cfg.Providers))
		for i := range cfg.Providers {
			all[i] = &cfg.Providers[i]
		}
		checkConflicts("without profiles every caller can use every provider", all, fail)
		if len(callers) > 0 || defaultProfile != "" {
			fail("callers and default_profile need profiles to refer to; add one under profiles")
		}
		return
	}

	if defaultProfile != "" && cfg.Access.Profile(defaultProfile) == nil {
		fail("default_profile: there is no profile %q", defaultProfile)
	}
	cfg.Access.Default = defaultProfile
	for _, e := range callers {
		where := "callers." + e.name
		if err := validName(e.name); err != nil {
			fail("callers: %v", err)
		}
		var cf callerFile
		decode(e.value, &cf)
		c := access.Caller{Name: e.name, Profile: cf.Profile}
		if cfg.Access.Profile(cf.Profile) == nil {
			fail("%s: there is no profile %q", where, cf.Profile)
		}
		if cf.Tailscale != nil {
			if len(cf.Tailscale.Tags) == 0 {
				fail("%s: tailscale.tags must not be empty", where)
			}
			for _, tag := range cf.Tailscale.Tags {
				if err := access.ValidateTag(tag); err != nil {
					fail("%s: tailscale.tags: %v", where, err)
				}
				for _, other := range cfg.Access.Callers {
					if slices.Contains(other.Tags, tag) {
						fail("%s: %s also belongs to caller %q; a tag belongs to one caller", where, tag, other.Name)
					}
				}
			}
			c.Tags = cf.Tailscale.Tags
		} else if len(cf.Addresses) == 0 {
			fail("%s: addresses must not be empty", where)
		}
		for _, s := range cf.Addresses {
			addr, err := access.ParseAddress(s)
			if err != nil {
				fail("%s: addresses: %v", where, err)
				continue
			}
			for _, other := range cfg.Access.Callers {
				for _, o := range other.Addresses {
					if o.Overlaps(addr) {
						fail("%s: address %s is also covered by caller %q (%s); an address belongs to one caller", where, s, other.Name, o)
					}
				}
			}
			c.Addresses = append(c.Addresses, addr)
		}
		cfg.Access.Callers = append(cfg.Access.Callers, c)
	}
}

func parseGrant(where string, g entry, decode func(cue.Value, any), fail func(string, ...any)) access.Grant {
	grant := access.Grant{Provider: g.name}
	var gf struct {
		Only *[]limitFile `json:"only"`
	}
	decode(g.value, &gf)
	if gf.Only == nil {
		return grant
	}
	if len(*gf.Only) == 0 {
		fail("%s: only is empty; leave the provider out of the profile to deny it, or drop only to allow every request", where)
	}
	for i, lf := range *gf.Only {
		at := fmt.Sprintf("%s.only[%d]", where, i)
		var l access.Limit
		if lf.Methods == nil && lf.Paths == nil {
			fail("%s: set methods or paths; without either it allows every request", at)
		}
		if lf.Methods != nil {
			if len(*lf.Methods) == 0 {
				fail("%s: methods must not be empty", at)
			}
			for _, m := range *lf.Methods {
				if !slices.Contains(methods, m) {
					fail("%s: unknown method %q: use %s", at, m, strings.Join(methods, ", "))
				}
			}
			l.Methods = *lf.Methods
		}
		if lf.Paths != nil {
			if len(*lf.Paths) == 0 {
				fail("%s: paths must not be empty", at)
			}
			for _, p := range *lf.Paths {
				if err := access.ValidatePath(p); err != nil {
					fail("%s: %v", at, err)
				}
			}
			l.Paths = *lf.Paths
		}
		grant.Only = append(grant.Only, l)
	}
	return grant
}

// checkConflicts reports providers that one caller could not tell apart: on
// the same host with the same placeholder, or with the same stub.
func checkConflicts(where string, providers []*Provider, fail func(string, ...any)) {
	for i, a := range providers {
		for _, b := range providers[i+1:] {
			if a.Placeholder == b.Placeholder {
				if ha, hb, ok := overlap(a.Hosts, b.Hosts); ok {
					fail("%s: providers %q and %q share a placeholder and both claim hosts matching %s and %s; give them different placeholders, or put them in different profiles", where, a.Name, b.Name, ha, hb)
				}
			}
			for _, sa := range a.Stubs {
				for _, sb := range b.Stubs {
					if hostmatch.Overlaps(sa.Host, sb.Host) && sa.Path == sb.Path {
						fail("%s: providers %q and %q both stub %s%s; only one can answer, so put them in different profiles", where, a.Name, b.Name, sb.Host, sb.Path)
					}
				}
			}
		}
	}
}

func overlap(as, bs []hostmatch.Pattern) (a, b hostmatch.Pattern, ok bool) {
	for _, a := range as {
		for _, b := range bs {
			if hostmatch.Overlaps(a, b) {
				return a, b, true
			}
		}
	}
	return a, b, false
}

func parseProvider(name string, pf providerFile) (Provider, []error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	duration := func(key, s string, def time.Duration) time.Duration {
		if s == "" {
			return def
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			fail("%s: %q is not a duration such as \"2m\" or \"90s\"", key, s)
			return def
		}
		return d
	}

	p := Provider{
		Name:                    name,
		Placeholder:             pf.Placeholder,
		RefreshInterval:         duration("refresh_interval", pf.RefreshInterval, DefaultRefreshInterval),
		MaxTokenAge:             duration("max_token_age", pf.MaxTokenAge, DefaultMaxTokenAge),
		AllowForeignCredentials: pf.AllowForeignCredentials,
	}
	if err := validName(name); err != nil {
		fail("%v", err)
	}
	p.Source = parseSource(pf.Source, duration, fail)

	if err := rewrite.ValidatePlaceholder(pf.Placeholder); err != nil {
		fail("%v", err)
	}

	if len(pf.Hosts) == 0 {
		fail("hosts must not be empty: list the hosts the real token may be sent to")
	}
	seen := map[string]bool{}
	for _, h := range pf.Hosts {
		pat, err := hostmatch.Parse(h)
		if err != nil {
			fail("hosts: %v", err)
			continue
		}
		if !seen[pat.String()] {
			seen[pat.String()] = true
			p.Hosts = append(p.Hosts, pat)
		}
	}

	p.Headers = pf.Headers
	if len(p.Headers) == 0 {
		p.Headers = []string{rewrite.Authorization}
	}
	authorization := false
	for _, h := range p.Headers {
		if err := rewrite.ValidateHeader(h); err != nil {
			fail("headers: %v", err)
		}
		authorization = authorization || strings.EqualFold(h, rewrite.Authorization)
	}
	switch {
	case !authorization && len(pf.Schemes) > 0:
		fail("schemes apply to the Authorization header, which headers does not list")
	case authorization && len(pf.Schemes) == 0:
		p.Schemes = append(p.Schemes, DefaultSchemes...)
	}
	for _, s := range pf.Schemes {
		sc, err := rewrite.ParseScheme(s)
		if err != nil {
			fail("schemes: %v", err)
			continue
		}
		p.Schemes = append(p.Schemes, sc)
	}

	if p.RefreshInterval < time.Second {
		fail("refresh_interval %s is too short; use at least 1s", p.RefreshInterval)
	}
	if p.MaxTokenAge <= p.RefreshInterval {
		fail("max_token_age (%s) must be longer than refresh_interval (%s)", p.MaxTokenAge, p.RefreshInterval)
	}

	for i, sf := range pf.Stubs {
		host, err := hostmatch.Parse(sf.Host)
		if err != nil {
			fail("stubs[%d]: %v", i, err)
			continue
		}
		if err := hostmatch.ValidatePath(sf.Path); err != nil {
			fail("stubs[%d]: %v", i, err)
			continue
		}
		p.Stubs = append(p.Stubs, Stub{Host: host, Path: sf.Path})
	}
	return p, errs
}

func parseSource(sf sourceFile, duration func(string, string, time.Duration) time.Duration, fail func(string, ...any)) Source {
	src := Source{Env: sf.Env, JSON: sf.JSON}
	kinds := 0
	for _, set := range []bool{len(sf.Command) > 0, sf.File != "", sf.Env != ""} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		fail("source: set one of command (a program and arguments that print the token, such as [\"gh\", \"auth\", \"token\"]), file and env")
		return src
	}
	if sf.JSON != nil {
		for _, path := range []string{sf.JSON.Token, sf.JSON.Expiry} {
			if path != "" && slices.Contains(strings.Split(path, "."), "") {
				fail("source.json: %q is not a path such as \"credential.access_token\"", path)
			}
		}
		if sf.JSON.Token == "" {
			fail("source.json: token must not be empty")
		}
	}
	if len(sf.Command) == 0 {
		if sf.UnsetEnv != nil || sf.SetEnv != nil || sf.Timeout != "" {
			fail("source: unset_env, set_env and timeout apply only to command")
		}
		if sf.File != "" {
			abs, err := absPath(sf.File)
			if err != nil {
				fail("source.file: %v", err)
			}
			src.File = abs
			return src
		}
		if err := validEnvName(sf.Env); err != nil {
			fail("source.env: %v", err)
		}
		if sf.JSON != nil {
			fail("source: json applies only to command and file")
		}
		return src
	}

	src.UnsetEnv, src.SetEnv = sf.UnsetEnv, sf.SetEnv
	src.Timeout = duration("source.timeout", sf.Timeout, DefaultCommandTimeout)
	if strings.TrimSpace(sf.Command[0]) == "" {
		fail("source: command[0] must name a program")
	} else {
		src.Command = append([]string(nil), sf.Command...)
		if exe := src.Command[0]; strings.ContainsRune(exe, '/') {
			abs, err := absPath(exe)
			if err != nil {
				fail("source.command[0]: %v; give a bare name to look it up in PATH", err)
			}
			src.Command[0] = abs
		}
	}
	for _, name := range sf.UnsetEnv {
		if err := validEnvName(name); err != nil {
			fail("source.unset_env: %v", err)
		}
	}
	for name, value := range sf.SetEnv {
		switch err := validEnvName(name); {
		case err != nil:
			fail("source.set_env: %v", err)
		case name == "PATH":
			fail("source.set_env: set PATH with the top-level path setting instead")
		case slices.Contains(sf.UnsetEnv, name):
			fail("source.set_env: %s is also in unset_env", name)
		case strings.ContainsRune(value, 0):
			fail("source.set_env: %s contains a NUL byte", name)
		}
	}
	if src.Timeout <= 0 {
		fail("source.timeout must be positive")
	}
	return src
}

func validEnvName(name string) error {
	if name == "" || strings.ContainsAny(name, "=\x00") {
		return fmt.Errorf("%q is not an environment variable name", name)
	}
	return nil
}

// absPath expands a leading "~/" and requires the result to be absolute.
func absPath(p string) (string, error) {
	p, err := expandHome(p)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q must be an absolute path (or start with ~/)", p)
	}
	return filepath.Clean(p), nil
}

func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func joinIndented(errs []error) error {
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "\n  "))
}

func parseMode(s string) (fs.FileMode, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "0o"), 8, 32)
	if err != nil {
		return 0, fmt.Errorf("socket_mode %q is not an octal file mode such as \"0600\"", s)
	}
	if n > 0o777 {
		return 0, fmt.Errorf("socket_mode %s is not a permission mode", s)
	}
	return fs.FileMode(n), nil
}
