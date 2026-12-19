// Package config loads and validates the TOML config file that declares the
// providers.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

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
}

// Provider is one CLI that hands out tokens.
type Provider struct {
	Name        string
	Command     []string
	UnsetEnv    []string
	Env         map[string]string
	Placeholder string
	Hosts       []hostmatch.Pattern
	Schemes     []rewrite.Scheme
	// RefreshInterval is how often the command runs.
	RefreshInterval time.Duration
	// MaxTokenAge is how long a token is used without a successful fetch
	// confirming it.
	MaxTokenAge             time.Duration
	CommandTimeout          time.Duration
	AllowForeignCredentials bool
	Stubs                   []Stub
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

// DefaultPath is $XDG_CONFIG_HOME/ets-iron/config.toml, or
// ~/.config/ets-iron/config.toml when XDG_CONFIG_HOME is unset, on Linux and
// macOS alike.
func DefaultPath() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, app.Name, "config.toml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding the config file: %w", err)
	}
	return filepath.Join(home, ".config", app.Name, "config.toml"), nil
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
		return nil, fmt.Errorf("no config file at %s: create one (see %s#configuration) or pass --config", path, app.URL)
	}
	if err != nil {
		return nil, err
	}
	return Parse(data, path)
}

// file mirrors the TOML document.
type file struct {
	Listen     string         `toml:"listen"`
	SocketMode *fileMode      `toml:"socket_mode"`
	LogLevel   string         `toml:"log_level"`
	TLSCert    string         `toml:"tls_cert"`
	TLSKey     string         `toml:"tls_key"`
	ClientCA   string         `toml:"client_ca"`
	Path       []string       `toml:"path"`
	Providers  []providerFile `toml:"provider"`
}

type providerFile struct {
	Name                    string            `toml:"name"`
	Command                 []string          `toml:"command"`
	UnsetEnv                []string          `toml:"unset_env"`
	Env                     map[string]string `toml:"env"`
	Placeholder             string            `toml:"placeholder"`
	Hosts                   []string          `toml:"hosts"`
	Schemes                 []string          `toml:"schemes"`
	RefreshInterval         *duration         `toml:"refresh_interval"`
	MaxTokenAge             *duration         `toml:"max_token_age"`
	CommandTimeout          *duration         `toml:"command_timeout"`
	AllowForeignCredentials bool              `toml:"allow_foreign_credentials"`
	Stubs                   []stubFile        `toml:"stub"`
}

type stubFile struct {
	Host string `toml:"host"`
	Path string `toml:"path"`
}

// Parse validates a config document. path is where it came from, for
// messages.
func Parse(data []byte, path string) (*Config, error) {
	var f file
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}

	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	cfg := &Config{File: path, Listen: strings.TrimSpace(f.Listen), SocketMode: DefaultSocketMode}
	if f.SocketMode != nil {
		cfg.SocketMode = f.SocketMode.mode
		if cfg.SocketMode&0o007 != 0 {
			fail("socket_mode %04o must not grant access to other users; use 0660 to share the socket with your group", cfg.SocketMode)
		}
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

	if len(f.Providers) == 0 {
		fail("no providers: add at least one [[provider]] table")
	}
	names := map[string]bool{}
	placeholders := map[string]string{}
	stubs := map[string]string{}
	for i, pf := range f.Providers {
		where := fmt.Sprintf("provider #%d", i+1)
		if pf.Name != "" {
			where = fmt.Sprintf("provider %q", pf.Name)
		}
		p, perrs := parseProvider(pf)
		for _, err := range perrs {
			fail("%s: %v", where, err)
		}
		if p.Name != "" {
			if names[p.Name] {
				fail("%s: the name is used by another provider", where)
			}
			names[p.Name] = true
		}
		if p.Placeholder != "" {
			if other, ok := placeholders[p.Placeholder]; ok {
				fail("%s: the placeholder is also used by provider %q; give each provider its own", where, other)
			}
			placeholders[p.Placeholder] = p.Name
		}
		for _, s := range p.Stubs {
			key := s.Host.String() + s.Path
			if other, ok := stubs[key]; ok {
				fail("%s: stub %s%s is also declared by provider %q", where, s.Host, s.Path, other)
			}
			stubs[key] = p.Name
		}
		cfg.Providers = append(cfg.Providers, p)
	}

	// A host may belong to one provider only: the provider is chosen by host.
	for i := range cfg.Providers {
		for j := i + 1; j < len(cfg.Providers); j++ {
			a, b := &cfg.Providers[i], &cfg.Providers[j]
			for _, ha := range a.Hosts {
				for _, hb := range b.Hosts {
					if hostmatch.Overlaps(ha, hb) {
						fail("providers %q and %q both claim hosts matching %s and %s; a host may belong to one provider only", a.Name, b.Name, ha, hb)
					}
				}
			}
		}
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("%s is not valid:\n  %w", path, joinIndented(errs))
	}
	return cfg, nil
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func parseProvider(pf providerFile) (Provider, []error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	p := Provider{
		Name:                    pf.Name,
		Placeholder:             pf.Placeholder,
		RefreshInterval:         DefaultRefreshInterval,
		MaxTokenAge:             DefaultMaxTokenAge,
		CommandTimeout:          DefaultCommandTimeout,
		AllowForeignCredentials: pf.AllowForeignCredentials,
	}

	switch {
	case pf.Name == "":
		fail("name is required")
	case !namePattern.MatchString(pf.Name):
		fail("name %q: use letters, digits, '.', '_' and '-'", pf.Name)
	}

	switch {
	case len(pf.Command) == 0 || strings.TrimSpace(pf.Command[0]) == "":
		fail("command is required: the program and arguments that print the token, such as [\"gh\", \"auth\", \"token\"]")
	default:
		p.Command = append([]string(nil), pf.Command...)
		exe := p.Command[0]
		if strings.ContainsRune(exe, '/') {
			abs, err := absPath(exe)
			if err != nil {
				fail("command[0]: %v; give a bare name to look it up in PATH", err)
			}
			p.Command[0] = abs
		}
	}

	unset := map[string]bool{}
	for _, name := range pf.UnsetEnv {
		if err := validEnvName(name); err != nil {
			fail("unset_env: %v", err)
		}
		unset[name] = true
		p.UnsetEnv = append(p.UnsetEnv, name)
	}
	if len(pf.Env) > 0 {
		p.Env = map[string]string{}
	}
	for name, value := range pf.Env {
		switch err := validEnvName(name); {
		case err != nil:
			fail("env: %v", err)
		case name == "PATH":
			fail("env: set PATH with the top-level path setting instead")
		case unset[name]:
			fail("env: %s is also in unset_env", name)
		case strings.ContainsRune(value, 0):
			fail("env: %s contains a NUL byte", name)
		}
		p.Env[name] = value
	}

	if err := rewrite.ValidatePlaceholder(pf.Placeholder); err != nil {
		fail("%v", err)
	}

	if len(pf.Hosts) == 0 {
		fail("hosts is required: the hosts the real token may be sent to")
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

	if len(pf.Schemes) == 0 {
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

	if pf.RefreshInterval != nil {
		p.RefreshInterval = pf.RefreshInterval.d
	}
	if pf.MaxTokenAge != nil {
		p.MaxTokenAge = pf.MaxTokenAge.d
	}
	if pf.CommandTimeout != nil {
		p.CommandTimeout = pf.CommandTimeout.d
	}
	if p.RefreshInterval < time.Second {
		fail("refresh_interval %s is too short; use at least 1s", p.RefreshInterval)
	}
	if p.MaxTokenAge <= p.RefreshInterval {
		fail("max_token_age (%s) must be longer than refresh_interval (%s)", p.MaxTokenAge, p.RefreshInterval)
	}
	if p.CommandTimeout <= 0 {
		fail("command_timeout must be positive")
	}

	for i, sf := range pf.Stubs {
		host, err := hostmatch.Parse(sf.Host)
		if err != nil {
			fail("stub #%d: %v", i+1, err)
			continue
		}
		if err := hostmatch.ValidatePath(sf.Path); err != nil {
			fail("stub #%d: %v", i+1, err)
			continue
		}
		p.Stubs = append(p.Stubs, Stub{Host: host, Path: sf.Path})
	}
	return p, errs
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

func joinIndented(errs []error) error {
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "\n  "))
}

// duration is a TOML string such as "2m" or "90s".
type duration struct{ d time.Duration }

func (d *duration) UnmarshalTOML(v any) error {
	s, ok := v.(string)
	if !ok {
		return fmt.Errorf("%v is not a duration: write it as a string such as \"2m\" or \"90s\"", v)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("%q is not a duration such as \"2m\" or \"90s\"", s)
	}
	d.d = parsed
	return nil
}

// fileMode is an octal file mode, as a string ("0660") or a TOML octal
// integer (0o660).
type fileMode struct{ mode fs.FileMode }

func (m *fileMode) UnmarshalTOML(v any) error {
	var n uint64
	switch x := v.(type) {
	case string:
		parsed, err := strconv.ParseUint(strings.TrimPrefix(x, "0o"), 8, 32)
		if err != nil {
			return fmt.Errorf("socket_mode %q is not an octal file mode such as \"0600\"", x)
		}
		n = parsed
	case int64:
		if x < 0 {
			return fmt.Errorf("socket_mode %d is negative", x)
		}
		n = uint64(x)
	default:
		return fmt.Errorf("socket_mode %v is not an octal file mode such as \"0600\"", v)
	}
	if n > 0o777 {
		return fmt.Errorf("socket_mode %o is not a permission mode", n)
	}
	m.mode = fs.FileMode(n)
	return nil
}
