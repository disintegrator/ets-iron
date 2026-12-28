package token

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/disintegrator/ets-iron/internal/redact"
)

// maxOutput caps what is kept of a command's stdout and stderr.
const maxOutput = 64 << 10

// Command runs a provider's command and reads the token from its stdout.
//
// The command runs with this process's environment, minus UnsetEnv, plus Env,
// with Path prepended to PATH. Its first argument, when it has no slash, is
// looked up in Path and then PATH at every run, so a CLI installed or moved
// after the service started is found without a restart.
//
// Only stdout is read for the token, so warnings on stderr (gcloud prints one
// with --impersonate-service-account) do not matter. Stdout is never logged
// or put in an error; stderr appears in errors only after redaction.
type Command struct {
	Argv     []string
	UnsetEnv []string
	Env      map[string]string
	Path     []string
	Timeout  time.Duration
	// JSON says where the token is when the command prints JSON; nil means
	// it prints the token alone.
	JSON *JSONFields
	// NotFoundHint is appended to the error when Argv[0] cannot be found.
	NotFoundHint string
}

// Fetch implements Fetcher.
func (c Command) Fetch(ctx context.Context) (Fetched, error) {
	name := c.Display()
	exe, env, err := c.resolve(os.Environ())
	if err != nil {
		return Fetched{}, err
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, exe, c.Argv[1:]...)
	cmd.Env = env
	stdout, stderr := &capped{}, &capped{}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// A wrapper script (gcloud is one) can leave a child holding the pipes
	// after it is killed; stop waiting for them after a while.
	cmd.WaitDelay = 5 * time.Second
	killProcessGroup(cmd)

	if err := cmd.Run(); err != nil {
		out := strings.TrimSpace(stdout.String())
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Fetched{}, fmt.Errorf("%s: timed out after %s", name, timeout)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		} else {
			msg = fmt.Sprintf("%s (%s)", msg, err)
		}
		return Fetched{}, fmt.Errorf("%s: %s", name, redact.Truncate(redact.Text(msg, out), 1024))
	}
	out, err := parseOutput(stdout.String(), stdout.overflow, c.JSON)
	if err != nil {
		return Fetched{}, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// Resolve reports whether the command's executable can be found when this
// process has the environment env.
func (c Command) Resolve(env []string) error {
	_, _, err := c.resolve(env)
	return err
}

func (c Command) resolve(base []string) (exe string, env []string, err error) {
	if len(c.Argv) == 0 || c.Argv[0] == "" {
		return "", nil, errors.New("empty command")
	}
	env, dirs := c.environ(base)
	exe, err = lookPath(c.Argv[0], dirs)
	if err != nil && c.NotFoundHint != "" {
		err = fmt.Errorf("%w; %s", err, c.NotFoundHint)
	}
	return exe, env, err
}

// Display returns the command line for messages, quoted for a shell.
func (c Command) Display() string {
	parts := make([]string, len(c.Argv))
	for i, a := range c.Argv {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`;&|<>*?[]{}()#~") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts[i] = a
	}
	return strings.Join(parts, " ")
}

// checkToken accepts output that is a single token. The output itself never
// appears in the error.
func checkToken(out string, overflow bool) error {
	switch {
	case overflow:
		return fmt.Errorf("more than %d bytes of output; expected only a token", maxOutput)
	case out == "":
		return errors.New("no output; expected a token")
	case strings.ContainsAny(out, "\r\n"):
		return fmt.Errorf("%d lines of output; expected only a token", strings.Count(out, "\n")+1)
	}
	for i := 0; i < len(out); i++ {
		if out[i] < 0x21 || out[i] > 0x7e {
			return errors.New("spaces or non-printable characters in the output; expected only a token")
		}
	}
	return nil
}

// environ builds the child's environment and the directories its command is
// looked up in.
func (c Command) environ(base []string) (env, dirs []string) {
	drop := map[string]bool{"PATH": true}
	for _, k := range c.UnsetEnv {
		drop[k] = true
	}
	for k := range c.Env {
		drop[k] = true
	}
	var path string
	for _, kv := range base {
		k, v, _ := strings.Cut(kv, "=")
		if k == "PATH" {
			path = v
		}
		if !drop[k] {
			env = append(env, kv)
		}
	}
	dirs = append(append([]string(nil), c.Path...), filepath.SplitList(path)...)
	env = append(env, "PATH="+strings.Join(dirs, string(os.PathListSeparator)))
	keys := make([]string, 0, len(c.Env))
	for k := range c.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+c.Env[k])
	}
	return env, dirs
}

// NotFoundError is returned when a command name is not in any directory
// searched.
type NotFoundError struct {
	Name string
	Dirs []string
}

func (e *NotFoundError) Error() string {
	list := strings.Join(e.Dirs, string(os.PathListSeparator))
	switch {
	case len(e.Dirs) == 0:
		return fmt.Sprintf("command %q not found: PATH is empty", e.Name)
	case len(list) <= 200:
		return fmt.Sprintf("command %q not found in %s", e.Name, list)
	default:
		return fmt.Sprintf("command %q not found in any of the %d directories of path and PATH", e.Name, len(e.Dirs))
	}
}

// lookPath finds name like a shell would, except that relative directories
// in the search path are skipped: the service's working directory is not a
// place to run commands from.
func lookPath(name string, dirs []string) (string, error) {
	if strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		if err := executable(name); err != nil {
			return "", fmt.Errorf("command %s: %w", name, err)
		}
		return name, nil
	}
	var searched []string
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		searched = append(searched, dir)
		p := filepath.Join(dir, name)
		if executable(p) == nil {
			return p, nil
		}
	}
	return "", &NotFoundError{Name: name, Dirs: searched}
}

func executable(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("does not exist")
		}
		return err
	}
	if fi.IsDir() {
		return errors.New("is a directory")
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return errors.New("is not executable")
	}
	return nil
}

// capped keeps the first maxOutput bytes written to it and notes whether
// there was more.
type capped struct {
	buf      []byte
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := maxOutput - len(c.buf); n > room {
		c.overflow = true
		p = p[:max(room, 0)]
	}
	c.buf = append(c.buf, p...)
	return n, nil // the rest is dropped, not refused, so the command is not cut off
}

func (c *capped) String() string { return string(c.buf) }
