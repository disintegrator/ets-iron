package token

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandFetch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts as fake CLIs")
	}
	dir := t.TempDir()
	ctx := context.Background()

	t.Run("returns trimmed output and passes the arguments", func(t *testing.T) {
		gh := script(t, dir, "ok", `[ "$1 $2 $3 $4" = "auth token --hostname ghe.example.com" ] || exit 9; echo "  gho_fromgh  "`)
		tok, err := fetchToken(ctx, Command{Argv: []string{gh, "auth", "token", "--hostname", "ghe.example.com"}})
		if err != nil || tok != "gho_fromgh" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("hides unset_env from the command", func(t *testing.T) {
		t.Setenv("GH_TOKEN", "ghp_fromenv")
		t.Setenv("CLOUDSDK_AUTH_ACCESS_TOKEN", "ya29.fromenv")
		t.Setenv("KEEP_ME", "kept")
		cmd := script(t, dir, "env", `echo "stored${GH_TOKEN}${CLOUDSDK_AUTH_ACCESS_TOKEN}${KEEP_ME}"`)
		tok, err := fetchToken(ctx, Command{Argv: []string{cmd}, UnsetEnv: []string{"GH_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN"}})
		if err != nil || tok != "storedkept" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("sets env for the command", func(t *testing.T) {
		t.Setenv("CLOUDSDK_CONFIG", "/from/the/service")
		cmd := script(t, dir, "setenv", `echo "cfg=${CLOUDSDK_CONFIG}"`)
		tok, err := fetchToken(ctx, Command{Argv: []string{cmd}, Env: map[string]string{"CLOUDSDK_CONFIG": "/from/config"}})
		if err != nil || tok != "cfg=/from/config" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("a warning on stderr does not matter when it succeeds", func(t *testing.T) {
		// What gcloud does with --impersonate-service-account.
		cmd := script(t, dir, "warn", `echo "WARNING: This command is using service account impersonation. All API calls will be executed as [sa@p.iam.gserviceaccount.com]." >&2; echo ya29.impersonated`)
		tok, err := fetchToken(ctx, Command{Argv: []string{cmd, "auth", "print-access-token", "--impersonate-service-account=sa@p.iam.gserviceaccount.com"}})
		if err != nil || tok != "ya29.impersonated" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("failure reports stderr with tokens redacted", func(t *testing.T) {
		cmd := script(t, dir, "fail", `echo "opaque-stdout-token"; echo "no oauth token found, saw gho_secretvalue and opaque-stdout-token" >&2; exit 1`)
		_, err := Command{Argv: []string{cmd}}.Fetch(ctx)
		if err == nil {
			t.Fatal("expected an error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "no oauth token found") || !strings.Contains(msg, "exit status 1") {
			t.Errorf("error = %v", err)
		}
		if strings.Contains(msg, "gho_secretvalue") || strings.Contains(msg, "opaque-stdout-token") {
			t.Errorf("error leaks a token: %v", err)
		}
	})

	t.Run("failure without stderr reports the exit status", func(t *testing.T) {
		_, err := Command{Argv: []string{script(t, dir, "silent", `exit 3`)}}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "exit status 3") {
			t.Fatalf("error = %v", err)
		}
	})

	for name, body := range map[string]string{
		"empty output":   `true`,
		"several lines":  `echo opaque-secret-line-one; echo opaque-secret-line-two`,
		"inner spaces":   `echo "opaque secret value"`,
		"huge output":    `head -c 100000 /dev/zero | tr '\0' a`,
		"non-printables": `printf 'opaque\001secret\n'`,
	} {
		t.Run(name+" is an error that does not repeat the output", func(t *testing.T) {
			_, err := Command{Argv: []string{script(t, dir, strings.ReplaceAll(name, " ", "-"), body)}}.Fetch(ctx)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), "opaque") || strings.Contains(err.Error(), "aaaa") {
				t.Errorf("error repeats stdout: %v", err)
			}
		})
	}

	t.Run("a timeout kills the command and its children", func(t *testing.T) {
		// A wrapper that leaves a child holding stdout, as gcloud's does.
		cmd := script(t, dir, "hang", `sleep 30 & wait`)
		start := time.Now()
		_, err := Command{Argv: []string{cmd}, Timeout: 100 * time.Millisecond}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "timed out after 100ms") {
			t.Fatalf("error = %v", err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("took %s to give up", took)
		}
	})
}

func TestCommandLookup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts as fake CLIs")
	}
	configDir, pathDir, otherDir := t.TempDir(), t.TempDir(), t.TempDir()
	script(t, configDir, "fakecli", `echo from-config-path`)
	script(t, pathDir, "fakecli", `echo from-PATH`)
	script(t, pathDir, "onlyinpath", `echo "$PATH"`)
	ctx := context.Background()

	t.Run("bare names are looked up in path before PATH", func(t *testing.T) {
		t.Setenv("PATH", pathDir)
		tok, err := fetchToken(ctx, Command{Argv: []string{"fakecli"}, Path: []string{configDir}})
		if err != nil || tok != "from-config-path" {
			t.Fatalf("got %q, %v", tok, err)
		}
		tok, err = fetchToken(ctx, Command{Argv: []string{"fakecli"}})
		if err != nil || tok != "from-PATH" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("path is prepended to the command's PATH", func(t *testing.T) {
		t.Setenv("PATH", pathDir)
		tok, err := fetchToken(ctx, Command{Argv: []string{"onlyinpath"}, Path: []string{otherDir}})
		if want := otherDir + string(os.PathListSeparator) + pathDir; err != nil || tok != want {
			t.Fatalf("got %q, %v; want %q", tok, err, want)
		}
	})

	t.Run("lookup happens at every run", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("PATH", dir)
		cmd := Command{Argv: []string{"latecli"}, NotFoundHint: "add it to path in config.toml"}
		_, err := cmd.Fetch(ctx)
		var nf *NotFoundError
		if !errors.As(err, &nf) || !strings.Contains(err.Error(), `command "latecli" not found in `+dir) || !strings.Contains(err.Error(), "add it to path in config.toml") {
			t.Fatalf("error = %v", err)
		}
		if cmd.Resolve(os.Environ()) == nil {
			t.Error("Resolve found a missing command")
		}
		// A long PATH is summarised, so the hint is not lost.
		long := make([]string, 60)
		for i := range long {
			long[i] = "/some/long/directory/name"
		}
		_, err = Command{Argv: []string{"latecli"}, Path: long, NotFoundHint: "the hint"}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "any of the 61 directories") || !strings.HasSuffix(err.Error(), "the hint") {
			t.Errorf("error with a long PATH = %v", err)
		}
		script(t, dir, "latecli", `echo installed-later`)
		if tok, err := fetchToken(ctx, cmd); err != nil || tok != "installed-later" {
			t.Fatalf("after installing: got %q, %v", tok, err)
		}
		if err := cmd.Resolve(os.Environ()); err != nil {
			t.Errorf("Resolve: %v", err)
		}
	})

	t.Run("relative PATH entries are skipped", func(t *testing.T) {
		t.Chdir(pathDir)
		t.Setenv("PATH", ".")
		_, err := Command{Argv: []string{"fakecli"}}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "PATH is empty") {
			t.Fatalf("error = %v; a command in the working directory must not be run", err)
		}
	})

	t.Run("absolute paths are used as given", func(t *testing.T) {
		t.Setenv("PATH", "")
		tok, err := fetchToken(ctx, Command{Argv: []string{filepath.Join(configDir, "fakecli")}})
		if err != nil || tok != "from-config-path" {
			t.Fatalf("got %q, %v", tok, err)
		}
		_, err = Command{Argv: []string{filepath.Join(configDir, "missing")}}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("error = %v", err)
		}
		notExec := filepath.Join(configDir, "notexec")
		if err := os.WriteFile(notExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = Command{Argv: []string{notExec}}.Fetch(ctx)
		if err == nil || !strings.Contains(err.Error(), "not executable") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestCommandDisplay(t *testing.T) {
	got := Command{Argv: []string{"gcloud", "auth", "print-access-token", "--impersonate-service-account=a@b", "it's here"}}.Display()
	want := `gcloud auth print-access-token --impersonate-service-account=a@b 'it'\''s here'`
	if got != want {
		t.Errorf("Display() = %s, want %s", got, want)
	}
}

func TestEnviron(t *testing.T) {
	c := Command{UnsetEnv: []string{"GH_TOKEN"}, Env: map[string]string{"B": "2", "A": "1"}, Path: []string{"/cfg"}}
	env, dirs := c.environ([]string{"HOME=/home/me", "GH_TOKEN=x", "PATH=/usr/bin:/bin", "A=old", "GH_TOKEN_OTHER=kept"})
	want := []string{"HOME=/home/me", "GH_TOKEN_OTHER=kept", "PATH=/cfg:/usr/bin:/bin", "A=1", "B=2"}
	if strings.Join(env, " ") != strings.Join(want, " ") {
		t.Errorf("env = %v, want %v", env, want)
	}
	if strings.Join(dirs, ":") != "/cfg:/usr/bin:/bin" {
		t.Errorf("dirs = %v", dirs)
	}
}

func fetchToken(ctx context.Context, c Command) (string, error) {
	f, err := c.Fetch(ctx)
	return f.Token, err
}
