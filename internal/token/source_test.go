package token

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeFetch struct {
	mu    sync.Mutex
	token string
	err   error
	calls int
}

func (f *fakeFetch) fetch(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.token, f.err
}

func (f *fakeFetch) set(token string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token, f.err = token, err
}

func (f *fakeFetch) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestSourceKeepsLastGoodTokenUntilMaxAge(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, time.Minute, 8*time.Hour, quiet())
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }

	if _, err := s.Token(); err == nil {
		t.Fatal("expected an error before the first fetch")
	}
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.Token(); err != nil || tok != "gho_one" {
		t.Fatalf("Token() = %q, %v", tok, err)
	}

	// A failed refresh keeps the last good token.
	f.set("", errors.New("gh is logged out"))
	now = now.Add(7 * time.Hour)
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("expected the refresh to fail")
	}
	if tok, err := s.Token(); err != nil || tok != "gho_one" {
		t.Fatalf("Token() after failed refresh = %q, %v", tok, err)
	}

	// ...but not forever.
	now = now.Add(2 * time.Hour)
	if _, err := s.Token(); err == nil {
		t.Fatal("expected a stale token to be withheld")
	}

	// A later success makes it healthy again.
	f.set("gho_two", nil)
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.Token(); err != nil || tok != "gho_two" {
		t.Fatalf("Token() after recovery = %q, %v", tok, err)
	}
}

func TestSourceRunRefreshesOnTick(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, 5*time.Millisecond, time.Hour, quiet())
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.set("gho_two", nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if tok, _ := s.Token(); tok == "gho_two" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("token was not refreshed in the background")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestSourceReportRejected(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, time.Hour, time.Hour, quiet())
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A token that is not the cached one is ignored.
	s.ReportRejected("gho_other")
	if len(s.kick) != 0 {
		t.Fatal("unrelated token scheduled a refresh")
	}

	// The cached one schedules exactly one refresh, however often reported.
	s.ReportRejected("gho_one")
	s.ReportRejected("gho_one")
	if len(s.kick) != 1 {
		t.Fatalf("kick queue = %d, want 1", len(s.kick))
	}

	// Run acts on it without waiting for the hourly tick.
	s.minGap = 0
	f.set("gho_two", nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for f.count() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("rejected token did not trigger a refresh")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}

func TestGHFetcher(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as a fake gh")
	}
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()

	t.Run("returns trimmed output and passes the hostname", func(t *testing.T) {
		gh := script("ok", `[ "$1 $2 $3 $4" = "auth token --hostname ghe.example.com" ] || exit 9; echo "  gho_fromgh  "`)
		tok, err := GHFetcher(gh, "ghe.example.com")(ctx)
		if err != nil || tok != "gho_fromgh" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("hides token env vars from gh", func(t *testing.T) {
		t.Setenv("GH_TOKEN", "ghp_fromenv")
		t.Setenv("GITHUB_TOKEN", "ghp_fromenv")
		gh := script("env", `echo "stored${GH_TOKEN}${GITHUB_TOKEN}"`)
		tok, err := GHFetcher(gh, "github.com")(ctx)
		if err != nil || tok != "stored" {
			t.Fatalf("got %q, %v", tok, err)
		}
	})

	t.Run("failure reports stderr with tokens redacted", func(t *testing.T) {
		gh := script("fail", `echo "no oauth token found, saw gho_secretvalue" >&2; exit 1`)
		_, err := GHFetcher(gh, "github.com")(ctx)
		if err == nil {
			t.Fatal("expected an error")
		}
		if !strings.Contains(err.Error(), "no oauth token found") || strings.Contains(err.Error(), "gho_secretvalue") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("empty output is an error", func(t *testing.T) {
		if _, err := GHFetcher(script("empty", `true`), "github.com")(ctx); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestRedact(t *testing.T) {
	in := "tokens gho_abc123 ghp_DEF456 ghs_x ghu_y ghr_z github_pat_11AA_bb and ghost_town"
	got := Redact(in)
	for _, leaked := range []string{"gho_abc123", "ghp_DEF456", "ghs_x", "ghu_y", "ghr_z", "github_pat_11AA_bb"} {
		if strings.Contains(got, leaked) {
			t.Errorf("%q leaked in %q", leaked, got)
		}
	}
	if !strings.Contains(got, "ghost_town") {
		t.Errorf("over-redacted: %q", got)
	}
}
