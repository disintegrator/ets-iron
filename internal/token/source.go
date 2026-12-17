// Package token keeps a fresh GitHub token in memory by periodically asking
// the GitHub CLI for it. Nothing is ever written to disk.
package token

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// Fetcher obtains the current token from wherever it lives.
type Fetcher func(ctx context.Context) (string, error)

// minRefreshGap limits how often an out-of-schedule refresh may run.
const minRefreshGap = 15 * time.Second

// Source caches the most recently fetched token and refreshes it in the
// background, so lookups on the request path never block.
type Source struct {
	fetch    Fetcher
	interval time.Duration
	maxAge   time.Duration
	minGap   time.Duration
	log      *slog.Logger
	now      func() time.Time

	cur  atomic.Pointer[entry]
	kick chan struct{}
}

type entry struct {
	token     string
	fetchedAt time.Time
}

// NewSource builds a Source. Call Refresh once before serving, then Run.
// A token that has not been confirmed by a successful fetch for maxAge is
// no longer handed out.
func NewSource(fetch Fetcher, interval, maxAge time.Duration, log *slog.Logger) *Source {
	return &Source{
		fetch:    fetch,
		interval: interval,
		maxAge:   maxAge,
		minGap:   minRefreshGap,
		log:      log,
		now:      time.Now,
		kick:     make(chan struct{}, 1),
	}
}

// Token returns the cached token, or an error when there is none or it has
// gone too long without being confirmed.
func (s *Source) Token() (string, error) {
	e := s.cur.Load()
	if e == nil {
		return "", errors.New("no token fetched yet")
	}
	if age := s.now().Sub(e.fetchedAt); age > s.maxAge {
		return "", fmt.Errorf("token last confirmed %s ago, older than %s", age.Round(time.Second), s.maxAge)
	}
	return e.token, nil
}

// Refresh fetches the token once and stores it on success. On failure the
// previous token is kept.
func (s *Source) Refresh(ctx context.Context) error {
	tok, err := s.fetch(ctx)
	if err != nil {
		return err
	}
	prev := s.cur.Swap(&entry{token: tok, fetchedAt: s.now()})
	if prev != nil && prev.token != tok {
		s.log.Info("github token rotated")
	}
	return nil
}

// ReportRejected tells the source that GitHub refused token. If that is
// still the cached token, a refresh is scheduled without waiting for the
// next tick.
func (s *Source) ReportRejected(token string) {
	if e := s.cur.Load(); e == nil || e.token != token {
		return
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run refreshes the token every interval until ctx is done.
func (s *Source) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	last := s.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.kick:
			if s.now().Sub(last) < s.minGap {
				continue
			}
			s.log.Info("github rejected the cached token, refreshing early")
		}
		last = s.now()
		if err := s.Refresh(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("could not refresh github token, keeping the last good one", "error", Redact(err.Error()))
		}
	}
}

// credentialEnv are variables that make gh return a fixed token instead of
// the stored, refreshable login. They are hidden from the gh child process.
var credentialEnv = []string{
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
}

// GHFetcher returns a Fetcher that runs `gh auth token --hostname host`.
func GHFetcher(ghPath, host string) Fetcher {
	return func(ctx context.Context) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, ghPath, "auth", "token", "--hostname", host)
		cmd.Env = withoutEnv(os.Environ(), credentialEnv)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr

		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return "", fmt.Errorf("gh auth token: %s", Redact(msg))
		}
		tok := strings.TrimSpace(stdout.String())
		if tok == "" {
			return "", errors.New("gh auth token: empty output")
		}
		if strings.ContainsAny(tok, " \t\r\n") {
			return "", errors.New("gh auth token: unexpected output")
		}
		return tok, nil
	}
}

func withoutEnv(env, names []string) []string {
	out := make([]string, 0, len(env))
next:
	for _, kv := range env {
		for _, n := range names {
			if strings.HasPrefix(kv, n+"=") {
				continue next
			}
		}
		out = append(out, kv)
	}
	return out
}

var tokenPattern = regexp.MustCompile(`\b(gh[a-z]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)`)

// Redact masks anything that looks like a GitHub token.
func Redact(s string) string {
	return tokenPattern.ReplaceAllString(s, "[redacted]")
}
