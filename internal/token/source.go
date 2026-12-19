// Package token keeps a provider's current token in memory by periodically
// running the provider's command. Nothing is ever written to disk.
package token

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/disintegrator/ets-iron/internal/redact"
)

// Fetcher obtains the current token from wherever it lives.
type Fetcher func(ctx context.Context) (string, error)

const (
	// DefaultMinGap limits how often an out-of-schedule refresh may run.
	DefaultMinGap = 15 * time.Second
	// DefaultWaitLimit bounds how long a request waits for a fetch: the very
	// first one after a start (gcloud is slow to start), or one it set off
	// because there was no usable token.
	DefaultWaitLimit = 20 * time.Second
)

// Source caches the most recently fetched token and refreshes it in the
// background, so a request with a usable token never waits for the command.
//
// A source never gives up: a fetch that fails (the user is logged out, the
// command is missing) is retried on every tick, and sooner when a request
// needs the token, until it succeeds. The last good token is kept through
// failures for up to maxAge.
type Source struct {
	fetch     Fetcher
	interval  time.Duration
	maxAge    time.Duration
	minGap    time.Duration
	waitLimit time.Duration
	log       *slog.Logger
	now       func() time.Time

	cur         atomic.Pointer[entry]
	lastErr     atomic.Pointer[string]
	lastAttempt atomic.Int64 // UnixNano of the start of the last fetch

	kick      chan kickReason
	firstDone chan struct{}
	firstOnce sync.Once

	doneMu sync.Mutex
	done   chan struct{} // closed, and replaced, when a fetch finishes

	refreshMu   sync.Mutex // one fetch at a time
	lastFailure string     // guarded by refreshMu; to log repeats quietly
}

type entry struct {
	token     string
	fetchedAt time.Time
}

type kickReason int

const (
	kickRejected kickReason = iota
	kickUnavailable
)

// NewSource builds a Source. Run starts it.
func NewSource(fetch Fetcher, interval, maxAge time.Duration, log *slog.Logger) *Source {
	return &Source{
		fetch:     fetch,
		interval:  interval,
		maxAge:    maxAge,
		minGap:    DefaultMinGap,
		waitLimit: DefaultWaitLimit,
		log:       log,
		now:       time.Now,
		kick:      make(chan kickReason, 1),
		firstDone: make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// Token returns the cached token, or an error when there is none or it has
// gone too long without being confirmed.
//
// Without a usable token it sets off a fetch rather than waiting for the next
// tick, and, when the fetch can start straight away (none ran in the last
// minGap), waits for it up to the wait limit. So a user who has just logged
// in on the host is served on their next request.
func (s *Source) Token(ctx context.Context) (string, error) {
	if tok, err := s.usable(); err == nil {
		return tok, nil
	}
	var waited error
	select {
	case <-s.firstDone:
		last := time.Unix(0, s.lastAttempt.Load())
		next := s.fetched()
		s.schedule(kickUnavailable)
		if s.now().Sub(last) >= s.minGap {
			waited = s.wait(ctx, next)
		}
	default:
		// The first fetch since the start is still running.
		waited = s.wait(ctx, s.firstDone)
	}
	if waited != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	tok, err := s.usable()
	if err != nil && waited != nil {
		err = fmt.Errorf("%w (%v)", err, waited)
	}
	return tok, err
}

func (s *Source) usable() (string, error) {
	e := s.cur.Load()
	if e == nil {
		return "", s.unavailable("no token fetched yet")
	}
	if age := s.now().Sub(e.fetchedAt); age > s.maxAge {
		return "", s.unavailable(fmt.Sprintf("token last confirmed %s ago, longer than max_token_age (%s)", age.Round(time.Second), s.maxAge))
	}
	return e.token, nil
}

// fetched returns a channel closed when the next fetch to finish does.
func (s *Source) fetched() <-chan struct{} {
	s.doneMu.Lock()
	defer s.doneMu.Unlock()
	return s.done
}

func (s *Source) wait(ctx context.Context, ch <-chan struct{}) error {
	t := time.NewTimer(s.waitLimit)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return fmt.Errorf("still fetching the token after %s", s.waitLimit)
	}
}

func (s *Source) unavailable(what string) error {
	if last := s.lastErr.Load(); last != nil {
		return fmt.Errorf("%s; last fetch failed: %s", what, *last)
	}
	return errors.New(what)
}

// Cached returns the cached token whatever its age, without waiting.
func (s *Source) Cached() (string, bool) {
	if e := s.cur.Load(); e != nil {
		return e.token, true
	}
	return "", false
}

// LastError returns the redacted error of the last fetch, or "" when it
// succeeded.
func (s *Source) LastError() string {
	if p := s.lastErr.Load(); p != nil {
		return *p
	}
	return ""
}

// ReportRejected tells the source that upstream refused token. If that is
// still the cached token, a refresh is scheduled without waiting for the
// next tick.
func (s *Source) ReportRejected(token string) {
	if e := s.cur.Load(); e == nil || e.token != token {
		return
	}
	s.schedule(kickRejected)
}

func (s *Source) schedule(why kickReason) {
	select {
	case s.kick <- why:
	default: // one is already pending
	}
}

// Refresh fetches the token once and stores it on success. On failure the
// previous token is kept, and the error, with any known secret removed, is
// remembered for Token's error message.
func (s *Source) Refresh(ctx context.Context) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	defer s.finished()

	s.lastAttempt.Store(s.now().UnixNano())
	tok, err := s.fetch(ctx)
	prev := s.cur.Load()
	if err != nil {
		known := []string{tok}
		if prev != nil {
			known = append(known, prev.token)
		}
		msg := redact.Truncate(redact.Text(err.Error(), known...), 2048)
		s.lastErr.Store(&msg)
		if ctx.Err() == nil {
			s.logFailure(msg, prev)
		}
		return errors.New(msg)
	}

	s.cur.Store(&entry{token: tok, fetchedAt: s.now()})
	s.lastErr.Store(nil)
	switch {
	case s.lastFailure != "" || prev == nil:
		if prev == nil {
			s.log.Info("token fetched")
		} else {
			s.log.Info("token fetched again after failures")
		}
	case prev.token != tok:
		s.log.Info("token rotated")
	default:
		s.log.Debug("token unchanged")
	}
	s.lastFailure = ""
	return nil
}

// finished wakes the requests waiting for a fetch.
func (s *Source) finished() {
	s.firstOnce.Do(func() { close(s.firstDone) })
	s.doneMu.Lock()
	close(s.done)
	s.done = make(chan struct{})
	s.doneMu.Unlock()
}

func (s *Source) logFailure(msg string, prev *entry) {
	level := slog.LevelWarn
	if msg == s.lastFailure {
		level = slog.LevelDebug // the same failure as last time
	}
	s.lastFailure = msg
	attrs := []any{"error", msg}
	if prev != nil && s.now().Sub(prev.fetchedAt) <= s.maxAge {
		attrs = append(attrs, "using", "the last good token until max_token_age")
	} else {
		attrs = append(attrs, "using", "nothing: requests with the placeholder get 503 until a fetch succeeds")
	}
	s.log.Log(context.Background(), level, "could not fetch token", attrs...)
}

// Run fetches the token right away and then every interval, and early when
// asked to, until ctx is done.
func (s *Source) Run(ctx context.Context) {
	_ = s.Refresh(ctx)
	timer := time.NewTimer(s.interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case why := <-s.kick:
			last := time.Unix(0, s.lastAttempt.Load())
			if wait := s.minGap - s.now().Sub(last); wait > 0 {
				// Too soon after the last fetch: defer, rather than drop,
				// the early refresh, unless the regular tick comes first.
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				case <-timer.C:
					t.Stop()
				}
			}
			switch why {
			case kickRejected:
				s.log.Info("upstream rejected the cached token, refreshing early")
			case kickUnavailable:
				s.log.Debug("a request needs the token and none is usable, retrying now")
			}
		}
		_ = s.Refresh(ctx)
		timer.Reset(s.interval)
	}
}
