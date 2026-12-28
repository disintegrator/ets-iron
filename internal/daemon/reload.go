package daemon

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"time"

	"github.com/disintegrator/ets-iron/internal/config"
)

// Apply switches the running service to cfg. Providers whose source did not
// change keep their token; the others start fetching. On an error nothing
// changes.
func (d *Daemon) Apply(cfg *config.Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	policy, sources, err := d.build(cfg)
	if err != nil {
		return err
	}
	for name, src := range sources {
		if d.sources[name] != src {
			d.start(src)
		}
	}
	d.watchTailnet(cfg)
	d.server.SetPolicy(policy)
	for name, src := range d.sources {
		if sources[name] != src && src.stop != nil {
			src.stop()
		}
	}

	if old := d.cfg; old.Listen != cfg.Listen || old.SocketMode != cfg.SocketMode ||
		old.TLSCert != cfg.TLSCert || old.TLSKey != cfg.TLSKey || old.ClientCA != cfg.ClientCA {
		d.log.Warn("listen, socket_mode and the TLS settings take effect when the service is restarted")
	}
	d.sources = sources
	d.cfg = cfg
	return nil
}

// sourceKey is what a provider's token source is made from. While it stays
// the same the source, and the token it holds, can be kept.
type sourceKey struct {
	source      config.Source
	path        []string
	placeholder string
	interval    time.Duration
	maxAge      time.Duration
}

func keyOf(cfg *config.Config, p config.Provider) sourceKey {
	return sourceKey{p.Source, cfg.Path, p.Placeholder, p.RefreshInterval, p.MaxTokenAge}
}

func (k sourceKey) equal(o sourceKey) bool { return reflect.DeepEqual(k, o) }

// Watch applies the config file again whenever its content changes, until ctx
// is done. A value on now makes it look at once. A file that is missing or not
// valid is reported, and the service goes on with the config it has. applied
// is called with each config that took effect.
//
// The content is compared, rather than waiting for file system events, so
// that it works the same for files replaced by editors, symlinks into a
// dotfiles checkout and network mounts.
func (d *Daemon) Watch(ctx context.Context, every time.Duration, now <-chan os.Signal, applied func(*config.Config)) {
	d.mu.Lock()
	path, last := d.cfg.File, d.cfg.Source
	d.mu.Unlock()
	lastErr := ""
	fail := func(err error) {
		if msg := err.Error(); msg != lastErr {
			lastErr = msg
			d.server.SetReloadError(msg)
			d.log.Error("the config file was not reloaded; the service goes on with the previous config", "error", msg)
		}
	}

	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-now:
		}
		data, err := os.ReadFile(path)
		if err != nil {
			last = nil // so that it is looked at again once it is back
			fail(err)
			continue
		}
		if last != nil && bytes.Equal(data, last) {
			continue
		}
		last = data
		cfg, err := config.Parse(data, path)
		if err == nil {
			err = d.Apply(cfg)
		}
		if err != nil {
			fail(err)
			continue
		}
		lastErr = ""
		d.server.SetReloadError("")
		d.log.Info("config reloaded", "config", path)
		applied(cfg)
	}
}
