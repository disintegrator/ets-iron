// Package listen opens the socket the transform service is served on.
package listen

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/disintegrator/ets-iron/internal/app"
)

const appDir = app.Name

// DefaultAddress is the per-user Unix socket used when the config sets no
// listen address: $XDG_RUNTIME_DIR/ets-iron/transform.sock on Linux and
// ~/Library/Application Support/ets-iron/transform.sock on macOS.
func DefaultAddress() string {
	return "unix://" + filepath.Join(defaultDir(), "transform.sock")
}

func defaultDir() string {
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Application Support", appDir)
		}
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, appDir)
	}
	uid := strconv.Itoa(os.Getuid())
	if dir := filepath.Join("/run/user", uid); isDir(dir) {
		return filepath.Join(dir, appDir)
	}
	return filepath.Join(os.TempDir(), appDir+"-"+uid)
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// Parse splits an address into a network ("unix" or "tcp") and an address.
// Accepted forms: unix:///abs/path, unix:path, /abs/path, tcp://host:port
// and host:port.
func Parse(addr string) (network, address string, err error) {
	switch {
	case addr == "":
		return "", "", errors.New("empty listen address")
	case strings.HasPrefix(addr, "unix://"):
		network, address = "unix", strings.TrimPrefix(addr, "unix://")
	case strings.HasPrefix(addr, "unix:"):
		network, address = "unix", strings.TrimPrefix(addr, "unix:")
	case strings.HasPrefix(addr, "tcp://"):
		network, address = "tcp", strings.TrimPrefix(addr, "tcp://")
	case filepath.IsAbs(addr):
		network, address = "unix", addr
	default:
		network, address = "tcp", addr
	}
	if address == "" {
		return "", "", fmt.Errorf("invalid listen address %q", addr)
	}
	if network == "tcp" {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return "", "", fmt.Errorf("invalid listen address %q: %w", addr, err)
		}
	}
	return network, address, nil
}

// DialTarget turns an address into a gRPC dial target.
func DialTarget(addr string) (string, error) {
	network, address, err := Parse(addr)
	if err != nil {
		return "", err
	}
	if network == "tcp" {
		return "passthrough:///" + address, nil
	}
	if filepath.IsAbs(address) {
		return "unix://" + address, nil
	}
	return "unix:" + address, nil
}

// IsLoopback reports whether a TCP listen address is reachable only from
// this machine.
func IsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Unix listens on a Unix socket readable only as allowed by mode. A socket
// left behind by a dead process is replaced; a live one is an error.
func Unix(path string, mode fs.FileMode) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("another process is already listening on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("removing stale socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	// Create the socket with no permissions for group/other from the start,
	// rather than narrowing them after the fact.
	restore := restrictUmask()
	lis, err := net.Listen("unix", path)
	restore()
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode.Perm()); err != nil {
		_ = lis.Close()
		return nil, err
	}
	return lis, nil
}

// ServerTLS builds a TLS config for the gRPC server. With clientCA set,
// clients must present a certificate signed by it (mTLS). It returns nil
// when no certificate is configured.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		if clientCAFile != "" {
			return nil, errors.New("client_ca requires tls_cert and tls_key")
		}
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("tls_cert and tls_key must be set together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS certificate: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if clientCAFile != "" {
		pool, err := certPool(clientCAFile)
		if err != nil {
			return nil, err
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// ClientTLS builds a TLS config for dialing the service.
func ClientTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pool, err := certPool(caFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("--tls-cert and --tls-key must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading TLS certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func certPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s contains no valid certificates", file)
	}
	return pool, nil
}
