// Package tsnetprovider supplies an optional, app-owned Tailscale userspace node.
// Import and New do not start networking. Application authentication is required
// on every returned stream; a tailnet identity is not a PeerLink pairing.
package tsnetprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

var (
	ErrDisabled   = errors.New("tsnet provider is disabled")
	ErrNotStarted = errors.New("tsnet provider has not started")
	ErrClosed     = errors.New("tsnet provider is closed")
)

// Config is intentionally not populated from environment variables. Each app
// and account slot must have a distinct state directory. Enabled is default-off.
type Config struct {
	Enabled  bool
	AppID    string
	Hostname string
	StateDir string
}

// Status is safe for local UI except AuthURL, which is a short-lived login
// credential: show it only on explicit user action, never persist or log it.
type Status struct {
	BackendState string       `json:"backend_state"`
	AuthURL      string       `json:"-"`
	IPs          []netip.Addr `json:"ips,omitempty"`
}

// PeerRoute is a node-wide instantaneous status observation for one literal
// tailnet IP. It is not a per-stream route proof or an Internet path guarantee.
type PeerRoute struct {
	ObservedAt time.Time `json:"observed_at"`
	Found      bool      `json:"found"`
	Online     bool      `json:"online"`
	Active     bool      `json:"active"`
	Path       string    `json:"path"` // direct, peer-relay, derp, or unknown
	TXBytes    int64     `json:"tx_bytes"`
	RXBytes    int64     `json:"rx_bytes"`
}

// Backend makes stream/lifecycle integration testable without contacting any
// control plane. Applications normally use New, which embeds official tsnet.
type Backend interface {
	Start() error
	Status(context.Context) (Status, error)
	PeerRoute(context.Context, netip.Addr) (PeerRoute, error)
	Dial(context.Context, string, string) (net.Conn, error)
	Listen(string, string) (net.Listener, error)
	Close() error
}

type Provider struct {
	mu              sync.Mutex
	cfg             Config
	backend         Backend
	started, closed bool
	lock            *os.File
}

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,126}$`)

func New(cfg Config) (*Provider, error) { return newProvider(cfg, nil) }

// NewWithBackend is for embedding tests/custom implementations. It applies the
// same opt-in, state ownership, environment and lifecycle boundaries as New.
func NewWithBackend(cfg Config, backend Backend) (*Provider, error) {
	if backend == nil {
		return nil, errors.New("nil backend")
	}
	return newProvider(cfg, backend)
}

func newProvider(cfg Config, backend Backend) (*Provider, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if !namePattern.MatchString(cfg.AppID) || !namePattern.MatchString(cfg.Hostname) {
		return nil, errors.New("explicit lowercase AppID and Hostname required")
	}
	if !filepath.IsAbs(cfg.StateDir) || filepath.Clean(cfg.StateDir) == filepath.VolumeName(cfg.StateDir)+string(os.PathSeparator) {
		return nil, errors.New("absolute dedicated private StateDir required")
	}
	if err := rejectAmbientConfig(); err != nil {
		return nil, err
	}
	cfg.StateDir = filepath.Clean(cfg.StateDir)
	if backend == nil {
		backend = embedded(cfg)
	}
	return &Provider{cfg: cfg, backend: backend}, nil
}

// tsnet reads these process-global values internally. Reject them instead of
// borrowing another app/account's credentials or mutating process environment.
func rejectAmbientConfig() error {
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TS_CONTROL_URL", "TSNET_FORCE_LOGIN", "TSNET_SOCKS_SERVER", "TSNET_HTTP_PROXY"} {
		if os.Getenv(key) != "" {
			return fmt.Errorf("ambient %s is set; use a clean app-owned process", key)
		}
	}
	return nil
}

// Start starts only this app's embedded node. It never opens a browser. Poll
// Status for the structured AuthURL; the user chooses account and completes
// login. A successful Start does not mean enrollment/network readiness.
func (p *Provider) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrClosed
	}
	if p.started {
		return nil
	}
	if err := rejectAmbientConfig(); err != nil {
		return err
	}
	if err := p.claimState(); err != nil {
		return err
	}
	if err := p.backend.Start(); err != nil {
		p.releaseState()
		return err
	}
	p.started = true
	return nil
}

func (p *Provider) claimState() error {
	_, statErr := os.Lstat(p.cfg.StateDir)
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	if err := os.MkdirAll(p.cfg.StateDir, 0700); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		if err := secureNewDir(p.cfg.StateDir); err != nil {
			return err
		}
	}
	info, err := os.Lstat(p.cfg.StateDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("StateDir must be a real private directory")
	}
	if err := checkPrivateDir(p.cfg.StateDir, info); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(p.cfg.StateDir, ".peerlink-tsnet.lock"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("state is already owned or stale lock requires explicit inspection: %w", err)
	}
	p.lock = lock
	if _, err := fmt.Fprintf(lock, "pid=%d\napp=%s\n", os.Getpid(), p.cfg.AppID); err != nil {
		p.releaseState()
		return err
	}
	owner := filepath.Join(p.cfg.StateDir, "peerlink-owner")
	expected := p.cfg.AppID + "\n" + p.cfg.Hostname + "\n"
	b, err := os.ReadFile(owner)
	if err == nil && string(b) != expected {
		p.releaseState()
		return errors.New("state belongs to another app/hostname")
	}
	if err != nil {
		if !os.IsNotExist(err) {
			p.releaseState()
			return err
		}
		entries, readErr := os.ReadDir(p.cfg.StateDir)
		if readErr != nil {
			p.releaseState()
			return readErr
		}
		for _, entry := range entries {
			if entry.Name() != ".peerlink-tsnet.lock" {
				p.releaseState()
				return errors.New("refusing unowned non-empty state directory")
			}
		}
		if err := os.WriteFile(owner, []byte(expected), 0600); err != nil {
			p.releaseState()
			return err
		}
	}
	return nil
}

func (p *Provider) releaseState() {
	if p.lock != nil {
		_ = p.lock.Close()
		p.lock = nil
		_ = os.Remove(filepath.Join(p.cfg.StateDir, ".peerlink-tsnet.lock"))
	}
}

func (p *Provider) ready() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return ErrClosed
	}
	if !p.started {
		return ErrNotStarted
	}
	return nil
}
func (p *Provider) Status(ctx context.Context) (Status, error) {
	if err := p.ready(); err != nil {
		return Status{}, err
	}
	return p.backend.Status(ctx)
}
func (p *Provider) PeerRoute(ctx context.Context, peer netip.Addr) (PeerRoute, error) {
	if err := p.ready(); err != nil {
		return PeerRoute{}, err
	}
	if !peer.IsValid() {
		return PeerRoute{}, errors.New("literal peer IP required")
	}
	return p.backend.PeerRoute(ctx, peer.Unmap())
}

// Dial sends no application bytes and never replays an operation. Use an
// application-paired tailnet IP, then TLS pinning/SSH host keys on the stream.
func (p *Provider) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := p.ready(); err != nil {
		return nil, err
	}
	if network != "tcp" {
		return nil, errors.New("only tcp streams supported")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return nil, errors.New("peer IP:port required")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !tailnetIP(ip) {
		return nil, errors.New("only literal Tailscale peer addresses allowed")
	}
	return p.backend.Dial(ctx, network, address)
}

// Listen binds only the embedded tailnet node, not a host interface or Funnel.
func (p *Provider) Listen(network, address string) (net.Listener, error) {
	if err := p.ready(); err != nil {
		return nil, err
	}
	if network != "tcp" {
		return nil, errors.New("only tcp streams supported")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "" || port == "" {
		return nil, errors.New("listen address must be :port on this embedded node")
	}
	return p.backend.Listen(network, address)
}

func tailnetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ip)
}

// Close shuts down only this node. It preserves enrollment for explicit opt-in
// next launch. It neither logs out, revokes a pairing nor deletes private state.
func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	if p.started {
		if err := p.backend.Close(); err != nil {
			return err
		}
	}
	p.closed = true
	p.releaseState()
	return nil
}
