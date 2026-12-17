package tsnetprovider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeBackend struct {
	starts, closes, dials, listens int
	listener                       net.Listener
}

func (b *fakeBackend) Start() error { b.starts++; return nil }
func (b *fakeBackend) Close() error {
	b.closes++
	if b.listener != nil {
		return b.listener.Close()
	}
	return nil
}
func (b *fakeBackend) Status(context.Context) (Status, error) {
	return Status{BackendState: "NeedsLogin", AuthURL: "https://login.example.test/private"}, nil
}
func (b *fakeBackend) PeerRoute(context.Context, netip.Addr) (PeerRoute, error) {
	return PeerRoute{Found: true, Path: "unknown"}, nil
}
func (b *fakeBackend) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	b.dials++
	return (&net.Dialer{}).DialContext(ctx, "tcp", b.listener.Addr().String())
}
func (b *fakeBackend) Listen(_, _ string) (net.Listener, error) {
	b.listens++
	var err error
	b.listener, err = net.Listen("tcp", "127.0.0.1:0")
	return b.listener, err
}

func config(t *testing.T, app string) Config {
	t.Helper()
	return Config{Enabled: true, AppID: app, Hostname: "test-" + app, StateDir: filepath.Join(t.TempDir(), "private")}
}

func TestDefaultOffAndConstructionHasNoSideEffects(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	cfg := config(t, "app.one")
	b := &fakeBackend{}
	p, err := NewWithBackend(cfg, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(cfg.StateDir); !os.IsNotExist(err) {
		t.Fatalf("New created state: %v", err)
	}
	if b.starts != 0 {
		t.Fatal("New started backend")
	}
	if _, err = p.Status(context.Background()); !errors.Is(err, ErrNotStarted) {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if b.closes != 0 {
		t.Fatal("unstarted backend closed")
	}
}

func TestPrivateStateOwnershipAndCloseAreIndependent(t *testing.T) {
	cfg := config(t, "app.one")
	b := &fakeBackend{}
	p, err := NewWithBackend(cfg, b)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err != nil || b.starts != 1 {
		t.Fatalf("idempotent Start: %v %d", err, b.starts)
	}
	second, err := NewWithBackend(cfg, &fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	if err = second.Start(); err == nil {
		t.Fatal("concurrent state accepted")
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil || b.closes != 1 {
		t.Fatal("Close not idempotent")
	}
	if err = second.Start(); err != nil {
		t.Fatal(err)
	}
	if err = second.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.AppID = "app.other"
	wrong, err := NewWithBackend(cfg, &fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	if err = wrong.Start(); err == nil {
		t.Fatal("cross-app state accepted")
	}
	separate, _ := NewWithBackend(config(t, "app.other"), &fakeBackend{})
	if err = separate.Start(); err != nil {
		t.Fatal(err)
	}
	defer separate.Close()
}

func TestStreamRoundTripAndBoundaryValidation(t *testing.T) {
	b := &fakeBackend{}
	p, err := NewWithBackend(config(t, "app.one"), b)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, addr := range []string{"127.0.0.1:80", "192.168.1.1:80", "example.test:80", "8.8.8.8:80"} {
		if _, err = p.Dial(context.Background(), "tcp", addr); err == nil {
			t.Fatalf("accepted %s", addr)
		}
	}
	if b.dials != 0 {
		t.Fatal("invalid destination reached backend")
	}
	if _, err = p.Listen("tcp", "0.0.0.0:80"); err == nil {
		t.Fatal("host bind accepted")
	}
	ln, err := p.Listen("tcp", ":4711")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		_, err = io.Copy(c, c)
		done <- err
	}()
	c, err := p.Dial(context.Background(), "tcp", "100.64.0.1:4711")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("app-authenticated-frame")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 23)
	if _, err = io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "app-authenticated-frame" {
		t.Fatal(string(buf))
	}
	c.Close()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	st, err := p.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(st)
	if string(encoded) == "" || st.AuthURL == "" || strings.Contains(string(encoded), st.AuthURL) {
		t.Fatal("missing structured status")
	}
	var fields map[string]any
	json.Unmarshal(encoded, &fields)
	if _, ok := fields["AuthURL"]; ok {
		t.Fatal("login URL serialized")
	}
	if _, err = p.PeerRoute(context.Background(), netip.Addr{}); err == nil {
		t.Fatal("invalid route peer accepted")
	}
}

func TestAmbientAuthenticationIsRejectedWithoutChangingEnvironment(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "synthetic-not-a-real-key")
	if _, err := NewWithBackend(config(t, "app.one"), &fakeBackend{}); err == nil {
		t.Fatal("ambient auth accepted")
	}
	if os.Getenv("TS_AUTHKEY") != "synthetic-not-a-real-key" {
		t.Fatal("process environment changed")
	}
}

func TestRefusesUnownedExistingState(t *testing.T) {
	cfg := config(t, "app.one")
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.StateDir, "tailscaled.state"), []byte("do not adopt"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewWithBackend(cfg, &fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err == nil {
		t.Fatal("unowned state adopted")
	}
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, "tailscaled.state"))
	if err != nil || string(b) != "do not adopt" {
		t.Fatal("state changed")
	}
}
