package tsnetprovider

import (
	"context"
	"net/netip"
	"time"

	"tailscale.com/tsnet"
)

func embedded(cfg Config) Backend {
	discard := func(string, ...any) {}
	return &embeddedBackend{Server: &tsnet.Server{
		Dir:      cfg.StateDir,
		Hostname: cfg.Hostname,
		// Login URLs are retrieved from LocalClient.Status, never log parsing.
		UserLogf: discard,
		Logf:     discard,
	}}
}

type embeddedBackend struct{ *tsnet.Server }

func (b *embeddedBackend) Status(ctx context.Context) (Status, error) {
	lc, err := b.LocalClient()
	if err != nil {
		return Status{}, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return Status{}, err
	}
	return Status{BackendState: st.BackendState, AuthURL: st.AuthURL, IPs: st.TailscaleIPs}, nil
}

func (b *embeddedBackend) PeerRoute(ctx context.Context, ip netip.Addr) (PeerRoute, error) {
	lc, err := b.LocalClient()
	if err != nil {
		return PeerRoute{}, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return PeerRoute{}, err
	}
	result := PeerRoute{ObservedAt: time.Now().UTC(), Path: "unknown"}
	for _, peer := range st.Peer {
		matches := false
		for _, addr := range peer.TailscaleIPs {
			if addr.Unmap() == ip {
				matches = true
				break
			}
		}
		if !matches {
			continue
		}
		result.Found, result.Online, result.Active = true, peer.Online, peer.Active
		result.TXBytes, result.RXBytes = peer.TxBytes, peer.RxBytes
		// CurAddr is a node-wide current direct endpoint. Relay names denote
		// preferred DERP even when direct is selected, so require Active and
		// only infer DERP when CurAddr is empty. An inactive path is unknown.
		if peer.Active {
			if peer.CurAddr != "" {
				result.Path = "direct"
			} else if peer.PeerRelay != "" {
				result.Path = "peer-relay"
			} else if peer.Relay != "" {
				result.Path = "derp"
			}
		}
		return result, nil
	}
	return result, nil
}
