# Optional embedded Tailscale provider

This Go module embeds official `tailscale.com/tsnet` **v1.106.6**. It is an
opt-in alternative for applications which want an account-backed tailnet.
PeerLink's accountless Rust/Iroh provider remains the default. No import,
`New`, build or test automatically enrolls a node or starts networking.

The provider owns a userspace TCP/IP node inside the application's process.
It does not install `tailscaled`, create a system VPN interface, change host
routes/DNS, use the system Tailscale identity or claim a phone's VPN slot.
`Listen` and `Dial` return ordinary Go streams. This is a Go embedding boundary,
not yet a Rust C ABI, Android AAR, or released Cockdex/ABook integration.

## Integration contract

```go
import (
    "context"
    "time"
    ts "github.com/riseongamestudio/PeerLink/providers/tsnet"
)

// Only after the user explicitly selects Tailscale in this app:
p, err := ts.New(ts.Config{
    Enabled: true,
    AppID: "com.riseon.abook",
    Hostname: "abook-this-device", // separate from Cockdex
    StateDir: absoluteAppPrivateAccountSlotDir,
})
if err != nil { return err }
if err := p.Start(); err != nil { return err }
defer p.Close() // retain for the full enabled application lifetime

ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
status, err := p.Status(ctx)
// If status.AuthURL != "", offer an explicit "Sign in" button. That button
// may display/open the URL; this library never opens it. Do not log/store it.
// The user selects their account. NeedsMachineAuth may require admin approval.
// Poll again until BackendState == "Running" before serving app operations.

// Host: ln, err := p.Listen("tcp", ":4711")
// Client: conn, err := p.Dial(ctx, "tcp", pairedTailnetIP+":4711")
```

Use a **different private StateDir and hostname for every app/account slot**.
Never copy Cockdex state into ABook or reuse the system Tailscale state.
Users may sign the apps into different accounts/tailnets. Peers must be in the
same tailnet or explicitly shared/authorized by Tailscale policy; this adapter
does not grant cross-tailnet connectivity. Switching accounts means close the
node and select a different private slot, with explicit UI opt-in again.

No auth key/OAuth secret is accepted by this adapter. Ambient Tailscale
authentication/control/proxy environment variables are rejected rather than
inherited or changed. This keeps an app from silently enrolling under another
app's account. No credentials are put in argv, logs or exported status JSON.
The login URL is exposed only in the Go `Status.AuthURL` field and deliberately
excluded from JSON serialization.

`New` validates only; `Start` claims state exclusively and starts this node.
`Status` reads the embedded node through the supported `LocalClient.Status`
API. It does not parse logs. `Dial` accepts literal Tailscale IPv4/IPv6 peers,
not arbitrary host/subnet/exit-node addresses. `Listen` accepts only `:port`
on this embedded node, not host interfaces, Funnel, proxies or subnet routes.
Call methods from a retained background task, not a render function.

`Close` stops this app's node and preserves enrollment for later explicit
opt-in. It does not log out or delete state. The app must revoke its **own
pairing** independently. Tailnet node removal/account logout is a separate
explicit user/admin action. A crash leaves `.peerlink-tsnet.lock`; only remove
that exact file after verifying the owning application is fully stopped.
No automatic stale-lock takeover is performed.

State contains node private keys. Unix folders must be private (0700); Windows
DACLs are checked and may grant only the current user, SYSTEM and
Administrators. A newly created Windows state directory receives that private
DACL; an existing directory's permissions are checked and never rewritten.
Provision underneath app-private storage and protect parent directories too.
Existing unowned non-empty state is refused. This module does not migrate keys
or manage OS keychains.

## Preserve application authentication

Tailscale ACLs and encrypted transport do **not** replace PeerLink pairing,
ABook TLS certificate pins, SSH ED25519 host-key pins, per-app token checks,
object authorization, immutable-version/range validation or revocation.
Wrap each returned `net.Conn` with the existing authenticated protocol before
processing any request. Tailnet peers must not acquire arbitrary filesystem
or dispatcher access merely because they can connect.

The provider sends no application frame and never retries a request. A stream
failure after writing has the same uncertain-delivery semantics as the primary
transport: reconcile the application's durable operation UUID/receipt before
retrying. New network connectivity is managed by the embedded tsnet node;
seamless active TCP recovery across Wi-Fi/4G changes is not guaranteed here.

## Observing a route

Call `PeerRoute(ctx, pairedIP)` before and after an operation. This reads
status for **that peer only**, reports timestamp/online/active and byte counters,
and classifies its selected status as `direct`, `peer-relay`, `derp` or
`unknown`. Addresses and account names are not included. `Active` is upstream's
recent activity indicator (potentially about two minutes old), not evidence of
current traffic. The status is node-wide and may change during an operation;
it is not a per-stream/per-packet measurement. A direct path can itself traverse
an overlay. No WAN, throughput, radio migration or relay speed claim is made by
these local tests. Record independent route/device evidence for comparisons.

## Local verification

Requires Go **1.27.4+** because the pinned upstream module requires it.

```text
go mod verify
go test -p 2 ./...
go vet ./...
```

Tests inject a `Backend`, bind only loopback and use synthetic payloads. They
check explicit opt-in, no constructor side effects, exclusive/per-app state,
safe close, ambient authentication rejection, app stream round-trip and
destination restrictions. They do not start a real tsnet node, obtain a login
URL, enroll a machine, contact a tailnet or alter any live VPN. Production
tsnet is still compiled and linked in the test executable.

Official references: [tsnet API v1.106.6](https://pkg.go.dev/tailscale.com/tsnet@v1.106.6),
[embedded tsnet guide](https://tailscale.com/docs/features/tsnet).
Dependency licenses, current Tailscale account terms, coordination/DERP service
availability and service metadata handling remain upstream concerns; this
module does not promise free public relaying forever.
