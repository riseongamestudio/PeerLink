# PeerLink transport

Shared by Cockdex and ABook. Preview JSON RPC and authenticated binary streams. No built-in media protocol, SSH adapter, account backend or WAN guarantees yet. Each app owns its own pairing secrets.

An isolated native Rust transport crate using official **iroh 1.7.0**, pinned in
Cargo.toml, with Rust MSRV **1.91**. Windows tests used stable 1.98.1. Importing
the crate does nothing: no runtime, socket, relay, discovery, settings or identity
file is created. `RemoteConfig::default()` is `Disabled`. The application must
persist opt-in itself and call the API from an ordinary background thread.

The API uses encrypted QUIC peer sessions. It creates no VPN, virtual interface,
fixed listening port, account or global app identity. Each pairing has its own
random shared secret and role-separated identities. Distinct apps/pairings may
run concurrently. The application owns native protected storage and revocation.

## Binary streams

Use `stream::StreamEndpoint::listen` and `::dialer` with the same application
namespace and pairing. In Direct mode the dialer supplies the listener socket
in `desktop`. After `accept` or `connect`, the returned QUIC connection supports
independent bidirectional and unidirectional streams. No RPC frame is sent.
The stream protocol uses `peerlink/stream/1` and separate role identities derived
from the app-scoped key with context `PeerLink stream v1 pairing`. Existing
RPC identities, ALPN and framing are unchanged. Reject failed handshakes and
continue accepting. Bound concurrency, idle time, frame sizes and retries in
the caller. Close the endpoint and erase stored pairing material on revocation.

The caller must authorize each object, bind offsets to an immutable version,
validate ranges, verify the assembled digest and commit atomically. A transport
connection alone grants no filesystem access. This crate does not store files.

When a dialer can start before the listener has published its address,
use `connect_with_discovery()` instead of the single-attempt `connect()`.
It returns the connection and the number of discovery retries. Only an
Iroh `NoAddress` result before the handshake permits another lookup, after
0.5, 1, 2, 4 and 8 seconds respectively. The entire operation shares one
30-second deadline. Drop the future to cancel. This does not retry a
failed handshake, reopen a stream, or replay an application request.

### Reproducing the direct probe

Build both machines with `cargo build --locked --features probe --bin peerlink-probe`.
Use a trusted controller to pipe the same fresh URL-safe unpadded base64 encoding
of 32 random bytes followed by a newline to both processes on stdin. Never place
the secret in argv or logs. Start `peerlink-probe LISTENER_IP:0`, read its
printed port, then start `peerlink-probe DIALER_IP:0 LISTENER_IP:PORT`.
Use concrete LAN addresses. Both processes must exit successfully and report
`verified`. The probe uses synthetic data, disables relays and discovery, and
checks that the selected path is IP. It times 32 one-byte echo exchanges and
includes BLAKE3 verification and acknowledgement in transfer times. It disconnects
after receiving 1 MiB of a 4 MiB fixture, reconnects, requests the remaining
3 MiB and checks the complete digest in memory.

One dev-profile Wi-Fi run (Ryzen 9 8945HX Windows dialer, Apple M4 macOS
listener) measured median/p95 RTT 5.123/15.182 ms. Windows to Mac delivered
7.947 and 10.297 MiB/s for 1 and 64 MiB. Mac to Windows delivered 14.864 and
36.688 MiB/s respectively. These are single LAN observations under shared load.
WAN performance, relay throughput and persistent resume require separate checks.

## Integration

Add a path dependency to the desktop and JNI crates:

```toml
peerlink = {path="../PeerLink"} # adjust relative to the caller's manifest
```

After explicit opt-in, retain the host for the full enabled lifetime:

```rust,ignore
let pairing_code = peerlink::PairKey::new("com.riseon.cockdex", &encoded_secret)?;
let host = peerlink::RemoteHost::start(&pairing_code, |request| {
    // Existing dispatcher still validates action UUID, target and epoch.
    dispatch(&request).unwrap_or_else(|error| serde_json::json!({"error":error}))
})?;
// Explicit off/revoke: stop first, then persist disabled/rotate stored secret.
host.close()?;
```

The mobile synchronous API is:

```rust,ignore
let pairing_code = peerlink::PairKey::new("com.riseon.cockdex", &encoded_secret)?;
let reply = peerlink::request(&pairing_code, &request_body)?;
// ConnectivityManager.onAvailable/onLost/onCapabilitiesChanged:
peerlink::network_change(&pairing_code)?;
// Unpairing: close only this cached peer, then remove native protected secret.
peerlink::forget(&pairing_code)?;
```

`request()` retains one mobile endpoint and multiplexed connection per pairing
key, up to eight cached pairings. QUIC can migrate paths; network-change hooks
refresh route/DNS state. A dead connection may be replaced **before a new user
operation starts**. A request is never resent automatically after opening/writing
its stream or receiving an incomplete response. The generic API returns an
uncertain error when delivery may have happened. Use the existing durable
operation UUID and receipt lookup before any explicit retry. Packet-level QUIC
retransmission and relay reconnection do not replay application requests.

For explicit instance/configuration ownership, use
`RemoteClient::new(key, config)`, then `.request(&body)`, `.network_change()` and
`.close()`. `RemoteHost::start_with_config(key, handler, config)` accepts the same
configuration. Neither an enabled `RemoteHost` nor a client should be created
from render functions or the GUI thread. Synchronous methods return an error if
called from an entered Tokio runtime; call from an ordinary retained native
background thread. The crate owns a retained two-thread Tokio runtime.

`RemoteHost::endpoint_id()`, `desktop_id(key)` and `phone_id(key)` expose public
identities; they are not credentials. `direct_addresses()` is useful only for
explicit direct mode/diagnostics, not pairing identity.

## Identity and authority

The key is either the existing 64-character unpadded base64url Cockdex credential
(16-byte identifier + 32-byte secret), or an unpadded base64url 32-byte secret.
Use `com.riseon.abook` for ABook on both ends. PairKey first scopes the 32-byte secret using BLAKE3 context `PeerLink v1 application {application}`. The result enters BLAKE3 `derive_key`, with distinct context strings
`PeerLink QUIC v1 desktop identity` and
`PeerLink QUIC v1 phone identity`. Derived bytes seed Iroh's Ed25519 key.
The native host accepts only the expected phone EndpointId (formerly called
NodeId), and the client verifies the expected desktop EndpointId. Both require
ALPN `peerlink/rpc/1`. Possessing the pairing key authorizes that paired peer;
transport authentication adds no authority beyond the existing dispatcher.

Revocation must create a **new 32-byte secret**, stop the old host, and remove the
mobile cache/native credentials. Changing only the old 16-byte identifier does
not revoke these identities. Do not log pairing codes, request bodies or secrets.

## Community and self-hosted connectivity

`RemoteHost::start()` and top-level `request()` explicitly select
`RemoteConfig::Community`. This enables Iroh's official N0 public relay and DNS/
pkarr address discovery preset. Peers derive each other's stable identity and
discovery locates their current relay/path across changing networks. Relays
forward encrypted traffic; public discovery/relay operators still learn network
metadata (public endpoint identity, IP and timing). No community service was
contacted by the test or benchmark executions described here.

For self-hosting, configure the **same reachable HTTPS relay URL list on both
peers**:

```rust,ignore
let config = peerlink::RemoteConfig::SelfHosted {
    relays: vec!["https://relay.example.org/".into()],
};
let pairing_code = peerlink::PairKey::new("com.riseon.cockdex", &encoded_secret)?;
let host = peerlink::RemoteHost::start_with_config(&pairing_code, handler, config.clone())?;
let client = peerlink::RemoteClient::new(&pairing_code, config)?;
```

This mode uses `Minimal` + a custom relay map, no N0 address discovery. The phone
dials the expected desktop identity at the configured relay URLs. Both peers must
know that configuration; a bare identity cannot discover an unknown self-hosted
relay. Relay URL credentials/query tokens are rejected. Provision TLS and any
relay admission policy outside this crate. Community connectivity availability,
firewall traversal and future service policy are not guaranteed by local tests.

`RemoteConfig::Direct {bind, desktop}` uses no relay or address discovery. The
caller supplies the desktop socket out of band. Tests use only `127.0.0.1:0`.

## Android requirements

The dependency uses Rust networking/ring and is intended for native Android JNI.
The existing Android Rust targets and NDK 29 are suitable for a target build;
Windows loopback testing alone does not prove an Android binary/runtime works.
The parent integration owns the actual NDK build and Android tests.

**Before constructing the first endpoint**, initialize the official resolver's
JNI context:

```rust,ignore
unsafe {
    peerlink::install_android_jni_context(java_vm_raw, global_application_context_raw);
}
```

Both pointers must remain valid until process exit. Pass a retained global JNI
reference to `getApplicationContext()`, not a short-lived Activity or local ref.
The wrapper delegates to `iroh::dns::install_android_jni_context`. Without this,
Iroh's system DNS setup can panic, including process termination in `panic=abort`
release builds. Use the JVM pointer from JNI and a real application context; the
reserved `JNI_OnLoad` argument is not an application context.

Forward Android ConnectivityManager changes to the `network_change` method.
Doze, application process death, foreground-service policy and notification
permission/lifecycle remain Android integration concerns. Retained networking
survives network changes within a live process; it cannot keep a killed process
alive or promise background receipt during OS suspension.

## Protocol limits and shutdown

Each bidirectional QUIC stream carries one big-endian u32 byte length and UTF-8
JSON body, followed by EOF, in each direction. Both sides bound serialized and
received bodies to **10 MiB**, reject trailing bytes, and use a 30-second operation
deadline. Eight connections and sixteen executing streams are permitted per
host. Handler execution runs off the async I/O threads. Oversized responses and
handler failures produce an uncertain response outcome without replay.

`close()` marks the host inactive before closing its endpoint and all sessions.
`Drop` schedules the same shutdown without blocking. An already executing handler
cannot be rolled back; preserve operation receipts. Each host/client endpoint is
owned independently; stopping one pairing never shuts down the runtime or peers.

## Isolated verification

```powershell
cargo test --manifest-path Cargo.toml --target-dir target -j 2
cargo test --manifest-path Cargo.toml --target-dir target -j 2 benchmark_direct_and_local_relay -- --ignored --nocapture
```

The ignored benchmark starts an official Iroh relay server on an ephemeral
loopback TCP port. A test-only configuration permits HTTP **only** for
127.0.0.1, clears address discovery and all IP transports, forcing QUIC payload
through that local relay. Production SelfHosted requires HTTPS. The relay server
dependency is dev-only. No public relay, DNS discovery, user configuration, VPN,
device, browser, or native key store is used.

Correctness checks include stable role identities/legacy-code compatibility,
default-off, request/response bounds, peer+ALPN authentication, connection reuse,
two concurrent distinct pairs, cross-pair rejection, and preserving pair B after
closing pair A. The benchmark reports end-to-end small-JSON p50/p95 RTT and
bidirectional serialized payload throughput for 8 x 1 MiB echoes. These synthetic
loopback/debug-build numbers include JSON and scheduler overhead and cannot
predict WAN, mobile-radio, public-relay, UI or production-release latency.

Windows debug loopback, 2026-12-16, shared host load. Eight correctness tests passed. The separate benchmark also passed. The cross-app test deliberately uses the same synthetic bytes with two different application namespaces and checks both cross-pair rejection and independent shutdown. Always generate independent random secrets in production.

| Path | Warm small-JSON RTT p50 | RTT p95 | Bidirectional payload throughput |
| --- | ---: | ---: | ---: |
| Direct UDP loopback | 0.703 ms | 1.062 ms | 14.375 MiB/s |
| Local relay only, HTTP loopback | 1.447 ms | 2.271 ms | 7.967 MiB/s |

Upstream API/version references: [Iroh 1.7.0](https://docs.rs/iroh/1.7.0/iroh/),
[Endpoint presets](https://docs.rs/iroh/1.7.0/iroh/endpoint/presets/),
[Android JNI context](https://docs.rs/iroh-dns/1.7.0/iroh_dns/fn.install_android_jni_context.html).

## Observing a route

Use `request_observed` in place of `request` to get the same response and
a `RouteObservation` for a single RPC. Compare `opened` (before payload
write) with `received` (after successful response decode). For raw QUIC
streams call `selected_route(&connection)` at both boundaries. The snapshots
contain no addresses or identifiers. An ambiguous selection is `Unknown`.

`SharedIp` identifies IPv4 100.64.0.0/10, including IPv4-mapped IPv6.
`PrivateIp` includes link-local and unique-local addresses. Neither class
identifies the network operator. `OtherIp` is not proof of an independent
WAN path. A VPN can carry direct IP traffic, and the route can change
between snapshots. Never resend a request to obtain a missing sample.

## Explicit stream transport tuning

`RemoteConfig::RelayOnly` opts into the same public community relay/discovery
services as `Community` but disables IP transports. It is never the default.
This does not promise public-relay capacity or prove performance across ISPs.

`StreamEndpoint::listen_with_transport` and `dialer_with_transport` accept an
Iroh `QuicTransportConfig` for that endpoint only. Existing stream constructors
and RPC keep their previous defaults. Callers can, for example, enable QUIC
keepalive and a small send window for a congested relay without closing all
multiplexed streams merely because an application-level pong was queued behind
bulk data. Authentication, role-separated identities and stream ALPN remain
unchanged. The application still owns route verification and SSH host-key checks.

The normal test suite uses loopback only. The ignored
`relay_only_has_no_ip_sockets_without_connecting_or_sending` smoke test explicitly
opts into public community discovery/relays; building its endpoint may contact
those services even though it opens no application connection. Run it only with
that separate permission.

## License

[MIT](LICENSE). Dependencies retain their respective licenses.
