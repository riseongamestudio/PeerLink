//! Explicit opt-in peer transport. Importing this crate starts no runtime or network activity.
//! Each request is sent once; a lost response is uncertain and must be reconciled by operation UUID.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey,
    endpoint::{Connection, presets},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    runtime::Runtime,
    sync::{Mutex, Semaphore},
    task::JoinHandle,
};

pub type Result<T> = std::result::Result<T, String>;
pub const ALPN: &[u8] = b"peerlink/rpc/1";
pub const MAX_BODY: usize = 10 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const UNCERTAIN: &str = "Chưa rõ kết quả gửi. Kiểm tra biên nhận trên PC; không gửi lại tự động.";
const AUTH: &str = "Không xác thực được thiết bị đã ghép đôi";

/// Install the JVM and a global Application Context before constructing an Android endpoint.
/// # Safety
/// Both pointers must remain valid until the process exits. Call once during app initialization.
#[cfg(target_os = "android")]
pub unsafe fn install_android_jni_context(
    vm: *mut std::ffi::c_void,
    application_context: *mut std::ffi::c_void,
) {
    unsafe {
        iroh::dns::install_android_jni_context(vm, application_context);
    }
}

/// Disabled is the default. Community requires explicit API/UI opt-in. Self-hosted relay
/// mode uses only the explicit relay URLs, without public DNS/address discovery.
#[derive(Clone, Default)]
pub enum RemoteConfig {
    #[default]
    Disabled,
    /// Automatically choose an authenticated direct path or community relay
    /// using the stable paired identity. No LAN address is persisted.
    Auto,
    Community,
    /// Community relay only, with direct IP transports disabled.
    RelayOnly,
    SelfHosted {
        relays: Vec<String>,
    },
    Direct {
        bind: SocketAddr,
        desktop: Option<SocketAddr>,
    },
    #[cfg(test)]
    LocalRelayOnly {
        url: String,
    },
}
#[derive(Clone, Copy)]
enum Role {
    Desktop,
    Phone,
}
fn shared_key(text: &str) -> Result<[u8; 32]> {
    if !matches!(text.len(), 43 | 64) {
        return Err("Mã ghép đôi không hợp lệ".into());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "Mã ghép đôi không hợp lệ")?;
    match bytes.len() {
        32 => bytes
            .as_slice()
            .try_into()
            .map_err(|_| "Mã ghép đôi không hợp lệ".into()),
        48 => bytes[16..]
            .try_into()
            .map_err(|_| "Mã ghép đôi không hợp lệ".into()),
        _ => Err("Mã ghép đôi không hợp lệ".into()),
    }
}
/// Per-app material. Never serialize or log the derived key.
pub struct PairKey([u8; 32]);
impl PairKey {
    pub fn new(application: &str, pairing_code: &str) -> Result<Self> {
        if application.len() > 128
            || !application.contains('.')
            || !application.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err("Invalid application namespace".into());
        }
        let secret = shared_key(pairing_code)?;
        let context = format!("PeerLink v1 application {application}");
        Ok(Self(blake3::derive_key(&context, &secret)))
    }
}
fn identity(shared: &[u8; 32], role: Role) -> SecretKey {
    let context = match role {
        Role::Desktop => "PeerLink QUIC v1 desktop identity",
        Role::Phone => "PeerLink QUIC v1 phone identity",
    };
    SecretKey::from_bytes(&blake3::derive_key(context, shared))
}
pub fn desktop_id(key: &PairKey) -> Result<String> {
    Ok(identity(&key.0, Role::Desktop).public().to_string())
}
pub fn phone_id(key: &PairKey) -> Result<String> {
    Ok(identity(&key.0, Role::Phone).public().to_string())
}

fn runtime() -> Result<&'static Runtime> {
    static RUNTIME: OnceLock<std::result::Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("peerlink")
                .build()
                .map_err(|_| "Không khởi tạo được kết nối từ xa".to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}
fn blocking<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err("Gọi API đồng bộ từ luồng nền, không gọi trong async runtime".into());
    }
    runtime()?.block_on(future)
}

pub mod stream;

async fn endpoint(shared: &[u8; 32], role: Role, config: &RemoteConfig) -> Result<Endpoint> {
    bind_protocol(shared, role, config, ALPN).await
}

async fn bind_protocol(
    shared: &[u8; 32],
    role: Role,
    config: &RemoteConfig,
    protocol: &[u8],
) -> Result<Endpoint> {
    bind_protocol_with_transport(shared, role, config, protocol, None).await
}

pub(crate) async fn bind_protocol_with_transport(
    shared: &[u8; 32],
    role: Role,
    config: &RemoteConfig,
    protocol: &[u8],
    transport: Option<iroh::endpoint::QuicTransportConfig>,
) -> Result<Endpoint> {
    let builder = match config {
        RemoteConfig::Disabled => return Err("Kết nối từ xa chưa được bật".into()),
        RemoteConfig::Auto | RemoteConfig::Community => Endpoint::builder(presets::N0),
        RemoteConfig::RelayOnly => Endpoint::builder(presets::N0)
            .clear_ip_transports()
            .transport_config(
                iroh::endpoint::QuicTransportConfig::builder()
                    .send_window(131072)
                    .keep_alive_interval(std::time::Duration::from_secs(3))
                    .build(),
            ),
        RemoteConfig::SelfHosted { relays } => {
            if relays.is_empty() {
                return Err("Cần ít nhất một relay HTTPS".into());
            }
            let urls: std::result::Result<Vec<iroh::RelayUrl>, _> =
                relays.iter().map(|s| s.parse()).collect();
            let urls = urls.map_err(|_| "Địa chỉ relay không hợp lệ")?;
            if urls.iter().any(|u| {
                u.scheme() != "https"
                    || u.host().is_none()
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
            }) {
                return Err("Relay phải là URL HTTPS không chứa thông tin đăng nhập".into());
            }
            Endpoint::builder(presets::Minimal)
                .clear_address_lookup()
                .relay_mode(RelayMode::Custom(RelayMap::from_iter(urls)))
        }
        RemoteConfig::Direct { bind, .. } => Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .clear_ip_transports()
            .bind_addr(*bind)
            .map_err(|_| "Địa chỉ bind không hợp lệ")?,
        #[cfg(test)]
        RemoteConfig::LocalRelayOnly { url } => {
            let relay: iroh::RelayUrl = url.parse().map_err(|_| "invalid local relay")?;
            if relay.host_str() != Some("127.0.0.1") {
                return Err("test relay must be loopback".into());
            }
            Endpoint::builder(presets::Minimal)
                .clear_address_lookup()
                .clear_ip_transports()
                .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay])))
        }
    };
    let builder = if let Some(transport) = transport {
        builder.transport_config(transport)
    } else {
        builder
    };
    builder
        .secret_key(identity(shared, role))
        .alpns(vec![protocol.to_vec()])
        .bind()
        .await
        .map_err(|_| "Không mở được kết nối từ xa".into())
}
fn peer_address(expected: EndpointId, config: &RemoteConfig) -> EndpointAddr {
    match config {
        RemoteConfig::Direct {
            desktop: Some(addr),
            ..
        } => EndpointAddr::new(expected).with_ip_addr(*addr),
        RemoteConfig::Direct { desktop: None, .. } => EndpointAddr::new(expected),
        RemoteConfig::SelfHosted { relays } => relays
            .iter()
            .filter_map(|s| s.parse().ok())
            .fold(EndpointAddr::new(expected), |addr, relay| {
                addr.with_relay_url(relay)
            }),
        #[cfg(test)]
        RemoteConfig::LocalRelayOnly { url } => {
            EndpointAddr::new(expected).with_relay_url(url.parse().unwrap())
        }
        RemoteConfig::Auto
        | RemoteConfig::Community
        | RemoteConfig::RelayOnly
        | RemoteConfig::Disabled => EndpointAddr::new(expected),
    }
}

struct Bounded(Vec<u8>);
impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > MAX_BODY {
            return Err(std::io::Error::other("message too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut out = Bounded(Vec::new());
    serde_json::to_writer(&mut out, value).map_err(|_| "Dữ liệu vượt giới hạn 10 MiB")?;
    Ok(out.0)
}
async fn receive(recv: &mut iroh::endpoint::RecvStream) -> Result<Value> {
    let mut size = [0; 4];
    recv.read_exact(&mut size)
        .await
        .map_err(|_| "Thiếu dữ liệu")?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_BODY {
        return Err("Dữ liệu vượt giới hạn 10 MiB".into());
    }
    let mut bytes = vec![0; size];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|_| "Thiếu dữ liệu")?;
    let mut trailing = [0; 1];
    if recv
        .read(&mut trailing)
        .await
        .map_err(|_| "Luồng dữ liệu không hợp lệ")?
        .is_some()
    {
        return Err("Luồng dữ liệu có phần thừa".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Dữ liệu JSON không hợp lệ".into())
}
async fn transmit(send: &mut iroh::endpoint::SendStream, bytes: &[u8]) -> Result<()> {
    send.write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|_| UNCERTAIN)?;
    send.write_all(bytes).await.map_err(|_| UNCERTAIN)?;
    send.finish().map_err(|_| UNCERTAIN)?;
    Ok(())
}
fn authenticated(connection: &Connection, expected: EndpointId) -> bool {
    connection.remote_id() == expected && connection.alpn() == ALPN
}

type Handler = Arc<dyn Fn(Value) -> Value + Send + Sync + 'static>;
pub struct RemoteHost {
    endpoint: Endpoint,
    active: Arc<AtomicBool>,
    accept: JoinHandle<()>,
}
impl RemoteHost {
    /// Explicit opt-in to public community relays and n0 address lookup.
    pub fn start(
        key: &PairKey,
        handler: impl Fn(Value) -> Value + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::start_with_config(key, handler, RemoteConfig::Community)
    }
    pub fn start_with_config(
        key: &PairKey,
        handler: impl Fn(Value) -> Value + Send + Sync + 'static,
        config: RemoteConfig,
    ) -> Result<Self> {
        let shared = key.0;
        blocking(async move {
            let endpoint = endpoint(&shared, Role::Desktop, &config).await?;
            let expected = identity(&shared, Role::Phone).public();
            let active = Arc::new(AtomicBool::new(true));
            let accept = tokio::spawn(accept_loop(
                endpoint.clone(),
                expected,
                Arc::new(handler),
                active.clone(),
            ));
            Ok(Self {
                endpoint,
                active,
                accept,
            })
        })
    }
    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }
    pub fn direct_addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.addr().ip_addrs().copied().collect()
    }
    pub fn network_change(&self) -> Result<()> {
        blocking(async {
            self.endpoint.network_change().await;
            Ok(())
        })
    }
    /// Durable pairing revocation is the caller's job; this closes every current connection.
    pub fn close(&self) -> Result<()> {
        self.active.store(false, Ordering::Release);
        self.accept.abort();
        blocking(async {
            self.endpoint.close().await;
            Ok(())
        })
    }
}
impl Drop for RemoteHost {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.accept.abort();
        let endpoint = self.endpoint.clone();
        if let Ok(runtime) = runtime() {
            runtime.spawn(async move {
                endpoint.close().await;
            });
        }
    }
}
async fn accept_loop(
    endpoint: Endpoint,
    expected: EndpointId,
    handler: Handler,
    active: Arc<AtomicBool>,
) {
    let connections = Arc::new(Semaphore::new(8));
    let operations = Arc::new(Semaphore::new(16));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(slot) = connections.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let handler = handler.clone();
        let active = active.clone();
        let operations = operations.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(Ok(connection)) = tokio::time::timeout(IO_TIMEOUT, incoming).await else {
                return;
            };
            if !authenticated(&connection, expected) || !active.load(Ordering::Acquire) {
                connection.close(1u32.into(), b"unauthorized");
                return;
            }
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let Ok(slot) = operations.clone().try_acquire_owned() else {
                    connection.close(2u32.into(), b"busy");
                    break;
                };
                let handler = handler.clone();
                let active = active.clone();
                tokio::spawn(async move {
                    let slot = Arc::new(slot);
                    let handler_slot = slot.clone();
                    let _slot = slot;
                    let operation = async {
                        let request = receive(&mut recv).await?;
                        let output = tokio::task::spawn_blocking(move || -> Result<Value> {
                            // A timed-out stream cannot release admission while its synchronous
                            // handler is still running. Keep the same permit in both lifetimes.
                            let _slot = handler_slot;
                            if !active.load(Ordering::Acquire) {
                                return Err("Đã thu hồi kết nối".into());
                            }
                            Ok(handler(request))
                        })
                        .await
                        .map_err(|_| "Không xử lý được yêu cầu")??;
                        transmit(&mut send, &encode(&output)?).await
                    };
                    let _ = tokio::time::timeout(IO_TIMEOUT, operation).await;
                });
            }
        });
    }
}

/// A retained mobile endpoint and multiplexed connection. Construct only after opt-in.
pub struct RemoteClient {
    endpoint: Endpoint,
    expected: EndpointId,
    config: RemoteConfig,
    connection: Mutex<Option<Connection>>,
}
/// Coarse path information only. A public-looking address does not prove
/// that a route is independent of an overlay, VPN, NAT, or tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Unknown,
    Loopback,
    PrivateIp,
    SharedIp,
    OtherIp,
    Relay,
}

fn ip_route(ip: std::net::IpAddr) -> Route {
    use std::net::IpAddr;
    match ip.to_canonical() {
        a if a.is_loopback() => Route::Loopback,
        IpAddr::V4(v) if v.octets()[0] == 100 && (64..=127).contains(&v.octets()[1]) => {
            Route::SharedIp
        }
        IpAddr::V4(v) if v.is_private() || v.is_link_local() => Route::PrivateIp,
        IpAddr::V6(v) if v.is_unique_local() || v.is_unicast_link_local() => Route::PrivateIp,
        _ => Route::OtherIp,
    }
}

/// Snapshot of the selected application path. No peer address or identity leaves this API.
pub fn selected_route(connection: &Connection) -> Route {
    let paths = connection.paths();
    let mut chosen = paths.iter().filter(|p| p.is_selected());
    let Some(p) = chosen.next() else {
        return Route::Unknown;
    };
    if chosen.next().is_some() {
        return Route::Unknown;
    }
    if p.is_relay() {
        return Route::Relay;
    }
    match p.remote_addr() {
        iroh::TransportAddr::Ip(addr) => ip_route(addr.ip()),
        _ => Route::Unknown,
    }
}

/// Observations at the two boundaries of one successful RPC. A path can
/// also change between the samples. Neither sample represents every packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteObservation {
    pub opened: Route,
    pub received: Route,
}

impl RemoteClient {
    pub fn new(key: &PairKey, config: RemoteConfig) -> Result<Self> {
        let shared = key.0;
        blocking(async move { Self::create(shared, config).await })
    }
    async fn create(shared: [u8; 32], config: RemoteConfig) -> Result<Self> {
        Ok(Self {
            endpoint: endpoint(&shared, Role::Phone, &config).await?,
            expected: identity(&shared, Role::Desktop).public(),
            config,
            connection: Mutex::new(None),
        })
    }
    pub fn request(&self, body: &Value) -> Result<Value> {
        self.request_observed(body).map(|(value, _)| value)
    }
    pub fn request_observed(&self, body: &Value) -> Result<(Value, RouteObservation)> {
        let bytes = encode(body)?;
        blocking(self.exchange(bytes))
    }
    async fn exchange(&self, bytes: Vec<u8>) -> Result<(Value, RouteObservation)> {
        let connection = {
            let mut cached = self.connection.lock().await;
            if cached.as_ref().is_some_and(|c| c.close_reason().is_some()) {
                *cached = None;
            }
            if cached.is_none() {
                let c = tokio::time::timeout(
                    IO_TIMEOUT,
                    self.endpoint
                        .connect(peer_address(self.expected, &self.config), ALPN),
                )
                .await
                .map_err(|_| "Không kết nối được với PC")?
                .map_err(|_| "Không kết nối được với PC")?;
                if !authenticated(&c, self.expected) {
                    c.close(1u32.into(), b"unauthorized");
                    return Err(AUTH.into());
                }
                *cached = Some(c);
            }
            cached.as_ref().unwrap().clone()
        };
        let operation = async {
            let (mut send, mut recv) = connection
                .open_bi()
                .await
                .map_err(|_| "Chưa gửi được yêu cầu")?;
            let opened = selected_route(&connection);
            transmit(&mut send, &bytes).await?;
            let value = receive(&mut recv)
                .await
                .map_err(|_| UNCERTAIN.to_string())?;
            let received = selected_route(&connection);
            Ok((value, RouteObservation { opened, received }))
        };
        tokio::time::timeout(IO_TIMEOUT, operation)
            .await
            .map_err(|_| UNCERTAIN.to_string())?
    }
    pub fn close(&self) -> Result<()> {
        blocking(async {
            self.endpoint.close().await;
            Ok(())
        })
    }
    pub fn network_change(&self) -> Result<()> {
        blocking(async {
            self.endpoint.network_change().await;
            Ok(())
        })
    }
}
impl Drop for RemoteClient {
    fn drop(&mut self) {
        let endpoint = self.endpoint.clone();
        if let Ok(runtime) = runtime() {
            runtime.spawn(async move {
                endpoint.close().await;
            });
        }
    }
}
type Clients = Mutex<HashMap<[u8; 32], Arc<RemoteClient>>>;
fn clients() -> &'static Clients {
    static CLIENTS: OnceLock<Clients> = OnceLock::new();
    CLIENTS.get_or_init(Mutex::default)
}
/// Explicit opt-in request using public community services. A single retained endpoint per key.
/// No request replay, including after a stream/write/response error.
pub fn request(key: &PairKey, body: &Value) -> Result<Value> {
    request_observed(key, body).map(|(value, _)| value)
}
/// The same cached, single-send RPC with local route observations.
pub fn request_observed(key: &PairKey, body: &Value) -> Result<(Value, RouteObservation)> {
    let shared = key.0;
    let bytes = encode(body)?;
    let cache_key = blake3::derive_key("PeerLink QUIC v1 local client cache", &shared);
    blocking(async move {
        let client = {
            let mut clients = clients().lock().await;
            if let Some(c) = clients.get(&cache_key) {
                c.clone()
            } else {
                if clients.len() >= 8 {
                    return Err("Cần ngắt bớt các PC đã ghép đôi".into());
                }
                let c = Arc::new(RemoteClient::create(shared, RemoteConfig::Community).await?);
                clients.insert(cache_key, c.clone());
                c
            }
        };
        client.exchange(bytes).await
    })
}
/// Remove a cached mobile endpoint when unpairing; never send anything to the application handler.
pub fn forget(key: &PairKey) -> Result<()> {
    let cache_key = blake3::derive_key("PeerLink QUIC v1 local client cache", &key.0);
    blocking(async move {
        if let Some(c) = clients().lock().await.remove(&cache_key) {
            c.endpoint.close().await;
        }
        Ok(())
    })
}
/// ConnectivityManager callback for a previously created cached mobile endpoint.
/// Does not create an endpoint, send an application operation, or replay an uncertain request.
pub fn network_change(key: &PairKey) -> Result<()> {
    let cache_key = blake3::derive_key("PeerLink QUIC v1 local client cache", &key.0);
    blocking(async move {
        let client = clients().lock().await.get(&cache_key).cloned();
        if let Some(c) = client {
            c.endpoint.network_change().await;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;
    fn scoped(code: String) -> PairKey {
        PairKey::new("com.riseon.cockdex", &code).unwrap()
    }
    fn key() -> PairKey {
        scoped(URL_SAFE_NO_PAD.encode([42u8; 32]))
    }
    fn direct(desktop: Option<SocketAddr>) -> RemoteConfig {
        RemoteConfig::Direct {
            bind: (Ipv4Addr::LOCALHOST, 0).into(),
            desktop,
        }
    }
    #[test]
    fn identities_are_stable_role_separated_and_legacy_compatible() {
        let key = key();
        let mut legacy = vec![7u8; 16];
        legacy.extend_from_slice(&[42u8; 32]);
        assert_ne!(desktop_id(&key).unwrap(), phone_id(&key).unwrap());
        assert_eq!(
            desktop_id(&key).unwrap(),
            desktop_id(&scoped(URL_SAFE_NO_PAD.encode(legacy))).unwrap()
        );
        assert!(PairKey::new("com.riseon.abook", "invalid").is_err());
    }
    #[test]
    fn default_is_disabled_and_does_not_bind() {
        assert!(RemoteHost::start_with_config(&key(), |v| v, RemoteConfig::default()).is_err());
        assert!(RemoteClient::new(&key(), RemoteConfig::default()).is_err());
    }
    #[test]
    fn bounds_are_enforced_before_any_connection() {
        let value = Value::String("a".repeat(MAX_BODY));
        assert!(encode(&value).is_err());
    }
    #[test]
    fn actual_loopback_roundtrip_reuses_connection_and_closes() {
        for (ip, expected) in [
            ("100.63.255.255", Route::OtherIp),
            ("100.64.0.0", Route::SharedIp),
            ("::ffff:100.127.255.255", Route::SharedIp),
            ("100.128.0.0", Route::OtherIp),
            ("fd00::1", Route::PrivateIp),
        ] {
            assert_eq!(ip_route(ip.parse().unwrap()), expected);
        }
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let host = RemoteHost::start_with_config(
            &key(),
            move |v| {
                seen.fetch_add(1, Ordering::SeqCst);
                json!({"reply":v})
            },
            direct(None),
        )
        .unwrap();
        let addr = host
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        assert!(addr.ip().is_loopback());
        let client = RemoteClient::new(&key(), direct(Some(addr))).unwrap();
        for i in 0..3 {
            assert_eq!(
                client.request(&json!({"n":i})).unwrap(),
                json!({"reply":{"n":i}})
            );
        }
        let first =
            blocking(async { Ok(client.connection.lock().await.as_ref().unwrap().stable_id()) })
                .unwrap();
        assert!(client.request(&json!("again")).is_ok());
        let second =
            blocking(async { Ok(client.connection.lock().await.as_ref().unwrap().stable_id()) })
                .unwrap();
        assert_eq!(first, second);
        assert_eq!(count.load(Ordering::SeqCst), 4);
        host.close().unwrap();
        client.close().unwrap();
    }
    #[test]
    fn wrong_key_cannot_dispatch() {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let host = RemoteHost::start_with_config(
            &key(),
            move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                json!(true)
            },
            direct(None),
        )
        .unwrap();
        let addr = host
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        let wrong = RemoteClient::new(
            &scoped(URL_SAFE_NO_PAD.encode([43u8; 32])),
            direct(Some(addr)),
        )
        .unwrap();
        assert!(wrong.request(&json!("forbidden")).is_err());
        assert_eq!(count.load(Ordering::SeqCst), 0);
        host.close().unwrap();
        wrong.close().unwrap();
    }
    #[test]
    fn two_pairs_are_independent_and_cross_pair_cannot_dispatch() {
        let key_a = key();
        let key_b = PairKey::new("com.riseon.abook", &URL_SAFE_NO_PAD.encode([42u8; 32])).unwrap();
        assert_ne!(desktop_id(&key_a).unwrap(), desktop_id(&key_b).unwrap());
        let host_a = RemoteHost::start_with_config(&key_a, |_| json!("A"), direct(None)).unwrap();
        let host_b = RemoteHost::start_with_config(&key_b, |_| json!("B"), direct(None)).unwrap();
        let addr_a = host_a
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        let addr_b = host_b
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        assert_ne!(addr_a, addr_b);
        assert_ne!(host_a.endpoint_id(), host_b.endpoint_id());
        let a = RemoteClient::new(&key_a, direct(Some(addr_a))).unwrap();
        let b = RemoteClient::new(&key_b, direct(Some(addr_b))).unwrap();
        assert_eq!(a.request(&json!(1)).unwrap(), json!("A"));
        assert_eq!(b.request(&json!(1)).unwrap(), json!("B"));
        let cross = RemoteClient::new(&key_a, direct(Some(addr_b))).unwrap();
        assert!(cross.request(&json!("cross-pair")).is_err());
        cross.close().unwrap();
        host_a.close().unwrap();
        drop(host_a);
        a.close().unwrap();
        assert_eq!(b.request(&json!(2)).unwrap(), json!("B"));
        host_b.close().unwrap();
        b.close().unwrap();
    }
    #[test]
    fn oversized_response_is_uncertain_and_never_replays_handler() {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let host = RemoteHost::start_with_config(
            &key(),
            move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Value::String("x".repeat(MAX_BODY))
            },
            direct(None),
        )
        .unwrap();
        let addr = host
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        let client = RemoteClient::new(&key(), direct(Some(addr))).unwrap();
        assert_eq!(
            client.request(&json!("one operation")).unwrap_err(),
            UNCERTAIN
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
        host.close().unwrap();
        client.close().unwrap();
    }
    #[test]
    fn impostor_phone_and_wrong_alpn_cannot_dispatch() {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let host = RemoteHost::start_with_config(
            &key(),
            move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                json!(true)
            },
            direct(None),
        )
        .unwrap();
        let address = host.endpoint.addr();
        blocking(async {
            let rogue = endpoint(&[99u8; 32], Role::Phone, &direct(None)).await?;
            let conn = rogue
                .connect(address.clone(), ALPN)
                .await
                .map_err(|_| "test connection")?;
            let attempt = async {
                let (mut tx, mut rx) = conn.open_bi().await.map_err(|_| "closed")?;
                transmit(&mut tx, b"true").await?;
                receive(&mut rx).await
            };
            assert!(
                tokio::time::timeout(Duration::from_secs(3), attempt)
                    .await
                    .is_ok_and(|v| v.is_err())
            );
            rogue.close().await;
            let good = endpoint(&key().0, Role::Phone, &direct(None)).await?;
            assert!(good.connect(address, b"wrong-alpn/1").await.is_err());
            good.close().await;
            Ok(())
        })
        .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 0);
        host.close().unwrap();
    }
    fn measurements(name: &str, host: &RemoteHost, client: &RemoteClient) {
        let _ = host;
        client.request(&json!("warmup")).unwrap();
        let mut rtt = Vec::new();
        for _ in 0..32 {
            let t = std::time::Instant::now();
            let (_, route) = client.request_observed(&json!("ping")).unwrap();
            let expected = if name == "direct_loopback" {
                Route::Loopback
            } else {
                Route::Relay
            };
            assert_eq!(route.opened, expected);
            assert_eq!(route.received, expected);
            rtt.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        rtt.sort_by(f64::total_cmp);
        let body = Value::String("x".repeat(1024 * 1024));
        let bytes = encode(&body).unwrap().len();
        let start = std::time::Instant::now();
        for _ in 0..8 {
            assert_eq!(client.request(&body).unwrap(), body);
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "{name}: small_json_rtt_p50_ms={:.3} p95_ms={:.3} bidirectional_payload_mib_s={:.3} operations=8 payload_bytes={} elapsed_s={:.3}",
            rtt[16],
            rtt[30],
            bytes as f64 * 16.0 / (1024.0 * 1024.0) / secs,
            bytes,
            secs
        );
    }
    #[test]
    #[ignore = "explicit isolated benchmark; binds only loopback, no public relays"]
    fn benchmark_direct_and_local_relay() {
        let host = RemoteHost::start_with_config(&key(), |v| v, direct(None)).unwrap();
        let addr = host
            .direct_addresses()
            .into_iter()
            .find(|a| a.is_ipv4())
            .unwrap();
        let client = RemoteClient::new(&key(), direct(Some(addr))).unwrap();
        measurements("direct_loopback", &host, &client);
        host.close().unwrap();
        client.close().unwrap();

        let server = blocking(async {
            let mut config = iroh_relay::server::ServerConfig::default();
            config.relay = Some(iroh_relay::server::RelayConfig::new((
                Ipv4Addr::LOCALHOST,
                0,
            )));
            iroh_relay::server::Server::spawn(config)
                .await
                .map_err(|_| "local relay spawn".into())
        })
        .unwrap();
        let config = RemoteConfig::LocalRelayOnly {
            url: format!("http://{}", server.http_addr().unwrap()),
        };
        let host = RemoteHost::start_with_config(&key(), |v| v, config.clone()).unwrap();
        let client = RemoteClient::new(&key(), config).unwrap();
        assert!(host.direct_addresses().is_empty());
        blocking(async {
            tokio::time::timeout(Duration::from_secs(5), host.endpoint.online())
                .await
                .map_err(|_| "host not online")?;
            tokio::time::timeout(Duration::from_secs(5), client.endpoint.online())
                .await
                .map_err(|_| "client not online")?;
            Ok(())
        })
        .unwrap();
        measurements("local_relay_only", &host, &client);
        host.close().unwrap();
        client.close().unwrap();
        blocking(async {
            server
                .shutdown()
                .await
                .map_err(|_| "local relay shutdown".into())
        })
        .unwrap();
    }
}
