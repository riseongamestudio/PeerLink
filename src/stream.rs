//! Opt-in binary sessions. The application owns framing, access checks, range
//! validation and durable revocation. No requests are retried by this module.
use super::{
    AUTH, IO_TIMEOUT, PairKey, RemoteConfig, Result, Role, bind_protocol_with_transport, identity,
    peer_address,
};
use iroh::{Endpoint, EndpointId, endpoint::Connection};
use std::net::SocketAddr;
use tokio::time::timeout;

pub const ALPN: &[u8] = b"peerlink/stream/1";

/// Exactly one application-scoped peer. Roles describe the direction of dialing,
/// not the operating system. The stream identity is separate from RPC.
pub struct StreamEndpoint {
    endpoint: Endpoint,
    expected: EndpointId,
    config: RemoteConfig,
    listener: bool,
}

impl StreamEndpoint {
    pub async fn listen(key: &PairKey, config: RemoteConfig) -> Result<Self> {
        Self::bind(key, config, true, None).await
    }
    pub async fn dialer(key: &PairKey, config: RemoteConfig) -> Result<Self> {
        Self::bind(key, config, false, None).await
    }
    /// Explicit transport tuning for this endpoint only; RPC and default stream endpoints
    /// retain iroh defaults. Authentication, ALPN and path policy are unchanged.
    pub async fn listen_with_transport(
        key: &PairKey,
        config: RemoteConfig,
        transport: iroh::endpoint::QuicTransportConfig,
    ) -> Result<Self> {
        Self::bind(key, config, true, Some(transport)).await
    }
    pub async fn dialer_with_transport(
        key: &PairKey,
        config: RemoteConfig,
        transport: iroh::endpoint::QuicTransportConfig,
    ) -> Result<Self> {
        Self::bind(key, config, false, Some(transport)).await
    }
    async fn bind(
        key: &PairKey,
        config: RemoteConfig,
        listener: bool,
        transport: Option<iroh::endpoint::QuicTransportConfig>,
    ) -> Result<Self> {
        let material = blake3::derive_key("PeerLink stream v1 pairing", &key.0);
        let (local, remote) = if listener {
            (Role::Desktop, Role::Phone)
        } else {
            (Role::Phone, Role::Desktop)
        };
        if !listener && matches!(config, RemoteConfig::Direct { desktop: None, .. }) {
            return Err("Direct dialer requires a peer address".into());
        }
        let endpoint =
            bind_protocol_with_transport(&material, local, &config, ALPN, transport).await?;
        Ok(Self {
            endpoint,
            expected: identity(&material, remote).public(),
            config,
            listener,
        })
    }
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }
    fn check(&self, conn: Connection) -> Result<Connection> {
        if conn.remote_id() != self.expected || conn.alpn() != ALPN {
            conn.close(1u32.into(), b"unauthorized");
            return Err(AUTH.into());
        }
        Ok(conn)
    }
    /// Wait for one incoming attempt. On rejection the application may accept
    /// the next attempt. Only the handshake has a timeout.
    pub async fn accept(&self) -> Result<Connection> {
        if !self.listener {
            return Err("Not a listener".into());
        }
        let incoming = self.endpoint.accept().await.ok_or("Listener closed")?;
        let conn = timeout(IO_TIMEOUT, incoming)
            .await
            .map_err(|_| "Handshake timeout")?
            .map_err(|_| "Handshake failed")?;
        self.check(conn)
    }
    pub async fn connect(&self) -> Result<Connection> {
        self.dial(&[]).await.map(|(connection, _)| connection)
    }

    /// Allow a newly started peer time to publish its address. Only a missing
    /// address is retried, before a handshake or any stream data. The second
    /// value counts retries. All attempts share the normal connection deadline.
    /// Dropping the future cancels the wait. No retry task is spawned.
    pub async fn connect_with_discovery(&self) -> Result<(Connection, usize)> {
        self.dial(&[500, 1000, 2000, 4000, 8000]).await
    }

    async fn dial(&self, delays_ms: &[u64]) -> Result<(Connection, usize)> {
        use iroh::endpoint::{ConnectError, ConnectWithOptsError};
        use tokio::time::{Duration, sleep};
        if self.listener {
            return Err("Not a dialer".into());
        }
        let addr = peer_address(self.expected, &self.config);
        timeout(IO_TIMEOUT, async {
            let mut retries = 0;
            loop {
                match self.endpoint.connect(addr.clone(), ALPN).await {
                    Ok(conn) => return self.check(conn).map(|conn| (conn, retries)),
                    Err(ConnectError::Connect {
                        source: ConnectWithOptsError::NoAddress { .. },
                        ..
                    }) if retries < delays_ms.len() => {
                        sleep(Duration::from_millis(delays_ms[retries])).await;
                        retries += 1;
                    }
                    Err(_) => return Err("Connection failed".into()),
                }
            }
        })
        .await
        .map_err(|_| "Connection timeout")?
    }
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
    }
    /// Close active sessions before dropping the app's stored pairing.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    fn local(desktop: Option<SocketAddr>) -> RemoteConfig {
        RemoteConfig::Direct {
            bind: "127.0.0.1:0".parse().unwrap(),
            desktop,
        }
    }
    #[tokio::test]
    async fn tuned_stream_endpoint_preserves_auth_and_default_rpc_is_unchanged() {
        let key = PairKey::new(
            "org.example.transport-test",
            &URL_SAFE_NO_PAD.encode([91; 32]),
        )
        .unwrap();
        let tuned = || {
            iroh::endpoint::QuicTransportConfig::builder()
                .send_window(131072)
                .keep_alive_interval(std::time::Duration::from_secs(3))
                .build()
        };
        let server = StreamEndpoint::listen_with_transport(&key, local(None), tuned())
            .await
            .unwrap();
        let client = StreamEndpoint::dialer_with_transport(
            &key,
            local(Some(server.bound_sockets()[0])),
            tuned(),
        )
        .await
        .unwrap();
        let (client_conn, server_conn) = tokio::join!(client.connect(), server.accept());
        let (client_conn, server_conn) = (client_conn.unwrap(), server_conn.unwrap());
        assert_eq!(client_conn.alpn(), ALPN);
        assert_eq!(server_conn.alpn(), ALPN);
        let send = async {
            let mut tx = client_conn.open_uni().await.unwrap();
            tx.write_all(b"tuned endpoint").await.unwrap();
            tx.finish().unwrap();
            tx.stopped().await.unwrap();
        };
        let receive = async {
            let mut rx = server_conn.accept_uni().await.unwrap();
            assert_eq!(rx.read_to_end(64).await.unwrap(), b"tuned endpoint");
        };
        tokio::join!(send, receive);
        // RPC retains its independent ALPN and default builder path.
        let rpc = super::super::endpoint(&key.0, Role::Desktop, &local(None))
            .await
            .unwrap();
        assert!(client.endpoint.connect(rpc.addr(), ALPN).await.is_err());
        tokio::join!(client.close(), server.close(), rpc.close());
    }

    #[tokio::test]
    #[ignore = "explicit public community relay opt-in smoke test; may contact discovery/relay services"]
    async fn relay_only_has_no_ip_sockets_without_connecting_or_sending() {
        let key =
            PairKey::new("org.example.relay-test", &URL_SAFE_NO_PAD.encode([92; 32])).unwrap();
        let endpoint = StreamEndpoint::listen(&key, RemoteConfig::RelayOnly)
            .await
            .unwrap();
        assert!(endpoint.bound_sockets().is_empty());
        endpoint.close().await;
    }
    #[tokio::test]
    async fn independent_streams_reject_cross_app_and_survive_other_close() {
        let code = URL_SAFE_NO_PAD.encode([11; 32]);
        let a = PairKey::new("com.riseon.abook", &code).unwrap();
        let b = PairKey::new("com.riseon.cockdex", &code).unwrap();
        assert!(
            StreamEndpoint::listen(&a, RemoteConfig::Disabled)
                .await
                .is_err()
        );
        let sa = StreamEndpoint::listen(&a, local(None)).await.unwrap();
        let sb = StreamEndpoint::listen(&b, local(None)).await.unwrap();
        let ca = StreamEndpoint::dialer(&a, local(Some(sa.bound_sockets()[0])))
            .await
            .unwrap();
        let cb = StreamEndpoint::dialer(&b, local(Some(sb.bound_sockets()[0])))
            .await
            .unwrap();
        let target = peer_address(sa.endpoint.id(), &ca.config);
        let (wrong, rejected) = tokio::join!(cb.endpoint.connect(target, ALPN), sa.accept());
        drop(wrong);
        assert_eq!(rejected.unwrap_err(), AUTH);
        assert!(sa.connect_with_discovery().await.is_err());
        let (ac, asrv, bc, bsrv) = tokio::join!(
            ca.connect_with_discovery(),
            sa.accept(),
            cb.connect(),
            sb.accept()
        );
        let (ac, retries) = ac.unwrap();
        assert_eq!(retries, 0);
        let (ac, asrv, bc, bsrv) = (ac, asrv.unwrap(), bc.unwrap(), bsrv.unwrap());
        assert_ne!(ac.remote_id(), bc.remote_id());
        assert_ne!(ac.remote_id(), identity(&a.0, Role::Desktop).public());
        sa.close().await;
        timeout(IO_TIMEOUT, ac.closed()).await.unwrap();
        drop(asrv);
        let mut tx = bc.open_uni().await.unwrap();
        tx.write_all(b"still paired").await.unwrap();
        tx.finish().unwrap();
        let mut rx = timeout(IO_TIMEOUT, bsrv.accept_uni())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.read_to_end(12).await.unwrap(), b"still paired");
        tokio::join!(ca.close(), cb.close(), sb.close());
    }
}
