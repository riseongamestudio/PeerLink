//! Opt-in binary sessions. The application owns framing, access checks, range
//! validation and durable revocation. No requests are retried by this module.
use super::{AUTH, IO_TIMEOUT, PairKey, RemoteConfig, Result, Role, identity, peer_address};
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
        Self::bind(key, config, true).await
    }
    pub async fn listen_with_transport(
        key: &PairKey,
        config: RemoteConfig,
        transport: iroh::endpoint::QuicTransportConfig,
    ) -> Result<Self> {
        Self::bind_with_transport(key, config, true, Some(transport)).await
    }
    pub async fn dialer(key: &PairKey, config: RemoteConfig) -> Result<Self> {
        Self::bind(key, config, false).await
    }
    pub async fn dialer_with_transport(
        key: &PairKey,
        config: RemoteConfig,
        transport: iroh::endpoint::QuicTransportConfig,
    ) -> Result<Self> {
        Self::bind_with_transport(key, config, false, Some(transport)).await
    }
    async fn bind(key: &PairKey, config: RemoteConfig, listener: bool) -> Result<Self> {
        Self::bind_with_transport(key, config, listener, None).await
    }
    async fn bind_with_transport(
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
            super::bind_protocol_with_transport(&material, local, &config, ALPN, transport).await?;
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
        if self.listener {
            return Err("Not a dialer".into());
        }
        let addr = peer_address(self.expected, &self.config);
        let conn = timeout(IO_TIMEOUT, self.endpoint.connect(addr, ALPN))
            .await
            .map_err(|_| "Connection timeout")?
            .map_err(|_| "Connection failed")?;
        self.check(conn)
    }
    /// Connect using the paired identity and retry only while the peer has
    /// not published an address yet. This never retries an established stream
    /// or application request.
    pub async fn connect_with_discovery(&self) -> Result<(Connection, usize)> {
        use iroh::endpoint::{ConnectError, ConnectWithOptsError};
        use tokio::time::{Duration, sleep};
        if self.listener {
            return Err("Not a dialer".into());
        }
        let addr = peer_address(self.expected, &self.config);
        timeout(IO_TIMEOUT, async {
            let delays_ms = [500, 1000, 2000, 4000, 8000];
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
        let (ac, asrv, bc, bsrv) =
            tokio::join!(ca.connect(), sa.accept(), cb.connect(), sb.accept());
        let (ac, asrv, bc, bsrv) = (ac.unwrap(), asrv.unwrap(), bc.unwrap(), bsrv.unwrap());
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
