//! Direct-only synthetic transfer. Never reads or writes a book or prints a secret.
use peerlink::{PairKey, RemoteConfig, stream::StreamEndpoint};
use std::{
    io::{self, Write},
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::time::timeout;

const M: usize = 1024 * 1024;
fn main() {
    let mut args = std::env::args().skip(1);
    let bind: SocketAddr = args
        .next()
        .expect("local IP:port")
        .parse()
        .expect("local socket");
    let desktop = args
        .next()
        .map(|v| v.parse::<SocketAddr>().expect("peer socket"));
    assert!(args.next().is_none() && !bind.ip().is_unspecified());
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    let key =
        PairKey::new("com.riseon.abook", line.trim()).expect("one ephemeral pairing on stdin");
    drop(line);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        timeout(Duration::from_secs(120), run(key, bind, desktop))
            .await
            .expect("probe deadline")
    });
}
async fn run(key: PairKey, bind: SocketAddr, desktop: Option<SocketAddr>) {
    let config = RemoteConfig::Direct { bind, desktop };
    let server = desktop.is_none();
    let ep = if server {
        StreamEndpoint::listen(&key, config).await
    } else {
        StreamEndpoint::dialer(&key, config).await
    }
    .unwrap();
    println!("port {}", ep.bound_sockets()[0].port());
    io::stdout().flush().unwrap();
    let mut data = vec![0u8; 4 * M];
    blake3::Hasher::new()
        .update(b"synthetic-seek-fixture")
        .finalize_xof()
        .fill(&mut data);
    let mut saved = Vec::new();
    for round in 0..2 {
        let c = if server {
            ep.accept().await
        } else {
            ep.connect().await
        }
        .unwrap();
        assert!(c.paths().iter().any(|p| p.is_selected() && p.is_ip()));
        if round == 0 {
            let mut rtt = Vec::new();
            for i in 0..32u8 {
                let start = Instant::now();
                if server {
                    let (mut tx, mut rx) = c.accept_bi().await.unwrap();
                    let x = rx.read_to_end(1).await.unwrap();
                    assert_eq!(x, [i]);
                    tx.write_all(&x).await.unwrap();
                    tx.finish().unwrap();
                } else {
                    let (mut tx, mut rx) = c.open_bi().await.unwrap();
                    tx.write_all(&[i]).await.unwrap();
                    tx.finish().unwrap();
                    assert_eq!(rx.read_to_end(1).await.unwrap(), [i]);
                    rtt.push(start.elapsed().as_micros());
                }
            }
            if !server {
                rtt.sort_unstable();
                println!("rtt_us p50={} p95={}", (rtt[15] + rtt[16]) / 2, rtt[30]);
            }
            for size in [1, 64] {
                let mut buf = vec![0u8; size * M];
                blake3::Hasher::new()
                    .update(b"peerlink-bulk")
                    .finalize_xof()
                    .fill(&mut buf);
                let hash = blake3::hash(&buf);
                for upload in [true, false] {
                    if server != upload {
                        let (mut tx, mut rx) = c.open_bi().await.unwrap();
                        let start = Instant::now();
                        tx.write_all(&buf).await.unwrap();
                        tx.finish().unwrap();
                        assert_eq!(&rx.read_to_end(32).await.unwrap()[..], hash.as_bytes());
                        println!(
                            "sent_mib {} mib_per_second {:.3}",
                            size,
                            size as f64 / start.elapsed().as_secs_f64()
                        );
                    } else {
                        let (mut tx, mut rx) = c.accept_bi().await.unwrap();
                        let bytes = rx.read_to_end(buf.len()).await.unwrap();
                        assert_eq!(bytes.len(), buf.len());
                        let h = blake3::hash(&bytes);
                        assert_eq!(h, hash);
                        tx.write_all(h.as_bytes()).await.unwrap();
                        tx.finish().unwrap();
                    }
                    assert!(c.paths().iter().any(|p| p.is_selected() && p.is_ip()));
                }
            }
        }
        if server {
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            let req = rx.read_to_end(8).await.unwrap();
            let offset = u64::from_le_bytes(req.try_into().unwrap());
            assert_eq!(offset, (round * M) as u64);
            if round == 0 {
                let _ = tx.write_all(&data).await;
                let _ = tx.finish();
            } else {
                tx.write_all(&data[M..]).await.unwrap();
                tx.finish().unwrap();
            }
            c.closed().await;
        } else {
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            tx.write_all(&(saved.len() as u64).to_le_bytes())
                .await
                .unwrap();
            tx.finish().unwrap();
            if round == 0 {
                saved.resize(M, 0);
                rx.read_exact(&mut saved).await.unwrap();
                assert_eq!(saved, &data[..M]);
                c.close(7u32.into(), b"interrupted");
            } else {
                let rest = rx.read_to_end(3 * M).await.unwrap();
                assert_eq!(rest.len(), 3 * M);
                saved.extend(rest);
                assert_eq!(blake3::hash(&saved), blake3::hash(&data));
                c.close(0u32.into(), b"ok");
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }
    ep.close().await;
    println!("verified");
}
