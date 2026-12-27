use efferian_protocol::{HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID, HistoryId};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    fs, io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

use super::{Fixture, read_headers, run, utf8};

#[derive(Default)]
struct Traffic {
    infos: AtomicUsize,
    exchanges: AtomicUsize,
    upgrades: AtomicUsize,
    last_status: AtomicUsize,
}

pub struct TlsProxy {
    pub ca: PathBuf,
    pub url: String,
    mode: watch::Sender<Mode>,
    traffic: Arc<Traffic>,
    task: JoinHandle<()>,
}

#[derive(Clone, Copy)]
pub enum Mode {
    Pass,
    Offline,
    Forbidden,
    RateLimited,
    HistoryMismatch,
    ContractMismatch,
    Peer(SocketAddr),
}

impl TlsProxy {
    pub async fn start(fixture: &Fixture, upstream: SocketAddr) -> Self {
        let ca = fixture.path("ca.pem");
        let ca_key = fixture.path("ca-key.pem");
        let leaf = fixture.path("leaf.pem");
        let leaf_key = fixture.path("leaf-key.pem");
        let request = fixture.path("request.pem");
        let extensions = fixture.path("tls-ext.cnf");
        fs::write(
            &extensions,
            "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        run(
            "openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=Efferian test CA",
                "-keyout",
                utf8(&ca_key),
                "-out",
                utf8(&ca),
                "-addext",
                "basicConstraints=critical,CA:TRUE",
            ],
        )
        .await;
        run(
            "openssl",
            &[
                "req",
                "-new",
                "-newkey",
                "ed25519",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
                utf8(&leaf_key),
                "-out",
                utf8(&request),
            ],
        )
        .await;
        run(
            "openssl",
            &[
                "x509",
                "-req",
                "-in",
                utf8(&request),
                "-CA",
                utf8(&ca),
                "-CAkey",
                utf8(&ca_key),
                "-set_serial",
                "2",
                "-days",
                "2",
                "-extfile",
                utf8(&extensions),
                "-out",
                utf8(&leaf),
            ],
        )
        .await;
        let cert = CertificateDer::from_pem_file(&leaf).unwrap();
        let key = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/efferian",
            listener.local_addr().unwrap().port()
        );
        let (mode, modes) = watch::channel(Mode::Pass);
        let traffic = Arc::new(Traffic::default());
        let counters = traffic.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    stream = listener.accept() => {
                        let (stream, _) = stream.unwrap();
                        connections.spawn(proxy(stream, tls.clone(), upstream, modes.clone(), counters.clone()));
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            ca,
            url,
            mode,
            traffic,
            task,
        }
    }

    pub fn set(&self, mode: Mode) {
        self.mode.send_replace(mode);
    }

    pub fn infos(&self) -> usize {
        self.traffic.infos.load(Ordering::Relaxed)
    }

    pub fn exchanges(&self) -> usize {
        self.traffic.exchanges.load(Ordering::Relaxed)
    }

    pub fn upgrades(&self) -> usize {
        self.traffic.upgrades.load(Ordering::Relaxed)
    }

    pub fn last_status(&self) -> usize {
        self.traffic.last_status.load(Ordering::Relaxed)
    }
}

impl Drop for TlsProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn proxy(
    stream: TcpStream,
    tls: TlsAcceptor,
    upstream: SocketAddr,
    mut modes: watch::Receiver<Mode>,
    traffic: Arc<Traffic>,
) -> io::Result<()> {
    let mut tls = tls.accept(stream).await?;
    let request = read_headers(&mut tls).await?;
    let mut header = request.lines();
    let line = header.next().unwrap();
    let has = |name: &str| {
        header.clone().any(|line| {
            line.split_once(':')
                .is_some_and(|(key, _)| key.eq_ignore_ascii_case(name))
        })
    };
    let pinned = has("authorization")
        && has(HEADER_HUB_ID)
        && has(HEADER_HISTORY_ID)
        && has(HEADER_CONTRACT_VERSION);
    let upgrade = match line {
        "GET /efferian/v1/info HTTP/1.1" if !has("authorization") => {
            traffic.infos.fetch_add(1, Ordering::Relaxed);
            false
        }
        "POST /efferian/v1/enrollment/exchange HTTP/1.1" if pinned => {
            traffic.exchanges.fetch_add(1, Ordering::Relaxed);
            false
        }
        "GET /efferian/v1/bridge/connect HTTP/1.1" if pinned && has("upgrade") => {
            traffic.upgrades.fetch_add(1, Ordering::Relaxed);
            true
        }
        _ => return Err(io::Error::other("unexpected Node request")),
    };

    // Only the Upgrade can be intercepted. The same Hub always handles the
    // anonymous preflight and the one-shot enrollment through the TLS prefix.
    let mode = if upgrade {
        *modes.borrow_and_update()
    } else {
        Mode::Pass
    };
    let target = match mode {
        Mode::Peer(address) => address,
        Mode::Forbidden | Mode::Offline | Mode::RateLimited => {
            let (code, reason) = match mode {
                Mode::Forbidden => (403, "Forbidden"),
                Mode::RateLimited => (429, "Too Many Requests"),
                _ => (503, "Service Unavailable"),
            };
            traffic.last_status.store(code, Ordering::Relaxed);
            tls.write_all(
                format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
            return tls.shutdown().await;
        }
        _ => upstream,
    };
    let mut clear = TcpStream::connect(target).await?;
    let mut forwarded = format!("{}\r\n", line.replacen(" /efferian/v1/", " /v1/", 1));
    for field in header.filter(|line| !line.is_empty()) {
        let (name, _) = field.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("host") {
            forwarded.push_str(&format!("Host: {target}"));
        } else if !upgrade && name.eq_ignore_ascii_case("connection") {
            continue;
        } else if matches!(mode, Mode::HistoryMismatch)
            && name.eq_ignore_ascii_case(HEADER_HISTORY_ID)
        {
            forwarded.push_str(&format!("X-Efferian-History: {}", HistoryId::new()));
        } else if matches!(mode, Mode::ContractMismatch)
            && name.eq_ignore_ascii_case(HEADER_CONTRACT_VERSION)
        {
            forwarded.push_str("X-Efferian-Contract: 1");
        } else {
            forwarded.push_str(field);
        }
        forwarded.push_str("\r\n");
    }
    if !upgrade {
        // Each TLS connection carries one request, including the anonymous GET.
        forwarded.push_str("Connection: close\r\n");
    }
    forwarded.push_str("\r\n");
    clear.write_all(forwarded.as_bytes()).await?;
    if upgrade {
        let response = read_headers(&mut clear).await?;
        let code = response
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        traffic.last_status.store(code, Ordering::Relaxed);
        tls.write_all(response.as_bytes()).await?;
        tls.flush().await?;
    }
    tokio::select! {
        _ = modes.changed(), if upgrade => Ok(()),
        result = tokio::io::copy_bidirectional(&mut tls, &mut clear) => result.map(|_| ()),
    }
}
