use std::convert::Infallible;
use std::fs;
use std::io::{self, BufRead};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use efferian_protocol::{API_CONTRACT_VERSION, HEADER_CONTRACT_VERSION, NodeId};
use futures_util::future::BoxFuture;
use reqwest::{Client, StatusCode};
use rusqlite::{Connection, OpenFlags};
use tokio::net::TcpStream;
use tokio::sync::mpsc as async_mpsc;
use tokio::time::{Instant, sleep, timeout};

use super::super::serve_running;
use crate::config::Config;
use crate::http::AppState;
use crate::node_bridge::{BridgeCloseReason, NodeDispatcher, NodeLiveStatus};
use crate::operations;
use crate::storage::{
    OpenMode, ShutdownReport, StorageClock, StorageError, SystemStorageClock, WriteTxError,
    acquire_state_lock,
};
use crate::test_support::{TestDir, TestResult};

const WAIT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(10);
const CHILD_DIRECTORY: &str = "EFFERIAN_HUB_TEST_SHUTDOWN_DIRECTORY";
const CHILD_FAULT: &str = "EFFERIAN_HUB_TEST_SHUTDOWN_FAULT";

struct NodeFixture;

impl NodeDispatcher for NodeFixture {
    fn live_status(&self, _: NodeId) -> NodeLiveStatus {
        NodeLiveStatus::Ready
    }

    fn online_nodes_count(&self) -> usize {
        1
    }

    fn close_session(&self, _: NodeId, _: u64, _: BridgeCloseReason) {}

    fn begin_shutdown(&self) {
        eprintln!("fixture node stopping");
    }

    fn shutdown_graceful(&self, flush_receipts: bool) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            eprintln!("fixture node shutdown flush={flush_receipts}");
        })
    }
}

fn wait_in_storage_thread(path: &Path) -> io::Result<()> {
    let deadline = std::time::Instant::now() + WAIT;
    while !path.try_exists()? {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "release signal timed out",
            ));
        }
        std::thread::sleep(TICK);
    }
    Ok(())
}

async fn wait_for_file(path: &Path) -> io::Result<()> {
    while !path.try_exists()? {
        sleep(TICK).await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_subprocess() -> TestResult {
    let Some(directory) = std::env::var_os(CHILD_DIRECTORY) else {
        return Ok(());
    };
    let directory = PathBuf::from(directory);
    let fatal = std::env::var_os(CHILD_FAULT).is_some();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "fixture TLS provider was already installed")?;
    let interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let config: Config = toml::from_str("listen = \"127.0.0.1:0\"")?;
    let clock: Arc<dyn StorageClock> = Arc::new(SystemStorageClock::new()?);
    let (opened, vault) = operations::open_existing(
        &directory.join("state"),
        OpenMode::Serve,
        &config.storage_config(),
        Arc::clone(&clock),
    )?;
    let (storage, runtime) = opened.start_runtime()?;
    let app = AppState::new(
        storage,
        vault,
        clock,
        Arc::new(config),
        Arc::new(NodeFixture),
    );

    // A real captured reader keeps the storage join pending in both branches
    // until the client has observed the supervisor's transport shutdown.
    let storage = app.storage.clone();
    let release = directory.join("release-reader");
    let reader = tokio::spawn(async move {
        storage
            .read_snapshot(move |conn| {
                conn.query_row("SELECT events_head_seq FROM hub_meta", [], |_| Ok(()))?;
                eprintln!("fixture reader held");
                wait_in_storage_thread(&release)?;
                Ok::<_, StorageError>(())
            })
            .await
    });

    let storage = app.storage.clone();
    let trigger = directory.join("trigger-writer");
    let release = directory.join("release-writer");
    let writer = tokio::spawn(async move {
        timeout(WAIT, wait_for_file(&trigger)).await??;
        storage
            .execute_work(0, move |tx| {
                tx.conn()
                    .execute("UPDATE auth_tokens SET label='accepted-before-stop'", [])?;
                if fatal {
                    tx.on_commit(|| assert_eq!(0, 1, "fixture writer failure"));
                } else {
                    // Hold an accepted write across the termination signal.
                    eprintln!("fixture writer held");
                    assert!(
                        wait_in_storage_thread(&release).is_ok(),
                        "writer release timed out"
                    );
                }
                Ok::<_, WriteTxError<Infallible>>(())
            })
            .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let running = serve_running(app, &runtime, interrupt, terminate).await;
    let report = runtime.shutdown().await;
    reader.await??;
    writer.await??;
    if fatal {
        assert_eq!(
            running.err().map(|error| error.to_string()).as_deref(),
            Some("Hub database writer stopped unexpectedly")
        );
        assert!(matches!(report, ShutdownReport::Failed(_)), "{report:?}");
    } else {
        running.map_err(|error| io::Error::other(error.to_string()))?;
        assert!(matches!(report, ShutdownReport::Complete), "{report:?}");
    }
    Ok(())
}

struct Process {
    child: Child,
    received: async_mpsc::UnboundedReceiver<String>,
    diagnostics: Vec<String>,
}

impl Process {
    fn start(directory: &Path, fatal: bool) -> TestResult<Self> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "cli::tests::shutdown::serve_subprocess",
                "--nocapture",
            ])
            .env(CHILD_DIRECTORY, directory)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if fatal {
            command.env(CHILD_FAULT, "1");
        } else {
            command.env_remove(CHILD_FAULT);
        }
        let mut child = command.spawn()?;
        let stderr = child.stderr.take().ok_or("fixture stderr was not piped")?;
        let (send, received) = async_mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in io::BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            received,
            diagnostics: Vec::new(),
        })
    }

    async fn observe(&mut self, prefix: &str) -> TestResult<String> {
        let received = timeout(WAIT, async {
            if let Some(found) = self
                .diagnostics
                .iter()
                .find_map(|line| line.strip_prefix(prefix))
            {
                return Some(found.to_owned());
            }
            while let Some(line) = self.received.recv().await {
                let found = line.strip_prefix(prefix).map(str::to_owned);
                self.diagnostics.push(line);
                if found.is_some() {
                    return found;
                }
            }
            None
        })
        .await;
        let Ok(Some(found)) = received else {
            return Err(format!("missing {prefix:?}: {:?}", self.diagnostics).into());
        };
        Ok(found)
    }

    fn signal(&self, name: &str) -> TestResult {
        // POSIX kill names keep the test portable across Unix signal numbers.
        let status = Command::new("sh")
            .args([
                "-c",
                "kill -s \"$1\" \"$2\"",
                "sh",
                name,
                &self.child.id().to_string(),
            ])
            .status()?;
        assert!(status.success(), "could not signal fixture child");
        Ok(())
    }

    async fn finish(&mut self) -> TestResult {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                while let Some(line) = timeout(WAIT, self.received.recv()).await? {
                    self.diagnostics.push(line);
                }
                assert!(status.success(), "{status}: {:?}", self.diagnostics);
                return Ok(());
            }
            assert!(
                Instant::now() < deadline,
                "fixture did not stop: {:?}",
                self.diagnostics
            );
            sleep(TICK).await;
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn check_durable_shutdown(directory: &Path, fatal: bool) -> TestResult {
    let _lock = acquire_state_lock(directory)?;
    if !fatal {
        match fs::metadata(directory.join("hub.sqlite3-wal")) {
            Ok(metadata) => assert_eq!(metadata.len(), 0),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let conn = Connection::open_with_flags(
        directory.join("hub.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let label: String = conn.query_row("SELECT label FROM auth_tokens", [], |row| row.get(0))?;
    assert_eq!(label, "accepted-before-stop");
    Ok(())
}

async fn exercise_supervisor(signal: Option<&str>) -> TestResult {
    let fatal = signal.is_none();
    let fixture = TestDir::new("supervisor")?;
    let directory = fixture.join("state");
    let token_path = fixture.join("admin-token");
    operations::init(
        &directory,
        "admin",
        &token_path,
        &Config::default().storage_config(),
    )?;
    let token = fs::read_to_string(token_path)?;
    let token = token.trim_end();
    let mut server = Process::start(&fixture.0, fatal)?;
    let addr: SocketAddr = server.observe("Hub listening on ").await?.parse()?;
    server.observe("fixture reader held").await?;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = Client::builder().no_proxy().timeout(WAIT).build()?;
    let stream = client
        .get(format!("http://{addr}/v1/events/stream"))
        .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION)
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(stream.status(), StatusCode::OK);

    fs::write(fixture.join("trigger-writer"), [])?;
    if let Some(signal) = signal {
        server.observe("fixture writer held").await?;
        server.signal(signal)?;
    }
    server.observe("fixture node stopping").await?;
    assert!(stream.bytes().await?.is_empty());
    if !fatal {
        fs::write(fixture.join("release-writer"), [])?;
    }
    assert_eq!(
        server.observe("fixture node shutdown flush=").await?,
        (!fatal).to_string()
    );
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "HTTP accept must already be closed"
    );
    assert!(matches!(
        acquire_state_lock(&directory),
        Err(StorageError::Platform(
            efferian_platform::PlatformError::LockContended { .. }
        ))
    ));

    fs::write(fixture.join("release-reader"), [])?;
    server.finish().await?;
    check_durable_shutdown(&directory, fatal)
}

#[tokio::test]
async fn term_and_int_drain_accepted_work_before_checkpoint() -> TestResult {
    exercise_supervisor(Some("TERM")).await?;
    exercise_supervisor(Some("INT")).await
}

#[tokio::test]
async fn writer_failure_notifies_the_supervisor_while_readers_drain() -> TestResult {
    exercise_supervisor(None).await
}
