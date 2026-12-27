#![allow(
    dead_code,
    reason = "HTTP fixtures are shared by the binary test targets"
)]

use std::{
    collections::BTreeMap,
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use efferian_protocol::{HistoryId, HubId, PrincipalId, ProblemDetails};
use serde_json::{Value, json};
use uuid::Uuid;

pub type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const TEST_TOKEN: &str = "cli-test-bearer";

pub struct Request {
    pub method: String,
    pub url: url::Url,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn query(&self) -> BTreeMap<String, String> {
        self.url.query_pairs().into_owned().collect()
    }

    pub fn json(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

pub struct Reply {
    status: &'static str,
    media_type: &'static str,
    body: Vec<u8>,
    interrupted: bool,
    before_write: Option<Box<dyn FnOnce() -> io::Result<()> + Send>>,
}

impl Reply {
    pub fn info(hub_id: HubId, history_id: HistoryId) -> TestResult<Self> {
        Self::json(
            "200 OK",
            &json!({
                "hub_id": hub_id, "history_id": history_id, "contract_version": 2, "version": "0.1.0"
            }),
        )
    }

    pub fn json(status: &'static str, value: &Value) -> TestResult<Self> {
        Ok(Self {
            status,
            media_type: "application/json",
            body: serde_json::to_vec(value)?,
            interrupted: false,
            before_write: None,
        })
    }

    pub fn stream(data: &[Value], interrupted: bool) -> TestResult<Self> {
        let mut body = Vec::new();
        for frame in data {
            serde_json::to_writer(&mut body, frame)?;
            body.push(b'\n');
        }
        Ok(Self {
            status: "200 OK",
            media_type: "application/x-ndjson",
            body,
            interrupted,
            before_write: None,
        })
    }

    pub fn incomplete_frame(mut self) -> Self {
        self.body
            .extend_from_slice(br#"{"type":"event","event":{"seq":"#);
        self
    }

    pub fn interrupted(mut self) -> Self {
        self.interrupted = true;
        self
    }

    pub fn problem(status: &'static str, problem: &ProblemDetails) -> TestResult<Self> {
        Ok(Self {
            status,
            media_type: "application/problem+json",
            body: serde_json::to_vec(problem)?,
            interrupted: false,
            before_write: None,
        })
    }

    pub fn before_write(
        mut self,
        callback: impl FnOnce() -> io::Result<()> + Send + 'static,
    ) -> Self {
        self.before_write = Some(Box::new(callback));
        self
    }

    fn write(self, mut stream: TcpStream) -> io::Result<()> {
        if let Some(callback) = self.before_write {
            callback()?;
        }
        let size = self.body.len() + usize::from(self.interrupted);
        write!(
            stream,
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n",
            self.status, self.media_type,
        )?;
        stream.write_all(&self.body)
    }
}

pub struct Harness {
    pub directory: PathBuf,
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub principal_id: PrincipalId,
    listener: TcpListener,
}

impl Harness {
    pub fn new() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let hub_id = HubId::new();
        let history_id = HistoryId::new();
        let directory = std::env::temp_dir().join(format!("efferian-cli-test-{}", Uuid::now_v7()));
        DirBuilder::new().mode(0o700).create(&directory)?;
        let harness = Self {
            directory,
            hub_id,
            history_id,
            principal_id: PrincipalId::new_user(),
            listener,
        };
        let token_file = format!("tok-{}.secret", Uuid::now_v7());
        write_private(&harness.directory.join(&token_file), TEST_TOKEN.as_bytes())?;
        let config = format!(
            "version = 2\ncurrent_context = 'default'\n[contexts.default]\nhub_url = 'http://{}'\nhub_id = '{hub_id}'\nhistory_id = '{history_id}'\ntoken_file = '{token_file}'\ndefault_profile = 'default-profile'\n",
            harness.listener.local_addr()?,
        );
        write_private(&harness.directory.join("config.toml"), config.as_bytes())?;
        Ok(harness)
    }

    pub fn run(&self, args: &[&str], replies: Vec<Reply>) -> TestResult<(Output, Vec<Request>)> {
        self.run_with_input(args, replies, &[])
    }

    pub fn hub_url(&self) -> TestResult<String> {
        Ok(format!("http://{}", self.listener.local_addr()?))
    }

    pub fn info(&self) -> TestResult<Reply> {
        Reply::info(self.hub_id, self.history_id)
    }

    pub fn run_with_input(
        &self,
        args: &[&str],
        replies: Vec<Reply>,
        input: &[u8],
    ) -> TestResult<(Output, Vec<Request>)> {
        self.run_with_io(args, replies, input, Stdio::piped())
    }

    pub fn run_with_io(
        &self,
        args: &[&str],
        replies: Vec<Reply>,
        input: &[u8],
        stdout: Stdio,
    ) -> TestResult<(Output, Vec<Request>)> {
        let mut replies = replies.into_iter();
        self.respond(args, input, stdout, move |_| {
            Ok(replies.next().unwrap_or(Reply {
                status: "500 Unexpected request",
                media_type: "text/plain",
                body: Vec::new(),
                interrupted: false,
                before_write: None,
            }))
        })
    }

    pub fn respond(
        &self,
        args: &[&str],
        input: &[u8],
        stdout: Stdio,
        mut reply: impl FnMut(&Request) -> TestResult<Reply> + Send + 'static,
    ) -> TestResult<(Output, Vec<Request>)> {
        let listener = self.listener.try_clone()?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopping);
        let worker = thread::spawn(move || -> io::Result<Vec<Request>> {
            let mut requests = Vec::new();
            while !stop.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                let request = read_request(&stream)?;
                let response =
                    reply(&request).map_err(|error| io::Error::other(error.to_string()))?;
                requests.push(request);
                response.write(stream)?;
            }
            Ok(requests)
        });
        let output = (|| -> io::Result<Output> {
            let mut child = Command::new(env!("CARGO_BIN_EXE_efferian"))
                .arg("--config-dir")
                .arg(&self.directory)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(stdout)
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take()
                && let Err(error) = stdin.write_all(input)
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
            child.wait_with_output()
        })();
        stopping.store(true, Ordering::Release);
        let requests = worker
            .join()
            .map_err(|_| io::Error::other("test server panicked"))??;
        Ok((output?, requests))
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}

fn read_request(stream: &TcpStream) -> io::Result<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::other("missing method"))?
        .to_owned();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::other("missing path"))?;
    let url = url::Url::parse(&format!("http://127.0.0.1{path}")).map_err(io::Error::other)?;
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::other("truncated request"));
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>())
        .transpose()
        .map_err(io::Error::other)?
        .unwrap_or_default();
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Request {
        method,
        url,
        headers,
        body,
    })
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn output_json(output: &Output) -> TestResult<Value> {
    Ok(serde_json::from_slice(&output.stdout)?)
}
