//! External parts of the fixture: the SMTP server, the proxy in front of the courier endpoint, and
//! the Kratos containers.
use super::mail_code::{parse_message, Mail};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// How the SMTP server answers for one recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Rcpt451Once,
    Rcpt451,
    Rcpt550,
    /// The message is taken, but the end of DATA is not answered. Once.
    DataSilentOnce,
}

#[derive(Default)]
pub struct SmtpState {
    rules: HashMap<String, Rule>,
    messages: Vec<Mail>,
    pub connections: usize,
    rcpt: HashMap<String, usize>,
    data: HashMap<String, usize>,
}

pub struct Smtp {
    pub port: u16,
    state: Arc<Mutex<SmtpState>>,
    task: JoinHandle<()>,
}

impl Smtp {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(SmtpState::default()));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                shared.lock().unwrap().connections += 1;
                tokio::spawn(session(socket, shared.clone()));
            }
        });
        Self { port, state, task }
    }

    pub fn set_rule(&self, recipient: &str, rule: Option<Rule>) {
        let mut state = self.state.lock().unwrap();
        match rule {
            Some(rule) => state.rules.insert(recipient.to_ascii_lowercase(), rule),
            None => state.rules.remove(&recipient.to_ascii_lowercase()),
        };
    }

    pub fn mails(&self) -> Vec<Mail> {
        self.state.lock().unwrap().messages.clone()
    }

    pub fn connections(&self) -> usize {
        self.state.lock().unwrap().connections
    }

    pub fn reset_connections(&self) {
        self.state.lock().unwrap().connections = 0;
    }

    pub fn data_count(&self, recipient: &str) -> usize {
        let state = self.state.lock().unwrap();
        *state
            .data
            .get(&recipient.to_ascii_lowercase())
            .unwrap_or(&0)
    }

    /// Recipients of the RCPT commands seen so far.
    pub fn rcpt_recipients(&self) -> Vec<String> {
        self.state.lock().unwrap().rcpt.keys().cloned().collect()
    }
}

impl Drop for Smtp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn session(socket: TcpStream, state: Arc<Mutex<SmtpState>>) {
    let (read, mut write) = socket.into_split();
    let mut lines = BufReader::new(read).lines();
    if write.write_all(b"220 fixture ESMTP\r\n").await.is_err() {
        return;
    }
    let mut recipients: Vec<String> = Vec::new();
    let mut data = None::<String>;
    while let Ok(Some(line)) = lines.next_line().await {
        let answer = if let Some(body) = data.as_mut() {
            if line != "." {
                body.push_str(line.strip_prefix('.').unwrap_or(&line));
                body.push('\n');
                continue;
            }
            let raw = data.take().unwrap();
            let silent = {
                let mut state = state.lock().unwrap();
                let id = format!("smtp-{}", state.messages.len());
                state
                    .messages
                    .push(parse_message(id, recipients.clone(), &raw));
                let mut silent = false;
                for recipient in &recipients {
                    *state.data.entry(recipient.clone()).or_default() += 1;
                    if state.rules.get(recipient) == Some(&Rule::DataSilentOnce) {
                        state.rules.remove(recipient);
                        silent = true;
                    }
                }
                silent
            };
            if silent {
                // Hold the connection without answering until the client gives up.
                while let Ok(Some(_)) = lines.next_line().await {}
                return;
            }
            "250 accepted\r\n"
        } else if line.starts_with("EHLO") {
            "250-fixture\r\n250 8BITMIME\r\n"
        } else if line.starts_with("MAIL FROM") || line.starts_with("RSET") {
            recipients.clear();
            "250 ok\r\n"
        } else if let Some(address) = line.strip_prefix("RCPT TO:") {
            let address = address
                .split(['<', '>'])
                .nth(1)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let mut state = state.lock().unwrap();
            *state.rcpt.entry(address.clone()).or_default() += 1;
            match state.rules.get(&address).copied() {
                Some(Rule::Rcpt451Once) => {
                    state.rules.remove(&address);
                    "451 try again later\r\n"
                }
                Some(Rule::Rcpt451) => "451 try again later\r\n",
                Some(Rule::Rcpt550) => "550 mailbox unavailable\r\n",
                _ => {
                    recipients.push(address);
                    "250 ok\r\n"
                }
            }
        } else if line == "DATA" {
            data = Some(String::new());
            "354 send data\r\n"
        } else if line == "QUIT" {
            let _ = write.write_all(b"221 bye\r\n").await;
            return;
        } else {
            "250 ok\r\n"
        };
        if write.write_all(answer.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// What the proxy does with one delivery of the courier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Forward, then close the connection without an answer.
    CutAfterForward,
    /// Forward, then answer 503.
    UnavailableAfterForward,
    /// Answer 503 without forwarding.
    Refuse,
}

#[derive(Default)]
struct Plan {
    once: VecDeque<Step>,
    always: Option<Step>,
}

#[derive(Debug, Clone)]
pub struct Arrival {
    pub permit_id: Option<String>,
    pub forwarded: bool,
}

#[derive(Default)]
struct ProxyState {
    plans: HashMap<String, Plan>,
    arrivals: Vec<Arrival>,
    /// 400 answers of the courier endpoint.
    rejected: usize,
}

pub struct CourierProxy {
    state: Arc<Mutex<ProxyState>>,
    task: JoinHandle<()>,
}

impl CourierProxy {
    pub async fn start(listen: &str, target: String) -> Self {
        let listener = TcpListener::bind(listen).await.unwrap();
        let state = Arc::new(Mutex::new(ProxyState::default()));
        let shared = state.clone();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(relay(
                    socket,
                    shared.clone(),
                    client.clone(),
                    target.clone(),
                ));
            }
        });
        Self { state, task }
    }

    /// Steps for the next deliveries of `permit_id`; `always` applies after them.
    pub fn plan(&self, permit_id: &str, once: &[Step], always: Option<Step>) {
        self.state.lock().unwrap().plans.insert(
            permit_id.to_string(),
            Plan {
                once: once.iter().copied().collect(),
                always,
            },
        );
    }

    pub fn arrivals(&self) -> Vec<Arrival> {
        self.state.lock().unwrap().arrivals.clone()
    }

    pub fn arrivals_of(&self, permit_id: &str) -> usize {
        self.arrivals()
            .iter()
            .filter(|a| a.permit_id.as_deref() == Some(permit_id))
            .count()
    }

    pub fn rejected(&self) -> usize {
        self.state.lock().unwrap().rejected
    }
}

impl Drop for CourierProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn relay(
    socket: TcpStream,
    state: Arc<Mutex<ProxyState>>,
    client: reqwest::Client,
    target: String,
) {
    let mut reader = BufReader::new(socket);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await.unwrap_or(0) == 0 {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .expect("the courier sends a sized body");
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).await.is_err() {
        return;
    }
    let message: Value = serde_json::from_slice(&body).unwrap_or_default();
    let permit_id = message["permit_id"].as_str().map(str::to_string);
    let step = {
        let mut state = state.lock().unwrap();
        let step = permit_id
            .as_ref()
            .and_then(|id| state.plans.get_mut(id))
            .and_then(|plan| plan.once.pop_front().or(plan.always));
        state.arrivals.push(Arrival {
            permit_id: permit_id.clone(),
            forwarded: step != Some(Step::Refuse),
        });
        step
    };
    let mut status = 503;
    if step != Some(Step::Refuse) {
        let mut request = client.post(format!("{target}{path}")).body(body);
        for name in ["authorization", "content-type"] {
            if let Some(value) = headers.get(name) {
                request = request.header(name, value);
            }
        }
        if let Ok(response) = request.send().await {
            status = response.status().as_u16();
            if status == 400 {
                state.lock().unwrap().rejected += 1;
            }
        }
    }
    match step {
        Some(Step::CutAfterForward) => return,
        Some(Step::UnavailableAfterForward | Step::Refuse) => status = 503,
        None => {}
    }
    let answer = format!("HTTP/1.1 {status} x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = reader.get_mut().write_all(answer.as_bytes()).await;
}

/// The only way the tests start, replace and stop `kratos` and `kratos-courier`.
pub struct KratosProcess {
    engine: String,
    project: String,
    compose: PathBuf,
    runtime: PathBuf,
}

impl KratosProcess {
    pub fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("e2e/registration-enforcement");
        Self {
            engine: std::env::var("REGISTRATION_E2E_ENGINE").unwrap_or_else(|_| "docker".into()),
            project: std::env::var("REGISTRATION_E2E_COMPOSE_PROJECT")
                .expect("REGISTRATION_E2E_COMPOSE_PROJECT"),
            compose: root.join("compose.yml"),
            runtime: root.join("runtime"),
        }
    }

    async fn run(&self, args: &[&str]) -> String {
        let output = tokio::process::Command::new(&self.engine)
            .args(args)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    async fn compose(&self, args: &[&str]) -> String {
        let mut all = vec![
            "compose",
            "-p",
            &self.project,
            "-f",
            self.compose.to_str().unwrap(),
        ];
        all.extend_from_slice(args);
        self.run(&all).await
    }

    /// Replaces the running `kratos` with one that reads `runtime/<config>`.
    pub async fn start(&self, config: &str) {
        std::fs::copy(self.runtime.join(config), self.runtime.join("kratos.json")).unwrap();
        self.compose(&["up", "-d", "--no-deps", "--force-recreate", "kratos"])
            .await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for _ in 0..90 {
            if client
                .get(format!("{}/health/ready", super::PUBLIC))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("Kratos did not start");
    }

    pub async fn start_courier(&self) {
        self.compose(&[
            "up",
            "-d",
            "--no-deps",
            "--force-recreate",
            "kratos-courier",
        ])
        .await;
        let running = self
            .compose(&["ps", "--status", "running", "-q", "kratos-courier"])
            .await;
        assert!(!running.is_empty(), "kratos-courier did not start");
    }

    pub async fn stop_courier(&self) {
        self.compose(&["stop", "kratos-courier"]).await;
    }

    pub async fn container_id(&self, service: &str) -> String {
        self.compose(&["ps", "-q", service]).await
    }

    /// (container id, start time) of the database, which the tests never replace.
    pub async fn postgres_instance(&self) -> (String, String) {
        let id = self.container_id("postgres").await;
        assert!(!id.is_empty());
        let started = self
            .run(&["inspect", "-f", "{{.State.StartedAt}}", &id])
            .await;
        (id, started)
    }
}
