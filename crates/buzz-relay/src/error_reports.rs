//! The relay reports its own faults to Sentry (Estiva, PROD-7).
//!
//! A report is built only from a fixed list, never from what a log line or an
//! event said: the release, how the fault showed (an error log line, a panic,
//! `main` returning an error), the place in the code, the names of a log
//! line's fields (never their values), a panic's message only when it is a
//! string literal, and an HTTP failure's status code. The place comes from the
//! callsite's static metadata, so nothing a log line interpolated is ever read.
//!
//! Every fault can repeat, so the ceilings below keep a loop, or a stranger
//! repeating one request, from spending the month's errors. Reports go out on
//! a thread of their own and are never retried; a report that cannot be sent
//! is dropped.
//!
//! Configured by `SENTRY_DSN` (nothing is reported without it) and
//! `BUZZ_ERROR_TEST_PUBKEYS` (who may make an error on purpose, see
//! [`crate::api::error_on_purpose`]).
//!
//! why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/error-reports-go-to-hosted-sentry-built-from-an-allowed-list.md

use std::any::Any;
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

/// The app, as Sentry's tags and `errors.mjs` name it.
const APP: &str = "relay";

// As Estiva ID's server (`src/domain/server-errors.ts`): one kind a handful of
// times an hour; every kind together, a few dozen a day at most. Per process,
// so a restart starts them again.
const PER_KIND_PER_HOUR: usize = 3;
const ALL_PER_HOUR: usize = 10;
const ALL_PER_DAY: usize = 50;
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Reports waiting for the sender; more are dropped, never queued.
const QUEUE: usize = 16;
/// How long a dying `main` waits for its last report to leave.
const LAST_REPORT_WAIT: Duration = Duration::from_secs(3);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PATH: usize = 200;
const MAX_FIELDS: usize = 12;

thread_local! {
    /// Set on the sender's own thread: a fault there is never reported again.
    static ON_SENDER: Cell<bool> = const { Cell::new(false) };
}

/// How a fault showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// An `error!` log line.
    ErrorLog,
    /// A panic on any thread.
    Panic,
    /// `main` returned an error and the process is exiting.
    ExitError,
}

impl How {
    fn as_str(self) -> &'static str {
        match self {
            How::ErrorLog => "error-log",
            How::Panic => "panic",
            How::ExitError => "exit-error",
        }
    }
}

/// A report, from the list alone.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// How the fault showed.
    pub how: How,
    /// What Sentry titles it by: a module path, `panic` or `exit`.
    pub kind: String,
    /// A fixed sentence of ours, a panic's literal, or a status code.
    pub value: String,
    /// The file the fault is in, relative (`crates/…`, `tower-http-0.6/src/…`), or `<other>`.
    pub file: String,
    /// Its line, when known.
    pub line: Option<u32>,
    /// Its column, when known.
    pub column: Option<u32>,
    /// The log line's field names, never their values.
    pub fields: Vec<&'static str>,
}

impl Report {
    /// The ceiling's key: one place in the code.
    fn place(&self) -> String {
        match self.line {
            Some(line) => format!("{}:{}:{line}", self.how.as_str(), self.file),
            None => format!("{}:{}", self.how.as_str(), self.kind),
        }
    }

    /// Sentry's grouping: the place without its line, so an edit above it or
    /// an upstream catch-up that moves the line is not a new error after a
    /// deploy. Two lines in one file stay apart by their field names or value.
    fn group(&self) -> Vec<String> {
        vec![
            self.how.as_str().to_string(),
            self.kind.clone(),
            self.file.clone(),
            self.value.clone(),
            self.fields.join(","),
        ]
    }

    /// The Sentry event, the same shape as Estiva ID's server sends.
    pub fn sentry_event(&self, release: &str, event_id: &str, now: SystemTime) -> Value {
        let timestamp = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or_default();
        let mut frame = json!({
            "filename": self.file,
            "abs_path": self.file,
            "in_app": self.file.starts_with("crates/"),
        });
        if let Some(line) = self.line {
            frame["lineno"] = json!(line);
        }
        if let Some(column) = self.column {
            frame["colno"] = json!(column);
        }
        let mut tags = json!({ "app": APP, "how": self.how.as_str() });
        if !self.fields.is_empty() {
            tags["fields"] = json!(self.fields.join(","));
        }
        json!({
            "event_id": event_id,
            "fingerprint": self.group(),
            "timestamp": timestamp,
            "platform": "native",
            "level": if self.how == How::ErrorLog { "error" } else { "fatal" },
            "environment": "production",
            "release": release,
            "exception": { "values": [{
                "type": self.kind,
                "value": self.value,
                "mechanism": { "type": self.how.as_str(), "handled": self.how == How::ErrorLog },
                "stacktrace": { "frames": [frame] },
            }]},
            "tags": tags,
        })
    }
}

/// The report for an `error!` log line, from its static metadata; `None` when
/// the line is an answer given on purpose (a 503 while starting or busy).
pub fn log_report(event: &Event<'_>) -> Option<Report> {
    let meta = event.metadata();
    let mut allowed = Allowed::default();
    event.record(&mut allowed);
    let mut value = "an error was logged".to_string();
    if meta.target().starts_with("tower_http::") {
        match allowed.status {
            Some(503) => return None,
            Some(code) => value = format!("HTTP {code}"),
            None => value = "an HTTP request failed".to_string(),
        }
    }
    let kind = meta
        .module_path()
        .filter(|m| {
            m.len() <= MAX_PATH
                && m.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        })
        .unwrap_or("<other>");
    // A helper that logs for its caller (`api::internal_error`) names the
    // caller's place in `code.filepath` / `code.lineno`, from `#[track_caller]`.
    let (file, line) = match (allowed.caller_file, allowed.caller_line) {
        (Some(file), Some(line)) => (clean_path(&file), Some(line)),
        _ => (
            meta.file()
                .map(clean_path)
                .unwrap_or_else(|| "<other>".to_string()),
            meta.line(),
        ),
    };
    Some(Report {
        how: How::ErrorLog,
        kind: kind.to_string(),
        value,
        file,
        line,
        column: None,
        fields: meta
            .fields()
            .iter()
            .map(|f| f.name())
            .filter(|name| *name != "message")
            .take(MAX_FIELDS)
            .collect(),
    })
}

/// The report for a panic: where it happened, and its message only when the
/// message is a string literal (`panic!("…")` with no arguments), which is
/// compiled in and can never hold what an event said.
pub fn panic_report(file: &str, line: u32, column: u32, payload: &(dyn Any + Send)) -> Report {
    let value = payload
        .downcast_ref::<&'static str>()
        .map(|literal| literal.chars().take(MAX_PATH).collect())
        .unwrap_or_else(|| "the relay panicked".to_string());
    Report {
        how: How::Panic,
        kind: "panic".to_string(),
        value,
        file: clean_path(file),
        line: Some(line),
        column: Some(column),
        fields: Vec::new(),
    }
}

/// The report for `main` returning an error. The error's text is not read: a
/// startup error can quote a setting, and a setting can hold a secret.
pub fn exit_report() -> Report {
    Report {
        how: How::ExitError,
        kind: "exit".to_string(),
        value: "the relay stopped with an error".to_string(),
        file: "<other>".to_string(),
        line: None,
        column: None,
        fields: Vec::new(),
    }
}

/// A callsite's file as the repository or the crate names it, or `<other>`:
/// `crates/buzz-relay/src/main.rs`, `tower-http-0.6.2/src/trace/on_failure.rs`,
/// `rustc/library/core/src/option.rs`. A build machine's own directories go.
pub fn clean_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let relative = if let Some(at) = path.find("/registry/src/") {
        // …/registry/src/index.crates.io-<hash>/<crate>-<version>/src/…
        let rest = &path[at + "/registry/src/".len()..];
        rest.split_once('/')
            .map(|(_, crate_path)| crate_path.to_string())
    } else if let Some(rest) = path.strip_prefix("/rustc/") {
        rest.split_once('/')
            .map(|(_, std_path)| format!("rustc/{std_path}"))
    } else if let Some(at) = path.find("crates/") {
        Some(path[at..].to_string())
    } else if !path.starts_with('/') {
        Some(path.clone())
    } else {
        None
    };
    match relative {
        Some(p)
            if !p.is_empty()
                && p.len() <= MAX_PATH
                && !p.contains("..")
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_./-".contains(c)) =>
        {
            p
        }
        _ => "<other>".to_string(),
    }
}

/// Reads only the fields on the list: tower-http's `classification`, and only
/// its status code; `code.filepath` and `code.lineno`, a place in our code
/// (its path is cleaned like a callsite's). Every other value is never read.
#[derive(Default)]
struct Allowed {
    status: Option<u16>,
    caller_file: Option<String>,
    caller_line: Option<u32>,
}

impl Visit for Allowed {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "code.filepath" && value.len() <= MAX_PATH * 2 {
            self.caller_file = Some(value.to_string());
        } else {
            self.record_debug(field, &value);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "code.lineno" {
            self.caller_line = u32::try_from(value).ok();
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "code.lineno" {
            self.caller_line = u32::try_from(value).ok();
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() != "classification" {
            return;
        }
        let text = format!("{value:?}");
        self.status = text
            .split("Status code: ")
            .nth(1)
            .and_then(|rest| rest.get(..3))
            .and_then(|code| code.parse().ok())
            .filter(|code| (100..600).contains(code));
    }
}

/// The ceilings, per process.
#[derive(Debug, Default)]
pub struct Ceilings {
    per_kind: HashMap<String, VecDeque<Instant>>,
    hour: VecDeque<Instant>,
    day: VecDeque<Instant>,
}

impl Ceilings {
    /// Whether one more report of this place may go now; spends from every
    /// ceiling only when all of them allow it.
    pub fn allow(&mut self, place: &str, now: Instant) -> bool {
        fn expire(hits: &mut VecDeque<Instant>, span: Duration, now: Instant) {
            while hits.front().is_some_and(|t| now.duration_since(*t) >= span) {
                hits.pop_front();
            }
        }
        expire(&mut self.hour, HOUR, now);
        expire(&mut self.day, DAY, now);
        self.per_kind.retain(|_, hits| {
            expire(hits, HOUR, now);
            !hits.is_empty()
        });
        let kind_hits = self.per_kind.get(place).map_or(0, VecDeque::len);
        if kind_hits >= PER_KIND_PER_HOUR
            || self.hour.len() >= ALL_PER_HOUR
            || self.day.len() >= ALL_PER_DAY
        {
            return false;
        }
        // Inserted only once allowed, so the map holds at most a day's reports.
        self.per_kind
            .entry(place.to_string())
            .or_default()
            .push_back(now);
        self.hour.push_back(now);
        self.day.push_back(now);
        true
    }
}

/// A Sentry DSN, read into where and how to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dsn {
    envelope_url: String,
    public_key: String,
    dsn: String,
}

impl Dsn {
    /// `https://<key>@<host>/<project id>`; anything else is no DSN.
    pub fn parse(dsn: &str) -> Option<Self> {
        let url = url::Url::parse(dsn.trim()).ok()?;
        let project = url.path().trim_start_matches('/');
        if url.scheme() != "https"
            || url.username().is_empty()
            || project.is_empty()
            || !project.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        let host = url.host_str()?;
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        Some(Self {
            envelope_url: format!("https://{host}{port}/api/{project}/envelope/"),
            public_key: url.username().to_string(),
            dsn: dsn.trim().to_string(),
        })
    }
}

struct Job {
    event_id: String,
    event: String,
    sent: Option<SyncSender<()>>,
}

enum Sink {
    Sentry(SyncSender<Job>),
    #[cfg(test)]
    Collect(Arc<Mutex<Vec<Value>>>),
}

/// Takes reports, applies the ceilings, and hands them to the sender.
pub struct Reporter {
    release: String,
    ceilings: Mutex<Ceilings>,
    sink: Sink,
}

impl Reporter {
    /// The reporter for this process, or `None` without a usable `SENTRY_DSN`.
    pub fn from_env() -> Option<Arc<Self>> {
        let dsn = Dsn::parse(&std::env::var("SENTRY_DSN").ok()?)?;
        let sender = spawn_sender(dsn)?;
        Some(Arc::new(Self {
            release: release(crate::build_info::source_sha()),
            ceilings: Mutex::new(Ceilings::default()),
            sink: Sink::Sentry(sender),
        }))
    }

    /// Sends the report if the ceilings allow. Never blocks for longer than
    /// `wait`, never panics, never retries.
    pub fn report(&self, report: &Report, wait: Option<Duration>) {
        if ON_SENDER.with(Cell::get) {
            return;
        }
        let allowed = match self.ceilings.lock() {
            Ok(mut ceilings) => ceilings.allow(&report.place(), Instant::now()),
            Err(_) => false,
        };
        if !allowed {
            return;
        }
        let event_id = uuid::Uuid::new_v4().simple().to_string();
        let event = report.sentry_event(&self.release, &event_id, SystemTime::now());
        match &self.sink {
            Sink::Sentry(queue) => {
                let event = event.to_string();
                let (sent, done) = match wait {
                    Some(_) => {
                        let (tx, rx) = sync_channel(1);
                        (Some(tx), Some(rx))
                    }
                    None => (None, None),
                };
                match queue.try_send(Job {
                    event_id,
                    event,
                    sent,
                }) {
                    Ok(()) => {
                        if let (Some(done), Some(wait)) = (done, wait) {
                            let _ = done.recv_timeout(wait);
                        }
                    }
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
                }
            }
            #[cfg(test)]
            Sink::Collect(sent) => {
                if let Ok(mut sent) = sent.lock() {
                    sent.push(event);
                }
            }
        }
    }

    #[cfg(test)]
    fn collecting(sent: Arc<Mutex<Vec<Value>>>) -> Arc<Self> {
        Arc::new(Self {
            release: release("0123456789abcdef0123456789abcdef01234567"),
            ceilings: Mutex::new(Ceilings::default()),
            sink: Sink::Collect(sent),
        })
    }
}

/// The commit, or `unknown` when the build did not say.
fn release(sha: &str) -> String {
    if (7..=64).contains(&sha.len()) && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        sha.to_string()
    } else {
        "unknown".to_string()
    }
}

fn spawn_sender(dsn: Dsn) -> Option<SyncSender<Job>> {
    let (queue, jobs) = sync_channel::<Job>(QUEUE);
    std::thread::Builder::new()
        .name("error-reports".to_string())
        .spawn(move || send_all(dsn, jobs))
        .ok()?;
    Some(queue)
}

/// The sender's own runtime and HTTP client, on a thread that has no Tokio
/// runtime of its own. Everything the client does — building it, sending,
/// reading and dropping the answer, which hands the connection back to its
/// pool and may start a task — happens inside that runtime. On 2026-11-19 an
/// answer dropped outside it panicked the sender ("there is no reactor
/// running") and no report ever left.
struct Sender {
    runtime: tokio::runtime::Runtime,
    client: reqwest::Client,
    url: String,
    auth: String,
}

impl Sender {
    fn start(url: String, auth: String) -> Option<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        let client = {
            let _inside = runtime.enter();
            buzz_core::http::client_builder()
                .timeout(SEND_TIMEOUT)
                .build()
                .ok()?
        };
        Some(Self {
            runtime,
            client,
            url,
            auth,
        })
    }

    /// The answer's status, or `None` when nothing came back.
    fn send(&self, body: String) -> Option<u16> {
        let _inside = self.runtime.enter();
        self.runtime.block_on(async {
            let response = self
                .client
                .post(&self.url)
                .header("content-type", "application/x-sentry-envelope")
                .header("x-sentry-auth", &self.auth)
                .body(body)
                .send()
                .await
                .ok()?;
            let status = response.status().as_u16();
            // Read to the end, so the connection goes back to the pool here.
            let _ = response.bytes().await;
            Some(status)
        })
    }
}

fn send_all(dsn: Dsn, jobs: Receiver<Job>) {
    ON_SENDER.with(|on| on.set(true));
    let auth = format!(
        "Sentry sentry_version=7, sentry_key={}, sentry_client=buzz-relay/1",
        dsn.public_key
    );
    let Some(sender) = Sender::start(dsn.envelope_url.clone(), auth) else {
        tracing::warn!("error reports are off: their sender could not start");
        return;
    };
    while let Ok(job) = jobs.recv() {
        let header = json!({ "event_id": job.event_id, "dsn": dsn.dsn });
        let body = format!("{header}\n{}\n{}", json!({ "type": "event" }), job.event);
        match sender.send(body) {
            Some(status) if (200..300).contains(&status) => {}
            Some(status) => tracing::warn!(status, "sentry refused a relay report"),
            None => tracing::warn!("relay report not sent"),
        }
        if let Some(sent) = job.sent {
            let _ = sent.try_send(());
        }
    }
}

/// The tracing layer that reports `error!` lines. Install it behind
/// `LevelFilter::ERROR` so no other level ever reaches it.
pub struct ReportLayer {
    reporter: Arc<Reporter>,
}

impl ReportLayer {
    /// A layer sending to `reporter`.
    pub fn new(reporter: Arc<Reporter>) -> Self {
        Self { reporter }
    }
}

impl<S: Subscriber> Layer<S> for ReportLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if *event.metadata().level() != Level::ERROR {
            return;
        }
        if let Some(report) = log_report(event) {
            self.reporter.report(&report, None);
        }
    }
}

/// Reports every panic, then runs the hook that was there before. A panic on
/// the main thread ends the process, so it waits briefly for its report to
/// leave; a panic in a task does not, and does not wait.
pub fn install_panic_hook(reporter: Arc<Reporter>) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(location) = info.location() {
            let report = panic_report(
                location.file(),
                location.line(),
                location.column(),
                info.payload(),
            );
            let on_main = std::thread::current().name() == Some("main");
            reporter.report(&report, on_main.then_some(LAST_REPORT_WAIT));
        }
        previous(info);
    }));
}

static PROCESS: OnceLock<Option<Arc<Reporter>>> = OnceLock::new();

/// Starts reporting for this process: reads `SENTRY_DSN`, installs the panic
/// hook, and returns the reporter for [`ReportLayer`]. `None`, and nothing
/// installed, without a usable DSN.
pub fn init() -> Option<Arc<Reporter>> {
    let mut first = false;
    let reporter = PROCESS
        .get_or_init(|| {
            first = true;
            Reporter::from_env()
        })
        .as_ref()?;
    if first {
        install_panic_hook(Arc::clone(reporter));
    }
    Some(Arc::clone(reporter))
}

/// Reports `main` returning an error, waiting briefly for the report to leave.
pub fn report_exit() {
    if let Some(Some(reporter)) = PROCESS.get() {
        reporter.report(&exit_report(), Some(LAST_REPORT_WAIT));
    }
}

/// Whether this public key may make an error on purpose
/// (`BUZZ_ERROR_TEST_PUBKEYS`, comma-separated hex).
pub fn is_test_pubkey(pubkey_hex: &str) -> bool {
    test_pubkeys()
        .iter()
        .any(|k| k.eq_ignore_ascii_case(pubkey_hex))
}

/// Whether the error-on-purpose route exists in this deployment.
pub fn test_route_enabled() -> bool {
    !test_pubkeys().is_empty()
}

fn test_pubkeys() -> &'static [String] {
    static KEYS: OnceLock<Vec<String>> = OnceLock::new();
    KEYS.get_or_init(|| {
        parse_pubkeys(&std::env::var("BUZZ_ERROR_TEST_PUBKEYS").unwrap_or_default())
    })
}

/// The 64-hex keys in a comma-separated list; anything else is left out.
pub fn parse_pubkeys(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|k| k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::prelude::*;

    fn collect(f: impl FnOnce()) -> Vec<Value> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let layer =
            ReportLayer::new(Reporter::collecting(sent.clone())).with_filter(LevelFilter::ERROR);
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), f);
        let out = sent.lock().map(|s| s.clone()).unwrap_or_default();
        out
    }

    #[test]
    fn a_log_line_reports_its_place_and_field_names_never_its_words() {
        let sent = collect(|| {
            let content = "planted-content";
            let token = "planted-token";
            let address = "30023:aaaa:planted-address";
            tracing::error!(error = %content, token, %address, "failed for {content} at {address}");
            tracing::warn!("planted-warning is not an error");
        });
        assert_eq!(sent.len(), 1, "one error line, one report");
        let text = sent[0].to_string();
        for planted in ["planted", "aaaa", "30023"] {
            assert!(!text.contains(planted), "{planted} leaked into {text}");
        }
        let exception = &sent[0]["exception"]["values"][0];
        assert_eq!(exception["type"], "buzz_relay::error_reports::tests");
        assert_eq!(exception["value"], "an error was logged");
        let frame = &exception["stacktrace"]["frames"][0];
        assert_eq!(frame["filename"], "crates/buzz-relay/src/error_reports.rs");
        assert!(frame["lineno"].as_u64().is_some());
        assert_eq!(sent[0]["tags"]["fields"], "error,token,address");
        assert_eq!(sent[0]["tags"]["app"], "relay");
        assert_eq!(
            sent[0]["release"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert!(sent[0].get("user").is_none() && sent[0].get("request").is_none());
    }

    #[test]
    fn an_internal_error_names_the_handler_that_failed_and_groups_without_its_line() {
        let sent = collect(|| {
            let _ = crate::api::internal_error("member list: planted-content");
        });
        assert_eq!(sent.len(), 1);
        let frame = &sent[0]["exception"]["values"][0]["stacktrace"]["frames"][0];
        assert_eq!(
            frame["filename"], "crates/buzz-relay/src/error_reports.rs",
            "the caller's place, not api/mod.rs"
        );
        assert!(frame["lineno"].as_u64().is_some());
        assert!(!sent[0].to_string().contains("planted"));
        assert_eq!(
            sent[0]["fingerprint"],
            json!([
                "error-log",
                "buzz_relay::api",
                "crates/buzz-relay/src/error_reports.rs",
                "an error was logged",
                "code.filepath,code.lineno"
            ])
        );
    }

    /// A local server that answers every request 200 and counts them.
    fn local_server() -> (String, Arc<Mutex<usize>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://{}/api/1/envelope/",
            listener.local_addr().expect("addr")
        );
        let seen = Arc::new(Mutex::new(0));
        let counted = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let counted = Arc::clone(&counted);
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 4096];
                    let mut pending = Vec::new();
                    while let Ok(n) = stream.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        pending.extend_from_slice(&buf[..n]);
                        // One answer per whole request: headers, then
                        // content-length bytes of body.
                        let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
                        let body_len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if pending.len() < end + 4 + body_len {
                            continue;
                        }
                        pending.drain(..end + 4 + body_len);
                        if let Ok(mut c) = counted.lock() {
                            *c += 1;
                        }
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
                    }
                });
            }
        });
        (url, seen)
    }

    /// The sender's thread has no Tokio runtime, like a plain test thread:
    /// three reports in a row, over one pooled connection, must all leave.
    #[test]
    fn the_sender_sends_report_after_report_from_a_thread_without_a_runtime() {
        let (url, seen) = local_server();
        let sent = std::thread::spawn(move || {
            let sender = Sender::start(url, "Sentry sentry_key=k".to_string())?;
            Some(
                (0..3)
                    .map(|_| sender.send("{}".to_string()))
                    .collect::<Vec<_>>(),
            )
        })
        .join();
        assert_eq!(
            sent.ok().flatten(),
            Some(vec![Some(200), Some(200), Some(200)]),
            "the sender thread must not panic, and every report must get an answer"
        );
        assert_eq!(seen.lock().map(|c| *c).unwrap_or(0), 3);
    }

    fn flood_once() {
        tracing::error!(n = 1, "the same error");
    }

    #[test]
    fn the_same_error_a_thousand_times_sends_three() {
        let sent = collect(|| {
            for _ in 0..1000 {
                flood_once();
            }
        });
        assert_eq!(sent.len(), PER_KIND_PER_HOUR);
    }

    #[test]
    fn ceilings_hold_per_kind_per_hour_and_per_day() {
        let mut c = Ceilings::default();
        let t0 = Instant::now();
        assert!((0..3).all(|_| c.allow("a", t0)));
        assert!(!c.allow("a", t0), "a fourth of one kind in the hour");
        assert!((0..7).all(|i| c.allow(&format!("k{i}"), t0)));
        assert!(!c.allow("other", t0), "an eleventh in the hour");
        let mut sent = 10;
        for hour in 1..=6u64 {
            let t = t0 + HOUR * hour as u32;
            for i in 0..10 {
                if c.allow(&format!("h{hour}-{i}"), t) {
                    sent += 1;
                }
            }
        }
        assert_eq!(sent, ALL_PER_DAY, "fifty a day at most");
        assert!(
            c.allow("a", t0 + DAY + HOUR * 7),
            "the next day starts again"
        );
    }

    #[test]
    fn tower_http_reports_only_a_status_code_and_never_a_503() {
        let sent = collect(|| {
            tracing::error!(target: "tower_http::trace::on_failure", classification = "Status code: 503 Service Unavailable", "response failed");
            tracing::error!(target: "tower_http::trace::on_failure", classification = "Status code: 500 Internal Server Error", latency = "planted ms", "response failed");
        });
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["exception"]["values"][0]["value"], "HTTP 500");
        assert!(!sent[0].to_string().contains("planted"));
    }

    #[test]
    fn a_panic_keeps_a_literal_message_and_drops_a_formatted_one() {
        let literal: Box<dyn Any + Send> = Box::new("panic on purpose");
        let formatted: Box<dyn Any + Send> = Box::new(format!("bad event {}", "planted-content"));
        let a = panic_report(
            "crates/buzz-relay/src/api/error_on_purpose.rs",
            9,
            5,
            literal.as_ref(),
        );
        let b = panic_report(
            "/build/crates/buzz-relay/src/x.rs",
            1,
            2,
            formatted.as_ref(),
        );
        assert_eq!(a.value, "panic on purpose");
        assert_eq!(b.value, "the relay panicked");
        assert_eq!(b.file, "crates/buzz-relay/src/x.rs");
        let event = b.sentry_event("unknown", "0", SystemTime::now());
        assert!(!event.to_string().contains("planted"));
        assert_eq!(event["level"], "fatal");
    }

    #[test]
    fn paths_keep_the_repository_or_crate_part_only() {
        assert_eq!(
            clean_path("crates/buzz-relay/src/main.rs"),
            "crates/buzz-relay/src/main.rs"
        );
        assert_eq!(
            clean_path("/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tower-http-0.6.2/src/trace/on_failure.rs"),
            "tower-http-0.6.2/src/trace/on_failure.rs"
        );
        assert_eq!(
            clean_path(
                "/rustc/4eb161250e340c8f48f66e2b929ef4a5bed7c181/library/core/src/option.rs"
            ),
            "rustc/library/core/src/option.rs"
        );
        assert_eq!(clean_path("/home/someone/secret dir/x.rs"), "<other>");
        assert_eq!(clean_path("/etc/passwd"), "<other>");
    }

    #[test]
    fn a_dsn_is_https_with_a_key_and_a_numeric_project() {
        let dsn = Dsn::parse("https://abc123@o1.ingest.de.sentry.io/456").expect("valid");
        assert_eq!(
            dsn.envelope_url,
            "https://o1.ingest.de.sentry.io/api/456/envelope/"
        );
        assert_eq!(dsn.public_key, "abc123");
        assert!(Dsn::parse("http://abc@o1.ingest.de.sentry.io/456").is_none());
        assert!(Dsn::parse("https://o1.ingest.de.sentry.io/456").is_none());
        assert!(Dsn::parse("https://abc@o1.ingest.de.sentry.io/x").is_none());
        assert!(Dsn::parse("").is_none());
    }

    #[test]
    fn test_pubkeys_are_64_hex_only() {
        let a = "a".repeat(64);
        let keys = parse_pubkeys(&format!(" {a} , nope, {}", "B".repeat(64)));
        assert_eq!(keys, vec![a, "b".repeat(64)]);
        assert!(parse_pubkeys("").is_empty());
    }

    #[test]
    fn exit_report_holds_no_error_text() {
        let event = exit_report().sentry_event("unknown", "0", SystemTime::now());
        assert_eq!(
            event["exception"]["values"][0]["value"],
            "the relay stopped with an error"
        );
        assert_eq!(event["fingerprint"][0], "exit-error");
        assert_eq!(event["fingerprint"][1], "exit");
    }
}
