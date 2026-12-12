//! Request telemetry exported with OpenTelemetry (OTLP over HTTP), bounded by construction.
//!
//! # Privacy boundary
//!
//! This module is the only place where the gateway produces telemetry. Its API accepts closed
//! enums ([`Operation`], [`Phase`], [`PhaseOutcome`]), numbers, HTTP status codes, and the
//! crate-private `RepoIds`, built from a [`TenantContext`] and keeping only its workspace id
//! and `owner/name` repository path, nothing below repository level. No function here takes an
//! arbitrary string or a `Display` value, so a request path, a query string, a header, a ref or
//! branch name, a file path, a filter or a commit message cannot be passed in without changing
//! this module. The generic `tracing` log stream is never bridged to OTLP, and this module's own
//! log lines are built from fixed text, numbers and the names of configuration variables only.
//! See `docs/observability.md` for the full list of what is exported.
//!
//! # Configuration errors
//!
//! Any invalid telemetry setting disables telemetry and says why once at startup (without
//! printing the value). It never stops the gateway and never falls back to a more expensive or
//! more talkative setting.
//!
//! # Cost when disabled
//!
//! Without `OTEL_EXPORTER_OTLP_ENDPOINT`, [`Telemetry::from_env`] builds nothing: no exporter,
//! no connection, no background thread or task, no middleware. Each instrumented phase then
//! costs one task-local lookup that finds nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{Method, Request, Response, StatusCode};
use axum::middleware::Next;
use gitacl_core::observe::{self, CacheUse, KeyCache, Observer, Probe};
use gitacl_core::{parse_git_path, TenantContext};
use opentelemetry::metrics::{Counter, Histogram, Meter, MeterProvider as _, UpDownCounter};
use opentelemetry::trace::{
    Span as _, SpanKind, Status, TraceContextExt as _, Tracer as _, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::{
    Sampler, SdkTracer, SdkTracerProvider, SpanData, SpanExporter, SpanProcessor,
};
use opentelemetry_sdk::Resource;

use crate::proxy::{route, Route, PROTECTED_RESOURCE_PATH};

/// Name of the service in exported resources.
const SERVICE_NAME: &str = "gitfacet-gateway";
/// Export interval of the periodic metric reader.
const METRIC_INTERVAL: Duration = Duration::from_secs(60);
/// Timeout of one export request.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline of the final flush at shutdown, for spans and metrics together.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// At most one log line per kind of export problem in this interval.
const PROBLEM_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Base URL of the OTLP/HTTP receiver.
const ENDPOINT_VAR: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
/// Fraction of requests whose spans are exported.
const SAMPLER_ARG_VAR: &str = "OTEL_TRACES_SAMPLER_ARG";
/// Header variables read by the exporter library: validated here, never logged.
const HEADER_VARS: [&str; 3] = [
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
];
/// Compression variables: generic, then per signal (the signal-specific one wins).
const COMPRESSION_VAR: &str = "OTEL_EXPORTER_OTLP_COMPRESSION";
const TRACES_COMPRESSION_VAR: &str = "OTEL_EXPORTER_OTLP_TRACES_COMPRESSION";
const METRICS_COMPRESSION_VAR: &str = "OTEL_EXPORTER_OTLP_METRICS_COMPRESSION";
/// Spans kept in memory waiting for export; beyond this, new spans are dropped.
const SPAN_QUEUE: usize = 2048;
/// Largest response body read back from the OTLP receiver.
const MAX_RECEIVER_RESPONSE: usize = 64 * 1024;
/// Duration histogram bounds, in seconds.
const DURATION_BOUNDS: [f64; 14] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];
/// Byte-size histogram bounds.
const SIZE_BOUNDS: [f64; 10] = [
    256.0, 1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0, 4194304.0, 16777216.0, 67108864.0,
];

/// Request kind, derived from the Git Smart HTTP route. Closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// `GET …/info/refs?service=git-upload-pack` (start of a clone, fetch or `ls-remote`).
    Advertise,
    /// `POST …/git-upload-pack` (objects of a clone or fetch).
    Upload,
    /// `GET …/info/refs?service=git-receive-pack` (start of a push).
    ReceiveAdvertise,
    /// `POST …/git-receive-pack` (the push itself).
    ReceivePack,
    /// `/ready` (`/healthz` is a separate route that never reaches telemetry).
    Probe,
    /// OAuth protected-resource discovery document.
    Discovery,
    /// Anything that is not one of the routes above (answered 404, or 414 when too long). A
    /// too-long URI on a valid Git route keeps that route's operation.
    NotFound,
}

impl Operation {
    /// Classifies a request from its method and URI, reading nothing else. The URI is only
    /// matched against the gateway's routes; no part of it is kept.
    pub fn classify(method: &Method, path: &str, query: Option<&str>) -> Operation {
        match path {
            "/ready" | "/healthz" => return Operation::Probe,
            PROTECTED_RESOURCE_PATH => return Operation::Discovery,
            _ => {}
        }
        match parse_git_path(path).map(|(_, suffix)| route(method, suffix, query)) {
            Some(Route::Advertise) => Operation::Advertise,
            Some(Route::Upload) => Operation::Upload,
            Some(Route::ReceiveAdvertise) => Operation::ReceiveAdvertise,
            Some(Route::ReceivePack) => Operation::ReceivePack,
            Some(Route::NotFound) | None => Operation::NotFound,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Operation::Advertise => "advertise",
            Operation::Upload => "upload",
            Operation::ReceiveAdvertise => "receive_advertise",
            Operation::ReceivePack => "receive_pack",
            Operation::Probe => "probe",
            Operation::Discovery => "discovery",
            Operation::NotFound => "not_found",
        }
    }
}

/// A measured step of a request. Closed set; each maps to one span name and one value of the
/// `phase` metric attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for a request slot (global concurrency limit), from arrival to admission.
    Queue,
    /// `IdentityProvider::identify`, as seen by the gateway.
    Authenticate,
    /// OIDC token verification inside the identity module, with the key cache outcome.
    IdentityVerify(KeyCache),
    /// `TenantResolver::resolve`.
    TenantResolve,
    /// `JoshRuntime::lease`.
    JoshLease,
    /// Mapping of the identity to a name of `.org/users.yaml`.
    Person,
    /// Reading the branch tip through josh.
    Head,
    /// `AclStore::rules_at`, with the rules cache outcome.
    Rules(CacheUse),
    /// `AclStore::view_at`, with the view cache outcome.
    View(CacheUse),
    /// `App::filter_at`: permission resolution and compilation for one identity.
    Filter,
    /// Pinned advertisement read from josh (josh and upstream time together).
    JoshAdvertisement,
    /// Reading the client's request body.
    RequestBody,
    /// Upload-pack request to josh, until josh's response headers (josh and upstream time).
    JoshUpload,
    /// `POST git-receive-pack` handling as a whole.
    PushReceive,
    /// Push validation and upstream write (`run_push`).
    PushRun,
    /// Replay of the pushed commits onto the full tree (`replay_on`).
    PushReplay,
    /// Sending the response body, from the handler's return to the last byte or a drop.
    Stream,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Queue => "gateway.queue",
            Phase::Authenticate => "gateway.authenticate",
            Phase::IdentityVerify(_) => "identity.verify",
            Phase::TenantResolve => "tenant.resolve",
            Phase::JoshLease => "josh.lease",
            Phase::Person => "directory.person",
            Phase::Head => "upstream.head",
            Phase::Rules(_) => "acl.rules",
            Phase::View(_) => "acl.view",
            Phase::Filter => "acl.filter",
            Phase::JoshAdvertisement => "josh.advertisement",
            Phase::RequestBody => "request.body",
            Phase::JoshUpload => "josh.upload",
            Phase::PushReceive => "push.receive",
            Phase::PushRun => "push.run",
            Phase::PushReplay => "push.replay",
            Phase::Stream => "response.stream",
        }
    }

    /// Cache attribute of the phase, if it has one (fixed values).
    fn cache(self) -> Option<KeyValue> {
        match self {
            Phase::IdentityVerify(k) => Some(KeyValue::new(
                "key_cache",
                match k {
                    KeyCache::Hit => "hit",
                    KeyCache::Miss => "miss",
                    KeyCache::Refresh => "refresh",
                    KeyCache::Skipped => "none",
                },
            )),
            Phase::Rules(c) | Phase::View(c) => Some(KeyValue::new(
                "cache",
                match c {
                    CacheUse::Hit => "hit",
                    CacheUse::Miss => "miss",
                },
            )),
            _ => None,
        }
    }
}

/// Outcome of a phase. Closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseOutcome {
    Ok,
    /// The phase answered with a refusal (token refused, no access, push refused).
    Refused,
    Error,
    /// Interrupted before its end (response body dropped by the connection).
    Aborted,
}

impl PhaseOutcome {
    fn as_str(self) -> &'static str {
        match self {
            PhaseOutcome::Ok => "ok",
            PhaseOutcome::Refused => "refused",
            PhaseOutcome::Error => "error",
            PhaseOutcome::Aborted => "aborted",
        }
    }

    /// From the HTTP status the step produced: 2xx/3xx ok, 4xx refused, 5xx error.
    pub fn of_status(status: StatusCode) -> Self {
        if status.is_server_error() {
            PhaseOutcome::Error
        } else if status.is_client_error() {
            PhaseOutcome::Refused
        } else {
            PhaseOutcome::Ok
        }
    }
}

/// How a response body ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamEnd {
    /// Last byte handed to the connection.
    Completed,
    /// Body dropped before its end (client went away, connection closed).
    Dropped,
    /// The upstream stream failed mid-body.
    Error,
}

impl StreamEnd {
    fn as_str(self) -> &'static str {
        match self {
            StreamEnd::Completed => "completed",
            StreamEnd::Dropped => "dropped",
            StreamEnd::Error => "error",
        }
    }
}

/// Identifiers of the repository a request was resolved to: the workspace id (`default` in
/// single-tenant mode, a UUID in SaaS) and the upstream `owner/name`; the branch is deliberately
/// not kept.
///
/// What the types enforce: only code of this crate can build one, and only from a
/// [`TenantContext`]. What they do not: `TenantContext`'s fields are public, so crate code could
/// build a context from any text. The guarantee that the value comes from a successful
/// resolution rests on the single call site in `App::handle` (reviewed with this module).
#[derive(Debug, Clone)]
pub(crate) struct RepoIds {
    tenant: String,
    repo: String,
}

impl RepoIds {
    pub(crate) fn of(tenant: &TenantContext) -> Self {
        RepoIds {
            tenant: tenant.id.clone(),
            repo: tenant.repo.clone(),
        }
    }
}

/// Telemetry handle shared by the gateway. Cheap to clone; disabled unless configured.
#[derive(Clone, Default)]
pub struct Telemetry(Option<Arc<Enabled>>);

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Telemetry")
            .field(&if self.0.is_some() {
                "enabled"
            } else {
                "disabled"
            })
            .finish()
    }
}

struct Enabled {
    tracer: SdkTracer,
    tracers: SdkTracerProvider,
    meters: SdkMeterProvider,
    m: Instruments,
}

struct Instruments {
    requests: Counter<u64>,
    duration: Histogram<f64>,
    phase: Histogram<f64>,
    bytes: Counter<u64>,
    body_size: Histogram<u64>,
    active: UpDownCounter<i64>,
}

impl Instruments {
    fn new(meter: &Meter) -> Self {
        Instruments {
            requests: meter
                .u64_counter("gitfacet.gateway.requests")
                .with_description("Requests handled, by operation and outcome")
                .build(),
            duration: meter
                .f64_histogram("gitfacet.gateway.request.duration")
                .with_unit("s")
                .with_description("Request duration, until the last response byte")
                .with_boundaries(DURATION_BOUNDS.to_vec())
                .build(),
            phase: meter
                .f64_histogram("gitfacet.gateway.phase.duration")
                .with_unit("s")
                .with_description("Duration of one request phase")
                .with_boundaries(DURATION_BOUNDS.to_vec())
                .build(),
            bytes: meter
                .u64_counter("gitfacet.gateway.bytes")
                .with_unit("By")
                .with_description("Body bytes received from or sent to Git clients")
                .build(),
            body_size: meter
                .u64_histogram("gitfacet.gateway.body.size")
                .with_unit("By")
                .with_description("Body size of one request or response")
                .with_boundaries(SIZE_BOUNDS.to_vec())
                .build(),
            active: meter
                .i64_up_down_counter("gitfacet.gateway.requests.active")
                .with_description("Requests in progress, including response streaming")
                .build(),
        }
    }
}

impl Telemetry {
    /// Disabled telemetry: every call is a no-op.
    pub fn disabled() -> Self {
        Telemetry(None)
    }

    /// Reads the standard OpenTelemetry variables:
    /// - `OTEL_EXPORTER_OTLP_ENDPOINT`: base URL of an OTLP/HTTP receiver (`/v1/traces` and
    ///   `/v1/metrics` are appended). Unset or empty: telemetry disabled. Must be `https://`,
    ///   or `http://` to a loopback address, without credentials, query string or fragment.
    /// - `OTEL_EXPORTER_OTLP_HEADERS` (and the `TRACES_`/`METRICS_` variants): `name=value,…`
    ///   headers sent with every export (authentication of hosted services); validated here,
    ///   read by the exporter, never logged.
    /// - `OTEL_TRACES_SAMPLER_ARG`: fraction of requests whose spans are exported, `0` to `1`
    ///   (default `1`); decided from the random trace id. Metrics always count every request.
    /// - `OTEL_EXPORTER_OTLP_COMPRESSION` (and the `TRACES_`/`METRICS_` variants): `gzip` or
    ///   `none` (default).
    ///
    /// Any invalid value disables telemetry with one log line naming the variable (never its
    /// value). Must be called inside the Tokio runtime.
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// [`Self::from_env`] with the variables read through `get`.
    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let settings = match Settings::read(&get) {
            Ok(Some(s)) => s,
            Ok(None) => return Telemetry::disabled(),
            Err(why) => {
                tracing::warn!(target: "gitacl_gateway::telemetry", "telemetry export disabled: {why}");
                return Telemetry::disabled();
            }
        };
        match build(&settings) {
            Ok(t) => {
                tracing::info!(
                    target: "gitacl_gateway::telemetry",
                    sample_ratio = settings.ratio,
                    gzip_traces = settings.gzip_traces,
                    gzip_metrics = settings.gzip_metrics,
                    "telemetry export enabled (OTLP/HTTP)"
                );
                t
            }
            Err(why) => {
                tracing::warn!(target: "gitacl_gateway::telemetry", "telemetry export disabled: {why}");
                Telemetry::disabled()
            }
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Flushes pending spans and metrics within [`SHUTDOWN_TIMEOUT`], then returns.
    pub async fn shutdown(&self) {
        self.shutdown_within(SHUTDOWN_TIMEOUT).await;
    }

    /// Flushes pending spans and metrics with one deadline for both. Returns by the deadline
    /// even if the receiver never answers: the flush runs on a detached thread (not
    /// `spawn_blocking`, which the runtime would wait for when the process exits) and is
    /// abandoned when the deadline passes.
    pub(crate) async fn shutdown_within(&self, limit: Duration) {
        let Some(e) = self.0.clone() else {
            return;
        };
        let deadline = Instant::now() + limit;
        let (done, flushed) = tokio::sync::oneshot::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("telemetry-flush".into())
            .spawn(move || {
                let left = || deadline.saturating_duration_since(Instant::now());
                let _ = e.tracers.shutdown_with_timeout(left());
                let _ = e.meters.shutdown_with_timeout(left());
                let _ = done.send(());
            });
        if spawned.is_err() {
            tracing::warn!(target: "gitacl_gateway::telemetry", "telemetry flush skipped at shutdown");
            return;
        }
        let deadline = tokio::time::Instant::from_std(deadline);
        if tokio::time::timeout_at(deadline, flushed).await.is_err() {
            tracing::warn!(target: "gitacl_gateway::telemetry", "telemetry flush abandoned at its shutdown deadline");
        }
    }

    /// Starts the telemetry of one request. `None` when disabled.
    pub fn start(&self, op: Operation) -> Option<Arc<RequestTrace>> {
        let e = self.0.clone()?;
        let started = Instant::now();
        let cx = if op == Operation::Probe {
            // Probes are only counted: no span, no duration.
            Context::new()
        } else {
            let span = e
                .tracer
                .span_builder("gateway.request")
                .with_kind(SpanKind::Server)
                .with_attributes([KeyValue::new("operation", op.as_str())])
                .start_with_context(&e.tracer, &Context::new());
            Context::new().with_span(span)
        };
        e.m.active
            .add(1, &[KeyValue::new("operation", op.as_str())]);
        Some(Arc::new(RequestTrace {
            e,
            cx,
            op,
            started,
            started_at: SystemTime::now(),
            bytes_in: AtomicU64::new(0),
            finished: AtomicBool::new(false),
        }))
    }

    #[cfg(test)]
    pub(crate) fn with_exporters(
        spans: opentelemetry_sdk::trace::InMemorySpanExporter,
        metrics: opentelemetry_sdk::metrics::InMemoryMetricExporter,
    ) -> Self {
        let tracers = SdkTracerProvider::builder()
            .with_simple_exporter(spans)
            .with_resource(resource())
            .build();
        let meters = SdkMeterProvider::builder()
            .with_reader(opentelemetry_sdk::metrics::PeriodicReader::builder(metrics).build())
            .with_resource(resource())
            .build();
        Telemetry(Some(Arc::new(Enabled::new(tracers, meters))))
    }

    #[cfg(test)]
    pub(crate) fn flush(&self) {
        if let Some(e) = &self.0 {
            e.tracers.force_flush().unwrap();
            e.meters.force_flush().unwrap();
        }
    }
}

impl Enabled {
    fn new(tracers: SdkTracerProvider, meters: SdkMeterProvider) -> Self {
        let tracer = tracers.tracer("gitacl_gateway");
        let m = Instruments::new(&meters.meter("gitacl_gateway"));
        register_memory_gauge(&meters.meter("gitacl_gateway"));
        Enabled {
            tracer,
            tracers,
            meters,
            m,
        }
    }
}

fn resource() -> Resource {
    // Built without the environment detectors: only these two fixed attributes.
    Resource::builder_empty()
        .with_service_name(SERVICE_NAME)
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Validated telemetry settings.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Settings {
    endpoint: String,
    ratio: f64,
    gzip_traces: bool,
    gzip_metrics: bool,
}

impl Settings {
    /// Every span exported, no compression.
    pub(crate) fn new(endpoint: &str) -> Self {
        Settings {
            endpoint: endpoint.trim().trim_end_matches('/').to_string(),
            ratio: 1.0,
            gzip_traces: false,
            gzip_metrics: false,
        }
    }

    /// `Ok(None)`: no endpoint, telemetry off. `Err`: a setting is invalid; the message names
    /// the variable, never its value.
    fn read(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Settings>, String> {
        let Some(endpoint) = get(ENDPOINT_VAR).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let mut s = Settings::new(&endpoint);
        s.ratio = sample_ratio(get(SAMPLER_ARG_VAR).as_deref())?;
        for var in HEADER_VARS {
            if let Some(raw) = get(var) {
                check_headers(var, &raw)?;
            }
        }
        let generic = compression(COMPRESSION_VAR, get(COMPRESSION_VAR).as_deref())?;
        s.gzip_traces = compression(
            TRACES_COMPRESSION_VAR,
            get(TRACES_COMPRESSION_VAR).as_deref(),
        )?
        .or(generic)
        .unwrap_or(false);
        s.gzip_metrics = compression(
            METRICS_COMPRESSION_VAR,
            get(METRICS_COMPRESSION_VAR).as_deref(),
        )?
        .or(generic)
        .unwrap_or(false);
        Ok(Some(s))
    }
}

/// Unset or empty: `1`. Anything that is not a number from 0 to 1 is an error, never a
/// silent `1` (full tracing).
fn sample_ratio(arg: Option<&str>) -> Result<f64, String> {
    let Some(arg) = arg.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(1.0);
    };
    arg.parse::<f64>()
        .ok()
        .filter(|r| (0.0..=1.0).contains(r))
        .ok_or_else(|| format!("{SAMPLER_ARG_VAR} must be a number from 0 to 1"))
}

/// `None`: unset or empty (no choice). `Some(true)`: gzip. `Some(false)`: `none`.
fn compression(var: &str, value: Option<&str>) -> Result<Option<bool>, String> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("none") => Ok(Some(false)),
        Some(v) if v.eq_ignore_ascii_case("gzip") => Ok(Some(true)),
        Some(_) => Err(format!("{var} must be gzip or none")),
    }
}

/// Validates `name=value,…` (values URL-encoded) entry by entry. The error names the variable
/// and the position of the first bad entry, never a header name or value: values are secrets.
fn check_headers(var: &str, raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    for (i, entry) in raw.split_terminator(',').enumerate() {
        let valid = entry.split_once('=').is_some_and(|(name, value)| {
            let (name, value) = (name.trim(), value.trim());
            !name.is_empty()
                && !value.is_empty()
                && axum::http::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && url_decode(value).is_some_and(|v| axum::http::HeaderValue::from_str(&v).is_ok())
        });
        if !valid {
            return Err(format!(
                "{var}: entry {} is malformed (expected name=value, value URL-encoded)",
                i + 1
            ));
        }
    }
    Ok(())
}

/// Percent-decoding of a header value. `None` on a bad escape or invalid UTF-8.
fn url_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// https, or http to a loopback address; no credentials, query string or fragment (credentials
/// belong in the header variable, which is never logged).
fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| format!("{ENDPOINT_VAR} is not a URL"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!(
            "{ENDPOINT_VAR} must not contain credentials, a query string or a fragment"
        ));
    }
    let loopback = match url.host_str() {
        Some("localhost") => true,
        Some(h) => h
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
        return Err(format!(
            "{ENDPOINT_VAR} must use https (http only to a loopback address)"
        ));
    }
    Ok(())
}

/// Exporter to `endpoint` with every span exported and no compression (tests and examples).
#[cfg(test)]
pub(crate) fn build_otlp(endpoint: &str, ratio: f64) -> Result<Telemetry, String> {
    let mut s = Settings::new(endpoint);
    s.ratio = ratio;
    build(&s)
}

fn build(s: &Settings) -> Result<Telemetry, String> {
    use opentelemetry_otlp::{Compression, Protocol, WithExportConfig as _, WithHttpConfig as _};

    check_endpoint(&s.endpoint)?;
    let endpoint = &s.endpoint;
    let rt = tokio::runtime::Handle::try_current().map_err(|_| "no Tokio runtime")?;
    let problems = Arc::new(ExportProblems::new());
    let client = Arc::new(OtlpClient {
        http: reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(EXPORT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "the export HTTP client could not be built")?,
        rt,
        problems: problems.clone(),
    });
    let mut spans = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{endpoint}/v1/traces"))
        .with_timeout(EXPORT_TIMEOUT)
        .with_shared_http_client(client.clone());
    if s.gzip_traces {
        spans = spans.with_compression(Compression::Gzip);
    }
    let spans = spans
        .build()
        .map_err(|_| "the span exporter could not be built")?;
    let mut metrics = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{endpoint}/v1/metrics"))
        .with_timeout(EXPORT_TIMEOUT)
        .with_shared_http_client(client);
    if s.gzip_metrics {
        metrics = metrics.with_compression(Compression::Gzip);
    }
    let metrics = metrics
        .build()
        .map_err(|_| "the metric exporter could not be built")?;
    let backlog = Arc::new(Backlog {
        pending: AtomicUsize::new(0),
        cap: SPAN_QUEUE,
        problems,
    });
    let batch = opentelemetry_sdk::trace::BatchSpanProcessor::builder(CountingExporter {
        inner: spans,
        backlog: backlog.clone(),
    })
    .with_batch_config(
        opentelemetry_sdk::trace::BatchConfigBuilder::default()
            .with_max_queue_size(SPAN_QUEUE)
            .with_max_export_batch_size(512)
            .with_scheduled_delay(Duration::from_secs(5))
            .build(),
    )
    .build();
    let tracers = SdkTracerProvider::builder()
        .with_span_processor(BoundedProcessor {
            inner: batch,
            backlog,
        })
        // Root spans only (no incoming trace context is ever read): ratio of the trace id.
        .with_sampler(Sampler::TraceIdRatioBased(s.ratio))
        .with_resource(resource())
        .build();
    let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(metrics)
        .with_interval(METRIC_INTERVAL)
        .build();
    let meters = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(resource())
        .build();
    Ok(Telemetry(Some(Arc::new(Enabled::new(tracers, meters)))))
}

/// Telemetry signal, for export problem reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Traces,
    Metrics,
}

/// Why telemetry was lost. Closed set: log lines carry only these fixed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Problem {
    /// The receiver answered 4xx (often a missing or refused API key).
    Status4xx,
    /// The receiver answered 5xx.
    Status5xx,
    /// The receiver answered with another non-success status (a redirect, not followed).
    StatusOther,
    /// No answer within the export timeout.
    Timeout,
    /// The receiver could not be reached.
    Connect,
    /// Any other transport failure.
    Transport,
    /// The span queue was full: spans dropped before export.
    QueueFull,
}

const PROBLEMS: [Problem; 7] = [
    Problem::Status4xx,
    Problem::Status5xx,
    Problem::StatusOther,
    Problem::Timeout,
    Problem::Connect,
    Problem::Transport,
    Problem::QueueFull,
];

impl Problem {
    fn as_str(self) -> &'static str {
        match self {
            Problem::Status4xx => "status_4xx",
            Problem::Status5xx => "status_5xx",
            Problem::StatusOther => "status_other",
            Problem::Timeout => "timeout",
            Problem::Connect => "connect",
            Problem::Transport => "transport",
            Problem::QueueFull => "queue_full",
        }
    }

    fn of_error(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            Problem::Timeout
        } else if e.is_connect() {
            Problem::Connect
        } else {
            Problem::Transport
        }
    }
}

/// Rate-limited warnings about lost telemetry: at most one line per signal and problem in
/// [`PROBLEM_LOG_INTERVAL`], with the number of occurrences not logged in between. Built from
/// fixed values only: no endpoint, header, or library error text (which could embed them).
#[derive(Debug)]
struct ExportProblems {
    epoch: Instant,
    /// Per slot: earliest time of the next line, in ms since `epoch` (0: never logged).
    next: [AtomicU64; 2 * PROBLEMS.len()],
    suppressed: [AtomicU64; 2 * PROBLEMS.len()],
}

impl ExportProblems {
    fn new() -> Self {
        ExportProblems {
            epoch: Instant::now(),
            next: std::array::from_fn(|_| AtomicU64::new(0)),
            suppressed: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn report(&self, signal: Signal, problem: Problem) {
        let slot = signal as usize * PROBLEMS.len() + problem as usize;
        let now = self.epoch.elapsed().as_millis() as u64 + 1;
        let next = self.next[slot].load(Ordering::Relaxed);
        let due = now >= next
            && self.next[slot]
                .compare_exchange(
                    next,
                    now + PROBLEM_LOG_INTERVAL.as_millis() as u64,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok();
        if !due {
            self.suppressed[slot].fetch_add(1, Ordering::Relaxed);
            return;
        }
        let suppressed = self.suppressed[slot].swap(0, Ordering::Relaxed);
        tracing::warn!(
            target: "gitacl_gateway::telemetry",
            signal = match signal {
                Signal::Traces => "traces",
                Signal::Metrics => "metrics",
            },
            problem = problem.as_str(),
            suppressed,
            "telemetry lost (at most one line per minute per signal and problem)"
        );
    }
}

/// OTLP HTTP client on the gateway's own `reqwest` and `rustls`. The SDK's export threads are
/// not Tokio threads, so each request runs as a task on the gateway's runtime. Failed exports
/// are reported to [`ExportProblems`].
#[derive(Debug)]
struct OtlpClient {
    http: reqwest::Client,
    rt: tokio::runtime::Handle,
    problems: Arc<ExportProblems>,
}

#[async_trait::async_trait]
impl opentelemetry_http::HttpClient for OtlpClient {
    async fn send_bytes(
        &self,
        request: opentelemetry_http::Request<Bytes>,
    ) -> Result<opentelemetry_http::Response<Bytes>, opentelemetry_http::HttpError> {
        let signal = if request.uri().path().ends_with("/v1/metrics") {
            Signal::Metrics
        } else {
            Signal::Traces
        };
        let request = match reqwest::Request::try_from(request) {
            Ok(r) => r,
            Err(e) => {
                self.problems.report(signal, Problem::Transport);
                return Err(e.into());
            }
        };
        let http = self.http.clone();
        let sent = self
            .rt
            .spawn(async move {
                let mut resp = http.execute(request).await?;
                let status = resp.status();
                let headers = resp.headers().clone();
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await? {
                    if body.len() + chunk.len() > MAX_RECEIVER_RESPONSE {
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok::<_, reqwest::Error>((status, headers, body))
            })
            .await;
        let (status, headers, body) = match sent {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.problems.report(signal, Problem::of_error(&e));
                return Err(e.into());
            }
            Err(e) => {
                self.problems.report(signal, Problem::Transport);
                return Err(e.into());
            }
        };
        if !status.is_success() {
            self.problems.report(
                signal,
                if status.is_client_error() {
                    Problem::Status4xx
                } else if status.is_server_error() {
                    Problem::Status5xx
                } else {
                    Problem::StatusOther
                },
            );
        }
        let mut out = opentelemetry_http::Response::new(Bytes::from(body));
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        Ok(out)
    }
}

/// Spans accepted for export and not yet exported, bounded by `cap`. Beyond it, new spans are
/// dropped here (and reported), so the batch processor's own queue, of the same size, never
/// drops silently.
#[derive(Debug)]
struct Backlog {
    pending: AtomicUsize,
    cap: usize,
    problems: Arc<ExportProblems>,
}

impl Backlog {
    fn release(&self, n: usize) {
        update(&self.pending, |p| Some(p.saturating_sub(n)));
    }
}

/// Compare-and-swap loop: applies `f` unless it returns `None`. Returns whether it applied.
fn update(a: &AtomicUsize, f: impl Fn(usize) -> Option<usize>) -> bool {
    let mut current = a.load(Ordering::Relaxed);
    loop {
        let Some(new) = f(current) else {
            return false;
        };
        match a.compare_exchange_weak(current, new, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(seen) => current = seen,
        }
    }
}

/// Span processor in front of the batch processor: admits a span only while the backlog has
/// room.
#[derive(Debug)]
struct BoundedProcessor<P> {
    inner: P,
    backlog: Arc<Backlog>,
}

impl<P: SpanProcessor> SpanProcessor for BoundedProcessor<P> {
    fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &Context) {
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, span: SpanData) {
        if !span.span_context.is_sampled() {
            return;
        }
        let b = &self.backlog;
        if update(&b.pending, |p| (p < b.cap).then_some(p + 1)) {
            self.inner.on_end(span);
        } else {
            b.problems.report(Signal::Traces, Problem::QueueFull);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// Span exporter that releases the backlog once a batch is exported, failed or abandoned.
#[derive(Debug)]
struct CountingExporter<E> {
    inner: E,
    backlog: Arc<Backlog>,
}

/// Releases `n` spans of the backlog when dropped.
struct Release(Arc<Backlog>, usize);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.release(self.1);
    }
}

impl<E: SpanExporter> SpanExporter for CountingExporter<E> {
    fn export(&self, batch: Vec<SpanData>) -> impl Future<Output = OTelSdkResult> + Send {
        let release = Release(self.backlog.clone(), batch.len());
        let export = self.inner.export(batch);
        async move {
            let r = export.await;
            drop(release);
            r
        }
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// Resident memory of the process (Linux only: one read of `/proc/self/status` per export).
#[cfg(target_os = "linux")]
fn register_memory_gauge(meter: &Meter) {
    let _ = meter
        .u64_observable_gauge("process.memory.usage")
        .with_unit("By")
        .with_description("Resident memory of the gateway process")
        .with_callback(|g| {
            if let Some(rss) = resident_bytes() {
                g.observe(rss, &[]);
            }
        })
        .build();
}

#[cfg(not(target_os = "linux"))]
fn register_memory_gauge(_meter: &Meter) {}

#[cfg(target_os = "linux")]
fn resident_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Telemetry of one request in progress.
pub struct RequestTrace {
    e: Arc<Enabled>,
    /// Holds the request span (non-recording when not sampled, empty for probes).
    cx: Context,
    op: Operation,
    started: Instant,
    started_at: SystemTime,
    bytes_in: AtomicU64,
    /// Set once the request has been recorded (by [`Self::finish`] or on drop).
    finished: AtomicBool,
}

tokio::task_local! {
    static CURRENT: Arc<RequestTrace>;
}

impl RequestTrace {
    fn wall(&self, at: Instant) -> SystemTime {
        self.started_at + at.saturating_duration_since(self.started)
    }

    fn record_phase(&self, phase: Phase, outcome: PhaseOutcome, started: Instant, ended: Instant) {
        if self.op == Operation::Probe {
            return;
        }
        let mut attrs = vec![
            KeyValue::new("phase", phase.name()),
            KeyValue::new("outcome", outcome.as_str()),
        ];
        attrs.extend(phase.cache());
        self.e.m.phase.record(
            ended.saturating_duration_since(started).as_secs_f64(),
            &attrs,
        );
        if self.cx.span().span_context().is_sampled() {
            let mut span = self
                .e
                .tracer
                .span_builder(phase.name())
                .with_kind(SpanKind::Internal)
                .with_start_time(self.wall(started))
                .with_attributes(attrs)
                .start_with_context(&self.e.tracer, &self.cx);
            if outcome == PhaseOutcome::Error {
                span.set_status(Status::error(""));
            }
            span.end_with_timestamp(self.wall(ended));
        }
    }

    /// Runs the request handler with this trace as the current one (for [`timed`],
    /// [`add_bytes_in`], [`repo`] and the core probes), then wraps the response body so the
    /// request ends with its last byte.
    pub async fn run<F>(self: Arc<Self>, handler: F) -> Response<Body>
    where
        F: Future<Output = Response<Body>>,
    {
        let observer: Arc<dyn Observer> = self.clone();
        let response = CURRENT
            .scope(self.clone(), observe::scope(observer, handler))
            .await;
        let handled = Instant::now();
        let status = response.status();
        let (parts, body) = response.into_parts();
        let body = Body::new(CountedBody {
            inner: body,
            trace: Some(self),
            status,
            handled,
            bytes_out: 0,
        });
        Response::from_parts(parts, body)
    }

    fn finish(&self, status: StatusCode, handled: Instant, bytes_out: u64, end: StreamEnd) {
        if self.finished.swap(true, Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        let op = self.op.as_str();
        // A body that did not reach its end decides the outcome: a broken download is never
        // counted as a success (no extra metric attribute, so no extra series).
        let outcome = match end {
            StreamEnd::Completed => PhaseOutcome::of_status(status),
            StreamEnd::Dropped => PhaseOutcome::Aborted,
            StreamEnd::Error => PhaseOutcome::Error,
        }
        .as_str();
        let class = status_class(status);
        let m = &self.e.m;
        m.active.add(-1, &[KeyValue::new("operation", op)]);
        let attrs = [
            KeyValue::new("operation", op),
            KeyValue::new("outcome", outcome),
            KeyValue::new("http.status_class", class),
        ];
        m.requests.add(1, &attrs);
        if self.op == Operation::Probe {
            return;
        }
        let stream_outcome = match end {
            StreamEnd::Completed => PhaseOutcome::Ok,
            StreamEnd::Dropped => PhaseOutcome::Aborted,
            StreamEnd::Error => PhaseOutcome::Error,
        };
        self.record_phase(Phase::Stream, stream_outcome, handled, now);
        m.duration.record(
            now.saturating_duration_since(self.started).as_secs_f64(),
            &attrs,
        );
        let bytes_in = self.bytes_in.load(Ordering::Relaxed);
        for (direction, n) in [("in", bytes_in), ("out", bytes_out)] {
            let a = [
                KeyValue::new("operation", op),
                KeyValue::new("direction", direction),
            ];
            m.bytes.add(n, &a);
            m.body_size.record(n, &a);
        }
        let span = self.cx.span();
        span.set_attributes([
            KeyValue::new("outcome", outcome),
            KeyValue::new("http.status_class", class),
            KeyValue::new("http.response.status_code", i64::from(status.as_u16())),
            KeyValue::new("bytes_in", bytes_in as i64),
            KeyValue::new("bytes_out", bytes_out as i64),
            KeyValue::new("stream.end", end.as_str()),
        ]);
        if status.is_server_error() || end == StreamEnd::Error {
            span.set_status(Status::error(""));
        }
        span.end_with_timestamp(self.wall(now));
    }
}

impl Drop for RequestTrace {
    /// The handler was cancelled before producing a response (client gone): the request is
    /// counted as `aborted`, without status.
    fn drop(&mut self) {
        if self.finished.swap(true, Ordering::Relaxed) {
            return;
        }
        let op = self.op.as_str();
        self.e.m.active.add(-1, &[KeyValue::new("operation", op)]);
        self.e.m.requests.add(
            1,
            &[
                KeyValue::new("operation", op),
                KeyValue::new("outcome", PhaseOutcome::Aborted.as_str()),
            ],
        );
        let span = self.cx.span();
        span.set_attributes([
            KeyValue::new("outcome", PhaseOutcome::Aborted.as_str()),
            KeyValue::new("stream.end", StreamEnd::Dropped.as_str()),
        ]);
        span.end();
    }
}

impl Observer for RequestTrace {
    fn observe(&self, probe: Probe, started: Instant, ended: Instant) {
        let phase = match probe {
            Probe::IdentityVerify(k) => Phase::IdentityVerify(k),
            Probe::Rules(c) => Phase::Rules(c),
            Probe::View(c) => Phase::View(c),
        };
        self.record_phase(phase, PhaseOutcome::Ok, started, ended);
    }
}

fn status_class(status: StatusCode) -> &'static str {
    match status.as_u16() {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Request telemetry, as a middleware placed outside the global concurrency limit: the time a
/// request waits for a slot is part of its duration and of `requests.active`, and shows as the
/// `gateway.queue` phase ended by [`admitted`]. Installed only when telemetry is enabled.
pub(crate) async fn middleware(
    State(telemetry): State<Telemetry>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let op = Operation::classify(req.method(), req.uri().path(), req.uri().query());
    match telemetry.start(op) {
        Some(trace) => trace.run(next.run(req)).await,
        None => next.run(req).await,
    }
}

/// Ends the `gateway.queue` phase of the current request: called once the request holds a
/// slot of the concurrency limit. No-op outside a traced request.
pub(crate) fn admitted() {
    let _ = CURRENT
        .try_with(|t| t.record_phase(Phase::Queue, PhaseOutcome::Ok, t.started, Instant::now()));
}

/// Times `fut` as `phase` of the current request, with an outcome derived from its result.
/// Outside a traced request: awaits `fut` and nothing else.
pub(crate) async fn timed<F, T>(phase: Phase, fut: F, outcome: impl FnOnce(&T) -> PhaseOutcome) -> T
where
    F: Future<Output = T>,
{
    let Ok(trace) = CURRENT.try_with(Arc::clone) else {
        return fut.await;
    };
    let started = Instant::now();
    let r = fut.await;
    trace.record_phase(phase, outcome(&r), started, Instant::now());
    r
}

/// Outcome of a step that returns a ready response on failure.
pub(crate) fn of_result<T>(r: &Result<T, Response<Body>>) -> PhaseOutcome {
    match r {
        Ok(_) => PhaseOutcome::Ok,
        Err(resp) => PhaseOutcome::of_status(resp.status()),
    }
}

/// Outcome of a step that returns a response.
pub(crate) fn of_response(r: &Response<Body>) -> PhaseOutcome {
    PhaseOutcome::of_status(r.status())
}

/// Adds `n` bytes read from the client's request body to the current request. The caller
/// passes chunk lengths only.
pub(crate) fn add_bytes_in(n: u64) {
    let _ = CURRENT.try_with(|t| t.bytes_in.fetch_add(n, Ordering::Relaxed));
}

/// Attaches the workspace and repository identifiers to the current request span.
pub(crate) fn repo(ids: RepoIds) {
    let _ = CURRENT.try_with(|t| {
        t.cx.span().set_attributes([
            KeyValue::new("gitfacet.tenant.id", ids.tenant),
            KeyValue::new("gitfacet.repo", ids.repo),
        ])
    });
}

/// Response body that counts the bytes it yields (lengths only, never the content) and ends
/// the request's telemetry when the stream finishes, fails, or is dropped.
struct CountedBody {
    inner: Body,
    trace: Option<Arc<RequestTrace>>,
    status: StatusCode,
    handled: Instant,
    bytes_out: u64,
}

impl CountedBody {
    fn end(&mut self, end: StreamEnd) {
        if let Some(t) = self.trace.take() {
            t.finish(self.status, self.handled, self.bytes_out, end);
        }
    }
}

impl http_body::Body for CountedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.bytes_out += data.len() as u64;
                }
                if self.inner.is_end_stream() {
                    self.end(StreamEnd::Completed);
                }
            }
            Poll::Ready(Some(Err(_))) => self.end(StreamEnd::Error),
            Poll::Ready(None) => self.end(StreamEnd::Completed),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for CountedBody {
    fn drop(&mut self) {
        // An empty body may be dropped without ever being polled: that is a complete response.
        let end = if http_body::Body::is_end_stream(&self.inner) {
            StreamEnd::Completed
        } else {
            StreamEnd::Dropped
        };
        self.end(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_without_endpoint() {
        // `from_env` with the variable unset builds nothing.
        assert!(std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_none());
        assert!(!Telemetry::from_env().is_enabled());
        assert!(Telemetry::disabled().start(Operation::Upload).is_none());
    }

    #[test]
    fn operation_follows_the_git_protocol_not_the_method() {
        let (get, post) = (Method::GET, Method::POST);
        let c = Operation::classify;
        let repo = "/o/r.git";
        let up = Some("service=git-upload-pack");
        let rp = Some("service=git-receive-pack");
        assert_eq!(
            c(&get, &format!("{repo}/info/refs"), up),
            Operation::Advertise
        );
        assert_eq!(
            c(&post, &format!("{repo}/git-upload-pack"), None),
            Operation::Upload
        );
        assert_eq!(
            c(&get, &format!("{repo}/info/refs"), rp),
            Operation::ReceiveAdvertise
        );
        assert_eq!(
            c(&post, &format!("{repo}/git-receive-pack"), None),
            Operation::ReceivePack
        );
        assert_eq!(c(&get, "/ready", None), Operation::Probe);
        assert_eq!(c(&get, "/healthz", None), Operation::Probe);
        assert_eq!(c(&get, PROTECTED_RESOURCE_PATH, None), Operation::Discovery);
        assert_eq!(c(&get, "/x", None), Operation::NotFound);
        assert_eq!(
            c(&post, &format!("{repo}/info/refs"), up),
            Operation::NotFound
        );
    }

    #[test]
    fn sample_ratio_is_strict() {
        assert_eq!(sample_ratio(None), Ok(1.0));
        assert_eq!(sample_ratio(Some(" ")), Ok(1.0));
        assert_eq!(sample_ratio(Some("0.25")), Ok(0.25));
        assert_eq!(sample_ratio(Some("0")), Ok(0.0));
        for bad in ["0,25", "2", "-0.5", "x", "NaN", "inf"] {
            let err = sample_ratio(Some(bad)).unwrap_err();
            assert!(err.contains(SAMPLER_ARG_VAR) && !err.contains(bad), "{err}");
        }
    }

    #[test]
    fn header_entries_are_checked_one_by_one() {
        assert!(check_headers("H", "a=b,Authorization=Basic%20x%3Ay,").is_ok());
        assert!(check_headers("H", "").is_ok());
        for (raw, entry) in [
            ("garbage,,=x,a b=c", 1),
            ("a=b,,=x", 2),
            ("a=b,=x", 2),
            ("a=b,a b=c", 2),
            ("a=b,c=", 2),
            ("a=%zz", 1),
            ("a=%C3", 1),
            ("a=x%0Ay", 1),
        ] {
            let err = check_headers("H", raw).unwrap_err();
            assert!(err.contains(&format!("entry {entry} ")), "{raw}: {err}");
        }
    }

    /// Captures every `tracing` event of the current thread, all fields, as text.
    #[derive(Clone, Default)]
    struct Logs(Arc<std::sync::Mutex<Vec<String>>>);

    thread_local! {
        /// The capture installed on this thread, if any.
        static CAPTURE: std::cell::RefCell<Option<Logs>> = const { std::cell::RefCell::new(None) };
    }

    /// Global subscriber layer that hands each event to the current thread's [`Logs`].
    ///
    /// A per-test scoped subscriber (`set_default`) loses events under parallel tests:
    /// `tracing` caches each callsite's interest and the global max level, and while only one
    /// dispatcher is registered it recomputes them from whichever thread does the rebuild, so a
    /// thread without a subscriber can switch the test's events off. One global subscriber,
    /// installed once and never dropped, keeps them enabled everywhere.
    struct ToCurrentThread;

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for ToCurrentThread {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            CAPTURE.with(|c| {
                if let Some(logs) = c.borrow().as_ref() {
                    logs.record(event);
                }
            });
        }
    }

    /// Stops the capture of the current thread when dropped.
    struct CaptureGuard;

    impl Drop for CaptureGuard {
        fn drop(&mut self) {
            CAPTURE.with(|c| c.borrow_mut().take());
        }
    }

    impl Logs {
        fn record(&self, event: &tracing::Event<'_>) {
            struct V(String);
            impl tracing::field::Visit for V {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0.push_str(&format!("{}={v:?} ", f.name()));
                }
            }
            let mut v = V(format!("{} ", event.metadata().level()));
            event.record(&mut v);
            self.0.lock().unwrap().push(v.0);
        }

        fn install(&self) -> CaptureGuard {
            static GLOBAL: std::sync::Once = std::sync::Once::new();
            GLOBAL.call_once(|| {
                tracing::subscriber::set_global_default(
                    tracing_subscriber::layer::SubscriberExt::with(
                        tracing_subscriber::Registry::default(),
                        ToCurrentThread,
                    ),
                )
                .expect("no other global tracing subscriber in the gateway's unit tests")
            });
            CAPTURE.with(|c| *c.borrow_mut() = Some(self.clone()));
            CaptureGuard
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    /// Every invalid setting disables telemetry with exactly one line naming the variable, and
    /// no line ever contains a header name or value, or the rejected value.
    #[test]
    fn invalid_settings_disable_telemetry_without_printing_values() {
        let logs = Logs::default();
        let _g = logs.install();
        const EP: &str = "http://127.0.0.1:4318";
        // (variables, expected text in the line, texts that must not appear)
        type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a [&'a str]);
        let cases: [Case; 9] = [
            (
                &[(ENDPOINT_VAR, EP), (HEADER_VARS[0], "garbage,,=x,a b=c")],
                "OTEL_EXPORTER_OTLP_HEADERS: entry 1 ",
                &["garbage", "a b"],
            ),
            (
                &[
                    (ENDPOINT_VAR, EP),
                    (HEADER_VARS[0], "Authorization=Basic%20SECRETVAL,a b=c"),
                ],
                "OTEL_EXPORTER_OTLP_HEADERS: entry 2 ",
                &["SECRETVAL", "Authorization", "Basic"],
            ),
            (
                &[(ENDPOINT_VAR, EP), (HEADER_VARS[1], "x-key=SECRETVAL%2")],
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS: entry 1 ",
                &["SECRETVAL", "x-key"],
            ),
            (
                &[(ENDPOINT_VAR, EP), (SAMPLER_ARG_VAR, "0,25")],
                SAMPLER_ARG_VAR,
                &["0,25"],
            ),
            (
                &[(ENDPOINT_VAR, EP), (COMPRESSION_VAR, "zstd")],
                COMPRESSION_VAR,
                &["zstd"],
            ),
            (
                &[(ENDPOINT_VAR, EP), (METRICS_COMPRESSION_VAR, "brotli")],
                METRICS_COMPRESSION_VAR,
                &["brotli"],
            ),
            (
                &[(ENDPOINT_VAR, "https://otlp.example/x?api_key=SECRETVAL")],
                ENDPOINT_VAR,
                &["SECRETVAL", "otlp.example"],
            ),
            (
                &[(ENDPOINT_VAR, "https://user:SECRETVAL@otlp.example")],
                ENDPOINT_VAR,
                &["SECRETVAL", "otlp.example"],
            ),
            (
                &[(ENDPOINT_VAR, "http://collector.example:4318")],
                ENDPOINT_VAR,
                &["collector.example"],
            ),
        ];
        // Outside any runtime: an invalid setting is refused before anything is built.
        for (vars, expected, absent) in cases {
            let t = Telemetry::from_lookup(lookup(vars));
            assert!(!t.is_enabled(), "{vars:?}");
            let lines = logs.take();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].starts_with("WARN "), "{lines:?}");
            assert!(lines[0].contains("telemetry export disabled"), "{lines:?}");
            assert!(lines[0].contains(expected), "{lines:?}");
            for a in absent {
                assert!(!lines[0].contains(a), "{a} printed: {lines:?}");
            }
        }
        // Unset or empty endpoint: off, silently, whatever the other variables say.
        for vars in [&[][..], &[(ENDPOINT_VAR, " "), (SAMPLER_ARG_VAR, "x")][..]] {
            assert!(!Telemetry::from_lookup(lookup(vars)).is_enabled());
        }
        assert!(logs.take().is_empty());
    }

    #[test]
    fn valid_settings_enable_telemetry_and_log_no_secret() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _rt = rt.enter();
        let logs = Logs::default();
        let _g = logs.install();
        let get = lookup(&[
            (ENDPOINT_VAR, "http://127.0.0.1:4318/"),
            (
                HEADER_VARS[0],
                "Authorization=Basic%20SECRETVAL,x-scope=SECRETVAL2",
            ),
            (SAMPLER_ARG_VAR, "0.5"),
            (COMPRESSION_VAR, "GZIP"),
            (METRICS_COMPRESSION_VAR, "none"),
        ]);
        assert_eq!(
            Settings::read(&get).unwrap(),
            Some(Settings {
                endpoint: "http://127.0.0.1:4318".into(),
                ratio: 0.5,
                gzip_traces: true,
                gzip_metrics: false,
            })
        );
        let t = Telemetry::from_lookup(get);
        assert!(t.is_enabled());
        rt.block_on(t.shutdown_within(Duration::from_millis(200)));
        let lines = logs.take().join("\n");
        assert!(lines.contains("telemetry export enabled"), "{lines}");
        for secret in ["SECRETVAL", "Authorization", "x-scope"] {
            assert!(!lines.contains(secret), "{secret} printed: {lines}");
        }
    }

    #[test]
    fn endpoint_must_be_https_or_loopback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _g = rt.enter();
        assert!(build_otlp("http://collector.example:4318", 1.0).is_err());
        assert!(build_otlp("not a url", 1.0).is_err());
        assert!(build_otlp("https://collector.example/otlp?k=v", 1.0).is_err());
        let ok = build_otlp("http://127.0.0.1:4318", 1.0).unwrap();
        assert!(ok.is_enabled());
        rt.block_on(ok.shutdown_within(Duration::from_millis(200)));
    }

    /// A receiver that accepts connections and never answers: the flush gives up at its single
    /// deadline, and the runtime (hence the process) does not wait for it afterwards.
    #[test]
    fn shutdown_never_waits_past_its_deadline() {
        let started = Instant::now();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (flush, accepted) = rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", l.local_addr().unwrap());
            let accepted = Arc::new(AtomicUsize::new(0));
            let a = accepted.clone();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = l.accept().await {
                    a.fetch_add(1, Ordering::SeqCst);
                    held.push(s);
                }
            });
            let t = build_otlp(&endpoint, 1.0).unwrap();
            for _ in 0..3 {
                drop(t.start(Operation::Advertise));
            }
            let at = Instant::now();
            t.shutdown_within(Duration::from_millis(800)).await;
            (at.elapsed(), accepted)
        });
        drop(rt);
        let total = started.elapsed();
        // The receiver was really contacted: the flush was blocked on it, not skipped.
        assert!(accepted.load(Ordering::SeqCst) >= 1);
        assert!(
            flush >= Duration::from_millis(700) && flush < Duration::from_millis(1300),
            "flush took {flush:?}"
        );
        assert!(
            total < Duration::from_millis(2500),
            "process held {total:?}"
        );
    }

    /// Content encoding and body of each export received.
    type Exports = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

    /// Receiver answering every export with `status`; records content encodings and bodies.
    async fn answering(status: StatusCode) -> (String, Exports) {
        let got: Exports = Arc::default();
        let g = got.clone();
        let app = axum::Router::new().fallback(move |req: Request<Body>| {
            let got = g.clone();
            async move {
                let encoding = req
                    .headers()
                    .get("content-encoding")
                    .map(|v| v.to_str().unwrap().to_string())
                    .unwrap_or_default();
                let body = axum::body::to_bytes(req.into_body(), 16 << 20)
                    .await
                    .unwrap();
                got.lock().unwrap().push((encoding, body.to_vec()));
                status
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), got)
    }

    fn export_request(endpoint: &str, path: &str) -> opentelemetry_http::Request<Bytes> {
        opentelemetry_http::Request::builder()
            .method("POST")
            .uri(format!("{endpoint}{path}"))
            .header("authorization", "Basic SECRETVAL")
            .body(Bytes::from_static(b"x"))
            .unwrap()
    }

    /// Failed exports are logged once per minute per signal and problem, with fixed values only.
    #[tokio::test(flavor = "multi_thread")]
    async fn export_failures_are_logged_once_per_minute_without_secrets() {
        use opentelemetry_http::HttpClient as _;
        let logs = Logs::default();
        let _g = logs.install();
        let (endpoint, _) = answering(StatusCode::UNAUTHORIZED).await;
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let client = OtlpClient {
            http: reqwest::Client::new(),
            rt: tokio::runtime::Handle::current(),
            problems: Arc::new(ExportProblems::new()),
        };
        for _ in 0..3 {
            let r = client
                .send_bytes(export_request(&endpoint, "/v1/traces"))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        client
            .send_bytes(export_request(&endpoint, "/v1/metrics"))
            .await
            .unwrap();
        for _ in 0..2 {
            assert!(client
                .send_bytes(export_request(&closed, "/v1/metrics"))
                .await
                .is_err());
        }
        let lines = logs.take();
        assert_eq!(lines.len(), 3, "{lines:#?}");
        let has = |needle: &[&str]| lines.iter().any(|l| needle.iter().all(|n| l.contains(n)));
        assert!(has(&[
            "signal=\"traces\"",
            "problem=\"status_4xx\"",
            "suppressed=0"
        ]));
        assert!(has(&["signal=\"metrics\"", "problem=\"status_4xx\""]));
        assert!(has(&["signal=\"metrics\"", "problem=\"connect\""]));
        let all = lines.join("\n");
        for secret in ["SECRETVAL", "127.0.0.1", "authorization", "/v1/"] {
            assert!(!all.contains(secret), "{secret} printed: {all}");
        }
    }

    /// Holds every span it receives (a batch processor whose export never completes).
    #[derive(Debug, Default)]
    struct Hold(std::sync::Mutex<Vec<SpanData>>);

    impl SpanProcessor for Hold {
        fn on_start(&self, _: &mut opentelemetry_sdk::trace::Span, _: &Context) {}
        fn on_end(&self, span: SpanData) {
            self.0.lock().unwrap().push(span);
        }
        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }
        fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    /// Spans beyond the backlog are dropped and reported; exported batches free the backlog.
    #[test]
    fn full_span_queue_is_reported() {
        let logs = Logs::default();
        let _g = logs.install();
        let problems = Arc::new(ExportProblems::new());
        let backlog = Arc::new(Backlog {
            pending: AtomicUsize::new(0),
            cap: 2,
            problems,
        });
        let held = SdkTracerProvider::builder()
            .with_span_processor(BoundedProcessor {
                inner: Hold::default(),
                backlog: backlog.clone(),
            })
            .build();
        let tracer = held.tracer("t");
        for _ in 0..5 {
            tracer.start("s").end();
        }
        assert_eq!(backlog.pending.load(Ordering::Relaxed), 2);
        let lines = logs.take();
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert!(lines[0].contains("problem=\"queue_full\""), "{lines:?}");

        // Exported spans leave the backlog: a cap of 1 never drops with a working exporter.
        let backlog = Arc::new(Backlog {
            pending: AtomicUsize::new(0),
            cap: 1,
            problems: Arc::new(ExportProblems::new()),
        });
        let exported = opentelemetry_sdk::trace::InMemorySpanExporter::default();
        let flowing = SdkTracerProvider::builder()
            .with_span_processor(BoundedProcessor {
                inner: opentelemetry_sdk::trace::SimpleSpanProcessor::new(CountingExporter {
                    inner: exported.clone(),
                    backlog: backlog.clone(),
                }),
                backlog: backlog.clone(),
            })
            .build();
        let tracer = flowing.tracer("t");
        for _ in 0..5 {
            tracer.start("s").end();
        }
        assert_eq!(exported.get_finished_spans().unwrap().len(), 5);
        assert_eq!(backlog.pending.load(Ordering::Relaxed), 0);
        assert!(logs.take().is_empty());
    }

    /// `OTEL_EXPORTER_OTLP_COMPRESSION=gzip` really compresses what is sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn gzip_compression_is_applied() {
        let (endpoint, got) = answering(StatusCode::OK).await;
        let t = Telemetry::from_lookup(lookup(&[
            (ENDPOINT_VAR, &endpoint),
            (COMPRESSION_VAR, "gzip"),
        ]));
        drop(t.start(Operation::Upload));
        let e = t.0.clone().unwrap();
        tokio::task::spawn_blocking(move || e.tracers.force_flush().unwrap())
            .await
            .unwrap();
        let got = got.lock().unwrap();
        let (encoding, body) = got.first().expect("one export");
        assert_eq!(encoding, "gzip");
        let mut plain = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&body[..]), &mut plain)
            .unwrap();
        assert!(plain.windows(15).any(|w| w == b"gateway.request"));
    }
}
