//! M0 measurement: IronRDP's client engine (`ironrdp-client` 0.3.0 on `ironrdp` 0.19.0) against
//! xrdp in a local rootless container (`tools/servers.sh`).
//!
//! Usage: `rdp-probe <state-dir> <results-dir>`. Each scenario is one connection; every result
//! prints one line and all of them go to `<results-dir>/rdp-probe.json`. First frames are saved
//! as PNG files in `<results-dir>`. Research code: it measures, it is not product code.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use ironrdp_client::config::{ConfigBuilder, Destination};
use ironrdp_client::h264::H264DecoderFactory;
use ironrdp_client::output_channel::output_channel;
use ironrdp_client::rdp::{RdpClient, RdpInputEvent, RdpInputSender, RdpOutputEvent};
use ironrdp_egfx::decode::{
    DecodeStatus, DecodedFrame, DecodedPicture, DecoderResult, H264Decoder, OpenH264Decoder,
    Yuv420Frame,
};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use smallvec::smallvec;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
struct Row {
    scenario: String,
    check: String,
    status: &'static str,
    detail: String,
}

#[derive(Default)]
struct Report {
    rows: Vec<Row>,
}

impl Report {
    fn add(&mut self, scenario: &str, check: &str, ok: Option<bool>, detail: impl Into<String>) {
        let status = match ok {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "INFO",
        };
        // Error texts carry source paths under the home folder (the cargo registry); the
        // results are published, so the home folder is written as `~`.
        let mut detail: String = detail.into();
        if let Some(home) = std::env::var_os("HOME")
            .and_then(|h| h.into_string().ok())
            .filter(|h| h.len() > 1)
        {
            detail = detail.replace(&home, "~");
        }
        let row = Row {
            scenario: scenario.into(),
            check: check.into(),
            status,
            detail,
        };
        println!(
            "{status:<5} {:<22} {:<38} {}",
            row.scenario, row.check, row.detail
        );
        self.rows.push(row);
    }
}

/// Counts what reaches the H.264 decoder, so a run shows whether the server sent AVC at all.
struct Counting {
    inner: Box<dyn H264Decoder>,
    frames: Arc<AtomicU64>,
}

impl H264Decoder for Counting {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.inner.decode(data)
    }
    fn submit(&mut self, data: &[u8]) -> DecoderResult<DecodeStatus> {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.inner.submit(data)
    }
    fn poll_decoded(&mut self) -> Option<DecoderResult<DecodedPicture>> {
        self.inner.poll_decoded()
    }
    fn flush(&mut self) {
        self.inner.flush();
    }
    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.inner.decode_yuv420(data)
    }
    fn decode_yuv420_into(&mut self, data: &[u8], out: &mut Yuv420Frame) -> DecoderResult<()> {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.inner.decode_yuv420_into(data, out)
    }
    fn supports_yuv420(&self) -> bool {
        self.inner.supports_yuv420()
    }
    fn submit_returns_yuv420(&self) -> bool {
        self.inner.submit_returns_yuv420()
    }
    fn wait_until_ready(&mut self) -> bool {
        self.inner.wait_until_ready()
    }
    fn reset(&mut self) {
        self.inner.reset();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Graphics {
    /// MS-RDPEGFX with an H.264 decoder (OpenH264 built from source).
    EgfxH264,
    /// MS-RDPEGFX without an H.264 decoder: only codecs that need none are offered.
    EgfxNoH264,
    /// No graphics pipeline: fast-path bitmap updates / surface commands (MS-RDPBCGR).
    Legacy,
}

#[derive(Clone, Copy, PartialEq)]
enum Trust {
    /// Strict validation; the callback accepts exactly the pinned certificate.
    Pinned,
    /// Strict validation; the callback refuses (a changed pin).
    WrongPin,
    /// Strict validation and no callback: a self-signed certificate must fail.
    StrictOnly,
}

#[derive(Clone, Copy, PartialEq)]
enum Disrupt {
    None,
    /// The server stops answering mid-session (container frozen).
    FreezeInSession,
    /// The server goes away mid-session (container restarted).
    KillInSession,
    /// The server is frozen before we connect.
    FrozenBeforeConnect,
    /// Only the connection is cut (xrdp's per-connection child is killed); the X session lives
    /// on, so auto-reconnect (MS-RDPBCGR 5.5) can resume it.
    DropConnection,
}

#[derive(Clone, Copy, PartialEq)]
enum Srv {
    /// xrdp: TLS security only (it has no CredSSP).
    Xrdp,
    /// FreeRDP's shadow server with NLA only (CredSSP + NTLM).
    FreerdpNla,
}

struct Scenario {
    server: Srv,
    /// Offer HYBRID (CredSSP) in the X.224 negotiation request (MS-RDPBCGR 2.2.1.1.1).
    credssp: bool,
    name: &'static str,
    disrupt: Disrupt,
    graphics: Graphics,
    trust: Trust,
    wrong_password: bool,
    exercise: bool,
}

struct Env {
    host: String,
    port: u16,
    nla_port: u16,
    password: Zeroizing<String>,
    pin: [u8; 32],
    results: PathBuf,
}

impl Env {
    fn load(state: &Path, results: &Path) -> Result<Self> {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(state.join("servers.json"))?)?;
        let s = &v["servers"]["m0-xrdp"];
        let der = std::fs::read(state.join("tls/cert.der")).context("tls/cert.der")?;
        Ok(Self {
            host: s["host"].as_str().context("host")?.to_string(),
            port: u16::try_from(s["port"].as_u64().context("port")?)?,
            nla_port: u16::try_from(
                v["servers"]["m0-freerdp-nla"]["port"]
                    .as_u64()
                    .context("nla port")?,
            )?,
            password: Zeroizing::new(
                std::fs::read_to_string(state.join("password"))?
                    .trim()
                    .to_string(),
            ),
            pin: Sha256::digest(&der).into(),
            results: results.to_path_buf(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let state = PathBuf::from(
        args.next()
            .context("usage: rdp-probe <state-dir> <results-dir>")?,
    );
    let results = PathBuf::from(
        args.next()
            .context("usage: rdp-probe <state-dir> <results-dir>")?,
    );
    std::fs::create_dir_all(&results)?;
    let log = std::fs::File::create(results.join("rdp-probe-trace.log"))?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,ironrdp_egfx=debug,ironrdp_connector=debug,ironrdp_connector::credssp=info,ironrdp_client=debug".into()),
        )
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log))
        .init();
    let env = Env::load(&state, &results)?;
    let mut report = Report::default();

    libloading_check(&mut report);

    let scenarios = [
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "egfx-h264",
            graphics: Graphics::EgfxH264,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: true,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "egfx-no-h264",
            graphics: Graphics::EgfxNoH264,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "legacy-bitmaps",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "changed-pin",
            graphics: Graphics::Legacy,
            trust: Trust::WrongPin,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "strict-no-callback",
            graphics: Graphics::Legacy,
            trust: Trust::StrictOnly,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::None,
            name: "wrong-password",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: true,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::FreezeInSession,
            name: "server-frozen",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::KillInSession,
            name: "server-killed",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::FrozenBeforeConnect,
            name: "connect-to-frozen",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::Xrdp,
            credssp: true,
            disrupt: Disrupt::DropConnection,
            name: "auto-reconnect",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::FreerdpNla,
            credssp: true,
            disrupt: Disrupt::None,
            name: "nla-ntlm",
            graphics: Graphics::EgfxH264,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
        Scenario {
            server: Srv::FreerdpNla,
            credssp: true,
            disrupt: Disrupt::None,
            name: "nla-wrong-password",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: true,
            exercise: false,
        },
        Scenario {
            server: Srv::FreerdpNla,
            credssp: false,
            disrupt: Disrupt::None,
            name: "nla-server-tls-client",
            graphics: Graphics::Legacy,
            trust: Trust::Pinned,
            wrong_password: false,
            exercise: false,
        },
    ];
    let only = std::env::var("M0_ONLY").ok();
    for s in scenarios
        .iter()
        .filter(|s| only.as_deref().is_none_or(|o| s.name.starts_with(o)))
    {
        if let Err(e) = run(&env, s, &mut report).await {
            report.add(s.name, "scenario", Some(false), format!("{e:#}"));
        }
        // xrdp-sesman needs a moment to tear the previous session down.
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    std::fs::write(
        results.join("rdp-probe.json"),
        serde_json::to_string_pretty(&report.rows)?,
    )?;
    let fails = report.rows.iter().filter(|r| r.status == "FAIL").count();
    println!("\n{} results, {fails} failed", report.rows.len());
    Ok(())
}

/// The `openh264-libloading` path verifies the library against Cisco's published hashes; does
/// the distribution's library (Fedora's openh264 package) pass?
fn libloading_check(report: &mut Report) {
    for path in ["/usr/lib64/libopenh264.so.8", "/usr/lib64/libopenh264.so.7"] {
        if !Path::new(path).exists() {
            continue;
        }
        let r = OpenH264Decoder::from_library_path(Path::new(path));
        report.add(
            "openh264",
            &format!("from_library_path({path})"),
            None,
            match r {
                Ok(_) => "loaded".to_string(),
                Err(e) => format!("refused: {e}"),
            },
        );
    }
}

async fn run(env: &Env, s: &Scenario, report: &mut Report) -> Result<()> {
    let h264_frames = Arc::new(AtomicU64::new(0));
    let callback_seen = Arc::new(AtomicBool::new(false));
    let pin = env.pin;
    let trust = s.trust;
    let seen = callback_seen.clone();
    let cb: ironrdp_tls::CertificateValidationCallback =
        Arc::new(move |der: &[u8], endpoint: &str, why: &str| {
            seen.store(true, Ordering::SeqCst);
            let fp: [u8; 32] = Sha256::digest(der).into();
            eprintln!(
                "certificate callback: endpoint {endpoint}, reason {why}, sha256 {}",
                hex::encode(fp)
            );
            trust == Trust::Pinned && fp == pin
        });

    let password: Zeroizing<String> = if s.wrong_password {
        Zeroizing::new("not-the-password".to_string())
    } else {
        env.password.clone()
    };
    let mut builder = ConfigBuilder::new()
        .with_destination(Destination::new(format!(
            "{}:{}",
            env.host,
            if s.server == Srv::Xrdp {
                env.port
            } else {
                env.nla_port
            }
        ))?)
        // Client identity sent in the Client Info and core data blocks (MS-RDPBCGR 2.2.1.3.2, 2.2.1.11.1.1).
        .with_client_build(0)
        .with_client_dir("C:\\Windows\\System32\\mstscax.dll")
        .with_platform(ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNIX)
        .with_client_name("m0-probe")
        .with_username("tester")
        .with_password(password.as_str())
        .with_desktop_width(1024)
        .with_desktop_height(768)
        // INFO_AUTOLOGON (MS-RDPBCGR 2.2.1.11.1.1): log in with these credentials, no login screen.
        .with_autologon(true)
        .with_tls(true)
        // xrdp does not implement CredSSP; offering it shows how negotiation falls back.
        .with_credssp(s.credssp)
        .with_certificate_validation(ironrdp_tls::CertificateValidation::Strict)
        // The default is 900 s (Windows App's); a connection manager wants a short one.
        .with_connection_timeout(Duration::from_secs(
            if s.disrupt == Disrupt::FrozenBeforeConnect {
                10
            } else {
                30
            },
        ));
    if s.trust != Trust::StrictOnly {
        builder = builder.with_certificate_validation_callback(cb);
    }
    builder = match s.graphics {
        Graphics::EgfxH264 => {
            let frames = h264_frames.clone();
            builder
                .with_graphics_pipeline(true)
                .with_h264_decoder(Some(H264DecoderFactory::new(move || {
                    let inner = OpenH264Decoder::new().ok()?;
                    Some(Box::new(Counting {
                        inner: Box::new(inner),
                        frames: frames.clone(),
                    }) as Box<dyn H264Decoder>)
                })))
        }
        Graphics::EgfxNoH264 => builder.with_graphics_pipeline(true).with_h264_decoder(None),
        Graphics::Legacy => builder
            .with_graphics_pipeline(false)
            .with_h264_decoder(None),
    };
    let config = builder.build()?;
    drop(password);

    if s.disrupt == Disrupt::FrozenBeforeConnect {
        podman(&["pause", "m0-xrdp"])?;
    }
    let (tx, mut rx) = output_channel(64);
    let mut client = RdpClient::new(config, tx);
    if s.disrupt == Disrupt::DropConnection {
        client = client.with_auto_reconnect(3);
    }
    let input = client.input_sender();
    let t0 = Instant::now();
    // `RdpClient::run` is not `Send` (as in ironrdp-viewer, it gets a thread and runtime of its own).
    let task = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(client.run());
        }
    });

    let mut connected_at = None;
    let mut first_frame: Option<(Duration, Vec<u32>, u16, u16)> = None;
    let mut last_frame: Option<(Vec<u32>, u16, u16)> = None;
    // The session's own desktop (startwm sets #2e6f9e), as opposed to xrdp's connecting screen.
    let mut desktop_at: Option<Duration> = None;
    let mut auth = None;
    let mut ended = None;
    let mut frames = 0u64;
    let mut desktop_sizes = vec![];
    let mut other_events = vec![];
    let deadline = t0
        + Duration::from_secs(match s.disrupt {
            Disrupt::None if s.exercise => 40,
            Disrupt::None => 25,
            Disrupt::FreezeInSession => 100,
            Disrupt::KillInSession => 60,
            Disrupt::FrozenBeforeConnect => 40,
            Disrupt::DropConnection => 45,
        });
    let mut reconnected_at: Option<Duration> = None;
    let mut reconnect_attempts = 0u32;
    let mut disrupted_at: Option<Instant> = None;
    let mut phase = Phase::WaitFirstFrame;
    let mut phase_at = Instant::now();
    let mut frame_before_typing: Option<Vec<u32>> = None;
    let mut exercise_results = vec![];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let ev =
            tokio::time::timeout(Duration::from_millis(200).min(deadline - now), rx.recv()).await;
        match ev {
            Ok(Some(ev)) => match ev {
                RdpOutputEvent::Authentication {
                    certificate,
                    kerberos,
                } => {
                    auth = Some(format!("TLS security: {certificate}, Kerberos: {kerberos}"));
                }
                RdpOutputEvent::Connected => connected_at = Some(t0.elapsed()),
                RdpOutputEvent::DesktopSize(sz) => {
                    desktop_sizes.push(format!("{}x{}", sz.width, sz.height))
                }
                RdpOutputEvent::Image {
                    buffer,
                    width,
                    height,
                } => {
                    frames += 1;
                    let (w, h) = (width.get(), height.get());
                    if desktop_at.is_none()
                        && buffer
                            .get(usize::from(w) * 10 + 10)
                            .is_some_and(|p| near(*p, 0x2e6f9e))
                    {
                        desktop_at = Some(t0.elapsed());
                        if let Some(png) =
                            Some(env.results.join(format!("rdp-{}-desktop.png", s.name)))
                        {
                            save_png(&png, &buffer, w, h)?;
                        }
                    }
                    if first_frame.is_none() {
                        first_frame = Some((t0.elapsed(), buffer.clone(), w, h));
                        phase_at = Instant::now();
                        phase = Phase::Settle;
                    }
                    last_frame = Some((buffer, w, h));
                }
                RdpOutputEvent::ConnectionFailure(e) => {
                    ended = Some(format!("ConnectionFailure: {e:#}"));
                    break;
                }
                RdpOutputEvent::Terminated(r) => {
                    ended = Some(match r {
                        Ok(reason) => format!("Terminated: {reason:?}"),
                        Err(e) => format!("Terminated with error: {e:#}"),
                    });
                    break;
                }
                RdpOutputEvent::LogonError(e) => other_events.push(format!("LogonError {e:?}")),
                RdpOutputEvent::ServerStatus(c) => other_events.push(format!("ServerStatus {c:?}")),
                RdpOutputEvent::AutoReconnecting {
                    attempt,
                    maximum_attempts,
                    response,
                    ..
                } => {
                    reconnect_attempts = attempt;
                    other_events.push(format!("AutoReconnecting {attempt}/{maximum_attempts}"));
                    let _ = response.send(ironrdp_client::rdp::AutoReconnectDecision::Continue);
                }
                RdpOutputEvent::AutoReconnected => {
                    reconnected_at = disrupted_at.map(|t| t.elapsed());
                    other_events.push("AutoReconnected".into());
                }
                RdpOutputEvent::DisplayResizeFallback(r) => {
                    other_events.push(format!("DisplayResizeFallback {r:?}"))
                }
                RdpOutputEvent::MonitorLayout(m) => {
                    other_events.push(format!("MonitorLayout {} monitor(s)", m.len()))
                }
                RdpOutputEvent::MonitorLayoutRejected => {
                    other_events.push("MonitorLayoutRejected".into())
                }
                _ => {}
            },
            Ok(None) => {
                ended = Some("output channel closed".into());
                break;
            }
            Err(_) => {}
        }

        // Take the server away once its desktop is up.
        if disrupted_at.is_none()
            && desktop_at.is_some()
            && matches!(
                s.disrupt,
                Disrupt::FreezeInSession | Disrupt::KillInSession | Disrupt::DropConnection
            )
        {
            podman(match s.disrupt {
                Disrupt::FreezeInSession => &["pause", "m0-xrdp"],
                Disrupt::KillInSession => &["restart", "-t", "0", "m0-xrdp"],
                // xrdp forks one child per connection; pid 1 is the listener.
                _ => &[
                    "exec",
                    "m0-xrdp",
                    "sh",
                    "-c",
                    "kill -9 $(pgrep -P 1 -x xrdp)",
                ],
            })?;
            disrupted_at = Some(Instant::now());
            phase = Phase::Closing;
        }

        if s.disrupt == Disrupt::DropConnection
            && reconnected_at.is_some()
            && phase_at.elapsed() > Duration::from_secs(3)
        {
            if !matches!(phase, Phase::Closing) || ended.is_none() {
                input.request_graceful_close();
            }
            phase_at = Instant::now();
        }

        // The input and resize exercise, driven by time after the first frame.
        if s.disrupt != Disrupt::None {
            // no exercise, no graceful close: wait for the engine to notice
        } else if s.exercise {
            let since = phase_at.elapsed();
            match phase {
                Phase::WaitFirstFrame => {}
                Phase::Settle if since > Duration::from_secs(3) => {
                    // xeyes follows the pointer: moving it must change the picture.
                    let before = last_frame.as_ref().map(|f| f.0.clone());
                    send_mouse(&input, 900, 700)?;
                    phase = Phase::Moved(before);
                    phase_at = Instant::now();
                }
                Phase::Moved(ref before) if since > Duration::from_secs(2) => {
                    let changed = changed_pixels(
                        before.as_deref(),
                        last_frame.as_ref().map(|f| f.0.as_slice()),
                    );
                    exercise_results.push((
                        "mouse move (xeyes follows it)",
                        changed > 0,
                        format!("{changed} pixels changed"),
                    ));
                    // Over the xterm (no window manager: focus follows the pointer), then type.
                    send_mouse(&input, 500, 350)?;
                    phase = Phase::PointerOnXterm;
                    phase_at = Instant::now();
                }
                Phase::PointerOnXterm if since > Duration::from_secs(2) => {
                    frame_before_typing = last_frame.as_ref().map(|f| f.0.clone());
                    // "m0" as scancodes (MS-RDPBCGR 2.2.8.1.2.2.1), then "ü€" as Unicode events (2.2.8.1.2.2.2).
                    for sc in [0x32u8, 0x0B] {
                        send(
                            &input,
                            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), sc),
                        )?;
                        send(
                            &input,
                            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, sc),
                        )?;
                    }
                    for ch in "ü€".encode_utf16() {
                        send(
                            &input,
                            FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), ch),
                        )?;
                        send(
                            &input,
                            FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, ch),
                        )?;
                    }
                    phase = Phase::Typed;
                    phase_at = Instant::now();
                }
                Phase::Typed if since > Duration::from_secs(2) => {
                    let changed = changed_pixels(
                        frame_before_typing.as_deref(),
                        last_frame.as_ref().map(|f| f.0.as_slice()),
                    );
                    exercise_results.push((
                        "keyboard into xterm",
                        changed > 0,
                        format!("{changed} pixels changed"),
                    ));
                    if let Some((buf, w, h)) = &last_frame {
                        save_png(
                            &env.results.join(format!("rdp-{}-after-input.png", s.name)),
                            buf,
                            *w,
                            *h,
                        )?;
                    }
                    // Dynamic resize through Display Control (MS-RDPEDISP 2.2.2.2).
                    input
                        .try_send(RdpInputEvent::Resize {
                            width: 1280,
                            height: 720,
                            scale_factor: 100,
                            physical_size: None,
                        })
                        .map_err(|e| anyhow!("resize: {e}"))?;
                    phase = Phase::Resized;
                    phase_at = Instant::now();
                }
                Phase::Resized if since > Duration::from_secs(5) => {
                    let size = last_frame.as_ref().map(|f| (f.1, f.2));
                    exercise_results.push((
                        "resize to 1280x720 (MS-RDPEDISP)",
                        size == Some((1280, 720)),
                        format!("frame size now {size:?}, DesktopSize events {desktop_sizes:?}"),
                    ));
                    if let Some((buf, w, h)) = &last_frame {
                        save_png(
                            &env.results.join(format!("rdp-{}-after-resize.png", s.name)),
                            buf,
                            *w,
                            *h,
                        )?;
                    }
                    input.request_graceful_close();
                    phase = Phase::Closing;
                    phase_at = Instant::now();
                }
                _ => {}
            }
        } else if first_frame.is_some()
            && phase_at.elapsed() > Duration::from_secs(2)
            && !matches!(phase, Phase::Closing)
        {
            input.request_graceful_close();
            phase = Phase::Closing;
        }
    }
    let noticed_after = disrupted_at.map(|t| t.elapsed());
    if ended.is_none() {
        input.request_close();
    }
    if matches!(
        s.disrupt,
        Disrupt::FreezeInSession | Disrupt::FrozenBeforeConnect
    ) {
        podman(&["unpause", "m0-xrdp"])?;
    }
    if s.disrupt == Disrupt::DropConnection {
        let _ = tokio::task::spawn_blocking(move || task.join()).await;
        report.add(
            s.name,
            "connection cut, session resumed",
            Some(reconnected_at.is_some()),
            format!(
                "reconnected {:?} ms after the cut, attempts {reconnect_attempts}, frames {frames}; events {other_events:?}; ended {ended:?}",
                reconnected_at.map(|d| d.as_millis())
            ),
        );
        return Ok(());
    }
    if s.disrupt != Disrupt::None {
        let elapsed = t0.elapsed();
        let _ = tokio::task::spawn_blocking(move || task.join()).await;
        let detail = match (&ended, s.disrupt) {
            (Some(e), Disrupt::FrozenBeforeConnect) => {
                format!("ended after {} ms: {e}", elapsed.as_millis())
            }
            (Some(e), _) => format!(
                "ended {} ms after the server went away: {e}",
                noticed_after.map(|d| d.as_millis()).unwrap_or_default()
            ),
            (None, Disrupt::FrozenBeforeConnect) => {
                format!("still connecting after {} s", elapsed.as_secs())
            }
            (None, _) => format!(
                "session still open {} s after the server went away (no keepalive noticed it)",
                noticed_after.map(|d| d.as_secs()).unwrap_or_default()
            ),
        };
        report.add(s.name, "typed end, no hang", Some(ended.is_some()), detail);
        if s.disrupt == Disrupt::KillInSession {
            // The restarted container needs a moment before the next scenario.
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        return Ok(());
    }
    let joined = tokio::task::spawn_blocking(move || task.join());
    let _ = tokio::time::timeout(Duration::from_secs(10), joined).await;

    let name = s.name;
    if let Some(a) = &auth {
        report.add(name, "security negotiated", None, a.clone());
    }
    report.add(
        name,
        "TLS certificate callback",
        None,
        if callback_seen.load(Ordering::SeqCst) {
            "called (self-signed certificate)"
        } else {
            "not called"
        },
    );
    // An NLA-only server must refuse a client that does not offer CredSSP.
    let expect_session =
        s.trust == Trust::Pinned && !s.wrong_password && (s.credssp || s.server == Srv::Xrdp);
    match (&first_frame, expect_session) {
        (Some((t, buf, w, h)), true) => {
            let png = env.results.join(format!("rdp-{name}-first-frame.png"));
            save_png(&png, buf, *w, *h)?;
            let bg = dominant_colour(buf);
            report.add(
                name,
                "connect + first frame",
                Some(true),
                format!(
                    "connected after {} ms, first frame after {} ms ({w}x{h}), session desktop shown after {:?} ms, {frames} frames, dominant colour of first frame #{bg:06x}, saved {}",
                    connected_at.map(|d| d.as_millis()).unwrap_or_default(),
                    t.as_millis(),
                    desktop_at.map(|d| d.as_millis()),
                    png.file_name().and_then(|n| n.to_str()).unwrap_or_default()
                ),
            );
        }
        (None, true) => report.add(
            name,
            "connect + first frame",
            Some(false),
            format!("no frame; ended: {ended:?}; events {other_events:?}"),
        ),
        (Some((t, buf, w, h)), false) => {
            let png = env.results.join(format!("rdp-{name}-frame.png"));
            save_png(&png, buf, *w, *h)?;
            report.add(
                name,
                "session must not open",
                if s.wrong_password { None } else { Some(false) },
                format!("a frame arrived after {} ms; ended {ended:?}; events {other_events:?}; saved {}", t.as_millis(), png.display()),
            );
        }
        (None, false) => report.add(
            name,
            "session must not open",
            Some(true),
            format!("ended: {}", ended.clone().unwrap_or_default()),
        ),
    }
    if s.graphics == Graphics::EgfxH264 {
        let n = h264_frames.load(Ordering::Relaxed);
        report.add(
            name,
            "H.264 (AVC420/444) frames decoded",
            None,
            n.to_string(),
        );
    }
    for (what, ok, detail) in exercise_results {
        report.add(name, what, Some(ok), detail);
    }
    if !other_events.is_empty() {
        report.add(name, "other events", None, other_events.join(", "));
    }
    if let Some(e) = ended {
        report.add(name, "how it ended", None, e);
    }
    Ok(())
}

enum Phase {
    WaitFirstFrame,
    Settle,
    Moved(Option<Vec<u32>>),
    PointerOnXterm,
    Typed,
    Resized,
    Closing,
}

fn podman(args: &[&str]) -> Result<()> {
    let bin = std::env::var("PODMAN").unwrap_or_else(|_| "podman".into());
    let st = std::process::Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()?;
    if st.success() {
        Ok(())
    } else {
        bail!("podman {args:?} failed")
    }
}

fn send(input: &RdpInputSender, ev: FastPathInputEvent) -> Result<()> {
    input
        .try_send(RdpInputEvent::FastPath(smallvec![ev]))
        .map_err(|e| anyhow!("input: {e}"))
}

fn send_mouse(input: &RdpInputSender, x: u16, y: u16) -> Result<()> {
    send(
        input,
        FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0,
            x_position: x,
            y_position: y,
        }),
    )
}

/// Same colour within a small tolerance per channel (H.264 and RemoteFX are lossy).
fn near(a: u32, b: u32) -> bool {
    (0..3).all(|i| {
        let (x, y) = ((a >> (8 * i)) & 0xff, (b >> (8 * i)) & 0xff);
        x.abs_diff(y) <= 12
    })
}

fn changed_pixels(a: Option<&[u32]>, b: Option<&[u32]>) -> usize {
    match (a, b) {
        (Some(a), Some(b)) if a.len() == b.len() => a.iter().zip(b).filter(|(x, y)| x != y).count(),
        (Some(_), Some(b)) => b.len(),
        _ => 0,
    }
}

fn dominant_colour(buf: &[u32]) -> u32 {
    let mut counts = std::collections::HashMap::new();
    for p in buf {
        *counts.entry(p & 0x00ff_ffff).or_insert(0usize) += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(c, _)| c)
        .unwrap_or(0)
}

/// Writes `0x00RRGGBB` pixels as an RGB PNG.
fn save_png(path: &Path, buf: &[u32], w: u16, h: u16) -> Result<()> {
    if buf.len() != usize::from(w) * usize::from(h) {
        bail!("frame buffer has {} pixels for {w}x{h}", buf.len());
    }
    let mut rgb = Vec::with_capacity(buf.len() * 3);
    for p in buf {
        rgb.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, *p as u8]);
    }
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut enc = png::Encoder::new(file, u32::from(w), u32::from(h));
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(&rgb)?;
    Ok(())
}
