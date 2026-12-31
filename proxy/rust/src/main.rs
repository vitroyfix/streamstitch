//! Zero-dependency self-healing live HLS HTTP/1.1 edge proxy (Rust).
//!
//! Proxies `.m3u8` playlists and `.ts` segments from an upstream HTTP origin,
//! healing MPEG-TS timestamp splices in constant memory across segment
//! boundaries using `stream_core::TsFixer`, and exposing `/healthz` (JSON)
//! and `/metrics` (Prometheus exposition).
//!
//! Usage:
//!   proxy-rust --origin http://127.0.0.1:9000 [--listen 127.0.0.1:8090] [--strip-discontinuity]

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;

use stream_core::TsFixer;

#[derive(Clone)]
struct OriginConfig {
    raw: String,
    host_port: String,
    host_header: String,
    base_path: String,
    strip_discontinuity: bool,
}

struct SharedState {
    origin: OriginConfig,
    fixers: BTreeMap<String, TsFixer>,
    segments_served: u64,
    playlists_served: u64,
    bytes_proxied: u64,
}

impl SharedState {
    fn new(origin: OriginConfig) -> Self {
        Self {
            origin,
            fixers: BTreeMap::new(),
            segments_served: 0,
            playlists_served: 0,
            bytes_proxied: 0,
        }
    }

    fn reset(&mut self) {
        self.fixers.clear();
        self.segments_served = 0;
        self.playlists_served = 0;
        self.bytes_proxied = 0;
    }

    fn healthz_json(&self) -> String {
        let mut total_packets = 0usize;
        let mut total_jumps = 0usize;
        let mut total_pcrs = 0usize;
        let mut total_cc = 0usize;
        for fixer in self.fixers.values() {
            let st = fixer.stats();
            total_packets += st.packets;
            total_jumps += st.jumps;
            total_pcrs += st.pcrs_adjusted;
            total_cc += st.continuity_errors;
        }
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"status\":\"ok\",\"origin\":\"{}\",\"segments_served\":{},\"playlists_served\":{},\"bytes_proxied\":{},\"packets_processed\":{},\"jumps_healed_total\":{},\"pcrs_adjusted_total\":{},\"continuity_errors_total\":{},\"channels\":{{",
            self.origin.raw,
            self.segments_served,
            self.playlists_served,
            self.bytes_proxied,
            total_packets,
            total_jumps,
            total_pcrs,
            total_cc,
        );
        for (i, (k, fixer)) in self.fixers.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let st = fixer.stats();
            let _ = write!(
                out,
                "\"{}\":{{\"packets\":{},\"pes_timestamps\":{},\"jumps_healed\":{},\"final_offset\":{},\"pcrs_adjusted\":{},\"continuity_errors\":{}}}",
                k, st.packets, st.pes_timestamps, st.jumps, st.final_offset, st.pcrs_adjusted, st.continuity_errors
            );
        }
        out.push_str("}}\n");
        out
    }

    fn prometheus_metrics(&self) -> String {
        let mut total_packets = 0usize;
        let mut total_jumps = 0usize;
        let mut total_pcrs = 0usize;
        let mut total_cc = 0usize;
        for fixer in self.fixers.values() {
            let st = fixer.stats();
            total_packets += st.packets;
            total_jumps += st.jumps;
            total_pcrs += st.pcrs_adjusted;
            total_cc += st.continuity_errors;
        }
        format!(
            "# HELP streamstitch_segments_total Total MPEG-TS segments proxied and healed.\n\
             # TYPE streamstitch_segments_total counter\n\
             streamstitch_segments_total {}\n\
             # HELP streamstitch_playlists_total Total HLS playlists served.\n\
             # TYPE streamstitch_playlists_total counter\n\
             streamstitch_playlists_total {}\n\
             # HELP streamstitch_bytes_proxied_total Total repaired segment bytes emitted.\n\
             # TYPE streamstitch_bytes_proxied_total counter\n\
             streamstitch_bytes_proxied_total {}\n\
             # HELP streamstitch_packets_processed_total Total 188-byte TS packets processed.\n\
             # TYPE streamstitch_packets_processed_total counter\n\
             streamstitch_packets_processed_total {}\n\
             # HELP streamstitch_jumps_healed_total Total timestamp discontinuities healed.\n\
             # TYPE streamstitch_jumps_healed_total counter\n\
             streamstitch_jumps_healed_total {}\n\
             # HELP streamstitch_pcrs_adjusted_total Total PCR timestamps adjusted.\n\
             # TYPE streamstitch_pcrs_adjusted_total counter\n\
             streamstitch_pcrs_adjusted_total {}\n\
             # HELP streamstitch_continuity_errors_total Total MPEG-TS continuity counter gaps observed.\n\
             # TYPE streamstitch_continuity_errors_total counter\n\
             streamstitch_continuity_errors_total {}\n",
            self.segments_served,
            self.playlists_served,
            self.bytes_proxied,
            total_packets,
            total_jumps,
            total_pcrs,
            total_cc,
        )
    }
}

fn parse_origin(raw: &str, strip_discontinuity: bool) -> Result<OriginConfig, String> {
    let stripped = raw
        .strip_prefix("http://")
        .ok_or_else(|| "origin must start with http://".to_string())?;
    let (authority, path_part) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, ""),
    };
    let host_port = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok(OriginConfig {
        raw: raw.trim_end_matches('/').to_string(),
        host_port,
        host_header: authority.to_string(),
        base_path: path_part.trim_end_matches('/').to_string(),
        strip_discontinuity,
    })
}

fn stream_key_for_path(path: &str) -> String {
    let clean = path.split('?').next().unwrap_or(path);
    match clean.rfind('/') {
        Some(idx) => clean[..=idx].to_string(),
        None => "/".to_string(),
    }
}

fn decode_chunked(mut src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&src[..crlf]).unwrap_or("0").trim();
        let size_hex = size_str.split(';').next().unwrap_or("0").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        src = &src[crlf + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(src.len());
        out.extend_from_slice(&src[..take]);
        src = &src[take..];
        if src.starts_with(b"\r\n") {
            src = &src[2..];
        }
    }
    out
}

fn fetch_upstream(origin: &OriginConfig, path: &str) -> Result<(u16, String, Vec<u8>), String> {
    let mut stream =
        TcpStream::connect(&origin.host_port).map_err(|e| format!("connect {}: {e}", origin.host_port))?;
    let full_path = if origin.base_path.is_empty() {
        path.to_string()
    } else {
        format!("{}{path}", origin.base_path)
    };
    let req = format!(
        "GET {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: streamstitch-proxy\r\n\r\n",
        origin.host_header
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write upstream: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read upstream: {e}"))?;

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed upstream HTTP response".to_string())?;
    let headers_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = headers_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut content_type = "application/octet-stream".to_string();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-type" {
                content_type = val.to_string();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let body_slice = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked(body_slice)
    } else {
        body_slice.to_vec()
    };
    Ok((status_code, content_type, body))
}

fn send_http(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, shared: Arc<Mutex<SharedState>>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
        return;
    }
    // Drain request headers
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {}
        }
    }

    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let clean = path.split('?').next().unwrap_or(path);

    if method == "POST" && clean == "/reset" {
        if let Ok(mut st) = shared.lock() {
            st.reset();
        }
        send_http(&mut stream, 200, "OK", "application/json", &[], b"{\"reset\":true}\n");
        return;
    }

    if method != "GET" {
        send_http(&mut stream, 405, "Method Not Allowed", "text/plain", &[], b"method not allowed\n");
        return;
    }

    if clean == "/healthz" {
        let body = shared.lock().unwrap().healthz_json();
        send_http(&mut stream, 200, "OK", "application/json", &[], body.as_bytes());
        return;
    }
    if clean == "/metrics" {
        let body = shared.lock().unwrap().prometheus_metrics();
        send_http(
            &mut stream,
            200,
            "OK",
            "text/plain; version=0.0.4; charset=utf-8",
            &[],
            body.as_bytes(),
        );
        return;
    }

    let origin = shared.lock().unwrap().origin.clone();
    match fetch_upstream(&origin, path) {
        Ok((status, ctype, body)) if status == 200 => {
            if clean.ends_with(".ts") || clean.ends_with(".m2ts") || ctype.contains("mp2t") {
                let key = stream_key_for_path(path);
                let (repaired, headers) = {
                    let mut st = shared.lock().unwrap();
                    let fixer = st.fixers.entry(key).or_default();
                    let jumps_before = fixer.stats().jumps;
                    let cc_before = fixer.stats().continuity_errors;
                    let mut out = Vec::with_capacity(body.len());
                    for chunk in body.chunks(16 * 1024) {
                        fixer.push_into(chunk, &mut out);
                    }
                    let tail = fixer.flush();
                    out.extend_from_slice(&tail);
                    let stats = fixer.stats();
                    st.segments_served += 1;
                    st.bytes_proxied += out.len() as u64;
                    let hdrs = vec![
                        ("X-Streamstitch-Jumps-Healed", (stats.jumps - jumps_before).to_string()),
                        ("X-Streamstitch-Total-Jumps", stats.jumps.to_string()),
                        ("X-Streamstitch-Offset", stats.final_offset.to_string()),
                        (
                            "X-Streamstitch-Continuity-Errors",
                            (stats.continuity_errors - cc_before).to_string(),
                        ),
                    ];
                    (out, hdrs)
                };
                send_http(&mut stream, 200, "OK", "video/mp2t", &headers, &repaired);
            } else if clean.ends_with(".m3u8") || ctype.to_ascii_lowercase().contains("mpegurl") {
                let text = String::from_utf8_lossy(&body);
                let rewritten = if origin.strip_discontinuity {
                    let mut s: String = text
                        .lines()
                        .filter(|l| l.trim() != "#EXT-X-DISCONTINUITY")
                        .collect::<Vec<_>>()
                        .join("\n");
                    if text.ends_with('\n') {
                        s.push('\n');
                    }
                    s
                } else {
                    text.into_owned()
                };
                shared.lock().unwrap().playlists_served += 1;
                send_http(
                    &mut stream,
                    200,
                    "OK",
                    "application/vnd.apple.mpegurl",
                    &[],
                    rewritten.as_bytes(),
                );
            } else {
                send_http(&mut stream, 200, "OK", &ctype, &[], &body);
            }
        }
        Ok((status, ctype, body)) => {
            send_http(&mut stream, status, "Upstream", &ctype, &[], &body);
        }
        Err(err) => {
            let msg = format!("upstream error: {err}\n");
            send_http(&mut stream, 502, "Bad Gateway", "text/plain", &[], msg.as_bytes());
        }
    }
}

fn usage(prog: &str) {
    eprintln!("Usage: {prog} --origin <http://host:port> [--listen 127.0.0.1:8090] [--strip-discontinuity]");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "proxy-rust".into());
    if args.iter().any(|a| a == "-h" || a == "--help") {
        usage(&prog);
        return ExitCode::from(2);
    }

    let mut origin_raw: Option<String> = None;
    let mut listen = "127.0.0.1:8090".to_string();
    let mut strip_discontinuity = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--origin" => {
                i += 1;
                origin_raw = args.get(i).cloned();
            }
            "--listen" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    listen = v.clone();
                }
            }
            "--strip-discontinuity" => strip_discontinuity = true,
            other => {
                eprintln!("unknown option: {other}");
                usage(&prog);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(origin_raw) = origin_raw else {
        eprintln!("--origin is required");
        usage(&prog);
        return ExitCode::from(2);
    };
    let origin = match parse_origin(&origin_raw, strip_discontinuity) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let listener = match TcpListener::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {listen}: {e}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!("Streamstitch Rust HLS proxy listening on http://{listen} -> {}", origin.raw);
    let shared = Arc::new(Mutex::new(SharedState::new(origin)));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&shared);
                thread::spawn(move || handle_client(stream, st));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    ExitCode::SUCCESS
}
