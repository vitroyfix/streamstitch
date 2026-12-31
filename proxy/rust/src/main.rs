//! Zero-dependency self-healing live HLS HTTP/1.1 edge proxy (Rust).
//!
//! Proxies `.m3u8` playlists and `.ts` segments from an upstream HTTP origin,
//! maintaining per-playlist `TsFixer` state with strict media-sequence ordering,
//! bounded gap pre-fetching, epoch reset on origin restart, Content-Length
//! truncation checks, content-addressed segment caching, and `/healthz` +
//! `/metrics` telemetry.
//!
//! Usage:
//!   proxy-rust --origin http://127.0.0.1:9000 [--listen 127.0.0.1:8090] [--strip-discontinuity]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use stream_core::{sha256, TsFixer};

const TS_PACKET_SIZE: usize = 188;
const SYNC_PROBE_PACKETS: usize = 5;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UPSTREAM_BYTES: usize = 64 * 1024 * 1024;
const MAX_CACHED_SEGMENTS: usize = 64;
const MAX_SEEN_PATHS: usize = 4096;
const MAX_SEQ_SNAPSHOTS: usize = 4096;
const MAX_ROUTE_ENTRIES: usize = 8192;
const MAX_REQUEST_HEADERS: usize = 128;
const MAX_GAP_PREFETCH: u64 = 16;

#[derive(Clone)]
struct OriginConfig {
    raw: String,
    host_port: String,
    host_header: String,
    base_path: String,
    strip_discontinuity: bool,
}

#[derive(Clone)]
struct CachedSegment {
    raw_hash: [u8; 32],
    body: Vec<u8>,
    jumps_healed: usize,
    total_jumps: usize,
    final_offset: u64,
    cc_delta: usize,
}

struct ChannelState {
    epoch: u64,
    fixer: TsFixer,
    cache: HashMap<String, CachedSegment>,
    cache_order: VecDeque<String>,
    seen_uris: HashSet<String>,
    seen_order: VecDeque<String>,
    playlist_seq: HashMap<String, u64>,
    seq_to_uri: BTreeMap<u64, String>,
    seq_snapshots: BTreeMap<u64, TsFixer>,
    last_playlist_seq_base: Option<u64>,
    last_healed_seq: Option<u64>,
}

impl ChannelState {
    fn new() -> Self {
        Self {
            epoch: 0,
            fixer: TsFixer::new(),
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            seen_uris: HashSet::new(),
            seen_order: VecDeque::new(),
            playlist_seq: HashMap::new(),
            seq_to_uri: BTreeMap::new(),
            seq_snapshots: BTreeMap::new(),
            last_playlist_seq_base: None,
            last_healed_seq: None,
        }
    }

    fn reset_epoch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.fixer = TsFixer::new();
        self.cache.clear();
        self.cache_order.clear();
        self.seen_uris.clear();
        self.seen_order.clear();
        self.playlist_seq.clear();
        self.seq_to_uri.clear();
        self.seq_snapshots.clear();
        self.last_healed_seq = None;
    }

    fn save_seq_snapshot(&mut self, seq: u64, snap: TsFixer) {
        self.seq_snapshots.insert(seq, snap);
        while self.seq_snapshots.len() > MAX_SEQ_SNAPSHOTS {
            if let Some((&oldest, _)) = self.seq_snapshots.iter().next() {
                self.seq_snapshots.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn record_playlist(&mut self, playlist_dir: &str, text: &str) -> Vec<String> {
        let mut seq_base: u64 = 0;
        let mut uris: Vec<String> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
                if let Ok(n) = rest.trim().parse::<u64>() {
                    seq_base = n;
                }
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            uris.push(resolve_uri(playlist_dir, line));
        }

        // Origin restart / media-sequence rollback starts a fresh epoch.
        if let Some(prev_base) = self.last_playlist_seq_base {
            if seq_base < prev_base {
                self.reset_epoch();
            }
        }
        self.last_playlist_seq_base = Some(seq_base);

        for (i, uri) in uris.iter().enumerate() {
            let seq = seq_base.saturating_add(i as u64);
            self.playlist_seq.insert(uri.clone(), seq);
            self.seq_to_uri.insert(seq, uri.clone());
        }
        if self.playlist_seq.len() > MAX_SEEN_PATHS {
            let cutoff = seq_base.saturating_sub(MAX_SEEN_PATHS as u64 / 2);
            self.playlist_seq.retain(|_, &mut v| v >= cutoff);
            self.seq_to_uri.retain(|&k, _| k >= cutoff);
        }
        uris
    }

    fn remember_seen(&mut self, uri: &str) {
        if self.seen_uris.insert(uri.to_string()) {
            self.seen_order.push_back(uri.to_string());
            while self.seen_order.len() > MAX_SEEN_PATHS {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen_uris.remove(&old);
                }
            }
        }
    }

    fn put_cache(&mut self, uri: &str, entry: CachedSegment) {
        if !self.cache.contains_key(uri) {
            self.cache_order.push_back(uri.to_string());
        }
        self.cache.insert(uri.to_string(), entry);
        while self.cache_order.len() > MAX_CACHED_SEGMENTS {
            if let Some(old) = self.cache_order.pop_front() {
                self.cache.remove(&old);
            }
        }
    }
}

struct SharedState {
    origin: OriginConfig,
    channels: Mutex<BTreeMap<String, Arc<Mutex<ChannelState>>>>,
    segment_routes: Mutex<(HashMap<String, String>, VecDeque<String>)>,
    segments_served: AtomicU64,
    playlists_served: AtomicU64,
    bytes_proxied: AtomicU64,
    cache_hits: AtomicU64,
}

impl SharedState {
    fn new(origin: OriginConfig) -> Self {
        Self {
            origin,
            channels: Mutex::new(BTreeMap::new()),
            segment_routes: Mutex::new((HashMap::new(), VecDeque::new())),
            segments_served: AtomicU64::new(0),
            playlists_served: AtomicU64::new(0),
            bytes_proxied: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        }
    }

    fn register_routes(&self, playlist_key: &str, uris: &[String]) {
        let mut guard = self.segment_routes.lock().unwrap();
        let (map, order) = &mut *guard;
        for uri in uris {
            if !map.contains_key(uri) {
                order.push_back(uri.clone());
            }
            map.insert(uri.clone(), playlist_key.to_string());
        }
        while order.len() > MAX_ROUTE_ENTRIES {
            if let Some(old) = order.pop_front() {
                map.remove(&old);
            }
        }
    }

    fn channel_key_for_segment(&self, full_uri: &str) -> String {
        let guard = self.segment_routes.lock().unwrap();
        if let Some(pl) = guard.0.get(full_uri) {
            return pl.clone();
        }
        dir_prefix_for_path(full_uri)
    }

    fn get_or_create_channel(&self, key: &str) -> Arc<Mutex<ChannelState>> {
        let mut map = self.channels.lock().unwrap();
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(ChannelState::new()))),
        )
    }

    fn reset(&self) {
        self.channels.lock().unwrap().clear();
        let mut routes = self.segment_routes.lock().unwrap();
        routes.0.clear();
        routes.1.clear();
        self.segments_served.store(0, Ordering::Relaxed);
        self.playlists_served.store(0, Ordering::Relaxed);
        self.bytes_proxied.store(0, Ordering::Relaxed);
        self.cache_hits.store(0, Ordering::Relaxed);
    }

    fn collect_channel_stats(&self) -> Vec<(String, stream_core::TsFixStats)> {
        let entries: Vec<(String, Arc<Mutex<ChannelState>>)> = self
            .channels
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        entries
            .into_iter()
            .map(|(k, ch)| (k, ch.lock().unwrap().fixer.stats()))
            .collect()
    }

    fn healthz_json(&self) -> String {
        let stats_list = self.collect_channel_stats();
        let mut total_packets = 0usize;
        let mut total_jumps = 0usize;
        let mut total_pcrs = 0usize;
        let mut total_cc = 0usize;
        for (_, st) in &stats_list {
            total_packets += st.packets;
            total_jumps += st.jumps;
            total_pcrs += st.pcrs_adjusted;
            total_cc += st.continuity_errors;
        }
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"status\":\"ok\",\"origin\":\"{}\",\"segments_served\":{},\"playlists_served\":{},\"bytes_proxied\":{},\"cache_hits\":{},\"packets_processed\":{},\"jumps_healed_total\":{},\"pcrs_adjusted_total\":{},\"continuity_errors_total\":{},\"channels\":{{",
            self.origin.raw,
            self.segments_served.load(Ordering::Relaxed),
            self.playlists_served.load(Ordering::Relaxed),
            self.bytes_proxied.load(Ordering::Relaxed),
            self.cache_hits.load(Ordering::Relaxed),
            total_packets,
            total_jumps,
            total_pcrs,
            total_cc,
        );
        for (i, (k, st)) in stats_list.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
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
        let stats_list = self.collect_channel_stats();
        let mut total_packets = 0usize;
        let mut total_jumps = 0usize;
        let mut total_pcrs = 0usize;
        let mut total_cc = 0usize;
        for (_, st) in &stats_list {
            total_packets += st.packets;
            total_jumps += st.jumps;
            total_pcrs += st.pcrs_adjusted;
            total_cc += st.continuity_errors;
        }
        format!(
            "# HELP streamstitch_segments_total Total MPEG-TS segments proxied and healed.\n\
             # TYPE streamstitch_segments_total counter\n\
             streamstitch_segments_total {}\n\
             # HELP streamstitch_cache_hits_total Total healed MPEG-TS segments served from per-channel cache.\n\
             # TYPE streamstitch_cache_hits_total counter\n\
             streamstitch_cache_hits_total {}\n\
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
            self.segments_served.load(Ordering::Relaxed),
            self.cache_hits.load(Ordering::Relaxed),
            self.playlists_served.load(Ordering::Relaxed),
            self.bytes_proxied.load(Ordering::Relaxed),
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

fn dir_prefix_for_path(path: &str) -> String {
    let clean = path.split('?').next().unwrap_or(path);
    match clean.rfind('/') {
        Some(idx) => clean[..=idx].to_string(),
        None => "/".to_string(),
    }
}

fn normalize_path_with_query(raw: &str) -> String {
    let (p, q) = match raw.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let mut out = format!("/{}", parts.join("/"));
    if let Some(qs) = q {
        out.push('?');
        out.push_str(qs);
    }
    out
}

fn resolve_uri(base_dir: &str, raw_uri: &str) -> String {
    if let Some(rest) = raw_uri
        .strip_prefix("http://")
        .or_else(|| raw_uri.strip_prefix("https://"))
    {
        if let Some(idx) = rest.find('/') {
            return normalize_path_with_query(&rest[idx..]);
        }
        return "/".to_string();
    }
    if raw_uri.starts_with('/') {
        normalize_path_with_query(raw_uri)
    } else {
        normalize_path_with_query(&format!("{base_dir}{raw_uri}"))
    }
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut saw_terminator = false;
    while !src.is_empty() {
        let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked encoding".to_string());
        };
        let size_str = std::str::from_utf8(&src[..crlf]).unwrap_or("").trim();
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid chunk size".to_string())?;
        src = &src[crlf + 2..];
        if size == 0 {
            saw_terminator = true;
            break;
        }
        if src.len() < size + 2 || &src[size..size + 2] != b"\r\n" {
            return Err("truncated chunk body".to_string());
        }
        if out.len().saturating_add(size) > MAX_UPSTREAM_BYTES {
            return Err("upstream response exceeded 64 MiB limit".to_string());
        }
        out.extend_from_slice(&src[..size]);
        src = &src[size + 2..];
    }
    if !saw_terminator {
        return Err("missing terminating chunk".to_string());
    }
    Ok(out)
}

fn fetch_upstream(origin: &OriginConfig, path: &str) -> Result<(u16, String, Vec<u8>), String> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
        return Err("invalid upstream request path".to_string());
    }
    let addr = origin
        .host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", origin.host_port))?
        .next()
        .ok_or_else(|| format!("no address for {}", origin.host_port))?;
    let mut stream = TcpStream::connect_timeout(&addr, UPSTREAM_TIMEOUT)
        .map_err(|e| format!("connect {}: {e}", origin.host_port))?;
    let _ = stream.set_read_timeout(Some(UPSTREAM_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UPSTREAM_TIMEOUT));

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
    let max_total = (MAX_UPSTREAM_BYTES + 65_536) as u64;
    stream
        .take(max_total + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read upstream: {e}"))?;
    if raw.len() as u64 > max_total {
        return Err("upstream response exceeded 64 MiB limit".to_string());
    }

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
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-type" {
                content_type = val.to_string();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if kl == "content-length" {
                content_length = val.parse::<usize>().ok();
            }
        }
    }

    let body_slice = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked(body_slice)?
    } else {
        if body_slice.len() > MAX_UPSTREAM_BYTES {
            return Err("upstream response exceeded 64 MiB limit".to_string());
        }
        if let Some(expected) = content_length {
            if body_slice.len() != expected {
                return Err(format!(
                    "truncated upstream body: got {} bytes, Content-Length={expected}",
                    body_slice.len()
                ));
            }
        }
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

/// False for encrypted (or otherwise non-TS) bodies, which must not be edited.
fn looks_like_ts(body: &[u8]) -> bool {
    body.iter()
        .step_by(TS_PACKET_SIZE)
        .take(SYNC_PROBE_PACKETS)
        .all(|&b| b == 0x47)
}

fn has_encrypted_segments(playlist: &str) -> bool {
    playlist
        .lines()
        .any(|l| l.trim().starts_with("#EXT-X-KEY:") && !l.contains("METHOD=NONE"))
}

fn heal_with_fixer(fixer: &mut TsFixer, raw_hash: [u8; 32], body: &[u8]) -> CachedSegment {
    if !looks_like_ts(body) {
        let stats = fixer.stats();
        return CachedSegment {
            raw_hash,
            body: body.to_vec(),
            jumps_healed: 0,
            total_jumps: stats.jumps,
            final_offset: stats.final_offset,
            cc_delta: 0,
        };
    }
    let jumps_before = fixer.stats().jumps;
    let cc_before = fixer.stats().continuity_errors;
    let mut out = Vec::with_capacity(body.len());
    for chunk in body.chunks(16 * 1024) {
        fixer.push_into(chunk, &mut out);
    }
    let tail = fixer.flush();
    out.extend_from_slice(&tail);
    let stats = fixer.stats();
    CachedSegment {
        raw_hash,
        body: out,
        jumps_healed: stats.jumps - jumps_before,
        total_jumps: stats.jumps,
        final_offset: stats.final_offset,
        cc_delta: stats.continuity_errors - cc_before,
    }
}

fn segment_headers(seg: &CachedSegment, cache_status: &str) -> Vec<(&'static str, String)> {
    vec![
        ("X-Streamstitch-Cache", cache_status.to_string()),
        ("X-Streamstitch-Jumps-Healed", seg.jumps_healed.to_string()),
        ("X-Streamstitch-Total-Jumps", seg.total_jumps.to_string()),
        ("X-Streamstitch-Offset", seg.final_offset.to_string()),
        ("X-Streamstitch-Continuity-Errors", seg.cc_delta.to_string()),
    ]
}

fn process_segment(
    shared: &SharedState,
    full_uri: &str,
    body: &[u8],
) -> (CachedSegment, &'static str) {
    let raw_hash = sha256(body);
    let channel_key = shared.channel_key_for_segment(full_uri);
    let ch = shared.get_or_create_channel(&channel_key);

    // Phase 1: check cache and determine if we need to pre-fetch missing sequence gap.
    let gap_plan: Option<(u64, Vec<(u64, String)>)> = {
        let st = ch.lock().unwrap();
        if let Some(cached) = st.cache.get(full_uri) {
            if cached.raw_hash == raw_hash {
                shared.cache_hits.fetch_add(1, Ordering::Relaxed);
                return (cached.clone(), "HIT");
            }
        }
        if let (Some(&target_seq), Some(last_seq)) =
            (st.playlist_seq.get(full_uri), st.last_healed_seq)
        {
            if target_seq > last_seq + 1 && (target_seq - last_seq - 1) <= MAX_GAP_PREFETCH {
                let mut missing = Vec::new();
                let mut complete = true;
                for s in (last_seq + 1)..target_seq {
                    if let Some(u) = st.seq_to_uri.get(&s) {
                        missing.push((s, u.clone()));
                    } else {
                        complete = false;
                        break;
                    }
                }
                if complete {
                    Some((st.epoch, missing))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    // Fetch missing gap segments outside the channel lock so strictly in-order healing works.
    let mut prefetched: Vec<(u64, String, [u8; 32], Vec<u8>)> = Vec::new();
    let mut gap_epoch = None;
    let mut prefetch_ok = true;
    if let Some((ep, missing)) = gap_plan {
        gap_epoch = Some(ep);
        for (seq, uri) in missing {
            match fetch_upstream(&shared.origin, &uri) {
                Ok((200, _, gap_body)) => {
                    let h = sha256(&gap_body);
                    prefetched.push((seq, uri, h, gap_body));
                }
                _ => {
                    prefetch_ok = false;
                    break;
                }
            }
        }
    }

    let mut st = ch.lock().unwrap();
    if let Some(cached) = st.cache.get(full_uri) {
        if cached.raw_hash == raw_hash {
            shared.cache_hits.fetch_add(1, Ordering::Relaxed);
            return (cached.clone(), "HIT");
        }
    }

    if prefetch_ok && gap_epoch == Some(st.epoch) {
        for (seq, uri, h, gap_body) in prefetched {
            let already_past = st.last_healed_seq.is_some_and(|l| seq <= l);
            if !already_past {
                let snap = st.fixer.clone();
                st.save_seq_snapshot(seq, snap);
                let seg = heal_with_fixer(&mut st.fixer, h, &gap_body);
                st.last_healed_seq = Some(seq);
                st.remember_seen(&uri);
                st.put_cache(&uri, seg);
            }
        }
    }

    if let Some(&req_seq) = st.playlist_seq.get(full_uri) {
        match st.last_healed_seq {
            Some(last) if req_seq <= last => {
                // Evicted segment with saved pre-segment snapshot -> deterministic byte-identical re-heal.
                if let Some(snap) = st.seq_snapshots.get(&req_seq).cloned() {
                    let mut replay = snap;
                    let seg = heal_with_fixer(&mut replay, raw_hash, body);
                    st.put_cache(full_uri, seg.clone());
                    return (seg, "REHEAL");
                }
                // Never healed in this epoch (e.g., joined mid-playlist then sought back) -> stateless heal.
                let mut stateless = TsFixer::new();
                return (heal_with_fixer(&mut stateless, raw_hash, body), "BYPASS-OOO");
            }
            Some(last) if req_seq > last + 1 => {
                // Unfillable forward gap (viewer paused > 16 segs or gap segment expired):
                // carry current offset into a fresh cadence and advance last_healed_seq.
                st.fixer.reset_cadence_keeping_offset();
                let snap = st.fixer.clone();
                st.save_seq_snapshot(req_seq, snap);
                let seg = heal_with_fixer(&mut st.fixer, raw_hash, body);
                st.last_healed_seq = Some(req_seq);
                st.remember_seen(full_uri);
                st.put_cache(full_uri, seg.clone());
                return (seg, "RESUMED");
            }
            _ => {
                let snap = st.fixer.clone();
                st.save_seq_snapshot(req_seq, snap);
                let seg = heal_with_fixer(&mut st.fixer, raw_hash, body);
                st.last_healed_seq = Some(req_seq);
                st.remember_seen(full_uri);
                st.put_cache(full_uri, seg.clone());
                return (seg, "MISS");
            }
        }
    }

    // Unsequenced segment (no playlist fetched): if the same URI was already seen
    // with different bytes (rolling live filename overwrite), heal statelessly so
    // we serve fresh timestamps without corrupting prior channel state.
    if st.seen_uris.contains(full_uri) {
        let mut stateless = TsFixer::new();
        let seg = heal_with_fixer(&mut stateless, raw_hash, body);
        st.put_cache(full_uri, seg.clone());
        return (seg, "MISS");
    }

    let seg = heal_with_fixer(&mut st.fixer, raw_hash, body);
    st.remember_seen(full_uri);
    st.put_cache(full_uri, seg.clone());
    (seg, "MISS")
}

fn handle_client(mut stream: TcpStream, shared: Arc<SharedState>) {
    let _ = stream.set_read_timeout(Some(CLIENT_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UPSTREAM_TIMEOUT));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
        return;
    }

    let mut req_headers: HashMap<String, String> = HashMap::new();
    for _ in 0..MAX_REQUEST_HEADERS {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {
                if let Some((k, v)) = line.split_once(':') {
                    req_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
        }
    }

    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let clean = path.split('?').next().unwrap_or(path);

    if method == "POST" && clean == "/reset" {
        let confirmed = req_headers
            .get("x-streamstitch-reset")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        if !confirmed {
            send_http(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                &[],
                b"{\"error\":\"X-Streamstitch-Reset: 1 header required\"}\n",
            );
            return;
        }
        shared.reset();
        send_http(&mut stream, 200, "OK", "application/json", &[], b"{\"reset\":true}\n");
        return;
    }

    if method != "GET" {
        send_http(&mut stream, 405, "Method Not Allowed", "text/plain", &[], b"method not allowed\n");
        return;
    }

    if clean == "/healthz" {
        let body = shared.healthz_json();
        send_http(&mut stream, 200, "OK", "application/json", &[], body.as_bytes());
        return;
    }
    if clean == "/metrics" {
        let body = shared.prometheus_metrics();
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

    let norm_full_uri = normalize_path_with_query(path);
    let is_ts_ext = clean.ends_with(".ts") || clean.ends_with(".m2ts");

    // Fetch upstream outside every lock; 404s and truncated responses never create channels.
    match fetch_upstream(&shared.origin, path) {
        Ok((status, ctype, body)) if status == 200 => {
            if is_ts_ext || ctype.contains("mp2t") {
                let (seg, cache_status) = process_segment(&shared, &norm_full_uri, &body);
                shared.segments_served.fetch_add(1, Ordering::Relaxed);
                shared
                    .bytes_proxied
                    .fetch_add(seg.body.len() as u64, Ordering::Relaxed);
                let hdrs = segment_headers(&seg, cache_status);
                send_http(&mut stream, 200, "OK", "video/mp2t", &hdrs, &seg.body);
            } else if clean.ends_with(".m3u8") || ctype.to_ascii_lowercase().contains("mpegurl") {
                let text = String::from_utf8_lossy(&body);
                let pl_dir = dir_prefix_for_path(clean);
                let ch = shared.get_or_create_channel(clean);
                let uris = ch.lock().unwrap().record_playlist(&pl_dir, &text);
                shared.register_routes(clean, &uris);

                // Encrypted segments pass through unrepaired, so players still need the tags.
                let strip = shared.origin.strip_discontinuity && !has_encrypted_segments(&text);
                let rewritten = if strip {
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
                shared.playlists_served.fetch_add(1, Ordering::Relaxed);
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
    let shared = Arc::new(SharedState::new(origin));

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
