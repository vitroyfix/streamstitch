//! Thin wasm-bindgen wrapper around `stream-core`.
//!
//! Holds no media logic of its own; delegates all parsing, repair, chaos
//! injection, forensic auditing, PNG carrier, and MP4 remuxing to `stream-core`.

use std::fmt::Write as _;

use stream_core::{
    audit_mpegts, autopsy_repair_proof, decode_png_rgb, encode_png_rgb, fix_timestamps,
    inject_faults, inspect_timeline, pack_carrier, pack_vault_v2_with_opts, remux_ts_to_mp4,
    repair_and_remux_mp4, stego_diff_png, stego_embed_png_with_opts, stego_extract_png,
    unpack_carrier, unpack_vault_v2, wrap33, ChaosFault, RgbImage, TsFixer, JUMP_THRESHOLD,
    WASM_PBKDF2_ITERS,
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn jump_threshold() -> u32 {
    JUMP_THRESHOLD as u32
}

#[wasm_bindgen]
pub fn wrap_timestamp(value: f64) -> f64 {
    wrap33(value as u64) as f64
}

/// Repair timestamp jumps in an MPEG-TS byte buffer. Returns the fixed bytes.
#[wasm_bindgen]
pub fn ts_fix(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    let mut buf = data.to_vec();
    fix_timestamps(&mut buf).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(buf)
}

/// Remux an MPEG-TS buffer (H.264 + AAC) directly to a fast-start MP4 (zero FFmpeg).
#[wasm_bindgen]
pub fn ts_remux_mp4(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    remux_ts_to_mp4(data).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Repair timestamp jumps and remux directly to a playable fast-start MP4 (zero FFmpeg).
#[wasm_bindgen]
pub fn ts_repair_to_mp4(data: &[u8]) -> Result<Vec<u8>, JsValue> {
    let (mp4, _stats) =
        repair_and_remux_mp4(data).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(mp4)
}

/// Inject a forward/backward timestamp jump fault starting at `at_packet`.
#[wasm_bindgen]
pub fn ts_chaos_jump(data: &[u8], at_packet: u32, delta_ticks: f64) -> Vec<u8> {
    inject_faults(
        data,
        &[ChaosFault::Jump {
            at_packet: at_packet as usize,
            delta_ticks: delta_ticks as i64,
            pid: None,
        }],
    )
}

/// Drop `count` complete TS packets starting at `at_packet`.
#[wasm_bindgen]
pub fn ts_chaos_drop_packets(data: &[u8], at_packet: u32, count: u32) -> Vec<u8> {
    inject_faults(
        data,
        &[ChaosFault::DropPackets {
            at_packet: at_packet as usize,
            count: count as usize,
            pid: None,
        }],
    )
}

/// Run StreamLens forensic audit on an MPEG-TS buffer and return JSON.
#[wasm_bindgen]
pub fn ts_audit_json(data: &[u8]) -> String {
    let r = audit_mpegts(data);
    let mut s = String::with_capacity(512);
    let opt_f64 = |v: Option<f64>| match v {
        Some(x) => format!("{x:.3}"),
        None => "null".to_string(),
    };
    let _ = write!(
        s,
        "{{\"verdict\":\"{}\",\"packets\":{},\"clock_hz\":{},\"jump_count\":{},\"pcr_jump_count\":{},\"continuity_error_count\":{},\"estimated_dropped_packets\":{},\"av_desync_count\":{},\"initial_av_skew_ms\":{},\"final_av_skew_ms\":{},\"max_av_skew_ms\":{},\"av_skew_drift_ms\":{},\"max_pcr_drift_ms\":{},\"pids\":[",
        r.verdict.as_str(),
        r.packets,
        r.clock_hz,
        r.jump_count,
        r.pcr_jump_count,
        r.continuity_error_count,
        r.estimated_dropped_packets,
        r.av_desync_count,
        opt_f64(r.initial_av_skew_ms),
        opt_f64(r.final_av_skew_ms),
        opt_f64(r.max_av_skew_ms),
        opt_f64(r.av_skew_drift_ms),
        opt_f64(r.max_pcr_drift_ms),
    );
    for (i, p) in r.pids.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let typ = match p.typical_step_ticks {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let _ = write!(
            s,
            "{{\"pid\":{},\"role\":\"{}\",\"packets\":{},\"pes_samples\":{},\"pcr_samples\":{},\"typical_step_ticks\":{},\"jumps\":{},\"pcr_jumps\":{},\"continuity_errors\":{},\"estimated_dropped_packets\":{}}}",
            p.pid,
            p.role.as_str(),
            p.packets,
            p.pes_samples,
            p.pcr_samples,
            typ,
            p.jumps,
            p.pcr_jumps,
            p.continuity_errors,
            p.estimated_dropped_packets
        );
    }
    s.push_str("],\"findings\":[");
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let dt = match f.delta_ticks {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let ms = match f.missing_sec {
            Some(v) => format!("{v:.6}"),
            None => "null".to_string(),
        };
        let exp = match f.expected_cc {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let act = match f.actual_cc {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let drp = match f.estimated_dropped {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let _ = write!(
            s,
            "{{\"kind\":\"{}\",\"packet_index\":{},\"pid\":{},\"delta_ticks\":{},\"missing_sec\":{},\"expected_cc\":{},\"actual_cc\":{},\"estimated_dropped\":{}}}",
            f.kind.as_str(),
            f.packet_index,
            f.pid,
            dt,
            ms,
            exp,
            act,
            drp
        );
    }
    s.push_str("]}");
    s
}

/// Number of timeline events (PTS/DTS/PCR) in an MPEG-TS buffer.
#[wasm_bindgen]
pub fn timeline_event_count(data: &[u8]) -> Result<u32, JsValue> {
    let events = inspect_timeline(data).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(events.len() as u32)
}

/// Pack MPEG-TS bytes into a PNG carrier. `width` is the frame width in pixels.
#[wasm_bindgen]
pub fn png_pack(ts: &[u8], width: u32) -> Result<Vec<u8>, JsValue> {
    pack_carrier(ts, width).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Unpack MPEG-TS bytes from a PNG carrier.
#[wasm_bindgen]
pub fn png_unpack(png: &[u8]) -> Result<Vec<u8>, JsValue> {
    unpack_carrier(png).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Streaming constant-memory MPEG-TS timestamp repairer for WebAssembly.
#[wasm_bindgen]
pub struct WasmTsFixer {
    inner: TsFixer,
}

#[wasm_bindgen]
impl WasmTsFixer {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: TsFixer::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.inner.push(chunk)
    }

    pub fn flush(&mut self) -> Vec<u8> {
        self.inner.flush()
    }

    pub fn jumps(&self) -> u32 {
        self.inner.stats().jumps as u32
    }

    pub fn continuity_errors(&self) -> u32 {
        self.inner.stats().continuity_errors as u32
    }
}

impl Default for WasmTsFixer {
    fn default() -> Self {
        Self::new()
    }
}

/// Export per-PID PES/PCR timeline samples as compact JSON for oscilloscope plotting.
#[wasm_bindgen]
pub fn ts_timeline_json(data: &[u8]) -> Result<String, JsValue> {
    build_timeline_json(data).map_err(|e| JsValue::from_str(&e))
}

fn build_timeline_json(data: &[u8]) -> Result<String, String> {
    use std::collections::HashMap;
    use stream_core::PTS_DTS_MOD;

    let events = inspect_timeline(data).map_err(|e| e.to_string())?;
    let mut last_pes: HashMap<u16, u64> = HashMap::new();
    let mut last_pcr: HashMap<u16, u64> = HashMap::new();
    let signed_step = |prev: u64, cur: u64| -> i64 {
        let raw = wrap33(cur.wrapping_sub(prev));
        if raw > (PTS_DTS_MOD >> 1) {
            (raw as i64) - (PTS_DTS_MOD as i64)
        } else {
            raw as i64
        }
    };

    let mut out = String::with_capacity(events.len() * 64 + 64);
    out.push_str("{\"clock_hz\":90000,\"jump_threshold\":45000,\"events\":[");
    let mut first = true;
    for ev in &events {
        if let Some(ref pd) = ev.pts_dts {
            if let Some(tl) = pd.dts.or(pd.pts) {
                let step = last_pes.get(&ev.pid).map(|&p| signed_step(p, tl));
                last_pes.insert(ev.pid, tl);
                if !first {
                    out.push(',');
                }
                first = false;
                let step_s = step.map_or_else(|| "null".to_string(), |v| v.to_string());
                let pts_s = pd.pts.map_or_else(|| "null".to_string(), |v| v.to_string());
                let dts_s = pd.dts.map_or_else(|| "null".to_string(), |v| v.to_string());
                let _ = write!(
                    out,
                    "{{\"kind\":\"pes\",\"idx\":{},\"pid\":{},\"pts\":{},\"dts\":{},\"tl\":{},\"step\":{}}}",
                    ev.packet_index, ev.pid, pts_s, dts_s, tl, step_s
                );
            }
        }
        if let Some(ref pcr) = ev.pcr {
            let step = last_pcr.get(&ev.pid).map(|&p| signed_step(p, pcr.base));
            last_pcr.insert(ev.pid, pcr.base);
            if !first {
                out.push(',');
            }
            first = false;
            let step_s = step.map_or_else(|| "null".to_string(), |v| v.to_string());
            let _ = write!(
                out,
                "{{\"kind\":\"pcr\",\"idx\":{},\"pid\":{},\"tl\":{},\"step\":{}}}",
                ev.packet_index, ev.pid, pcr.base, step_s
            );
        }
    }
    out.push_str("]}");
    Ok(out)
}

// ---------------------------------------------------------------------------
// Zero-tooling raw C-ABI exports (usable directly via WebAssembly.instantiate)
// ---------------------------------------------------------------------------

use std::cell::RefCell;

thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static META_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ERROR_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn set_result(bytes: Vec<u8>) -> i32 {
    RESULT_BUF.with(|b| *b.borrow_mut() = bytes);
    ERROR_BUF.with(|b| b.borrow_mut().clear());
    0
}

fn set_error(msg: impl Into<String>) -> i32 {
    RESULT_BUF.with(|b| b.borrow_mut().clear());
    ERROR_BUF.with(|b| *b.borrow_mut() = msg.into().into_bytes());
    -1
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` must have been allocated by `wasm_alloc(len)` and not freed yet.
#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
}

#[no_mangle]
pub extern "C" fn wasm_result_ptr() -> *const u8 {
    RESULT_BUF.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn wasm_result_len() -> usize {
    RESULT_BUF.with(|b| b.borrow().len())
}

#[no_mangle]
pub extern "C" fn wasm_error_ptr() -> *const u8 {
    ERROR_BUF.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn wasm_error_len() -> usize {
    ERROR_BUF.with(|b| b.borrow().len())
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_fix(ptr: *const u8, len: usize) -> i32 {
    let mut buf = slice_from_raw(ptr, len).to_vec();
    match fix_timestamps(&mut buf) {
        Ok(_) => set_result(buf),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_remux_mp4(ptr: *const u8, len: usize) -> i32 {
    match remux_ts_to_mp4(slice_from_raw(ptr, len)) {
        Ok(mp4) => set_result(mp4),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_repair_to_mp4(ptr: *const u8, len: usize) -> i32 {
    match repair_and_remux_mp4(slice_from_raw(ptr, len)) {
        Ok((mp4, _)) => set_result(mp4),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_audit_json(ptr: *const u8, len: usize) -> i32 {
    set_result(ts_audit_json(slice_from_raw(ptr, len)).into_bytes())
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_autopsy_json(
    before_ptr: *const u8,
    before_len: usize,
    after_ptr: *const u8,
    after_len: usize,
) -> i32 {
    let p = autopsy_repair_proof(
        slice_from_raw(before_ptr, before_len),
        slice_from_raw(after_ptr, after_len),
    );
    let json = format!(
        "{{\"packets_total\":{},\"packets_modified\":{},\"bytes_total\":{},\"bytes_changed\":{},\"video_frames_total\":{},\"video_frames_identical\":{},\"audio_frames_total\":{},\"audio_frames_identical\":{},\"video_digest_before\":\"{}\",\"video_digest_after\":\"{}\",\"only_timestamps_modified\":{},\"all_payloads_identical\":{}}}",
        p.packets_total,
        p.packets_modified,
        p.bytes_total,
        p.bytes_changed,
        p.video_frames_total,
        p.video_frames_identical,
        p.audio_frames_total,
        p.audio_frames_identical,
        p.video_digest_before,
        p.video_digest_after,
        p.only_timestamps_modified,
        p.all_payloads_identical,
    );
    set_result(json.into_bytes())
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_timeline_json(ptr: *const u8, len: usize) -> i32 {
    match build_timeline_json(slice_from_raw(ptr, len)) {
        Ok(s) => set_result(s.into_bytes()),
        Err(e) => set_error(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_chaos_jump(
    ptr: *const u8,
    len: usize,
    at_packet: u32,
    delta_ticks: f64,
) -> i32 {
    let out = ts_chaos_jump(slice_from_raw(ptr, len), at_packet, delta_ticks);
    set_result(out)
}

#[no_mangle]
pub unsafe extern "C" fn wasm_ts_chaos_drop_packets(
    ptr: *const u8,
    len: usize,
    at_packet: u32,
    count: u32,
) -> i32 {
    let out = ts_chaos_drop_packets(slice_from_raw(ptr, len), at_packet, count);
    set_result(out)
}

#[no_mangle]
pub unsafe extern "C" fn wasm_png_pack(ptr: *const u8, len: usize, width: u32) -> i32 {
    match pack_carrier(slice_from_raw(ptr, len), width) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_png_unpack(ptr: *const u8, len: usize) -> i32 {
    match unpack_carrier(slice_from_raw(ptr, len)) {
        Ok(ts) => set_result(ts),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub extern "C" fn wasm_meta_ptr() -> *const u8 {
    META_BUF.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn wasm_meta_len() -> usize {
    META_BUF.with(|b| b.borrow().len())
}

#[no_mangle]
pub unsafe extern "C" fn wasm_png_encode_rgb(
    ptr: *const u8,
    len: usize,
    width: u32,
    height: u32,
) -> i32 {
    let pixels = slice_from_raw(ptr, len).to_vec();
    match encode_png_rgb(&RgbImage {
        width,
        height,
        pixels,
    }) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_png_decode_rgb(ptr: *const u8, len: usize) -> i32 {
    match decode_png_rgb(slice_from_raw(ptr, len)) {
        Ok(img) => {
            let meta = format!("{{\"width\":{},\"height\":{}}}", img.width, img.height);
            META_BUF.with(|b| *b.borrow_mut() = meta.into_bytes());
            set_result(img.pixels)
        }
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_vault_pack(
    ptr: *const u8,
    len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    width: u32,
) -> i32 {
    let pass = std::str::from_utf8(slice_from_raw(pass_ptr, pass_len)).unwrap_or("");
    let salt_slice = slice_from_raw(salt_ptr, salt_len);
    let salt_opt = if salt_slice.len() == 12 {
        let mut s = [0u8; 12];
        s.copy_from_slice(salt_slice);
        Some(s)
    } else {
        None
    };
    match pack_vault_v2_with_opts(
        slice_from_raw(ptr, len),
        pass,
        width,
        salt_opt,
        WASM_PBKDF2_ITERS,
    ) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_vault_unpack(
    ptr: *const u8,
    len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let pass = std::str::from_utf8(slice_from_raw(pass_ptr, pass_len)).unwrap_or("");
    match unpack_vault_v2(slice_from_raw(ptr, len), pass) {
        Ok(rep) => {
            let meta = format!(
                "{{\"bytes_corrected\":{},\"encrypted\":{},\"sha256\":\"{}\"}}",
                rep.bytes_corrected, rep.encrypted, rep.sha256_hex
            );
            META_BUF.with(|b| *b.borrow_mut() = meta.into_bytes());
            set_result(rep.payload)
        }
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_stego_embed(
    png_ptr: *const u8,
    png_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
) -> i32 {
    let msg = match std::str::from_utf8(slice_from_raw(msg_ptr, msg_len)) {
        Ok(s) => s,
        Err(_) => return set_error("message is not valid UTF-8"),
    };
    let pass = std::str::from_utf8(slice_from_raw(pass_ptr, pass_len)).unwrap_or("");
    let salt_slice = slice_from_raw(salt_ptr, salt_len);
    let salt_opt = if salt_slice.len() == 12 {
        let mut s = [0u8; 12];
        s.copy_from_slice(salt_slice);
        Some(s)
    } else {
        None
    };
    match stego_embed_png_with_opts(
        slice_from_raw(png_ptr, png_len),
        msg,
        pass,
        salt_opt,
        WASM_PBKDF2_ITERS,
    ) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_stego_extract(
    png_ptr: *const u8,
    png_len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let pass = std::str::from_utf8(slice_from_raw(pass_ptr, pass_len)).unwrap_or("");
    match stego_extract_png(slice_from_raw(png_ptr, png_len), pass) {
        Ok(rep) => {
            let json = format!(
                "{{\"message\":\"{}\",\"encrypted\":{},\"authenticated\":{},\"bytes_hidden\":{},\"capacity_bytes\":{}}}",
                json_escape(&rep.message),
                rep.encrypted,
                rep.authenticated,
                rep.bytes_hidden,
                rep.capacity_bytes
            );
            set_result(json.into_bytes())
        }
        Err(e) => set_error(e.to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_stego_diff(
    a_ptr: *const u8,
    a_len: usize,
    b_ptr: *const u8,
    b_len: usize,
) -> i32 {
    match stego_diff_png(slice_from_raw(a_ptr, a_len), slice_from_raw(b_ptr, b_len)) {
        Ok(png) => set_result(png),
        Err(e) => set_error(e.to_string()),
    }
}
