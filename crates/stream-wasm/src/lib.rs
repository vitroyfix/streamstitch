//! Thin wasm-bindgen wrapper around `stream-core`.
//!
//! Holds no media logic of its own; delegates all parsing, repair, chaos
//! injection, forensic auditing, PNG carrier, and MP4 remuxing to `stream-core`.

use std::fmt::Write as _;

use stream_core::{
    audit_mpegts, fix_timestamps, inject_faults, inspect_timeline, pack_carrier, remux_ts_to_mp4,
    repair_and_remux_mp4, unpack_carrier, wrap33, ChaosFault, TsFixer, JUMP_THRESHOLD,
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
        "{{\"verdict\":\"{}\",\"packets\":{},\"clock_hz\":{},\"jump_count\":{},\"pcr_jump_count\":{},\"continuity_error_count\":{},\"estimated_dropped_packets\":{},\"initial_av_skew_ms\":{},\"final_av_skew_ms\":{},\"max_av_skew_ms\":{},\"av_skew_drift_ms\":{},\"max_pcr_drift_ms\":{},\"pids\":[",
        r.verdict.as_str(),
        r.packets,
        r.clock_hz,
        r.jump_count,
        r.pcr_jump_count,
        r.continuity_error_count,
        r.estimated_dropped_packets,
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
