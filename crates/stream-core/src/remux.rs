//! Pure-Rust MPEG-TS → fast-start ISO BMFF MP4 remuxer (H.264 + AAC, zero FFmpeg).
//!
//! Demuxes 188-byte MPEG-TS packets into reassembled H.264 Annex B video
//! access units and AAC ADTS frames, parses H.264 SPS dimensions and AAC
//! AudioSpecificConfig, and writes a spec-compliant `ftyp` + `moov` + `mdat`
//! MP4 container playable directly in browsers, FFmpeg, and VLC.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::pes;
use crate::ts::{pid, wrap33, PTS_DTS_MOD, TS_PACKET_SIZE, TS_SYNC};
use crate::tsfix::{fix_timestamps, TsFixStats};
use crate::vault::{hex_encode, sha256};

const VIDEO_TIMESCALE: u32 = 90_000;
const MVHD_TIMESCALE: u32 = 1_000;

const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemuxError {
    NoMediaTracks,
    MissingVideoConfig,
    MissingAudioConfig,
    UnsupportedCodec(&'static str),
    InvalidStream(&'static str),
}

impl core::fmt::Display for RemuxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RemuxError::NoMediaTracks => write!(f, "no H.264 or AAC tracks found in MPEG-TS"),
            RemuxError::MissingVideoConfig => write!(f, "H.264 stream missing SPS/PPS NAL units"),
            RemuxError::MissingAudioConfig => write!(f, "AAC stream missing ADTS header"),
            RemuxError::UnsupportedCodec(name) => {
                write!(f, "unsupported codec in PMT: {name} (pure-Rust remuxer supports H.264 + AAC)")
            }
            RemuxError::InvalidStream(msg) => write!(f, "invalid stream: {msg}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal H.264 SPS RBSP bit reader (for coded width / height)
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        let b = *self.data.get(byte_idx)?;
        self.bit_pos += 1;
        Some(u32::from((b >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(zeros)?;
        Some(((1u32 << zeros) - 1).checked_add(suffix)?)
    }

    fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let val = ((code + 1) / 2) as i32;
        if code % 2 == 0 {
            Some(-val)
        } else {
            Some(val)
        }
    }
}

fn annexb_to_rbsp(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut i = 0;
    while i < nal.len() {
        if i + 2 < nal.len() && nal[i] == 0 && nal[i + 1] == 0 && nal[i + 2] == 3 {
            out.push(0);
            out.push(0);
            i += 3;
        } else {
            out.push(nal[i]);
            i += 1;
        }
    }
    out
}

fn skip_scaling_list(br: &mut BitReader<'_>, size: usize) -> Option<()> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size {
        if next_scale != 0 {
            let delta = br.read_se()?;
            next_scale = (last_scale + delta + 256) % 256;
        }
        if next_scale != 0 {
            last_scale = next_scale;
        }
    }
    Some(())
}

/// Parse coded display `(width, height)` from an H.264 SPS NAL unit.
fn parse_sps_dimensions(sps: &[u8]) -> Option<(u16, u16)> {
    if sps.len() < 4 {
        return None;
    }
    let rbsp = annexb_to_rbsp(&sps[1..]); // skip NAL header byte
    let mut br = BitReader::new(&rbsp);
    let profile_idc = br.read_bits(8)?;
    let _constraint_flags = br.read_bits(8)?;
    let _level_idc = br.read_bits(8)?;
    let _sps_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134
    ) {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            let _separate_colour_plane = br.read_bit()?;
        }
        let _bit_depth_luma = br.read_ue()?;
        let _bit_depth_chroma = br.read_ue()?;
        let _qpprime = br.read_bit()?;
        let seq_scaling_matrix_present = br.read_bit()?;
        if seq_scaling_matrix_present == 1 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? == 1 {
                    skip_scaling_list(&mut br, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num = br.read_ue()?;
    let pic_order_cnt_type = br.read_ue()?;
    if pic_order_cnt_type == 0 {
        let _log2_max_poc = br.read_ue()?;
    } else if pic_order_cnt_type == 1 {
        let _delta_pic_order = br.read_bit()?;
        let _offset_non_ref = br.read_se()?;
        let _offset_bottom = br.read_se()?;
        let num_ref = br.read_ue()?;
        for _ in 0..num_ref {
            let _ = br.read_se()?;
        }
    }
    let _max_num_ref_frames = br.read_ue()?;
    let _gaps_allowed = br.read_bit()?;
    let pic_width_in_mbs_minus1 = br.read_ue()?;
    let pic_height_in_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only_flag = br.read_bit()?;
    if frame_mbs_only_flag == 0 {
        let _mb_adaptive_frame_field = br.read_bit()?;
    }
    let _direct_8x8 = br.read_bit()?;
    let frame_cropping_flag = br.read_bit()?;
    let (crop_left, crop_right, crop_top, crop_bottom) = if frame_cropping_flag == 1 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };

    let mut width = (pic_width_in_mbs_minus1 + 1) * 16;
    let mut height = (2 - frame_mbs_only_flag) * (pic_height_in_map_units_minus1 + 1) * 16;

    let (crop_unit_x, crop_unit_y) = match chroma_format_idc {
        0 => (1, 2 - frame_mbs_only_flag),
        1 => (2, 2 * (2 - frame_mbs_only_flag)),
        2 => (2, 2 - frame_mbs_only_flag),
        _ => (1, 2 - frame_mbs_only_flag),
    };
    width = width.saturating_sub((crop_left + crop_right) * crop_unit_x);
    height = height.saturating_sub((crop_top + crop_bottom) * crop_unit_y);

    Some((u16::try_from(width).ok()?, u16::try_from(height).ok()?))
}

// ---------------------------------------------------------------------------
// MPEG-TS demuxing (PAT/PMT + PES reassembly + H.264 Annex B + AAC ADTS)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RawPes {
    stream_id: u8,
    pts: Option<u64>,
    dts: Option<u64>,
    es: Vec<u8>,
}

#[derive(Debug, Clone)]
struct VideoSample {
    data: Vec<u8>,
    pts: i64,
    dts: i64,
    duration: u32,
    is_sync: bool,
}

#[derive(Debug, Clone)]
struct AudioSample {
    data: Vec<u8>,
    pts_90k: i64,
    duration: u32,
}

#[derive(Debug, Clone)]
struct AudioConfig {
    sample_rate: u32,
    channel_count: u16,
    asc: [u8; 2],
}

fn signed_delta33(prev: u64, curr: u64) -> i64 {
    let raw = wrap33(curr.wrapping_sub(prev));
    if raw > (PTS_DTS_MOD >> 1) {
        (raw as i64) - (PTS_DTS_MOD as i64)
    } else {
        raw as i64
    }
}

fn payload_offset(pkt: &[u8]) -> Option<usize> {
    let afc = (pkt[3] >> 4) & 0x03;
    if afc == 0 || afc == 2 {
        return None;
    }
    if afc == 1 {
        return Some(4);
    }
    let off = 5 + pkt[4] as usize;
    if off < TS_PACKET_SIZE {
        Some(off)
    } else {
        None
    }
}

fn parse_pat(pkt: &[u8], off: usize, pmt_pids: &mut HashSet<u16>) {
    if off >= TS_PACKET_SIZE {
        return;
    }
    let sec = off + 1 + pkt[off] as usize;
    if sec + 3 > TS_PACKET_SIZE || pkt[sec] != 0x00 || (pkt[sec + 1] & 0x80) == 0 {
        return;
    }
    let sec_len = (((pkt[sec + 1] & 0x0f) as usize) << 8) | pkt[sec + 2] as usize;
    let sec_end = sec + 3 + sec_len;
    if sec_len < 9 || sec_end > TS_PACKET_SIZE {
        return;
    }
    let body_end = sec_end - 4;
    let mut pos = sec + 8;
    while pos + 4 <= body_end {
        let prog = (u16::from(pkt[pos]) << 8) | u16::from(pkt[pos + 1]);
        let p = ((u16::from(pkt[pos + 2] & 0x1f)) << 8) | u16::from(pkt[pos + 3]);
        if prog != 0 {
            pmt_pids.insert(p);
        }
        pos += 4;
    }
}

fn parse_pmt_types(pkt: &[u8], off: usize, pid_types: &mut BTreeMap<u16, u8>) {
    if off >= TS_PACKET_SIZE {
        return;
    }
    let sec = off + 1 + pkt[off] as usize;
    if sec + 3 > TS_PACKET_SIZE || pkt[sec] != 0x02 || (pkt[sec + 1] & 0x80) == 0 {
        return;
    }
    let sec_len = (((pkt[sec + 1] & 0x0f) as usize) << 8) | pkt[sec + 2] as usize;
    let sec_end = sec + 3 + sec_len;
    if sec_len < 13 || sec_end > TS_PACKET_SIZE {
        return;
    }
    let body_end = sec_end - 4;
    if sec + 12 > body_end {
        return;
    }
    let prog_info = (((pkt[sec + 10] & 0x0f) as usize) << 8) | pkt[sec + 11] as usize;
    let mut pos = sec + 12 + prog_info;
    while pos + 5 <= body_end {
        let stype = pkt[pos];
        let epid = ((u16::from(pkt[pos + 1] & 0x1f)) << 8) | u16::from(pkt[pos + 2]);
        let es_len = (((pkt[pos + 3] & 0x0f) as usize) << 8) | pkt[pos + 4] as usize;
        if pos + 5 + es_len > body_end {
            break;
        }
        pid_types.insert(epid, stype);
        pos += 5 + es_len;
    }
}

fn start_pes(payload: &[u8]) -> Option<RawPes> {
    if payload.len() < 9 || payload[0] != 0x00 || payload[1] != 0x00 || payload[2] != 0x01 {
        return None;
    }
    let stream_id = payload[3];
    if !pes::has_optional_pes_header(stream_id) {
        return None;
    }
    let flags = payload[7];
    let pts_dts_flags = (flags >> 6) & 0x03;
    let hdr_len = payload[8] as usize;
    let es_start = 9 + hdr_len;
    if es_start > payload.len() {
        return None;
    }
    let (pts, dts) = match pts_dts_flags {
        0x02 if hdr_len >= 5 => (pes::decode_timestamp(&payload[9..14]), None),
        0x03 if hdr_len >= 10 => (
            pes::decode_timestamp(&payload[9..14]),
            pes::decode_timestamp(&payload[14..19]),
        ),
        _ => (None, None),
    };
    Some(RawPes {
        stream_id,
        pts,
        dts,
        es: payload[es_start..].to_vec(),
    })
}

fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts: Vec<(usize, usize)> = Vec::new(); // (start_code_pos, nal_start)
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            } else if i + 3 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let nal_start = starts[idx].1;
        let nal_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            data.len()
        };
        if nal_start < nal_end {
            nals.push(&data[nal_start..nal_end]);
        }
    }
    nals
}

/// Parse complete ADTS frames from `data`, returning `(frames, consumed_bytes)`.
/// Leaves any trailing incomplete ADTS frame in the unconsumed suffix so the
/// caller can carry it across PES boundaries.
fn parse_adts_frames_streaming(data: &[u8]) -> (Vec<(usize, AudioConfig, Vec<u8>)>, usize) {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if i + 7 > data.len() {
            // Keep potential partial sync/header for next PES.
            return (out, i);
        }
        if data[i] != 0xff || (data[i + 1] & 0xf0) != 0xf0 {
            i += 1;
            continue;
        }
        let protection_absent = (data[i + 1] & 0x01) != 0;
        let profile = (data[i + 2] >> 6) & 0x03;
        let sf_idx = ((data[i + 2] >> 2) & 0x0f) as usize;
        let channel_cfg = ((data[i + 2] & 0x01) << 2) | ((data[i + 3] >> 6) & 0x03);
        let frame_len = ((usize::from(data[i + 3] & 0x03)) << 11)
            | (usize::from(data[i + 4]) << 3)
            | usize::from((data[i + 5] >> 5) & 0x07);
        let hdr_len = if protection_absent { 7 } else { 9 };
        if sf_idx >= AAC_SAMPLE_RATES.len() || frame_len < hdr_len {
            // False sync word; advance past it.
            i += 1;
            continue;
        }
        if i + frame_len > data.len() {
            // Valid ADTS frame straddling into the next PES packet.
            return (out, i);
        }
        let aot = profile + 1; // 2 = AAC-LC
        let asc0 = (aot << 3) | ((sf_idx as u8) >> 1);
        let asc1 = (((sf_idx as u8) & 1) << 7) | (channel_cfg << 3);
        let cfg = AudioConfig {
            sample_rate: AAC_SAMPLE_RATES[sf_idx],
            channel_count: u16::from(if channel_cfg == 7 { 8 } else { channel_cfg.max(1) }),
            asc: [asc0, asc1],
        };
        out.push((i, cfg, data[i + hdr_len..i + frame_len].to_vec()));
        i += frame_len;
    }
    (out, i)
}

fn unwrap_monotonic(stamps: &[u64]) -> Vec<i64> {
    if stamps.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(stamps.len());
    let mut acc = 0i64;
    out.push(0);
    for w in stamps.windows(2) {
        acc += signed_delta33(w[0], w[1]);
        out.push(acc);
    }
    out
}

// ---------------------------------------------------------------------------
// ISO BMFF MP4 box builders
// ---------------------------------------------------------------------------

fn box_wrap(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn full_box(kind: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.push(version);
    body.push(((flags >> 16) & 0xff) as u8);
    body.push(((flags >> 8) & 0xff) as u8);
    body.push((flags & 0xff) as u8);
    body.extend_from_slice(payload);
    box_wrap(kind, &body)
}

fn build_ftyp() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"isom");
    body.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    body.extend_from_slice(b"isom");
    body.extend_from_slice(b"iso2");
    body.extend_from_slice(b"avc1");
    body.extend_from_slice(b"mp41");
    box_wrap(b"ftyp", &body)
}

fn build_mvhd(duration_ms: u32, next_track_id: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    p.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    p.extend_from_slice(&MVHD_TIMESCALE.to_be_bytes());
    p.extend_from_slice(&duration_ms.to_be_bytes());
    p.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
    p.extend_from_slice(&[0u8; 10]); // reserved
    // Unity matrix
    for v in [
        0x0001_0000u32,
        0,
        0,
        0,
        0x0001_0000,
        0,
        0,
        0,
        0x4000_0000,
    ] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p.extend_from_slice(&[0u8; 24]); // pre_defined
    p.extend_from_slice(&next_track_id.to_be_bytes());
    full_box(b"mvhd", 0, 0, &p)
}

fn build_tkhd(track_id: u32, duration_ms: u32, is_audio: bool, width: u16, height: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0u32.to_be_bytes()); // creation
    p.extend_from_slice(&0u32.to_be_bytes()); // modification
    p.extend_from_slice(&track_id.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes()); // reserved
    p.extend_from_slice(&duration_ms.to_be_bytes());
    p.extend_from_slice(&[0u8; 8]); // reserved
    p.extend_from_slice(&0u16.to_be_bytes()); // layer
    p.extend_from_slice(&(if is_audio { 1u16 } else { 0u16 }).to_be_bytes()); // alternate_group
    p.extend_from_slice(&(if is_audio { 0x0100u16 } else { 0u16 }).to_be_bytes()); // volume
    p.extend_from_slice(&0u16.to_be_bytes()); // reserved
    for v in [
        0x0001_0000u32,
        0,
        0,
        0,
        0x0001_0000,
        0,
        0,
        0,
        0x4000_0000,
    ] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p.extend_from_slice(&(u32::from(width) << 16).to_be_bytes());
    p.extend_from_slice(&(u32::from(height) << 16).to_be_bytes());
    full_box(b"tkhd", 0, 0x000003, &p)
}

fn build_mdhd(timescale: u32, duration: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&timescale.to_be_bytes());
    p.extend_from_slice(&duration.to_be_bytes());
    p.extend_from_slice(&0x55c4u16.to_be_bytes()); // 'und'
    p.extend_from_slice(&0u16.to_be_bytes());
    full_box(b"mdhd", 0, 0, &p)
}

fn build_hdlr(handler: &[u8; 4], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(handler);
    p.extend_from_slice(&[0u8; 12]);
    p.extend_from_slice(name);
    p.push(0);
    full_box(b"hdlr", 0, 0, &p)
}

fn build_dinf() -> Vec<u8> {
    let url = full_box(b"url ", 0, 1, &[]);
    let mut dref_p = Vec::new();
    dref_p.extend_from_slice(&1u32.to_be_bytes());
    dref_p.extend_from_slice(&url);
    let dref = full_box(b"dref", 0, 0, &dref_p);
    box_wrap(b"dinf", &dref)
}

fn build_stts(durations: &[u32]) -> Vec<u8> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &d in durations {
        if let Some(last) = runs.last_mut() {
            if last.1 == d {
                last.0 += 1;
                continue;
            }
        }
        runs.push((1, d));
    }
    let mut p = Vec::with_capacity(4 + runs.len() * 8);
    p.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (count, delta) in runs {
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&delta.to_be_bytes());
    }
    full_box(b"stts", 0, 0, &p)
}

fn build_ctts(offsets: &[i32]) -> Vec<u8> {
    let mut runs: Vec<(u32, i32)> = Vec::new();
    for &o in offsets {
        if let Some(last) = runs.last_mut() {
            if last.1 == o {
                last.0 += 1;
                continue;
            }
        }
        runs.push((1, o));
    }
    let mut p = Vec::with_capacity(4 + runs.len() * 8);
    p.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for (count, off) in runs {
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&off.to_be_bytes());
    }
    full_box(b"ctts", 1, 0, &p)
}

fn build_stss(sync_indices: &[u32]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + sync_indices.len() * 4);
    p.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
    for &idx in sync_indices {
        p.extend_from_slice(&idx.to_be_bytes());
    }
    full_box(b"stss", 0, 0, &p)
}

fn build_stsc_one_per_chunk() -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    p.extend_from_slice(&1u32.to_be_bytes()); // first_chunk = 1
    p.extend_from_slice(&1u32.to_be_bytes()); // samples_per_chunk = 1
    p.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index = 1
    full_box(b"stsc", 0, 0, &p)
}

fn build_stsz(sizes: &[u32]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + sizes.len() * 4);
    p.extend_from_slice(&0u32.to_be_bytes()); // sample_size = 0 (variable)
    p.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
    for &sz in sizes {
        p.extend_from_slice(&sz.to_be_bytes());
    }
    full_box(b"stsz", 0, 0, &p)
}

fn build_stco(offsets: &[u32]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + offsets.len() * 4);
    p.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
    for &off in offsets {
        p.extend_from_slice(&off.to_be_bytes());
    }
    full_box(b"stco", 0, 0, &p)
}

fn build_avcc(sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(1); // configurationVersion
    p.push(sps.get(1).copied().unwrap_or(0x64)); // AVCProfileIndication
    p.push(sps.get(2).copied().unwrap_or(0x00)); // profile_compatibility
    p.push(sps.get(3).copied().unwrap_or(0x1f)); // AVCLevelIndication
    p.push(0xff); // 6 reserved 1s + lengthSizeMinusOne=3 (4-byte NAL length)
    p.push(0xe1); // 3 reserved 1s + numOfSequenceParameterSets=1
    p.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    p.extend_from_slice(sps);
    p.push(1); // numOfPictureParameterSets=1
    p.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    p.extend_from_slice(pps);
    box_wrap(b"avcC", &p)
}

fn build_edts(delay_ms: u32, media_dur_ms: u32, media_time: i32) -> Option<Vec<u8>> {
    if delay_ms == 0 && media_time <= 0 {
        return None;
    }
    let mut entries: Vec<(u32, i32)> = Vec::new();
    if delay_ms > 0 {
        entries.push((delay_ms, -1));
    }
    entries.push((media_dur_ms, media_time.max(0)));
    let mut p = Vec::with_capacity(4 + entries.len() * 12);
    p.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (seg_dur, m_time) in entries {
        p.extend_from_slice(&seg_dur.to_be_bytes());
        p.extend_from_slice(&m_time.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes()); // media_rate_integer = 1
        p.extend_from_slice(&0u16.to_be_bytes()); // media_rate_fraction = 0
    }
    let elst = full_box(b"elst", 0, 0, &p);
    Some(box_wrap(b"edts", &elst))
}

fn build_video_stsd(
    width: u16,
    height: u16,
    sps: &[u8],
    pps: &[u8],
    in_band_params: bool,
) -> Vec<u8> {
    let avcc = build_avcc(sps, pps);
    let mut avc_p = Vec::new();
    avc_p.extend_from_slice(&[0u8; 6]); // reserved
    avc_p.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    avc_p.extend_from_slice(&[0u8; 16]); // pre_defined + reserved
    avc_p.extend_from_slice(&width.to_be_bytes());
    avc_p.extend_from_slice(&height.to_be_bytes());
    avc_p.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72 dpi
    avc_p.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72 dpi
    avc_p.extend_from_slice(&0u32.to_be_bytes()); // reserved
    avc_p.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    avc_p.extend_from_slice(&[0u8; 32]); // compressorname
    avc_p.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
    avc_p.extend_from_slice(&0xffffu16.to_be_bytes()); // pre_defined = -1
    avc_p.extend_from_slice(&avcc);
    let sample_entry_tag = if in_band_params { b"avc3" } else { b"avc1" };
    let avc_box = box_wrap(sample_entry_tag, &avc_p);

    let mut stsd_p = Vec::new();
    stsd_p.extend_from_slice(&1u32.to_be_bytes());
    stsd_p.extend_from_slice(&avc_box);
    full_box(b"stsd", 0, 0, &stsd_p)
}

fn build_esds(asc: [u8; 2]) -> Vec<u8> {
    // DecoderSpecificInfo (tag 0x05): len=2 + asc
    let dec_spec = [0x05, 0x02, asc[0], asc[1]];
    // DecoderConfigDescriptor (tag 0x04): 13 header bytes + dec_spec (4) = 17
    let mut dec_cfg = Vec::with_capacity(2 + 13 + dec_spec.len());
    dec_cfg.push(0x04);
    dec_cfg.push((13 + dec_spec.len()) as u8);
    dec_cfg.push(0x40); // objectTypeIndication: MPEG-4 Audio
    dec_cfg.push(0x15); // streamType=5 (audio), upstream=0, reserved=1
    dec_cfg.extend_from_slice(&[0x00, 0x00, 0x00]); // bufferSizeDB
    dec_cfg.extend_from_slice(&128_000u32.to_be_bytes()); // maxBitrate
    dec_cfg.extend_from_slice(&64_000u32.to_be_bytes()); // avgBitrate
    dec_cfg.extend_from_slice(&dec_spec);
    // SLConfigDescriptor (tag 0x06): len=1, predefined=2
    let sl_cfg = [0x06, 0x01, 0x02];
    // ES_Descriptor (tag 0x03): ES_ID(2) + flags(1) + dec_cfg + sl_cfg
    let es_len = 3 + dec_cfg.len() + sl_cfg.len();
    let mut p = Vec::with_capacity(2 + es_len);
    p.push(0x03);
    p.push(es_len as u8);
    p.extend_from_slice(&2u16.to_be_bytes()); // ES_ID
    p.push(0x00); // flags
    p.extend_from_slice(&dec_cfg);
    p.extend_from_slice(&sl_cfg);
    full_box(b"esds", 0, 0, &p)
}

fn build_audio_stsd(cfg: &AudioConfig) -> Vec<u8> {
    let esds = build_esds(cfg.asc);
    let mut mp4a_p = Vec::new();
    mp4a_p.extend_from_slice(&[0u8; 6]); // reserved
    mp4a_p.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    mp4a_p.extend_from_slice(&[0u8; 8]); // reserved
    mp4a_p.extend_from_slice(&cfg.channel_count.to_be_bytes());
    mp4a_p.extend_from_slice(&16u16.to_be_bytes()); // sampleSize
    mp4a_p.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    mp4a_p.extend_from_slice(&0u16.to_be_bytes()); // reserved
    // 16.16 fixed-point samplerate; for rates > 65535 Hz (e.g. 88.2/96 kHz),
    // avoid 16-bit shift overflow; decoders read true rate from esds + mdhd.
    let sr_fixed = if cfg.sample_rate <= 0xffff {
        cfg.sample_rate << 16
    } else {
        0
    };
    mp4a_p.extend_from_slice(&sr_fixed.to_be_bytes());
    mp4a_p.extend_from_slice(&esds);
    let mp4a = box_wrap(b"mp4a", &mp4a_p);

    let mut stsd_p = Vec::new();
    stsd_p.extend_from_slice(&1u32.to_be_bytes());
    stsd_p.extend_from_slice(&mp4a);
    full_box(b"stsd", 0, 0, &stsd_p)
}

#[allow(clippy::too_many_arguments)]
fn build_video_trak(
    track_id: u32,
    width: u16,
    height: u16,
    sps: &[u8],
    pps: &[u8],
    in_band_params: bool,
    delay_ms: u32,
    media_time: i32,
    samples: &[VideoSample],
    offsets: &[u32],
) -> (Vec<u8>, u32) {
    let durations: Vec<u32> = samples.iter().map(|s| s.duration).collect();
    let total_ticks: u64 = durations.iter().map(|&d| u64::from(d)).sum();
    let media_dur_ms =
        ((total_ticks * u64::from(MVHD_TIMESCALE)) / u64::from(VIDEO_TIMESCALE)) as u32;
    let tkhd_dur_ms = delay_ms.saturating_add(media_dur_ms);
    let sizes: Vec<u32> = samples.iter().map(|s| s.data.len() as u32).collect();
    let syncs: Vec<u32> = samples
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_sync)
        .map(|(i, _)| (i + 1) as u32)
        .collect();
    let ctts_vals: Vec<i32> = samples.iter().map(|s| (s.pts - s.dts) as i32).collect();
    let has_ctts = ctts_vals.iter().any(|&v| v != 0);

    let mut stbl_p = Vec::new();
    stbl_p.extend_from_slice(&build_video_stsd(width, height, sps, pps, in_band_params));
    stbl_p.extend_from_slice(&build_stts(&durations));
    if !syncs.is_empty() {
        stbl_p.extend_from_slice(&build_stss(&syncs));
    }
    if has_ctts {
        stbl_p.extend_from_slice(&build_ctts(&ctts_vals));
    }
    stbl_p.extend_from_slice(&build_stsc_one_per_chunk());
    stbl_p.extend_from_slice(&build_stsz(&sizes));
    stbl_p.extend_from_slice(&build_stco(offsets));
    let stbl = box_wrap(b"stbl", &stbl_p);

    let vmhd = full_box(b"vmhd", 0, 1, &[0u8; 8]);
    let mut minf_p = Vec::new();
    minf_p.extend_from_slice(&vmhd);
    minf_p.extend_from_slice(&build_dinf());
    minf_p.extend_from_slice(&stbl);
    let minf = box_wrap(b"minf", &minf_p);

    let mut mdia_p = Vec::new();
    mdia_p.extend_from_slice(&build_mdhd(VIDEO_TIMESCALE, total_ticks as u32));
    mdia_p.extend_from_slice(&build_hdlr(b"vide", b"VideoHandler"));
    mdia_p.extend_from_slice(&minf);
    let mdia = box_wrap(b"mdia", &mdia_p);

    let mut trak_p = Vec::new();
    trak_p.extend_from_slice(&build_tkhd(track_id, tkhd_dur_ms, false, width, height));
    if let Some(edts) = build_edts(delay_ms, media_dur_ms, media_time) {
        trak_p.extend_from_slice(&edts);
    }
    trak_p.extend_from_slice(&mdia);
    (box_wrap(b"trak", &trak_p), tkhd_dur_ms)
}

fn build_audio_trak(
    track_id: u32,
    cfg: &AudioConfig,
    delay_ms: u32,
    samples: &[AudioSample],
    offsets: &[u32],
) -> (Vec<u8>, u32) {
    let durations: Vec<u32> = samples.iter().map(|s| s.duration).collect();
    let total_ticks: u64 = durations.iter().map(|&d| u64::from(d)).sum();
    let media_dur_ms =
        ((total_ticks * u64::from(MVHD_TIMESCALE)) / u64::from(cfg.sample_rate)) as u32;
    let tkhd_dur_ms = delay_ms.saturating_add(media_dur_ms);
    let sizes: Vec<u32> = samples.iter().map(|s| s.data.len() as u32).collect();

    let mut stbl_p = Vec::new();
    stbl_p.extend_from_slice(&build_audio_stsd(cfg));
    stbl_p.extend_from_slice(&build_stts(&durations));
    stbl_p.extend_from_slice(&build_stsc_one_per_chunk());
    stbl_p.extend_from_slice(&build_stsz(&sizes));
    stbl_p.extend_from_slice(&build_stco(offsets));
    let stbl = box_wrap(b"stbl", &stbl_p);

    let smhd = full_box(b"smhd", 0, 0, &[0u8; 4]);
    let mut minf_p = Vec::new();
    minf_p.extend_from_slice(&smhd);
    minf_p.extend_from_slice(&build_dinf());
    minf_p.extend_from_slice(&stbl);
    let minf = box_wrap(b"minf", &minf_p);

    let mut mdia_p = Vec::new();
    mdia_p.extend_from_slice(&build_mdhd(cfg.sample_rate, total_ticks as u32));
    mdia_p.extend_from_slice(&build_hdlr(b"soun", b"SoundHandler"));
    mdia_p.extend_from_slice(&minf);
    let mdia = box_wrap(b"mdia", &mdia_p);

    let mut trak_p = Vec::new();
    trak_p.extend_from_slice(&build_tkhd(track_id, tkhd_dur_ms, true, 0, 0));
    if let Some(edts) = build_edts(delay_ms, media_dur_ms, 0) {
        trak_p.extend_from_slice(&edts);
    }
    trak_p.extend_from_slice(&mdia);
    (box_wrap(b"trak", &trak_p), tkhd_dur_ms)
}

fn unsupported_video_codec_name(stream_type: u8) -> Option<&'static str> {
    match stream_type {
        0x24 => Some("HEVC / H.265"),
        0x02 => Some("MPEG-2 Video"),
        0x01 => Some("MPEG-1 Video"),
        0x10 => Some("MPEG-4 Part 2 Video"),
        0xea => Some("VC-1 Video"),
        _ => None,
    }
}

fn unsupported_audio_codec_name(stream_type: u8) -> Option<&'static str> {
    match stream_type {
        0x03 | 0x04 => Some("MPEG-1/2 Audio (MP2/MP3)"),
        0x11 => Some("AAC LATM"),
        0x81 => Some("Dolby AC-3"),
        0x87 => Some("Dolby E-AC-3"),
        _ => None,
    }
}

/// Remux an MPEG-TS byte buffer (H.264 + AAC) directly into a fast-start MP4
/// without invoking FFmpeg.
pub fn remux_ts_to_mp4(ts: &[u8]) -> Result<Vec<u8>, RemuxError> {
    let mut pmt_pids: HashSet<u16> = HashSet::new();
    let mut pid_types: BTreeMap<u16, u8> = BTreeMap::new();
    let mut active_pes: HashMap<u16, RawPes> = HashMap::new();
    let mut finished_pes: BTreeMap<u16, Vec<RawPes>> = BTreeMap::new();

    for pkt in ts.chunks_exact(TS_PACKET_SIZE) {
        if pkt[0] != TS_SYNC {
            continue;
        }
        let pkt_pid = pid(pkt);
        let pusi = (pkt[1] & 0x40) != 0;
        let Some(off) = payload_offset(pkt) else {
            continue;
        };
        if pusi && pkt_pid == 0x0000 {
            parse_pat(pkt, off, &mut pmt_pids);
            continue;
        }
        if pusi && pmt_pids.contains(&pkt_pid) {
            parse_pmt_types(pkt, off, &mut pid_types);
            continue;
        }
        if pusi {
            if let Some(prev) = active_pes.remove(&pkt_pid) {
                finished_pes.entry(pkt_pid).or_default().push(prev);
            }
            if let Some(pes_pkt) = start_pes(&pkt[off..]) {
                active_pes.insert(pkt_pid, pes_pkt);
            }
        } else if let Some(cur) = active_pes.get_mut(&pkt_pid) {
            cur.es.extend_from_slice(&pkt[off..]);
        }
    }
    for (p, pes_pkt) in active_pes {
        finished_pes.entry(p).or_default().push(pes_pkt);
    }

    // Deterministic PID selection via BTreeMap. Reject explicit unsupported video codecs in PMT.
    let video_pid = pid_types
        .iter()
        .find(|(_, &t)| t == 0x1b)
        .map(|(&p, _)| p)
        .or_else(|| {
            if pid_types
                .values()
                .any(|&t| unsupported_video_codec_name(t).is_some())
            {
                return None;
            }
            finished_pes
                .iter()
                .find(|(&p, list)| {
                    !pid_types.contains_key(&p)
                        && list
                            .first()
                            .is_some_and(|x| (0xe0..=0xef).contains(&x.stream_id))
                })
                .map(|(&p, _)| p)
        });

    if video_pid.is_none() {
        if let Some(codec) = pid_types
            .values()
            .find_map(|&t| unsupported_video_codec_name(t))
        {
            return Err(RemuxError::UnsupportedCodec(codec));
        }
    }

    let audio_pid = pid_types
        .iter()
        .find(|(_, &t)| t == 0x0f)
        .map(|(&p, _)| p)
        .or_else(|| {
            finished_pes
                .iter()
                .find(|(&p, list)| {
                    !pid_types
                        .get(&p)
                        .is_some_and(|&t| unsupported_audio_codec_name(t).is_some())
                        && list
                            .first()
                            .is_some_and(|x| (0xc0..=0xdf).contains(&x.stream_id))
                })
                .map(|(&p, _)| p)
        });

    // Extract H.264 video samples, detecting any mid-stream SPS/PPS changes (`avc3`).
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut param_sets_changed = false;
    let mut video_samples: Vec<VideoSample> = Vec::new();
    let mut first_video_dts_raw: Option<u64> = None;
    if let Some(vpid) = video_pid {
        if let Some(list) = finished_pes.get(&vpid) {
            let mut raw_dts: Vec<u64> = Vec::new();
            let mut raw_pts: Vec<u64> = Vec::new();
            // Store (nals_without_aud, is_sync) so we can decide avc1 vs avc3 after seeing all SPS/PPS.
            let mut raw_au_nals: Vec<(Vec<&[u8]>, bool)> = Vec::new();

            for p in list {
                let Some(pts) = p.pts else { continue };
                let dts = p.dts.unwrap_or(pts);
                let mut kept_nals: Vec<&[u8]> = Vec::new();
                let mut has_vcl = false;
                let mut is_sync = false;
                for nal in split_annexb_nals(&p.es) {
                    let nal_type = nal[0] & 0x1f;
                    match nal_type {
                        7 => {
                            match &sps {
                                None => sps = Some(nal.to_vec()),
                                Some(init) if init.as_slice() != nal => param_sets_changed = true,
                                _ => {}
                            }
                            kept_nals.push(nal);
                        }
                        8 => {
                            match &pps {
                                None => pps = Some(nal.to_vec()),
                                Some(init) if init.as_slice() != nal => param_sets_changed = true,
                                _ => {}
                            }
                            kept_nals.push(nal);
                        }
                        9 => {} // skip AUD
                        _ => {
                            if nal_type == 5 {
                                is_sync = true;
                            }
                            has_vcl = true;
                            kept_nals.push(nal);
                        }
                    }
                }
                if has_vcl {
                    raw_dts.push(dts);
                    raw_pts.push(pts);
                    raw_au_nals.push((kept_nals, is_sync));
                }
            }

            if !raw_au_nals.is_empty() {
                first_video_dts_raw = Some(raw_dts[0]);
                let mono_dts = unwrap_monotonic(&raw_dts);
                let mut durations: Vec<u32> = Vec::with_capacity(raw_au_nals.len());
                for i in 0..raw_au_nals.len() {
                    let d = if i + 1 < raw_au_nals.len() {
                        (mono_dts[i + 1] - mono_dts[i]).max(1) as u32
                    } else if let Some(&prev_d) = durations.last() {
                        prev_d
                    } else {
                        3600
                    };
                    durations.push(d);
                }
                for (i, (nals, is_sync)) in raw_au_nals.into_iter().enumerate() {
                    let mut avcc = Vec::new();
                    for nal in nals {
                        let nal_type = nal[0] & 0x1f;
                        // Strip SPS/PPS in avc1 mode; keep them in-band in avc3 mode!
                        if !param_sets_changed && (nal_type == 7 || nal_type == 8) {
                            continue;
                        }
                        avcc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                        avcc.extend_from_slice(nal);
                    }
                    let ct_off = signed_delta33(raw_dts[i], raw_pts[i]);
                    video_samples.push(VideoSample {
                        data: avcc,
                        dts: mono_dts[i],
                        pts: mono_dts[i] + ct_off,
                        duration: durations[i],
                        is_sync,
                    });
                }
            }
        }
    }

    // Extract AAC ADTS audio samples with cross-PES carry buffer so straddling frames are preserved.
    let mut audio_cfg: Option<AudioConfig> = None;
    let mut audio_samples: Vec<AudioSample> = Vec::new();
    let mut first_audio_pts_raw: Option<u64> = None;
    if let Some(apid) = audio_pid {
        if let Some(list) = finished_pes.get(&apid) {
            let mut carry: Vec<u8> = Vec::new();
            let mut last_pes_pts_raw: Option<u64> = None;
            let mut cur_mono_pts = 0i64;
            let mut last_emitted_pts = 0i64;
            let mut has_emitted = false;

            for p in list {
                let Some(pts) = p.pts else { continue };
                if let Some(prev_raw) = last_pes_pts_raw {
                    cur_mono_pts += signed_delta33(prev_raw, pts);
                } else {
                    first_audio_pts_raw = Some(pts);
                    cur_mono_pts = 0;
                }
                last_pes_pts_raw = Some(pts);

                let carry_len = carry.len();
                carry.extend_from_slice(&p.es);
                let (frames, consumed) = parse_adts_frames_streaming(&carry);
                if consumed > 0 {
                    carry.drain(..consumed);
                }
                if carry.len() > 16 * 1024 {
                    carry.clear();
                }

                let mut pes_local_idx = 0usize;
                for (start_off, cfg, raw_aac) in frames {
                    if audio_cfg.is_none() {
                        audio_cfg = Some(cfg.clone());
                    }
                    let sr = f64::from(audio_cfg.as_ref().unwrap().sample_rate);
                    let frame_90k = (1024f64 * 90_000f64) / sr;
                    let sample_pts = if start_off < carry_len && has_emitted {
                        // Frame started in previous PES carry; continue smoothly.
                        last_emitted_pts + frame_90k.round() as i64
                    } else {
                        let t = cur_mono_pts + ((pes_local_idx as f64) * frame_90k).round() as i64;
                        pes_local_idx += 1;
                        t
                    };
                    last_emitted_pts = sample_pts;
                    has_emitted = true;
                    audio_samples.push(AudioSample {
                        data: raw_aac,
                        pts_90k: sample_pts,
                        duration: 1024,
                    });
                }
            }

            if let Some(ref cfg) = audio_cfg {
                // Reflect genuine audio timestamp gaps (> 1 frame) while snapping
                // sub-sample 90 kHz rounding jitter to exact 1024 samples.
                let sr = f64::from(cfg.sample_rate);
                for i in 0..audio_samples.len().saturating_sub(1) {
                    let dt_90k = audio_samples[i + 1].pts_90k - audio_samples[i].pts_90k;
                    let dt_sr = ((dt_90k as f64) * sr / 90_000.0).round() as i64;
                    if (dt_sr - 1024).abs() > 16 && dt_sr > 0 {
                        audio_samples[i].duration = dt_sr as u32;
                    }
                }
            }
        }
    }

    if video_samples.is_empty() && audio_samples.is_empty() {
        if let Some(codec) = pid_types
            .values()
            .find_map(|&t| unsupported_audio_codec_name(t))
        {
            return Err(RemuxError::UnsupportedCodec(codec));
        }
        return Err(RemuxError::NoMediaTracks);
    }
    if !video_samples.is_empty() && (sps.is_none() || pps.is_none()) {
        return Err(RemuxError::MissingVideoConfig);
    }
    if !audio_samples.is_empty() && audio_cfg.is_none() {
        return Err(RemuxError::MissingAudioConfig);
    }

    // Preserve A/V lip-sync via common stream origin + ISO BMFF `edts`/`elst`.
    let video_media_time: i32 = video_samples
        .iter()
        .take(16)
        .map(|s| s.pts)
        .min()
        .unwrap_or(0)
        .max(0) as i32;
    let mut video_delay_ms = 0u32;
    let mut audio_delay_ms = 0u32;
    let mut audio_interleave_shift_90k = 0i64;
    if let (Some(v_dts0), Some(a_pts0)) = (first_video_dts_raw, first_audio_pts_raw) {
        let v_pres0 = wrap33(v_dts0.wrapping_add(video_media_time as u64));
        let av_offset_90k = signed_delta33(v_pres0, a_pts0);
        audio_interleave_shift_90k = av_offset_90k;
        if av_offset_90k > 90 {
            audio_delay_ms = ((av_offset_90k as u64) * u64::from(MVHD_TIMESCALE)
                / u64::from(VIDEO_TIMESCALE)) as u32;
        } else if av_offset_90k < -90 {
            video_delay_ms = (((-av_offset_90k) as u64) * u64::from(MVHD_TIMESCALE)
                / u64::from(VIDEO_TIMESCALE)) as u32;
        }
    }

    let (width, height) = if let Some(ref sps_bytes) = sps {
        parse_sps_dimensions(sps_bytes).unwrap_or((320, 240))
    } else {
        (0, 0)
    };

    // Interleave sample bytes into `mdat` sorted by common-origin decode timestamp (90 kHz).
    #[derive(Clone, Copy)]
    enum TrackKind {
        Video(usize),
        Audio(usize),
    }
    let mut order: Vec<(i64, TrackKind)> =
        Vec::with_capacity(video_samples.len() + audio_samples.len());
    for (i, s) in video_samples.iter().enumerate() {
        order.push((s.dts, TrackKind::Video(i)));
    }
    for (i, s) in audio_samples.iter().enumerate() {
        order.push((s.pts_90k + audio_interleave_shift_90k, TrackKind::Audio(i)));
    }
    order.sort_by_key(|&(ts, _)| ts);

    let mut mdat_payload = Vec::new();
    let mut v_rel_offsets = vec![0u32; video_samples.len()];
    let mut a_rel_offsets = vec![0u32; audio_samples.len()];
    for (_, item) in order {
        let rel = mdat_payload.len() as u32;
        match item {
            TrackKind::Video(i) => {
                v_rel_offsets[i] = rel;
                mdat_payload.extend_from_slice(&video_samples[i].data);
            }
            TrackKind::Audio(i) => {
                a_rel_offsets[i] = rel;
                mdat_payload.extend_from_slice(&audio_samples[i].data);
            }
        }
    }

    let ftyp = build_ftyp();
    let build_moov = |base_offset: u32| -> Vec<u8> {
        let mut traks = Vec::new();
        let mut max_dur_ms = 0u32;
        let mut next_id = 1u32;

        if !video_samples.is_empty() {
            let v_offs: Vec<u32> = v_rel_offsets.iter().map(|&r| base_offset + r).collect();
            let (trak, dur) = build_video_trak(
                next_id,
                width,
                height,
                sps.as_deref().unwrap(),
                pps.as_deref().unwrap(),
                param_sets_changed,
                video_delay_ms,
                video_media_time,
                &video_samples,
                &v_offs,
            );
            traks.push(trak);
            max_dur_ms = max_dur_ms.max(dur);
            next_id += 1;
        }
        if !audio_samples.is_empty() {
            let a_offs: Vec<u32> = a_rel_offsets.iter().map(|&r| base_offset + r).collect();
            let (trak, dur) = build_audio_trak(
                next_id,
                audio_cfg.as_ref().unwrap(),
                audio_delay_ms,
                &audio_samples,
                &a_offs,
            );
            traks.push(trak);
            max_dur_ms = max_dur_ms.max(dur);
            next_id += 1;
        }

        let mut moov_p = Vec::new();
        moov_p.extend_from_slice(&build_mvhd(max_dur_ms, next_id));
        for t in traks {
            moov_p.extend_from_slice(&t);
        }
        box_wrap(b"moov", &moov_p)
    };

    // Pass 1: measure moov size to compute exact mdat payload base offset.
    let moov_placeholder = build_moov(0);
    let mdat_base = (ftyp.len() + moov_placeholder.len() + 8) as u32;
    let moov = build_moov(mdat_base);
    debug_assert_eq!(moov.len(), moov_placeholder.len());

    let mdat = box_wrap(b"mdat", &mdat_payload);

    let mut out = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);
    out.extend_from_slice(&mdat);
    Ok(out)
}

/// Cryptographic proof that a timestamp repair left every media frame's encoded
/// elementary-stream payload 100% bit-identical and only rewrote timestamp fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutopsyProof {
    pub packets_total: usize,
    pub packets_modified: usize,
    pub bytes_total: usize,
    pub bytes_changed: usize,
    pub video_frames_total: usize,
    pub video_frames_identical: usize,
    pub audio_frames_total: usize,
    pub audio_frames_identical: usize,
    pub video_digest_before: String,
    pub video_digest_after: String,
    pub only_timestamps_modified: bool,
    pub all_payloads_identical: bool,
}

fn descriptors_indicate_ac3_remux(buf: &[u8], start: usize, end: usize) -> bool {
    let mut pos = start;
    while pos + 2 <= end {
        let tag = buf[pos];
        let dlen = buf[pos + 1] as usize;
        if pos + 2 + dlen > end {
            break;
        }
        if tag == 0x6a || tag == 0x7a {
            return true;
        }
        if tag == 0x05 && dlen >= 4 {
            let reg = &buf[pos + 2..pos + 6];
            if reg == b"AC-3" || reg == b"EAC3" {
                return true;
            }
        }
        pos += 2 + dlen;
    }
    false
}

fn parse_pmt_ac3_pids(pkt: &[u8], off: usize, ac3_pids: &mut HashSet<u16>) {
    if off >= TS_PACKET_SIZE {
        return;
    }
    let sec = off + 1 + pkt[off] as usize;
    if sec + 3 > TS_PACKET_SIZE || pkt[sec] != 0x02 || (pkt[sec + 1] & 0x80) == 0 {
        return;
    }
    let sec_len = (((pkt[sec + 1] & 0x0f) as usize) << 8) | pkt[sec + 2] as usize;
    let sec_end = sec + 3 + sec_len;
    if sec_len < 13 || sec_end > TS_PACKET_SIZE {
        return;
    }
    let body_end = sec_end - 4;
    if sec + 12 > body_end {
        return;
    }
    let prog_info = (((pkt[sec + 10] & 0x0f) as usize) << 8) | pkt[sec + 11] as usize;
    let mut pos = sec + 12 + prog_info;
    while pos + 5 <= body_end {
        let stype = pkt[pos];
        let epid = ((u16::from(pkt[pos + 1] & 0x1f)) << 8) | u16::from(pkt[pos + 2]);
        let es_len = (((pkt[pos + 3] & 0x0f) as usize) << 8) | (pkt[pos + 4] as usize);
        let d_start = pos + 5;
        let d_end = d_start + es_len;
        if d_end > body_end {
            break;
        }
        let is_ac3 = stype == 0x81
            || stype == 0x87
            || (stype == 0x06 && descriptors_indicate_ac3_remux(pkt, d_start, d_end));
        if is_ac3 {
            ac3_pids.insert(epid);
        } else {
            ac3_pids.remove(&epid);
        }
        pos = d_end;
    }
}

fn packet_diff_only_timestamps(a: &[u8], b: &[u8]) -> bool {
    if a.len() != TS_PACKET_SIZE || b.len() != TS_PACKET_SIZE || a[0] != TS_SYNC || b[0] != TS_SYNC {
        return false;
    }
    let mut allowed = [false; TS_PACKET_SIZE];
    // Allowed PCR base bytes (6..=10, preserving lower 7 bits of byte 10)
    let afc = (a[3] >> 4) & 0x03;
    if (afc == 2 || afc == 3) && (a[4] as usize) >= 7 && (a[5] & 0x10) != 0 {
        for slot in &mut allowed[6..11] {
            *slot = true;
        }
        if (a[10] & 0x7f) != (b[10] & 0x7f) {
            return false;
        }
    }
    // Allowed PES PTS/DTS timestamp bytes
    let pusi = (a[1] & 0x40) != 0;
    if pusi {
        if let Some(off) = payload_offset(a) {
            if off + 9 <= TS_PACKET_SIZE
                && a[off] == 0x00
                && a[off + 1] == 0x00
                && a[off + 2] == 0x01
                && pes::has_optional_pes_header(a[off + 3])
            {
                let pts_dts_flags = (a[off + 7] >> 6) & 0x03;
                let hdr_len = a[off + 8] as usize;
                let data_start = off + 9;
                if data_start + hdr_len <= TS_PACKET_SIZE {
                    let ts_bytes = match pts_dts_flags {
                        0x02 if hdr_len >= 5 => 5,
                        0x03 if hdr_len >= 10 => 10,
                        _ => 0,
                    };
                    for slot in &mut allowed[data_start..data_start + ts_bytes] {
                        *slot = true;
                    }
                }
            }
        }
    }
    for i in 0..TS_PACKET_SIZE {
        if a[i] != b[i] && !allowed[i] {
            return false;
        }
    }
    true
}

fn extract_es_hashes(ts: &[u8]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut pmt_pids: HashSet<u16> = HashSet::new();
    let mut ac3_pids: HashSet<u16> = HashSet::new();
    let mut active: HashMap<u16, (u8, bool, Vec<u8>)> = HashMap::new();
    let mut finished_v: Vec<[u8; 32]> = Vec::new();
    let mut finished_a: Vec<[u8; 32]> = Vec::new();

    let flush_one = |sid: u8, is_ac3: bool, es: &[u8], fv: &mut Vec<[u8; 32]>, fa: &mut Vec<[u8; 32]>| {
        if (0xe0..=0xef).contains(&sid) {
            fv.push(sha256(es));
        } else if (0xc0..=0xdf).contains(&sid) || (sid == 0xbd && is_ac3) {
            fa.push(sha256(es));
        }
    };

    for pkt in ts.chunks_exact(TS_PACKET_SIZE) {
        if pkt[0] != TS_SYNC {
            continue;
        }
        let pkt_pid = pid(pkt);
        let pusi = (pkt[1] & 0x40) != 0;
        let Some(off) = payload_offset(pkt) else {
            continue;
        };
        if pusi && pkt_pid == 0x0000 {
            parse_pat(pkt, off, &mut pmt_pids);
            continue;
        }
        if pusi && pmt_pids.contains(&pkt_pid) {
            parse_pmt_ac3_pids(pkt, off, &mut ac3_pids);
            continue;
        }
        if pusi {
            if let Some((prev_sid, prev_ac3, prev_es)) = active.remove(&pkt_pid) {
                flush_one(prev_sid, prev_ac3, &prev_es, &mut finished_v, &mut finished_a);
            }
            if let Some(pes_pkt) = start_pes(&pkt[off..]) {
                let is_ac3 = pes_pkt.stream_id == 0xbd && ac3_pids.contains(&pkt_pid);
                if (0xe0..=0xef).contains(&pes_pkt.stream_id)
                    || (0xc0..=0xdf).contains(&pes_pkt.stream_id)
                    || is_ac3
                {
                    active.insert(pkt_pid, (pes_pkt.stream_id, is_ac3, pes_pkt.es));
                }
            }
        } else if let Some((_, _, cur_es)) = active.get_mut(&pkt_pid) {
            cur_es.extend_from_slice(&pkt[off..]);
        }
    }
    let mut rem: Vec<(u16, (u8, bool, Vec<u8>))> = active.into_iter().collect();
    rem.sort_by_key(|&(p, _)| p);
    for (_, (sid, is_ac3, es)) in rem {
        flush_one(sid, is_ac3, &es, &mut finished_v, &mut finished_a);
    }
    (finished_v, finished_a)
}

fn aggregate_digest_hex(hashes: &[[u8; 32]]) -> String {
    let mut buf = Vec::with_capacity(hashes.len() * 32);
    for h in hashes {
        buf.extend_from_slice(h);
    }
    hex_encode(&sha256(&buf))
}

/// Compare elementary-stream frame payloads (post-PES-header bytes) before vs.
/// after `tsfix` via per-frame SHA-256 and verify that every modified byte lies
/// strictly inside a PTS, DTS, or PCR base field.
pub fn autopsy_repair_proof(before_ts: &[u8], after_ts: &[u8]) -> AutopsyProof {
    let packets_total = before_ts.len().min(after_ts.len()) / TS_PACKET_SIZE;
    let mut packets_modified = 0usize;
    let mut bytes_changed = before_ts.len().abs_diff(after_ts.len());
    let mut only_timestamps_modified = before_ts.len() == after_ts.len();
    for i in 0..packets_total {
        let a = &before_ts[i * TS_PACKET_SIZE..(i + 1) * TS_PACKET_SIZE];
        let b = &after_ts[i * TS_PACKET_SIZE..(i + 1) * TS_PACKET_SIZE];
        if a != b {
            packets_modified += 1;
            if !packet_diff_only_timestamps(a, b) {
                only_timestamps_modified = false;
            }
            for (&x, &y) in a.iter().zip(b.iter()) {
                if x != y {
                    bytes_changed += 1;
                }
            }
        }
    }
    // Check any trailing non-aligned bytes
    let tail_start = packets_total * TS_PACKET_SIZE;
    if before_ts.get(tail_start..) != after_ts.get(tail_start..) {
        only_timestamps_modified = false;
    }

    let (v_before, a_before) = extract_es_hashes(before_ts);
    let (v_after, a_after) = extract_es_hashes(after_ts);
    let video_frames_identical = v_before
        .iter()
        .zip(v_after.iter())
        .filter(|(x, y)| x == y)
        .count();
    let audio_frames_identical = a_before
        .iter()
        .zip(a_after.iter())
        .filter(|(x, y)| x == y)
        .count();
    let video_frames_total = v_before.len().max(v_after.len());
    let audio_frames_total = a_before.len().max(a_after.len());
    let all_payloads_identical = video_frames_total == video_frames_identical
        && audio_frames_total == audio_frames_identical
        && (video_frames_total + audio_frames_total) > 0;

    AutopsyProof {
        packets_total,
        packets_modified,
        bytes_total: before_ts.len(),
        bytes_changed,
        video_frames_total,
        video_frames_identical,
        audio_frames_total,
        audio_frames_identical,
        video_digest_before: aggregate_digest_hex(&v_before),
        video_digest_after: aggregate_digest_hex(&v_after),
        only_timestamps_modified,
        all_payloads_identical,
    }
}

/// Repair timestamp jumps in memory with `tsfix`, then remux directly to a
/// fast-start MP4 without invoking FFmpeg.
pub fn repair_and_remux_mp4(ts: &[u8]) -> Result<(Vec<u8>, TsFixStats), RemuxError> {
    let mut fixed = ts.to_vec();
    let stats = fix_timestamps(&mut fixed).map_err(|_| RemuxError::InvalidStream("tsfix failed"))?;
    let mp4 = remux_ts_to_mp4(&fixed)?;
    Ok((mp4, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ts_pes_packet(pid: u16, cc: u8, stream_id: u8, pts: u64, es: &[u8]) -> [u8; 188] {
        let mut pkt = [0xffu8; 188];
        pkt[0] = TS_SYNC;
        pkt[1] = 0x40 | (((pid >> 8) as u8) & 0x1f);
        pkt[2] = (pid & 0xff) as u8;
        let mut pes = Vec::new();
        pes.extend_from_slice(&[0x00, 0x00, 0x01, stream_id, 0x00, 0x00, 0x80, 0x80, 5]);
        let mut ts_bytes = [0u8; 5];
        pes::encode_timestamp(0b0010, pts, &mut ts_bytes);
        pes.extend_from_slice(&ts_bytes);
        pes.extend_from_slice(es);
        let leftover = 188 - 4 - pes.len();
        if leftover == 0 {
            pkt[3] = 0x10 | (cc & 0x0f);
            pkt[4..4 + pes.len()].copy_from_slice(&pes);
        } else if leftover == 1 {
            pkt[3] = 0x30 | (cc & 0x0f);
            pkt[4] = 0;
            pkt[5..5 + pes.len()].copy_from_slice(&pes);
        } else {
            pkt[3] = 0x30 | (cc & 0x0f);
            let stuff = leftover - 1;
            pkt[4] = stuff as u8;
            pkt[5] = 0x00;
            pkt[5 + stuff..5 + stuff + pes.len()].copy_from_slice(&pes);
        }
        pkt
    }

    #[test]
    fn remux_minimal_synthetic_h264_and_aac() {
        // Minimal Baseline SPS (320x240) + PPS + IDR slice
        let sps: &[u8] = &[0x67, 0x42, 0xc0, 0x15, 0xd9, 0x01, 0x41, 0xfb, 0x01, 0x10];
        let pps: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
        let idr: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x10];
        let mut video_es = Vec::new();
        for nal in [sps, pps, idr] {
            video_es.extend_from_slice(&[0, 0, 0, 1]);
            video_es.extend_from_slice(nal);
        }
        // Minimal 1-frame ADTS AAC-LC 44.1kHz mono (7-byte header + 4 payload bytes = 11)
        let frame_len = 11usize;
        let adts: [u8; 11] = [
            0xff,
            0xf1,
            (1 << 6) | (4 << 2), // AAC-LC (profile=1), 44100Hz (idx=4), ch bit0=0
            (1 << 6) | ((frame_len >> 11) as u8 & 0x03), // ch=1
            ((frame_len >> 3) & 0xff) as u8,
            (((frame_len & 0x07) as u8) << 5) | 0x1f,
            0xfc,
            0x21,
            0x10,
            0x04,
            0x60,
        ];

        let mut ts = Vec::new();
        for i in 0..3u64 {
            ts.extend_from_slice(&make_ts_pes_packet(
                0x100,
                i as u8,
                0xe0,
                90_000 + i * 3600,
                &video_es,
            ));
            ts.extend_from_slice(&make_ts_pes_packet(
                0x101,
                i as u8,
                0xc0,
                90_000 + i * 2090,
                &adts,
            ));
        }

        let mp4 = remux_ts_to_mp4(&ts).unwrap();
        assert_eq!(&mp4[4..8], b"ftyp");
        assert!(mp4.windows(4).any(|w| w == b"moov"));
        assert!(mp4.windows(4).any(|w| w == b"avcC"));
        assert!(mp4.windows(4).any(|w| w == b"esds"));
        assert!(mp4.windows(4).any(|w| w == b"mdat"));
    }

    #[test]
    fn remux_preserves_av_offset_via_edts_elst_and_handles_straddling_adts() {
        let sps: &[u8] = &[0x67, 0x42, 0xc0, 0x15, 0xd9, 0x01, 0x41, 0xfb, 0x01, 0x10];
        let pps: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
        let idr: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x10];
        let mut video_es = Vec::new();
        for nal in [sps, pps, idr] {
            video_es.extend_from_slice(&[0, 0, 0, 1]);
            video_es.extend_from_slice(nal);
        }
        let frame_len = 11usize;
        let adts: [u8; 11] = [
            0xff,
            0xf1,
            (1 << 6) | (4 << 2),
            (1 << 6) | ((frame_len >> 11) as u8 & 0x03),
            ((frame_len >> 3) & 0xff) as u8,
            (((frame_len & 0x07) as u8) << 5) | 0x1f,
            0xfc,
            0x21,
            0x10,
            0x04,
            0x60,
        ];
        // Split one ADTS frame across two PES packets (5 bytes then 6 bytes + full frame)
        let mut ts = Vec::new();
        for i in 0..3u64 {
            ts.extend_from_slice(&make_ts_pes_packet(
                0x100,
                i as u8,
                0xe0,
                90_000 + i * 3600,
                &video_es,
            ));
        }
        // Audio starts 45,000 ticks (500 ms) after video
        ts.extend_from_slice(&make_ts_pes_packet(0x101, 0, 0xc0, 135_000, &adts[..5]));
        let mut second_audio = Vec::new();
        second_audio.extend_from_slice(&adts[5..]);
        second_audio.extend_from_slice(&adts);
        ts.extend_from_slice(&make_ts_pes_packet(0x101, 1, 0xc0, 137_090, &second_audio));

        let mp4 = remux_ts_to_mp4(&ts).unwrap();
        assert!(mp4.windows(4).any(|w| w == b"edts"));
        assert!(mp4.windows(4).any(|w| w == b"elst"));
    }

    #[test]
    fn remux_switches_to_avc3_on_midstream_sps_change() {
        let sps1: &[u8] = &[0x67, 0x42, 0xc0, 0x15, 0xd9, 0x01, 0x41, 0xfb, 0x01, 0x10];
        let sps2: &[u8] = &[0x67, 0x42, 0xc0, 0x1e, 0xd9, 0x00, 0xa0, 0x2f, 0xf9, 0x61];
        let pps: &[u8] = &[0x68, 0xce, 0x3c, 0x80];
        let idr: &[u8] = &[0x65, 0x88, 0x84, 0x00, 0x10];

        let build_au = |s: &[u8]| {
            let mut v = Vec::new();
            for nal in [s, pps, idr] {
                v.extend_from_slice(&[0, 0, 0, 1]);
                v.extend_from_slice(nal);
            }
            v
        };
        let mut ts = Vec::new();
        ts.extend_from_slice(&make_ts_pes_packet(0x100, 0, 0xe0, 90_000, &build_au(sps1)));
        ts.extend_from_slice(&make_ts_pes_packet(0x100, 1, 0xe0, 93_600, &build_au(sps2)));

        let mp4 = remux_ts_to_mp4(&ts).unwrap();
        assert!(mp4.windows(4).any(|w| w == b"avc3"));
        // Verify new SPS bytes remain in-band inside mdat.
        assert!(mp4.windows(sps2.len()).any(|w| w == sps2));
    }

    #[test]
    fn remux_reports_unsupported_codec_for_hevc_pmt() {
        let mut pat = [0xffu8; 188];
        pat[0] = TS_SYNC;
        pat[1] = 0x40;
        pat[2] = 0x00;
        pat[3] = 0x10;
        pat[4] = 0x00;
        let pat_sec: &[u8] = &[
            0x00, 0xb0, 0x0d, 0x00, 0x01, 0xc1, 0x00, 0x00, 0x00, 0x01, 0xf0, 0x00, 0, 0, 0, 0,
        ];
        pat[5..5 + pat_sec.len()].copy_from_slice(pat_sec);

        let mut pmt = [0xffu8; 188];
        pmt[0] = TS_SYNC;
        pmt[1] = 0x50;
        pmt[2] = 0x00;
        pmt[3] = 0x10;
        pmt[4] = 0x00;
        let pmt_sec: &[u8] = &[
            0x02, 0xb0, 0x12, 0x00, 0x01, 0xc1, 0x00, 0x00, 0xe1, 0x00, 0xf0, 0x00,
            0x24, 0xe1, 0x00, 0xf0, 0x00, // stream_type 0x24 = HEVC on PID 0x100
            0, 0, 0, 0,
        ];
        pmt[5..5 + pmt_sec.len()].copy_from_slice(pmt_sec);

        let mut ts = Vec::new();
        ts.extend_from_slice(&pat);
        ts.extend_from_slice(&pmt);
        ts.extend_from_slice(&make_ts_pes_packet(0x100, 0, 0xe0, 90_000, &[0, 0, 0, 1, 0x40, 0x01]));
        assert_eq!(
            remux_ts_to_mp4(&ts),
            Err(RemuxError::UnsupportedCodec("HEVC / H.265"))
        );
    }

    #[test]
    fn autopsy_proof_verifies_payloads_bit_identical_after_tsfix() {
        let es = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0xaa, 0xbb, 0xcc];
        let mut raw = Vec::new();
        for i in 0..6u64 {
            let pts = 90_000 + i * 3600 + if i >= 3 { 540_000 } else { 0 };
            raw.extend_from_slice(&make_ts_pes_packet(0x100, i as u8, 0xe0, pts, &es));
        }
        let mut fixed = raw.clone();
        fix_timestamps(&mut fixed).unwrap();
        let proof = autopsy_repair_proof(&raw, &fixed);
        assert!(proof.all_payloads_identical);
        assert!(proof.only_timestamps_modified);
        assert_eq!(proof.video_frames_total, 6);
        assert_eq!(proof.video_frames_identical, 6);
        assert_eq!(proof.video_digest_before, proof.video_digest_after);
        assert!(proof.bytes_changed > 0);
        assert_eq!(proof.packets_modified, 3);

        // Tampering a non-timestamp header byte (continuity counter) must flip only_timestamps_modified to false!
        let mut tampered = fixed.clone();
        tampered[3] ^= 0x01;
        let bad = autopsy_repair_proof(&raw, &tampered);
        assert!(!bad.only_timestamps_modified);
    }
}
