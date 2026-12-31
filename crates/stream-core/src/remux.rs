//! Pure-Rust MPEG-TS → fast-start ISO BMFF MP4 remuxer (H.264 + AAC, zero FFmpeg).
//!
//! Demuxes 188-byte MPEG-TS packets into reassembled H.264 Annex B video
//! access units and AAC ADTS frames, parses H.264 SPS dimensions and AAC
//! AudioSpecificConfig, and writes a spec-compliant `ftyp` + `moov` + `mdat`
//! MP4 container playable directly in browsers, FFmpeg, and VLC.

use std::collections::{HashMap, HashSet};

use crate::pes;
use crate::ts::{pid, wrap33, PTS_DTS_MOD, TS_PACKET_SIZE, TS_SYNC};
use crate::tsfix::{fix_timestamps, TsFixStats};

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
    InvalidStream(&'static str),
}

impl core::fmt::Display for RemuxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RemuxError::NoMediaTracks => write!(f, "no H.264 or AAC tracks found in MPEG-TS"),
            RemuxError::MissingVideoConfig => write!(f, "H.264 stream missing SPS/PPS NAL units"),
            RemuxError::MissingAudioConfig => write!(f, "AAC stream missing ADTS header"),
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

fn parse_pmt_types(pkt: &[u8], off: usize, pid_types: &mut HashMap<u16, u8>) {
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

fn parse_adts_frames(data: &[u8]) -> Vec<(AudioConfig, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 7 <= data.len() {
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
        if sf_idx >= AAC_SAMPLE_RATES.len() || frame_len < hdr_len || i + frame_len > data.len() {
            break;
        }
        let aot = profile + 1; // 2 = AAC-LC
        let asc0 = (aot << 3) | ((sf_idx as u8) >> 1);
        let asc1 = (((sf_idx as u8) & 1) << 7) | (channel_cfg << 3);
        let cfg = AudioConfig {
            sample_rate: AAC_SAMPLE_RATES[sf_idx],
            channel_count: u16::from(if channel_cfg == 7 { 8 } else { channel_cfg.max(1) }),
            asc: [asc0, asc1],
        };
        out.push((cfg, data[i + hdr_len..i + frame_len].to_vec()));
        i += frame_len;
    }
    out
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

fn build_video_stsd(width: u16, height: u16, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let avcc = build_avcc(sps, pps);
    let mut avc1_p = Vec::new();
    avc1_p.extend_from_slice(&[0u8; 6]); // reserved
    avc1_p.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    avc1_p.extend_from_slice(&[0u8; 16]); // pre_defined + reserved
    avc1_p.extend_from_slice(&width.to_be_bytes());
    avc1_p.extend_from_slice(&height.to_be_bytes());
    avc1_p.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72 dpi
    avc1_p.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72 dpi
    avc1_p.extend_from_slice(&0u32.to_be_bytes()); // reserved
    avc1_p.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    avc1_p.extend_from_slice(&[0u8; 32]); // compressorname
    avc1_p.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
    avc1_p.extend_from_slice(&0xffffu16.to_be_bytes()); // pre_defined = -1
    avc1_p.extend_from_slice(&avcc);
    let avc1 = box_wrap(b"avc1", &avc1_p);

    let mut stsd_p = Vec::new();
    stsd_p.extend_from_slice(&1u32.to_be_bytes());
    stsd_p.extend_from_slice(&avc1);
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
    mp4a_p.extend_from_slice(&(cfg.sample_rate << 16).to_be_bytes()); // 16.16 fixed point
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
    samples: &[VideoSample],
    offsets: &[u32],
) -> (Vec<u8>, u32) {
    let durations: Vec<u32> = samples.iter().map(|s| s.duration).collect();
    let total_ticks: u64 = durations.iter().map(|&d| u64::from(d)).sum();
    let dur_ms = ((total_ticks * u64::from(MVHD_TIMESCALE)) / u64::from(VIDEO_TIMESCALE)) as u32;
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
    stbl_p.extend_from_slice(&build_video_stsd(width, height, sps, pps));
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
    trak_p.extend_from_slice(&build_tkhd(track_id, dur_ms, false, width, height));
    trak_p.extend_from_slice(&mdia);
    (box_wrap(b"trak", &trak_p), dur_ms)
}

fn build_audio_trak(
    track_id: u32,
    cfg: &AudioConfig,
    samples: &[AudioSample],
    offsets: &[u32],
) -> (Vec<u8>, u32) {
    let durations: Vec<u32> = samples.iter().map(|s| s.duration).collect();
    let total_ticks: u64 = durations.iter().map(|&d| u64::from(d)).sum();
    let dur_ms = ((total_ticks * u64::from(MVHD_TIMESCALE)) / u64::from(cfg.sample_rate)) as u32;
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
    trak_p.extend_from_slice(&build_tkhd(track_id, dur_ms, true, 0, 0));
    trak_p.extend_from_slice(&mdia);
    (box_wrap(b"trak", &trak_p), dur_ms)
}

/// Remux an MPEG-TS byte buffer (H.264 + AAC) directly into a fast-start MP4
/// without invoking FFmpeg.
pub fn remux_ts_to_mp4(ts: &[u8]) -> Result<Vec<u8>, RemuxError> {
    let mut pmt_pids: HashSet<u16> = HashSet::new();
    let mut pid_types: HashMap<u16, u8> = HashMap::new();
    let mut active_pes: HashMap<u16, RawPes> = HashMap::new();
    let mut finished_pes: HashMap<u16, Vec<RawPes>> = HashMap::new();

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

    // Select primary H.264 video PID and AAC audio PID.
    let video_pid = pid_types
        .iter()
        .find(|(_, &t)| t == 0x1b)
        .map(|(&p, _)| p)
        .or_else(|| {
            finished_pes
                .iter()
                .find(|(_, list)| list.first().is_some_and(|x| (0xe0..=0xef).contains(&x.stream_id)))
                .map(|(&p, _)| p)
        });

    let audio_pid = pid_types
        .iter()
        .find(|(_, &t)| t == 0x0f)
        .map(|(&p, _)| p)
        .or_else(|| {
            finished_pes
                .iter()
                .find(|(_, list)| list.first().is_some_and(|x| (0xc0..=0xdf).contains(&x.stream_id)))
                .map(|(&p, _)| p)
        });

    // Extract H.264 video samples.
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut video_samples: Vec<VideoSample> = Vec::new();
    if let Some(vpid) = video_pid {
        if let Some(list) = finished_pes.get(&vpid) {
            let mut raw_dts: Vec<u64> = Vec::new();
            let mut raw_pts: Vec<u64> = Vec::new();
            let mut raw_payloads: Vec<(Vec<u8>, bool)> = Vec::new();

            for p in list {
                let Some(pts) = p.pts else { continue };
                let dts = p.dts.unwrap_or(pts);
                let mut avcc = Vec::new();
                let mut is_sync = false;
                for nal in split_annexb_nals(&p.es) {
                    let nal_type = nal[0] & 0x1f;
                    match nal_type {
                        7 => {
                            if sps.is_none() {
                                sps = Some(nal.to_vec());
                            }
                        }
                        8 => {
                            if pps.is_none() {
                                pps = Some(nal.to_vec());
                            }
                        }
                        9 => {} // skip AUD
                        _ => {
                            if nal_type == 5 {
                                is_sync = true;
                            }
                            avcc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                            avcc.extend_from_slice(nal);
                        }
                    }
                }
                if !avcc.is_empty() {
                    raw_dts.push(dts);
                    raw_pts.push(pts);
                    raw_payloads.push((avcc, is_sync));
                }
            }

            if !raw_payloads.is_empty() {
                let mono_dts = unwrap_monotonic(&raw_dts);
                let mut durations: Vec<u32> = Vec::with_capacity(raw_payloads.len());
                for i in 0..raw_payloads.len() {
                    let d = if i + 1 < raw_payloads.len() {
                        (mono_dts[i + 1] - mono_dts[i]).max(1) as u32
                    } else if let Some(&prev_d) = durations.last() {
                        prev_d
                    } else {
                        3600
                    };
                    durations.push(d);
                }
                for (i, (avcc, is_sync)) in raw_payloads.into_iter().enumerate() {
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

    // Extract AAC ADTS audio samples.
    let mut audio_cfg: Option<AudioConfig> = None;
    let mut audio_samples: Vec<AudioSample> = Vec::new();
    if let Some(apid) = audio_pid {
        if let Some(list) = finished_pes.get(&apid) {
            let mut raw_pes_pts: Vec<u64> = Vec::new();
            let mut per_pes_frames: Vec<Vec<(AudioConfig, Vec<u8>)>> = Vec::new();
            for p in list {
                let Some(pts) = p.pts else { continue };
                let frames = parse_adts_frames(&p.es);
                if !frames.is_empty() {
                    if audio_cfg.is_none() {
                        audio_cfg = Some(frames[0].0.clone());
                    }
                    raw_pes_pts.push(pts);
                    per_pes_frames.push(frames);
                }
            }
            if let Some(ref cfg) = audio_cfg {
                let mono_pts = unwrap_monotonic(&raw_pes_pts);
                let frame_90k = (1024f64 * 90_000f64) / f64::from(cfg.sample_rate);
                for (p_idx, frames) in per_pes_frames.into_iter().enumerate() {
                    let base_pts = mono_pts[p_idx];
                    for (f_idx, (_c, raw_aac)) in frames.into_iter().enumerate() {
                        audio_samples.push(AudioSample {
                            data: raw_aac,
                            pts_90k: base_pts + ((f_idx as f64) * frame_90k).round() as i64,
                            duration: 1024,
                        });
                    }
                }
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
        return Err(RemuxError::NoMediaTracks);
    }
    if !video_samples.is_empty() && (sps.is_none() || pps.is_none()) {
        return Err(RemuxError::MissingVideoConfig);
    }
    if !audio_samples.is_empty() && audio_cfg.is_none() {
        return Err(RemuxError::MissingAudioConfig);
    }

    let (width, height) = if let Some(ref sps_bytes) = sps {
        parse_sps_dimensions(sps_bytes).unwrap_or((320, 240))
    } else {
        (0, 0)
    };

    // Interleave sample bytes into `mdat` sorted by decode timestamp (90 kHz).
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
        order.push((s.pts_90k, TrackKind::Audio(i)));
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
}
