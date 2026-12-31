//! Timestamp jump repair for MPEG-TS (byte-identical to the Python reference).
//!
//! Per PID, `typical` is the median of the last few positive normal steps.
//! A step on PID X is a jump only if `signed_step > typical[X] + 45000` or
//! `signed_step < -45000` (with cold-start / other-PID fallback). Then
//! `(step - typical)` is added to the shared offset. A longer forward step is
//! not a jump when the other tracks advanced equally; a new track, or one back
//! after an absence, is checked against the output clock. Only video
//! (0xE0-0xEF) and audio (0xC0-0xDF) PES drive jump detection; every
//! timestamped PES and every PCR still gets the offset. PES is rewritten
//! before PCR in the same packet; PTS/DTS prefix nibbles are preserved.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::pcr;
use crate::pes::{self, PtsDts};
use crate::ts::{
    payload, payload_unit_start, pid, wrap33, TsError, PTS_DTS_MOD, TS_PACKET_SIZE, TS_SYNC,
};

/// Jump threshold: 0.5 seconds at 90 kHz.
pub const JUMP_THRESHOLD: u64 = 45_000;
/// Recent positive steps kept per PID; typical = median of this window.
pub const RECENT_STEPS: usize = 8;
/// A track is away once the other tracks have played this much without it (e.g.
/// the programme's PIDs during an ad break). Tracks that left together return
/// together: for this long after the first one, the rest follow its offset.
const AWAY_TICKS: i64 = 5 * 90_000;
/// The first track back keeps its own clock if it lands this close.
const RETURN_TOLERANCE: i64 = 90_000;
/// A brand-new track may start this far from the output clock before it counts
/// as a splice: segments muxed video-first start audio a whole segment behind.
const NEW_TRACK_TOLERANCE: i64 = 15 * 90_000;
/// MPEG-TS null packet PID (ignored for continuity tracking).
pub const TS_NULL_PID: u16 = 0x1fff;
/// Only these PES stream IDs (plus PMT-declared AC-3/E-AC-3 on 0xBD) drive jump
/// detection (ISO 13818-1 Table 2-22). Other timestamped PES (e.g. subtitles on
/// 0xBD, metadata on 0xFD) still receive the offset.
pub const VIDEO_STREAM_IDS: core::ops::RangeInclusive<u8> = 0xe0..=0xef;
pub const AUDIO_STREAM_IDS: core::ops::RangeInclusive<u8> = 0xc0..=0xdf;
const PRIVATE_STREAM_1: u8 = 0xbd;

const PMT_STREAM_TYPE_PRIVATE_DATA: u8 = 0x06;
const PMT_STREAM_TYPE_AC3: u8 = 0x81;
const PMT_STREAM_TYPE_EAC3: u8 = 0x87;
const DESC_REGISTRATION: u8 = 0x05;
const DESC_DVB_AC3: u8 = 0x6a;
const DESC_DVB_EAC3: u8 = 0x7a;

/// True for MPEG video (0xE0-0xEF), MPEG audio (0xC0-0xDF), or PMT-declared AC-3/E-AC-3 on 0xBD.
fn detects_jumps(stream_id: u8, packet_pid: u16, audio_private_pids: &HashSet<u16>) -> bool {
    VIDEO_STREAM_IDS.contains(&stream_id)
        || AUDIO_STREAM_IDS.contains(&stream_id)
        || (stream_id == PRIVATE_STREAM_1 && audio_private_pids.contains(&packet_pid))
}

fn descriptors_indicate_ac3(buf: &[u8], start: usize, end: usize) -> bool {
    let mut pos = start;
    while pos + 2 <= end {
        let tag = buf[pos];
        let dlen = buf[pos + 1] as usize;
        if pos + 2 + dlen > end {
            break;
        }
        if tag == DESC_DVB_AC3 || tag == DESC_DVB_EAC3 {
            return true;
        }
        if tag == DESC_REGISTRATION && dlen >= 4 {
            let reg = &buf[pos + 2..pos + 6];
            if reg == b"AC-3" || reg == b"EAC3" {
                return true;
            }
        }
        pos += 2 + dlen;
    }
    false
}

/// Collect PMT PIDs; return how many programs this PAT section lists.
fn parse_pat_section(buf: &[u8], payload_off: usize, limit: usize, pmt_pids: &mut HashSet<u16>) -> usize {
    if payload_off >= limit {
        return 0;
    }
    let pointer = buf[payload_off] as usize;
    let sec = payload_off + 1 + pointer;
    if sec + 3 > limit {
        return 0;
    }
    if buf[sec] != 0x00 || (buf[sec + 1] & 0x80) == 0 {
        return 0;
    }
    let sec_len = (((buf[sec + 1] & 0x0f) as usize) << 8) | (buf[sec + 2] as usize);
    let sec_end = sec + 3 + sec_len;
    if sec_len < 9 || sec_end > limit {
        return 0;
    }
    let body_end = sec_end - 4;
    let mut pos = sec + 8;
    let mut programs = 0;
    while pos + 4 <= body_end {
        let program_num = (u16::from(buf[pos]) << 8) | u16::from(buf[pos + 1]);
        let prog_pid = ((u16::from(buf[pos + 2] & 0x1f)) << 8) | u16::from(buf[pos + 3]);
        if program_num != 0 {
            pmt_pids.insert(prog_pid);
            programs += 1;
        }
        pos += 4;
    }
    programs
}

fn parse_pmt_section(
    buf: &[u8],
    payload_off: usize,
    limit: usize,
    audio_private_pids: &mut HashSet<u16>,
) {
    if payload_off >= limit {
        return;
    }
    let pointer = buf[payload_off] as usize;
    let sec = payload_off + 1 + pointer;
    if sec + 3 > limit {
        return;
    }
    if buf[sec] != 0x02 || (buf[sec + 1] & 0x80) == 0 {
        return;
    }
    let sec_len = (((buf[sec + 1] & 0x0f) as usize) << 8) | (buf[sec + 2] as usize);
    let sec_end = sec + 3 + sec_len;
    if sec_len < 13 || sec_end > limit {
        return;
    }
    let body_end = sec_end - 4;
    if sec + 12 > body_end {
        return;
    }
    let prog_info_len = (((buf[sec + 10] & 0x0f) as usize) << 8) | (buf[sec + 11] as usize);
    let mut pos = sec + 12 + prog_info_len;
    while pos + 5 <= body_end {
        let stream_type = buf[pos];
        let elem_pid = ((u16::from(buf[pos + 1] & 0x1f)) << 8) | u16::from(buf[pos + 2]);
        let es_info_len = (((buf[pos + 3] & 0x0f) as usize) << 8) | (buf[pos + 4] as usize);
        let desc_start = pos + 5;
        let desc_end = desc_start + es_info_len;
        if desc_end > body_end {
            break;
        }
        let is_ac3 = stream_type == PMT_STREAM_TYPE_AC3
            || stream_type == PMT_STREAM_TYPE_EAC3
            || (stream_type == PMT_STREAM_TYPE_PRIVATE_DATA
                && descriptors_indicate_ac3(buf, desc_start, desc_end));
        if is_ac3 {
            audio_private_pids.insert(elem_pid);
        } else {
            audio_private_pids.remove(&elem_pid);
        }
        pos = desc_end;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TsFixStats {
    pub packets: usize,
    pub pes_timestamps: usize,
    pub jumps: usize,
    pub final_offset: u64,
    pub pcrs_adjusted: usize,
    pub continuity_errors: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsFixError {
    Ts(TsError),
}

impl core::fmt::Display for TsFixError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TsFixError::Ts(e) => write!(f, "{e}"),
        }
    }
}

impl From<TsError> for TsFixError {
    fn from(value: TsError) -> Self {
        TsFixError::Ts(value)
    }
}

fn median(values: &[i64]) -> i64 {
    let mut ordered = values.to_vec();
    ordered.sort_unstable();
    ordered[ordered.len() / 2]
}

fn deque_median(samples: &VecDeque<i64>) -> i64 {
    let tmp: Vec<i64> = samples.iter().copied().collect();
    median(&tmp)
}

/// Signed step on the 33-bit timeline in (-2^32, 2^32].
pub(crate) fn signed_delta(prev: u64, curr: u64) -> i64 {
    let raw = wrap33(curr.wrapping_sub(prev));
    if raw > (PTS_DTS_MOD >> 1) {
        (raw as i64) - (PTS_DTS_MOD as i64)
    } else {
        raw as i64
    }
}

/// Decides whether a track's next timestamp is believable.
///
/// Holds, per PID, the last output timestamp, the recent normal steps, and
/// where the other tracks' output clock stood when that PID was last seen.
/// Shared by the repairer and the auditor so both judge by one rule.
#[derive(Debug, Clone, Default)]
pub(crate) struct Timeline {
    recent: HashMap<u16, VecDeque<i64>>,
    last: HashMap<u16, u64>,
    clock_at: HashMap<u16, u64>,
    returned_at: Option<u64>,
    /// Independent programs in one TS have unrelated clocks.
    pub(crate) multi_program: bool,
}

impl Timeline {
    fn reset(&mut self) {
        self.recent.clear();
        self.last.clear();
        self.clock_at.clear();
        self.returned_at = None;
    }

    pub(crate) fn last(&self, pid: u16) -> Option<u64> {
        self.last.get(&pid).copied()
    }

    /// Median of pid's own recent steps, if it has any.
    pub(crate) fn own_typical(&self, pid: u16) -> Option<i64> {
        self.recent.get(&pid).filter(|v| !v.is_empty()).map(deque_median)
    }

    fn medians(&self) -> Vec<i64> {
        self.recent
            .values()
            .filter(|v| !v.is_empty())
            .map(deque_median)
            .collect()
    }

    /// Median of pid's recent steps; else median of other PIDs'; else None.
    pub(crate) fn typical(&self, pid: u16) -> Option<i64> {
        self.own_typical(pid).or_else(|| {
            let others = self.medians();
            if others.is_empty() {
                None
            } else {
                Some(median(&others))
            }
        })
    }

    /// Furthest output timestamp of any track except `skip`.
    pub(crate) fn clock(&self, near: u64, skip: Option<u16>) -> Option<u64> {
        self.last
            .iter()
            .filter(|(p, _)| Some(**p) != skip)
            .map(|(_, &ts)| signed_delta(near, ts))
            .max()
            .map(|d| offset_ticks(near, d))
    }

    /// How far the other tracks have played since pid was last seen.
    fn advance(&self, pid: u16) -> i64 {
        let (Some(&prev), Some(&then)) = (self.last.get(&pid), self.clock_at.get(&pid)) else {
            return 0;
        };
        self.clock(prev, Some(pid))
            .map_or(0, |clock| signed_delta(then, clock).max(0))
    }

    fn normal_step(&self, pid: u16, prev: u64, ts: u64) -> bool {
        let thr = JUMP_THRESHOLD as i64;
        let step = signed_delta(prev, ts);
        step >= -thr && self.typical(pid).is_none_or(|typ| step <= typ + thr)
    }

    /// True if pid skipped ahead or back after the others played without it.
    pub(crate) fn is_returning(&self, pid: u16, ts: u64) -> bool {
        self.last.get(&pid).is_some_and(|&prev| {
            self.advance(pid) > AWAY_TICKS && !self.normal_step(pid, prev, ts)
        })
    }

    /// True if another away track came back only just now.
    fn companion_returned(&self, near: u64) -> bool {
        match (self.returned_at, self.clock(near, None)) {
            (Some(at), Some(clock)) => signed_delta(at, clock).abs() <= AWAY_TICKS,
            _ => false,
        }
    }

    /// Where a track cut in at a splice belongs: right after the clock.
    fn resume_point(&self, near: u64, skip: u16) -> u64 {
        let clock = self.clock(near, Some(skip)).unwrap_or(near);
        offset_ticks(clock, self.medians().into_iter().min().unwrap_or(0))
    }

    /// None if ts is believable for pid, else the timestamp it should have.
    ///
    /// A step is normal when it is within JUMP_THRESHOLD of the typical step.
    /// A longer forward step is still not a jump when the other tracks moved by
    /// the same amount: the track sends large blocks (0.7 s audio PES are
    /// common), changed its block size, or was away.
    pub(crate) fn jump_target(&self, pid: u16, ts: u64) -> Option<u64> {
        let thr = JUMP_THRESHOLD as i64;
        let Some(&prev) = self.last.get(&pid) else {
            if self.multi_program {
                return None;
            }
            let clock = self.clock(ts, Some(pid))?;
            if signed_delta(clock, ts).abs() <= NEW_TRACK_TOLERANCE {
                return None;
            }
            return Some(self.resume_point(ts, pid));
        };
        if self.normal_step(pid, prev, ts) {
            return None;
        }

        let step = signed_delta(prev, ts);
        let advance = self.advance(pid);
        if advance > AWAY_TICKS {
            let tolerance = if self.companion_returned(prev) {
                AWAY_TICKS
            } else {
                RETURN_TOLERANCE
            };
            let clock = self.clock(prev, Some(pid)).unwrap_or(prev);
            if signed_delta(clock, ts).abs() <= tolerance {
                return None;
            }
            return Some(self.resume_point(prev, pid));
        }
        let believable = if self.own_typical(pid).is_some() {
            // Tighter: a real splice only just over the threshold must not hide
            // behind the other track's ordinary progress.
            step > 0 && (step - advance).abs() <= thr / 2
        } else {
            0 < step && step <= advance + thr
        };
        if believable {
            return None;
        }
        Some(offset_ticks(prev, self.typical(pid).unwrap_or(0)))
    }

    /// Record pid's output timestamp; `learn` also samples its step.
    pub(crate) fn accept(&mut self, pid: u16, ts: u64, learn: bool, returning: bool) {
        if returning && !self.companion_returned(ts) {
            self.returned_at = Some(ts);
        }
        if learn {
            if let Some(&prev) = self.last.get(&pid) {
                let step = signed_delta(prev, ts);
                if step > 0 {
                    push_recent(&mut self.recent, pid, step);
                }
            }
        }
        let clock = self.clock(ts, Some(pid)).unwrap_or(ts);
        self.clock_at.insert(pid, clock);
        self.last.insert(pid, ts);
    }
}

fn offset_ticks(ts: u64, delta: i64) -> u64 {
    (ts as i64 + delta).rem_euclid(PTS_DTS_MOD as i64) as u64
}

fn push_recent(recent_steps: &mut HashMap<u16, VecDeque<i64>>, pid: u16, step_signed: i64) {
    let bucket = recent_steps
        .entry(pid)
        .or_insert_with(|| VecDeque::with_capacity(RECENT_STEPS));
    if bucket.len() == RECENT_STEPS {
        bucket.pop_front();
    }
    bucket.push_back(step_signed);
}

/// Constant-memory streaming MPEG-TS timestamp repairer.
///
/// Accepts arbitrarily sized chunks via `push()` / `push_into()`, buffers at
/// most 187 trailing bytes across calls, tracks PAT/PMT AC-3 audio PIDs and
/// continuity counters, and yields any trailing non-aligned bytes on `flush()`.
#[derive(Debug, Clone)]
pub struct TsFixer {
    offset: u64,
    applied: HashMap<u16, u64>,
    video_pid: Option<u16>,
    timeline: Timeline,
    pmt_pids: HashSet<u16>,
    audio_private_pids: HashSet<u16>,
    prev_cc: HashMap<u16, u8>,
    carry: [u8; TS_PACKET_SIZE],
    carry_len: usize,
    stats: TsFixStats,
}

impl Default for TsFixer {
    fn default() -> Self {
        Self::new()
    }
}

impl TsFixer {
    pub fn new() -> Self {
        Self {
            offset: 0,
            applied: HashMap::new(),
            video_pid: None,
            timeline: Timeline::default(),
            pmt_pids: HashSet::new(),
            audio_private_pids: HashSet::new(),
            prev_cc: HashMap::new(),
            carry: [0u8; TS_PACKET_SIZE],
            carry_len: 0,
            stats: TsFixStats::default(),
        }
    }

    pub fn stats(&self) -> TsFixStats {
        self.stats.clone()
    }

    /// Carry the current timeline offset(s) and PAT/PMT metadata across an
    /// unfillable gap while resetting per-PID cadence history and carry bytes
    /// so the resumed segment anchors cleanly without treating the gap as a splice.
    pub fn reset_cadence_keeping_offset(&mut self) {
        self.timeline.reset();
        self.prev_cc.clear();
        self.carry_len = 0;
    }

    /// Choose pid's offset for this PES, updating the shared one on a jump.
    fn repair_offset(&mut self, pid: u16, timeline: u64, is_video: bool) -> u64 {
        let tl = &self.timeline;
        let new_track = tl.last(pid).is_none();
        let mut own = self.applied.get(&pid).copied().unwrap_or(self.offset);
        let ts = wrap33(timeline.wrapping_sub(own));
        let returning = tl.is_returning(pid, ts);
        let candidates: Vec<u64> = if returning && tl.companion_returned(ts) {
            vec![self.offset, own]
        } else if new_track {
            let mut pids: Vec<u16> = self.applied.keys().copied().collect();
            pids.sort_unstable();
            core::iter::once(own)
                .chain(pids.iter().map(|p| self.applied[p]))
                .collect()
        } else {
            // Another track may have closed this same splice already.
            vec![own, self.offset]
        };
        let target = tl.jump_target(pid, ts);
        let fitting = candidates.into_iter().find(|c| {
            tl.jump_target(pid, wrap33(timeline.wrapping_sub(*c)))
                .is_none()
        });
        if let Some(candidate) = fitting {
            own = candidate;
            if returning {
                self.offset = own;
            }
        } else if let Some(target) = target {
            own = wrap33(timeline.wrapping_sub(target));
            self.offset = own;
            self.stats.jumps += 1;
        }
        let jumped = target.is_some();
        if is_video {
            let reference = self.video_pid.and_then(|v| self.applied.get(&v)).copied();
            if self.video_pid.is_none()
                || ((new_track || returning || jumped) && reference != Some(own))
            {
                self.video_pid = Some(pid);
            }
        }
        self.applied.insert(pid, own);
        self.timeline.accept(
            pid,
            wrap33(timeline.wrapping_sub(own)),
            !(jumped || returning),
            returning,
        );
        own
    }

    fn track_continuity(&mut self, packet: &[u8; TS_PACKET_SIZE], packet_pid: u16) {
        if packet_pid == TS_NULL_PID {
            return;
        }
        let afc = (packet[3] >> 4) & 0x03;
        let cc = packet[3] & 0x0f;
        let discontinuity = if afc == 2 || afc == 3 {
            let adapt_len = packet[4] as usize;
            adapt_len >= 1 && (packet[5] & 0x80) != 0
        } else {
            false
        };
        if afc != 1 && afc != 3 {
            if discontinuity {
                self.prev_cc.remove(&packet_pid);
            }
            return;
        }
        if let Some(&prev) = self.prev_cc.get(&packet_pid) {
            if !discontinuity && cc != prev && cc != ((prev + 1) & 0x0f) {
                self.stats.continuity_errors += 1;
            }
        }
        self.prev_cc.insert(packet_pid, cc);
    }

    /// Process one 188-byte TS packet in place.
    pub fn process_packet(&mut self, packet: &mut [u8; TS_PACKET_SIZE]) {
        self.stats.packets += 1;
        if packet[0] != TS_SYNC {
            return;
        }

        let packet_pid = pid(packet);
        let pusi = (packet[1] >> 6) & 0x01 != 0;

        self.track_continuity(packet, packet_pid);

        // PES first so a jump updates offset before PCR in the same packet.
        if pusi {
            if let Some(payload_off) = payload_offset_abs(packet, 0) {
                if payload_off < TS_PACKET_SIZE {
                    if packet_pid == 0x0000 {
                        let programs = parse_pat_section(
                            packet,
                            payload_off,
                            TS_PACKET_SIZE,
                            &mut self.pmt_pids,
                        );
                        if programs > 1 {
                            self.timeline.multi_program = true;
                        }
                    } else if self.pmt_pids.contains(&packet_pid) {
                        parse_pmt_section(
                            packet,
                            payload_off,
                            TS_PACKET_SIZE,
                            &mut self.audio_private_pids,
                        );
                    } else if let Some(parsed) =
                        parse_pes_timestamps(packet, payload_off, TS_PACKET_SIZE)
                    {
                        let (pts, dts, pts_off, dts_off, timeline) = parsed;
                        self.stats.pes_timestamps += 1;

                        let stream_id = packet[payload_off + 3];
                        let mut own = self
                            .video_pid
                            .and_then(|v| self.applied.get(&v))
                            .copied()
                            .unwrap_or(self.offset);
                        if detects_jumps(stream_id, packet_pid, &self.audio_private_pids) {
                            own = self.repair_offset(
                                packet_pid,
                                timeline,
                                VIDEO_STREAM_IDS.contains(&stream_id),
                            );
                        }

                        if let (Some(pts_v), Some(off)) = (pts, pts_off) {
                            let prefix = (packet[off] >> 4) & 0x0f;
                            pes::encode_timestamp(
                                prefix,
                                wrap33(pts_v.wrapping_sub(own)),
                                &mut packet[off..off + 5],
                            );
                        }
                        if let (Some(dts_v), Some(off)) = (dts, dts_off) {
                            let prefix = (packet[off] >> 4) & 0x0f;
                            pes::encode_timestamp(
                                prefix,
                                wrap33(dts_v.wrapping_sub(own)),
                                &mut packet[off..off + 5],
                            );
                        }
                    }
                }
            }
        }

        if let Some(pcr_off) = pcr_offset_abs(packet, 0) {
            if pcr_off + 6 <= TS_PACKET_SIZE {
                let pcr_base = read_pcr_base_at(packet, pcr_off);
                let pcr_apply = self
                    .applied
                    .get(&packet_pid)
                    .or_else(|| self.video_pid.and_then(|v| self.applied.get(&v)))
                    .copied()
                    .unwrap_or(self.offset);
                write_pcr_base_at(
                    packet,
                    pcr_off,
                    wrap33(pcr_base.wrapping_sub(pcr_apply)),
                );
                self.stats.pcrs_adjusted += 1;
            }
        }

        self.stats.final_offset = self.offset;
    }

    /// Feed an arbitrary byte chunk and append repaired complete packets to `out`.
    pub fn push_into(&mut self, mut chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        if self.carry_len > 0 {
            let need = TS_PACKET_SIZE - self.carry_len;
            if chunk.len() < need {
                self.carry[self.carry_len..self.carry_len + chunk.len()].copy_from_slice(chunk);
                self.carry_len += chunk.len();
                return;
            }
            self.carry[self.carry_len..TS_PACKET_SIZE].copy_from_slice(&chunk[..need]);
            let mut pkt = self.carry;
            self.carry_len = 0;
            self.process_packet(&mut pkt);
            out.extend_from_slice(&pkt);
            chunk = &chunk[need..];
        }

        let complete = chunk.len() - (chunk.len() % TS_PACKET_SIZE);
        let mut off = 0usize;
        while off < complete {
            let mut pkt = [0u8; TS_PACKET_SIZE];
            pkt.copy_from_slice(&chunk[off..off + TS_PACKET_SIZE]);
            self.process_packet(&mut pkt);
            out.extend_from_slice(&pkt);
            off += TS_PACKET_SIZE;
        }

        let rem = chunk.len() - complete;
        if rem > 0 {
            self.carry[..rem].copy_from_slice(&chunk[complete..]);
            self.carry_len = rem;
        }
    }

    /// Feed an arbitrary byte chunk and return repaired complete packets.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let cap = ((self.carry_len + chunk.len()) / TS_PACKET_SIZE) * TS_PACKET_SIZE;
        let mut out = Vec::with_capacity(cap);
        self.push_into(chunk, &mut out);
        out
    }

    /// Return any buffered trailing (<188 B) bytes untouched and clear carry.
    pub fn flush(&mut self) -> Vec<u8> {
        if self.carry_len == 0 {
            return Vec::new();
        }
        let out = self.carry[..self.carry_len].to_vec();
        self.carry_len = 0;
        out
    }
}

/// Repair timestamp jumps in-place. Trailing non-aligned bytes are left untouched.
pub fn fix_timestamps(data: &mut [u8]) -> Result<TsFixStats, TsFixError> {
    if data.len() < TS_PACKET_SIZE {
        return Ok(TsFixStats::default());
    }

    let mut fixer = TsFixer::new();
    for chunk in data.chunks_exact_mut(TS_PACKET_SIZE) {
        let pkt: &mut [u8; TS_PACKET_SIZE] = chunk.try_into().unwrap();
        fixer.process_packet(pkt);
    }
    Ok(fixer.stats())
}

fn payload_offset_abs(buf: &[u8], base: usize) -> Option<usize> {
    let afc = (buf[base + 3] >> 4) & 0x03;
    if afc == 0 || afc == 2 {
        return None;
    }
    if afc == 1 {
        return Some(base + 4);
    }
    let adapt_len = buf[base + 4] as usize;
    Some(base + 5 + adapt_len)
}

fn pcr_offset_abs(buf: &[u8], base: usize) -> Option<usize> {
    let afc = (buf[base + 3] >> 4) & 0x03;
    if afc != 2 && afc != 3 {
        return None;
    }
    let adapt_len = buf[base + 4] as usize;
    if adapt_len < 7 {
        return None;
    }
    let flags = buf[base + 5];
    if flags & 0x10 == 0 {
        return None;
    }
    Some(base + 6)
}

fn read_pcr_base_at(buf: &[u8], off: usize) -> u64 {
    (u64::from(buf[off]) << 25)
        | (u64::from(buf[off + 1]) << 17)
        | (u64::from(buf[off + 2]) << 9)
        | (u64::from(buf[off + 3]) << 1)
        | (u64::from(buf[off + 4]) >> 7)
}

fn write_pcr_base_at(buf: &mut [u8], off: usize, pcr_base: u64) {
    let pcr_base = wrap33(pcr_base);
    let reserved = (buf[off + 4] >> 1) & 0x3f;
    let ext_hi = buf[off + 4] & 0x01;
    buf[off] = ((pcr_base >> 25) & 0xff) as u8;
    buf[off + 1] = ((pcr_base >> 17) & 0xff) as u8;
    buf[off + 2] = ((pcr_base >> 9) & 0xff) as u8;
    buf[off + 3] = ((pcr_base >> 1) & 0xff) as u8;
    buf[off + 4] = (((pcr_base & 1) as u8) << 7) | (reserved << 1) | ext_hi;
}

fn parse_pes_timestamps(
    buf: &[u8],
    pes_off: usize,
    limit: usize,
) -> Option<(Option<u64>, Option<u64>, Option<usize>, Option<usize>, u64)> {
    if pes_off + 9 > limit {
        return None;
    }
    if buf[pes_off] != 0x00 || buf[pes_off + 1] != 0x00 || buf[pes_off + 2] != 0x01 {
        return None;
    }
    let stream_id = buf[pes_off + 3];
    if !pes::has_optional_pes_header(stream_id) {
        return None;
    }
    let flags = buf[pes_off + 7];
    let pts_dts_flags = (flags >> 6) & 0x03;
    let hdr_len = buf[pes_off + 8] as usize;
    let data_start = pes_off + 9;
    if data_start + hdr_len > limit {
        return None;
    }

    let (pts, dts, pts_off, dts_off) = match pts_dts_flags {
        0x02 => {
            if hdr_len < 5 {
                return None;
            }
            let pts = pes::decode_timestamp(&buf[data_start..data_start + 5])?;
            (Some(pts), None, Some(data_start), None)
        }
        0x03 => {
            if hdr_len < 10 {
                return None;
            }
            let pts = pes::decode_timestamp(&buf[data_start..data_start + 5])?;
            let dts = pes::decode_timestamp(&buf[data_start + 5..data_start + 10])?;
            (Some(pts), Some(dts), Some(data_start), Some(data_start + 5))
        }
        _ => return None,
    };

    let timeline = dts.or(pts)?;
    Some((pts, dts, pts_off, dts_off, timeline))
}

/// Collect timeline entries for inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub packet_index: usize,
    pub pid: u16,
    pub pts_dts: Option<PtsDts>,
    pub pcr: Option<pcr::Pcr>,
    pub byte_offset: usize,
}

pub fn inspect_timeline(data: &[u8]) -> Result<Vec<TimelineEvent>, TsFixError> {
    let mut out = Vec::new();
    let n = data.len() / TS_PACKET_SIZE;
    for i in 0..n {
        let start = i * TS_PACKET_SIZE;
        let packet = &data[start..start + TS_PACKET_SIZE];
        if packet[0] != TS_SYNC {
            continue;
        }
        let pcr_val = pcr::read_pcr(packet);
        let mut pts_dts = None;
        if payload_unit_start(packet) {
            if let Ok(pl) = payload(packet) {
                pts_dts = pes::read_pts_dts(pl).filter(|p| p.pts.is_some() || p.dts.is_some());
            }
        }
        if pcr_val.is_some() || pts_dts.as_ref().is_some_and(|p| p.pts.is_some() || p.dts.is_some())
        {
            out.push(TimelineEvent {
                packet_index: i,
                pid: pid(packet),
                pts_dts,
                pcr: pcr_val,
                byte_offset: start,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pes::{encode_timestamp, read_pts_dts};
    use crate::ts::TS_SYNC;

    fn pes_packet(pid: u16, stream_id: u8, pts: u64, dts: Option<u64>) -> [u8; 188] {
        let mut pkt = [0xffu8; 188];
        pkt[0] = TS_SYNC;
        pkt[1] = 0x40 | (((pid >> 8) as u8) & 0x1f);
        pkt[2] = (pid & 0xff) as u8;
        pkt[3] = 0x10;
        let pl = &mut pkt[4..];
        pl[0] = 0x00;
        pl[1] = 0x00;
        pl[2] = 0x01;
        pl[3] = stream_id;
        pl[4] = 0x00;
        pl[5] = 0x00;
        pl[6] = 0x80;
        if let Some(d) = dts {
            pl[7] = 0xc0;
            pl[8] = 10;
            encode_timestamp(0b0011, pts, &mut pl[9..14]);
            encode_timestamp(0b0001, d, &mut pl[14..19]);
        } else {
            pl[7] = 0x80;
            pl[8] = 5;
            encode_timestamp(0b0010, pts, &mut pl[9..14]);
        }
        pkt
    }

    fn pcr_packet(pid: u16, base: u64) -> [u8; 188] {
        let mut pkt = [0xffu8; 188];
        pkt[0] = TS_SYNC;
        pkt[1] = ((pid >> 8) as u8) & 0x1f;
        pkt[2] = (pid & 0xff) as u8;
        pkt[3] = 0x20;
        pkt[4] = 183;
        pkt[5] = 0x10;
        pcr::write_pcr(
            &mut pkt,
            pcr::Pcr {
                base,
                extension: 0,
            },
        );
        pkt
    }

    #[test]
    fn removes_forward_jump() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&pes_packet(0x100, 0xe0, 0, Some(0)));
        buf.extend_from_slice(&pes_packet(0x100, 0xe0, 3000, Some(3000)));
        buf.extend_from_slice(&pes_packet(0x100, 0xe0, 67_000, Some(67_000)));
        buf.extend_from_slice(&pcr_packet(0x100, 67_000));

        let stats = fix_timestamps(&mut buf).unwrap();
        assert_eq!(stats.jumps, 1);
        assert_eq!(stats.pes_timestamps, 3);
        // typ=3000, unsigned step=64000 → offset=61000
        assert_eq!(stats.final_offset, 61_000);

        let p2 = read_pts_dts(&buf[376 + 4..564]).unwrap();
        assert_eq!(p2.dts, Some(6000));
        let pcr_val = pcr::read_pcr(&buf[564..752]).unwrap();
        assert_eq!(pcr_val.base, wrap33(67_000 - 61_000));
    }

    #[test]
    fn audio_half_second_cadence_is_not_a_jump() {
        // AAC-like PES every 0.5 s (45000 ticks). Old absolute >45000 test would
        // fire; cadence-relative test must not.
        let audio_pid = 0x101;
        let step = 45_000u64;
        let mut buf = Vec::new();
        for i in 0..10u64 {
            buf.extend_from_slice(&pes_packet(audio_pid, 0xc0, i * step, None));
        }
        // Real splice after established cadence.
        buf.extend_from_slice(&pes_packet(
            audio_pid,
            0xc0,
            9 * step + 64 * 90_000,
            None,
        ));

        let stats = fix_timestamps(&mut buf).unwrap();
        assert_eq!(stats.jumps, 1);
        // After 9 normal steps of 45000, typ≈45000; unsigned jump step =
        // 64*90000, offset = 5760000 - 45000 = 5715000
        assert_eq!(stats.final_offset, 64 * 90_000 - 45_000);

        // All pre-jump timestamps unchanged (offset applied only after jump).
        for i in 0..10u64 {
            let off = (i as usize) * 188 + 4;
            let got = read_pts_dts(&buf[off..off + 184]).unwrap();
            assert_eq!(got.pts, Some(i * step));
        }
        let last = read_pts_dts(&buf[10 * 188 + 4..11 * 188]).unwrap();
        assert_eq!(last.pts, Some(10 * step));
    }

    #[test]
    fn cold_start_forward_step_establishes_typical() {
        let mut tl = Timeline::default();
        let start = 1_000_000u64;
        let is_jump = |tl: &Timeline, step: i64| {
            tl.jump_target(0x100, offset_ticks(start, step)).is_some()
        };
        tl.accept(0x100, start, true, false);
        // No samples anywhere: forward 45000 is not a jump.
        assert!(!is_jump(&tl, 45_000));
        assert!(is_jump(&tl, -50_000));
        push_recent(&mut tl.recent, 0x100, 45_000);
        // With typical 45000, need > 90000 to jump forward.
        assert!(!is_jump(&tl, 45_000));
        assert!(!is_jump(&tl, 90_000));
        assert!(is_jump(&tl, 90_001));
    }

    #[test]
    fn preserves_pts_prefix_nibble() {
        let mut pkt = pes_packet(0x100, 0xe0, 90_000, None);
        pkt[4 + 9] = (pkt[4 + 9] & 0x0f) | (0x0a << 4);
        let mut buf = pkt.to_vec();
        fix_timestamps(&mut buf).unwrap();
        assert_eq!((buf[4 + 9] >> 4) & 0x0f, 0x0a);
    }

    #[test]
    fn no_jump_small_steps() {
        let mut buf = Vec::new();
        for i in 0..5u64 {
            buf.extend_from_slice(&pes_packet(0x101, 0xe0, i * 3000, None));
        }
        let stats = fix_timestamps(&mut buf).unwrap();
        assert_eq!(stats.jumps, 0);
        assert_eq!(stats.final_offset, 0);
    }

    #[test]
    fn typical_for_median_of_window_and_fallback() {
        let mut tl = Timeline::default();
        for step in [100i64, 300, 200, 400] {
            push_recent(&mut tl.recent, 1, step);
        }
        // sorted [100,200,300,400], len//2 = 2 → 300
        assert_eq!(tl.typical(1), Some(300));
        // PID 9 falls back to median of other PIDs' medians (=300)
        assert_eq!(tl.typical(9), Some(300));
        assert_eq!(Timeline::default().typical(9), None);
    }

    #[test]
    fn long_audio_blocks_beside_video_are_not_jumps() {
        let mut data = Vec::new();
        for block in 0..10u64 {
            data.extend_from_slice(&pes_packet(0x101, 0xc0, 900_000 + block * 63_360, None));
            for frame in 0..18u64 {
                let ts = 900_000 + block * 63_360 + frame * 3_520;
                data.extend_from_slice(&pes_packet(0x100, 0xe0, ts, None));
            }
        }
        let original = data.clone();
        assert_eq!(fix_timestamps(&mut data).unwrap().jumps, 0);
        assert_eq!(data, original);
    }

    #[test]
    fn signed_delta_wrap() {
        let half = (PTS_DTS_MOD >> 1) as u64;
        assert_eq!(signed_delta(10, 20), 10);
        assert_eq!(signed_delta(20, 10), -10);
        assert_eq!(signed_delta(0, half), half as i64);
        assert_eq!(signed_delta(0, half + 1), (half as i64) + 1 - (PTS_DTS_MOD as i64));
    }

    #[test]
    fn natural_33bit_rollover_healthy_stream_unchanged() {
        let vpid = 0x100u16;
        let apid = 0x101u16;
        let vstep = 3600u64;
        let astep = 1920u64;
        let start = PTS_DTS_MOD - 4 * vstep;
        let mut raw = Vec::new();
        for i in 0..10u64 {
            let v_pts = wrap33(start + i * vstep);
            let v_dts = wrap33(v_pts.wrapping_sub(3000));
            raw.extend_from_slice(&pes_packet(vpid, 0xe0, v_pts, Some(v_dts)));
            raw.extend_from_slice(&pcr_packet(vpid, v_dts));
            let a_pts = wrap33(start + i * astep);
            raw.extend_from_slice(&pes_packet(apid, 0xc0, a_pts, None));
        }
        let mut fixed = raw.clone();
        let stats = fix_timestamps(&mut fixed).unwrap();
        assert_eq!(stats.jumps, 0);
        assert_eq!(stats.final_offset, 0);
        assert_eq!(fixed, raw);
    }

    #[test]
    fn streaming_fixer_matches_batch_across_arbitrary_chunks() {
        let mut raw = Vec::new();
        for i in 0..8u64 {
            let bump = if i >= 4 { 64 * 90_000 } else { 0 };
            raw.extend_from_slice(&pes_packet(
                0x100,
                0xe0,
                10_000 + i * 3600 + bump,
                Some(7_000 + i * 3600 + bump),
            ));
            raw.extend_from_slice(&pcr_packet(0x100, 7_000 + i * 3600 + bump));
            raw.extend_from_slice(&pes_packet(0x101, 0xc0, 10_000 + i * 1920 + bump, None));
        }
        // Include trailing non-aligned bytes.
        raw.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let mut want = raw.clone();
        let want_stats = fix_timestamps(&mut want).unwrap();

        for sizes in [&[1usize][..], &[7, 13, 187, 189][..], &[500, 3, 19][..]] {
            let mut fixer = TsFixer::new();
            let mut out = Vec::new();
            let mut pos = 0usize;
            let mut idx = 0usize;
            while pos < raw.len() {
                let sz = sizes[idx % sizes.len()];
                let end = (pos + sz).min(raw.len());
                out.extend_from_slice(&fixer.push(&raw[pos..end]));
                pos = end;
                idx += 1;
            }
            out.extend_from_slice(&fixer.flush());
            assert_eq!(out, want);
            assert_eq!(fixer.stats(), want_stats);
        }
    }

    #[test]
    fn tracks_continuity_errors() {
        let mut p0 = pes_packet(0x100, 0xe0, 10_000, None);
        let mut p1 = pes_packet(0x100, 0xe0, 13_600, None);
        let mut p1_dup = pes_packet(0x100, 0xe0, 13_600, None);
        let mut p4 = pes_packet(0x100, 0xe0, 17_200, None);
        p0[3] = (p0[3] & 0xf0) | 0;
        p1[3] = (p1[3] & 0xf0) | 1;
        p1_dup[3] = (p1_dup[3] & 0xf0) | 1;
        p4[3] = (p4[3] & 0xf0) | 4;

        let mut buf = Vec::new();
        buf.extend_from_slice(&p0);
        buf.extend_from_slice(&p1);
        buf.extend_from_slice(&p1_dup);
        buf.extend_from_slice(&p4);
        let stats = fix_timestamps(&mut buf).unwrap();
        assert_eq!(stats.continuity_errors, 1);
    }

    #[test]
    fn pmt_ac3_audio_on_0xbd_repairs_jump() {
        let pmt_pid = 0x1000u16;
        let ac3_pid = 0x101u16;

        // Minimal PAT (PID 0x0000) -> PMT 0x1000
        let mut pat = [0xffu8; 188];
        pat[0] = TS_SYNC;
        pat[1] = 0x40;
        pat[2] = 0x00;
        pat[3] = 0x10;
        pat[4] = 0x00; // pointer_field
        let pat_sec: [u8; 16] = [
            0x00, 0xb0, 0x0d, 0x00, 0x01, 0xc1, 0x00, 0x00, 0x00, 0x01, 0xf0, 0x00, 0, 0, 0, 0,
        ];
        pat[5..5 + pat_sec.len()].copy_from_slice(&pat_sec);

        // Minimal PMT (PID 0x1000) declaring ATSC AC-3 (stream_type 0x81) on PID 0x101
        let mut pmt = [0xffu8; 188];
        pmt[0] = TS_SYNC;
        pmt[1] = 0x40 | ((pmt_pid >> 8) as u8);
        pmt[2] = (pmt_pid & 0xff) as u8;
        pmt[3] = 0x10;
        pmt[4] = 0x00; // pointer_field
        let pmt_sec: [u8; 21] = [
            0x02, 0xb0, 0x12, 0x00, 0x01, 0xc1, 0x00, 0x00, 0xe1, 0x01, 0xf0, 0x00, 0x81, 0xe1,
            0x01, 0xf0, 0x00, 0, 0, 0, 0,
        ];
        pmt[5..5 + pmt_sec.len()].copy_from_slice(&pmt_sec);

        let mut buf = Vec::new();
        buf.extend_from_slice(&pat);
        buf.extend_from_slice(&pmt);
        for i in 0..6u64 {
            let ts = 90_000 + i * 2880 + if i >= 3 { 54_000 } else { 0 };
            buf.extend_from_slice(&pes_packet(ac3_pid, 0xbd, ts, None));
        }

        let stats = fix_timestamps(&mut buf).unwrap();
        assert_eq!(stats.jumps, 1);
        assert_eq!(stats.final_offset, 54_000);
    }
}
