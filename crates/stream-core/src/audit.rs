//! Forensic MPEG-TS container auditor & CI contract gate (StreamLens).
//!
//! Analyzes 188-byte MPEG-TS streams for cadence-relative splices, continuity
//! gaps (dropped packets), PCR jumps/drift, and A/V skew drift.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::pes;
use crate::ts::{pid, wrap33, TS_PACKET_SIZE, TS_SYNC};
use crate::tsfix::{signed_delta, Timeline, JUMP_THRESHOLD, TS_NULL_PID};

pub const CLOCK_HZ: u64 = 90_000;
/// Audio and video ending this much further apart than they started = lost sync.
pub const AV_DESYNC_TICKS: i64 = 3 * 90_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidRole {
    Video,
    Audio,
    AudioAc3,
    SubtitleOrPrivate,
    Psi,
    Null,
    Other,
}

impl PidRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            PidRole::Video => "video",
            PidRole::Audio => "audio",
            PidRole::AudioAc3 => "audio_ac3",
            PidRole::SubtitleOrPrivate => "subtitle_or_private",
            PidRole::Psi => "psi",
            PidRole::Null => "null",
            PidRole::Other => "other",
        }
    }

    fn is_media(&self) -> bool {
        matches!(self, PidRole::Video | PidRole::Audio | PidRole::AudioAc3)
    }

    fn is_audio(&self) -> bool {
        matches!(self, PidRole::Audio | PidRole::AudioAc3)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    ForwardJump,
    BackwardJump,
    PcrJump,
    ContinuityGap,
    InvalidSync,
    AvDesync,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingKind::ForwardJump => "forward_jump",
            FindingKind::BackwardJump => "backward_jump",
            FindingKind::PcrJump => "pcr_jump",
            FindingKind::ContinuityGap => "continuity_gap",
            FindingKind::InvalidSync => "invalid_sync",
            FindingKind::AvDesync => "av_desync",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditFinding {
    pub kind: FindingKind,
    pub packet_index: usize,
    pub pid: u16,
    pub delta_ticks: Option<i64>,
    pub missing_sec: Option<f64>,
    pub expected_cc: Option<u8>,
    pub actual_cc: Option<u8>,
    pub estimated_dropped: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidAudit {
    pub pid: u16,
    pub role: PidRole,
    pub packets: usize,
    pub pes_samples: usize,
    pub pcr_samples: usize,
    pub typical_step_ticks: Option<i64>,
    pub jumps: usize,
    pub pcr_jumps: usize,
    pub continuity_errors: usize,
    pub estimated_dropped_packets: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditVerdict {
    Clean,
    AnomaliesDetected,
    InvalidStream,
}

impl AuditVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditVerdict::Clean => "clean",
            AuditVerdict::AnomaliesDetected => "anomalies_detected",
            AuditVerdict::InvalidStream => "invalid_stream",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditReport {
    pub packets: usize,
    pub clock_hz: u64,
    pub pids: Vec<PidAudit>,
    pub jump_count: usize,
    pub pcr_jump_count: usize,
    pub continuity_error_count: usize,
    pub estimated_dropped_packets: usize,
    pub av_desync_count: usize,
    pub initial_av_skew_ms: Option<f64>,
    pub final_av_skew_ms: Option<f64>,
    pub max_av_skew_ms: Option<f64>,
    pub av_skew_drift_ms: Option<f64>,
    pub max_pcr_drift_ms: Option<f64>,
    pub findings: Vec<AuditFinding>,
    pub verdict: AuditVerdict,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AuditPolicy {
    pub max_jumps: Option<usize>,
    pub max_pcr_jumps: Option<usize>,
    pub max_continuity_errors: Option<usize>,
    pub max_av_desyncs: Option<usize>,
    pub max_av_skew_ms: Option<f64>,
    pub max_av_skew_drift_ms: Option<f64>,
    pub max_pcr_drift_ms: Option<f64>,
}

impl AuditPolicy {
    pub fn strict() -> Self {
        Self {
            max_jumps: Some(0),
            max_pcr_jumps: Some(0),
            max_continuity_errors: Some(0),
            max_av_desyncs: Some(0),
            max_av_skew_ms: None,
            max_av_skew_drift_ms: None,
            max_pcr_drift_ms: None,
        }
    }
}

/// Evaluate an `AuditReport` against CI contract thresholds.
/// Returns `Ok(())` if all configured assertions pass, else a list of violations.
pub fn evaluate_policy(report: &AuditReport, policy: &AuditPolicy) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    if report.verdict == AuditVerdict::InvalidStream {
        violations.push("invalid_stream: no valid 0x47 MPEG-TS packets or bad sync bytes".to_string());
    }
    if let Some(max) = policy.max_jumps {
        if report.jump_count > max {
            violations.push(format!("jump_count {} > max_jumps {}", report.jump_count, max));
        }
    }
    if let Some(max) = policy.max_pcr_jumps {
        if report.pcr_jump_count > max {
            violations.push(format!(
                "pcr_jump_count {} > max_pcr_jumps {}",
                report.pcr_jump_count, max
            ));
        }
    }
    if let Some(max) = policy.max_continuity_errors {
        if report.continuity_error_count > max {
            violations.push(format!(
                "continuity_error_count {} > max_continuity_errors {}",
                report.continuity_error_count, max
            ));
        }
    }
    if let Some(max) = policy.max_av_desyncs {
        if report.av_desync_count > max {
            violations.push(format!(
                "av_desync_count {} > max_av_desyncs {}",
                report.av_desync_count, max
            ));
        }
    }
    if let (Some(max), Some(val)) = (policy.max_av_skew_ms, report.max_av_skew_ms) {
        if val > max {
            violations.push(format!("max_av_skew_ms {:.3} > {:.3}", val, max));
        }
    }
    if let (Some(max), Some(val)) = (policy.max_av_skew_drift_ms, report.av_skew_drift_ms) {
        if val > max {
            violations.push(format!("av_skew_drift_ms {:.3} > {:.3}", val, max));
        }
    }
    if let (Some(max), Some(val)) = (policy.max_pcr_drift_ms, report.max_pcr_drift_ms) {
        if val > max {
            violations.push(format!("max_pcr_drift_ms {:.3} > {:.3}", val, max));
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// True if a long PCR step matches what the tracks played meanwhile.
fn pcr_step_explained(rule: &Timeline, clock_then: Option<u64>, delta: i64) -> bool {
    let Some(then) = clock_then else {
        return false;
    };
    rule.clock(then, None).is_some_and(|now| {
        (delta - signed_delta(then, now)).abs() <= JUMP_THRESHOLD as i64 / 2
    })
}

fn payload_offset_abs(pkt: &[u8]) -> Option<usize> {
    let afc = (pkt[3] >> 4) & 0x03;
    if afc == 0 || afc == 2 {
        return None;
    }
    if afc == 1 {
        return Some(4);
    }
    Some(5 + pkt[4] as usize)
}

fn pcr_base_from_packet(pkt: &[u8]) -> Option<u64> {
    let afc = (pkt[3] >> 4) & 0x03;
    if afc != 2 && afc != 3 {
        return None;
    }
    if (pkt[4] as usize) < 7 || (pkt[5] & 0x10) == 0 {
        return None;
    }
    Some(
        (u64::from(pkt[6]) << 25)
            | (u64::from(pkt[7]) << 17)
            | (u64::from(pkt[8]) << 9)
            | (u64::from(pkt[9]) << 1)
            | (u64::from(pkt[10]) >> 7),
    )
}

fn parse_pat(pkt: &[u8], payload_off: usize, pmt_pids: &mut HashSet<u16>) -> usize {
    if payload_off >= TS_PACKET_SIZE {
        return 0;
    }
    let sec = payload_off + 1 + pkt[payload_off] as usize;
    if sec + 3 > TS_PACKET_SIZE || pkt[sec] != 0x00 || (pkt[sec + 1] & 0x80) == 0 {
        return 0;
    }
    let sec_len = (((pkt[sec + 1] & 0x0f) as usize) << 8) | pkt[sec + 2] as usize;
    let sec_end = sec + 3 + sec_len;
    if sec_len < 9 || sec_end > TS_PACKET_SIZE {
        return 0;
    }
    let body_end = sec_end - 4;
    let mut pos = sec + 8;
    let mut programs = 0;
    while pos + 4 <= body_end {
        let prog = (u16::from(pkt[pos]) << 8) | u16::from(pkt[pos + 1]);
        let prog_pid = ((u16::from(pkt[pos + 2] & 0x1f)) << 8) | u16::from(pkt[pos + 3]);
        if prog != 0 {
            pmt_pids.insert(prog_pid);
            programs += 1;
        }
        pos += 4;
    }
    programs
}

fn descriptors_indicate_ac3(buf: &[u8], start: usize, end: usize) -> bool {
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

fn parse_pmt(pkt: &[u8], payload_off: usize, ac3_pids: &mut HashSet<u16>) {
    if payload_off >= TS_PACKET_SIZE {
        return;
    }
    let sec = payload_off + 1 + pkt[payload_off] as usize;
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
    let prog_info_len = (((pkt[sec + 10] & 0x0f) as usize) << 8) | pkt[sec + 11] as usize;
    let mut pos = sec + 12 + prog_info_len;
    while pos + 5 <= body_end {
        let stream_type = pkt[pos];
        let elem_pid = ((u16::from(pkt[pos + 1] & 0x1f)) << 8) | u16::from(pkt[pos + 2]);
        let es_info_len = (((pkt[pos + 3] & 0x0f) as usize) << 8) | pkt[pos + 4] as usize;
        let d_start = pos + 5;
        let d_end = d_start + es_info_len;
        if d_end > body_end {
            break;
        }
        let is_ac3 = stream_type == 0x81
            || stream_type == 0x87
            || (stream_type == 0x06 && descriptors_indicate_ac3(pkt, d_start, d_end));
        if is_ac3 {
            ac3_pids.insert(elem_pid);
        } else {
            ac3_pids.remove(&elem_pid);
        }
        pos = d_end;
    }
}

fn parse_pes_header(pkt: &[u8], off: usize) -> Option<(u8, u64)> {
    if off + 9 > TS_PACKET_SIZE {
        return None;
    }
    if pkt[off] != 0x00 || pkt[off + 1] != 0x00 || pkt[off + 2] != 0x01 {
        return None;
    }
    let stream_id = pkt[off + 3];
    if !pes::has_optional_pes_header(stream_id) {
        return None;
    }
    let pts_dts_flags = (pkt[off + 7] >> 6) & 0x03;
    let hdr_len = pkt[off + 8] as usize;
    let start = off + 9;
    if start + hdr_len > TS_PACKET_SIZE {
        return None;
    }
    let timeline = match pts_dts_flags {
        0x02 if hdr_len >= 5 => pes::decode_timestamp(&pkt[start..start + 5])?,
        0x03 if hdr_len >= 10 => pes::decode_timestamp(&pkt[start + 5..start + 10])?,
        _ => return None,
    };
    Some((stream_id, timeline))
}

fn classify_stream_id(stream_id: u8, packet_pid: u16, ac3_pids: &HashSet<u16>) -> PidRole {
    if (0xe0..=0xef).contains(&stream_id) {
        PidRole::Video
    } else if (0xc0..=0xdf).contains(&stream_id) {
        PidRole::Audio
    } else if stream_id == 0xbd && ac3_pids.contains(&packet_pid) {
        PidRole::AudioAc3
    } else {
        PidRole::SubtitleOrPrivate
    }
}

/// Perform a full forensic container audit on an MPEG-TS byte buffer.
pub fn audit_mpegts(data: &[u8]) -> AuditReport {
    let n_packets = data.len() / TS_PACKET_SIZE;
    let mut pid_map: BTreeMap<u16, PidAudit> = BTreeMap::new();
    let mut rule = Timeline::default();
    // Per PID, the total of the jumps already reported, so one splice is
    // reported once per track and later steps are judged on a healed timeline.
    let mut healed: HashMap<u16, u64> = HashMap::new();
    let mut clock_at_pcr: HashMap<u16, Option<u64>> = HashMap::new();
    let mut prev_pcr: HashMap<u16, u64> = HashMap::new();
    let mut prev_cc: HashMap<u16, u8> = HashMap::new();
    let mut pmt_pids: HashSet<u16> = HashSet::new();
    let mut ac3_pids: HashSet<u16> = HashSet::new();

    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut last_pcr_global: Option<u64> = None;
    let mut max_pcr_drift_ticks: Option<u64> = None;

    let mut primary_video_pid: Option<u16> = None;
    let mut primary_audio_pid: Option<u16> = None;
    let mut last_video_ts: Option<u64> = None;
    let mut last_audio_ts: Option<u64> = None;
    let mut first_video_ts: Option<u64> = None;
    let mut first_audio_ts: Option<u64> = None;
    let mut last_audio_index = 0usize;
    let mut initial_av_skew_ms: Option<f64> = None;
    let mut final_av_skew_ms: Option<f64> = None;
    let mut max_av_skew_ms: Option<f64> = None;

    let thr = JUMP_THRESHOLD as i64;

    let mut valid_sync_packets = 0usize;
    let mut bad_sync_packets = 0usize;

    for idx in 0..n_packets {
        let pkt = &data[idx * TS_PACKET_SIZE..(idx + 1) * TS_PACKET_SIZE];
        if pkt[0] != TS_SYNC {
            bad_sync_packets += 1;
            if bad_sync_packets <= 8 {
                findings.push(AuditFinding {
                    kind: FindingKind::InvalidSync,
                    packet_index: idx,
                    pid: 0,
                    delta_ticks: None,
                    missing_sec: None,
                    expected_cc: None,
                    actual_cc: None,
                    estimated_dropped: None,
                });
            }
            continue;
        }
        valid_sync_packets += 1;
        let pkt_pid = pid(pkt);
        let pusi = (pkt[1] >> 6) & 0x01 != 0;
        let afc = (pkt[3] >> 4) & 0x03;
        let cc = pkt[3] & 0x0f;

        let entry = pid_map.entry(pkt_pid).or_insert_with(|| PidAudit {
            pid: pkt_pid,
            role: if pkt_pid == TS_NULL_PID {
                PidRole::Null
            } else if pkt_pid == 0x0000 {
                PidRole::Psi
            } else {
                PidRole::Other
            },
            packets: 0,
            pes_samples: 0,
            pcr_samples: 0,
            typical_step_ticks: None,
            jumps: 0,
            pcr_jumps: 0,
            continuity_errors: 0,
            estimated_dropped_packets: 0,
        });
        entry.packets += 1;

        // Continuity counter check
        let discontinuity = (afc == 2 || afc == 3) && pkt[4] >= 1 && (pkt[5] & 0x80) != 0;
        if pkt_pid != TS_NULL_PID {
            if afc == 1 || afc == 3 {
                if let Some(&prev) = prev_cc.get(&pkt_pid) {
                    if !discontinuity && cc != prev && cc != ((prev + 1) & 0x0f) {
                        let expected = (prev + 1) & 0x0f;
                        let dropped = cc.wrapping_sub(expected) & 0x0f;
                        entry.continuity_errors += 1;
                        entry.estimated_dropped_packets += dropped as usize;
                        findings.push(AuditFinding {
                            kind: FindingKind::ContinuityGap,
                            packet_index: idx,
                            pid: pkt_pid,
                            delta_ticks: None,
                            missing_sec: None,
                            expected_cc: Some(expected),
                            actual_cc: Some(cc),
                            estimated_dropped: Some(dropped),
                        });
                    }
                }
                prev_cc.insert(pkt_pid, cc);
            } else if discontinuity {
                prev_cc.remove(&pkt_pid);
            }
        }

        // PCR check
        if let Some(pcr_base) = pcr_base_from_packet(pkt) {
            entry.pcr_samples += 1;
            if let Some(&prev) = prev_pcr.get(&pkt_pid) {
                let delta = signed_delta(prev, pcr_base);
                let clock_then = clock_at_pcr.get(&pkt_pid).copied().flatten();
                if !discontinuity
                    && delta.abs() > thr
                    && !pcr_step_explained(&rule, clock_then, delta)
                {
                    entry.pcr_jumps += 1;
                    findings.push(AuditFinding {
                        kind: FindingKind::PcrJump,
                        packet_index: idx,
                        pid: pkt_pid,
                        delta_ticks: Some(delta),
                        missing_sec: Some((delta as f64) / (CLOCK_HZ as f64)),
                        expected_cc: None,
                        actual_cc: None,
                        estimated_dropped: None,
                    });
                }
            }
            prev_pcr.insert(pkt_pid, pcr_base);
            clock_at_pcr.insert(pkt_pid, rule.clock(pcr_base, None));
            last_pcr_global = Some(pcr_base);
        }

        // PSI or PES
        if pusi {
            if let Some(payload_off) = payload_offset_abs(pkt) {
                if payload_off < TS_PACKET_SIZE {
                    if pkt_pid == 0x0000 {
                        if parse_pat(pkt, payload_off, &mut pmt_pids) > 1 {
                            rule.multi_program = true;
                        }
                    } else if pmt_pids.contains(&pkt_pid) {
                        entry.role = PidRole::Psi;
                        parse_pmt(pkt, payload_off, &mut ac3_pids);
                    } else if let Some((stream_id, timeline)) = parse_pes_header(pkt, payload_off) {
                        let role = classify_stream_id(stream_id, pkt_pid, &ac3_pids);
                        entry.role = role;
                        entry.pes_samples += 1;

                        if let Some(pcr_base) = last_pcr_global {
                            let drift = signed_delta(pcr_base, timeline).unsigned_abs();
                            max_pcr_drift_ticks = Some(
                                max_pcr_drift_ticks.map_or(drift, |cur| cur.max(drift)),
                            );
                        }

                        if role.is_media() {
                            let mut ts =
                                wrap33(timeline.wrapping_sub(*healed.get(&pkt_pid).unwrap_or(&0)));
                            let returning = rule.is_returning(pkt_pid, ts);
                            let target = rule.jump_target(pkt_pid, ts);
                            if let Some(target) = target {
                                entry.jumps += 1;
                                let base = rule
                                    .last(pkt_pid)
                                    .or_else(|| rule.clock(ts, Some(pkt_pid)))
                                    .unwrap_or(ts);
                                let delta = signed_delta(base, ts);
                                let excess = signed_delta(target, ts);
                                findings.push(AuditFinding {
                                    kind: if delta > 0 {
                                        FindingKind::ForwardJump
                                    } else {
                                        FindingKind::BackwardJump
                                    },
                                    packet_index: idx,
                                    pid: pkt_pid,
                                    delta_ticks: Some(delta),
                                    missing_sec: Some((excess as f64) / (CLOCK_HZ as f64)),
                                    expected_cc: None,
                                    actual_cc: None,
                                    estimated_dropped: None,
                                });
                                healed.insert(pkt_pid, wrap33(timeline.wrapping_sub(target)));
                                ts = target;
                            }
                            rule.accept(
                                pkt_pid,
                                ts,
                                !(target.is_some() || returning),
                                returning,
                            );

                            // Track primary video vs primary audio skew
                            if role == PidRole::Video {
                                let vpid = *primary_video_pid.get_or_insert(pkt_pid);
                                if pkt_pid == vpid {
                                    last_video_ts = Some(timeline);
                                    first_video_ts.get_or_insert(timeline);
                                }
                            } else if role.is_audio() {
                                let apid = *primary_audio_pid.get_or_insert(pkt_pid);
                                if pkt_pid == apid {
                                    last_audio_ts = Some(timeline);
                                    last_audio_index = idx;
                                    first_audio_ts.get_or_insert(timeline);
                                }
                            }
                            if let (Some(v), Some(a)) = (last_video_ts, last_audio_ts) {
                                let skew_ms = (signed_delta(v, a) as f64) / 90.0;
                                if initial_av_skew_ms.is_none() {
                                    initial_av_skew_ms = Some(skew_ms);
                                }
                                final_av_skew_ms = Some(skew_ms);
                                let abs_ms = skew_ms.abs();
                                max_av_skew_ms =
                                    Some(max_av_skew_ms.map_or(abs_ms, |m| m.max(abs_ms)));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut av_desync_count = 0usize;
    if let (Some(v0), Some(v1), Some(a0), Some(a1)) =
        (first_video_ts, last_video_ts, first_audio_ts, last_audio_ts)
    {
        let slip = signed_delta(v1, a1) - signed_delta(v0, a0);
        if slip.abs() > AV_DESYNC_TICKS {
            av_desync_count = 1;
            findings.push(AuditFinding {
                kind: FindingKind::AvDesync,
                packet_index: last_audio_index,
                pid: primary_audio_pid.unwrap_or(0),
                delta_ticks: Some(slip),
                missing_sec: Some((slip as f64) / (CLOCK_HZ as f64)),
                expected_cc: None,
                actual_cc: None,
                estimated_dropped: None,
            });
        }
    }

    let mut pids: Vec<PidAudit> = Vec::with_capacity(pid_map.len());
    let mut jump_count = 0usize;
    let mut pcr_jump_count = 0usize;
    let mut continuity_error_count = 0usize;
    let mut estimated_dropped_packets = 0usize;

    for (p, mut info) in pid_map {
        info.typical_step_ticks = rule.own_typical(p);
        jump_count += info.jumps;
        pcr_jump_count += info.pcr_jumps;
        continuity_error_count += info.continuity_errors;
        estimated_dropped_packets += info.estimated_dropped_packets;
        pids.push(info);
    }

    let av_skew_drift_ms = match (initial_av_skew_ms, final_av_skew_ms) {
        (Some(init), Some(fin)) => Some((fin - init).abs()),
        _ => None,
    };
    let max_pcr_drift_ms = max_pcr_drift_ticks.map(|t| (t as f64) / 90.0);

    let verdict = if valid_sync_packets == 0 || bad_sync_packets > 0 {
        AuditVerdict::InvalidStream
    } else if jump_count == 0
        && pcr_jump_count == 0
        && continuity_error_count == 0
        && av_desync_count == 0
    {
        AuditVerdict::Clean
    } else {
        AuditVerdict::AnomaliesDetected
    };

    AuditReport {
        packets: n_packets,
        clock_hz: CLOCK_HZ,
        pids,
        jump_count,
        pcr_jump_count,
        continuity_error_count,
        estimated_dropped_packets,
        av_desync_count,
        initial_av_skew_ms,
        final_av_skew_ms,
        max_av_skew_ms,
        av_skew_drift_ms,
        max_pcr_drift_ms,
        findings,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos::{inject_faults, ChaosFault};
    use crate::tsfix::fix_timestamps;

    fn pes_packet(pid: u16, cc: u8, pts: u64, stream_id: u8) -> [u8; 188] {
        let mut pkt = [0xffu8; 188];
        pkt[0] = TS_SYNC;
        pkt[1] = 0x40 | (((pid >> 8) as u8) & 0x1f);
        pkt[2] = (pid & 0xff) as u8;
        pkt[3] = 0x10 | (cc & 0x0f);
        let pl = &mut pkt[4..];
        pl[0..4].copy_from_slice(&[0x00, 0x00, 0x01, stream_id]);
        pl[6] = 0x80;
        pl[7] = 0x80;
        pl[8] = 5;
        pes::encode_timestamp(0b0010, pts, &mut pl[9..14]);
        pkt
    }

    #[test]
    fn clean_then_chaos_then_heal_audit_cycle() {
        let mut clean = Vec::new();
        for i in 0..10u64 {
            clean.extend_from_slice(&pes_packet(0x100, i as u8, 90_000 + i * 3600, 0xe0));
            clean.extend_from_slice(&pes_packet(0x101, i as u8, 90_000 + i * 1920, 0xc0));
        }

        let r_clean = audit_mpegts(&clean);
        assert_eq!(r_clean.verdict, AuditVerdict::Clean);
        assert!(evaluate_policy(&r_clean, &AuditPolicy::strict()).is_ok());

        let broken = inject_faults(
            &clean,
            &[
                ChaosFault::Jump {
                    at_packet: 10,
                    delta_ticks: 54_000,
                    pid: None,
                },
                ChaosFault::DropPackets {
                    at_packet: 14,
                    count: 2,
                    pid: Some(0x100),
                },
            ],
        );
        let r_broken = audit_mpegts(&broken);
        assert_eq!(r_broken.verdict, AuditVerdict::AnomaliesDetected);
        assert!(r_broken.jump_count >= 1);
        assert_eq!(r_broken.continuity_error_count, 1);
        assert_eq!(r_broken.estimated_dropped_packets, 2);
        assert!(evaluate_policy(&r_broken, &AuditPolicy::strict()).is_err());

        let mut healed = broken.clone();
        fix_timestamps(&mut healed).unwrap();
        let r_healed = audit_mpegts(&healed);
        assert_eq!(r_healed.jump_count, 0);
        // Continuity drop remains visible as forensic proof of packet loss.
        assert_eq!(r_healed.continuity_error_count, 1);
        assert!(evaluate_policy(
            &r_healed,
            &AuditPolicy {
                max_jumps: Some(0),
                ..AuditPolicy::default()
            }
        )
        .is_ok());
    }

    #[test]
    fn detects_av_skew_drift_policy_violation() {
        let mut clean = Vec::new();
        for i in 0..8u64 {
            clean.extend_from_slice(&pes_packet(0x100, i as u8, 90_000 + i * 3600, 0xe0));
            clean.extend_from_slice(&pes_packet(0x101, i as u8, 90_000 + i * 3600, 0xc0));
        }
        // Shift audio by +9000 ticks (+100 ms) halfway through — small enough
        // not to trip the 500 ms jump threshold, but clearly violates 50 ms A/V skew drift.
        let skewed = inject_faults(
            &clean,
            &[ChaosFault::AvSkew {
                at_packet: 8,
                pid: 0x101,
                delta_ticks: 9_000,
            }],
        );
        let report = audit_mpegts(&skewed);
        assert_eq!(report.jump_count, 0);
        assert!(report.av_skew_drift_ms.unwrap() >= 99.0);
        let policy = AuditPolicy {
            max_av_skew_drift_ms: Some(50.0),
            ..AuditPolicy::default()
        };
        assert!(evaluate_policy(&report, &policy).is_err());
    }
}
