//! Deterministic MPEG-TS bitstream fault injector (StreamChaos).
//!
//! Byte-identical to `chaos/python/inject_fault.py`.

use crate::pes;
use crate::ts::{wrap33, PTS_DTS_MOD, TS_PACKET_SIZE, TS_SYNC};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaosFault {
    /// Shift PTS, DTS, and PCR base by `delta_ticks` (mod 2^33) from `at_packet` onward.
    Jump {
        at_packet: usize,
        delta_ticks: i64,
        pid: Option<u16>,
    },
    /// Shift the entire stream so the first PES timestamp at or after `at_packet`
    /// sits `lead_ticks` before 2^33, inducing a natural 33-bit rollover.
    Rollover { at_packet: usize, lead_ticks: u64 },
    /// Drop `count` complete TS packets starting at `at_packet` (optionally matching `pid`).
    DropPackets {
        at_packet: usize,
        count: usize,
        pid: Option<u16>,
    },
    /// Add `delta` (mod 16) to continuity counters from `at_packet` onward.
    CorruptContinuity {
        at_packet: usize,
        delta: i8,
        pid: Option<u16>,
    },
    /// Clear the PCR flag on `count` PCR-bearing packets starting at `at_packet`.
    DropPcr {
        at_packet: usize,
        count: usize,
        pid: Option<u16>,
    },
    /// Shift timestamps on a single `pid` from `at_packet` onward (A/V skew).
    AvSkew {
        at_packet: usize,
        pid: u16,
        delta_ticks: i64,
    },
}

fn add_mod33(ts: u64, delta: i64) -> u64 {
    let m = PTS_DTS_MOD as i128;
    let v = (ts as i128) + (delta as i128);
    (((v % m) + m) % m) as u64
}

fn payload_offset_abs(buf: &[u8], base: usize) -> Option<usize> {
    let afc = (buf[base + 3] >> 4) & 0x03;
    if afc == 0 || afc == 2 {
        return None;
    }
    if afc == 1 {
        return Some(base + 4);
    }
    Some(base + 5 + buf[base + 4] as usize)
}

fn pcr_offset_abs(buf: &[u8], base: usize) -> Option<usize> {
    let afc = (buf[base + 3] >> 4) & 0x03;
    if afc != 2 && afc != 3 {
        return None;
    }
    if (buf[base + 4] as usize) < 7 {
        return None;
    }
    if buf[base + 5] & 0x10 == 0 {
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

fn pes_timestamp_offsets(buf: &[u8], base: usize) -> (Option<usize>, Option<usize>) {
    if (buf[base + 1] >> 6) & 0x01 == 0 {
        return (None, None);
    }
    let Some(payload) = payload_offset_abs(buf, base) else {
        return (None, None);
    };
    let packet_end = base + TS_PACKET_SIZE;
    if payload + 9 > packet_end {
        return (None, None);
    }
    if buf[payload] != 0x00 || buf[payload + 1] != 0x00 || buf[payload + 2] != 0x01 {
        return (None, None);
    }
    if !pes::has_optional_pes_header(buf[payload + 3]) {
        return (None, None);
    }
    let pts_dts_flags = (buf[payload + 7] >> 6) & 0x03;
    let hdr_len = buf[payload + 8] as usize;
    let data_start = payload + 9;
    if data_start + hdr_len > packet_end {
        return (None, None);
    }
    match pts_dts_flags {
        0x02 if hdr_len >= 5 => (Some(data_start), None),
        0x03 if hdr_len >= 10 => (Some(data_start), Some(data_start + 5)),
        _ => (None, None),
    }
}

fn shift_packet_timestamps(buf: &mut [u8], base: usize, delta_ticks: i64) {
    let (pts_off, dts_off) = pes_timestamp_offsets(buf, base);
    if let Some(off) = pts_off {
        if let Some(cur) = pes::decode_timestamp(&buf[off..off + 5]) {
            let prefix = (buf[off] >> 4) & 0x0f;
            pes::encode_timestamp(prefix, add_mod33(cur, delta_ticks), &mut buf[off..off + 5]);
        }
    }
    if let Some(off) = dts_off {
        if let Some(cur) = pes::decode_timestamp(&buf[off..off + 5]) {
            let prefix = (buf[off] >> 4) & 0x0f;
            pes::encode_timestamp(prefix, add_mod33(cur, delta_ticks), &mut buf[off..off + 5]);
        }
    }
    if let Some(pcr_off) = pcr_offset_abs(buf, base) {
        if pcr_off + 6 <= base + TS_PACKET_SIZE {
            let cur = read_pcr_base_at(buf, pcr_off);
            write_pcr_base_at(buf, pcr_off, add_mod33(cur, delta_ticks));
        }
    }
}

fn apply_jump(buf: &mut [u8], at_packet: usize, delta_ticks: i64, pid_filter: Option<u16>) {
    let n_packets = buf.len() / TS_PACKET_SIZE;
    for idx in at_packet..n_packets {
        let base = idx * TS_PACKET_SIZE;
        if buf[base] != TS_SYNC {
            continue;
        }
        let pkt_pid = ((u16::from(buf[base + 1] & 0x1f)) << 8) | u16::from(buf[base + 2]);
        if let Some(want) = pid_filter {
            if pkt_pid != want {
                continue;
            }
        }
        shift_packet_timestamps(buf, base, delta_ticks);
    }
}

fn apply_rollover(buf: &mut [u8], at_packet: usize, lead_ticks: u64) {
    let n_packets = buf.len() / TS_PACKET_SIZE;
    let mut anchor: Option<u64> = None;
    for idx in at_packet..n_packets {
        let base = idx * TS_PACKET_SIZE;
        if buf[base] != TS_SYNC {
            continue;
        }
        let (pts_off, dts_off) = pes_timestamp_offsets(buf, base);
        if let Some(off) = dts_off {
            anchor = pes::decode_timestamp(&buf[off..off + 5]);
            break;
        }
        if let Some(off) = pts_off {
            anchor = pes::decode_timestamp(&buf[off..off + 5]);
            break;
        }
    }
    let Some(anchor) = anchor else {
        return;
    };
    let target = wrap33(PTS_DTS_MOD - wrap33(lead_ticks));
    let shift = wrap33(target.wrapping_sub(anchor)) as i64;
    apply_jump(buf, 0, shift, None);
}

fn apply_drop_packets(buf: Vec<u8>, at_packet: usize, count: usize, pid_filter: Option<u16>) -> Vec<u8> {
    if count == 0 {
        return buf;
    }
    let n_packets = buf.len() / TS_PACKET_SIZE;
    let tail = &buf[n_packets * TS_PACKET_SIZE..];
    let mut out = Vec::with_capacity(buf.len());
    let mut dropped = 0usize;
    for idx in 0..n_packets {
        let base = idx * TS_PACKET_SIZE;
        let pkt = &buf[base..base + TS_PACKET_SIZE];
        if idx >= at_packet && dropped < count && pkt[0] == TS_SYNC {
            let pkt_pid = ((u16::from(pkt[1] & 0x1f)) << 8) | u16::from(pkt[2]);
            if pid_filter.is_none_or(|w| w == pkt_pid) {
                dropped += 1;
                continue;
            }
        }
        out.extend_from_slice(pkt);
    }
    out.extend_from_slice(tail);
    out
}

fn apply_corrupt_continuity(buf: &mut [u8], at_packet: usize, delta: i8, pid_filter: Option<u16>) {
    let n_packets = buf.len() / TS_PACKET_SIZE;
    for idx in at_packet..n_packets {
        let base = idx * TS_PACKET_SIZE;
        if buf[base] != TS_SYNC {
            continue;
        }
        let pkt_pid = ((u16::from(buf[base + 1] & 0x1f)) << 8) | u16::from(buf[base + 2]);
        if let Some(want) = pid_filter {
            if pkt_pid != want {
                continue;
            }
        }
        let cc = i16::from(buf[base + 3] & 0x0f);
        let next_cc = (cc + i16::from(delta)).rem_euclid(16) as u8;
        buf[base + 3] = (buf[base + 3] & 0xf0) | next_cc;
    }
}

fn apply_drop_pcr(buf: &mut [u8], at_packet: usize, count: usize, pid_filter: Option<u16>) {
    if count == 0 {
        return;
    }
    let n_packets = buf.len() / TS_PACKET_SIZE;
    let mut cleared = 0usize;
    for idx in at_packet..n_packets {
        if cleared >= count {
            break;
        }
        let base = idx * TS_PACKET_SIZE;
        if buf[base] != TS_SYNC {
            continue;
        }
        let pkt_pid = ((u16::from(buf[base + 1] & 0x1f)) << 8) | u16::from(buf[base + 2]);
        if let Some(want) = pid_filter {
            if pkt_pid != want {
                continue;
            }
        }
        if pcr_offset_abs(buf, base).is_some() {
            buf[base + 5] &= !0x10;
            cleared += 1;
        }
    }
}

/// Apply a sequence of deterministic MPEG-TS faults in order.
pub fn inject_faults(data: &[u8], faults: &[ChaosFault]) -> Vec<u8> {
    let mut buf = data.to_vec();
    for fault in faults {
        match *fault {
            ChaosFault::Jump {
                at_packet,
                delta_ticks,
                pid,
            } => apply_jump(&mut buf, at_packet, delta_ticks, pid),
            ChaosFault::Rollover {
                at_packet,
                lead_ticks,
            } => apply_rollover(&mut buf, at_packet, lead_ticks),
            ChaosFault::DropPackets {
                at_packet,
                count,
                pid,
            } => buf = apply_drop_packets(buf, at_packet, count, pid),
            ChaosFault::CorruptContinuity {
                at_packet,
                delta,
                pid,
            } => apply_corrupt_continuity(&mut buf, at_packet, delta, pid),
            ChaosFault::DropPcr {
                at_packet,
                count,
                pid,
            } => apply_drop_pcr(&mut buf, at_packet, count, pid),
            ChaosFault::AvSkew {
                at_packet,
                pid,
                delta_ticks,
            } => apply_jump(&mut buf, at_packet, delta_ticks, Some(pid)),
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn inject_jump_then_tsfix_restores_clean_timeline() {
        let mut clean = Vec::new();
        for i in 0..6u64 {
            clean.extend_from_slice(&pes_packet(0x100, i as u8, 90_000 + i * 3600, 0xe0));
        }
        let mut damaged = inject_faults(
            &clean,
            &[ChaosFault::Jump {
                at_packet: 3,
                delta_ticks: 54_000,
                pid: None,
            }],
        );
        assert_ne!(damaged, clean);
        let stats = fix_timestamps(&mut damaged).unwrap();
        assert_eq!(stats.jumps, 1);
        assert_eq!(damaged, clean);
    }

    #[test]
    fn inject_rollover_stays_healthy_under_tsfix() {
        let mut clean = Vec::new();
        for i in 0..8u64 {
            clean.extend_from_slice(&pes_packet(0x100, i as u8, 90_000 + i * 3600, 0xe0));
        }
        let rolled = inject_faults(
            &clean,
            &[ChaosFault::Rollover {
                at_packet: 0,
                lead_ticks: 10_800,
            }],
        );
        let mut fixed = rolled.clone();
        let stats = fix_timestamps(&mut fixed).unwrap();
        assert_eq!(stats.jumps, 0);
        assert_eq!(fixed, rolled);
    }

    #[test]
    fn inject_drop_packets_creates_continuity_error() {
        let mut clean = Vec::new();
        for i in 0..6u64 {
            clean.extend_from_slice(&pes_packet(0x100, i as u8, 90_000 + i * 3600, 0xe0));
        }
        let mut dropped = inject_faults(
            &clean,
            &[ChaosFault::DropPackets {
                at_packet: 2,
                count: 2,
                pid: None,
            }],
        );
        assert_eq!(dropped.len(), 4 * TS_PACKET_SIZE);
        let stats = fix_timestamps(&mut dropped).unwrap();
        assert_eq!(stats.continuity_errors, 1);
    }
}
