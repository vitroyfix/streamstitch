//! Inspect MPEG-TS PTS/DTS/PCR timelines or run a forensic StreamLens audit.
//!
//! Usage:
//!   inspect-rust <input.ts>
//!   inspect-rust --audit [--strict] [--max-jumps N] [--max-pcr-jumps N]
//!                [--max-continuity-errors N] [--max-av-skew-drift-ms F] <input.ts>

use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use stream_core::{audit_mpegts, evaluate_policy, inspect_timeline, AuditPolicy};

fn usage(prog: &str) {
    eprintln!("Usage:");
    eprintln!("  {prog} <input.ts>");
    eprintln!("  {prog} --audit [--strict] [--max-jumps N] [--max-pcr-jumps N] [--max-continuity-errors N] [--max-av-skew-drift-ms F] <input.ts>");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "inspect-rust".into());
    if args.len() < 2 || args.iter().any(|a| a == "-h" || a == "--help") {
        usage(&prog);
        return ExitCode::from(2);
    }

    let mut audit_mode = false;
    let mut strict = false;
    let mut policy = AuditPolicy::default();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--audit" => audit_mode = true,
            "--strict" => strict = true,
            "--max-jumps" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(v) => policy.max_jumps = Some(v),
                    None => {
                        eprintln!("invalid --max-jumps");
                        return ExitCode::from(2);
                    }
                }
            }
            "--max-pcr-jumps" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(v) => policy.max_pcr_jumps = Some(v),
                    None => {
                        eprintln!("invalid --max-pcr-jumps");
                        return ExitCode::from(2);
                    }
                }
            }
            "--max-continuity-errors" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<usize>().ok()) {
                    Some(v) => policy.max_continuity_errors = Some(v),
                    None => {
                        eprintln!("invalid --max-continuity-errors");
                        return ExitCode::from(2);
                    }
                }
            }
            "--max-av-skew-drift-ms" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<f64>().ok()) {
                    Some(v) => policy.max_av_skew_drift_ms = Some(v),
                    None => {
                        eprintln!("invalid --max-av-skew-drift-ms");
                        return ExitCode::from(2);
                    }
                }
            }
            a if a.starts_with('-') => {
                eprintln!("unknown option: {a}");
                usage(&prog);
                return ExitCode::from(2);
            }
            _ => positional.push(args[i].clone()),
        }
        i += 1;
    }

    if positional.len() != 1 {
        usage(&prog);
        return ExitCode::from(2);
    }
    let input = &positional[0];

    let data = match fs::read(input) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error reading {input}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();

    if audit_mode {
        if strict {
            if policy.max_jumps.is_none() {
                policy.max_jumps = Some(0);
            }
            if policy.max_pcr_jumps.is_none() {
                policy.max_pcr_jumps = Some(0);
            }
            if policy.max_continuity_errors.is_none() {
                policy.max_continuity_errors = Some(0);
            }
            policy.max_av_desyncs = Some(0);
        }
        let report = audit_mpegts(&data);
        let _ = writeln!(
            out,
            "verdict={} packets={} jumps={} pcr_jumps={} continuity_errors={} dropped={} av_desyncs={} findings={}",
            report.verdict.as_str(),
            report.packets,
            report.jump_count,
            report.pcr_jump_count,
            report.continuity_error_count,
            report.estimated_dropped_packets,
            report.av_desync_count,
            report.findings.len()
        );
        for p in &report.pids {
            let _ = writeln!(
                out,
                "pid=0x{:04x} role={} packets={} pes={} pcr={} typical={:?} jumps={} cc_err={}",
                p.pid,
                p.role.as_str(),
                p.packets,
                p.pes_samples,
                p.pcr_samples,
                p.typical_step_ticks,
                p.jumps,
                p.continuity_errors
            );
        }
        match evaluate_policy(&report, &policy) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(violations) => {
                for v in violations {
                    let _ = writeln!(out, "FAIL: {v}");
                }
                return ExitCode::FAILURE;
            }
        }
    }

    let events = match inspect_timeline(&data) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let _ = writeln!(
        out,
        "# packet_index\tbyte_offset\tpid\tpts\tdts\tpcr_base\tpcr_ext"
    );
    for ev in &events {
        let (pts, dts) = match &ev.pts_dts {
            Some(p) => (
                p.pts.map(|v| v.to_string()).unwrap_or_default(),
                p.dts.map(|v| v.to_string()).unwrap_or_default(),
            ),
            None => (String::new(), String::new()),
        };
        let (pcr_base, pcr_ext) = match &ev.pcr {
            Some(p) => (p.base.to_string(), p.extension.to_string()),
            None => (String::new(), String::new()),
        };
        let _ = writeln!(
            out,
            "{}\t{}\t0x{:04x}\t{}\t{}\t{}\t{}",
            ev.packet_index, ev.byte_offset, ev.pid, pts, dts, pcr_base, pcr_ext
        );
    }
    let _ = writeln!(out, "# events\t{}", events.len());
    let _ = writeln!(out, "# bytes\t{}", data.len());
    ExitCode::SUCCESS
}
