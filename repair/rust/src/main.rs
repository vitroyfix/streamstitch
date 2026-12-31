//! Repair MPEG-TS timestamp jumps (tsfix), optionally remuxing directly to MP4
//! using the pure-Rust ISO BMFF muxer (zero FFmpeg).
//!
//! Usage:
//!   repair-rust <input.ts> <output.ts>
//!   repair-rust --mp4 <input.ts> <output.mp4>
//!   repair-rust --remux-only <input.ts> <output.mp4>

use std::env;
use std::fs;
use std::process::ExitCode;

use stream_core::{fix_timestamps, remux_ts_to_mp4, repair_and_remux_mp4};

fn usage(prog: &str) {
    eprintln!("Usage:");
    eprintln!("  {prog} <input.ts> <output.ts>             Repair TS timestamps in place");
    eprintln!("  {prog} --mp4 <input.ts> <output.mp4>      Repair TS and remux to MP4 (zero FFmpeg)");
    eprintln!("  {prog} --remux-only <input.ts> <out.mp4>  Remux TS to MP4 without repair");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "repair-rust".into());
    if args.len() < 3 || args.iter().any(|a| a == "-h" || a == "--help") {
        usage(&prog);
        return ExitCode::from(2);
    }

    let mut mp4_mode = false;
    let mut remux_only = false;
    let mut positional: Vec<String> = Vec::new();
    for arg in &args[1..] {
        match arg.as_str() {
            "--mp4" => mp4_mode = true,
            "--remux-only" => remux_only = true,
            a if a.starts_with('-') => {
                eprintln!("unknown option: {a}");
                usage(&prog);
                return ExitCode::from(2);
            }
            _ => positional.push(arg.clone()),
        }
    }
    if positional.len() != 2 {
        usage(&prog);
        return ExitCode::from(2);
    }
    let input = &positional[0];
    let output = &positional[1];

    let mut data = match fs::read(input) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error reading {input}: {e}");
            return ExitCode::FAILURE;
        }
    };

    if remux_only {
        let mp4 = match remux_ts_to_mp4(&data) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("error remuxing {input}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = fs::write(output, &mp4) {
            eprintln!("error writing {output}: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("remuxed in_bytes={} out_bytes={}", data.len(), mp4.len());
        return ExitCode::SUCCESS;
    }

    if mp4_mode {
        let (mp4, stats) = match repair_and_remux_mp4(&data) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = fs::write(output, &mp4) {
            eprintln!("error writing {output}: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!(
            "packets={} pes_timestamps={} jumps={} final_offset={} pcrs_adjusted={} continuity_errors={} out_bytes={}",
            stats.packets,
            stats.pes_timestamps,
            stats.jumps,
            stats.final_offset,
            stats.pcrs_adjusted,
            stats.continuity_errors,
            mp4.len()
        );
        return ExitCode::SUCCESS;
    }

    let stats = match fix_timestamps(&mut data) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = fs::write(output, &data) {
        eprintln!("error writing {output}: {e}");
        return ExitCode::FAILURE;
    }

    eprintln!(
        "packets={} pes_timestamps={} jumps={} final_offset={} pcrs_adjusted={} continuity_errors={} out_bytes={}",
        stats.packets,
        stats.pes_timestamps,
        stats.jumps,
        stats.final_offset,
        stats.pcrs_adjusted,
        stats.continuity_errors,
        data.len()
    );
    ExitCode::SUCCESS
}
