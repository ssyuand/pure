use pure_yt_read::{
    DEFAULT_MAX_FRAMES, DEFAULT_STT_MODEL, build_result, format_pretty, run_selftest,
};
use std::env;

fn print_usage() {
    eprintln!(
        "usage: yt-read [--selftest] [--max-frames N] [--out-dir DIR] [--no-frames] [--no-gemini-audio] [--no-stt] [--stt-model M] <url>"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        std::process::exit(2);
    }
    let mut url: Option<String> = None;
    let mut max_frames = DEFAULT_MAX_FRAMES;
    let mut out_dir: Option<String> = None;
    let mut no_frames = false;
    let mut no_gemini_audio = false;
    let mut no_stt = false;
    let mut stt_model = DEFAULT_STT_MODEL.to_string();
    let mut selftest = false;

    let mut i = 0;
    while i < args.len() {
        let t = &args[i];
        match t.as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "--selftest" => {
                selftest = true;
                i += 1;
            }
            "--no-frames" => {
                no_frames = true;
                i += 1;
            }
            "--no-gemini-audio" => {
                no_gemini_audio = true;
                i += 1;
            }
            "--no-stt" => {
                no_stt = true;
                i += 1;
            }
            "--max-frames" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: missing value for --max-frames");
                    std::process::exit(2);
                };
                max_frames = match v.parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => {
                        eprintln!("error: --max-frames must be >= 1");
                        std::process::exit(2);
                    }
                };
                i += 2;
            }
            "--out-dir" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: missing value for --out-dir");
                    std::process::exit(2);
                };
                out_dir = Some(v.clone());
                i += 2;
            }
            "--stt-model" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: missing value for --stt-model");
                    std::process::exit(2);
                };
                if v.trim().is_empty() {
                    eprintln!("error: --stt-model must be non-empty");
                    std::process::exit(2);
                }
                stt_model = v.trim().to_string();
                i += 2;
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown argument: {other}");
                std::process::exit(2);
            }
            pos => {
                if url.is_some() {
                    eprintln!("error: unexpected positional argument: {pos}");
                    std::process::exit(2);
                }
                url = Some(pos.to_string());
                i += 1;
            }
        }
    }

    if selftest {
        std::process::exit(run_selftest());
    }
    let Some(u) = url else {
        eprintln!("error: URL is required unless --selftest is given");
        std::process::exit(2);
    };
    let (res, rc) = build_result(&u, max_frames, out_dir.as_deref(), no_frames, no_stt, &stt_model, no_gemini_audio);
    println!("{}", format_pretty(&res));
    std::process::exit(rc);
}
