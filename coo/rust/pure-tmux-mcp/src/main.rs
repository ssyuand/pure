use pure_tmux_mcp::handle_line;
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(resp) = handle_line(&line) {
            let _ = writeln!(out, "{resp}");
            let _ = out.flush();
        }
    }
}
