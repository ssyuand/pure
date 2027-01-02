//! High-confidence credential/webhook literal detector using `pure_common::regex::Regex`.

use pure_common::regex::Regex;
use std::sync::OnceLock;

struct CompiledSecrets {
    skip_path: Regex,
    patterns: Vec<(&'static str, Regex)>,
}

fn compiled_secrets() -> &'static CompiledSecrets {
    static CELL: OnceLock<CompiledSecrets> = OnceLock::new();
    CELL.get_or_init(|| {
        let skip_path = Regex::new(
            r"(?:pre-tool-guard\.py|check-worktree-isolation\.py|hygiene\.rs|ops-eval\.py|\.example$)",
        )
        .expect("valid SKIP_PATH_RE");
        let raw: &[(&'static str, &'static str)] = &[
            (
                "discord_webhook",
                r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}",
            ),
            (
                "discord_bot_token",
                r"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b",
            ),
            ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
            ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
            ("sk_api_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"),
        ];
        let patterns = raw
            .iter()
            .map(|&(kind, pat)| (kind, Regex::new(pat).expect("valid SECRET_PATTERN")))
            .collect();
        CompiledSecrets {
            skip_path,
            patterns,
        }
    })
}

/// Checks outgoing write/edit/patch text for high-confidence secret literals.
/// Never echoes the secret value in the returned deny reason.
pub fn check_secrets(path_str: &str, texts: &[&str]) -> Option<String> {
    let cs = compiled_secrets();
    if !path_str.is_empty() && cs.skip_path.is_match(path_str) {
        return None;
    }
    let target_label = if path_str.is_empty() {
        "file write"
    } else {
        path_str
    };
    for &txt in texts {
        if txt.is_empty() {
            continue;
        }
        for (kind, rx) in &cs.patterns {
            if rx.is_match(txt) {
                return Some(format!(
                    "blocked potential {kind} literal in {target_label} (value redacted) | fix=use env var or secret file (0600)"
                ));
            }
        }
    }
    None
}
