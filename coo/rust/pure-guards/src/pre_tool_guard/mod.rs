//! Native zero-dependency Rust `PreToolUse` hook guard (`agy` + Claude Code + Codex CLI).
//!
//! 100% security and behavioral parity with `pre-tool-guard.py`, plus opt-in `--adr-context`
//! in-process ADR context injection strictly for Claude Code `PreToolUse` allow decisions.

pub mod adr_ctx;
pub mod config;
pub mod paths;
pub mod reply_lint;
pub mod schema;
pub mod secrets;
pub mod selftest;
pub mod shell;

use config::load_protected_rules_checked;
use paths::match_protected_path;
use pure_common::json::{self, JsonValue};
use pure_reply_lint::BannedTerm;
use reply_lint::check_pure_discord_send_with_banned;
use schema::{
    HookSchema, ToolCall, detect_schema, format_hook_output, normalize_tool_call,
    parse_apply_patch_sections,
};
use secrets::check_secrets;
use shell::{check_env_override, check_protected_command, strip_line_continuations};
use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read, Write};
use std::path::Path;

const MAX_STDIN_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub kind: DecisionKind,
    pub reason: String,
}

impl Decision {
    pub fn allow() -> Self {
        Self {
            kind: DecisionKind::Allow,
            reason: String::new(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            kind: DecisionKind::Deny,
            reason: reason.into(),
        }
    }

    pub fn is_allow(&self) -> bool {
        self.kind == DecisionKind::Allow
    }

    pub fn as_str(&self) -> &'static str {
        match self.kind {
            DecisionKind::Allow => "allow",
            DecisionKind::Deny => "deny",
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct EvalOptions<'a> {
    pub protected_paths_file: Option<&'a Path>,
    pub banned_terms_override: Option<&'a [BannedTerm]>,
    pub adr_context: bool,
}

/// Evaluates a parsed JSON object payload against all security & lint guard layers.
pub fn evaluate_payload_with_opts(
    payload: &BTreeMap<String, JsonValue>,
    opts: EvalOptions<'_>,
) -> Decision {
    let Some(normalized) = normalize_tool_call(payload) else {
        return Decision::allow();
    };

    let loaded = load_protected_rules_checked(opts.protected_paths_file);
    if !loaded.config_errors.is_empty() && normalized.tool_call.is_guarded_for_config_errors() {
        return Decision::deny(format!(
            "protected-paths config invalid (fail-closed): {} | fix=repair ~/.config/pure/protected-paths.json",
            loaded.config_errors[0]
        ));
    }

    let cwd = normalized.cwd.as_str();
    let rules = &loaded.rules;

    match normalized.tool_call {
        ToolCall::ReadFile { path } => {
            if !rules.is_empty()
                && let Some((hit_path, reason)) =
                    match_protected_path(&path, rules, false, true, cwd)
            {
                return Decision::deny(format!(
                    "blocked read_file on protected path {hit_path}: {reason}"
                ));
            }
            Decision::allow()
        }
        ToolCall::WriteFile { path, content } => {
            if !rules.is_empty()
                && let Some((hit_path, reason)) =
                    match_protected_path(&path, rules, false, false, cwd)
            {
                return Decision::deny(format!(
                    "blocked write_file on protected path {hit_path}: {reason}"
                ));
            }
            if let Some(reason) = check_secrets(&path, &[content.as_str()]) {
                return Decision::deny(reason);
            }
            Decision::allow()
        }
        ToolCall::EditFile { path, replacements } => {
            if !rules.is_empty()
                && let Some((hit_path, reason)) =
                    match_protected_path(&path, rules, false, false, cwd)
            {
                return Decision::deny(format!(
                    "blocked edit_file on protected path {hit_path}: {reason}"
                ));
            }
            let refs: Vec<&str> = replacements.iter().map(String::as_str).collect();
            if let Some(reason) = check_secrets(&path, &refs) {
                return Decision::deny(reason);
            }
            Decision::allow()
        }
        ToolCall::ApplyPatch { patch } => {
            if patch.trim().is_empty() {
                return Decision::allow();
            }
            // Why: Codex apply_patch payloads may omit `cwd`, so fall back to process cwd for relative targets.
            let patch_cwd = if !cwd.is_empty() {
                cwd.to_string()
            } else {
                env::current_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            };
            for (target_path, added_lines) in parse_apply_patch_sections(&patch) {
                if !rules.is_empty()
                    && let Some((hit_path, reason)) =
                        match_protected_path(&target_path, rules, false, false, &patch_cwd)
                {
                    return Decision::deny(format!(
                        "blocked apply_patch on protected path {hit_path}: {reason}"
                    ));
                }
                if !added_lines.is_empty() {
                    let joined = added_lines.join("\n");
                    if let Some(reason) = check_secrets(&target_path, &[joined.as_str()]) {
                        return Decision::deny(reason);
                    }
                }
            }
            Decision::allow()
        }
        ToolCall::RunCommand { command_line } => {
            if !loaded.regex_errors.is_empty() {
                return Decision::deny(format!(
                    "protected-paths regex invalid (fail-closed): {} | fix=repair blocked_bash_regexes in ~/.config/pure/protected-paths.json",
                    loaded.regex_errors[0]
                ));
            }
            let normalized_cmd = strip_line_continuations(&command_line);
            // Block runtime reply-lint env override bypasses even when no protected-paths rules exist.
            if let Some(reason) = check_env_override(&normalized_cmd) {
                return Decision::deny(reason);
            }
            if !rules.is_empty()
                && let Some(prot_reason) = check_protected_command(&normalized_cmd, rules, 0, cwd)
            {
                return Decision::deny(prot_reason);
            }
            if let Some(reason) =
                check_pure_discord_send_with_banned(&command_line, cwd, opts.banned_terms_override)
            {
                return Decision::deny(reason);
            }
            Decision::allow()
        }
        ToolCall::Other { .. } => Decision::allow(),
    }
}

/// Evaluates raw stdin JSON text and produces the exact wire-formatted stdout string.
/// Fails open (`{"decision":"allow"}\n`) on empty, non-UTF8, malformed, or non-object JSON.
pub fn evaluate_raw_input(raw: &str, opts: EvalOptions<'_>) -> String {
    if raw.trim().is_empty() {
        return format_hook_output(HookSchema::Agy, true, "", None);
    }
    let Ok(val) = json::parse(raw) else {
        return format_hook_output(HookSchema::Agy, true, "", None);
    };
    let Some(payload) = val.as_object() else {
        return format_hook_output(HookSchema::Agy, true, "", None);
    };
    let schema = detect_schema(payload);
    let decision = evaluate_payload_with_opts(payload, opts);

    let additional_ctx = if opts.adr_context && decision.is_allow() && schema == HookSchema::ClaudeCode
    {
        adr_ctx::resolve_claude_adr_context(payload, schema)
    } else {
        None
    };

    format_hook_output(
        schema,
        decision.is_allow(),
        &decision.reason,
        additional_ctx.as_deref(),
    )
}

/// CLI entrypoint for `pure-pre-tool-guard`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut adr_context = false;
    for arg in args {
        match arg.as_str() {
            "--selftest" => return selftest::run_selftest(),
            "--adr-context" => adr_context = true,
            "-h" | "--help" => {
                println!(
                    "usage: pure-pre-tool-guard [--adr-context] [--selftest]\n\n\
                     Reads a PreToolUse hook JSON payload (agy, Claude Code, or Codex CLI) on stdin.\n\
                     --adr-context  Opt-in in-process ADR context injection (Claude Code PreToolUse allow ONLY).\n\
                     --selftest     Run built-in parity and security self-tests."
                );
                return 0;
            }
            other => {
                eprintln!("pure-pre-tool-guard: unknown argument: {other}");
                return 2;
            }
        }
    }

    let mut bytes = Vec::new();
    let out = match io::stdin()
        .take((MAX_STDIN_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
    {
        Ok(_) if bytes.len() <= MAX_STDIN_BYTES => match String::from_utf8(bytes) {
            Ok(raw) => evaluate_raw_input(
                &raw,
                EvalOptions {
                    protected_paths_file: None,
                    banned_terms_override: None,
                    adr_context,
                },
            ),
            Err(_) => format_hook_output(HookSchema::Agy, true, "", None),
        },
        _ => format_hook_output(HookSchema::Agy, true, "", None),
    };

    if !out.is_empty() {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(out.as_bytes());
        let _ = stdout.flush();
    }
    0
}
