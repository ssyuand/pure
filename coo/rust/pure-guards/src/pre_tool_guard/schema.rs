//! Hook input/output schema normalization for Antigravity (`agy`), Claude Code, and OpenAI Codex.

use crate::pre_tool_guard::paths::{basename, norm_path};
use pure_common::json::{JsonValue, push_json_str};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookSchema {
    Agy,
    ClaudeCode,
    Codex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCall {
    ReadFile {
        path: String,
    },
    WriteFile {
        path: String,
        content: String,
    },
    EditFile {
        path: String,
        replacements: Vec<String>,
    },
    ApplyPatch {
        patch: String,
    },
    RunCommand {
        command_line: String,
    },
    Other {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedCall {
    pub tool_call: ToolCall,
    pub cwd: String,
}

impl ToolCall {
    pub fn is_guarded_for_config_errors(&self) -> bool {
        matches!(
            self,
            ToolCall::ReadFile { .. }
                | ToolCall::WriteFile { .. }
                | ToolCall::EditFile { .. }
                | ToolCall::ApplyPatch { .. }
                | ToolCall::RunCommand { .. }
        )
    }
}

/// Detects the harness wire schema.
///
/// - `agy`: `toolCall` object (or fallback for unrecognized/malformed payloads).
/// - `Codex`: `tool_name` + `tool_input` with Codex-exclusive tools (`exec_command`, `shell`,
///   `shell_command`, `apply_patch`), string `tool_input`, or Codex `turn_id` field.
/// - `ClaudeCode`: `tool_name` + object `tool_input` otherwise.
pub fn detect_schema(payload: &BTreeMap<String, JsonValue>) -> HookSchema {
    if payload.get("toolCall").is_some_and(|v| v.as_object().is_some()) {
        return HookSchema::Agy;
    }
    if let Some(tool_name) = payload.get("tool_name").and_then(JsonValue::as_str)
        && let Some(tool_input) = payload.get("tool_input")
    {
        let is_dict_or_str = matches!(tool_input, JsonValue::Object(_) | JsonValue::String(_));
        if is_dict_or_str {
            if matches!(
                tool_name,
                "exec_command" | "shell" | "shell_command" | "apply_patch"
            ) || matches!(tool_input, JsonValue::String(_))
                || payload.contains_key("turn_id")
            {
                return HookSchema::Codex;
            }
            return HookSchema::ClaudeCode;
        }
    }
    HookSchema::Agy
}

/// Quotes a single token identically to Python `shlex.quote`.
fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let all_safe = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if all_safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

/// Joins argv tokens identically to Python `shlex.join`.
pub fn shlex_join(tokens: &[&str]) -> String {
    tokens
        .iter()
        .map(|s| shlex_quote(s))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Converts a command string or argv list into a single shell command line string.
pub fn command_value_to_str(val: Option<&JsonValue>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(arr) = v.as_array()
        && !arr.is_empty()
        && arr.iter().all(|x| x.as_str().is_some())
    {
        let strs: Vec<&str> = arr.iter().filter_map(JsonValue::as_str).collect();
        let base = basename(strs[0]);
        if matches!(base, "sh" | "bash" | "dash" | "zsh") {
            for (idx, &tok) in strs.iter().enumerate().skip(1) {
                if (tok == "-c" || tok == "-lc") && idx + 1 < strs.len() {
                    return strs[idx + 1].to_string();
                }
            }
        }
        return shlex_join(&strs);
    }
    String::new()
}

/// Extracts `(target_path, added_lines)` tuples from Codex `apply_patch` text.
pub fn parse_apply_patch_sections(patch_text: &str) -> Vec<(String, Vec<String>)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur_path = String::new();
    let mut cur_added: Vec<String> = Vec::new();

    let flush = |sections: &mut Vec<(String, Vec<String>)>,
                 cur_path: &mut String,
                 cur_added: &mut Vec<String>| {
        if !cur_path.is_empty() {
            sections.push((std::mem::take(cur_path), std::mem::take(cur_added)));
        }
    };

    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix("*** Add File: ") {
            flush(&mut sections, &mut cur_path, &mut cur_added);
            cur_path = rest.trim().to_string();
            cur_added.clear();
        } else if let Some(rest) = line.strip_prefix("*** Update File: ") {
            flush(&mut sections, &mut cur_path, &mut cur_added);
            cur_path = rest.trim().to_string();
            cur_added.clear();
        } else if let Some(rest) = line.strip_prefix("*** Delete File: ") {
            flush(&mut sections, &mut cur_path, &mut cur_added);
            let del_path = rest.trim();
            if !del_path.is_empty() {
                sections.push((del_path.to_string(), Vec::new()));
            }
            cur_path.clear();
            cur_added.clear();
        } else if let Some(rest) = line.strip_prefix("*** Move to: ") {
            // Why: flush source path so source protected-path checks remain enforced,
            // then switch `cur_path` to the move destination so subsequent `+` lines are
            // secret-scanned under the destination path (blocking `.example` -> `.py` bypass).
            flush(&mut sections, &mut cur_path, &mut cur_added);
            let mv_path = rest.trim();
            if !mv_path.is_empty() {
                cur_path = mv_path.to_string();
                cur_added.clear();
            }
        } else if line.starts_with("*** End Patch") {
            flush(&mut sections, &mut cur_path, &mut cur_added);
            cur_path.clear();
            cur_added.clear();
        } else if !cur_path.is_empty() && line.starts_with('+') && !line.starts_with("+++") {
            cur_added.push(line[1..].to_string());
        }
    }
    flush(&mut sections, &mut cur_path, &mut cur_added);
    sections
}

fn json_val_to_str(val: Option<&JsonValue>) -> String {
    match val {
        None | Some(JsonValue::Null) => String::new(),
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Bool(b)) => if *b { "True" } else { "" }.to_string(),
        Some(other) => {
            let s = pure_common::json::to_json_compact(other);
            if s == "0" || s == "[]" || s == "{}" {
                String::new()
            } else {
                s
            }
        }
    }
}

fn extract_cwd(
    payload: &BTreeMap<String, JsonValue>,
    args: Option<&BTreeMap<String, JsonValue>>,
) -> String {
    let raw = payload
        .get("cwd")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            args.and_then(|a| {
                a.get("Cwd")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        a.get("cwd")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.trim().is_empty())
                    })
            })
        });
    match raw {
        Some(s) => norm_path(s, ""),
        None => String::new(),
    }
}

/// Normalizes an `agy`, Claude Code, or Codex payload into a canonical `NormalizedCall`.
pub fn normalize_tool_call(payload: &BTreeMap<String, JsonValue>) -> Option<NormalizedCall> {
    if let Some(tc) = payload.get("toolCall").and_then(JsonValue::as_object) {
        let name = json_val_to_str(tc.get("name"));
        let args = tc.get("args").and_then(JsonValue::as_object)?;
        let cwd = extract_cwd(payload, Some(args));
        let tool_call = match name.as_str() {
            "read_file" => ToolCall::ReadFile {
                path: json_val_to_str(args.get("Path")),
            },
            "write_file" => ToolCall::WriteFile {
                path: json_val_to_str(args.get("Path")),
                content: json_val_to_str(args.get("Content")),
            },
            "edit_file" => {
                let mut replacements = vec![json_val_to_str(args.get("Replacement"))];
                if let Some(edits) = args.get("Edits").and_then(JsonValue::as_array) {
                    for ed in edits {
                        if let Some(ed_obj) = ed.as_object() {
                            replacements.push(json_val_to_str(ed_obj.get("Replacement")));
                        }
                    }
                }
                ToolCall::EditFile {
                    path: json_val_to_str(args.get("Path")),
                    replacements,
                }
            }
            "apply_patch" => ToolCall::ApplyPatch {
                patch: json_val_to_str(args.get("Patch")),
            },
            "run_command" => ToolCall::RunCommand {
                command_line: json_val_to_str(args.get("CommandLine")),
            },
            _ => ToolCall::Other { name },
        };
        return Some(NormalizedCall { tool_call, cwd });
    }

    let tool_name = payload.get("tool_name").and_then(JsonValue::as_str)?;
    let tool_input = payload.get("tool_input")?;

    if let Some(ti_str) = tool_input.as_str() {
        if tool_name == "apply_patch" {
            let cwd = extract_cwd(payload, None);
            return Some(NormalizedCall {
                tool_call: ToolCall::ApplyPatch {
                    patch: ti_str.to_string(),
                },
                cwd,
            });
        }
        return None;
    }

    let ti = tool_input.as_object()?;
    let mut cwd = extract_cwd(payload, None);
    let tool_call = match tool_name {
        "Bash" => ToolCall::RunCommand {
            command_line: command_value_to_str(ti.get("command")),
        },
        "exec_command" | "shell" | "shell_command" => {
            if let Some(wd) = ti
                .get("workdir")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                cwd = norm_path(wd, "");
            }
            let cmd = if ti.contains_key("cmd") {
                ti.get("cmd")
            } else {
                ti.get("command")
            };
            ToolCall::RunCommand {
                command_line: command_value_to_str(cmd),
            }
        }
        "apply_patch" => {
            let raw_patch = ti
                .get("input")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| ti.get("patch").and_then(JsonValue::as_str))
                .unwrap_or("");
            ToolCall::ApplyPatch {
                patch: raw_patch.to_string(),
            }
        }
        "Read" => ToolCall::ReadFile {
            path: json_val_to_str(ti.get("file_path")),
        },
        "Write" => ToolCall::WriteFile {
            path: json_val_to_str(ti.get("file_path")),
            content: json_val_to_str(ti.get("content")),
        },
        "Edit" => ToolCall::EditFile {
            path: json_val_to_str(ti.get("file_path")),
            replacements: vec![json_val_to_str(ti.get("new_string"))],
        },
        "MultiEdit" => {
            let replacements = ti
                .get("edits")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_object)
                        .map(|ed| json_val_to_str(ed.get("new_string")))
                        .collect()
                })
                .unwrap_or_default();
            ToolCall::EditFile {
                path: json_val_to_str(ti.get("file_path")),
                replacements,
            }
        }
        _ => return None,
    };

    Some(NormalizedCall { tool_call, cwd })
}

/// Extracts `(target_path, cwd)` for Claude Code `PreToolUse` file-targeting tools when `--adr-context` is enabled.
/// Returns `None` for non-Claude schemas, non-`PreToolUse` events, or non-file tools.
pub fn extract_claude_adr_target_path(
    payload: &BTreeMap<String, JsonValue>,
    schema: HookSchema,
) -> Option<(String, String)> {
    if schema != HookSchema::ClaudeCode {
        return None;
    }
    if let Some(ev) = payload.get("hook_event_name").and_then(JsonValue::as_str)
        && ev != "PreToolUse"
    {
        return None;
    }
    let tool_name = payload.get("tool_name").and_then(JsonValue::as_str)?;
    let ti = payload.get("tool_input").and_then(JsonValue::as_object)?;
    let raw_path = match tool_name {
        "Write" | "Edit" | "MultiEdit" | "Read" => ti.get("file_path").and_then(JsonValue::as_str),
        "NotebookEdit" => ti
            .get("notebook_path")
            .and_then(JsonValue::as_str)
            .or_else(|| ti.get("file_path").and_then(JsonValue::as_str)),
        _ => None,
    }?;
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cwd = extract_cwd(payload, None);
    Some((trimmed.to_string(), cwd))
}

/// Serializes the hook decision to stdout string (empty string for Claude/Codex allow without ADR context).
pub fn format_hook_output(
    schema: HookSchema,
    allow: bool,
    reason: &str,
    additional_context: Option<&str>,
) -> String {
    match schema {
        HookSchema::Agy => {
            // CRITICAL INVARIANT: NEVER emit hookSpecificOutput or additionalContext on agy!
            let mut out = String::with_capacity(64 + reason.len());
            out.push_str("{\"decision\":");
            push_json_str(&mut out, if allow { "allow" } else { "deny" });
            if !reason.is_empty() {
                out.push_str(",\"reason\":");
                push_json_str(&mut out, reason);
            }
            out.push_str("}\n");
            out
        }
        HookSchema::Codex => {
            // CRITICAL INVARIANT: NEVER emit additionalContext on Codex!
            if allow {
                String::new()
            } else {
                format_claude_codex_deny(reason)
            }
        }
        HookSchema::ClaudeCode => {
            if !allow {
                // CRITICAL INVARIANT: NEVER let --adr-context override a deny decision!
                format_claude_codex_deny(reason)
            } else if let Some(ctx) = additional_context.filter(|c| !c.trim().is_empty()) {
                let mut out = String::with_capacity(96 + ctx.len());
                out.push_str(
                    "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"additionalContext\":",
                );
                push_json_str(&mut out, ctx);
                out.push_str("}}\n");
                out
            } else {
                String::new()
            }
        }
    }
}

fn format_claude_codex_deny(reason: &str) -> String {
    let mut out = String::with_capacity(128 + reason.len());
    out.push_str(
        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":",
    );
    push_json_str(&mut out, reason);
    out.push_str("}}\n");
    out
}
