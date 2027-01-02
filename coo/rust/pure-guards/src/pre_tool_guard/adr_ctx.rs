//! Opt-in in-process `pure-adr` context resolver strictly for Claude Code `PreToolUse` allow decisions.

use crate::pre_tool_guard::paths::norm_path;
use crate::pre_tool_guard::schema::{HookSchema, extract_claude_adr_target_path};
use pure_common::json::JsonValue;
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

/// Finds the nearest enclosing git repository root (`.git` dir or worktree `.git` file)
/// that contains a `docs/adr` directory.
fn find_git_repo_with_adr(target: &Path) -> Option<PathBuf> {
    let mut cur = if target.is_dir() {
        Some(target)
    } else {
        target.parent()
    };
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if dir.join(".git").exists() {
            if dir.join("docs/adr").is_dir() {
                return Some(dir.to_path_buf());
            }
            // Stop at the nearest git root so we never walk out into an unrelated parent git repo.
            return None;
        }
        cur = dir.parent();
    }
    None
}

/// Resolves concise ADR context for an allowed Claude Code `PreToolUse` file-targeting tool.
///
/// Always fails open (`None`) when:
/// - `schema != HookSchema::ClaudeCode` (NEVER emits on `agy` or `Codex`)
/// - Tool is not a file-targeting tool (`Write`, `Edit`, `MultiEdit`, `Read`, `NotebookEdit`)
/// - Target path is outside any git repo with `docs/adr/`
/// - `pure_adr::search::context_repo` returns an error or zero matches (zero noise!)
pub fn resolve_claude_adr_context(
    payload: &BTreeMap<String, JsonValue>,
    schema: HookSchema,
) -> Option<String> {
    let (raw_path, payload_cwd) = extract_claude_adr_target_path(payload, schema)?;
    let effective_cwd = if !payload_cwd.is_empty() {
        payload_cwd
    } else {
        env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let normalized = norm_path(&raw_path, &effective_cwd);
    let target_path = Path::new(&normalized);
    if !target_path.is_absolute() {
        return None;
    }
    let repo_root = find_git_repo_with_adr(target_path)?;
    let ctx = pure_adr::search::context_repo(&repo_root, &[normalized], &[], None, None, 5).ok()?;
    let text = ctx.format_text();
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}
