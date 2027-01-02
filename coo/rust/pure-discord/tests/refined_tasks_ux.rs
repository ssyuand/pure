use pure_discord::config::Config;
use pure_discord::daemon::{HealthTelemetry, MessageAction, process_message_create};
use pure_discord::json;
use pure_discord::quick_cmd::{
    AcceptanceItem, LedgerRead, QuickCmd, load_tasks_ledger, parse_quick_cmd,
    render_quick_cmd_with_paths, render_task_show, render_task_show_at, render_task_tree,
    render_tasks,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "pure-discord-refined-ux-{label}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_cfg(dir: &std::path::Path) -> Config {
    let mut cfg = Config::with_channel_id(dir, "555666777".to_string());
    cfg.owner_user_id = "111222333".to_string();
    cfg.allowed_user_ids.insert("111222333".to_string());
    cfg
}

fn assert_clean_discord_reply(out: &str, label: &str) {
    assert!(
        out.chars().count() <= 1800,
        "{label}: exceeded 1800 chars ({}): {out}",
        out.chars().count()
    );
    assert!(
        !out.contains('|'),
        "{label}: unexpected ASCII pipe in out={out}"
    );
    let issues = pure_reply_lint::lint_text(out, "quick_cmd_task");
    assert!(
        issues.is_empty(),
        "{label}: pure_reply_lint issues={issues:?}\nout={out}"
    );
}

#[test]
fn load_tasks_ledger_replays_openspec_add_set_and_tolerates_malformed_optionals() {
    let dir = temp_dir("openspec-replay");
    let ledger = dir.join("tasks.jsonl");
    let lines = [
        r#"{"op":"add","id":"t-spec","title":"Initial title","status":"backlog","repo":"pure","priority":"p2","goal":"Old goal","scope":"Old scope","why":"Owner asked","note":"Initial note","adr":"ADR-0001","depends_on":["dep-a","  ","dep-a",123],"acceptance":["plain string item",{"text":"structured item","done":true},{"text":"  ","done":false},42],"ts":"2027-01-01T10:00:00Z"}"#,
        r#"{"op":"set","id":"t-spec","title":"Refined title","status":"open","priority":"p1","repo":"pure-core","goal":"New goal","scope":"New scope","why":"Updated reason","note":"Updated note","adr_ref":"ADR-0002","depends_on":["dep-a","dep-b"],"acceptance":[{"text":"Step one","done":true},{"text":"Step two","done":false}],"ts":"2027-01-01T12:30:00Z"}"#,
        // Malformed optional fields on a subsequent set must be tolerated without erasing valid fields.
        r#"{"op":"set","id":"t-spec","goal":123,"scope":["bad"],"depends_on":"not-array","acceptance":true,"adr":999,"ts":"2027-01-01T13:00:00Z"}"#,
        // Clearing optional fields with null/empty works cleanly.
        r#"{"op":"add","id":"t-clear","title":"Clearable","status":"backlog","goal":"Temp","adr":"ADR-0003","depends_on":["t-spec"],"acceptance":["a"],"ts":"2027-01-01T11:00:00Z"}"#,
        r#"{"op":"set","id":"t-clear","goal":null,"adr_ref":null,"depends_on":[],"acceptance":[],"ts":"2027-01-01T11:05:00Z"}"#,
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let tasks = match load_tasks_ledger(&ledger) {
        LedgerRead::Ok(v) => v,
        other => panic!("expected Ok, got {other:?}"),
    };
    assert_eq!(tasks.len(), 2);

    let spec = &tasks[0];
    assert_eq!(spec.id, "t-spec");
    assert_eq!(spec.title, "Refined title");
    assert_eq!(spec.status, "open");
    assert_eq!(spec.priority, "p1");
    assert_eq!(spec.repo, "pure-core");
    assert_eq!(spec.goal, "New goal");
    assert_eq!(spec.scope, "New scope");
    assert_eq!(spec.why, "Updated reason");
    assert_eq!(spec.note, "Updated note");
    assert_eq!(spec.adr, "ADR-0002");
    assert_eq!(spec.created_ts, "2027-01-01T10:00:00Z");
    assert_eq!(spec.updated_ts, "2027-01-01T13:00:00Z");
    assert_eq!(spec.depends_on, vec!["dep-a", "dep-b"]);
    assert_eq!(
        spec.acceptance,
        vec![
            AcceptanceItem {
                text: "Step one".to_string(),
                done: true,
            },
            AcceptanceItem {
                text: "Step two".to_string(),
                done: false,
            },
        ]
    );

    let cleared = &tasks[1];
    assert_eq!(cleared.id, "t-clear");
    assert!(cleared.goal.is_empty());
    assert!(cleared.adr.is_empty());
    assert!(cleared.depends_on.is_empty());
    assert!(cleared.acceptance.is_empty());
    assert_eq!(cleared.created_ts, "2027-01-01T11:00:00Z");
    assert_eq!(cleared.updated_ts, "2027-01-01T11:05:00Z");

    // Plain string acceptance tolerance on add without subsequent set.
    let plain_ledger = dir.join("plain.jsonl");
    fs::write(
        &plain_ledger,
        r#"{"op":"add","id":"t-plain","title":"Plain acc","status":"open","acceptance":["item A",{"text":"item B"}],"ts":"2027-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let LedgerRead::Ok(plain_tasks) = load_tasks_ledger(&plain_ledger) else {
        panic!("expected Ok");
    };
    assert_eq!(
        plain_tasks[0].acceptance,
        vec![
            AcceptanceItem {
                text: "item A".to_string(),
                done: false,
            },
            AcceptanceItem {
                text: "item B".to_string(),
                done: false,
            },
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_quick_cmd_supports_tree_and_show_and_rejects_ambiguous_or_unsafe_inputs() {
    for (input, expected) in [
        ("task tree", QuickCmd::TaskTree),
        ("!task tree", QuickCmd::TaskTree),
        ("TASK   TREE", QuickCmd::TaskTree),
        ("  !Task  tree \n", QuickCmd::TaskTree),
        ("任務樹", QuickCmd::TaskTree),
        ("依賴樹", QuickCmd::TaskTree),
        ("task 1", QuickCmd::TaskShow("1".to_string())),
        ("!task 12", QuickCmd::TaskShow("12".to_string())),
        ("task 999", QuickCmd::TaskShow("999".to_string())),
        ("任務 2", QuickCmd::TaskShow("2".to_string())),
        (
            "task pure-discord-1",
            QuickCmd::TaskShow("pure-discord-1".to_string()),
        ),
        (
            "!task ax18-backup",
            QuickCmd::TaskShow("ax18-backup".to_string()),
        ),
        (
            "任務 pure-discord-refined",
            QuickCmd::TaskShow("pure-discord-refined".to_string()),
        ),
        ("task show foo", QuickCmd::TaskShow("foo".to_string())),
        ("!task show 1", QuickCmd::TaskShow("1".to_string())),
        (
            "TASK  SHOW  pure-discord-1",
            QuickCmd::TaskShow("pure-discord-1".to_string()),
        ),
    ] {
        assert_eq!(parse_quick_cmd(input), Some(expected), "input={input:?}");
    }

    for neg in [
        "task list",
        "my task",
        "task?",
        "!tasks",
        "task\nstatus",
        "任務清單",
        "看一下進度",
        "task list please",
        "task 0",
        "task 01",
        "task 1000",
        "task done",
        "task -bad",
        "task -x",
        "task bad-",
        "task ../x",
        "task a/b",
        "task show ../x",
        "task show a/b",
        "task show a b",
        "task show",
        "task\ntree",
        "task\t1",
        "task tree extra",
        "任務 0",
        "任務 清單",
        "task pure_underscore_only",
    ] {
        assert_eq!(parse_quick_cmd(neg), None, "neg={neg:?}");
    }
}

#[test]
fn render_tasks_shows_openspec_cards_checklist_blocked_note_redacts_and_degrades_within_1800() {
    let dir = temp_dir("render-openspec");
    let ledger = dir.join("tasks.jsonl");
    let fake_sk = ["sk", "-openspec0123456789abcdef"].concat();
    let fake_tok = "tok9876543210fedcba987654";
    let fake_lan = ["192", "168", "10", "25"].join(".");
    let fake_cgnat = ["100", "64", "9", "8"].join(".");

    let lines = [
        r#"{"op":"add","id":"dep-done-01","title":"Completed prereq","status":"done","repo":"pure","ts":"2027-01-01T01:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"dep-pending-01","title":"Pending prereq task","status":"backlog","repo":"pure","ts":"2027-01-01T02:00:00Z"}"#.to_string(),
        format!(
            r#"{{"op":"add","id":"t-open-secret-id","title":"Upgrade Discord task view | v2","status":"open","repo":"pure","priority":"p1","goal":"Deliver structured view without leaking {fake_sk} or {fake_lan}","scope":"quick_cmd.rs\u000bBearer\u000b{fake_tok} | tests","adr":"ADR-0002","depends_on":["dep-done-01","dep-pending-01"],"acceptance":[{{"text":"Parse OpenSpec fields","done":true}},{{"text":"Redact {fake_cgnat} safely","done":false}},{{"text":"Render tree view","done":false}},{{"text":"Render detail view","done":false}},{{"text":"Add integration tests","done":false}},{{"text":"Sixth hidden item","done":false}}],"ts":"2027-01-01T03:00:00Z"}}"#
        ),
        format!(
            r#"{{"op":"add","id":"t-blocked-01","title":"Owner decision needed","status":"blocked_owner","repo":"hermes","why":"Waiting on router {fake_lan} choice | option A or B","note":"Fallback note","ts":"2027-01-01T04:00:00Z"}}"#
        ),
        r#"{"op":"add","id":"t-blocked-02","title":"Second decision","status":"blocked_owner","repo":"Taiwan-proxy","note":"Uses note when why absent","ts":"2027-01-01T05:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-queued-01","title":"Queued with ready deps","status":"backlog","repo":"pure","depends_on":["dep-done-01"],"acceptance":[{"text":"A","done":true},{"text":"B","done":false}],"ts":"2027-01-01T06:00:00Z"}"#.to_string(),
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let out = render_tasks(&ledger);
    assert_clean_discord_reply(&out, "render_tasks openspec");

    // Structured WIP OpenSpec fields.
    assert!(out.contains("正在做（1 件）"), "out={out}");
    assert!(out.contains("〔1/6〕"), "missing progress badge: {out}");
    assert!(out.contains("〔卡前置〕"), "missing blocked-dep badge: {out}");
    assert!(out.contains("  目標："), "missing goal line: {out}");
    assert!(out.contains("  範圍："), "missing scope line: {out}");
    assert!(
        out.contains("  前置：等：Pending prereq task"),
        "expected dep title, got: {out}"
    );
    assert!(out.contains("  決策：ADR-0002"), "missing ADR line: {out}");
    assert!(out.contains("  ✓ Parse OpenSpec fields"), "missing done check: {out}");
    assert!(out.contains("  ○ Redact [REDACTED_IP] safely"), "missing open check: {out}");
    assert!(out.contains("  …其餘 1 項驗收"), "missing >5 checklist cap: {out}");
    assert!(!out.contains("Sixth hidden item"), "6th item should be folded: {out}");

    // Blocked owner explanation lines (prefer why over note; fallback to note).
    assert!(out.contains("等你決定（2 件）"), "out={out}");
    assert!(out.contains("  說明：Waiting on router [REDACTED_IP]"), "out={out}");
    assert!(!out.contains("Fallback note"), "why should win over note: {out}");
    assert!(out.contains("  說明：Uses note when why absent"), "out={out}");

    // Backlog progress badge without 卡前置 (dep is done).
    assert!(out.contains("• Queued with ready deps（pure）〔1/2〕"), "out={out}");

    // Footer hint present when OpenSpec fields displayed and not truncated.
    assert!(
        out.ends_with("\n詳情輸入 task 1｜依賴圖輸入 task tree"),
        "missing footer hint: {out}"
    );

    // Zero raw task ID leaks and zero secret/private-IP leaks across ALL fields.
    for forbidden in [
        "t-open-secret-id",
        "dep-pending-01",
        "dep-done-01",
        "t-blocked-01",
        "t-queued-01",
        fake_sk.as_str(),
        fake_tok,
        fake_lan.as_str(),
        fake_cgnat.as_str(),
    ] {
        assert!(!out.contains(forbidden), "leaked {forbidden:?} in out={out}");
    }

    // Budget degradation: 3 verbose OpenSpec WIP cards + 3 backlog tasks stay <= 1800 and show all tasks!
    let heavy_ledger = dir.join("heavy.jsonl");
    let mut heavy = Vec::new();
    for i in 1..=3 {
        let long_goal = format!("目標說明第 {i} 項 {}", "文字內容".repeat(30));
        let long_scope = format!("範圍說明第 {i} 項 {}", "模組路徑".repeat(25));
        heavy.push(format!(
            r#"{{"op":"add","id":"wip-{i}","title":"Verbose WIP task {i}","status":"open","repo":"pure","priority":"p1","goal":"{long_goal}","scope":"{long_scope}","adr":"ADR-000{i}","acceptance":[{{"text":"Check A {i} {}","done":true}},{{"text":"Check B {i} {}","done":false}},{{"text":"Check C {i} {}","done":false}},{{"text":"Check D {i} {}","done":false}},{{"text":"Check E {i} {}","done":false}}],"ts":"2027-01-01T0{i}:00:00Z"}}"#,
            "細項".repeat(30),
            "細項".repeat(30),
            "細項".repeat(30),
            "細項".repeat(30),
            "細項".repeat(30),
        ));
    }
    for j in 1..=3 {
        heavy.push(format!(
            r#"{{"op":"add","id":"q-{j}","title":"Queued follow-up {j}","status":"backlog","repo":"pure","ts":"2027-01-01T1{j}:00:00Z"}}"#
        ));
    }
    fs::write(&heavy_ledger, heavy.join("\n") + "\n").unwrap();

    let heavy_out = render_tasks(&heavy_ledger);
    assert_clean_discord_reply(&heavy_out, "render_tasks heavy budget");
    for i in 1..=3 {
        assert!(
            heavy_out.contains(&format!("Verbose WIP task {i}")),
            "WIP {i} missing in degraded output: {heavy_out}"
        );
    }
    for j in 1..=3 {
        assert!(
            heavy_out.contains(&format!("Queued follow-up {j}")),
            "backlog {j} crowded out by verbose WIP cards: {heavy_out}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_task_tree_handles_chain_diamond_cycle_empty_and_truncation() {
    let dir = temp_dir("tree");

    // Empty active list (only done task).
    let empty_active = dir.join("empty-active.jsonl");
    fs::write(
        &empty_active,
        r#"{"op":"add","id":"d1","title":"Already finished","status":"done","ts":"2027-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let empty_out = render_task_tree(&empty_active);
    assert_eq!(empty_out, "目前沒有進行中或排隊中的任務。");
    assert_clean_discord_reply(&empty_out, "tree empty");

    // Multi-level chain + diamond + 2-node cycle.
    let graph = dir.join("graph.jsonl");
    let lines = [
        r#"{"op":"add","id":"root-a","title":"Foundation A","status":"open","repo":"pure","priority":"p1","acceptance":[{"text":"x","done":true},{"text":"y","done":false}],"ts":"2027-01-01T01:00:00Z"}"#,
        r#"{"op":"add","id":"mid-b","title":"Branch B","status":"review","repo":"pure","depends_on":["root-a"],"ts":"2027-01-01T02:00:00Z"}"#,
        r#"{"op":"add","id":"mid-c","title":"Branch C","status":"backlog","repo":"pure","depends_on":["root-a"],"ts":"2027-01-01T03:00:00Z"}"#,
        r#"{"op":"add","id":"leaf-d","title":"Diamond D","status":"blocked_owner","repo":"hermes","depends_on":["mid-b","mid-c"],"ts":"2027-01-01T04:00:00Z"}"#,
        r#"{"op":"add","id":"cyc-x","title":"Cycle X","status":"backlog","repo":"pure","depends_on":["cyc-y"],"ts":"2027-01-01T05:00:00Z"}"#,
        r#"{"op":"add","id":"cyc-y","title":"Cycle Y","status":"backlog","repo":"pure","depends_on":["cyc-x"],"ts":"2027-01-01T06:00:00Z"}"#,
    ];
    fs::write(&graph, lines.join("\n") + "\n").unwrap();

    let out = render_task_tree(&graph);
    assert_clean_discord_reply(&out, "tree graph");
    assert!(out.contains("[1] 進行中 [p1] Foundation A（pure）〔1/2〕"), "out={out}");
    assert!(out.contains("├─ [2] 審查中 Branch B（pure）"), "out={out}");
    assert!(out.contains("│  └─ [6] 等你決定 Diamond D（hermes）"), "out={out}");
    assert!(out.contains("└─ [3] 排隊 Branch C（pure）"), "out={out}");
    assert!(out.contains("Diamond D（hermes）（同上）"), "missing diamond dedup: {out}");
    assert!(out.contains("Cycle X（pure）（循環依賴）"), "missing cycle marker: {out}");
    // Raw task IDs must not leak in tree view.
    for raw_id in ["root-a", "mid-b", "mid-c", "leaf-d", "cyc-x", "cyc-y"] {
        assert!(!out.contains(raw_id), "raw id {raw_id} leaked in tree: {out}");
    }

    // Truncation <= 1800 chars on huge forest.
    let big = dir.join("big-tree.jsonl");
    let mut raw = String::new();
    for i in 0..70 {
        raw.push_str(&format!(
            r#"{{"op":"add","id":"bt-{i:03}","title":"大型森林測試節點編號 {i:03} 驗證樹狀視圖長度限制","status":"backlog","repo":"pure","ts":"2027-01-01T00:{min:02}:{sec:02}Z"}}"#,
            min = i / 60,
            sec = i % 60
        ));
        raw.push('\n');
    }
    fs::write(&big, raw).unwrap();
    let big_out = render_task_tree(&big);
    assert_clean_discord_reply(&big_out, "tree truncated");
    assert!(big_out.contains("…其餘 "), "expected truncation footer: {big_out}");

    // Deep dependency chain (>32 levels) terminates safely without stack overflow and stays <= 1800.
    let deep = dir.join("deep-chain.jsonl");
    let mut deep_raw = String::new();
    for i in 0..45 {
        let deps = if i == 0 {
            "[]".to_string()
        } else {
            format!(r#"["dc-{:03}"]"#, i - 1)
        };
        deep_raw.push_str(&format!(
            r#"{{"op":"add","id":"dc-{i:03}","title":"鏈結 {i:02}","status":"backlog","depends_on":{deps},"ts":"2027-01-01T00:00:{i:02}Z"}}"#
        ));
        deep_raw.push('\n');
    }
    fs::write(&deep, deep_raw).unwrap();
    let deep_out = render_task_tree(&deep);
    assert_clean_discord_reply(&deep_out, "tree deep chain");
    assert!(deep_out.contains("鏈結 00"), "missing root in deep chain: {deep_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_task_show_at_resolves_queries_computes_age_shows_reverse_deps_and_redacts() {
    let dir = temp_dir("show");
    let ledger = dir.join("tasks.jsonl");
    let fake_sk = ["sk", "-show0123456789abcdef0123"].concat();
    let fake_ip = ["10", "0", "0", "9"].join(".");
    let lines = [
        r#"{"op":"add","id":"dep-root","title":"Root Prereq","status":"done","repo":"pure","ts":"2027-01-01T08:00:00Z"}"#.to_string(),
        format!(
            r#"{{"op":"add","id":"pure-alpha-1","title":"Alpha Main Task | test","status":"open","repo":"pure","priority":"p1","goal":"Ship detail view without {fake_sk}","scope":"quick_cmd.rs {fake_ip}","why":"Owner UX","note":"Keep clean","adr":"ADR-0002","depends_on":["dep-root"],"acceptance":[{{"text":"Check one","done":true}},{{"text":"Check two {fake_ip}","done":false}}],"ts":"2027-01-02T10:00:00Z"}}"#
        ),
        r#"{"op":"set","id":"pure-alpha-1","ts":"2027-01-02T12:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"pure-alpha-2","title":"Alpha Followup","status":"backlog","repo":"pure","depends_on":["pure-alpha-1"],"ts":"2027-01-02T11:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"hermes-archived","title":"Archived Done Task","status":"done","repo":"hermes","ts":"2027-01-01T00:00:00Z"}"#.to_string(),
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    // 2027-01-02T14:00:00Z = 2 hours after updated_ts (12:00:00Z).
    let now_s = pure_common::time::parse_iso_epoch("2027-01-02T14:00:00Z").unwrap();

    // 1. 1-based active index "1" -> pure-alpha-1.
    let by_idx = render_task_show_at(&ledger, "1", now_s);
    assert_clean_discord_reply(&by_idx, "show by index");
    assert!(by_idx.contains("[1] Alpha Main Task ｜ test（進行中｜pure）"), "out={by_idx}");
    assert!(by_idx.contains("優先：p1｜編號：pure-alpha-1｜更新：2 小時前"), "out={by_idx}");
    assert!(by_idx.contains("目標：Ship detail view without [REDACTED_API_KEY]"), "out={by_idx}");
    assert!(by_idx.contains("範圍：quick_cmd.rs [REDACTED_IP]"), "out={by_idx}");
    assert!(by_idx.contains("決策：ADR-0002"), "out={by_idx}");
    assert!(by_idx.contains("原因：Owner UX"), "out={by_idx}");
    assert!(by_idx.contains("備註：Keep clean"), "out={by_idx}");
    assert!(by_idx.contains("前置依賴："), "out={by_idx}");
    assert!(by_idx.contains("Root Prereq（已完成｜dep-root）"), "out={by_idx}");
    assert!(by_idx.contains("解鎖任務："), "out={by_idx}");
    assert!(by_idx.contains("Alpha Followup（排隊中｜pure-alpha-2）"), "out={by_idx}");
    assert!(by_idx.contains("驗收項目（1/2）："), "out={by_idx}");
    assert!(by_idx.contains("  ✓ Check one"), "out={by_idx}");
    assert!(by_idx.contains("  ○ Check two [REDACTED_IP]"), "out={by_idx}");
    assert!(!by_idx.contains(&fake_sk), "secret leaked: {by_idx}");
    assert!(!by_idx.contains(&fake_ip), "private IP leaked: {by_idx}");

    // 2. Exact case-insensitive ID match across done tasks too.
    let by_done_id = render_task_show_at(&ledger, "HERMES-ARCHIVED", now_s);
    assert_clean_discord_reply(&by_done_id, "show exact done id");
    assert!(by_done_id.contains("Archived Done Task（已完成｜hermes）"), "out={by_done_id}");
    assert!(by_done_id.contains("編號：hermes-archived"), "out={by_done_id}");

    // 3. Unique prefix match (active & done).
    let by_uniq_active = render_task_show_at(&ledger, "pure-alpha-2", now_s);
    assert_clean_discord_reply(&by_uniq_active, "show unique active");
    assert!(by_uniq_active.contains("[2] Alpha Followup"), "out={by_uniq_active}");

    let by_uniq_done = render_task_show_at(&ledger, "hermes-arch", now_s);
    assert_clean_discord_reply(&by_uniq_done, "show unique done prefix");
    assert!(by_uniq_done.contains("Archived Done Task"), "out={by_uniq_done}");

    // 4. Ambiguous prefix -> lists sanitized candidates.
    let ambig = render_task_show_at(&ledger, "pure-alpha", now_s);
    assert_clean_discord_reply(&ambig, "show ambiguous");
    assert!(ambig.contains("找到多筆符合"), "out={ambig}");
    assert!(ambig.contains("pure-alpha-1"), "out={ambig}");
    assert!(ambig.contains("pure-alpha-2"), "out={ambig}");

    // 5. Out-of-range index & zero index.
    let oor = render_task_show_at(&ledger, "99", now_s);
    assert_clean_discord_reply(&oor, "show out of range");
    assert!(oor.contains("超出範圍"), "out={oor}");
    assert!(oor.contains("1 到 2"), "out={oor}");

    let zero = render_task_show_at(&ledger, "0", now_s);
    assert_clean_discord_reply(&zero, "show zero");
    assert!(zero.contains("超出範圍"), "out={zero}");

    // 6. Not found.
    let missing = render_task_show(&ledger, "does-not-exist");
    assert_clean_discord_reply(&missing, "show not found");
    assert!(missing.contains("找不到符合"), "out={missing}");

    // 7. Oversized detail card truncates cleanly <= 1800 chars.
    let huge_ledger = dir.join("huge-show.jsonl");
    let mut acc_json = Vec::new();
    for i in 1..=35 {
        acc_json.push(format!(
            r#"{{"text":"驗收標準第 {i:02} 項詳細檢核內容文字描述用於驗證詳情卡片截斷","done":false}}"#
        ));
    }
    fs::write(
        &huge_ledger,
        format!(
            r#"{{"op":"add","id":"huge-1","title":"Huge OpenSpec Task","status":"open","repo":"pure","goal":"{}","scope":"{}","why":"{}","note":"{}","acceptance":[{}],"ts":"2027-01-02T10:00:00Z"}}"#,
            "目標內容".repeat(50),
            "範圍內容".repeat(50),
            "原因內容".repeat(50),
            "備註內容".repeat(50),
            acc_json.join(",")
        ),
    )
    .unwrap();
    let huge_out = render_task_show_at(&huge_ledger, "1", now_s);
    assert_clean_discord_reply(&huge_out, "show huge truncated");
    assert!(huge_out.contains("截斷"), "expected truncation marker: {huge_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn process_message_create_and_dispatcher_route_tree_and_show_without_inbox_writes() {
    let dir = temp_dir("dispatch-new");
    let cfg = make_cfg(&dir);
    let ledger = dir.join("tasks.jsonl");
    fs::write(
        &ledger,
        [
            r#"{"op":"add","id":"t-one","title":"First Open","status":"open","repo":"pure","goal":"Do work","ts":"2027-01-02T10:00:00Z"}"#,
            r#"{"op":"add","id":"t-two","title":"Second Queued","status":"backlog","repo":"pure","depends_on":["t-one"],"ts":"2027-01-02T10:05:00Z"}"#,
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();

    for (id, text, expected) in [
        ("30001", "task tree", QuickCmd::TaskTree),
        ("30002", "任務樹", QuickCmd::TaskTree),
        ("30003", "task 1", QuickCmd::TaskShow("1".to_string())),
        (
            "30004",
            "!task show t-two",
            QuickCmd::TaskShow("t-two".to_string()),
        ),
        (
            "30005",
            "task t-one",
            QuickCmd::TaskShow("t-one".to_string()),
        ),
    ] {
        let msg = json::parse(&format!(
            r#"{{"id":"{id}","channel_id":"555666777","author":{{"id":"111222333","username":"syuan","bot":false}},"content":"{text}"}}"#
        ))
        .unwrap();
        match process_message_create(&cfg, &msg, "bot-99").unwrap() {
            MessageAction::QuickCmd(cmd, rec) => {
                assert_eq!(cmd, expected, "text={text}");
                assert_eq!(rec.id, id);
            }
            other => panic!("expected QuickCmd({expected:?}) for {text:?}, got {other:?}"),
        }
    }
    assert!(
        !cfg.inbox_file.exists(),
        "TaskTree/TaskShow must NOT write inbox.jsonl"
    );

    // Dispatcher integration for TaskTree and TaskShow.
    let health = HealthTelemetry::new(1000.0);
    let now_s = pure_common::time::parse_iso_epoch("2027-01-02T11:00:00Z").unwrap();
    let tree_out = render_quick_cmd_with_paths(
        QuickCmd::TaskTree,
        &health,
        &ledger,
        &dir.join("q.txt"),
        &dir.join("p.json"),
        now_s,
    );
    assert_clean_discord_reply(&tree_out, "dispatcher tree");
    assert!(tree_out.contains("└─ [2] 排隊 Second Queued（pure）"), "out={tree_out}");

    let show_out = render_quick_cmd_with_paths(
        QuickCmd::TaskShow("1".to_string()),
        &health,
        &ledger,
        &dir.join("q.txt"),
        &dir.join("p.json"),
        now_s,
    );
    assert_clean_discord_reply(&show_out, "dispatcher show");
    assert!(show_out.contains("編號：t-one"), "out={show_out}");
    assert!(show_out.contains("建立：1 小時前"), "out={show_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_quick_cmd_rejects_unsafe_and_non_ascii_show_and_shorthand_queries() {
    for neg in [
        "task show @everyone",
        "!task show @here",
        "task show <@123>",
        "task show [x](https://a.b)",
        "task show 0",
        "task show 01",
        "task show 999999999999999999999",
        "task show １",
        "task show \u{200b}",
        r"task show \etc\passwd",
        "task show 100%",
        "task show 这",
        "task show foo..bar",
        "task show foo.",
        "task 999999999999999999999",
        "task １",
        "task\u{00a0}1",
        "task\x07 1",
    ] {
        assert_eq!(parse_quick_cmd(neg), None, "must reject neg={neg:?}");
    }

    // Valid dotted ASCII task id stays accepted by explicit show.
    assert_eq!(
        parse_quick_cmd("task show release-v1.2"),
        Some(QuickCmd::TaskShow("release-v1.2".to_string()))
    );
}

#[test]
fn load_tasks_ledger_preserves_partial_set_canonical_adr_ref_and_drops_control_only_items() {
    let dir = temp_dir("ledger-edges");
    let ledger = dir.join("tasks.jsonl");
    let lines = [
        r#"{"op":"add","id":"t-partial","title":"Keep fields","status":"backlog","repo":"pure","priority":"p1","goal":"Keep goal","scope":"Keep scope","why":"Keep why","note":"Keep note","adr_ref":"ADR-0002","adr":null,"depends_on":["dep-1","\u0000","\u0007","\u001b"],"acceptance":[{"text":"Real item","done":false},"\u0000",{"text":"\u0007\u001b","done":true}],"ts":"2027-01-01T00:00:00Z"}"#,
        // Partial set touching ONLY status must preserve all existing OpenSpec fields.
        r#"{"op":"set","id":"t-partial","status":"open","ts":"2027-01-01T01:00:00Z"}"#,
        // Coexisting `"adr": null` must NOT erase canonical `"adr_ref": "ADR-0002"`.
        r#"{"op":"add","id":"t-adr-order","title":"ADR precedence","status":"backlog","adr":null,"adr_ref":"ADR-0002","ts":"2027-01-01T02:00:00Z"}"#,
        // Explicit `"adr_ref": null` without non-empty `"adr"` clears ADR.
        r#"{"op":"set","id":"t-adr-order","adr_ref":null,"ts":"2027-01-01T02:05:00Z"}"#,
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let LedgerRead::Ok(tasks) = load_tasks_ledger(&ledger) else {
        panic!("expected Ok");
    };
    assert_eq!(tasks.len(), 2);

    let t0 = &tasks[0];
    assert_eq!(t0.id, "t-partial");
    assert_eq!(t0.status, "open");
    assert_eq!(t0.priority, "p1");
    assert_eq!(t0.repo, "pure");
    assert_eq!(t0.goal, "Keep goal");
    assert_eq!(t0.scope, "Keep scope");
    assert_eq!(t0.why, "Keep why");
    assert_eq!(t0.note, "Keep note");
    assert_eq!(t0.adr, "ADR-0002");
    assert_eq!(t0.depends_on, vec!["dep-1"]);
    assert_eq!(
        t0.acceptance,
        vec![AcceptanceItem {
            text: "Real item".to_string(),
            done: false,
        }]
    );

    let t1 = &tasks[1];
    assert_eq!(t1.id, "t-adr-order");
    assert!(t1.adr.is_empty());

    // Verify `"adr": null` coexisting with `"adr_ref": "ADR-0002"` on a set preserves `"ADR-0002"`.
    let ledger2 = dir.join("adr-coexist.jsonl");
    fs::write(
        &ledger2,
        [
            r#"{"op":"add","id":"t-co","title":"Coexist","status":"open","adr_ref":"ADR-0001","ts":"2027-01-01T00:00:00Z"}"#,
            r#"{"op":"set","id":"t-co","adr":null,"adr_ref":"ADR-0002","ts":"2027-01-01T00:05:00Z"}"#,
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();
    let LedgerRead::Ok(co) = load_tasks_ledger(&ledger2) else {
        panic!("expected Ok");
    };
    assert_eq!(co[0].adr, "ADR-0002");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_tasks_edge_cases_deps_mentions_legacy_footer_and_over_100_items() {
    let dir = temp_dir("tasks-edges");

    // 1. Unknown dep -> 未知前置 (no raw ID), all-done dep -> 前置就緒, >3 unmet deps -> 等 N 項,
    // Discord mentions neutralized, control-char-only acceptance filtered out.
    let edge_ledger = dir.join("edges.jsonl");
    let lines = [
        r#"{"op":"add","id":"d-done","title":"Done Dep","status":"done","ts":"2027-01-01T00:00:00Z"}"#,
        r#"{"op":"add","id":"d-u1","title":"Unmet One","status":"backlog","ts":"2027-01-01T00:01:00Z"}"#,
        r#"{"op":"add","id":"d-u2","title":"Unmet Two","status":"backlog","ts":"2027-01-01T00:02:00Z"}"#,
        r#"{"op":"add","id":"d-u3","title":"Unmet Three","status":"backlog","ts":"2027-01-01T00:03:00Z"}"#,
        r#"{"op":"add","id":"d-u4","title":"Unmet Four","status":"backlog","ts":"2027-01-01T00:04:00Z"}"#,
        r#"{"op":"add","id":"wip-ready","title":"Ready WIP @everyone","status":"open","repo":"pure","depends_on":["d-done"],"goal":"Ping @here and @EVERYONE and <@123456>","acceptance":["\u0000",{"text":"\u0007\u001b","done":false},{"text":"Real check","done":true}],"ts":"2027-01-01T00:05:00Z"}"#,
        r#"{"op":"add","id":"wip-unknown","title":"Unknown Dep WIP","status":"review","repo":"pure","depends_on":["ghost-secret-dep-id"],"ts":"2027-01-01T00:06:00Z"}"#,
        r#"{"op":"add","id":"wip-many","title":"Many Deps WIP","status":"review","repo":"pure","depends_on":["d-u1","d-u2","d-u3","d-u4"],"ts":"2027-01-01T00:07:00Z"}"#,
    ];
    fs::write(&edge_ledger, lines.join("\n") + "\n").unwrap();

    let out = render_tasks(&edge_ledger);
    assert_clean_discord_reply(&out, "render_tasks edges");
    assert!(out.contains("  前置：前置就緒"), "expected 前置就緒: {out}");
    assert!(out.contains("  前置：等：未知前置"), "expected 未知前置: {out}");
    assert!(
        !out.contains("ghost-secret-dep-id"),
        "unknown dep ID leaked in render_tasks: {out}"
    );
    assert!(out.contains(" 等 4 項"), "expected >3 unmet deps suffix: {out}");
    // Mention neutralization (case-insensitive @everyone/@here, <@, and overlapping forms).
    assert!(!out.contains("@everyone"), "raw @everyone leaked: {out}");
    assert!(!out.contains("@EVERYONE"), "raw @EVERYONE leaked: {out}");
    assert!(!out.contains("@here"), "raw @here leaked: {out}");
    assert!(!out.contains("<@123456>"), "raw <@ mention leaked: {out}");
    assert!(out.contains("＠everyone"), "missing neutralized ＠everyone: {out}");
    assert!(out.contains("＠here"), "missing neutralized ＠here: {out}");
    assert!(out.contains("＜@123456>"), "missing neutralized ＜@: {out}");

    // Overlapping & CJK-adjacent mentions (`<@everyone`, `<@here`, `<@EVERYONE>`, `<@&999>`, `@@everyone`, `中文<@everyone測試`).
    let overlap_ledger = dir.join("mentions-overlap.jsonl");
    fs::write(
        &overlap_ledger,
        r#"{"op":"add","id":"t-mention-overlap","title":"Check <@everyone and <@here and <@EVERYONE>","status":"open","repo":"pure","goal":"Also <@&999> @@everyone 中文<@everyone測試","ts":"2027-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let overlap_out = render_tasks(&overlap_ledger);
    assert_clean_discord_reply(&overlap_out, "render_tasks overlapping mentions");
    let lower_overlap = overlap_out.to_ascii_lowercase();
    assert!(!lower_overlap.contains("@everyone"), "raw @everyone leaked: {overlap_out}");
    assert!(!lower_overlap.contains("@here"), "raw @here leaked: {overlap_out}");
    assert!(!overlap_out.contains("<@"), "raw <@ leaked: {overlap_out}");
    assert!(overlap_out.contains("＜＠everyone"), "missing ＜＠everyone: {overlap_out}");
    assert!(overlap_out.contains("＜＠here"), "missing ＜＠here: {overlap_out}");
    assert!(overlap_out.contains("＜＠everyone>"), "missing ＜＠everyone>: {overlap_out}");
    assert!(overlap_out.contains("＜@&999>"), "missing ＜@&999>: {overlap_out}");
    assert!(overlap_out.contains("@＠everyone"), "missing @＠everyone: {overlap_out}");
    assert!(overlap_out.contains("中文＜＠everyone測試"), "missing CJK-adjacent neutralized mention: {overlap_out}");
    // Control-char-only acceptance entries filtered cleanly (only 1 real item: 1/1, no blank ○ line).
    assert!(out.contains("〔1/1〕"), "control-only acceptance inflated count: {out}");
    assert!(!out.contains("  ○ \n"), "blank checklist line emitted: {out}");

    // 2. Legacy-only ledger emits NO TASKS_FOOTER_HINT.
    let legacy = dir.join("legacy.jsonl");
    fs::write(
        &legacy,
        [
            r#"{"op":"add","id":"leg-1","title":"Legacy open","status":"open","repo":"pure","ts":"2027-01-01T00:00:00Z"}"#,
            r#"{"op":"add","id":"leg-2","title":"Legacy queued","status":"backlog","repo":"pure","ts":"2027-01-01T00:01:00Z"}"#,
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();
    let leg_out = render_tasks(&legacy);
    assert_clean_discord_reply(&leg_out, "render_tasks legacy-only");
    assert!(
        !leg_out.contains("詳情輸入 task 1"),
        "legacy-only ledger must not emit OpenSpec footer hint: {leg_out}"
    );

    // 3. >100 tasks (3-digit truncation count) stays strictly <= 1800 chars.
    let many = dir.join("many-120.jsonl");
    let mut raw = String::new();
    for i in 0..120 {
        raw.push_str(&format!(
            r#"{{"op":"add","id":"m-{i:03}","title":"大量任務邊界測試項目 {i:03} 檢查三位數截斷預留空間","status":"backlog","repo":"pure","ts":"2027-01-01T{:02}:{:02}:00Z"}}"#,
            i / 60,
            i % 60
        ));
        raw.push('\n');
    }
    fs::write(&many, raw).unwrap();
    let many_out = render_tasks(&many);
    assert_clean_discord_reply(&many_out, "render_tasks >100");
    assert!(many_out.contains("…其餘 "), "expected truncation footer: {many_out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_task_tree_self_cycle_and_non_active_deps_become_roots() {
    let dir = temp_dir("tree-edges");
    let ledger = dir.join("tree-edges.jsonl");
    let lines = [
        r#"{"op":"add","id":"d-done","title":"Finished","status":"done","ts":"2027-01-01T00:00:00Z"}"#,
        r#"{"op":"add","id":"d-drop","title":"Dropped","status":"dropped","ts":"2027-01-01T00:01:00Z"}"#,
        r#"{"op":"add","id":"self-loop","title":"Self Cycle Node","status":"open","repo":"pure","depends_on":["self-loop"],"ts":"2027-01-01T00:02:00Z"}"#,
        r#"{"op":"add","id":"dep-on-done","title":"After Done","status":"backlog","repo":"pure","depends_on":["d-done"],"ts":"2027-01-01T00:03:00Z"}"#,
        r#"{"op":"add","id":"dep-on-drop","title":"After Dropped","status":"backlog","repo":"pure","depends_on":["d-drop"],"ts":"2027-01-01T00:04:00Z"}"#,
        r#"{"op":"add","id":"dep-on-missing","title":"After Missing","status":"backlog","repo":"pure","depends_on":["nonexistent-id"],"ts":"2027-01-01T00:05:00Z"}"#,
    ];
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let out = render_task_tree(&ledger);
    assert_clean_discord_reply(&out, "tree self-cycle + non-active roots");
    assert!(
        out.contains("└─ [1] 進行中 Self Cycle Node（pure）（循環依賴）"),
        "expected self-cycle marker: {out}"
    );
    // Tasks whose only deps are done/dropped/missing render as top-level roots (no leading tree connector).
    assert!(out.contains("\n[2] 排隊 After Done（pure）"), "out={out}");
    assert!(out.contains("\n[3] 排隊 After Dropped（pure）"), "out={out}");
    assert!(out.contains("\n[4] 排隊 After Missing（pure）"), "out={out}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn render_task_show_at_edge_cases_timestamps_ambiguous_gt5_reverse_order_status_cap_and_leading_zero() {
    let dir = temp_dir("show-edges");
    let ledger = dir.join("show-edges.jsonl");
    let huge_status = "customstatus".repeat(6);
    let mut lines = vec![
        // Future & malformed timestamps must not produce negative age or panic.
        r#"{"op":"add","id":"t-future","title":"Future TS","status":"open","repo":"pure","depends_on":["missing-dep-id"],"ts":"2099-01-01T00:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"t-bad-ts","title":"Malformed TS","status":"backlog","repo":"pure","ts":"not-a-timestamp"}"#.to_string(),
        // Oversized unknown status capped <= 32 chars.
        format!(
            r#"{{"op":"add","id":"t-weird-st","title":"Weird Status","status":"{huge_status}","repo":"pure","ts":"2027-01-01T00:00:00Z"}}"#
        ),
        // Deterministic multi-item 解鎖任務 order.
        r#"{"op":"add","id":"rev-base","title":"Base Task","status":"open","repo":"pure","ts":"2027-01-01T01:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"rev-c","title":"Child C","status":"backlog","repo":"pure","depends_on":["rev-base"],"ts":"2027-01-01T03:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"rev-a","title":"Child A","status":"review","repo":"pure","depends_on":["rev-base"],"ts":"2027-01-01T04:00:00Z"}"#.to_string(),
        r#"{"op":"add","id":"rev-b","title":"Child B","status":"backlog","repo":"pure","depends_on":["rev-base"],"ts":"2027-01-01T02:00:00Z"}"#.to_string(),
    ];
    // 7 ambiguous prefix tasks (`amb-01`..`amb-07`).
    for i in 1..=7 {
        lines.push(format!(
            r#"{{"op":"add","id":"amb-{i:02}","title":"Ambiguous item {i:02}","status":"backlog","repo":"pure","ts":"2027-01-01T05:{i:02}:00Z"}}"#
        ));
    }
    fs::write(&ledger, lines.join("\n") + "\n").unwrap();

    let now_s = pure_common::time::parse_iso_epoch("2027-01-02T00:00:00Z").unwrap();

    // Future ts + missing dep.
    let future_out = render_task_show_at(&ledger, "t-future", now_s);
    assert_clean_discord_reply(&future_out, "show future ts");
    assert!(!future_out.contains("建立："), "future ts must omit age: {future_out}");
    assert!(!future_out.contains("更新："), "future ts must omit age: {future_out}");
    assert!(future_out.contains("missing-dep-id（未知）"), "missing dep marker: {future_out}");

    // Malformed ts.
    let bad_ts_out = render_task_show_at(&ledger, "t-bad-ts", now_s);
    assert_clean_discord_reply(&bad_ts_out, "show malformed ts");
    assert!(!bad_ts_out.contains("建立："), "malformed ts must omit age: {bad_ts_out}");

    // Oversized unknown status capped <= 32 chars.
    let weird_out = render_task_show_at(&ledger, "t-weird-st", now_s);
    assert_clean_discord_reply(&weird_out, "show weird status");
    assert!(
        !weird_out.contains(&huge_status),
        "oversized unknown status not capped: {weird_out}"
    );
    let first_line = weird_out.lines().next().unwrap();
    let st_start = first_line.find('（').unwrap() + '（'.len_utf8();
    let st_end = first_line[st_start..].find('｜').unwrap() + st_start;
    assert!(
        first_line[st_start..st_end].chars().count() <= 32,
        "unknown status exceeded 32 chars: {}",
        &first_line[st_start..st_end]
    );

    // Deterministic multi-item 解鎖任務 order: review (`rev-a`) before backlog (`rev-b` 02:00 before `rev-c` 03:00).
    let rev_out = render_task_show_at(&ledger, "rev-base", now_s);
    assert_clean_discord_reply(&rev_out, "show reverse deps order");
    let pos_a = rev_out.find("Child A（審查中｜rev-a）").unwrap();
    let pos_b = rev_out.find("Child B（排隊中｜rev-b）").unwrap();
    let pos_c = rev_out.find("Child C（排隊中｜rev-c）").unwrap();
    assert!(pos_a < pos_b && pos_b < pos_c, "unexpected order in:\n{rev_out}");

    // Ambiguous prefix >5 candidates -> lists 5 + `…其餘 2 筆`.
    let amb_out = render_task_show_at(&ledger, "amb-", now_s);
    assert_clean_discord_reply(&amb_out, "show ambiguous >5");
    assert!(amb_out.contains("…其餘 2 筆"), "expected >5 tail: {amb_out}");
    assert!(amb_out.contains("amb-05"), "expected 5th candidate: {amb_out}");
    assert!(!amb_out.contains("amb-06"), "6th candidate should be folded: {amb_out}");

    // Direct call with leading-zero "01" returns OutOfRange.
    let lz_out = render_task_show_at(&ledger, "01", now_s);
    assert_clean_discord_reply(&lz_out, "show leading zero");
    assert!(lz_out.contains("超出範圍"), "leading-zero must be out of range: {lz_out}");

    let _ = fs::remove_dir_all(&dir);
}

