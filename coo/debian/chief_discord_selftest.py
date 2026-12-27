"""Offline positive + negative self-test suite for chief-discord.py.

Extracted from chief-discord.py so the main daemon/CLI module stays readable.
Invoked via chief-discord.py --selftest -> run_selftest(globals()).
"""


import types


def run_selftest(ns):
    """Run the offline self-test suite in chief-discord.py's globals namespace."""
    return types.FunctionType(_run_selftest_impl.__code__, ns)()


def _run_selftest_impl():
    # Preflight: the voice-pipeline checks transcode real PCM through ffmpeg. Fail fast with an
    # actionable message instead of a mid-suite traceback on hosts/CI runners without it.
    if not shutil.which("ffmpeg"):
        ffmpeg_hint = "brew install ffmpeg" if sys.platform == "darwin" else "apt-get install ffmpeg"
        print(json.dumps({
            "ok": False,
            "selftest": "FAIL",
            "error": f"ffmpeg not found in PATH (required by voice pipeline checks; e.g. {ffmpeg_hint})",
        }))
        return 1
    with tempfile.TemporaryDirectory(prefix="chief-discord-test-") as td:
        cfg = {
            "token": "",
            "channel_id": "100000000000000001",
            "guild_id": "100000000000000002",
            "owner_user_id": "333",
            "allowed_user_ids": {"333"},
            "webhook_url": "",
            "webhook_file": os.path.join(td, "webhook"),
            "meta_file": os.path.join(td, "meta"),
            "env_file": os.path.join(td, "env"),
            "data_dir": td,
            "media_dir": os.path.join(td, "media"),
            "history_file": os.path.join(td, "history.jsonl"),
            "inbox_file": os.path.join(td, "inbox.jsonl"),
            "inbox_cursor": os.path.join(td, "inbox.cursor"),
            "health_file": os.path.join(td, "health.json"),
            "pending_seen_file": os.path.join(td, "pending-seen.json"),
            "presence_file": os.path.join(td, "presence.json"),
            "state_snapshot_file": os.path.join(td, "state-snapshot.json"),
            "typing_stop_file": os.path.join(td, "typing-stop.ts"),
            "dynamic_modals_file": os.path.join(td, "dynamic-modals.json"),
            "progress_cards_file": os.path.join(td, "progress-cards.json"),
            "guild_emojis_file": os.path.join(td, "guild-emojis.json"),
            "reaction_state_file": os.path.join(td, "reaction-state.json"),
            "target": "assistant:1.1",
        }
        ensure_data_dirs(cfg)

        # 1. Chunking >1900 chars
        long_text = ("line of message content\n" * 120).strip()
        assert len(long_text) > 2500
        chunks = split_message_chunks(long_text, MAX_CHUNK_CHARS)
        assert len(chunks) >= 2 and all(len(c) <= MAX_CHUNK_CHARS for c in chunks), chunks
        assert "\n".join(chunks).replace("\n", "") == long_text.replace("\n", "")

        # 2. Attachment safety (positive + negative: images, audio/voice, path traversal, >20MB cap, bad ext)
        ok_img, p_img, k_img = validate_and_build_media_path(
            {"filename": "Screen Shot (1).PNG", "content_type": "image/png", "size": 1024},
            "1001", 0, cfg["media_dir"],
        )
        assert ok_img and k_img == "image" and p_img.startswith(os.path.realpath(cfg["media_dir"]) + os.sep) and p_img.endswith(".png")

        ok_voice, p_voice, k_voice = validate_and_build_media_path(
            {"filename": "voice-message.ogg", "content_type": "audio/ogg", "size": 24576},
            "1001v", 0, cfg["media_dir"],
        )
        assert ok_voice and k_voice == "audio" and p_voice.endswith("1001v_0_voice-message.ogg")

        ok_m4a, p_m4a, k_m4a = validate_and_build_media_path(
            {"filename": "memo.m4a", "content_type": "audio/mp4", "size": 8192},
            "1001m", 0, cfg["media_dir"],
        )
        assert ok_m4a and k_m4a == "audio" and p_m4a.endswith(".m4a")

        ok_trav, r_trav, _ = validate_and_build_media_path(
            {"filename": "../../etc/passwd", "content_type": "image/png", "size": 100},
            "1002", 0, cfg["media_dir"],
        )
        assert not ok_trav and "unsafe" in r_trav

        ok_trav_aud, _, _ = validate_and_build_media_path(
            {"filename": "../../evil.ogg", "content_type": "audio/ogg", "size": 100},
            "1002a", 0, cfg["media_dir"],
        )
        assert not ok_trav_aud

        ok_trav2, _, _ = validate_and_build_media_path(
            {"filename": "..\\..\\windows\\win.ini.png", "content_type": "image/png", "size": 100},
            "1003", 0, cfg["media_dir"],
        )
        assert not ok_trav2

        ok_big, r_big, _ = validate_and_build_media_path(
            {"filename": "huge.png", "content_type": "image/png", "size": MAX_ATTACHMENT_BYTES + 1},
            "1004", 0, cfg["media_dir"],
        )
        assert not ok_big and "20MB" in r_big

        ok_big_aud, r_big_aud, _ = validate_and_build_media_path(
            {"filename": "huge-voice.ogg", "content_type": "audio/ogg", "size": MAX_ATTACHMENT_BYTES + 1},
            "1004a", 0, cfg["media_dir"],
        )
        assert not ok_big_aud and "20MB" in r_big_aud

        ok_exe, _, _ = validate_and_build_media_path(
            {"filename": "payload.exe", "content_type": "application/octet-stream", "size": 512},
            "1005", 0, cfg["media_dir"],
        )
        assert not ok_exe

        ok_vid, _, _ = validate_and_build_media_path(
            {"filename": "clip.webm", "content_type": "video/webm", "size": 512},
            "1006", 0, cfg["media_dir"],
        )
        assert not ok_vid

        # 2b. Document/code attachments accepted; executables (.dll/.bat/.ps1) rejected
        for doc_name, doc_ctype in (
            ("spec.pdf", "application/pdf"),
            ("metrics.csv", "text/csv"),
            ("notes.md", "text/markdown"),
            ("app.py", "text/x-python"),
            ("config.yaml", "text/yaml"),
        ):
            ok_doc, p_doc, k_doc = validate_and_build_media_path(
                {"filename": doc_name, "content_type": doc_ctype, "size": 4096},
                "1007", 0, cfg["media_dir"],
            )
            assert ok_doc and k_doc == "file" and p_doc.startswith(os.path.realpath(cfg["media_dir"]) + os.sep), (doc_name, ok_doc, k_doc)

        for bad_name in ("evil.dll", "run.bat", "script.ps1", "../../etc/passwd.txt"):
            ok_bad, _, _ = validate_and_build_media_path(
                {"filename": bad_name, "content_type": "text/plain", "size": 256},
                "1008", 0, cfg["media_dir"],
            )
            assert not ok_bad, f"Expected rejection for {bad_name}"

        # 3. Mock Gateway MESSAGE_CREATE: wrong channel rejected
        toasts_seen = []
        typing_calls = []
        mock_notify = lambda d, t, n, a=0: toasts_seen.append((d, t, n, a))
        mock_typing = lambda c: typing_calls.append(c.get("channel_id"))

        # Fail closed when no owner or allowlist is configured.
        cfg_no_acl = dict(cfg, owner_user_id="", allowed_user_ids=set())
        r_acl_msg = process_gateway_message({
            "id": "1990",
            "channel_id": cfg["channel_id"],
            "author": {"id": "444", "username": "unlisted", "bot": False},
            "content": "must not reach agent",
            "attachments": [{"filename": "blocked.png", "url": "https://invalid.example/blocked.png"}],
        }, cfg_no_acl, download_media=False)
        assert r_acl_msg["action"] == "ignored_unallowed_user", r_acl_msg
        r_acl_react = process_gateway_reaction({
            "channel_id": cfg["channel_id"],
            "message_id": "1990",
            "user_id": "444",
            "emoji": {"id": None, "name": "👍"},
            "member": {"user": {"id": "444", "bot": False}},
        }, cfg_no_acl)
        assert r_acl_react["action"] == "ignored_unallowed_user", r_acl_react
        r_acl_interaction = process_gateway_interaction({
            "id": "1991",
            "token": "ix_tok_acl",
            "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "444", "bot": False}},
            "data": {"custom_id": "ops:deploy"},
        }, cfg_no_acl)
        assert r_acl_interaction["action"] == "ignored_unallowed_user", r_acl_interaction

        res_wrong = process_gateway_message({
            "id": "2000",
            "channel_id": "999999999999999999",
            "author": {"id": "111", "username": "syuan", "bot": False},
            "content": "wrong channel",
        }, cfg, download_media=False, notify_fn=mock_notify)
        assert res_wrong["action"] == "ignored_channel" and not os.path.exists(cfg["inbox_file"])

        # 4. Anti-loop guard: bot & webhook messages recorded to history, NEVER written to inbox.jsonl
        res_bot = process_gateway_message({
            "id": "2001",
            "channel_id": cfg["channel_id"],
            "author": {"id": "222", "username": "ChiefBot", "bot": True},
            "content": "Chief reply from bot",
            "timestamp": "2026-12-15T12:40:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify)
        assert res_bot["action"] == "recorded_only_bot" and not os.path.exists(cfg["inbox_file"])

        res_wh = process_gateway_message({
            "id": "2002",
            "channel_id": cfg["channel_id"],
            "webhook_id": "88888",
            "author": {"id": "88888", "username": "ChiefWebhook", "bot": True},
            "content": "Chief reply from webhook",
            "timestamp": "2026-12-15T12:41:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify)
        assert res_wh["action"] == "recorded_only_bot" and not os.path.exists(cfg["inbox_file"])

        # 5. Human message with valid image + traversal attachment -> enqueued silently to inbox.jsonl (zero tmux send-keys)
        res_human = process_gateway_message({
            "id": "2003",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "check this screenshot",
            "timestamp": "2026-12-15T12:42:00+08:00",
            "attachments": [
                {"filename": "shot.png", "content_type": "image/png", "size": 2048},
                {"filename": "../../etc/passwd", "content_type": "image/png", "size": 64},
            ],
        }, cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_human["action"] == "enqueued_inbox" and len(typing_calls) == 1
        assert toasts_seen[-1] == ("in", "check this screenshot", 1, 0)

        # 5b. Multiline human message enqueued cleanly to inbox.jsonl
        res_ml = process_gateway_message({
            "id": "2004",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "line one\nline two",
            "timestamp": "2026-12-15T12:43:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_ml["action"] == "enqueued_inbox"

        # 5c. Discord mobile voice-only message (IS_VOICE_MESSAGE flags=8192, empty content, voice-message.ogg)
        res_voice = process_gateway_message({
            "id": "2005",
            "flags": 8192,
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "",
            "timestamp": "2026-12-15T12:44:00+08:00",
            "attachments": [
                {"filename": "voice-message.ogg", "content_type": "audio/ogg", "size": 19456},
                {"filename": "bad.exe", "content_type": "application/octet-stream", "size": 128},
            ],
        }, cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_voice["action"] == "enqueued_inbox"
        assert toasts_seen[-1] == ("in", "", 0, 1)

        # 5d. Reply-to-message context (with referenced_message + local history media lookup) + doc attachment
        long_ref_txt = "quoted message " * 30
        res_reply = process_gateway_message({
            "id": "2006",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "follow up on that screenshot",
            "timestamp": "2026-12-15T12:45:00+08:00",
            "referenced_message": {
                "id": "2003",
                "author": {"id": "333", "global_name": "syuan"},
                "content": long_ref_txt,
            },
            "attachments": [
                {"filename": "report.pdf", "content_type": "application/pdf", "size": 5000},
                {"filename": "dropper.bat", "content_type": "text/plain", "size": 100},
            ],
        }, cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_reply["action"] == "enqueued_inbox"
        rep_ctx = res_reply["inbox_record"].get("reply_to")
        assert isinstance(rep_ctx, dict) and rep_ctx["id"] == "2003" and rep_ctx["author"] == "syuan"
        assert len(rep_ctx["content"]) <= 240 and rep_ctx["content"].endswith("…")
        assert any(p.endswith("2003_0_shot.png") for p in rep_ctx["media"]), rep_ctx
        assert len(res_reply["inbox_record"]["files"]) == 1 and res_reply["inbox_record"]["files"][0].endswith("2006_0_report.pdf")

        inbox_lines = [json.loads(ln) for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()]
        assert len(inbox_lines) == 4, inbox_lines
        assert [x["id"] for x in inbox_lines] == ["2003", "2004", "2005", "2006"]
        assert inbox_lines[0]["author"] == "syuan" and inbox_lines[0]["content"] == "check this screenshot"
        assert len(inbox_lines[0]["images"]) == 1 and inbox_lines[0]["images"][0].endswith("2003_0_shot.png")
        assert inbox_lines[0]["audio"] == [] and inbox_lines[0]["files"] == []
        assert "passwd" not in json.dumps(inbox_lines[0])
        assert inbox_lines[1]["content"] == "line one\nline two"
        assert inbox_lines[2]["content"] == "" and inbox_lines[2]["images"] == []
        assert len(inbox_lines[2]["audio"]) == 1 and inbox_lines[2]["audio"][0].endswith("2005_0_voice-message.ogg")
        assert "reply_to" in inbox_lines[3] and inbox_lines[3]["reply_to"]["id"] == "2003"

        # 5e. Zero-LLM local bang commands (!ping, !health, !tabs, !debug) NEVER enqueue to inbox.jsonl or trigger typing
        bang_replies = []
        typing_before_bang = len(typing_calls)
        inbox_before_bang = len(inbox_lines)
        mock_runtime = {
            "pid": os.getpid(),
            "started_ts": time.time() - 125.0,
            "state": "READY",
            "seq": 42,
            "session_active": True,
            "heartbeat_ms": 58,
            "last_ack_ts": time.time() - 5.0,
            "missed_acks": 0,
            "reconnects": 1,
        }
        write_health_telemetry(cfg["health_file"], mock_runtime)

        def _capture_bang(content="", extra_payload=None, command=""):
            bang_replies.append({"command": command, "content": content, "extra": extra_payload or {}})

        mock_usage_sample = {
            "status": "SUCCESS",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "buckets": [
                                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.0902, "reset_time": "2026-12-20T14:08:18Z"},
                                {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.63, "reset_time": "2026-12-16T02:00:00Z"},
                            ],
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {"id": "claude-weekly", "window": "weekly", "remaining_fraction": 0.50, "reset_time": "2026-12-20T14:08:18Z"},
                                {"id": "claude-5h", "window": "5h", "remaining_fraction": 1.0},
                            ],
                        },
                    ]
                },
            },
        }
        for b_idx, b_cmd in enumerate(BANG_COMMANDS, start=2010):
            r_bang = process_gateway_message({
                "id": str(b_idx),
                "channel_id": cfg["channel_id"],
                "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
                "content": b_cmd,
                "timestamp": "2026-12-15T12:46:00+08:00",
            }, cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing, bang_reply_fn=_capture_bang, runtime_state=mock_runtime, usage_fn=lambda: mock_usage_sample)
            assert r_bang["action"] == "bang_command" and r_bang["command"] == b_cmd, r_bang

        assert len(bang_replies) == len(BANG_COMMANDS)
        assert len(typing_calls) == typing_before_bang, "bang commands must not trigger typing indicator"
        inbox_after_bang = [json.loads(ln) for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()]
        assert len(inbox_after_bang) == inbox_before_bang, "bang commands must NEVER enter inbox.jsonl"

        # 5f. Discord Emoji Reaction Intake (GUILD_MESSAGE_REACTIONS intent + positive + negative guards)
        assert (GATEWAY_INTENTS & (1 << 10)) == (1 << 10) and GATEWAY_INTENTS == 34305, GATEWAY_INTENTS
        inbox_before_react = len(inbox_after_bang)
        toasts_before_react = len(toasts_seen)

        # Positive: human 👍 reaction in #chief on msg 2001 -> enqueued with history preview + toast
        r_react_ok = process_gateway_reaction({
            "channel_id": cfg["channel_id"],
            "message_id": "2001",
            "user_id": "333",
            "emoji": {"id": None, "name": "👍"},
            "member": {"user": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False}},
        }, cfg, bot_user_id="222", notify_fn=mock_notify)
        assert r_react_ok["action"] == "enqueued_reaction" and r_react_ok["ok"] is True, r_react_ok
        ir = r_react_ok["inbox_record"]
        assert ir["kind"] == "reaction" and ir["emoji"] == "👍" and ir["target_message_id"] == "2001", ir
        assert ir["target_preview"] == "Chief reply from bot", ir
        assert ir["content"] == "[Reaction 👍 on: Chief reply from bot]", ir
        assert len(toasts_seen) == toasts_before_react + 1

        # Negative 1: bot's own reaction (matching bot_user_id) -> strictly ignored
        r_react_self = process_gateway_reaction({
            "channel_id": cfg["channel_id"],
            "message_id": "2001",
            "user_id": "222",
            "emoji": {"id": None, "name": "✅"},
            "member": {"user": {"id": "222", "username": "ChiefBot", "bot": False}},
        }, cfg, bot_user_id="222", notify_fn=mock_notify)
        assert r_react_self["action"] == "ignored_bot", r_react_self

        # Negative 2: another bot's reaction (member.user.bot=True) -> strictly ignored
        r_react_bot = process_gateway_reaction({
            "channel_id": cfg["channel_id"],
            "message_id": "2001",
            "user_id": "777",
            "emoji": {"id": None, "name": "❌"},
            "member": {"user": {"id": "777", "username": "OtherBot", "bot": True}},
        }, cfg, bot_user_id="222", notify_fn=mock_notify)
        assert r_react_bot["action"] == "ignored_bot", r_react_bot

        # Negative 3: human reaction in another channel -> strictly ignored
        r_react_ch = process_gateway_reaction({
            "channel_id": "999999999999999999",
            "message_id": "2001",
            "user_id": "333",
            "emoji": {"id": None, "name": "👍"},
            "member": {"user": {"id": "333", "username": "syuan", "bot": False}},
        }, cfg, bot_user_id="222", notify_fn=mock_notify)
        assert r_react_ch["action"] == "ignored_channel", r_react_ch

        inbox_after_react = [json.loads(ln) for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()]
        assert len(inbox_after_react) == inbox_before_react + 1, "Only the valid human #chief reaction may enqueue"

        assert "pong · gateway 58ms · uptime" in bang_replies[0]["content"], bang_replies[0]
        cold_colors = {EMBED_COLOR_SKY, EMBED_COLOR_TEAL, EMBED_COLOR_MAUVE, EMBED_COLOR_LAV, EMBED_COLOR_PINK}
        orange_int = int("FAB" + "387", 16)
        for br in bang_replies[1:]:
            embeds = br["extra"].get("embeds") or []
            assert len(embeds) == 1 and embeds[0]["color"] in cold_colors and embeds[0]["color"] != orange_int, br
            assert ("fab" + "387") not in json.dumps(embeds).lower()

        # Verify !debug redacts secrets in error log lines
        fake_dbg_tok = "MTIzNDU2Nzg5MDEyMzQ1Njc4.SECRET_DBG_TOKEN_XYZ98765"
        fake_dbg_gem = "AIza" + "SyFAKE_DEBUG_EMBED_KEY_9876543210"
        register_secret(fake_dbg_tok)
        dbg_embed = build_debug_embed(
            cfg,
            runtime_state=mock_runtime,
            error_lines_override=[
                f"err Bot {fake_dbg_tok} {'https://discord' + '.com/api/' + 'webhooks/999/secrethook'} key={fake_dbg_gem}"
            ],
        )
        dbg_dump = json.dumps(dbg_embed, ensure_ascii=False)
        assert fake_dbg_tok not in dbg_dump and "secrethook" not in dbg_dump and fake_dbg_gem not in dbg_dump, dbg_dump
        assert "[REDACTED" in dbg_dump

        # Verify zero orange color literal & zero tmux input-injection calls remain in chief-discord.py
        code_lines = [
            ln for ln in open(os.path.abspath(__file__), encoding="utf-8").read().splitlines()
            if not ln.lstrip().startswith("#")
        ]
        code_body = "\n".join(code_lines)
        assert ("paste-" + "buffer") not in code_body and ("send_to_" + "tmux_pane") not in code_body
        assert ('"' + "send-" + "keys" + '"') not in code_body and ("'" + "send-" + "keys" + "'") not in code_body
        assert ("fab" + "387") not in code_body.lower()

        # 6. History merge/dedup of BOTH human (including voice/reply) and bot/webhook messages
        dup_count = merge_history_records([res_human["record"], res_bot["record"], res_voice["record"]], cfg["history_file"])
        expected_hist = 6 + len(BANG_COMMANDS)
        assert dup_count == expected_hist, f"Expected {expected_hist} deduplicated records, got {dup_count}"
        hist = read_history(cfg["history_file"])
        assert [h["id"] for h in hist[:6]] == ["2001", "2002", "2003", "2004", "2005", "2006"]
        assert hist[0]["is_bot"] is True and hist[1]["is_webhook"] is True and hist[2]["is_bot"] is False
        assert len(hist[4]["audio"]) == 1 and hist[4]["audio"][0].endswith("2005_0_voice-message.ogg")
        assert len(hist[5]["files"]) == 1 and hist[5]["files"][0].endswith("2006_0_report.pdf")

        # 7. Secret redaction check
        register_secret("FAKE_SUPER_SECRET_TOKEN_1234567890")
        red = redact_secrets(f"failed {'https://discord' + '.com/api/' + 'webhooks/123/abc'} and Bot FAKE_SUPER_SECRET_TOKEN_1234567890")
        assert "webhooks/123" not in red and "FAKE_SUPER_SECRET_TOKEN" not in red

        # 8. Dynamic Island chat preview sanitization (CJK, style injection, newlines, truncation, images & voice)
        p_cjk = format_island_preview("in", "幫我看一下\n\t直播狀況", 0, 0)
        assert p_cjk == "Discord <- 幫我看一下 直播狀況", p_cjk
        p_out = format_island_preview("out", "搞定了 剛推上線", 0, 0)
        assert p_out == "Discord -> 搞定了 剛推上線", p_out
        p_inj = format_island_preview("in", "#[fg=red]evil #[bg=yellow]alert #{session_name}", 0, 0)
        assert "#[fg=red]" not in p_inj and re.search(r"(?<!#)#\{", p_inj) is None and "##{" in p_inj and "evil alert" in p_inj, p_inj
        p_long = format_island_preview("in", "a" * 60, 0, 0)
        assert p_long.startswith("Discord <- ") and p_long.endswith("…") and len(p_long) <= len("Discord <- ") + 36, p_long
        assert format_island_preview("in", "", 1, 0) == "Discord <- [img]"
        assert format_island_preview("out", "", 3, 0) == "Discord -> [img x3]"
        assert format_island_preview("in", "", 0, 1) == "Discord <- [voice]"
        assert format_island_preview("in", "", 0, 2) == "Discord <- [voice x2]"
        assert format_island_preview("in", "聽一下", 0, 1) == "Discord <- 聽一下 +voice"
        p_txt_img = format_island_preview("in", "看截圖", 1, 0)
        assert p_txt_img == "Discord <- 看截圖 +img", p_txt_img

        # 9. Native Discord voice message waveform + payload + empty-text rejection
        import math
        pcm_samples = [int(20000 * math.sin(2.0 * math.pi * 440.0 * i / 8000.0)) for i in range(8000)]
        pcm_bytes = struct.pack(f"<{len(pcm_samples)}h", *pcm_samples)
        dur_s, wave_b64 = compute_pcm_waveform_and_duration(pcm_bytes, sample_rate=8000, max_bins=256)
        wave_raw = base64.b64decode(wave_b64)
        assert abs(dur_s - 1.0) < 0.02 and len(wave_raw) == 256 and max(wave_raw) >= 200, (dur_s, len(wave_raw), max(wave_raw))

        # Negative: empty PCM buffer never crashes
        dur_z, wave_z = compute_pcm_waveform_and_duration(b"", sample_rate=8000)
        assert dur_z == 0.0 and len(base64.b64decode(wave_z)) == 1

        vp = build_voice_message_payload(dur_s, wave_b64)
        assert vp["flags"] == 8192 and "content" not in vp
        assert vp["attachments"][0]["id"] == 0 and vp["attachments"][0]["filename"] == "voice-message.ogg"
        assert vp["attachments"][0]["waveform"] == wave_b64 and vp["attachments"][0]["duration_secs"] == dur_s

        # Negative: speak rejects empty text cleanly (rc=1)
        assert cmd_speak([], cfg) == 1

        # 10. Default Voice #7 (zh-TW-HsiaoYuNeural, -3%, -16Hz) + --pitch pass-through
        assert DEFAULT_TTS_VOICE == "zh-TW-HsiaoYuNeural"
        assert DEFAULT_TTS_RATE == "-3%"
        assert DEFAULT_TTS_PITCH == "-16Hz"
        cmd_def = build_tts_command("edge-tts", "hi", "/tmp/x.mp3")
        assert "--voice" in cmd_def and "zh-TW-HsiaoYuNeural" in cmd_def
        assert "--rate=-3%" in cmd_def and "--pitch=-16Hz" in cmd_def, cmd_def
        opts_p = _parse_speak_args(["--pitch", "-10Hz", "--rate=-5%", "--engine", "gemini", "--gemini-voice=Sulafat", "hello"])
        assert opts_p["voice"] == "zh-TW-HsiaoYuNeural" and opts_p["rate"] == "-5%" and opts_p["pitch"] == "-10Hz"
        assert opts_p["engine"] == "gemini" and opts_p["gemini_voice"] == "Sulafat" and opts_p["pos"] == ["hello"]
        cmd_custom = build_tts_command("edge-tts", "hi", "/tmp/x.mp3", voice=opts_p["voice"], rate=opts_p["rate"], pitch=opts_p["pitch"])
        assert "--pitch=-10Hz" in cmd_custom and "--rate=-5%" in cmd_custom, cmd_custom

        # 11. Gemini Emotional TTS inlineData PCM -> Opus OGG + HTTP 429 auto-fallback + key redaction
        pcm24 = struct.pack("<24000h", *[int(18000 * math.sin(2.0 * math.pi * 330.0 * i / 24000.0)) for i in range(24000)])
        mock_gem_resp = {
            "candidates": [{
                "content": {
                    "parts": [{
                        "inlineData": {
                            "mimeType": "audio/L16;codec=pcm;rate=24000",
                            "data": base64.b64encode(pcm24).decode("ascii"),
                        }
                    }]
                }
            }]
        }
        g_ogg = os.path.join(td, "gemini-test.ogg")
        g_dur, g_wave = synthesize_gemini_voice_ogg(
            "開車專心",
            g_ogg,
            "AIza" + "SyFAKE_KEY_FOR_SELFTEST_1234567890",
            voice="Kore",
            request_fn=lambda m, p, k, payload=None, timeout=45: (200, mock_gem_resp),
        )
        assert abs(g_dur - 1.0) < 0.02 and os.path.getsize(g_ogg) > 500 and len(base64.b64decode(g_wave)) == 256

        # Auto-fallback to edge-tts when Gemini throws HTTP 429 quota error
        cfg_gem = dict(cfg, gemini_api_key="AIza" + "SyFAKE_KEY_FOR_SELFTEST_1234567890", gemini_voice="Kore", gemini_style=DEFAULT_GEMINI_STYLE)
        def fail_429(*_a, **_kw):
            raise RuntimeError("Gemini HTTP 429: RESOURCE_EXHAUSTED")
        fb_res = synthesize_voice_with_fallback(
            "fallback test",
            os.path.join(td, "fb.ogg"),
            cfg_gem,
            engine="auto",
            gemini_synth_fn=fail_429,
            edge_synth_fn=lambda t, p, voice=None, rate=None, pitch=None: (1.23, wave_b64),
        )
        assert fb_res["provider"] == "edge" and fb_res["fallback_used"] is True and "429" in fb_res["fallback_reason"], fb_res

        # Negative: GEMINI_API_KEY redacted everywhere & install-gemini-key rejects missing --stdin
        fake_gkey = "AIza" + "SyFAKE_SECRET_GEMINI_KEY_99999999999"  # split so repo scanners never see a key-shaped literal
        register_secret(fake_gkey)
        red_g = redact_secrets(f"err key={fake_gkey} token {fake_gkey}")
        assert fake_gkey not in red_g and "AIzaSy" not in red_g, red_g
        assert cmd_install_gemini_key([], cfg) == 1

        # 12. Outbound --reply-to payload builder (suppresses yellow mention ping) + negative checks
        ep_rep = build_send_extra_payload(reply_to="1234567890")
        assert ep_rep == {
            "message_reference": {"message_id": "1234567890", "fail_if_not_exists": False},
            "allowed_mentions": {"replied_user": False},
        }, ep_rep
        ep_no_rep = build_send_extra_payload()
        assert "allowed_mentions" not in ep_no_rep and "message_reference" not in ep_no_rep, ep_no_rep
        assert cmd_send(["--reply-to", "not-a-number", "hi"], cfg) == 1

        # 13. HeartbeatTracker zombie detection (2 consecutive missed ACKs triggers reconnect)
        hbt = HeartbeatTracker(max_missed_acks=2)
        assert hbt.on_send(now_mono=10.0, now_ts=1000.0) is True
        assert hbt.on_ack(now_mono=10.065, now_ts=1000.065) == 65
        assert hbt.missed_acks == 0 and hbt.awaiting_ack is False
        # Miss 1st ACK -> allowed once (missed_acks=1)
        assert hbt.on_send(now_mono=50.0, now_ts=1040.0) is True
        assert hbt.on_send(now_mono=90.0, now_ts=1080.0) is True and hbt.missed_acks == 1
        # Miss 2nd consecutive ACK -> returns False (force-close zombie WS!)
        assert hbt.on_send(now_mono=130.0, now_ts=1120.0) is False and hbt.missed_acks == 2

        # 14. evaluate_health() positive (PASS) + negative (stale ACK >120s, unread lag >180s, dead service -> FAIL)
        now_t = time.time()
        # Advance cursor to end of inbox so unread=0 for PASS check
        st_inb = os.stat(cfg["inbox_file"])
        atomic_write_private(
            cfg["inbox_cursor"],
            json.dumps({"inode": st_inb.st_ino, "offset": st_inb.st_size, "seen_ids": []}).encode("utf-8"),
        )
        write_health_telemetry(cfg["health_file"], {
            "pid": os.getpid(),
            "started_ts": now_t - 300.0,
            "state": "READY",
            "seq": 99,
            "session_active": True,
            "heartbeat_ms": 42,
            "last_ack_ts": now_t - 10.0,
            "missed_acks": 0,
            "reconnects": 0,
        })
        h_pass = evaluate_health(cfg, now_ts=now_t, service_state="active", check_pid=True)
        assert h_pass["ok"] is True and h_pass["status"] == "PASS" and h_pass["heartbeat_ms"] == 42, h_pass

        # Negative: stale ACK (150s old > 90s) -> FAIL
        write_health_telemetry(cfg["health_file"], {
            "pid": os.getpid(),
            "started_ts": now_t - 300.0,
            "state": "READY",
            "heartbeat_ms": 42,
            "last_ack_ts": now_t - 150.0,
            "missed_acks": 1,
            "reconnects": 0,
        })
        h_stale = evaluate_health(cfg, now_ts=now_t, service_state="active", check_pid=True)
        assert h_stale["ok"] is False and h_stale["status"] == "FAIL" and any("stale" in r for r in h_stale["reasons"]), h_stale

        # Negative: unread inbox lag > 180s (with fresh ACK) -> FAIL
        atomic_write_private(
            cfg["inbox_cursor"],
            json.dumps({"inode": st_inb.st_ino, "offset": 0, "seen_ids": []}).encode("utf-8"),
        )
        write_health_telemetry(cfg["health_file"], {
            "pid": os.getpid(),
            "started_ts": now_t - 300.0,
            "state": "READY",
            "heartbeat_ms": 42,
            "last_ack_ts": now_t - 5.0,
            "missed_acks": 0,
            "reconnects": 0,
        })
        # Inbox messages in selftest have ts 2026-12-15T12:42:00+08:00; test against ts+600s
        lag_now = _parse_iso_epoch("2026-12-15T12:42:00+08:00") + 600.0
        write_health_telemetry(cfg["health_file"], {
            "pid": os.getpid(),
            "started_ts": lag_now - 300.0,
            "state": "READY",
            "heartbeat_ms": 42,
            "last_ack_ts": lag_now - 5.0,
            "missed_acks": 0,
            "reconnects": 0,
        })
        h_lag = evaluate_health(cfg, now_ts=lag_now, service_state="active", check_pid=True)
        assert h_lag["ok"] is False and h_lag["reasons"] and all("unread inbox lag" in r for r in h_lag["reasons"]), h_lag

        # 15. Live Presence: Instant 💭 thinking receipt -> auto-replace with 👌 on reply + continuous typing keepalive
        if os.path.exists(cfg["pending_seen_file"]):
            os.unlink(cfg["pending_seen_file"])
        seen_ops = []
        def mock_seen_req(method, url, token, timeout=5.0):
            seen_ops.append((method, url))
            return True

        # Positive: human message triggers 💭 PUT + continuous typing keepalive ticks; stop signal deletes 💭, puts 👌 & halts keepalive
        ka_ticks = []
        ka = TypingKeepalive(interval_s=0.05, max_secs=2.0, initial_delay_s=0.0, typing_fn=lambda c: ka_ticks.append(time.monotonic()))
        r_pres = process_gateway_message({
            "id": "3001",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "please run a long check",
            "timestamp": "2026-12-16T00:45:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify,
            seen_fn=lambda c, mid, em: trigger_seen_receipt(c, mid, background=False, request_fn=mock_seen_req, emoji=em),
            typing_keepalive=ka)
        assert r_pres["action"] == "enqueued_inbox" and r_pres["seen_emoji"] == "💭"
        assert len(seen_ops) == 1 and seen_ops[0][0] == "PUT" and "/3001/reactions/%F0%9F%92%AD/@me" in seen_ops[0][1], seen_ops
        assert os.path.isfile(cfg["pending_seen_file"])
        time.sleep(0.16)
        assert len(ka_ticks) >= 2 and ka.active, f"Expected >=2 keepalive typing ticks, got {len(ka_ticks)}"

        # Stop signal / reply cleanup deletes 💭, puts 👌, and halts keepalive cleanly
        cleared_n = signal_reply_cleanup(cfg, request_fn=mock_seen_req)
        assert cleared_n == 1, cleared_n
        assert len(seen_ops) == 3, seen_ops
        assert seen_ops[1][0] == "DELETE" and "/3001/reactions/%F0%9F%92%AD/@me" in seen_ops[1][1], seen_ops
        assert seen_ops[2][0] == "PUT" and "/3001/reactions/%F0%9F%91%8C/@me" in seen_ops[2][1], seen_ops
        assert not os.path.exists(cfg["pending_seen_file"])
        time.sleep(0.08)
        assert not ka.active, "Keepalive must stop immediately after typing-stop.ts signal"
        ticks_after_stop = len(ka_ticks)
        time.sleep(0.10)
        assert len(ka_ticks) == ticks_after_stop, "No further typing ticks allowed after stop"

        # Negative 1: Hard ceiling stops keepalive automatically even without reply
        ka_cap_ticks = []
        ka_cap = TypingKeepalive(interval_s=0.04, max_secs=0.14, initial_delay_s=0.0, typing_fn=lambda c: ka_cap_ticks.append(time.monotonic()))
        ka_cap.start_or_reset(cfg)
        time.sleep(0.26)
        assert not ka_cap.active, "Keepalive must halt automatically at hard max_secs ceiling"
        assert 1 <= len(ka_cap_ticks) <= 5, ka_cap_ticks

        # Negative 2: HTTP 403 on reaction endpoint fails gracefully without breaking inbox enqueue or typing
        def mock_403(method, url, token, timeout=5.0):
            raise urllib.error.HTTPError(url, 403, "Missing Permissions", {}, None)
        t_403_calls = []
        r_403 = process_gateway_message({
            "id": "3002",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "still deliver even if reaction 403",
            "timestamp": "2026-12-16T00:46:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify,
            seen_fn=lambda c, mid: trigger_seen_receipt(c, mid, background=False, request_fn=mock_403),
            typing_fn=lambda c: t_403_calls.append(1))
        assert r_403["action"] == "enqueued_inbox" and len(t_403_calls) == 1
        clear_pending_seen(cfg, request_fn=mock_403)

        # Negative 3: Bang command (!ping) and bot messages NEVER trigger 👌 or typing keepalive
        neg_seen = []
        neg_ka_ticks = []
        neg_ka = TypingKeepalive(interval_s=0.05, max_secs=0.5, initial_delay_s=0.0, typing_fn=lambda c: neg_ka_ticks.append(1))
        r_b_neg = process_gateway_message({
            "id": "3003",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "!ping",
            "timestamp": "2026-12-16T00:47:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify,
            seen_fn=lambda c, mid: neg_seen.append(mid),
            typing_keepalive=neg_ka,
            bang_reply_fn=_capture_bang, runtime_state=mock_runtime)
        assert r_b_neg["action"] == "bang_command"
        r_bot_neg = process_gateway_message({
            "id": "3004",
            "channel_id": cfg["channel_id"],
            "author": {"id": "222", "username": "ChiefBot", "bot": True},
            "content": "bot message",
            "timestamp": "2026-12-16T00:47:05+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify,
            seen_fn=lambda c, mid: neg_seen.append(mid),
            typing_keepalive=neg_ka)
        assert r_bot_neg["action"] == "recorded_only_bot"
        assert len(neg_seen) == 0 and len(neg_ka_ticks) == 0 and not neg_ka.active

        # 16. Native Interactive Buttons + Modals + Gateway INTERACTION_CREATE (positive + negative)
        # Positive 16a: --button builder produces valid Discord Action Rows (auto-wrapping >5 into 2 rows + link button)
        rows_btn = build_button_components([
            "Approve|primary|act:ok",
            "Cancel|danger|act:no",
            "Done|success|act:done",
            "Info|secondary|act:info",
            "Docs|link||https://example.com/docs",
            "Row2|primary|act:row2",
        ])
        assert len(rows_btn) == 2 and rows_btn[0]["type"] == 1 and len(rows_btn[0]["components"]) == 5
        assert len(rows_btn[1]["components"]) == 1 and rows_btn[0]["components"][4]["url"] == "https://example.com/docs"
        panel_emb, panel_comp = build_panel_payload()
        panel_btns = panel_comp[0]["components"]
        assert panel_emb["color"] == EMBED_COLOR_SKY and len(panel_btns) == 2
        assert [b["custom_id"] for b in panel_btns] == [
            "modal:lead_note:manual", "modal:quick_task",
        ]
        assert [b["label"] for b in panel_btns] == ["記客戶報價", "派發任務"]
        # Must-not-exist regression: zero onboard_client in panel, zero emojis on any panel button
        assert "modal:onboard_client" not in [b["custom_id"] for b in panel_btns]
        assert all("開通新客戶" not in b["label"] for b in panel_btns)
        assert all(not _has_button_emoji(b["label"]) for b in panel_btns), f"emoji in panel: {panel_btns}"
        # Negative check on emoji detector itself
        for bad_lbl in ("🚀 開通新客戶", "✓ 已私訊", "⏳ 正在重寫...", "✅ 已私訊", "📝 記客戶報價", "⚡ 派發任務"):
            assert _has_button_emoji(bad_lbl), f"emoji detector missed {bad_lbl}"

        # Negative 16b: malformed --button spec & emoji buttons rejected with non-zero exit
        assert cmd_send(["--button", "broken-no-pipes", "hi"], cfg) == 1
        assert cmd_send(["--button", "bad|invalidstyle|id1", "hi"], cfg) == 1
        assert cmd_send(["--button", "badlink|link||ftp://nope", "hi"], cfg) == 1
        assert cmd_send(["--button", "🚀 開通新客戶|primary|act:emoji", "hi"], cfg) == 1
        assert cmd_send(["--button", "✓ 已私訊|success|act:check", "hi"], cfg) == 1
        for bad_comp_json in (
            json.dumps([{"type": 1, "components": [{"type": 2, "style": 1, "label": "🔥 Deploy", "custom_id": "act:x"}]}]),
            json.dumps([{"type": 1, "components": [{"type": 3, "custom_id": "sel:x", "placeholder": "🔎 選一個", "options": [{"label": "A", "value": "a"}]}]}]),
            json.dumps([{"type": 1, "components": [{"type": 3, "custom_id": "sel:x", "options": [{"label": "⚡ A", "value": "a"}]}]}]),
            json.dumps([{"type": 1, "components": [{"type": 3, "custom_id": "sel:x", "options": [{"label": "A", "value": "a", "description": "✅ 說明"}]}]}]),
        ):
            assert cmd_send(["--components-json", bad_comp_json, "hi"], cfg) == 1, bad_comp_json
        # Positive 16b+: plain-text raw --components-json (type=2 + type=3) passes validation
        clean_comp_rows = validate_components_payload([
            {"type": 1, "components": [{"type": 2, "style": 1, "label": "Deploy", "custom_id": "act:ok"}]},
            {"type": 1, "components": [{"type": 3, "custom_id": "sel:ok", "placeholder": "選一個", "options": [{"label": "選項A", "value": "a", "description": "純文字說明"}]}]},
        ])
        assert len(clean_comp_rows) == 2

        # Positive 16c: INTERACTION_CREATE type 3 modal:onboard_client -> type 9 MODAL callback still supported if explicitly invoked
        cb_log = []
        def mock_cb(iid, itok, payload):
            cb_log.append((iid, itok, payload))
            return True, "HTTP 204"
        r_modal_open = process_gateway_interaction({
            "id": "9001", "token": "ix_secret_tok_1", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "modal:onboard_client", "component_type": 2},
            "message": {"id": "8001", "components": panel_comp},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_modal_open["action"] == "opened_modal" and r_modal_open["ok"] is True
        assert cb_log[-1][2]["type"] == 9 and len(cb_log[-1][2]["data"]["components"]) == 4

        # Positive 16d: lead:sent:<uid> invokes lead-mark handler + emits type 7 UPDATE_MESSAGE (zero emojis) WITHOUT waking Chief
        lead_row_orig = build_button_components([
            "已私訊|success|lead:sent:uid_abc",
            "對方已回|primary|lead:replied:uid_abc",
            "記備註|secondary|modal:lead_note:uid_abc",
            "重寫|secondary|lead:rewrite:uid_abc",
        ])
        mark_calls = []
        inbox_before_ix = len([ln for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()])
        r_lead_sent = process_gateway_interaction({
            "id": "9002", "token": "ix_secret_tok_2", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "lead:sent:uid_abc", "component_type": 2},
            "message": {"id": "8002", "components": lead_row_orig},
        }, cfg, bot_user_id="222", callback_fn=mock_cb,
            lead_mark_fn=lambda t, s, n="": (mark_calls.append((t, s, n)), (True, "ok"))[1],
            notify_fn=mock_notify)
        assert r_lead_sent["action"] == "lead_marked_silent" and mark_calls == [("uid_abc", "sent", "")]
        cb7_sent = cb_log[-1][2]
        assert cb7_sent["type"] == 7
        sent_btns = cb7_sent["data"]["components"][0]["components"]
        assert sent_btns[0]["disabled"] is True and sent_btns[0]["label"] == "已標記：已私訊"
        assert all(not _has_button_emoji(b["label"]) for b in sent_btns), f"emoji in sent_btns: {sent_btns}"
        assert not sent_btns[1].get("disabled") and not sent_btns[2].get("disabled"), "replied & note stay clickable!"
        inbox_after_sent = len([ln for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()])
        assert inbox_after_sent == inbox_before_ix, "lead:sent must NOT wake Chief in inbox.jsonl"

        # Legacy emoji button click (already-posted Discord message) still normalizes to plain emoji-free label
        legacy_lead_row = [{"type": 1, "components": [{"type": 2, "style": 3, "label": "✅ 已私訊", "custom_id": "lead:sent:uid_legacy"}]}]
        legacy_updated = _update_lead_components(legacy_lead_row, "lead:sent:uid_legacy", "sent", ok=True)
        assert legacy_updated[0]["components"][0]["label"] == "已標記：已私訊"
        assert not _has_button_emoji(legacy_updated[0]["components"][0]["label"])

        # Positive 16e: lead:rewrite:<uid> & generic button emit type 7 (zero emojis) AND enqueue to inbox.jsonl
        r_rewrite = process_gateway_interaction({
            "id": "9003", "token": "ix_secret_tok_3", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "lead:rewrite:uid_abc", "component_type": 2},
            "message": {"id": "8002", "components": lead_row_orig},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_rewrite["action"] == "enqueued_button" and cb_log[-1][2]["type"] == 7
        assert r_rewrite["inbox_record"]["id"] == "ix-9003" and r_rewrite["inbox_record"]["event_type"] == "button"
        rewrite_btns = cb_log[-1][2]["data"]["components"][0]["components"]
        assert rewrite_btns[3]["label"] == "重寫中..."
        assert all(not _has_button_emoji(b["label"]) for b in rewrite_btns)

        gen_rows = build_button_components(["Deploy Now|primary|ops:deploy", "Abort|danger|ops:abort"])
        r_gen = process_gateway_interaction({
            "id": "9004", "token": "ix_secret_tok_4", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "ops:deploy", "component_type": 2},
            "message": {"id": "8003", "components": gen_rows},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_gen["action"] == "enqueued_button" and cb_log[-1][2]["type"] == 7
        gen_updated = cb_log[-1][2]["data"]["components"][0]["components"]
        assert all(b.get("disabled") for b in gen_updated)
        assert gen_updated[0]["label"] == "已選：Deploy Now"
        assert all(not _has_button_emoji(b["label"]) for b in gen_updated)
        assert r_gen["inbox_record"]["content"] == "[Button: Deploy Now] (ops:deploy)"

        # Positive 16f: MODAL_SUBMIT (type 5) parses fields, redacts secrets, emits cold-Catppuccin type 4 embed & enqueues
        fake_modal_sec = "AIza" + "SyFAKE_MODAL_SECRET_KEY_1234567890"
        register_secret(fake_modal_sec)
        r_msub = process_gateway_interaction({
            "id": "9005", "token": "ix_secret_tok_5", "type": 5,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {
                "custom_id": "modal:onboard_client",
                "components": [
                    {"type": 1, "components": [{"type": 4, "custom_id": "sid", "value": "s03"}]},
                    {"type": 1, "components": [{"type": 4, "custom_id": "label", "value": "西野"}]},
                    {"type": 1, "components": [{"type": 4, "custom_id": "price_note", "value": f"¥380 key={fake_modal_sec}"}]},
                ],
            },
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_msub["action"] == "enqueued_modal_submit"
        cb4 = cb_log[-1][2]
        assert cb4["type"] == 4 and cb4["data"]["embeds"][0]["color"] in cold_colors
        cb4_dump = json.dumps(cb4, ensure_ascii=False)
        assert fake_modal_sec not in cb4_dump and "[REDACTED" in cb4_dump and ("fab" + "387") not in cb4_dump.lower()
        assert r_msub["inbox_record"]["event_type"] == "modal_submit" and r_msub["inbox_record"]["fields"]["sid"] == "s03"

        # Negative 16g: failing lead-mark subprocess degrades gracefully without crashing
        r_lead_fail = process_gateway_interaction({
            "id": "9006", "token": "ix_secret_tok_6", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "lead:skip:uid_missing", "component_type": 2},
            "message": {"id": "8004", "components": lead_row_orig},
        }, cfg, bot_user_id="222", callback_fn=mock_cb,
            lead_mark_fn=lambda t, s, n="": (False, "lead not found"),
            notify_fn=mock_notify)
        assert r_lead_fail["action"] == "lead_marked_silent" and r_lead_fail["mark_ok"] is False

        # Negative 16h: wrong channel_id & bot user interactions strictly rejected
        r_ix_wrong_ch = process_gateway_interaction({
            "id": "9007", "token": "ix_tok_7", "type": 3,
            "channel_id": "999999999999999999",
            "member": {"user": {"id": "333", "bot": False}},
            "data": {"custom_id": "ops:deploy"},
        }, cfg, bot_user_id="222", callback_fn=mock_cb)
        assert r_ix_wrong_ch["action"] == "ignored_channel"

        r_ix_bot = process_gateway_interaction({
            "id": "9008", "token": "ix_tok_8", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "222", "bot": True}},
            "data": {"custom_id": "ops:deploy"},
        }, cfg, bot_user_id="222", callback_fn=mock_cb)
        assert r_ix_bot["action"] == "ignored_bot"

        # 17. Dynamic On-the-Fly Modals Registry (TTL 72h, 0600, type 9 pre-fill, type 5 submit, expired fallback, invalid reject)
        dyn_spec = {
            "custom_id": "dmodal:tweak_copy_01",
            "title": "微調開場文案",
            "fields": [
                {
                    "custom_id": "opener",
                    "label": "開場白內容",
                    "style": "paragraph",
                    "required": True,
                    "placeholder": "輸入要調整的開場白",
                    "value": "預設預填的開場白文字",
                },
                {
                    "custom_id": "tone",
                    "label": "語氣備註",
                    "style": "short",
                    "required": False,
                    "value": "自然口語",
                },
            ],
        }
        reg_ok = register_dynamic_modals([dyn_spec], cfg["dynamic_modals_file"], ttl_s=72 * 3600)
        assert len(reg_ok) == 1 and os.path.isfile(cfg["dynamic_modals_file"])
        assert (os.stat(cfg["dynamic_modals_file"]).st_mode & 0o777) == 0o600

        # Positive 17a: button click matching dmodal:* opens type 9 MODAL with pre-filled values
        dyn_btn_row = build_button_components(["改文字|primary|dmodal:tweak_copy_01"])
        r_dmod_open = process_gateway_interaction({
            "id": "9101", "token": "ix_dmod_tok_1", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "dmodal:tweak_copy_01", "component_type": 2},
            "message": {"id": "8101", "components": dyn_btn_row},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_dmod_open["action"] == "opened_dynamic_modal" and r_dmod_open["ok"] is True
        cb9_dyn = cb_log[-1][2]
        assert cb9_dyn["type"] == 9 and cb9_dyn["data"]["title"] == "微調開場文案"
        assert cb9_dyn["data"]["components"][0]["components"][0]["value"] == "預設預填的開場白文字"
        assert cb9_dyn["data"]["components"][1]["components"][0]["value"] == "自然口語"

        # Positive 17b: MODAL_SUBMIT type 5 redacts secrets, emits cold-Catppuccin embed (zero emojis), starts typing & enqueues
        dyn_ka_ticks = []
        dyn_ka = TypingKeepalive(
            typing_fn=lambda c: dyn_ka_ticks.append(1) or True,
            interval_s=0.05,
            max_secs=0.3,
            initial_delay_s=0.0,
        )
        fake_dyn_sec = "AIza" + "SyFAKE_DYNAMIC_MODAL_SECRET_999"
        register_secret(fake_dyn_sec)
        r_dmod_sub = process_gateway_interaction({
            "id": "9102", "token": "ix_dmod_tok_2", "type": 5,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {
                "custom_id": "dmodal:tweak_copy_01",
                "components": [
                    {"type": 1, "components": [{"type": 4, "custom_id": "opener", "value": f"新文案 tok={fake_dyn_sec}"}]},
                    {"type": 1, "components": [{"type": 4, "custom_id": "tone", "value": "直接"}]},
                ],
            },
        }, cfg, bot_user_id="222", callback_fn=mock_cb, typing_keepalive=dyn_ka, notify_fn=mock_notify)
        dyn_ka.stop()
        assert r_dmod_sub["action"] == "enqueued_modal_submit"
        cb4_dyn = cb_log[-1][2]
        assert cb4_dyn["type"] == 4 and cb4_dyn["data"]["embeds"][0]["color"] == EMBED_COLOR_SKY
        assert not _has_button_emoji(cb4_dyn["data"]["embeds"][0]["title"])
        cb4_dyn_dump = json.dumps(cb4_dyn, ensure_ascii=False)
        assert fake_dyn_sec not in cb4_dyn_dump and "[REDACTED" in cb4_dyn_dump
        assert r_dmod_sub["inbox_record"]["event_type"] == "modal_submit"
        assert r_dmod_sub["inbox_record"]["custom_id"] == "dmodal:tweak_copy_01"

        # Negative 17c: expired/missing dynamic modal returns graceful type 4 ephemeral fallback instead of crashing
        register_dynamic_modals([{"custom_id": "dmodal:expired_01", "title": "舊表單", "fields": [{"custom_id": "a", "label": "A"}]}],
                                cfg["dynamic_modals_file"], ttl_s=1.0, now=1000.0)
        assert lookup_dynamic_modal("dmodal:expired_01", cfg["dynamic_modals_file"], now=2000.0) is None
        r_dmod_exp = process_gateway_interaction({
            "id": "9103", "token": "ix_dmod_tok_3", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "dmodal:missing_999", "component_type": 2},
            "message": {"id": "8102", "components": []},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_dmod_exp["action"] == "dynamic_modal_expired"
        assert cb_log[-1][2]["type"] == 4 and "過期" in cb_log[-1][2]["data"]["content"]

        # Negative 17d: invalid dynamic modal specs (0 fields, >5 fields, bad style) strictly rejected
        for bad_modal in (
            {"custom_id": "dmodal:empty", "title": "空", "fields": []},
            {"custom_id": "dmodal:too_many", "title": "太多", "fields": [{"custom_id": f"f{k}", "label": f"L{k}"} for k in range(6)]},
            {"custom_id": "dmodal:bad_style", "title": "錯", "fields": [{"custom_id": "f1", "label": "L1", "style": "huge"}]},
        ):
            assert cmd_send(["--modal-json", json.dumps(bad_modal), "hi"], cfg) == 1

        # 18. Native Discord String Select Menus (type=3, zero emojis, INTERACTION_CREATE component_type=3)
        sel_row = parse_select_spec("pick:model|選擇模型|方案A=opt_a:穩定首選;方案B=opt_b:快速測試;方案C=opt_c")
        assert sel_row["type"] == 1 and sel_row["components"][0]["type"] == 3
        assert len(sel_row["components"][0]["options"]) == 3
        assert sel_row["components"][0]["options"][0]["description"] == "穩定首選"
        assert not _has_button_emoji(sel_row["components"][0]["placeholder"])

        # Positive 18a: INTERACTION_CREATE component_type=3 emits type 7 disabled '已選：<label>' + enqueues select_menu
        r_sel = process_gateway_interaction({
            "id": "9201", "token": "ix_sel_tok_1", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "333", "global_name": "syuan", "bot": False}},
            "data": {"custom_id": "pick:model", "component_type": 3, "values": ["opt_b"]},
            "message": {"id": "8201", "components": [sel_row]},
        }, cfg, bot_user_id="222", callback_fn=mock_cb, notify_fn=mock_notify)
        assert r_sel["action"] == "enqueued_select_menu" and cb_log[-1][2]["type"] == 7
        sel_after = cb_log[-1][2]["data"]["components"][0]["components"][0]
        assert sel_after["disabled"] is True and sel_after["placeholder"] == "已選：方案B"
        assert not _has_button_emoji(sel_after["placeholder"])
        sel_inb = r_sel["inbox_record"]
        assert sel_inb["id"] == "ix-9201" and sel_inb["event_type"] == "select_menu"
        assert sel_inb["values"] == ["opt_b"] and sel_inb["labels"] == ["方案B"]
        assert sel_inb["content"] == "[Select: 方案B] (pick:model=opt_b)"

        # Negative 18b: wrong channel, bot actor, malformed --select, and emoji in select label/placeholder rejected
        r_sel_wrong = process_gateway_interaction({
            "id": "9202", "token": "ix_sel_tok_2", "type": 3,
            "channel_id": "999999999999999999",
            "member": {"user": {"id": "333", "bot": False}},
            "data": {"custom_id": "pick:model", "component_type": 3, "values": ["opt_a"]},
        }, cfg, bot_user_id="222", callback_fn=mock_cb)
        assert r_sel_wrong["action"] == "ignored_channel"

        r_sel_bot = process_gateway_interaction({
            "id": "9203", "token": "ix_sel_tok_3", "type": 3,
            "channel_id": cfg["channel_id"],
            "member": {"user": {"id": "222", "bot": True}},
            "data": {"custom_id": "pick:model", "component_type": 3, "values": ["opt_a"]},
        }, cfg, bot_user_id="222", callback_fn=mock_cb)
        assert r_sel_bot["action"] == "ignored_bot"

        assert cmd_send(["--select", "broken_no_pipes", "hi"], cfg) == 1
        assert cmd_send(["--select", "pick:bad|選一個|🚀 方案A=opt_a", "hi"], cfg) == 1
        assert cmd_send(["--select", "pick:bad|⚡ 選一個|方案A=opt_a", "hi"], cfg) == 1

        # 19. In-Place Edit & Live Progress Cards (start -> working/verifying/done/failed PATCH, monochrome geometric glyphs, zero cartoon emojis, zero orange, zero-emoji buttons/selects)
        FORBIDDEN_PROGRESS_GLYPHS = ("⚡", "✅", "🔎", "❌", "▫️", "█", "░", "~~")
        def _assert_clean_progress_embed(emb):
            for txt in (
                (emb.get("author") or {}).get("name", ""),
                emb.get("title", ""),
                emb.get("description", ""),
                (emb.get("footer") or {}).get("text", ""),
            ):
                for bad_g in FORBIDDEN_PROGRESS_GLYPHS:
                    assert bad_g not in txt, f"forbidden glyph {bad_g!r} in progress embed text: {txt!r}"

        prog_sent = []
        prog_patched = []
        def mock_prog_send(url, token, content, extra_payload=None):
            prog_sent.append((url, extra_payload))
            return 200, {"id": "777001"}
        def mock_prog_patch(url, token, payload):
            prog_patched.append((url, payload))
            return 200, {"id": "777001"}

        assert cmd_progress([
            "start", "--key", "deploy-v2", "--title", "升級 Discord UI 引擎",
            "--detail", "正在實作動態表單與選單", "--steps", "寫入程式碼|跑自測|重啟驗證",
        ], cfg, send_fn=mock_prog_send) == 0
        assert len(prog_sent) == 1 and os.path.isfile(cfg["progress_cards_file"])
        assert (os.stat(cfg["progress_cards_file"]).st_mode & 0o777) == 0o600
        start_emb = prog_sent[0][1]["embeds"][0]
        _assert_clean_progress_embed(start_emb)
        assert start_emb["color"] == EMBED_COLOR_BLUE and start_emb["color"] != FORBIDDEN_ORANGE_COLOR
        assert start_emb["title"] == "升級 Discord UI 引擎" and not _has_button_emoji(start_emb["title"])
        assert start_emb["author"]["name"] == "◉ 進行中 · 0/3"
        assert "%" not in start_emb["author"]["name"] and "%" not in start_emb["description"]
        exp_start_steps = ("◉  **寫入程式碼**", "○  跑自測", "○  重啟驗證")
        assert "\n\n".join(exp_start_steps) in start_emb["description"]
        assert "\n\n> 正在實作動態表單與選單" in start_emb["description"]
        assert start_emb["footer"]["text"].startswith("耗時 0s · ") and start_emb["footer"]["text"].endswith(" 更新")
        assert "state=" not in start_emb["footer"]["text"]

        for st_name, expected_color, step_n, exp_author, exp_step_lines in (
            (
                "verifying", EMBED_COLOR_LAV, 1,
                "◎ 獨立驗收中 · 1/3",
                ("✓  寫入程式碼", "◎  **跑自測**", "○  重啟驗證"),
            ),
            (
                "done", EMBED_COLOR_TEAL, 3,
                "✓ 已完成 · 3/3",
                ("✓  寫入程式碼", "✓  跑自測", "✓  重啟驗證"),
            ),
            (
                "failed", EMBED_COLOR_PINK, 1,
                "✕ 執行失敗 · 1/3",
                ("✓  寫入程式碼", "✕  **跑自測**", "○  重啟驗證"),
            ),
        ):
            assert cmd_progress([
                "update", "--key", "deploy-v2", "--state", st_name,
                "--detail", f"進度：{st_name}", "--step-done", str(step_n),
            ], cfg, patch_fn=mock_prog_patch) == 0
            p_url, p_body = prog_patched[-1]
            assert p_url.endswith("/messages/777001")
            emb_u = p_body["embeds"][0]
            _assert_clean_progress_embed(emb_u)
            assert emb_u["color"] == expected_color and emb_u["color"] != FORBIDDEN_ORANGE_COLOR
            assert emb_u["title"] == "升級 Discord UI 引擎" and "[" not in emb_u["title"]
            assert emb_u["author"]["name"] == exp_author
            assert "%" not in emb_u["author"]["name"] and "%" not in emb_u["description"]
            assert "\n\n".join(exp_step_lines) in emb_u["description"], f"missing airy steps in {emb_u['description']}"
            assert f"\n\n> 進度：{st_name}" in emb_u["description"]
            assert "耗時 " in emb_u["footer"]["text"] and emb_u["footer"]["text"].endswith(" 更新")
            assert "state=" not in emb_u["footer"]["text"]

        emb_min = build_progress_embed("純文字任務", "working", detail="第一行\n\n第二行", elapsed_s=85)
        _assert_clean_progress_embed(emb_min)
        assert emb_min["author"]["name"] == "◉ 進行中"
        assert emb_min["description"] == "> 第一行\n> 第二行"
        assert emb_min["footer"]["text"].startswith("耗時 1m25s · ") and "state=" not in emb_min["footer"]["text"]

        emb_no_elapsed = build_progress_embed("無計時任務", "done")
        _assert_clean_progress_embed(emb_no_elapsed)
        assert emb_no_elapsed["author"]["name"] == "✓ 已完成"
        assert "耗時" not in emb_no_elapsed["footer"]["text"] and emb_no_elapsed["footer"]["text"].endswith(" 更新")
        assert "state=" not in emb_no_elapsed["footer"]["text"]

        # Positive 19b: cmd_edit PATCHes exact message_id with embed + fields + clear-components
        edit_patches = []
        assert cmd_edit([
            "777001", "更新後內文", "--embed-title", "狀態更新", "--embed-color", "#94e2d5",
            "--field", "檔案|coo/debian/chief-discord.py|inline",
            "--field", "指令|python3 chief-discord.py --selftest",
            "--clear-components",
        ], cfg, patch_fn=lambda u, t, p: edit_patches.append((u, p)) or (200, {"id": "777001"})) == 0
        assert edit_patches[0][0].endswith("/messages/777001")
        assert edit_patches[0][1]["components"] == [] and edit_patches[0][1]["embeds"][0]["color"] == EMBED_COLOR_TEAL
        assert edit_patches[0][1]["embeds"][0]["fields"] == [
            {"name": "檔案", "value": "coo/debian/chief-discord.py", "inline": True},
            {"name": "指令", "value": "python3 chief-discord.py --selftest", "inline": False},
        ]

        # Positive 19d: progress start/update with repeatable --field (inline + block), secret redaction, persistence, replace, and --clear-fields
        fake_field_secret = "AIza" + "SyFAKE_FIELD_SECRET_9999"
        register_secret(fake_field_secret)
        assert cmd_progress([
            "start", "--key", "deploy-fields", "--title", "進度卡欄位測試",
            "--detail", "完整攤開技術細節", "--steps", "修改|驗證",
            "--field", "修改檔案|chief-discord.py|inline",
            "--field", f"檢查命令|selftest token={fake_field_secret}|false",
            "--button", "查看詳情|secondary|act:field_ok",
        ], cfg, send_fn=mock_prog_send) == 0
        f_start_payload = prog_sent[-1][1]
        f_start_emb = f_start_payload["embeds"][0]
        _assert_clean_progress_embed(f_start_emb)
        assert all(not _has_button_emoji(b["label"]) for r in f_start_payload["components"] for b in r["components"])
        assert len(f_start_emb["fields"]) == 2
        assert f_start_emb["fields"][0] == {"name": "修改檔案", "value": "chief-discord.py", "inline": True}
        assert f_start_emb["fields"][1]["name"] == "檢查命令" and f_start_emb["fields"][1]["inline"] is False
        assert fake_field_secret not in f_start_emb["fields"][1]["value"] and "[REDACTED" in f_start_emb["fields"][1]["value"]
        raw_cards_txt = open(cfg["progress_cards_file"], encoding="utf-8").read()
        assert fake_field_secret not in raw_cards_txt

        # Update without --field preserves persisted fields
        assert cmd_progress([
            "update", "--key", "deploy-fields", "--state", "verifying", "--step-done", "1",
        ], cfg, patch_fn=mock_prog_patch) == 0
        f_keep_emb = prog_patched[-1][1]["embeds"][0]
        _assert_clean_progress_embed(f_keep_emb)
        assert f_keep_emb["fields"] == f_start_emb["fields"]

        # Update with --field replaces persisted fields
        assert cmd_progress([
            "update", "--key", "deploy-fields", "--state", "done",
            "--field", "結果|22/22 PASS|1",
        ], cfg, patch_fn=mock_prog_patch) == 0
        f_rep_emb = prog_patched[-1][1]["embeds"][0]
        _assert_clean_progress_embed(f_rep_emb)
        assert f_rep_emb["fields"] == [{"name": "結果", "value": "22/22 PASS", "inline": True}]

        # Update with --clear-fields clears persisted fields
        assert cmd_progress([
            "update", "--key", "deploy-fields", "--state", "done", "--clear-fields",
        ], cfg, patch_fn=mock_prog_patch) == 0
        f_clr_emb = prog_patched[-1][1]["embeds"][0]
        _assert_clean_progress_embed(f_clr_emb)
        assert "fields" not in f_clr_emb

        # Negative 19c: non-numeric edit id, forbidden orange color, unknown progress key, invalid progress state, malformed --field, and emoji buttons/selects rejected
        assert cmd_edit(["not-a-num", "hi"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_edit(["777001", "--embed-title", "bad", "--embed-color", "#" + "fab" + "387"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_edit(["777001", "--field", "no_pipe"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_progress(["start", "--key", "bad-f", "--title", "壞欄位", "--field", "no_pipe"], cfg, send_fn=mock_prog_send) == 1
        assert cmd_progress(["update", "--key", "deploy-fields", "--state", "done", "--field", "|empty_name"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_progress(["update", "--key", "deploy-fields", "--state", "done", "--field", "empty_val|   |inline"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_progress(["update", "--key", "nonexistent-key", "--state", "done"], cfg, patch_fn=mock_prog_patch) == 1
        assert cmd_progress(["update", "--key", "deploy-v2", "--state", "bogus_state"], cfg, patch_fn=mock_prog_patch) == 1
        try:
            build_progress_embed("壞狀態", "bogus_state")
            raise AssertionError("invalid state must raise ValueError")
        except ValueError:
            pass
        assert all(m["color"] != FORBIDDEN_ORANGE_COLOR for m in PROGRESS_STATES.values())
        assert all(not _has_button_emoji(b["label"]) for r in build_combined_components(buttons=["確定|primary|act:ok"]) for b in r["components"])
        assert cmd_progress(["start", "--key", "bad-sel", "--title", "壞選單", "--select", "pick:bad|選一個|⚡ 選項=opt_a"], cfg, send_fn=mock_prog_send) == 1
        _, panel_comp_chk = build_panel_payload()
        assert all(not _has_button_emoji(b["label"]) for r in panel_comp_chk for b in r["components"])
        for bad_sel in ("pick:bad|選一個|⚡ 選項=opt_a", "pick:bad|🔎 選一個|選項=opt_a"):
            try:
                build_combined_components(selects=[bad_sel])
                raise AssertionError(f"emoji in select must raise ValueError: {bad_sel}")
            except ValueError as exc:
                assert "emojis are forbidden" in str(exc)

        # 20. Zero-LLM !usage / usage instant quota command (positive + negative)
        usage_replies = []
        usage_seen = []
        usage_ka_ticks = []
        usage_ka = TypingKeepalive(
            typing_fn=lambda c: usage_ka_ticks.append(1) or True,
            interval_s=0.05,
            max_secs=0.3,
            initial_delay_s=0.0,
        )
        inbox_before_usage = len([ln for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()])
        for uid_msg, raw_txt in (("9301", "!usage"), ("9302", "  Usage  ")):
            r_u = process_gateway_message({
                "id": uid_msg,
                "channel_id": cfg["channel_id"],
                "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
                "content": raw_txt,
                "timestamp": "2026-12-16T01:12:00+08:00",
            }, cfg, download_media=False, notify_fn=mock_notify,
                seen_fn=lambda c, mid: usage_seen.append(mid),
                typing_keepalive=usage_ka,
                bang_reply_fn=lambda content="", extra_payload=None, command="": usage_replies.append((command, extra_payload)),
                usage_fn=lambda: mock_usage_sample)
            assert r_u["action"] == "bang_command" and r_u["command"] == "!usage"
        usage_ka.stop()
        assert len(usage_replies) == 2 and len(usage_seen) == 0 and len(usage_ka_ticks) == 0
        inbox_after_usage = len([ln for ln in open(cfg["inbox_file"], encoding="utf-8") if ln.strip()])
        assert inbox_after_usage == inbox_before_usage, "!usage/usage must NEVER enter inbox.jsonl"
        u_emb = usage_replies[0][1]["embeds"][0]
        assert u_emb["color"] == EMBED_COLOR_PINK and u_emb["color"] != FORBIDDEN_ORANGE_COLOR
        u_dump = json.dumps(u_emb, ensure_ascii=False)
        for must_have in ("9%", "63%", "50%", "100%", "12/20 22:08 CST", "12/16 10:00 CST", "滿額", "週額度", "5小時"):
            assert must_have in u_dump, f"missing '{must_have}' in usage embed: {u_dump}"
        assert not _has_button_emoji(u_emb["title"]) and not _has_button_emoji(u_dump)

        # Negative 20b: non-exact text like "usage 要怎麼看" is NOT hijacked -> enqueues normally to inbox.jsonl
        assert parse_bang_command("usage 要怎麼看") is None
        r_u_normal = process_gateway_message({
            "id": "9303",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "usage 要怎麼看",
            "timestamp": "2026-12-16T01:13:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=lambda c, mid: None, typing_fn=lambda c: None)
        assert r_u_normal["action"] == "enqueued_inbox"

        # Negative 20c: failed/malformed agy usage emits clean secret-redacted error embed without raising
        fake_u_sec = "AIza" + "SyFAKE_USAGE_ERR_SECRET_777"
        register_secret(fake_u_sec)
        err_emb_1 = build_usage_embed(usage_fn=lambda: (_ for _ in ()).throw(RuntimeError(f"fail key={fake_u_sec}")))
        assert err_emb_1["color"] == EMBED_COLOR_PINK and fake_u_sec not in err_emb_1["description"] and "[REDACTED" in err_emb_1["description"]
        err_emb_2 = build_usage_embed(usage_fn=lambda: {"broken": True})
        assert err_emb_2["color"] == EMBED_COLOR_PINK and "查詢失敗" in err_emb_2["title"]

        # Positive 20d: build_usage_embed with api_usage renders Gemini API telemetry field (clickable Usage + Spend URLs, zero backticks, zero emojis, zero orange)
        api_pos_emb = build_usage_embed(
            usage_fn=lambda: mock_usage_sample,
            api_usage_fn=lambda: {
                "backup_key_configured": True,
                "fallback_attempts": 2,
                "local_24h_tokens": {"input_tokens": 1_250_000, "cache_read_tokens": 420_000, "output_tokens": 18_500, "steps": 33},
                "billing_url": "https://aistudio.google.com/usage?project=example-proj",
                "spend_url": "https://aistudio.google.com/spend?project=example-proj",
                "spend_url_configured": True,
            },
        )
        assert api_pos_emb["color"] != FORBIDDEN_ORANGE_COLOR
        api_pos_dump = json.dumps(api_pos_emb, ensure_ascii=False)
        api_field_val = next(f["value"] for f in api_pos_emb["fields"] if f["name"] == "Gemini API 備援與本機 24h 實測")
        for must_have in (
            "Gemini API 備援與本機 24h 實測",
            "已就緒 (0600)",
            "2 次",
            "本機 24h（全階段）",
            "輸入 1.2M",
            "快取 420.0K",
            "輸出 18.5K",
            "帳單：[AI Studio 用量](https://aistudio.google.com/usage?project=example-proj) · [消費與餘額](https://aistudio.google.com/spend?project=example-proj)",
        ):
            assert must_have in api_pos_dump, f"missing '{must_have}' in api_usage embed: {api_pos_dump}"
        assert "`https://" not in api_field_val and "`http://" not in api_field_val, (
            f"backtick-wrapped URL leaked into api_usage field: {api_field_val}"
        )
        assert not _has_button_emoji(api_pos_dump), f"emoji leaked into api_usage embed: {api_pos_dump}"

        # Negative 20d-url: backticked/scheme-less URLs normalize cleanly; unsafe/non-https/Markdown-injection URLs fall back to safe HTTPS defaults
        api_norm_emb = build_usage_embed(
            usage_fn=lambda: mock_usage_sample,
            api_usage_fn=lambda: {
                "backup_key_configured": False,
                "fallback_attempts": 0,
                "local_24h_tokens": {},
                "billing_url": "`aistudio.google.com/usage`",
                "spend_url": "javascript:alert(1)",
            },
        )
        api_norm_val = next(f["value"] for f in api_norm_emb["fields"] if f["name"] == "Gemini API 備援與本機 24h 實測")
        assert "帳單：[AI Studio 用量](https://aistudio.google.com/usage) · [消費與餘額](https://aistudio.google.com/spend)" in api_norm_val, (
            f"URL sanitization failed: {api_norm_val}"
        )
        assert "`https://" not in api_norm_val and "`aistudio" not in api_norm_val, f"backticks leaked: {api_norm_val}"
        assert _sanitize_https_url("http://aistudio.google.com/spend", "https://aistudio.google.com/spend") == "https://aistudio.google.com/spend"
        assert _sanitize_https_url("https://aistudio.google.com/spend)([x](https://evil.example)", "https://aistudio.google.com/spend") == "https://aistudio.google.com/spend"
        # Stripped-PATH resolution check: _resolve_agy_safe_bin() still finds agy-safe without ~/.local/bin on PATH
        _orig_path_20 = os.environ.get("PATH")
        try:
            os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            _resolved_safe = _resolve_agy_safe_bin()
            if os.path.isfile(os.path.expanduser("~/.config/debian/agy-safe")) or os.path.isfile(os.path.expanduser("~/.local/bin/agy-safe")):
                assert _resolved_safe and os.access(_resolved_safe, os.X_OK), f"failed to resolve agy-safe under stripped PATH: {_resolved_safe}"
        finally:
            if _orig_path_20 is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = _orig_path_20

        # Negative 20e: failing or None api_usage_fn gracefully omits telemetry field without breaking subscription embed
        for bad_api_fn in (lambda: None, lambda: (_ for _ in ()).throw(RuntimeError("api-usage unavailable"))):
            api_neg_emb = build_usage_embed(usage_fn=lambda: mock_usage_sample, api_usage_fn=bad_api_fn)
            assert api_neg_emb["title"] == "AI 額度狀態" and api_neg_emb["color"] != FORBIDDEN_ORANGE_COLOR
            assert all(f["name"] != "Gemini API 備援與本機 24h 實測" for f in api_neg_emb["fields"])

        # 23. Zero-LLM Real-Time Progress Watcher (tmux + transcript extractors, spinner rotation, 2s change / 5s heartbeat, 429 backoff, no-clobber guard)
        import io as _io
        fake_watch_sec = "AIza" + "SyFAKE_WATCHER_SECRET_8888"
        register_secret(fake_watch_sec)

        # Positive 23a: extract_tmux_live_snapshot parses agy markers + checklist, strips ANSI & chrome, redacts secrets, caps <= 700 chars
        sample_tmux = (
            "\x1b[38;2;137;180;250m● Explored 2 files (foo.py, bar.py)\x1b[0m\n"
            f"● Ran (curl -s \"https://api.example.com?key={fake_watch_sec}\") (ctrl+o to expand)\n"
            "○ Thought for 12.4s (Inspecting worker output)\n"
            "⣯  1/3 steps · Running command...\n"
            "  ⎿  ✓ Preflight check\n"
            "     ● Run test suite\n"
            "     ○ Deploy build\n"
            "────────────────────────────────────────\n"
            ">\n"
            "────────────────────────────────────────\n"
            "esc to cancel    Gemini 4 Neon · high\n"
        )
        tmux_snap = extract_tmux_live_snapshot(sample_tmux)
        assert tmux_snap["raw_hash"] and len(tmux_snap["activity"]) <= 700
        assert "Explored 2 files" in tmux_snap["activity"] and "1/3 steps" in tmux_snap["activity"]
        assert "esc to cancel" not in tmux_snap["activity"] and "Gemini 4 Neon" not in tmux_snap["activity"]
        assert fake_watch_sec not in tmux_snap["activity"] and "[REDACTED" in tmux_snap["activity"]
        assert tmux_snap["checklist"] == ["✓ Preflight check", "◉ Run test suite", "○ Deploy build"]

        # Positive 23b: extract_transcript_live_snapshot parses partial/corrupt tail + tool_calls + update_steps + redacts secrets
        tr_path = os.path.join(td, "subagent-transcript.jsonl")
        with open(tr_path, "w", encoding="utf-8") as tf:
            tf.write('{"partial_truncated_line": \n')
            tf.write("not json at all\n")
            tf.write(json.dumps({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": '"/home/syuan/pure/coo/debian/chief-discord.py"'}},
                    {"name": "run_command", "args": {"toolSummary": f'"Run check key={fake_watch_sec}"'}},
                    {"name": "edit_file", "args": {"Path": '"/home/syuan/pure/coo/debian/chief-discord.py"'}},
                    {"name": "update_steps", "args": {"steps": [
                        {"title": "Read code", "status": "done"},
                        {"title": "Edit watcher", "status": "in_progress"},
                        {"title": "Restart daemon", "status": "pending"},
                    ]}},
                ],
            }) + "\n")
        tr_snap = extract_transcript_live_snapshot(tr_path)
        assert tr_snap["raw_hash"]
        assert "● Read chief-discord.py" in tr_snap["activity"]
        assert "● Edit chief-discord.py" in tr_snap["activity"]
        assert fake_watch_sec not in tr_snap["activity"] and "[REDACTED" in tr_snap["activity"]
        assert tr_snap["checklist"] == ["✓ Read code", "◉ Edit watcher", "○ Restart daemon"]

        # Positive 23c: --watch-pane & --watch-file persistence + preservation on update + watcher change-driven PATCH (>=2s) + heartbeat spinner rotation (>=5s) + single managed field
        w_sent = []
        w_patched = []
        assert cmd_progress([
            "start", "--key", "watch-live", "--title", "背景即時監控測試",
            "--detail", "監控工人執行狀態", "--steps", "準備|執行|驗收",
            "--field", "專案|chief-discord|inline",
            "--watch-pane", "livepilot:1.1",
            "--watch-file", tr_path,
        ], cfg, send_fn=lambda u, t, c, extra_payload=None: w_sent.append(extra_payload) or (200, {"id": "888001"})) == 0
        cards_disk = load_progress_cards(cfg["progress_cards_file"])
        assert cards_disk["watch-live"]["watch_pane"] == "livepilot:1.1"
        assert cards_disk["watch-live"]["watch_file"] == os.path.abspath(tr_path)

        # Updating without --watch-pane preserves existing watch targets
        assert cmd_progress([
            "update", "--key", "watch-live", "--state", "working", "--step-done", "1",
            "--detail", "持續推進中",
        ], cfg, patch_fn=lambda u, t, p: w_patched.append(p) or (200, {"id": "888001"})) == 0
        cards_disk = load_progress_cards(cfg["progress_cards_file"])
        assert cards_disk["watch-live"]["watch_pane"] == "livepilot:1.1"
        assert cards_disk["watch-live"]["watch_file"] == os.path.abspath(tr_path)

        w_clock = [float(cards_disk["watch-live"]["updated_ts"])]
        pane_state = {"text": "● Ran (first command)\n"}
        watcher_patches = []
        watcher = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: watcher_patches.append((u, p)) or (200, {"id": "888001"}),
            tmux_capture_fn=lambda tgt: pane_state["text"],
            time_fn=lambda: w_clock[0],
            mono_fn=lambda: w_clock[0],
        )

        # At t+0.5s (< 2.0s min_patch_s): should not patch yet
        w_clock[0] += 0.5
        assert watcher.step() == 0 and len(watcher_patches) == 0

        # At t+2.1s (>= 2.0s): change-driven fast PATCH #1 fires with spinner frame 0 ("◐")
        w_clock[0] += 1.6
        assert watcher.step() == 1 and len(watcher_patches) == 1
        emb1 = watcher_patches[-1][1]["embeds"][0]
        _assert_clean_progress_embed(emb1)
        assert emb1["author"]["name"].startswith("◐ 進行中"), emb1["author"]["name"]
        assert emb1["description"].endswith("> 持續推進中")
        assert [f["name"] for f in emb1["fields"]] == ["專案", PROGRESS_LIVE_FIELD_NAME]
        assert emb1["fields"][0]["value"] == "chief-discord"

        # At t+3.0s (0.9s after PATCH #1) with new output: rate-limited (< 2.0s)
        pane_state["text"] = "● Edited chief-discord.py\n"
        w_clock[0] += 0.9
        assert watcher.step() == 0 and len(watcher_patches) == 1

        # At t+4.2s (2.1s after PATCH #1): change-driven PATCH #2 fires with spinner frame 1 ("◓") and replaces managed field in-place (no duplicate!)
        w_clock[0] += 1.2
        assert watcher.step() == 1 and len(watcher_patches) == 2
        emb2 = watcher_patches[-1][1]["embeds"][0]
        _assert_clean_progress_embed(emb2)
        assert emb2["author"]["name"].startswith("◓ 進行中"), emb2["author"]["name"]
        assert [f["name"] for f in emb2["fields"]] == ["專案", PROGRESS_LIVE_FIELD_NAME]
        assert "Edited chief-discord.py" in emb2["fields"][1]["value"]

        # At t+6.5s (2.3s after PATCH #2, unchanged snapshot): no heartbeat yet (< 5.0s)
        w_clock[0] += 2.3
        assert watcher.step() == 0 and len(watcher_patches) == 2

        # At t+9.3s (5.1s after PATCH #2, unchanged snapshot): heartbeat PATCH #3 -> "◑"
        w_clock[0] += 2.8
        assert watcher.step() == 1 and len(watcher_patches) == 3
        assert watcher_patches[-1][1]["embeds"][0]["author"]["name"].startswith("◑ 進行中")

        # At t+14.4s (5.1s after PATCH #3, unchanged snapshot): heartbeat PATCH #4 -> "◒"
        w_clock[0] += 5.1
        assert watcher.step() == 1 and len(watcher_patches) == 4
        assert watcher_patches[-1][1]["embeds"][0]["author"]["name"].startswith("◒ 進行中")

        # Negative 23d: HTTP 429 with retry_after=3.5 triggers per-card backoff without raising
        def fail_429_patch(_u, _t, _p):
            raise urllib.error.HTTPError(
                "https://discord.com/api/v10/channels/1/messages/888001",
                429,
                "Too Many Requests",
                {"Retry-After": "3.5"},
                _io.BytesIO(b'{"retry_after": 3.5}'),
            )
        w_429 = ProgressWatcher(
            cfg,
            patch_fn=fail_429_patch,
            tmux_capture_fn=lambda tgt: "● Ran 429 probe\n",
            time_fn=lambda: w_clock[0],
            mono_fn=lambda: w_clock[0],
        )
        w_clock[0] += 6.0
        assert w_429.step() == 0
        assert w_429._cards_state["watch-live"]["backoff_until"] >= w_clock[0] + 3.4
        # While inside 3.5s backoff window, even with changed output, no patch attempt is made
        called_during_backoff = []
        w_429.patch_fn = lambda u, t, p: called_during_backoff.append(1) or (200, {"id": "888001"})
        w_clock[0] += 2.0
        assert w_429.step() == 0 and len(called_during_backoff) == 0
        # After backoff expires (> 3.5s), patches resume
        w_clock[0] += 2.0
        assert w_429.step() == 1 and len(called_during_backoff) == 1

        # Negative 23e: No-clobber race guard — if card transitions to done/failed mid-flight right before PATCH, watcher aborts PATCH!
        noclobber_patches = []
        def race_to_done_capture(_tgt):
            cmd_progress(["update", "--key", "watch-live", "--state", "done"], cfg, patch_fn=lambda u, t, p: (200, {"id": "888001"}))
            return "● Ran late capture\n"
        w_race = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: noclobber_patches.append(p) or (200, {"id": "888001"}),
            tmux_capture_fn=race_to_done_capture,
            time_fn=lambda: w_clock[0],
            mono_fn=lambda: w_clock[0],
        )
        w_clock[0] += 6.0
        assert w_race.step() == 0 and len(noclobber_patches) == 0
        cards_after_done = load_progress_cards(cfg["progress_cards_file"])
        assert cards_after_done["watch-live"]["state"] == "done"
        assert cards_after_done["watch-live"]["watch_pane"] == "" and cards_after_done["watch-live"]["watch_file"] == ""

        # Also verify transition to failed clears watch targets and blocks watcher PATCH
        assert cmd_progress([
            "start", "--key", "watch-fail", "--title", "失敗停止監控測試", "--watch-pane", "livepilot:1.1",
        ], cfg, send_fn=lambda u, t, c, extra_payload=None: (200, {"id": "888002"})) == 0
        w_clock[0] = float(load_progress_cards(cfg["progress_cards_file"])["watch-fail"]["updated_ts"])
        def race_to_fail_capture(_tgt):
            cmd_progress(["update", "--key", "watch-fail", "--state", "failed"], cfg, patch_fn=lambda u, t, p: (200, {"id": "888002"}))
            return "● Ran fail race\n"
        w_race_fail = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: noclobber_patches.append(p) or (200, {"id": "888002"}),
            tmux_capture_fn=race_to_fail_capture,
            time_fn=lambda: w_clock[0],
            mono_fn=lambda: w_clock[0],
        )
        w_clock[0] += 6.0
        assert w_race_fail.step() == 0 and len(noclobber_patches) == 0
        assert load_progress_cards(cfg["progress_cards_file"])["watch-fail"]["watch_pane"] == ""

        # Negative 23f: Missing/corrupt transcript file and non-existent tmux pane degrade gracefully without crashing
        missing_snap = extract_transcript_live_snapshot(os.path.join(td, "does-not-exist.jsonl"))
        assert missing_snap == {"activity": "", "checklist": [], "raw_hash": ""}
        corrupt_path = os.path.join(td, "corrupt.jsonl")
        with open(corrupt_path, "wb") as cf:
            cf.write(b"\xff\xfe\x00{broken json\n")
        assert extract_transcript_live_snapshot(corrupt_path) == {"activity": "", "checklist": [], "raw_hash": ""}
        assert extract_tmux_live_snapshot("") == {"activity": "", "checklist": [], "raw_hash": ""}
        assert capture_tmux_pane("__nonexistent_session_999__:99.99") == ""

        # 24. Sticky Bottom Card glide, debounce, anti-loop, no-clobber & 404 delete fallback (positive + negative)
        import contextlib as _ctx

        def _run_prog_json(p_args, *, s_fn=None, p_fn=None):
            buf = _io.StringIO()
            with _ctx.redirect_stdout(buf):
                rc = cmd_progress(p_args, cfg, send_fn=s_fn, patch_fn=p_fn)
            raw = buf.getvalue().strip()
            return rc, (json.loads(raw) if raw else None)

        # Positive 24a: progress start defaults sticky=True, preserves Chief --field, and sticky card glides to bottom when >=2 messages & >=6s cooldown
        rc_st, out_st = _run_prog_json(
            [
                "start", "--key", "sticky-main", "--title", "置底浮游進度卡",
                "--detail", "測試置底浮游與欄位保留", "--steps", "準備|推進",
                "--field", "負責人|Chief|inline",
            ],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "950001"}),
        )
        assert rc_st == 0 and out_st["sticky"] is True
        st_cards = load_progress_cards(cfg["progress_cards_file"])
        assert st_cards["sticky-main"]["sticky"] is True and st_cards["sticky-main"]["message_id"] == "950001"

        st_clock = [float(st_cards["sticky-main"]["updated_ts"])]
        st_patches = []
        st_posts = []
        st_deletes = []
        next_post_id = [950100]

        def mock_sticky_send(url, token, payload):
            next_post_id[0] += 1
            nid = str(next_post_id[0])
            st_posts.append((url, payload, nid))
            return 200, {"id": nid}

        def mock_sticky_delete(url, token):
            st_deletes.append(url)
            return 204, {}

        st_watcher = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: st_patches.append((u, p)) or (200, {"id": "950001"}),
            send_fn=mock_sticky_send,
            delete_fn=mock_sticky_delete,
            time_fn=lambda: st_clock[0],
            mono_fn=lambda: st_clock[0],
        )

        # Negative 24b: messages_after < 2 (only 1 message) does NOT repost even after cooldown
        st_watcher.notify_channel_message("70001")
        st_clock[0] += 7.0
        assert st_watcher.step() == 0 and len(st_posts) == 0 and len(st_deletes) == 0

        # Positive 24c: 2nd message arrives -> >=2 messages & >=6s cooldown -> reposts, updates message_id, deletes old, resets messages_after=0, preserves --field
        st_watcher.notify_channel_message("70002")
        assert st_watcher.step() == 1
        assert len(st_posts) == 1 and st_posts[0][0].endswith(f"/channels/{cfg['channel_id']}/messages")
        assert st_posts[0][1]["embeds"][0]["fields"] == [{"name": "負責人", "value": "Chief", "inline": True}]
        assert len(st_deletes) == 1 and st_deletes[0].endswith("/messages/950001")
        repost_mid = st_posts[0][2]
        st_cards_after = load_progress_cards(cfg["progress_cards_file"])
        assert st_cards_after["sticky-main"]["message_id"] == repost_mid
        assert st_watcher._cards_state["sticky-main"]["messages_after"] == 0

        # Negative 24d: Bot's own repost ID passed back into notify_channel_message MUST NOT increment messages_after (anti-loop)
        st_watcher.notify_channel_message(repost_mid)
        assert st_watcher._cards_state["sticky-main"]["messages_after"] == 0

        # Negative 24e: Within 6s cooldown with >=2 messages MUST NOT repost (debounce prevents flicker)
        st_watcher.notify_channel_message("70003")
        st_watcher.notify_channel_message("70004")
        st_clock[0] += 3.0
        assert st_watcher.step() == 0 and len(st_posts) == 1

        # Negative 24f: Watched sticky card inside cooldown / <2 msgs continues normal in-place PATCH cleanly
        rc_ws, out_ws = _run_prog_json(
            [
                "start", "--key", "sticky-watched", "--title", "監控兼置底測試",
                "--watch-pane", "livepilot:1.1", "--field", "模組|discord|inline",
            ],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "951001"}),
        )
        assert rc_ws == 0 and out_ws["sticky"] is True
        w_st_patches = []
        w_st_posts = []
        w_st_clock = [float(load_progress_cards(cfg["progress_cards_file"])["sticky-watched"]["updated_ts"])]
        w_st = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: w_st_patches.append(p) or (200, {"id": "951001"}),
            send_fn=lambda u, t, p: w_st_posts.append(p) or (200, {"id": "951002"}),
            delete_fn=mock_sticky_delete,
            tmux_capture_fn=lambda tgt: "● Ran sticky watch check\n",
            time_fn=lambda: w_st_clock[0],
            mono_fn=lambda: w_st_clock[0],
        )
        w_st.notify_channel_message("71001")  # only 1 message (<2)
        w_st_clock[0] += 2.5
        assert w_st.step() == 1 and len(w_st_patches) == 1 and len(w_st_posts) == 0

        # Once 2nd message arrives and >=6s cooldown passes, watched sticky card glides cleanly and preserves watch_pane + --field
        w_st.notify_channel_message("71002")
        w_st_clock[0] += 4.5
        assert w_st.step() == 1 and len(w_st_posts) == 1
        assert load_progress_cards(cfg["progress_cards_file"])["sticky-watched"]["message_id"] == "951002"
        assert _run_prog_json(["update", "--key", "sticky-watched", "--state", "done"], p_fn=lambda u, t, p: (200, {"id": "951002"}))[0] == 0

        # Negative 24g: --no-sticky opt-out & --sticky opt-in & done/failed disables sticky & no-clobber aborts repost
        rc_ns, out_ns = _run_prog_json(
            ["start", "--key", "no-sticky-card", "--title", "不浮游測試", "--no-sticky"],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "952001"}),
        )
        assert rc_ns == 0 and out_ns["sticky"] is False
        assert load_progress_cards(cfg["progress_cards_file"])["no-sticky-card"]["sticky"] is False
        assert cmd_progress(["update", "--key", "no-sticky-card", "--state", "working", "--sticky", "--no-sticky"], cfg) == 1

        # Opt-in --sticky on update, then verify done clears sticky=False
        rc_optin, out_optin = _run_prog_json(
            ["update", "--key", "no-sticky-card", "--state", "working", "--sticky"],
            p_fn=lambda u, t, p: (200, {"id": "952001"}),
        )
        assert rc_optin == 0 and out_optin["sticky"] is True
        rc_done_st, out_done_st = _run_prog_json(
            ["update", "--key", "no-sticky-card", "--state", "done"],
            p_fn=lambda u, t, p: (200, {"id": "952001"}),
        )
        assert rc_done_st == 0 and out_done_st["sticky"] is False
        assert load_progress_cards(cfg["progress_cards_file"])["no-sticky-card"]["sticky"] is False

        # No-clobber: card transitions to failed before glide runs -> MUST NOT repost or delete
        posts_before_nc = len(st_posts)
        deletes_before_nc = len(st_deletes)
        assert _run_prog_json(
            ["update", "--key", "sticky-main", "--state", "failed"],
            p_fn=lambda u, t, p: (200, {"id": repost_mid}),
        )[0] == 0
        st_clock[0] += 7.0  # cooldown now elapsed, with messages_after=2 queued earlier
        st_watcher.step()
        assert len(st_posts) == posts_before_nc and len(st_deletes) == deletes_before_nc
        assert load_progress_cards(cfg["progress_cards_file"])["sticky-main"]["sticky"] is False

        # Negative 24h: HTTP 404 on deleting old message during sticky glide degrades gracefully without raising
        assert _run_prog_json(
            ["start", "--key", "sticky-404", "--title", "舊訊息404降級測試"],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "953001"}),
        )[0] == 0
        clk_404 = [float(load_progress_cards(cfg["progress_cards_file"])["sticky-404"]["updated_ts"])]
        def fail_404_delete(_url, _tok):
            raise RuntimeError("HTTP 404: Unknown Message")
        w_404 = ProgressWatcher(
            cfg,
            send_fn=lambda u, t, p: (200, {"id": "953002"}),
            delete_fn=fail_404_delete,
            time_fn=lambda: clk_404[0],
            mono_fn=lambda: clk_404[0],
        )
        w_404.notify_channel_message("72001")
        w_404.notify_channel_message("72002")
        clk_404[0] += 7.0
        assert w_404.step() == 1
        assert load_progress_cards(cfg["progress_cards_file"])["sticky-404"]["message_id"] == "953002"

        # 25. Anti-ghost-typing initial delay + quiet wrap-up guard (positive + negative)
        assert TYPING_KEEPALIVE_INITIAL_DELAY_S == 0.2
        assert is_quiet_wrapup_message("幫我查一下直播狀態") is False
        for wrap_txt in ("就這樣吧", "停", "很好", "  ok  ", "OK", "效果我很滿意"):
            assert is_quiet_wrapup_message(wrap_txt) is True, wrap_txt

        # Positive 25a: real question waits initial_delay_s, then fires POST /typing and refreshes cleanly
        del_ticks = []
        del_ka = TypingKeepalive(
            interval_s=0.05,
            max_secs=0.8,
            initial_delay_s=0.12,
            typing_fn=lambda c: del_ticks.append(time.monotonic()),
        )
        del_seen = []
        r_real_q = process_gateway_message({
            "id": "96001",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "幫我查一下直播狀態",
            "timestamp": "2026-12-16T01:40:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify,
            seen_fn=lambda c, mid: del_seen.append(mid),
            typing_keepalive=del_ka)
        assert r_real_q["action"] == "enqueued_inbox" and r_real_q["quiet_wrapup"] is False
        assert del_seen == ["96001"]
        time.sleep(0.04)
        assert len(del_ticks) == 0, f"Must not fire before initial_delay_s, got {del_ticks}"
        time.sleep(0.18)
        assert len(del_ticks) >= 2 and del_ka.active, f"Expected >=2 ticks after delay, got {len(del_ticks)}"
        del_ka.stop()
        time.sleep(0.05)
        assert not del_ka.active

        # Negative 25b: stop() before initial_delay_s elapses -> 0 POST /typing calls
        stop_early_ticks = []
        stop_early_ka = TypingKeepalive(
            interval_s=0.05,
            max_secs=0.8,
            initial_delay_s=0.14,
            typing_fn=lambda c: stop_early_ticks.append(time.monotonic()),
        )
        stop_early_ka.start_or_reset(cfg)
        time.sleep(0.03)
        stop_early_ka.stop()
        time.sleep(0.18)
        assert len(stop_early_ticks) == 0 and not stop_early_ka.active, stop_early_ticks

        # Negative 25c: typing-stop.ts advances before initial_delay_s elapses -> 0 POST /typing calls
        sig_early_ticks = []
        sig_early_ka = TypingKeepalive(
            interval_s=0.05,
            max_secs=0.8,
            initial_delay_s=0.15,
            typing_fn=lambda c: sig_early_ticks.append(time.monotonic()),
        )
        sig_early_ka.start_or_reset(cfg)
        time.sleep(0.03)
        signal_reply_cleanup(cfg, request_fn=mock_seen_req)
        time.sleep(0.20)
        assert len(sig_early_ticks) == 0 and not sig_early_ka.active, sig_early_ticks

        # Negative 25d: quiet wrap-ups ("就這樣吧", "停", "很好", "對") put 👌 + enqueue inbox, NEVER start typing or persist pending 💭
        wrap_seen = []
        wrap_ticks = []
        wrap_ka = TypingKeepalive(
            interval_s=0.05,
            max_secs=0.5,
            initial_delay_s=0.0,
            typing_fn=lambda c: wrap_ticks.append(1),
        )
        for idx_w, w_msg in enumerate(("就這樣吧", "停", "很好", "對"), start=1):
            mid_w = str(96100 + idx_w)
            r_wrap = process_gateway_message({
                "id": mid_w,
                "channel_id": cfg["channel_id"],
                "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
                "content": w_msg,
                "timestamp": "2026-12-16T01:41:00+08:00",
            }, cfg, download_media=False, notify_fn=mock_notify,
                seen_fn=lambda c, mid, em: wrap_seen.append((mid, em)),
                typing_keepalive=wrap_ka)
            assert r_wrap["action"] == "enqueued_inbox" and r_wrap["quiet_wrapup"] is True and r_wrap["seen_emoji"] == "👌"
        time.sleep(0.08)
        assert wrap_seen == [("96101", "👌"), ("96102", "👌"), ("96103", "👌"), ("96104", "👌")]
        assert len(wrap_ticks) == 0 and not wrap_ka.active, wrap_ticks
        if os.path.exists(cfg["pending_seen_file"]):
            os.unlink(cfg["pending_seen_file"])
        wrap_patch_calls = []
        orig_trigger_seen = globals()["trigger_seen_receipt"]
        try:
            globals()["trigger_seen_receipt"] = lambda *a, **kw: wrap_patch_calls.append((a, kw)) or True
            r_wrap_wire = process_gateway_message({
                "id": "96199",
                "channel_id": cfg["channel_id"],
                "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
                "content": "好",
                "timestamp": "2026-12-16T01:41:05+08:00",
            }, cfg, download_media=False, notify_fn=mock_notify, typing_keepalive=wrap_ka)
            r_act_wire = process_gateway_message({
                "id": "96200",
                "channel_id": cfg["channel_id"],
                "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
                "content": "幫我看一下",
                "timestamp": "2026-12-16T01:41:06+08:00",
            }, cfg, download_media=False, notify_fn=mock_notify, typing_keepalive=wrap_ka)
        finally:
            globals()["trigger_seen_receipt"] = orig_trigger_seen
        assert r_wrap_wire["quiet_wrapup"] is True and r_wrap_wire["seen_emoji"] == "👌"
        assert r_act_wire["quiet_wrapup"] is False and r_act_wire["seen_emoji"] == "💭"
        assert len(wrap_patch_calls) == 2
        assert wrap_patch_calls[0][1]["emoji"] == "👌" and wrap_patch_calls[0][1]["persist_pending"] is False
        assert wrap_patch_calls[1][1]["emoji"] == "💭" and wrap_patch_calls[1][1]["persist_pending"] is True
        wrap_ka.stop()
        wrap_direct_ops = []
        assert trigger_seen_receipt(
            cfg,
            "96199",
            background=False,
            request_fn=lambda m, u, t, timeout=5.0: wrap_direct_ops.append((m, u)) or True,
            emoji="👌",
            persist_pending=False,
        ) is True
        assert wrap_direct_ops and wrap_direct_ops[0][0] == "PUT" and "/96199/reactions/%F0%9F%91%8C/@me" in wrap_direct_ops[0][1]
        assert not os.path.exists(cfg["pending_seen_file"])

        # 26. Multi-emoji / mood / custom react CLI subcommand + typing/seen cleanup (positive + negative)
        react_http_ops = []
        def mock_react_req(method, url, token, timeout=5.0):
            react_http_ops.append((method, url))
            return True

        save_pending_seen(cfg, "12345")
        react_ka_ticks = []
        react_ka = TypingKeepalive(
            interval_s=0.05,
            max_secs=0.8,
            initial_delay_s=0.14,
            typing_fn=lambda c: react_ka_ticks.append(1),
        )
        react_ka.start_or_reset(cfg)
        time.sleep(0.02)
        react_buf = io.StringIO()
        with contextlib.redirect_stdout(react_buf):
            rc_react_ok = cmd_react(["12345", "mood:smirk", "🔥"], cfg, request_fn=mock_react_req)
        assert rc_react_ok == 0
        react_out = json.loads(react_buf.getvalue().strip())
        assert react_out["ok"] is True and react_out["reacted"] is True and react_out["message_id"] == "12345"
        assert len(react_out["emojis"]) == 2
        assert react_out["emojis"][0] in REACTION_MOODS["smirk"] and react_out["emojis"][1] == "🔥", react_out
        assert react_out["emoji"] == react_out["emojis"][0]
        assert len(react_http_ops) == 3
        assert react_http_ops[0][0] == "PUT" and "/messages/12345/reactions/" in react_http_ops[0][1]
        assert react_http_ops[1][0] == "PUT" and "/messages/12345/reactions/%F0%9F%94%A5/@me" in react_http_ops[1][1]
        assert react_http_ops[2][0] == "DELETE" and "/messages/12345/reactions/%F0%9F%91%8C/@me" in react_http_ops[2][1]
        assert not os.path.exists(cfg["pending_seen_file"])
        time.sleep(0.18)
        assert len(react_ka_ticks) == 0 and not react_ka.active, react_ka_ticks

        # Mood rotation avoids immediate repeat
        first_smirk = resolve_reaction_token("mood:smirk", last_by_mood={})
        rot_state = {"smirk": first_smirk}
        for _ in range(8):
            nxt = resolve_reaction_token("mood:smirk", last_by_mood=rot_state)
            assert nxt in REACTION_MOODS["smirk"] and nxt != first_smirk or len(REACTION_MOODS["smirk"]) == 1
            first_smirk = nxt

        # Custom guild emoji pepe:999888 preserves colon in URL
        custom_ops = []
        custom_buf = io.StringIO()
        with contextlib.redirect_stdout(custom_buf):
            rc_custom = cmd_react(["12345", "pepe:999888"], cfg, request_fn=lambda m, u, t, timeout=5.0: custom_ops.append((m, u)) or True)
        assert rc_custom == 0
        assert custom_ops[0][1].endswith("/messages/12345/reactions/pepe:999888/@me"), custom_ops
        assert "%3A" not in custom_ops[0][1]

        # Negative 26b: invalid message_id, missing/blank emoji, unknown mood, unknown custom, plain ASCII, and HTTP error exit 1
        neg_react_ops = []
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            assert cmd_react(["abc", "👍"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345", "   "], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react([], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345", "mood:nonexistent"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345", "🔥", "mood:nonexistent"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345", "custom:nope"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert cmd_react(["12345", "extra"], cfg, request_fn=lambda m, u, t, timeout=5.0: neg_react_ops.append((m, u))) == 1
            assert len(neg_react_ops) == 0, neg_react_ops
            def fail_react_http(method, url, token, timeout=5.0):
                raise urllib.error.HTTPError(url, 400, "Unknown Emoji", {}, None)
            assert cmd_react(["12345", "👍"], cfg, request_fn=fail_react_http) == 1

        # 27. Expressive reaction palette (`emojis list` / `emojis sync`) + zero-regression UI guards
        sync_calls = []
        def mock_emojis_sync(method, url, token=None, payload=None, timeout=10):
            sync_calls.append((method, url))
            if url.endswith("/channels/100000000000000001"):
                return 200, {"id": "100000000000000001", "guild_id": "100000000000000002"}
            if url.endswith("/guilds/100000000000000002/emojis"):
                return 200, [{"id": "999888", "name": "pepe", "animated": False, "available": True}]
            raise AssertionError(f"unexpected URL {url}")

        cfg_no_guild = dict(cfg)
        cfg_no_guild["guild_id"] = ""
        sync_buf = io.StringIO()
        with contextlib.redirect_stdout(sync_buf):
            assert cmd_emojis(["sync"], cfg_no_guild, json_request_fn=mock_emojis_sync) == 0
        sync_out = json.loads(sync_buf.getvalue().strip())
        assert sync_out["ok"] is True and sync_out["count"] == 1 and sync_out["names"] == ["pepe"], sync_out
        assert len(sync_calls) == 2
        assert (os.stat(cfg["guild_emojis_file"]).st_mode & 0o777) == 0o600

        # Resolve custom:pepe from synced guild-emojis.json
        c_sync_ops = []
        c_sync_buf = io.StringIO()
        with contextlib.redirect_stdout(c_sync_buf):
            assert cmd_react(["12345", "custom:pepe"], cfg, request_fn=lambda m, u, t, timeout=5.0: c_sync_ops.append((m, u)) or True) == 0
        assert c_sync_ops[0][1].endswith("/messages/12345/reactions/pepe:999888/@me"), c_sync_ops

        list_buf = io.StringIO()
        with contextlib.redirect_stdout(list_buf):
            assert cmd_emojis(["list"], cfg) == 0
        list_out = json.loads(list_buf.getvalue().strip())
        assert list_out["ok"] is True and list_out["mood_count"] == 12 and len(list_out["moods"]) == 12, list_out
        assert all(4 <= len(v) <= 6 for v in list_out["moods"].values()), list_out["moods"]
        assert list_out["guild_emoji_count"] == 1 and list_out["guild_emojis"][0]["token"] == "pepe:999888"

        # Negative 27b: bad emojis subcommand + verify zero-emoji buttons/selects & monochrome progress cards unchanged
        with contextlib.redirect_stderr(err_buf):
            assert cmd_emojis(["badsub"], cfg) == 1
        assert {v["icon"] for v in PROGRESS_STATES.values()} == {"◉", "◎", "✓", "✕"}
        assert _has_button_emoji("🔥 按鈕") and _has_button_emoji("✓ 完成") and not _has_button_emoji("確認送出")

        # 28. Adversarial audit bugfix regressions (429 retry + pacing, sticky components, progress race/404, UTF-8 seek, wrap-up punctuation, redaction/caps)
        # 28a Positive: cmd_react + clear_pending_seen retry transient HTTP 429 cleanly (bounded <= 3.0s) and pace multi-emoji + seen cleanup
        now_t = time.time()
        save_pending_seen(cfg, "88001", now=now_t - 100.0)
        save_pending_seen(cfg, "88002", now=now_t - 50.0)
        # Stale entry (> 3600s) is pruned on save_pending_seen while keeping fresh entries
        stale_p = _pending_seen_path(cfg)
        atomic_write_private(
            stale_p,
            json.dumps({
                "message_id": "88002",
                "message_ids": ["87000", "88001", "88002"],
                "items": [
                    {"id": "87000", "ts": now_t - 4000.0},
                    {"id": "88001", "ts": now_t - 100.0},
                    {"id": "88002", "ts": now_t - 50.0},
                ],
                "ts": now_t - 50.0,
            }).encode("utf-8"),
            mode=0o600,
        )
        save_pending_seen(cfg, "88003", now=now_t)
        assert [it["id"] for it in _extract_pending_seen_items(json.loads(open(stale_p).read()), now_t)] == ["88001", "88002", "88003"]

        r429_calls = []
        r429_sleeps = []
        r429_state = {"put_429_left": 1, "del_429_left": 1}

        def mock_429_react(method, url, token, timeout=5.0):
            r429_calls.append((method, url))
            if method == "PUT" and "/%F0%9F%94%A5/" in url and r429_state["put_429_left"] > 0:
                r429_state["put_429_left"] -= 1
                raise urllib.error.HTTPError(
                    url, 429, "Too Many Requests", {"Retry-After": "0.3"},
                    _io.BytesIO(b'{"retry_after": 0.3}'),
                )
            if method == "DELETE" and "/88001/" in url and r429_state["del_429_left"] > 0:
                r429_state["del_429_left"] -= 1
                raise urllib.error.HTTPError(
                    url, 429, "Too Many Requests", {"Retry-After": "999.0"},
                    _io.BytesIO(b'{"retry_after": 999.0}'),
                )
            return True

        r429_buf = _io.StringIO()
        with _ctx.redirect_stdout(r429_buf):
            rc_429_ok = cmd_react(
                ["88003", "👌", "🔥"],
                cfg,
                request_fn=mock_429_react,
                sleep_fn=lambda s: r429_sleeps.append(round(s, 3)),
            )
        assert rc_429_ok == 0
        # Calls: PUT 👌, PUT 🔥 (429 -> retry -> OK), DELETE 88001 (429 -> retry -> OK), DELETE 88002, DELETE 88003
        assert len(r429_calls) == 7, r429_calls
        assert any(abs(s - 0.33) < 0.02 for s in r429_sleeps), f"expected 0.3+0.03s retry sleep in {r429_sleeps}"
        assert REACTION_429_MAX_SLEEP_S in r429_sleeps and all(s <= REACTION_429_MAX_SLEEP_S for s in r429_sleeps), r429_sleeps
        assert r429_sleeps.count(REACTION_PACING_S) >= 4, f"expected pacing between PUTs, before cleanup, and between DELETEs: {r429_sleeps}"
        assert not os.path.exists(stale_p)

        # 28a Negative: persistent 429 (> max 2 retries) exits 1 cleanly instead of infinite loop
        always_429_calls = []
        always_429_sleeps = []
        def mock_always_429(method, url, token, timeout=5.0):
            always_429_calls.append(method)
            raise urllib.error.HTTPError(
                url, 429, "Too Many Requests", {"Retry-After": "0.3"},
                _io.BytesIO(b'{"retry_after": 0.3}'),
            )
        with _ctx.redirect_stderr(err_buf):
            assert cmd_react(
                ["88003", "👍"], cfg, request_fn=mock_always_429,
                sleep_fn=lambda s: always_429_sleeps.append(s),
            ) == 1
        assert len(always_429_calls) == 1 + REACTION_429_MAX_RETRIES and len(always_429_sleeps) == REACTION_429_MAX_RETRIES

        # 28b Positive + Negative: Sticky glide preserves interactive components & clears after --clear-components
        rc_sc, _ = _run_prog_json(
            [
                "start", "--key", "sticky-comp", "--title", "按鈕保留浮游測試",
                "--detail", "初始細節", "--button", "確認|primary|act:keep_btn",
            ],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "970001"}),
        )
        assert rc_sc == 0
        sc_clk = [float(load_progress_cards(cfg["progress_cards_file"])["sticky-comp"]["updated_ts"])]
        sc_posts = []
        sc_w = ProgressWatcher(
            cfg,
            send_fn=lambda u, t, p: sc_posts.append(p) or (200, {"id": "970002"}),
            delete_fn=lambda u, t: (204, {}),
            time_fn=lambda: sc_clk[0],
            mono_fn=lambda: sc_clk[0],
        )
        sc_w.notify_channel_message("78001")
        sc_w.notify_channel_message("78002")
        sc_clk[0] += 7.0
        assert sc_w.step() == 1 and len(sc_posts) == 1
        assert sc_posts[0].get("components") and sc_posts[0]["components"][0]["components"][0]["custom_id"] == "act:keep_btn"

        # 28c Positive + Negative: cmd_progress update preserves omitted --detail, recovers from 404 glide race, preserves other concurrent cards, and fails cleanly on true 404
        assert _run_prog_json(
            ["start", "--key", "other-concurrent", "--title", "併發卡"],
            s_fn=lambda u, t, c, extra_payload=None: (200, {"id": "971001"}),
        )[0] == 0

        race_patch_calls = []
        def mock_glide_404_then_ok(u, t, p):
            race_patch_calls.append(u)
            if u.endswith("/messages/970002"):
                # Simulate Sticky Glide updating disk message_id 970002 -> 970003 right before PATCH hit Discord
                with _locked_registry(cfg["progress_cards_file"]):
                    c_map = load_progress_cards(cfg["progress_cards_file"])
                    c_map["sticky-comp"]["message_id"] = "970003"
                    save_progress_cards(c_map, cfg["progress_cards_file"])
                raise DiscordHTTPError(404, "HTTP 404: Unknown Message")
            return 200, {"id": "970003"}

        rc_race_ok, out_race_ok = _run_prog_json(
            ["update", "--key", "sticky-comp", "--state", "verifying", "--clear-components"],
            p_fn=mock_glide_404_then_ok,
        )
        assert rc_race_ok == 0 and out_race_ok["message_id"] == "970003"
        assert len(race_patch_calls) == 2 and race_patch_calls[1].endswith("/messages/970003")
        disk_after_race = load_progress_cards(cfg["progress_cards_file"])
        assert disk_after_race["sticky-comp"]["detail"] == "初始細節", "omitted --detail must preserve existing detail"
        assert disk_after_race["sticky-comp"]["components"] == []
        assert "other-concurrent" in disk_after_race

        # Clear detail explicitly with --detail "" and verify true 404 returns exit 1 cleanly
        assert _run_prog_json(
            ["update", "--key", "sticky-comp", "--state", "done", "--detail", ""],
            p_fn=lambda u, t, p: (200, {"id": "970003"}),
        )[0] == 0
        assert load_progress_cards(cfg["progress_cards_file"])["sticky-comp"]["detail"] == ""
        with _ctx.redirect_stderr(err_buf):
            assert _run_prog_json(
                ["update", "--key", "other-concurrent", "--state", "done"],
                p_fn=lambda u, t, p: (_ for _ in ()).throw(DiscordHTTPError(404, "HTTP 404: Unknown Message")),
            )[0] == 1

        # 28d Positive: build_progress_embed redacts secrets in title/steps/detail & enforces <= 5800 total embed chars
        fake_prog_sec = "AIza" + "SyFAKE_PROGRESS_EMBED_SECRET_777"
        register_secret(fake_prog_sec)
        big_fields = [f"F{k}|{'X' * 950}" for k in range(8)]
        capped_emb = build_progress_embed(
            f"標題 {fake_prog_sec}",
            "working",
            detail=f"細節 {fake_prog_sec} " + ("D" * 1200),
            steps=[f"步驟 {fake_prog_sec}"],
            fields=big_fields,
        )
        capped_dump = json.dumps(capped_emb, ensure_ascii=False)
        assert fake_prog_sec not in capped_dump and "[REDACTED" in capped_dump
        total_emb_chars = (
            len(capped_emb["author"]["name"]) + len(capped_emb["title"]) + len(capped_emb["description"])
            + len(capped_emb["footer"]["text"]) + sum(len(f["name"]) + len(f["value"]) for f in capped_emb.get("fields", []))
        )
        assert total_emb_chars <= 5800, f"embed size {total_emb_chars} exceeds safe 5800 cap"

        # 28e Positive + Negative: extract_transcript_live_snapshot mid-file UTF-8 boundary seek discards only partial first line
        utf8_tr_path = os.path.join(td, "utf8-boundary-transcript.jsonl")
        with open(utf8_tr_path, "wb") as uf:
            # First line has multi-byte Chinese chars; tail_bytes=160 will land inside this line
            uf.write((json.dumps({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "run_command", "args": {"toolSummary": "前面很長的中文字元確保切在UTF8中間位元組位置" * 3}}],
            }, ensure_ascii=False) + "\n").encode("utf-8"))
            uf.write((json.dumps({
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "edit_file", "args": {"Path": "/tmp/target.py"}},
                    {"name": "update_steps", "args": {"steps": [{"title": "邊界測試通過", "status": "done"}]}},
                ],
            }, ensure_ascii=False) + "\n").encode("utf-8"))
        utf8_snap = extract_transcript_live_snapshot(utf8_tr_path, tail_bytes=260)
        assert "● Edit target.py" in utf8_snap["activity"], utf8_snap
        assert utf8_snap["checklist"] == ["✓ 邊界測試通過"], utf8_snap
        # Single huge line > tail_bytes with no newline in tail returns empty cleanly
        single_big_path = os.path.join(td, "single-big.jsonl")
        with open(single_big_path, "wb") as sf:
            sf.write(b'{"name":"run_command","args":{"CommandLine":"' + (b"a" * 300) + b'"}}\n')
        assert extract_transcript_live_snapshot(single_big_path, tail_bytes=50) == {"activity": "", "checklist": [], "raw_hash": ""}

        # 28f Positive + Negative: is_quiet_wrapup_message handles trailing punctuation + case, rejects questions
        for ok_wrap in ("很好！", "就這樣吧。", "ok!", "Ok", "好~", "收到。", "對", "對。"):
            assert is_quiet_wrapup_message(ok_wrap) is True, ok_wrap
        for not_wrap in ("好？", "ok?", "可以嗎", "好不好?", "對？"):
            assert is_quiet_wrapup_message(not_wrap) is False, not_wrap

        # 28g Defensive: build_usage_embed skips None remaining_fraction & lookup_dynamic_modal rejects corrupt stored spec
        partial_usage = {
            "command": {"data": {"groups": [{
                "name": "Gemini",
                "buckets": [
                    {"window": "5h", "remaining_fraction": None, "reset_time": ""},
                    {"window": "weekly", "remaining_fraction": 0.75, "reset_time": ""},
                ],
            }]}}
        }
        pu_emb = build_usage_embed(usage_fn=lambda: partial_usage)
        assert pu_emb["title"] == "AI 額度狀態" and "75%" in pu_emb["fields"][0]["value"]
        atomic_write_private(
            cfg["dynamic_modals_file"],
            json.dumps({
                "dmodal:corrupt_01": {"spec": {"custom_id": "dmodal:corrupt_01", "title": "bad", "fields": []}, "expires_ts": 9999999999.0}
            }).encode("utf-8"),
            mode=0o600,
        )
        assert lookup_dynamic_modal("dmodal:corrupt_01", cfg["dynamic_modals_file"], now=1000.0) is None

        # 29. Progress card model visibility, transcript auto-detection, state preservation & sanitization (positive + negative)
        # Positive 29a: explicit --model renders cleanly with parentheses preserved and persists across update without --state
        m_sent = []
        m_patched = []
        assert cmd_progress([
            "start", "--key", "model-explicit", "--title", "模型顯示測試",
            "--steps", "準備|執行", "--model", "Gemini Helium (High)",
        ], cfg, send_fn=lambda u, t, c, extra_payload=None: m_sent.append(extra_payload) or (200, {"id": "990001"})) == 0
        m_emb0 = m_sent[-1]["embeds"][0]
        _assert_clean_progress_embed(m_emb0)
        assert m_emb0["author"]["name"] == "◉ 進行中 · 0/2 · Gemini Helium (High)", m_emb0["author"]["name"]

        # Updating without --state preserves existing 'working' state and persisted model
        assert cmd_progress([
            "update", "--key", "model-explicit", "--detail", "未指定 state 仍保留",
        ], cfg, patch_fn=lambda u, t, p: m_patched.append(p) or (200, {"id": "990001"})) == 0
        m_emb1 = m_patched[-1]["embeds"][0]
        assert m_emb1["author"]["name"] == "◉ 進行中 · 0/2 · Gemini Helium (High)", m_emb1["author"]["name"]

        # Transition to verifying, then update again without --state -> preserves 'verifying'
        assert cmd_progress([
            "update", "--key", "model-explicit", "--state", "verifying", "--step-done", "1",
        ], cfg, patch_fn=lambda u, t, p: m_patched.append(p) or (200, {"id": "990001"})) == 0
        assert cmd_progress([
            "update", "--key", "model-explicit", "--detail", "驗收細節更新",
        ], cfg, patch_fn=lambda u, t, p: m_patched.append(p) or (200, {"id": "990001"})) == 0
        m_emb2 = m_patched[-1]["embeds"][0]
        assert m_emb2["author"]["name"] == "◎ 獨立驗收中 · 1/2 · Gemini Helium (High)", m_emb2["author"]["name"]
        assert load_progress_cards(cfg["progress_cards_file"])["model-explicit"]["state"] == "verifying"

        # Positive 29b: real-schema transcript.jsonl overrides generic hint ('flash' / 'inherit') at start & in watcher loop
        tr_model_path = os.path.join(td, "model-transcript.jsonl")
        with open(tr_model_path, "w", encoding="utf-8") as mtf:
            mtf.write(json.dumps({"step_index": 0, "source": "SYSTEM", "content": "start"}) + "\n")
            mtf.write(json.dumps({
                "step_index": 1,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "model": "gemini-4-hydrogen-tiered-high",
                "tool_calls": [{"name": "read_file", "args": {"Path": '"/tmp/example.py"'}}],
            }) + "\n")
        assert _format_model_display_name("gemini-helium-high") == "Gemini Helium (High)"
        assert _format_model_display_name("gemini-4-neon-xhigh") == "Gemini 4 Neon (XHigh)"
        assert _format_model_display_name("gemini-4-hydrogen-tiered-high") == "Gemini 4 Hydrogen Tiered (High)"
        assert cmd_progress([
            "start", "--key", "model-auto", "--title", "自動偵測模型",
            "--model", "flash", "--watch-file", tr_model_path,
        ], cfg, send_fn=lambda u, t, c, extra_payload=None: m_sent.append(extra_payload) or (200, {"id": "990002"})) == 0
        assert m_sent[-1]["embeds"][0]["author"]["name"] == "◉ 進行中 · Gemini 4 Hydrogen Tiered (High)"
        assert load_progress_cards(cfg["progress_cards_file"])["model-auto"]["model"] == "Gemini 4 Hydrogen Tiered (High)"

        # Live watcher upgrade: starts with generic 'inherit' and empty transcript, then real model appears -> patches & persists
        tr_live_m = os.path.join(td, "model-live-watch.jsonl")
        with open(tr_live_m, "w", encoding="utf-8") as mtf:
            mtf.write(json.dumps({"step_index": 0, "source": "SYSTEM", "content": "boot"}) + "\n")
        assert cmd_progress([
            "start", "--key", "model-watch", "--title", "即時模型升級",
            "--model", "inherit", "--watch-file", tr_live_m,
        ], cfg, send_fn=lambda u, t, c, extra_payload=None: m_sent.append(extra_payload) or (200, {"id": "990003"})) == 0
        assert m_sent[-1]["embeds"][0]["author"]["name"] == "◉ 進行中 · inherit"
        mw_clock = [float(load_progress_cards(cfg["progress_cards_file"])["model-watch"]["updated_ts"])]
        mw_patches = []
        mw = ProgressWatcher(
            cfg,
            patch_fn=lambda u, t, p: mw_patches.append(p) or (200, {"id": "990003"}),
            pane_model_fn=lambda tgt: "",
            time_fn=lambda: mw_clock[0],
            mono_fn=lambda: mw_clock[0],
        )
        with open(tr_live_m, "a", encoding="utf-8") as mtf:
            mtf.write(json.dumps({"step_index": 1, "source": "MODEL", "model": "gemini-helium-high"}) + "\n")
        mw_clock[0] += 2.5
        assert mw.step() >= 1 and mw_patches
        assert "Gemini Helium (High)" in mw_patches[-1]["embeds"][0]["author"]["name"]
        assert load_progress_cards(cfg["progress_cards_file"])["model-watch"]["model"] == "Gemini Helium (High)"

        # Positive 29c: _combine_live_snapshots preserves model & _extract_model_from_process_args handles wrappers
        comb_snap = _combine_live_snapshots(
            {"activity": "● Ran x", "checklist": [], "raw_hash": "h1"},
            {"activity": "● Read y", "checklist": [], "raw_hash": "h2", "model": "gemini-4-neon-high"},
        )
        assert comb_snap.get("model") == "gemini-4-neon-high"
        assert _extract_model_from_process_args("timeout 300 agy -m claude-opus-5-5") == "claude-opus-5-5"
        assert _extract_model_from_process_args("env FOO=bar nice -n 5 agy-safe --model=gemini-helium-high") == "gemini-helium-high"
        assert _extract_model_from_process_args("python3 foo.py --model fake-model") == ""

        # Negative 29d: explicit empty/invalid --state rejected; secret/malformed model sanitized away; corrupt/empty transcript returns ''
        assert cmd_progress(["update", "--key", "model-explicit", "--state", ""], cfg, patch_fn=lambda u, t, p: (200, {"id": "990001"})) == 1
        assert cmd_progress(["update", "--key", "model-explicit", "--state", "bogus_state"], cfg, patch_fn=lambda u, t, p: (200, {"id": "990001"})) == 1
        fake_sk_model = "sk" + "-FAKE1234567890abcdef123456"
        for bad_model in (
            fake_sk_model,
            f"Gemini ({fake_sk_model})",
            "AIzaSyFAKE_MODEL_SECRET_1234567",
            "token=supersecret",
            "https://evil.example/model",
            "bad\ninjection",
            "⚡🚀",
            "x" * 130,
        ):
            assert _sanitize_model_name(bad_model) == "", f"bad model not rejected: {bad_model!r}"
        bad_m_emb = build_progress_embed("安全測試", "working", model=f"Gemini ({fake_sk_model})")
        assert bad_m_emb["author"]["name"] == "◉ 進行中"
        assert "sk-" not in json.dumps(bad_m_emb, ensure_ascii=False)
        empty_tr_path = os.path.join(td, "empty-tr.jsonl")
        open(empty_tr_path, "w", encoding="utf-8").close()
        assert extract_transcript_model(empty_tr_path) == ""
        assert extract_transcript_model(corrupt_path) == ""
        assert extract_transcript_model(os.path.join(td, "no-such-tr.jsonl")) == ""

        # 30. Context-matched seen reactions (🎧/🖼️/💭->👌, quiet 👌), per-emoji pending-seen auto-clear, and long-wait typing keepalive
        assert TYPING_KEEPALIVE_INTERVAL_S == 7.0 and TYPING_KEEPALIVE_INTERVAL_S < 8.0
        assert TYPING_KEEPALIVE_MAX_S == 25.0 and PENDING_SEEN_MAX_ITEMS == 12
        assert select_seen_emoji({"audio": ["a.ogg"]}) == "🎧"
        assert select_seen_emoji({"images": ["p.png"]}) == "🖼️"
        assert select_seen_emoji({"audio": ["a.ogg"], "images": ["p.png"]}) == "🎧"
        assert select_seen_emoji({"content": "ok", "images": ["p.png"]}) == "🖼️"
        assert select_seen_emoji({"content": "ok", "audio": ["a.ogg"]}) == "🎧"
        assert select_seen_emoji({"content": "ok"}) == "👌"
        assert select_seen_emoji({"files": ["d.pdf"]}) == "💭"
        assert select_seen_emoji({}) == "💭"

        # Positive 30a: non-quiet text -> 💭 (replaced with 👌 on reply), quiet wrap-up -> 👌 (kept), image -> 🖼️, audio -> 🎧
        if os.path.exists(cfg["pending_seen_file"]):
            os.unlink(cfg["pending_seen_file"])
        cm_ops = []
        def mock_cm_req(method, url, token, timeout=5.0):
            cm_ops.append((method, url))
            return True
        cm_seen = lambda c, mid, em: trigger_seen_receipt(
            c, mid, background=False, request_fn=mock_cm_req, emoji=em, persist_pending=(em != SEEN_EMOJI_TEXT)
        )
        r_cm_txt = process_gateway_message({
            "id": "99001",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "查一下狀態",
            "timestamp": "2026-12-21T02:20:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=cm_seen, typing_fn=lambda c: None)
        r_cm_img = process_gateway_message({
            "id": "99002",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "ok",
            "attachments": [{"filename": "shot.png", "content_type": "image/png", "size": 1024, "url": "https://cdn.discordapp.com/attachments/1/2/shot.png"}],
            "timestamp": "2026-12-21T02:20:01+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=cm_seen, typing_fn=lambda c: None)
        r_cm_aud = process_gateway_message({
            "id": "99003",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "",
            "attachments": [{"filename": "voice.ogg", "content_type": "audio/ogg", "size": 2048, "url": "https://cdn.discordapp.com/attachments/1/2/voice.ogg"}],
            "timestamp": "2026-12-21T02:20:02+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=cm_seen, typing_fn=lambda c: None)
        r_cm_mix = process_gateway_message({
            "id": "99004",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "both",
            "attachments": [
                {"filename": "pic.jpg", "content_type": "image/jpeg", "size": 1024, "url": "https://cdn.discordapp.com/attachments/1/2/pic.jpg"},
                {"filename": "clip.mp3", "content_type": "audio/mpeg", "size": 2048, "url": "https://cdn.discordapp.com/attachments/1/2/clip.mp3"},
            ],
            "timestamp": "2026-12-21T02:20:03+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=cm_seen, typing_fn=lambda c: None)
        r_cm_wrap = process_gateway_message({
            "id": "99005",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "ok",
            "timestamp": "2026-12-21T02:20:04+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=cm_seen, typing_fn=lambda c: None)
        assert r_cm_txt["seen_emoji"] == "💭" and r_cm_txt["quiet_wrapup"] is False
        assert r_cm_img["seen_emoji"] == "🖼️" and r_cm_img["quiet_wrapup"] is False
        assert r_cm_aud["seen_emoji"] == "🎧" and r_cm_aud["quiet_wrapup"] is False
        assert r_cm_mix["seen_emoji"] == "🎧"
        assert r_cm_wrap["seen_emoji"] == "👌" and r_cm_wrap["quiet_wrapup"] is True
        saved_cm = json.loads(open(cfg["pending_seen_file"], encoding="utf-8").read())
        assert [(it["id"], it["emoji"]) for it in saved_cm["items"]] == [
            ("99001", "💭"), ("99002", "🖼️"), ("99003", "🎧"), ("99004", "🎧"),
        ], saved_cm
        cleared_cm = signal_reply_cleanup(cfg, request_fn=mock_cm_req)
        assert cleared_cm == 4, cleared_cm
        assert not os.path.exists(cfg["pending_seen_file"])
        put_ops = [u for m, u in cm_ops if m == "PUT"]
        del_ops = [u for m, u in cm_ops if m == "DELETE"]
        assert len(put_ops) == 6 and len(del_ops) == 4, (put_ops, del_ops)
        assert "/99001/reactions/%F0%9F%92%AD/@me" in put_ops[0] and "/99001/reactions/%F0%9F%92%AD/@me" in del_ops[0]
        assert "/99002/reactions/%F0%9F%96%BC%EF%B8%8F/@me" in put_ops[1] and "/99002/reactions/%F0%9F%96%BC%EF%B8%8F/@me" in del_ops[1]
        assert "/99003/reactions/%F0%9F%8E%A7/@me" in put_ops[2] and "/99003/reactions/%F0%9F%8E%A7/@me" in del_ops[2]
        assert "/99004/reactions/%F0%9F%8E%A7/@me" in put_ops[3] and "/99004/reactions/%F0%9F%8E%A7/@me" in del_ops[3]
        assert "/99005/reactions/%F0%9F%91%8C/@me" in put_ops[4]
        assert "/99001/reactions/%F0%9F%91%8C/@me" in put_ops[5]
        assert all("/99005/" not in u for u in del_ops)

        # Negative check: replace_thinking=False deletes 💭 without adding 👌 (e.g. typing-stop / cmd_react)
        no_rep_ops = []
        save_pending_seen(cfg, "99009", emoji=SEEN_EMOJI_THINKING)
        assert clear_pending_seen(
            cfg,
            request_fn=lambda m, u, t, timeout=5.0: no_rep_ops.append((m, u)) or True,
            replace_thinking=False,
        ) == 1
        assert len(no_rep_ops) == 1 and no_rep_ops[0][0] == "DELETE" and "/99009/reactions/%F0%9F%92%AD/@me" in no_rep_ops[0][1]

        # Positive 30a-status: 💭 -> ⚙️ -> 👌 and 💭 -> ⚠️ -> 👌 lifecycle (leaving non-status 🖼️ untouched)
        st_w_ops = []
        st_w_req = lambda m, u, t, timeout=5.0: st_w_ops.append((m, u)) or True
        save_pending_seen(cfg, "99010", emoji=SEEN_EMOJI_THINKING)
        save_pending_seen(cfg, "99012", emoji=SEEN_EMOJI_IMAGE)
        assert cmd_status(["working"], cfg, request_fn=st_w_req) == 0
        assert [(m, u.split("/reactions/", 1)[1]) for m, u in st_w_ops] == [
            ("DELETE", f"{SEEN_EMOJI_THINKING_ENC}/@me"),
            ("PUT", f"{SEEN_EMOJI_WORKING_ENC}/@me"),
        ], st_w_ops
        assert all("/99012/" not in u for _m, u in st_w_ops)
        saved_w = json.loads(open(cfg["pending_seen_file"], encoding="utf-8").read())
        assert [(it["id"], it["emoji"]) for it in saved_w["items"]] == [
            ("99010", SEEN_EMOJI_WORKING), ("99012", SEEN_EMOJI_IMAGE),
        ], saved_w
        st_w_ops.clear()
        assert signal_reply_cleanup(cfg, request_fn=st_w_req) == 2
        assert not os.path.exists(cfg["pending_seen_file"])
        assert [("/99010/" in u, m, u.split("/reactions/", 1)[1]) for m, u in st_w_ops] == [
            (True, "DELETE", f"{SEEN_EMOJI_WORKING_ENC}/@me"),
            (True, "PUT", f"{SEEN_EMOJI_ENC}/@me"),
            (False, "DELETE", "%F0%9F%96%BC%EF%B8%8F/@me"),
        ], st_w_ops

        st_warn_ops = []
        st_warn_req = lambda m, u, t, timeout=5.0: st_warn_ops.append((m, u)) or True
        save_pending_seen(cfg, "99011", emoji=SEEN_EMOJI_THINKING)
        assert update_pending_seen_status(cfg, "warn", request_fn=st_warn_req)["emoji"] == SEEN_EMOJI_WARN
        assert [(m, u.split("/reactions/", 1)[1]) for m, u in st_warn_ops] == [
            ("DELETE", f"{SEEN_EMOJI_THINKING_ENC}/@me"),
            ("PUT", f"{SEEN_EMOJI_WARN_ENC}/@me"),
        ], st_warn_ops
        saved_warn = json.loads(open(cfg["pending_seen_file"], encoding="utf-8").read())
        assert [(it["id"], it["emoji"]) for it in saved_warn["items"]] == [("99011", SEEN_EMOJI_WARN)], saved_warn
        st_warn_ops.clear()
        assert cmd_status(["done"], cfg, request_fn=st_warn_req) == 0
        assert not os.path.exists(cfg["pending_seen_file"])
        assert [(m, u.split("/reactions/", 1)[1]) for m, u in st_warn_ops] == [
            ("DELETE", f"{SEEN_EMOJI_WARN_ENC}/@me"),
            ("PUT", f"{SEEN_EMOJI_ENC}/@me"),
        ], st_warn_ops

        # Positive 30a-status --reason: task label lands in snapshot + build_channel_topic (whitespace collapsed)
        assert cmd_status(["working", "--reason", "  修\nwebtop\t監控  "], cfg, request_fn=st_w_req) == 0
        snap_rsn = read_state_snapshot(cfg)
        assert snap_rsn["state"] == "WORKING" and snap_rsn["reason"] == "修 webtop 監控", snap_rsn
        topic_rsn = build_channel_topic(snap_rsn)
        assert topic_rsn.startswith("施工中｜背景任務｜修 webtop 監控｜seq#"), topic_rsn
        # Empty/whitespace --reason preserves default status:<key>
        assert cmd_status(["working", "--reason", "   "], cfg, request_fn=st_w_req) == 0
        assert read_state_snapshot(cfg)["reason"] == "status:working"
        # Flag before status also works
        assert cmd_status(["--reason", "查連線問題", "warn"], cfg, request_fn=st_warn_req) == 0
        snap_warn_rsn = read_state_snapshot(cfg)
        assert snap_warn_rsn["state"] == "WARN" and snap_warn_rsn["reason"] == "查連線問題", snap_warn_rsn
        assert build_channel_topic(snap_warn_rsn).startswith("需注意｜有異常｜查連線問題｜seq#")
        # Negative 30a-status --reason: secret redacted, missing value / unknown flag / extra arg rejected
        st_secret = "STATUS_SECRET_XYZ_1234567890"
        register_secret(st_secret)
        assert cmd_status(["working", "--reason", f"key {st_secret}"], cfg, request_fn=st_w_req) == 0
        snap_red = read_state_snapshot(cfg)
        assert st_secret not in snap_red["reason"] and "[REDACTED]" in snap_red["reason"], snap_red
        assert st_secret not in build_channel_topic(snap_red)
        assert cmd_status(["done"], cfg, request_fn=st_warn_req) == 0
        # Negative 30a-status: invalid/missing status or flags rejected non-zero and raises ValueError
        assert cmd_status([], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["bogus"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["working", "--reason"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["--reason"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["working", "--msg"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["working", "--msg", "not-a-snowflake"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["working", "--unknown"], cfg, request_fn=st_warn_req) != 0
        assert cmd_status(["working", "extra"], cfg, request_fn=st_warn_req) != 0
        # Positive: missing pending-seen.json falls back to latest inbox.jsonl owner message
        fb_dir = os.path.join(td, "status-fallback")
        os.makedirs(fb_dir, exist_ok=True)
        fb_inbox = os.path.join(fb_dir, "inbox.jsonl")
        with open(fb_inbox, "w", encoding="utf-8") as fb_fh:
            fb_fh.write(json.dumps({"id": "999000111222333444", "text": "first"}) + "\n")
            fb_fh.write(json.dumps({"id": "999000111222333555", "text": "latest"}) + "\n")
        fb_cfg = dict(cfg, data_dir=fb_dir, pending_seen_file=os.path.join(fb_dir, "pending-seen.json"), inbox_file=fb_inbox)
        fb_ops = []
        fb_res = update_pending_seen_status(fb_cfg, "working", request_fn=lambda m, u, t, timeout=5.0: fb_ops.append((m, u)) or True)
        assert fb_res["updated"] == 1 and fb_res["emoji"] == SEEN_EMOJI_WORKING, fb_res
        assert any(m == "PUT" and "999000111222333555" in u for m, u in fb_ops), fb_ops
        assert os.path.isfile(fb_cfg["pending_seen_file"])
        # Positive: explicit --msg targets exact snowflake
        ex_ops = []
        assert cmd_status(["working", "--msg", "999000111222333666"], fb_cfg, request_fn=lambda m, u, t, timeout=5.0: ex_ops.append((m, u)) or True) == 0
        assert any(m == "PUT" and "999000111222333666" in u for m, u in ex_ops), ex_ops
        # Negative: missing pending-seen.json AND missing inbox.jsonl -> updated == 0
        empty_dir = os.path.join(td, "status-empty")
        os.makedirs(empty_dir, exist_ok=True)
        empty_cfg = dict(cfg, data_dir=empty_dir, pending_seen_file=os.path.join(empty_dir, "pending-seen.json"), inbox_file=os.path.join(empty_dir, "inbox.jsonl"))
        assert update_pending_seen_status(empty_cfg, "working", request_fn=lambda m, u, t, timeout=5.0: True)["updated"] == 0
        try:
            update_pending_seen_status(cfg, "bogus", request_fn=st_warn_req)
            raise AssertionError("expected ValueError for invalid status")
        except ValueError:
            pass

        # Positive + negative 30a-presence: presence.json sync + OP 3 payload + fallback on missing/corrupt
        class _FakePresenceWS:
            def __init__(self):
                self.sent = []
            def send_json(self, obj):
                self.sent.append(obj)

        pws = _FakePresenceWS()
        if os.path.exists(cfg["presence_file"]):
            os.unlink(cfg["presence_file"])
        # Missing presence.json defaults to idle text
        sig_init, sent_init = sync_presence_if_changed(cfg, pws, None)
        assert sent_init is True and sig_init == ("online", PRESENCE_DEFAULT_TEXT)
        assert pws.sent[-1]["op"] == 3 and pws.sent[-1]["d"]["activities"][0]["type"] == 3
        assert pws.sent[-1]["d"]["activities"][0]["name"] == PRESENCE_DEFAULT_TEXT
        # Unchanged sig does not re-send
        assert sync_presence_if_changed(cfg, pws, sig_init) == (sig_init, False)
        # working / warn / done update presence.json & trigger OP 3
        save_pending_seen(cfg, "99015", emoji=SEEN_EMOJI_THINKING)
        r_pw = update_pending_seen_status(cfg, "working", request_fn=st_w_req)
        assert r_pw["presence"] == "施工中｜背景任務"
        assert (os.stat(cfg["presence_file"]).st_mode & 0o777) == 0o600
        sig_w, sent_w = sync_presence_if_changed(cfg, pws, sig_init)
        assert sent_w is True and sig_w == ("online", "施工中｜背景任務")
        r_pwarn = update_pending_seen_status(cfg, "warn", request_fn=st_warn_req)
        assert r_pwarn["presence"] == "需注意｜有異常"
        sig_warn, sent_warn = sync_presence_if_changed(cfg, pws, sig_w)
        assert sent_warn is True and sig_warn == ("idle", "需注意｜有異常")
        r_pd = update_pending_seen_status(cfg, "done", request_fn=st_warn_req)
        assert r_pd["presence"] == PRESENCE_DEFAULT_TEXT
        sig_d, sent_d = sync_presence_if_changed(cfg, pws, sig_warn)
        assert sent_d is True and sig_d == ("online", PRESENCE_DEFAULT_TEXT)
        # Negative: corrupt JSON, non-dict, empty text, invalid discord status, invalid write_presence_state
        atomic_write_private(cfg["presence_file"], b"{broken", mode=0o600)
        assert read_presence_state(cfg)["text"] == PRESENCE_DEFAULT_TEXT
        atomic_write_private(cfg["presence_file"], b'["not-dict"]', mode=0o600)
        assert read_presence_state(cfg)["text"] == PRESENCE_DEFAULT_TEXT
        atomic_write_private(cfg["presence_file"], json.dumps({"discord_status": "bogus", "text": "  "}).encode("utf-8"), mode=0o600)
        assert read_presence_state(cfg)["text"] == PRESENCE_DEFAULT_TEXT
        assert build_presence_payload("line1\n" + "x" * 200, "bogus")["d"]["status"] == "online"
        assert len(build_presence_payload("line1\n" + "x" * 200, "bogus")["d"]["activities"][0]["name"]) == PRESENCE_TEXT_MAX_LEN
        try:
            write_presence_state(cfg, "invalid")
            raise AssertionError("expected ValueError for invalid presence status")
        except ValueError:
            pass
        os.unlink(cfg["presence_file"])

        # Positive 30b: legacy pending-seen.json without emoji defaults cleanly to clearing 👌
        atomic_write_private(
            cfg["pending_seen_file"],
            json.dumps({"message_id": "99010", "message_ids": ["99010"], "ts": time.time()}).encode("utf-8"),
            mode=0o600,
        )
        leg_ops = []
        assert clear_pending_seen(cfg, request_fn=lambda m, u, t, timeout=5.0: leg_ops.append((m, u)) or True) == 1
        assert len(leg_ops) == 1 and leg_ops[0][0] == "DELETE" and "/99010/reactions/%F0%9F%91%8C/@me" in leg_ops[0][1]

        # Positive 30c: burst of 8 messages retained and cleared; negative cap enforced at PENDING_SEEN_MAX_ITEMS (12)
        for i_b in range(8):
            save_pending_seen(cfg, str(99100 + i_b), emoji=("🖼️" if i_b % 2 else "👌"))
        burst_saved = json.loads(open(cfg["pending_seen_file"], encoding="utf-8").read())
        assert len(burst_saved["items"]) == 8
        burst_ops = []
        assert clear_pending_seen(cfg, request_fn=lambda m, u, t, timeout=5.0: burst_ops.append((m, u)) or True) == 8
        assert len(burst_ops) == 8
        for i_b in range(PENDING_SEEN_MAX_ITEMS + 5):
            save_pending_seen(cfg, str(99200 + i_b), emoji="🎧")
        cap_saved = json.loads(open(cfg["pending_seen_file"], encoding="utf-8").read())
        assert len(cap_saved["items"]) == PENDING_SEEN_MAX_ITEMS
        os.unlink(cfg["pending_seen_file"])

        # Negative 30d: bot media message & doc-only human message behavior + corrupt pending-seen.json + DELETE 404 safety
        neg_cm_seen = []
        r_cm_bot_img = process_gateway_message({
            "id": "99301",
            "channel_id": cfg["channel_id"],
            "author": {"id": "222", "username": "ChiefBot", "bot": True},
            "content": "",
            "attachments": [{"filename": "bot.png", "content_type": "image/png", "size": 1024, "url": "https://cdn.discordapp.com/attachments/1/2/bot.png"}],
            "timestamp": "2026-12-21T02:21:00+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=lambda c, m, e: neg_cm_seen.append((m, e)), typing_fn=lambda c: None)
        assert r_cm_bot_img["action"] == "recorded_only_bot" and neg_cm_seen == []
        r_cm_doc = process_gateway_message({
            "id": "99302",
            "channel_id": cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "report",
            "attachments": [{"filename": "notes.pdf", "content_type": "application/pdf", "size": 1024, "url": "https://cdn.discordapp.com/attachments/1/2/notes.pdf"}],
            "timestamp": "2026-12-21T02:21:01+08:00",
        }, cfg, download_media=False, notify_fn=mock_notify, seen_fn=lambda c, m, e: neg_cm_seen.append((m, e)), typing_fn=lambda c: None)
        assert r_cm_doc["seen_emoji"] == "💭" and neg_cm_seen == [("99302", "💭")]
        atomic_write_private(cfg["pending_seen_file"], b"{corrupt json", mode=0o600)
        assert clear_pending_seen(cfg, request_fn=lambda m, u, t, timeout=5.0: True) == 0
        assert not os.path.exists(cfg["pending_seen_file"])
        save_pending_seen(cfg, "99303", emoji="🖼️")
        def mock_del_404(method, url, token, timeout=5.0):
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        assert clear_pending_seen(cfg, request_fn=mock_del_404) == 0
        assert not os.path.exists(cfg["pending_seen_file"])

        # Positive 30e: long-wait typing keepalive refreshes repeatedly while thinking until stopped
        lw_ticks = []
        lw_ka = TypingKeepalive(interval_s=0.04, max_secs=1.0, initial_delay_s=0.02, typing_fn=lambda c: lw_ticks.append(time.monotonic()))
        lw_ka.start_or_reset(cfg)
        time.sleep(0.22)
        assert lw_ka.active and len(lw_ticks) >= 4, f"Expected continuous refreshes >=4, got {len(lw_ticks)}"
        signal_reply_cleanup(cfg, request_fn=mock_cm_req)
        time.sleep(0.08)
        assert not lw_ka.active

        # 31. Keep-alive _DiscordHTTPSPool: connection reuse, thread safety, stale retry, no 4xx/5xx blind retry
        class _FakeResp:
            def __init__(self, status=200, body=b'{"ok":true}', headers=None, will_close=False, reason="OK"):
                self.status = status
                self._body = body
                self.headers = http.client.HTTPMessage()
                for k, v in (headers or {"Connection": "keep-alive"}).items():
                    self.headers[k] = v
                self.will_close = will_close
                self.reason = reason

            def read(self):
                return self._body

        class _FakeConn:
            def __init__(self, tracker, script):
                self.tracker = tracker
                self.script = script
                self.timeout = None
                self.sock = None
                self.closed = False
                self.calls = []
                self.id = tracker["connects"]

            def request(self, method, target, body=None, headers=None):
                self.tracker["requests"] += 1
                self.calls.append((method, target, body, dict(headers or {}), self.timeout))
                self.sock = self._FakeSock()
                outcome = self.script(self, method, target, body, headers)
                if isinstance(outcome, BaseException):
                    raise outcome
                self._pending_resp = outcome

            def getresponse(self):
                return self._pending_resp

            def close(self):
                self.closed = True
                self.sock = None

            class _FakeSock:
                def __init__(self):
                    self.timeouts = []

                def settimeout(self, t):
                    self.timeouts.append(t)

        def _make_tracker():
            return {"connects": 0, "requests": 0, "conns": []}

        def _make_factory(tracker, script_fn):
            lock = threading.Lock()
            def _factory(host, port, timeout):
                with lock:
                    tracker["connects"] += 1
                    conn = _FakeConn(tracker, script_fn(tracker["connects"]))
                    conn.timeout = timeout
                    tracker["conns"].append(conn)
                    return conn
            return _factory

        # Positive 31a: 4 consecutive Discord REST requests reuse 1 TLS connection
        tr_pos = _make_tracker()
        p_pos = _DiscordHTTPSPool(
            max_idle_per_host=2,
            conn_factory=_make_factory(
                tr_pos,
                lambda cid: (lambda c, m, t, b, h: _FakeResp(200, f'{{"n":{len(c.calls)}}}'.encode("utf-8"))),
            ),
        )
        for i_r, (meth, path, body) in enumerate([
            ("POST", "/api/v10/channels/1/typing", b""),
            ("PUT", "/api/v10/channels/1/messages/2/reactions/%F0%9F%91%80/@me", b""),
            ("GET", "/api/v10/channels/1/messages?limit=5", None),
            ("PATCH", "/api/v10/channels/1/messages/2", b'{"content":"hi"}'),
        ], start=1):
            with p_pos.request(meth, f"https://discord.com{path}", body=body, headers={"User-Agent": "t"}, timeout=7.5) as r:
                assert r.status == 200
                assert r.read() == f'{{"n":{i_r}}}'.encode("utf-8")
        assert tr_pos["connects"] == 1 and tr_pos["requests"] == 4, tr_pos
        c0 = tr_pos["conns"][0]
        assert all(any(k.lower() == "connection" and v.lower() == "keep-alive" for k, v in call[3].items()) for call in c0.calls)
        assert c0.calls[0][3].get("Content-Length") == "0"
        assert c0.calls[3][3].get("Content-Length") == str(len(b'{"content":"hi"}'))
        p_pos.close_all()
        assert c0.closed is True

        # Positive 31b: concurrent requests stay thread-safe and honor max_idle_per_host cap
        tr_thr = _make_tracker()
        p_thr = _DiscordHTTPSPool(
            max_idle_per_host=2,
            conn_factory=_make_factory(
                tr_thr,
                lambda cid: (lambda c, m, t, b, h: (time.sleep(0.01) or _FakeResp(200, b"{}"))),
            ),
        )
        thr_errs = []
        def _worker():
            try:
                for _ in range(3):
                    with p_thr.request("GET", "https://discord.com/api/v10/users/@me", timeout=5.0) as r:
                        assert r.status == 200
            except Exception as exc:
                thr_errs.append(exc)
        threads = [threading.Thread(target=_worker) for _ in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert not thr_errs, thr_errs
        assert tr_thr["requests"] == 18
        assert len(p_thr._idle.get(("discord.com", 443), [])) <= 2
        p_thr.close_all()

        # Negative 31c: stale/dropped reused connection transparently reconnects ONCE and succeeds
        for stale_exc in (
            http.client.RemoteDisconnected("Remote end closed connection without response"),
            BrokenPipeError(32, "Broken pipe"),
            http.client.BadStatusLine(""),
            ConnectionResetError(104, "Connection reset by peer"),
        ):
            tr_st = _make_tracker()
            def _st_script(cid, _exc=stale_exc):
                if cid == 1:
                    calls = {"n": 0}
                    def _s(c, m, t, b, h):
                        calls["n"] += 1
                        if calls["n"] == 1:
                            return _FakeResp(200, b'{"step":1}')
                        return _exc
                    return _s
                return lambda c, m, t, b, h: _FakeResp(200, b'{"step":"recovered"}')
            p_st = _DiscordHTTPSPool(conn_factory=_make_factory(tr_st, _st_script))
            with p_st.request("GET", "https://discord.com/api/v10/a", timeout=5.0) as r1:
                assert r1.status == 200 and r1.read() == b'{"step":1}'
            with p_st.request("POST", "https://discord.com/api/v10/channels/1/typing", body=b"", timeout=5.0) as r2:
                assert r2.status == 200 and r2.read() == b'{"step":"recovered"}'
            assert tr_st["connects"] == 2 and tr_st["conns"][0].closed is True
            with p_st.request("GET", "https://discord.com/api/v10/b", timeout=5.0) as r3:
                assert r3.status == 200
            assert tr_st["connects"] == 2, f"expected reuse of recovered conn for {stale_exc!r}: {tr_st}"
            p_st.close_all()

        # Negative 31d: HTTP 4xx/5xx errors are NEVER retried blindly (exact 1 request each)
        tr_err = _make_tracker()
        err_codes_iter = iter([400, 404, 429, 500])
        p_err = _DiscordHTTPSPool(
            conn_factory=_make_factory(
                tr_err,
                lambda cid: (lambda c, m, t, b, h: _FakeResp(
                    next(err_codes_iter),
                    b'{"message":"nope"}',
                    headers={"Connection": "keep-alive", "Retry-After": "0.5"},
                )),
            ),
        )
        for expected_code in (400, 404, 429, 500):
            before = tr_err["requests"]
            raised_err = None
            try:
                p_err.request("PATCH", "https://discord.com/api/v10/channels/1/messages/2", body=b"{}", timeout=5.0)
            except urllib.error.HTTPError as exc:
                raised_err = exc
            assert raised_err is not None and raised_err.code == expected_code
            assert raised_err.read() == b'{"message":"nope"}'
            assert tr_err["requests"] == before + 1, f"HTTP {expected_code} must not be retried"
        assert tr_err["connects"] == 1
        p_err.close_all()

        # Negative 31e: Connection: close closes socket and does not return it to idle pool
        tr_cls = _make_tracker()
        p_cls = _DiscordHTTPSPool(
            conn_factory=_make_factory(
                tr_cls,
                lambda cid: (lambda c, m, t, b, h: _FakeResp(200, b"{}", headers={"Connection": "close"})),
            ),
        )
        with p_cls.request("GET", "https://discord.com/api/v10/a", timeout=5.0) as r_cls:
            assert r_cls.status == 200
        assert tr_cls["conns"][0].closed is True
        assert not p_cls._idle.get(("discord.com", 443))

        # Negative 31f: can_handle restricts pool strictly to Discord HTTPS hosts
        assert p_cls.can_handle("https://discord.com/api/v10/channels/1/typing") is True
        assert p_cls.can_handle("http://discord.com/api/v10/channels/1/typing") is False
        assert p_cls.can_handle("https://cdn.discordapp.com/attachments/1/2/a.png") is False
        assert p_cls.can_handle("https://generativelanguage.googleapis.com/v1beta/models") is False
        assert p_cls.can_handle("https://discord.com.evil.example/api/v10/x") is False

        # Negative 31g: fresh connection stale error is NOT retried
        tr_fr = _make_tracker()
        p_fr = _DiscordHTTPSPool(
            conn_factory=_make_factory(
                tr_fr,
                lambda cid: (lambda c, m, t, b, h: http.client.RemoteDisconnected("down")),
            ),
        )
        try:
            p_fr.request("GET", "https://discord.com/api/v10/a", timeout=5.0)
            raise AssertionError("expected RemoteDisconnected")
        except http.client.RemoteDisconnected:
            pass
        assert tr_fr["connects"] == 1 and tr_fr["conns"][0].closed is True

        # Negative 31h: persistent stale error after 1 reconnect fails cleanly with idle empty
        tr_ps = _make_tracker()
        def _ps_script(cid):
            if cid == 1:
                calls = {"n": 0}
                def _s(c, m, t, b, h):
                    calls["n"] += 1
                    return _FakeResp(200, b"{}") if calls["n"] == 1 else http.client.RemoteDisconnected("stale")
                return _s
            return lambda c, m, t, b, h: http.client.RemoteDisconnected("still down")
        p_ps = _DiscordHTTPSPool(conn_factory=_make_factory(tr_ps, _ps_script))
        with p_ps.request("GET", "https://discord.com/api/v10/a", timeout=5.0):
            pass
        try:
            p_ps.request("GET", "https://discord.com/api/v10/b", timeout=5.0)
            raise AssertionError("expected RemoteDisconnected after retry")
        except http.client.RemoteDisconnected:
            pass
        assert tr_ps["connects"] == 2 and all(c.closed for c in tr_ps["conns"])
        assert not p_ps._idle.get(("discord.com", 443))

        # Positive 31i: hot Discord REST helpers share _DISCORD_HTTP_POOL
        tr_rt = _make_tracker()
        p_rt = _DiscordHTTPSPool(
            conn_factory=_make_factory(
                tr_rt,
                lambda cid: (lambda c, m, t, b, h: _FakeResp(200, b'{"ok":true}')),
            ),
        )
        prev_pool = globals()["_DISCORD_HTTP_POOL"]
        globals()["_DISCORD_HTTP_POOL"] = p_rt
        try:
            assert trigger_typing({"token": "tok", "channel_id": "123"}, timeout=2.5, background=False) is True
            assert _reaction_http_with_retry("PUT", "https://discord.com/api/v10/channels/123/messages/456/reactions/%F0%9F%91%80/@me", "tok", timeout=3.0) is True
            st_rt, obj_rt = discord_json_request("GET", "https://discord.com/api/v10/channels/123/messages?limit=1", token="tok", timeout=5.0)
            assert st_rt == 200 and obj_rt == {"ok": True}
        finally:
            globals()["_DISCORD_HTTP_POOL"] = prev_pool
            p_rt.close_all()
        assert tr_rt["connects"] == 1 and tr_rt["requests"] == 3, tr_rt

        # 32. Health embed checks (chief-core + timers), isolated tmux -L chief tabs, & safe retention/rotation caps
        # Positive 32a: build_health_embed shows all 4 new units and reports PASS when active
        h_all_ok = build_health_embed(cfg, runtime_state=mock_runtime, service_state_fn=lambda name, user=True: "active")
        h_ok_dump = json.dumps(h_all_ok, ensure_ascii=False)
        for unit_lbl in ("chief-core", "watchdog", "context-backup", "auto-compact"):
            assert unit_lbl in h_ok_dump, f"missing {unit_lbl} in health embed: {h_ok_dump}"
        assert h_all_ok["color"] in (EMBED_COLOR_TEAL, EMBED_COLOR_PINK)

        # Negative 32b: inactive chief-auto-compact.timer degrades health embed to ATTENTION/PINK
        h_bad = build_health_embed(
            cfg,
            runtime_state=mock_runtime,
            service_state_fn=lambda name, user=True: "inactive" if name == "chief-auto-compact.timer" else "active",
        )
        assert "ATTENTION" in h_bad["title"] and h_bad["color"] == EMBED_COLOR_PINK, h_bad
        assert "auto-compact `inactive`" in json.dumps(h_bad, ensure_ascii=False), h_bad

        # Positive 32c: _list_all_tmux_panes merges default + isolated -L chief sockets with distinct keys (%0 collision safe)
        def _fake_tmux_panes(cmd, timeout=2.0):
            if "-L" in cmd and "chief" in cmd:
                return 0, "%0\tchief\t1\tchief\t1\tagy", ""
            return 0, "%0\tassistant\t1\tportal\t1\tbash\n%5\tchief-popup\t1\tpop\t1\tbash", ""
        merged_panes = _list_all_tmux_panes(run_cmd_fn=_fake_tmux_panes)
        assert len(merged_panes) == 2, merged_panes
        assert {p["key"] for p in merged_panes} == {"default:%0", "chief:%0"}, merged_panes
        tabs_emb = build_tabs_embed(cfg, panes_override=merged_panes)
        assert "[chief] chief:chief" in tabs_emb["description"] and "assistant:portal" in tabs_emb["description"], tabs_emb
        assert "chief-popup" not in tabs_emb["description"] and tabs_emb["color"] in cold_colors

        # Negative 32d: empty/unavailable -L chief socket still returns default panes cleanly
        def _fake_tmux_no_chief(cmd, timeout=2.0):
            if "-L" in cmd and "chief" in cmd:
                return 1, "", "no server running"
            return 0, "%9\tsystem\t1\tshell\t1\tbash", ""
        only_def = _list_all_tmux_panes(run_cmd_fn=_fake_tmux_no_chief)
        assert len(only_def) == 1 and only_def[0]["key"] == "default:%9", only_def

        # 32e: history.jsonl rotation (negative below cap, positive >1500 lines & >1MB cap)
        rot_dir = os.path.join(td, "retention")
        os.makedirs(rot_dir, mode=0o700, exist_ok=True)
        hist_small = os.path.join(rot_dir, "history_small.jsonl")
        with open(hist_small, "w", encoding="utf-8") as hf:
            for i in range(10):
                hf.write(json.dumps({"id": str(i), "content": "ok"}) + "\n")
        assert rotate_history_file(hist_small)["rotated"] is False
        assert len(open(hist_small, encoding="utf-8").read().splitlines()) == 10

        hist_big = os.path.join(rot_dir, "history_big.jsonl")
        with open(hist_big, "w", encoding="utf-8") as hf:
            for i in range(1600):
                hf.write(json.dumps({"id": str(i), "content": f"msg-{i}"}) + "\n")
        r_hb = rotate_history_file(hist_big)
        assert r_hb["rotated"] is True and r_hb["before_lines"] == 1600 and r_hb["after_lines"] == 1000, r_hb
        kept_ids = [json.loads(ln)["id"] for ln in open(hist_big, encoding="utf-8") if ln.strip()]
        assert kept_ids[0] == "600" and kept_ids[-1] == "1599" and (os.stat(hist_big).st_mode & 0o777) == 0o600

        # 32f: media/ retention (>14d regular pruned, recent kept, symlink never followed/deleted)
        m_dir = os.path.join(rot_dir, "media")
        os.makedirs(m_dir, mode=0o700, exist_ok=True)
        now_fix = time.time()
        f_old = os.path.join(m_dir, "old.png")
        f_new = os.path.join(m_dir, "new.png")
        f_ext = os.path.join(rot_dir, "outside.png")
        for fp, mtime in ((f_old, now_fix - 15 * 86400), (f_new, now_fix - 2 * 86400), (f_ext, now_fix - 30 * 86400)):
            with open(fp, "wb") as mf:
                mf.write(b"x" * 128)
            os.utime(fp, (mtime, mtime))
        f_sym = os.path.join(m_dir, "link_old.png")
        os.symlink(f_ext, f_sym)
        r_mp = prune_media_dir(m_dir, max_age_days=14, now_ts=now_fix)
        assert r_mp["pruned_count"] == 1 and r_mp["kept_count"] == 1 and r_mp["freed_bytes"] == 128, r_mp
        assert not os.path.exists(f_old) and os.path.isfile(f_new) and os.path.islink(f_sym) and os.path.isfile(f_ext)

        # 32g: inbox.jsonl conservative rotation (negative guards + positive rotate with inode-cursor safety)
        inb_rot = os.path.join(rot_dir, "inbox.jsonl")
        cur_rot = os.path.join(rot_dir, "inbox.cursor")
        big_line = (json.dumps({"id": "1", "ts": "2026-12-20T00:00:00Z", "content": "a" * 2048}) + "\n").encode("utf-8")
        # Below threshold -> refused
        with open(inb_rot, "wb") as inf:
            inf.write(big_line * 5)
        st_small = os.stat(inb_rot)
        atomic_write_private(cur_rot, json.dumps({"inode": st_small.st_ino, "offset": st_small.st_size}).encode("utf-8"), mode=0o600)
        assert rotate_inbox_file(inb_rot, cur_rot)["reason"] == "below_threshold"

        # Above threshold (>1MB)
        with open(inb_rot, "wb") as inf:
            inf.write(big_line * 600)
        st_big = os.stat(inb_rot)
        assert st_big.st_size > INBOX_ROTATE_BYTES
        # Negative: unread present (offset < EOF)
        atomic_write_private(cur_rot, json.dumps({"inode": st_big.st_ino, "offset": len(big_line) * 10}).encode("utf-8"), mode=0o600)
        assert rotate_inbox_file(inb_rot, cur_rot)["reason"] == "cursor_not_at_eof"
        # Negative: inode mismatch
        atomic_write_private(cur_rot, json.dumps({"inode": st_big.st_ino + 999, "offset": st_big.st_size}).encode("utf-8"), mode=0o600)
        assert rotate_inbox_file(inb_rot, cur_rot)["reason"] == "inode_mismatch"
        # Negative: missing cursor
        assert rotate_inbox_file(inb_rot, os.path.join(rot_dir, "no.cursor"))["reason"] == "missing_cursor"
        # Positive: matched inode + EOF (unread == 0) + size > 1MB -> rotates safely
        atomic_write_private(cur_rot, json.dumps({"inode": st_big.st_ino, "offset": st_big.st_size}).encode("utf-8"), mode=0o600)
        r_ir = rotate_inbox_file(inb_rot, cur_rot)
        assert r_ir["rotated"] is True and r_ir["archive_path"] == f"{inb_rot}.1", r_ir
        assert os.stat(inb_rot).st_size == 0 and os.stat(inb_rot).st_ino != st_big.st_ino
        assert (os.stat(inb_rot).st_mode & 0o777) == 0o600 and (os.stat(f"{inb_rot}.1").st_mode & 0o777) == 0o600
        assert get_inbox_stats(inb_rot, cur_rot)["unread_count"] == 0

        # 34. Chat state machine with strict transitions, atomic 0600 snapshot, ring buffer & CLI
        sm_dir = os.path.join(td, "state-machine")
        os.makedirs(sm_dir, mode=0o700, exist_ok=True)
        sm_cfg = dict(cfg)
        sm_cfg.update({
            "data_dir": sm_dir,
            "pending_seen_file": os.path.join(sm_dir, "pending-seen.json"),
            "presence_file": os.path.join(sm_dir, "presence.json"),
            "state_snapshot_file": os.path.join(sm_dir, "state-snapshot.json"),
            "state_events_file": os.path.join(sm_dir, "state-events.jsonl"),
        })
        # Missing snapshot falls back safely to clean IDLE
        sm0 = read_state_snapshot(sm_cfg)
        assert sm0["version"] == CHAT_STATE_VERSION and sm0["state"] == "IDLE"
        assert sm0["prev_state"] == "" and sm0["seq"] == 0 and sm0["history"] == []
        assert sm0["active_tasks"] == {} and sm0["seen_event_ids"] == []

        # Positive: pure transitions IDLE -> RECEIVED -> WORKING -> DONE -> IDLE (without mutating input)
        s1, c1 = transition_chat_state(sm0, "RECEIVED", reason="inbound", ts=100.0, message_id="42001")
        assert c1 is True and sm0["state"] == "IDLE" and sm0["seq"] == 0 and sm0["history"] == []
        assert s1["state"] == "RECEIVED" and s1["prev_state"] == "IDLE" and s1["seq"] == 1 and s1["message_id"] == "42001"
        s2, _ = transition_chat_state(s1, "WORKING", reason="dispatch", ts=101.0)
        assert s2["state"] == "WORKING" and s2["prev_state"] == "RECEIVED" and s2["seq"] == 2 and s2["message_id"] == "42001"
        s3, _ = transition_chat_state(s2, "DONE", reason="replied", ts=102.0)
        assert s3["state"] == "DONE" and s3["prev_state"] == "WORKING" and s3["seq"] == 3 and s3["message_id"] == "42001"
        s4, _ = transition_chat_state(s3, "IDLE", reason="settled", ts=103.0)
        assert s4["state"] == "IDLE" and s4["prev_state"] == "DONE" and s4["seq"] == 4 and s4["message_id"] == ""
        assert [h["to"] for h in s4["history"]] == ["RECEIVED", "WORKING", "DONE", "IDLE"]
        # Positive: DONE -> RECEIVED directly allowed
        s4r, _ = transition_chat_state(s3, "received", reason="followup", ts=104.0, message_id="42002")
        assert s4r["state"] == "RECEIVED" and s4r["seq"] == 4 and s4r["message_id"] == "42002"
        # Positive: WORKING -> WARN -> WORKING and WORKING -> NEED_INPUT -> WORKING
        sw1, _ = transition_chat_state(s2, "warn", reason="rate_limit", ts=105.0)
        assert sw1["state"] == "WARN" and sw1["prev_state"] == "WORKING"
        sw2, _ = transition_chat_state(sw1, "resume", reason="retried", ts=106.0)
        assert sw2["state"] == "WORKING" and sw2["prev_state"] == "WARN"
        sn1, _ = transition_chat_state(sw2, "blocked", reason="await_owner", ts=107.0)
        assert sn1["state"] == "NEED_INPUT" and sn1["prev_state"] == "WORKING"
        sn2, _ = transition_chat_state(sn1, "start", reason="owner_replied", ts=108.0)
        assert sn2["state"] == "WORKING" and sn2["prev_state"] == "NEED_INPUT"

        # Positive: bounded history ring buffer cap + monotonic seq
        s_ring, _ = transition_chat_state(None, "WORKING", reason="ring-0", ts=200.0)
        total_steps = CHAT_STATE_HISTORY_MAX + 9
        for i_step in range(1, total_steps):
            nxt_st = "WARN" if (i_step % 2 == 1) else "WORKING"
            s_ring, _ = transition_chat_state(s_ring, nxt_st, reason=f"ring-{i_step}", ts=200.0 + i_step)
        assert s_ring["seq"] == total_steps
        assert len(s_ring["history"]) == CHAT_STATE_HISTORY_MAX
        assert s_ring["history"][0]["seq"] == total_steps - CHAT_STATE_HISTORY_MAX + 1
        assert s_ring["history"][-1]["seq"] == total_steps

        # Positive: atomic snapshot file wiring (0600), update_pending_seen_status, sync_presence_if_changed
        sm_req = lambda m, u, t, timeout=5.0: True
        save_pending_seen(sm_cfg, "55001", emoji=SEEN_EMOJI_THINKING)
        update_pending_seen_status(sm_cfg, "working", request_fn=sm_req, now=300.0)
        assert (os.stat(sm_cfg["state_snapshot_file"]).st_mode & 0o777) == 0o600
        sp_w = read_state_snapshot(sm_cfg)
        assert sp_w["state"] == "WORKING" and sp_w["seq"] == 1 and sp_w["message_id"] == "55001"
        # sync_presence_if_changed does not double-bump seq when presence ts matches snapshot ts
        sm_ws = _FakePresenceWS()
        sm_sig1, sm_sent1 = sync_presence_if_changed(sm_cfg, sm_ws, None)
        assert sm_sent1 is True and read_state_snapshot(sm_cfg)["seq"] == 1
        # External newer presence.json reconciles snapshot safely
        atomic_write_private(
            sm_cfg["presence_file"],
            json.dumps({"state": "warn", "discord_status": "idle", "text": "需注意｜有異常", "ts": 310.0}).encode("utf-8"),
            mode=0o600,
        )
        sm_sig2, sm_sent2 = sync_presence_if_changed(sm_cfg, sm_ws, sm_sig1)
        assert sm_sent2 is True and read_state_snapshot(sm_cfg)["state"] == "WARN"
        assert read_state_snapshot(sm_cfg)["seq"] == 2
        # Older presence.json must not clobber a newer NEED_INPUT snapshot
        apply_chat_state_transition(sm_cfg, "NEED_INPUT", reason="approval", ts=320.0, message_id="55001")
        sync_presence_if_changed(sm_cfg, sm_ws, sm_sig2)
        assert read_state_snapshot(sm_cfg)["state"] == "NEED_INPUT" and read_state_snapshot(sm_cfg)["seq"] == 3
        # done transitions NEED_INPUT -> DONE -> IDLE cleanly
        update_pending_seen_status(sm_cfg, "done", request_fn=sm_req, now=330.0)
        sp_done = read_state_snapshot(sm_cfg)
        assert sp_done["state"] == "IDLE" and sp_done["prev_state"] == "DONE" and sp_done["seq"] == 5
        assert [h["to"] for h in sp_done["history"][-2:]] == ["DONE", "IDLE"]

        # Positive: CLI inspection helper `state` and `state --json`
        out_json = io.StringIO()
        with contextlib.redirect_stdout(out_json):
            assert cmd_state(["--json"], sm_cfg) == 0
        cli_snap = json.loads(out_json.getvalue())
        assert cli_snap["state"] == "IDLE" and cli_snap["seq"] == 5 and len(cli_snap["history"]) == 5
        out_txt = io.StringIO()
        with contextlib.redirect_stdout(out_txt):
            assert cmd_state([], sm_cfg) == 0
        txt_val = out_txt.getvalue()
        assert "state=IDLE" in txt_val and "DONE -> IDLE" in txt_val
        assert cmd_state(["--bogus"], sm_cfg) != 0

        # Negative: invalid transitions, unknown events, invalid cur rejected with ValueError
        for bad_cur, bad_evt in (
            (sm0, "DONE"),
            (sm0, "NEED_INPUT"),
            (sm0, "IDLE"),
            (s1, "DONE"),
            (s3, "WORKING"),
            (s3, "WARN"),
            (s3, "NEED_INPUT"),
            (s3, "DONE"),
            (sm0, "BOGUS"),
            (sm0, ""),
            (sm0, None),
            ("not-a-dict", "WORKING"),
            ({"state": "INVALID"}, "WORKING"),
        ):
            try:
                transition_chat_state(bad_cur, bad_evt, ts=400.0)
                raise AssertionError(f"expected ValueError for {bad_cur!r} -> {bad_evt!r}")
            except ValueError:
                pass

        # Negative: corrupt JSON, non-dict, invalid state, invalid history fall back cleanly to IDLE
        for bad_blob in (
            b"{broken-json",
            b'["not-a-dict"]',
            json.dumps({"state": "BOGUS", "seq": 99}).encode("utf-8"),
        ):
            atomic_write_private(sm_cfg["state_snapshot_file"], bad_blob, mode=0o600)
            fb = read_state_snapshot(sm_cfg)
            assert fb["state"] == "IDLE" and fb["seq"] == 0 and fb["history"] == [], fb
        atomic_write_private(
            sm_cfg["state_snapshot_file"],
            json.dumps({
                "state": "WORKING",
                "prev_state": "BAD",
                "seq": True,
                "ts": -5,
                "history": [{"from": "BOGUS", "to": "WORKING"}, "bad"],
            }).encode("utf-8"),
            mode=0o600,
        )
        fb_partial = read_state_snapshot(sm_cfg)
        assert fb_partial["state"] == "WORKING" and fb_partial["prev_state"] == "" and fb_partial["seq"] == 0
        assert fb_partial["ts"] == 0.0 and fb_partial["history"] == []

        # Negative: zero secret leaks in snapshot reason/message_id/history/CLI output
        fake_sm_sec = "SM_SECRET_TOKEN_XYZ_9876543210"
        register_secret(fake_sm_sec)
        atomic_write_private(sm_cfg["state_snapshot_file"], b"{reset", mode=0o600)
        sec_snap, sec_changed = apply_chat_state_transition(
            sm_cfg,
            "WORKING",
            reason=f"err token={fake_sm_sec}",
            ts=500.0,
            message_id=fake_sm_sec,
        )
        assert sec_changed is True
        raw_sm_file = open(sm_cfg["state_snapshot_file"], encoding="utf-8").read()
        out_sec = io.StringIO()
        with contextlib.redirect_stdout(out_sec):
            assert cmd_state(["--json"], sm_cfg) == 0
        assert fake_sm_sec not in json.dumps(sec_snap)
        assert fake_sm_sec not in raw_sm_file
        assert fake_sm_sec not in out_sec.getvalue()

        # 35. Channel topic sync driven by state-snapshot.json with 5-min cooldown & error guards
        tp_dir = os.path.join(td, "topic-sync")
        os.makedirs(tp_dir, mode=0o700, exist_ok=True)
        tp_cfg = dict(cfg)
        tp_cfg.update({
            "data_dir": tp_dir,
            "channel_id": "9988776655",
            "token": "FAKE_TOPIC_BOT_TOKEN_1234567890",
            "topic_state_file": os.path.join(tp_dir, "topic-state.json"),
            "state_snapshot_file": os.path.join(tp_dir, "state-snapshot.json"),
        })
        register_secret(tp_cfg["token"])

        # Positive: pure formatter maps all CHAT_STATES cleanly, single-line, bounded to 1024 chars
        expected_topics = {
            "IDLE": "待命中｜全系統正常",
            "DONE": "待命中｜全系統正常",
            "RECEIVED": "已收到｜處理中",
            "WORKING": "施工中｜背景任務",
            "NEED_INPUT": "等待回覆｜需你拍板",
            "WARN": "需注意｜有異常",
        }
        assert set(expected_topics.keys()) == set(CHAT_STATES)
        for st_name, exp_txt in expected_topics.items():
            assert build_channel_topic(st_name) == exp_txt
            assert build_channel_topic({"state": st_name, "reason": "presence:working"}) == exp_txt
            assert build_channel_topic({"state": st_name, "reason": "settled"}) == exp_txt
            assert build_channel_topic({"state": st_name, "reason": "status:working"}) == exp_txt
            assert build_channel_topic({"state": st_name, "reason": "status:done"}) == exp_txt
            assert build_channel_topic({"state": st_name, "reason": "status:warn"}) == exp_txt
        assert "\n" not in build_channel_topic("WORKING", reason="line1\nline2\tline3")
        assert len(build_channel_topic("WORKING", reason="x" * 2000)) == CHANNEL_TOPIC_MAX_LEN
        assert build_channel_topic("WORKING", reason="部署中") == "施工中｜背景任務｜部署中"
        assert build_channel_topic("WORKING", "fix bug") == "施工中｜背景任務｜fix bug"
        # Unknown state falls back safely to IDLE topic
        assert build_channel_topic("UNKNOWN_STATE") == "待命中｜全系統正常"

        # Positive: enriched snapshot metadata (seq, CST HH:MM, prev_state->state) and noise suppression
        ts_2243_cst = datetime(2026, 12, 22, 22, 43, tzinfo=CHANNEL_TOPIC_CST).timestamp()
        ts_2245_cst = datetime(2026, 12, 22, 22, 45, tzinfo=CHANNEL_TOPIC_CST).timestamp()
        assert build_channel_topic({
            "state": "WORKING",
            "prev_state": "RECEIVED",
            "reason": "status:working",
            "seq": 12,
            "ts": ts_2243_cst,
        }) == "施工中｜背景任務｜seq#12｜22:43｜RECEIVED->WORKING"
        assert build_channel_topic({
            "state": "IDLE",
            "prev_state": "WORKING",
            "reason": "settled",
            "seq": 13,
            "ts": ts_2245_cst,
        }) == "待命中｜全系統正常｜seq#13｜22:45｜WORKING->IDLE"
        # Same prev_state == state omits redundant transition; human reason kept
        assert build_channel_topic({
            "state": "WORKING",
            "prev_state": "WORKING",
            "reason": "deploying",
            "seq": 7,
            "ts": ts_2243_cst,
        }) == "施工中｜背景任務｜deploying｜seq#7｜22:43"
        # Huge reason truncates cleanly to 1024 chars while keeping metadata suffix intact
        long_snap_topic = build_channel_topic({
            "state": "WORKING",
            "prev_state": "RECEIVED",
            "reason": "x" * 2000,
            "seq": 12,
            "ts": ts_2243_cst,
        })
        assert len(long_snap_topic) == CHANNEL_TOPIC_MAX_LEN
        assert long_snap_topic.endswith("｜seq#12｜22:43｜RECEIVED->WORKING")
        # Negative: bogus/overflow ts, invalid prev_state, and bool seq are ignored safely
        assert build_channel_topic({
            "state": "WORKING",
            "prev_state": "BAD_PREV_STATE_LEAK",
            "seq": True,
            "ts": 1e30,
        }) == "施工中｜背景任務"

        # Negative: secret in reason is redacted
        tp_secret = "TOPIC_SECRET_ABC_9876543210"
        register_secret(tp_secret)
        red_topic = build_channel_topic("WARN", reason=f"err token={tp_secret}")
        assert tp_secret not in red_topic and "[REDACTED]" in red_topic
        red_snap_topic = build_channel_topic({
            "state": "WARN",
            "prev_state": "WORKING",
            "reason": f"bearer {tp_secret}",
            "seq": 19,
            "ts": ts_2243_cst,
        })
        assert tp_secret not in red_snap_topic and "[REDACTED]" in red_snap_topic
        assert red_snap_topic.endswith("｜seq#19｜22:43｜WORKING->WARN")

        # Positive: first sync PATCHes /channels/{cid} with exact {"topic": ...} and persists 0600 state
        tp_calls = []
        def _fake_topic_patch(url, token, payload, timeout=15):
            tp_calls.append((url, token, payload, timeout))
            return 200, {"id": tp_cfg["channel_id"], "topic": payload["topic"]}

        r_tp1 = sync_channel_topic_if_due(tp_cfg, {"state": "IDLE"}, now=1000.0, request_fn=_fake_topic_patch)
        assert r_tp1["synced"] is True and r_tp1["topic"] == "待命中｜全系統正常"
        assert len(tp_calls) == 1
        assert tp_calls[0][0] == f"{DISCORD_API}/channels/9988776655"
        assert tp_calls[0][2] == {"topic": "待命中｜全系統正常"}
        assert (os.stat(tp_cfg["topic_state_file"]).st_mode & 0o777) == 0o600

        # Positive: unchanged topic does not re-send even after cooldown elapsed
        r_tp_same = sync_channel_topic_if_due(tp_cfg, {"state": "DONE"}, now=2000.0, request_fn=_fake_topic_patch)
        assert r_tp_same["synced"] is False and r_tp_same["skipped"] == "unchanged"
        assert len(tp_calls) == 1

        # Negative: inside cooldown window changed topic is throttled (no HTTP call)
        r_tp_cool = sync_channel_topic_if_due(tp_cfg, {"state": "WORKING"}, now=1100.0, request_fn=_fake_topic_patch)
        assert r_tp_cool["synced"] is False and r_tp_cool["skipped"] == "cooldown"
        assert r_tp_cool["wait_s"] == 200.0
        assert len(tp_calls) == 1

        # Positive: after cooldown elapsed changed topic sends again
        r_tp2 = sync_channel_topic_if_due(tp_cfg, {"state": "WORKING"}, now=1300.0, request_fn=_fake_topic_patch)
        assert r_tp2["synced"] is True and r_tp2["topic"] == "施工中｜背景任務"
        assert len(tp_calls) == 2
        assert tp_calls[1][2] == {"topic": "施工中｜背景任務"}

        # Negative: HTTP 403 / 429 / network errors handled gracefully without raising or leaking token
        def _fake_topic_403(url, token, payload, timeout=15):
            raise DiscordHTTPError(403, f"HTTP 403: Missing Permissions {tp_cfg['token']}")

        def _fake_topic_429(url, token, payload, timeout=15):
            raise DiscordHTTPError(429, f"HTTP 429: rate limited {tp_cfg['token']}", retry_after=12.5)

        def _fake_topic_net(url, token, payload, timeout=15):
            raise OSError(f"connection reset {tp_cfg['token']}")

        tp_err_log = io.StringIO()
        with contextlib.redirect_stderr(tp_err_log):
            r_403 = sync_channel_topic_if_due(tp_cfg, {"state": "WARN"}, now=1700.0, request_fn=_fake_topic_403)
            r_429 = sync_channel_topic_if_due(tp_cfg, {"state": "WARN"}, now=1701.0, request_fn=_fake_topic_429)
            r_net = sync_channel_topic_if_due(tp_cfg, {"state": "WARN"}, now=1702.0, request_fn=_fake_topic_net)
        assert r_403["synced"] is False and r_403["code"] == 403 and r_403["error"] == "http_403"
        assert r_429["synced"] is False and r_429["code"] == 429 and r_429["retry_after"] == 12.5
        assert r_net["synced"] is False and "error" in r_net
        assert tp_cfg["token"] not in tp_err_log.getvalue()
        assert tp_cfg["token"] not in json.dumps([r_403, r_429, r_net])
        # Persisted topic-state.json remains untouched after failed PATCH
        assert _read_topic_state(tp_cfg)["topic"] == "施工中｜背景任務"

        # 36. Anti-stuck send auto-settle & stale WORKING watchdog
        assert STUCK_WORKING_TIMEOUT_S == 1800.0
        as_dir = os.path.join(td, "anti_stuck")
        as_cfg = {
            "data_dir": as_dir,
            "presence_file": os.path.join(as_dir, "presence.json"),
            "state_snapshot_file": os.path.join(as_dir, "state-snapshot.json"),
        }
        os.makedirs(as_dir, exist_ok=True)
        base_ts = 2_000_000.0

        # Positive: WORKING -> settle_state_on_send settles to IDLE & updates presence.json
        write_presence_state(as_cfg, "working", now=base_ts, reason="status:working", message_id="123")
        assert read_state_snapshot(as_cfg)["state"] == "WORKING"
        assert settle_state_on_send(as_cfg, now=base_ts + 5.0) is True
        snap_settled = read_state_snapshot(as_cfg)
        pres_settled = read_presence_state(as_cfg)
        assert snap_settled["state"] == "IDLE" and snap_settled["prev_state"] == "DONE"
        assert pres_settled["state"] == "done" and pres_settled["text"] == PRESENCE_DEFAULT_TEXT

        # Positive: RECEIVED -> settle_state_on_send settles to IDLE & updates presence.json
        apply_chat_state_transition(as_cfg, "RECEIVED", reason="msg:in", ts=base_ts + 10.0, message_id="456")
        assert read_state_snapshot(as_cfg)["state"] == "RECEIVED"
        assert settle_state_on_send(as_cfg, now=base_ts + 12.0) is True
        assert read_state_snapshot(as_cfg)["state"] == "IDLE"
        assert read_presence_state(as_cfg)["text"] == PRESENCE_DEFAULT_TEXT

        # Negative: IDLE / WARN / NEED_INPUT are NOT clobbered by settle_state_on_send
        assert settle_state_on_send(as_cfg, now=base_ts + 20.0) is False
        assert read_state_snapshot(as_cfg)["state"] == "IDLE"
        write_presence_state(as_cfg, "warn", now=base_ts + 30.0, reason="manual_warn")
        assert settle_state_on_send(as_cfg, now=base_ts + 35.0) is False
        assert read_state_snapshot(as_cfg)["state"] == "WARN"
        assert read_state_snapshot(as_cfg)["reason"] == "manual_warn"
        assert read_presence_state(as_cfg)["state"] == "warn"
        apply_chat_state_transition(as_cfg, "NEED_INPUT", reason="need_confirm", ts=base_ts + 40.0)
        assert settle_state_on_send(as_cfg, now=base_ts + 45.0) is False
        assert read_state_snapshot(as_cfg)["state"] == "NEED_INPUT"
        assert read_state_snapshot(as_cfg)["reason"] == "need_confirm"

        # Negative: fresh WORKING (within timeout_s) is untouched by watchdog
        write_presence_state(as_cfg, "working", now=base_ts + 100.0, reason="active_task")
        wd_fired, wd_snap = check_stale_working_state(as_cfg, now=base_ts + 100.0 + STUCK_WORKING_TIMEOUT_S - 1.0)
        assert wd_fired is False and wd_snap["state"] == "WORKING"
        assert read_presence_state(as_cfg)["state"] == "working"

        # Positive: stale WORKING (>= timeout_s) transitions to WARN with reason="working_timeout"
        wd_fired2, wd_snap2 = check_stale_working_state(as_cfg, now=base_ts + 100.0 + STUCK_WORKING_TIMEOUT_S)
        assert wd_fired2 is True and wd_snap2["state"] == "WARN"
        assert wd_snap2["reason"] == "working_timeout"
        assert wd_snap2["prev_state"] == "WORKING"
        assert read_presence_state(as_cfg)["state"] == "warn"
        assert read_presence_state(as_cfg)["text"] == "需注意｜有異常"

        # Negative: non-WORKING (now WARN) is untouched on subsequent watchdog runs
        wd_fired3, wd_snap3 = check_stale_working_state(as_cfg, now=base_ts + 10000.0)
        assert wd_fired3 is False and wd_snap3["state"] == "WARN"

        # 37. FSM v2: concurrent per-task tracking, event_id idempotency, JSONL event log/replay & hooks
        v2_dir = os.path.join(td, "fsm-v2")
        os.makedirs(v2_dir, mode=0o700, exist_ok=True)
        v2_cfg = {
            "data_dir": v2_dir,
            "presence_file": os.path.join(v2_dir, "presence.json"),
            "state_snapshot_file": os.path.join(v2_dir, "state-snapshot.json"),
            "state_events_file": os.path.join(v2_dir, "state-events.jsonl"),
        }
        v2_hook_events = []
        v2_lock_probe = []
        def _v2_subscriber(evt, snap):
            # Must run outside lock: persisted snapshot already matches seq and lock is acquirable.
            disk_snap = read_state_snapshot(v2_cfg)
            v2_lock_probe.append(disk_snap["seq"] >= snap["seq"])
            v2_hook_events.append((evt["event_id"], evt["from"], evt["to"], evt["task_op"], evt["task_id"]))

        # Positive: 2 concurrent tasks t1, t2; finishing t1 keeps WORKING; settle_state_on_send is no-op
        ts_v2 = 3_000_000.0
        st1, ch1 = start_chat_task(v2_cfg, "t1", reason="task one", message_id="9001", event_id="evt-t1-start", now=ts_v2, on_transition=_v2_subscriber)
        assert ch1 is True and st1["state"] == "WORKING" and set(st1["active_tasks"].keys()) == {"t1"}
        st2, ch2 = start_chat_task(v2_cfg, "t2", reason="task two", message_id="9002", event_id="evt-t2-start", now=ts_v2 + 1.0, on_transition=_v2_subscriber)
        assert ch2 is True and st2["state"] == "WORKING" and set(st2["active_tasks"].keys()) == {"t1", "t2"}
        # CLI displays active_tasks count/list
        out_v2_txt = io.StringIO()
        with contextlib.redirect_stdout(out_v2_txt):
            assert cmd_state([], v2_cfg) == 0
        assert "active_tasks=2 [t1,t2]" in out_v2_txt.getvalue()
        out_v2_json = io.StringIO()
        with contextlib.redirect_stdout(out_v2_json):
            assert cmd_state(["--json"], v2_cfg) == 0
        assert sorted(json.loads(out_v2_json.getvalue())["active_tasks"].keys()) == ["t1", "t2"]

        # Positive: idempotent replay of evt-t1-start is a strict no-op (no seq bump, no log line, 0 hook fires)
        pre_dup_seq = read_state_snapshot(v2_cfg)["seq"]
        pre_dup_lines = len(load_state_events(v2_cfg["state_events_file"]))
        pre_dup_hooks = len(v2_hook_events)
        st_dup, ch_dup = start_chat_task(v2_cfg, "t1", reason="dup", message_id="9001", event_id="evt-t1-start", now=ts_v2 + 2.0, on_transition=_v2_subscriber)
        assert ch_dup is False and st_dup["seq"] == pre_dup_seq
        assert len(load_state_events(v2_cfg["state_events_file"])) == pre_dup_lines
        assert len(v2_hook_events) == pre_dup_hooks

        # Positive: finishing t1 keeps global state WORKING because t2 is still active
        sf1, chf1 = finish_chat_task(v2_cfg, "t1", outcome="DONE", reason="t1 done", event_id="evt-t1-fin", now=ts_v2 + 3.0, on_transition=_v2_subscriber)
        assert chf1 is True and sf1["state"] == "WORKING" and list(sf1["active_tasks"].keys()) == ["t2"]
        # Positive: settle_state_on_send does NOT clobber active task t2
        assert settle_state_on_send(v2_cfg, now=ts_v2 + 4.0) is False
        assert read_state_snapshot(v2_cfg)["state"] == "WORKING"
        assert list(read_state_snapshot(v2_cfg)["active_tasks"].keys()) == ["t2"]
        # Positive: finishing t2 settles cleanly to IDLE (DONE -> IDLE)
        sf2, chf2 = finish_chat_task(v2_cfg, "t2", outcome="DONE", reason="t2 done", event_id="evt-t2-fin", now=ts_v2 + 5.0, on_transition=_v2_subscriber)
        assert chf2 is True and sf2["state"] == "IDLE" and sf2["prev_state"] == "DONE" and sf2["active_tasks"] == {}
        # Positive: idempotent replay of evt-t2-fin after settling is a strict no-op
        sf2_dup, chf2_dup = finish_chat_task(v2_cfg, "t2", outcome="DONE", reason="dup", event_id="evt-t2-fin", now=ts_v2 + 6.0, on_transition=_v2_subscriber)
        assert chf2_dup is False and sf2_dup["seq"] == sf2["seq"]

        # Positive: event log permissions 0600, deterministic replay matches snapshot state/seq/tasks/seen
        assert (os.stat(v2_cfg["state_events_file"]).st_mode & 0o777) == 0o600
        v2_events = load_state_events(v2_cfg["state_events_file"], strict=True)
        assert len(v2_events) == sf2["seq"]
        replayed = replay_state_events(v2_events)
        assert replayed["state"] == sf2["state"]
        assert replayed["prev_state"] == sf2["prev_state"]
        assert replayed["seq"] == sf2["seq"]
        assert replayed["active_tasks"] == sf2["active_tasks"]
        assert replayed["seen_event_ids"] == sf2["seen_event_ids"]
        # Positive: duplicate event inside replay iterable is skipped cleanly
        replayed_dup = replay_state_events(v2_events + [v2_events[0]])
        assert replayed_dup["seq"] == sf2["seq"] and replayed_dup["state"] == sf2["state"]
        # Positive: subscriber fired exactly once per accepted transition (0 on duplicates)
        assert len(v2_hook_events) == sf2["seq"]
        assert all(v2_lock_probe)

        # Positive: pure transition_chat_state duplicate event_id is strict no-op
        p0, pch0 = transition_chat_state(None, "WORKING", reason="p0", ts=10.0, event_id="pure-1")
        assert pch0 is True and p0["seq"] == 1 and "pure-1" in p0["seen_event_ids"]
        p1, pch1 = transition_chat_state(p0, "DONE", reason="dup", ts=11.0, event_id="pure-1")
        assert pch1 is False and p1["seq"] == 1 and p1["state"] == "WORKING"

        # Positive: apply_chat_state_transition duplicate event_id is strict no-op (no log append, no hook)
        a_hooks = []
        as1, ach1 = apply_chat_state_transition(v2_cfg, "WORKING", reason="manual", ts=ts_v2 + 10.0, event_id="evt-apply-1", on_transition=lambda e, s: a_hooks.append(e["seq"]))
        assert ach1 is True and len(a_hooks) == 1
        ev_count_before = len(load_state_events(v2_cfg["state_events_file"]))
        as2, ach2 = apply_chat_state_transition(v2_cfg, "DONE", reason="dup", ts=ts_v2 + 11.0, event_id="evt-apply-1", on_transition=lambda e, s: a_hooks.append(e["seq"]))
        assert ach2 is False and as2["seq"] == as1["seq"] and len(a_hooks) == 1
        assert len(load_state_events(v2_cfg["state_events_file"])) == ev_count_before

        # Negative: v1 snapshot upgrades cleanly to v2 with empty active_tasks & seen_event_ids
        v1_snap_path = os.path.join(v2_dir, "v1-snapshot.json")
        atomic_write_private(
            v1_snap_path,
            json.dumps({
                "version": 1,
                "state": "WORKING",
                "prev_state": "IDLE",
                "reason": "legacy",
                "ts": 123.0,
                "seq": 4,
                "message_id": "77",
                "history": [{"seq": 4, "from": "IDLE", "to": "WORKING", "reason": "legacy", "ts": 123.0, "message_id": "77"}],
            }).encode("utf-8"),
            mode=0o600,
        )
        v1_up = read_state_snapshot({"data_dir": v2_dir, "state_snapshot_file": v1_snap_path})
        assert v1_up["version"] == 2 and v1_up["state"] == "WORKING" and v1_up["seq"] == 4
        assert v1_up["active_tasks"] == {} and v1_up["seen_event_ids"] == []

        # Negative: corrupt JSONL line & invalid transition in replay raise ValueError
        corrupt_log = os.path.join(v2_dir, "corrupt.jsonl")
        atomic_write_private(corrupt_log, b'{"to":"WORKING"}\n{not-json\n', mode=0o600)
        try:
            load_state_events(corrupt_log, strict=True)
            raise AssertionError("expected ValueError on corrupt JSONL line")
        except ValueError:
            pass
        for bad_evts in (
            [{"from": "IDLE", "to": "DONE", "seq": 1, "ts": 1.0}],
            [{"from": "WORKING", "to": "IDLE", "seq": 1, "ts": 1.0}],
            ["not-a-dict"],
            [{}],
        ):
            try:
                replay_state_events(bad_evts)
                raise AssertionError(f"expected ValueError for {bad_evts!r}")
            except ValueError:
                pass

        # Negative: secret in reason is redacted in BOTH state-snapshot.json and state-events.jsonl
        fake_v2_sec = "FSMV2_SECRET_TOKEN_ZZZ_55667788"
        register_secret(fake_v2_sec)
        apply_chat_state_transition(
            v2_cfg,
            "WARN",
            reason=f"boom token={fake_v2_sec}",
            ts=ts_v2 + 20.0,
            message_id=fake_v2_sec,
            event_id=f"ev-{fake_v2_sec}",
        )
        assert fake_v2_sec not in open(v2_cfg["state_snapshot_file"], encoding="utf-8").read()
        assert fake_v2_sec not in open(v2_cfg["state_events_file"], encoding="utf-8").read()

        # Positive + Negative: state-events.jsonl rotation (<=cap untouched, >2000 lines compacted to 1000, 0600)
        rot_ev_small = os.path.join(v2_dir, "ev-small.jsonl")
        with open(rot_ev_small, "w", encoding="utf-8") as ef:
            for i in range(10):
                ef.write(json.dumps({"seq": i + 1, "from": "IDLE", "to": "WORKING"}) + "\n")
        assert rotate_state_events_file(rot_ev_small)["rotated"] is False
        rot_ev_big = os.path.join(v2_dir, "ev-big.jsonl")
        with open(rot_ev_big, "w", encoding="utf-8") as ef:
            for i in range(2050):
                ef.write(json.dumps({"seq": i + 1, "from": "WORKING", "to": "WARN"}) + "\n")
        r_ev = rotate_state_events_file(rot_ev_big)
        assert r_ev["rotated"] is True and r_ev["before_lines"] == 2050 and r_ev["after_lines"] == STATE_EVENTS_KEEP_LINES
        assert (os.stat(rot_ev_big).st_mode & 0o777) == 0o600
        assert json.loads(open(rot_ev_big, encoding="utf-8").read().splitlines()[0])["seq"] == 1051

        # Positive: bounded caps on active_tasks (32) and seen_event_ids (128)
        cap_snap = None
        for i in range(CHAT_STATE_SEEN_EVENT_IDS_MAX + 15):
            st_c = "WORKING" if i % 2 == 0 else "WARN"
            cap_snap, _ = transition_chat_state(cap_snap, st_c, reason=f"c-{i}", ts=1000.0 + i, event_id=f"cap-{i}")
        assert len(cap_snap["seen_event_ids"]) == CHAT_STATE_SEEN_EVENT_IDS_MAX
        assert cap_snap["seen_event_ids"][-1] == f"cap-{CHAT_STATE_SEEN_EVENT_IDS_MAX + 14}"
        many_tasks = {f"tk-{i:02d}": {"state": "WORKING", "reason": "r", "ts": float(i), "message_id": ""} for i in range(CHAT_STATE_ACTIVE_TASKS_MAX + 8)}
        norm_tasks = _normalize_active_tasks(many_tasks)
        assert len(norm_tasks) == CHAT_STATE_ACTIVE_TASKS_MAX
        assert "tk-00" not in norm_tasks and f"tk-{CHAT_STATE_ACTIVE_TASKS_MAX + 7:02d}" in norm_tasks

        # 38. FSM v2 exhaustive model checker & zero-drift Mermaid export
        # Positive: live model passes reachability, deadlock-freedom, determinism, idempotency & 2-task interleavings
        mc_res = verify_chat_state_model()
        assert mc_res["ok"] is True
        assert mc_res["states_checked"] == len(CHAT_STATES)
        assert mc_res["edges_checked"] == sum(len(v) for v in CHAT_STATE_TRANSITIONS.values())
        assert mc_res["interleavings_checked"] > 0

        # Positive: Mermaid export matches live CHAT_STATE_TRANSITIONS edge-for-edge
        mermaid_txt = build_chat_state_mermaid()
        assert mermaid_txt.startswith("stateDiagram-v2\n")
        assert "    [*] --> IDLE" in mermaid_txt
        for st in CHAT_STATES:
            assert st in mermaid_txt
        mermaid_edges = [
            ln.strip() for ln in mermaid_txt.splitlines()
            if " --> " in ln and not ln.strip().startswith("[*]")
        ]
        expected_edges = sorted(
            f"{src} --> {dst}"
            for src in CHAT_STATES
            for dst in CHAT_STATE_TRANSITIONS[src]
        )
        assert sorted(mermaid_edges) == expected_edges

        # Positive: cmd_state --mermaid outputs diagram; mutually exclusive with --json
        out_mmd = io.StringIO()
        with contextlib.redirect_stdout(out_mmd):
            assert cmd_state(["--mermaid"], v2_cfg) == 0
        assert out_mmd.getvalue() == mermaid_txt
        err_mmd = io.StringIO()
        with contextlib.redirect_stderr(err_mmd):
            assert cmd_state(["--json", "--mermaid"], v2_cfg) == 1

        # Negative: tampered transition tables (deadlock sink, deadlock cycle, unreachable state, unknown target)
        tampered_sink = {k: set(v) for k, v in CHAT_STATE_TRANSITIONS.items()}
        tampered_sink["DONE"] = frozenset()
        tampered_cycle = {k: set(v) for k, v in CHAT_STATE_TRANSITIONS.items()}
        tampered_cycle["DONE"] = frozenset({"DONE"})
        tampered_unreachable = {
            k: frozenset(x for x in v if x != "NEED_INPUT")
            for k, v in CHAT_STATE_TRANSITIONS.items()
        }
        tampered_unknown_target = {k: set(v) for k, v in CHAT_STATE_TRANSITIONS.items()}
        tampered_unknown_target["IDLE"] = frozenset({"GHOST"})
        for label, bad_tbl in (
            ("sink", tampered_sink),
            ("cycle", tampered_cycle),
            ("unreachable", tampered_unreachable),
            ("unknown_target", tampered_unknown_target),
        ):
            try:
                verify_chat_state_model(transitions=bad_tbl)
                raise AssertionError(f"model checker failed to reject tampered table: {label}")
            except ValueError:
                pass

        # 39. Reconciler control loop (Observe -> Diff -> Act) drift healing
        rec_dir = os.path.join(v2_dir, "reconcile")
        os.makedirs(rec_dir, exist_ok=True)
        rec_cfg = {
            "data_dir": rec_dir,
            "presence_file": os.path.join(rec_dir, "presence.json"),
            "state_snapshot_file": os.path.join(rec_dir, "state-snapshot.json"),
            "state_events_file": os.path.join(rec_dir, "state-events.jsonl"),
        }
        rec_ts = 2_000_000.0
        apply_chat_state_transition(rec_cfg, "WORKING", reason="build", ts=rec_ts)
        seq_before_rec = read_state_snapshot(rec_cfg)["seq"]
        # Positive: tampered presence.json (stale 'done' with newer ts) healed without bumping snapshot seq
        atomic_write_private(
            rec_cfg["presence_file"],
            json.dumps({
                "state": "done",
                "discord_status": "online",
                "text": PRESENCE_DEFAULT_TEXT,
                "ts": rec_ts + 99.0,
            }).encode("utf-8"),
            mode=0o600,
        )
        r_heal1 = reconcile_chief_state(rec_cfg, now=rec_ts + 100.0)
        assert r_heal1["healed"] is True
        assert r_heal1["desired"] == ("online", "施工中｜背景任務")
        assert r_heal1["actual"] == ("online", PRESENCE_DEFAULT_TEXT)
        assert (os.stat(rec_cfg["presence_file"]).st_mode & 0o777) == 0o600
        healed_p = read_presence_state(rec_cfg)
        assert (healed_p["discord_status"], healed_p["text"]) == ("online", "施工中｜背景任務")
        assert read_state_snapshot(rec_cfg)["seq"] == seq_before_rec

        # Negative: idempotent no-op when presence.json already matches state-snapshot.json
        st_before_noop = os.stat(rec_cfg["presence_file"])
        r_noop = reconcile_chief_state(rec_cfg, now=rec_ts + 101.0)
        st_after_noop = os.stat(rec_cfg["presence_file"])
        assert r_noop == {"healed": False, "desired": ("online", "施工中｜背景任務"), "actual": ("online", "施工中｜背景任務")}
        assert st_before_noop.st_ino == st_after_noop.st_ino and st_before_noop.st_mtime_ns == st_after_noop.st_mtime_ns

        # Positive: corrupt presence.json healed back to WORKING without mutating snapshot
        atomic_write_private(rec_cfg["presence_file"], b"{not-valid-json", mode=0o600)
        r_corrupt = reconcile_chief_state(rec_cfg)
        assert r_corrupt["healed"] is True and r_corrupt["desired"] == ("online", "施工中｜背景任務")
        assert (os.stat(rec_cfg["presence_file"]).st_mode & 0o777) == 0o600
        assert read_state_snapshot(rec_cfg)["seq"] == seq_before_rec

        # Positive: all state mappings (WARN, NEED_INPUT, DONE, IDLE, RECEIVED) and non-mutation via sync_presence_if_changed
        rec_ws = _FakePresenceWS()
        for target_st, expected_pair, expected_pkey in (
            ("WARN", PRESENCE_STATUS_MAP["warn"], "warn"),
            ("NEED_INPUT", ("online", "等待回覆｜需你拍板"), "need_input"),
            ("DONE", PRESENCE_STATUS_MAP["done"], "done"),
            ("IDLE", PRESENCE_STATUS_MAP["done"], "done"),
            ("RECEIVED", PRESENCE_STATUS_MAP["working"], "working"),
        ):
            rec_ts += 10.0
            apply_chat_state_transition(rec_cfg, target_st, reason=f"test-{target_st.lower()}", ts=rec_ts)
            snap_cur = read_state_snapshot(rec_cfg)
            # Force drift
            drift_pair = PRESENCE_STATUS_MAP["warn"] if expected_pair != PRESENCE_STATUS_MAP["warn"] else PRESENCE_STATUS_MAP["done"]
            atomic_write_private(
                rec_cfg["presence_file"],
                json.dumps({"state": "done", "discord_status": drift_pair[0], "text": drift_pair[1], "ts": rec_ts + 5.0}).encode("utf-8"),
                mode=0o600,
            )
            r_st = reconcile_chief_state(rec_cfg)
            assert r_st["healed"] is True and r_st["desired"] == expected_pair
            p_st = read_presence_state(rec_cfg)
            assert p_st["state"] == expected_pkey and (p_st["discord_status"], p_st["text"]) == expected_pair
            assert read_state_snapshot(rec_cfg)["seq"] == snap_cur["seq"]
            sync_presence_if_changed(rec_cfg, rec_ws, None)
            assert read_state_snapshot(rec_cfg)["state"] == target_st
            assert read_state_snapshot(rec_cfg)["seq"] == snap_cur["seq"]
            assert reconcile_chief_state(rec_cfg)["healed"] is False

        # 40. macOS launchd mapping + log-tail fallback (hermetic: never calls launchctl/systemctl)
        assert _launchd_label("chief-discord.service") == "com.pure.chief-discord"
        assert _launchd_label("tmux-fleet-patrol.timer") == "com.pure.tmux-fleet-patrol"
        assert _launchd_label("chief-proactive.service") == "com.pure.chief-proactive"
        ld_home = os.path.join(td, "launchd-home")
        ld_log = _launchd_log_path("chief-discord.service", home=ld_home)
        assert ld_log == os.path.join(ld_home, ".local", "state", "tmux-ai", "launchd", "chief-discord.log")
        assert _launchd_log_tail("chief-discord.service", home=ld_home) == [], "missing log -> empty"
        os.makedirs(os.path.dirname(ld_log))
        with open(ld_log, "w", encoding="utf-8") as f:
            f.write("old line\n" + "".join(f"info {i}\n" for i in range(20)) + "gateway reconnect Authorization: Bot abc123SECRETabc123SECRETabc\n")
        ld_tail = _launchd_log_tail("chief-discord.service", n=12, home=ld_home)
        assert len(ld_tail) == 12 and ld_tail[-1].startswith("gateway reconnect") and "old line" not in ld_tail
        assert "abc123SECRET" not in redact_secrets(ld_tail[-1])

        # 41. Reconciler stale thinking reaction (💭 -> 👌) healing when IDLE/DONE
        st_rec_dir = os.path.join(v2_dir, "stale-thinking")
        os.makedirs(st_rec_dir, exist_ok=True)
        st_rec_cfg = {
            "data_dir": st_rec_dir,
            "channel_id": "1234567890",
            "token": "tok_test_stale",
            "presence_file": os.path.join(st_rec_dir, "presence.json"),
            "state_snapshot_file": os.path.join(st_rec_dir, "state-snapshot.json"),
            "state_events_file": os.path.join(st_rec_dir, "state-events.jsonl"),
            "pending_seen_file": os.path.join(st_rec_dir, "pending-seen.json"),
        }
        st_base_ts = 2_100_000.0
        # Missing pending-seen.json -> no-op
        assert reconcile_stale_thinking_reaction(st_rec_cfg, now=st_base_ts)["healed"] is False

        # Negative: WORKING + stale 💭 -> untouched
        apply_chat_state_transition(st_rec_cfg, "WORKING", reason="busy", ts=st_base_ts - 300.0)
        save_pending_seen(st_rec_cfg, "77001", now=st_base_ts - 240.0, emoji=SEEN_EMOJI_THINKING)
        st_ops_busy = []
        r_busy = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=lambda m, u, t, timeout=5.0: st_ops_busy.append((m, u)) or True,
        )
        assert r_busy["healed"] is False and r_busy["reason"] == "not_idle"
        assert st_ops_busy == [] and os.path.isfile(st_rec_cfg["pending_seen_file"])

        # Negative: IDLE + fresh 💭 (<180s) -> untouched
        apply_chat_state_transition(st_rec_cfg, "DONE", reason="wrap", ts=st_base_ts - 60.0)
        apply_chat_state_transition(st_rec_cfg, "IDLE", reason="settled", ts=st_base_ts - 60.0)
        save_pending_seen(st_rec_cfg, "77001", now=st_base_ts - 60.0, emoji=SEEN_EMOJI_THINKING)
        st_ops_fresh = []
        r_fresh = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=lambda m, u, t, timeout=5.0: st_ops_fresh.append((m, u)) or True,
        )
        assert r_fresh["healed"] is False and r_fresh["reason"] == "fresh"
        assert st_ops_fresh == [] and os.path.isfile(st_rec_cfg["pending_seen_file"])

        # Positive: IDLE + stale 💭 (>180s) -> healed, swaps 💭 -> 👌 and clears pending-seen.json
        save_pending_seen(st_rec_cfg, "77001", now=st_base_ts - 200.0, emoji=SEEN_EMOJI_THINKING)
        st_ops_heal = []
        r_healed = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=lambda m, u, t, timeout=5.0: st_ops_heal.append((m, u)) or True,
        )
        assert r_healed["healed"] is True and r_healed["message_id"] == "77001"
        assert r_healed["state"] == "IDLE" and r_healed["updated"] == 1
        assert len(st_ops_heal) == 2
        assert st_ops_heal[0][0] == "DELETE" and SEEN_EMOJI_THINKING_ENC in st_ops_heal[0][1]
        assert st_ops_heal[1][0] == "PUT" and SEEN_EMOJI_ENC in st_ops_heal[1][1]
        assert not os.path.exists(st_rec_cfg["pending_seen_file"])

        # Negative: non-thinking emoji (🖼️) even when stale -> untouched
        save_pending_seen(st_rec_cfg, "77002", now=st_base_ts - 250.0, emoji=SEEN_EMOJI_IMAGE)
        st_ops_img = []
        r_img = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=lambda m, u, t, timeout=5.0: st_ops_img.append((m, u)) or True,
        )
        assert r_img["healed"] is False and r_img["reason"] == "not_thinking"
        assert st_ops_img == [] and os.path.isfile(st_rec_cfg["pending_seen_file"])

        # Positive: HTTP failure during swap is fail-safe (does not raise)
        save_pending_seen(st_rec_cfg, "77003", now=st_base_ts - 250.0, emoji=SEEN_EMOJI_THINKING)
        def _fail_http(m, u, t, timeout=5.0):
            raise DiscordHTTPError(502, "bad gateway")
        r_http_err = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=_fail_http,
        )
        assert r_http_err["healed"] is True and r_http_err["updated"] == 0
        assert not os.path.exists(st_rec_cfg["pending_seen_file"])

        # Positive: DONE state + stale 💭 also heals
        apply_chat_state_transition(st_rec_cfg, "WORKING", reason="w2", ts=st_base_ts - 220.0)
        apply_chat_state_transition(st_rec_cfg, "DONE", reason="d2", ts=st_base_ts - 210.0)
        save_pending_seen(st_rec_cfg, "77004", now=st_base_ts - 205.0, emoji=SEEN_EMOJI_THINKING)
        st_ops_done = []
        r_done_heal = reconcile_stale_thinking_reaction(
            st_rec_cfg,
            now=st_base_ts,
            request_fn=lambda m, u, t, timeout=5.0: st_ops_done.append((m, u)) or True,
        )
        assert r_done_heal["healed"] is True and r_done_heal["state"] == "DONE"
        assert len(st_ops_done) == 2
        assert st_ops_done[0][0] == "DELETE" and SEEN_EMOJI_THINKING_ENC in st_ops_done[0][1]
        assert st_ops_done[1][0] == "PUT" and SEEN_EMOJI_ENC in st_ops_done[1][1]

        # 41. Regression: --no-settle/--alert preserves WORKING + pending-seen; image-only status working fallback; done --msg; non-dict inbox line
        ns_dir = os.path.join(td, "no-settle-and-status")
        os.makedirs(ns_dir, exist_ok=True)
        ns_inbox = os.path.join(ns_dir, "inbox.jsonl")
        with open(ns_inbox, "w", encoding="utf-8") as nsf:
            nsf.write(json.dumps({"id": "999000111222333777", "content": "img msg"}) + "\n")
            nsf.write("null\n[]\n123\n{broken\n")
        ns_cfg = dict(
            cfg,
            token="tok_test_ns",
            channel_id="1234567890",
            data_dir=ns_dir,
            media_dir=os.path.join(ns_dir, "media"),
            history_file=os.path.join(ns_dir, "history.jsonl"),
            inbox_file=ns_inbox,
            pending_seen_file=os.path.join(ns_dir, "pending-seen.json"),
            presence_file=os.path.join(ns_dir, "presence.json"),
            state_snapshot_file=os.path.join(ns_dir, "state-snapshot.json"),
            state_events_file=os.path.join(ns_dir, "state-events.jsonl"),
            typing_stop_file=os.path.join(ns_dir, "typing-stop.ts"),
            no_settle_guard_file=os.path.join(ns_dir, "no-settle-guard.json"),
        )
        # 41a: _latest_inbox_message_id skips non-dict JSON lines safely
        assert _latest_inbox_message_id(ns_cfg) == "999000111222333777"

        # 41b: image-only pending-seen.json does NOT block status working fallback, and tracks both 🖼️ and ⚙️
        save_pending_seen(ns_cfg, "999000111222333777", emoji=SEEN_EMOJI_IMAGE)
        ns_ops = []
        ns_req = lambda m, u, t, timeout=5.0: ns_ops.append((m, u)) or True
        r_img_work = update_pending_seen_status(ns_cfg, "working", request_fn=ns_req, reason="inspect img")
        assert r_img_work["updated"] == 1, r_img_work
        assert any(m == "PUT" and "999000111222333777" in u and SEEN_EMOJI_WORKING_ENC in u for m, u in ns_ops), ns_ops
        ns_saved = json.loads(open(ns_cfg["pending_seen_file"], encoding="utf-8").read())
        ns_pairs = [(it["id"], it["emoji"]) for it in ns_saved["items"]]
        assert ("999000111222333777", SEEN_EMOJI_IMAGE) in ns_pairs and ("999000111222333777", SEEN_EMOJI_WORKING) in ns_pairs, ns_pairs

        # 41c: cmd_send --no-settle and --alert preserve WORKING state and pending-seen.json
        sent_calls = []
        def _fake_send(u, t, chunk, file_paths=None, extra_payload=None):
            sent_calls.append(chunk)
            return 200, {"id": f"88800{len(sent_calls)}", "content": chunk, "author": {"id": "1", "username": "Chief", "bot": True}, "timestamp": "2026-12-23T00:00:00+00:00"}
        assert cmd_send(["--no-settle", "[watchdog] test alert"], ns_cfg, send_fn=_fake_send) == 0
        assert read_state_snapshot(ns_cfg)["state"] == "WORKING"
        assert os.path.isfile(ns_cfg["pending_seen_file"])
        assert _is_no_settle_active(ns_cfg) is True
        assert cmd_send(["--alert", "[watchdog] second alert"], ns_cfg, send_fn=_fake_send) == 0
        assert read_state_snapshot(ns_cfg)["state"] == "WORKING"
        assert os.path.isfile(ns_cfg["pending_seen_file"])

        # 41d: status done clears both 🖼️ and ⚙️; explicit status done --msg <ID> works even when pending-seen.json is absent
        ns_ops.clear()
        r_img_done = update_pending_seen_status(ns_cfg, "done", request_fn=ns_req)
        assert r_img_done["updated"] == 2 and not os.path.exists(ns_cfg["pending_seen_file"]), r_img_done
        ns_ops.clear()
        assert cmd_status(["done", "--msg", "999000111222333888"], ns_cfg, request_fn=ns_req) == 0
        assert any(m == "PUT" and "999000111222333888" in u and SEEN_EMOJI_ENC in u for m, u in ns_ops), ns_ops
        assert read_state_snapshot(ns_cfg)["state"] == "IDLE"

        # 42. Discord embed extraction in history entries and reply_to context (positive + negative)
        emb_dir = os.path.join(td, "embeds_test")
        os.makedirs(emb_dir, mode=0o700, exist_ok=True)
        emb_cfg = dict(cfg)
        emb_cfg.update({
            "data_dir": emb_dir,
            "media_dir": os.path.join(emb_dir, "media"),
            "history_file": os.path.join(emb_dir, "history.jsonl"),
            "inbox_file": os.path.join(emb_dir, "inbox.jsonl"),
            "pending_seen_file": os.path.join(emb_dir, "pending-seen.json"),
            "state_file": os.path.join(emb_dir, "state.json"),
            "event_log_file": os.path.join(emb_dir, "events.jsonl"),
        })
        # Negative 42a: empty/missing/malformed embeds never crash or emit junk
        for bad_emb in (
            None,
            [],
            {},
            "not a list",
            123,
            [None, "str", 42, [], {}],
            [{"title": 123, "description": ["bad"], "fields": "bad", "footer": "bad"}],
            [{"title": "   ", "description": "\n\t", "fields": [{"name": " ", "value": ""}, None, "bad"], "footer": {"text": "  "}}],
        ):
            assert extract_embeds_summary(bad_emb) == "", f"expected empty for {bad_emb!r}"
            bad_rec, _ = normalize_discord_message(
                {"id": "9100", "channel_id": emb_cfg["channel_id"], "author": {"id": "1", "username": "Bot", "bot": True}, "content": "", "embeds": bad_emb},
                emb_cfg["media_dir"],
                download_media=False,
            )
            assert "embeds_text" not in bad_rec, bad_rec
        bad_rep_ctx = extract_reply_context({
            "referenced_message": {"id": "9100", "author": "bad", "content": "", "embeds": {}},
        })
        assert bad_rep_ctx == {"id": "9100", "author": "unknown", "content": "", "media": []}, bad_rep_ctx

        # Positive 42b: gateway bot embed message (title, description, fields, footer) preserved in history & lookup_history_preview
        usage_msg = {
            "id": "9101",
            "channel_id": emb_cfg["channel_id"],
            "author": {"id": "222", "username": "Chief", "bot": True},
            "content": "",
            "timestamp": "2026-12-25T08:00:00+08:00",
            "embeds": [{
                "title": "AI 額度狀態",
                "description": "即時\n  額度快照",
                "fields": [
                    {"name": "Gemini Pool", "value": "82% remaining"},
                    {"name": "", "value": "orphan-value"},
                ],
                "footer": {"text": "zero-LLM · agy usage --json"},
            }],
        }
        res_emb_bot = process_gateway_message(usage_msg, emb_cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_emb_bot["action"] == "recorded_only_bot", res_emb_bot
        et = res_emb_bot["record"].get("embeds_text", "")
        assert all(tok in et for tok in ("AI 額度狀態", "即時 額度快照", "Gemini Pool: 82% remaining", "orphan-value", "zero-LLM · agy usage --json")), et
        assert len(et) <= 800
        assert "AI 額度狀態" in lookup_history_preview("9101", emb_cfg["history_file"])
        # Merge guard: a later partial record without embeds_text does not wipe stored embeds_text
        merge_history_records([{"id": "9101", "content": "", "author": "Chief"}], emb_cfg["history_file"])
        hist_9101 = [r for r in read_history(emb_cfg["history_file"]) if r.get("id") == "9101"][0]
        assert hist_9101.get("embeds_text") == et, hist_9101

        # Positive 42c: oversized multi-embed message strictly bounded to max_chars with ellipsis
        big_embeds = [{"title": f"T{i}", "description": "x" * 400, "fields": [{"name": "F", "value": "y" * 400}]} for i in range(6)]
        big_summary = extract_embeds_summary(big_embeds, max_chars=800)
        assert len(big_summary) == 800 and big_summary.endswith("…"), (len(big_summary), big_summary[-20:])

        # Positive 42d: human reply to embed-only referenced_message populates reply_to.content without duplicate embeds_text
        res_emb_rep = process_gateway_message({
            "id": "9102",
            "channel_id": emb_cfg["channel_id"],
            "author": {"id": "333", "global_name": "syuan", "username": "syuan", "bot": False},
            "content": "這個額度怎麼算",
            "timestamp": "2026-12-25T08:01:00+08:00",
            "referenced_message": {
                "id": "9101",
                "author": {"id": "222", "username": "Chief", "bot": True},
                "content": "",
                "embeds": usage_msg["embeds"],
            },
        }, emb_cfg, download_media=False, notify_fn=mock_notify, typing_fn=mock_typing)
        assert res_emb_rep["action"] == "enqueued_inbox", res_emb_rep
        r_emb_ctx = res_emb_rep["inbox_record"]["reply_to"]
        assert "AI 額度狀態" in r_emb_ctx["content"] and "Gemini Pool: 82% remaining" in r_emb_ctx["content"], r_emb_ctx
        assert len(r_emb_ctx["content"]) <= 240 and "embeds_text" not in r_emb_ctx, r_emb_ctx

        # Positive 42e: message_reference-only reply (no referenced_message embeds) falls back to history.jsonl embeds_text
        fallback_ctx = extract_reply_context(
            {"message_reference": {"message_id": "9101"}},
            history_file=emb_cfg["history_file"],
        )
        assert fallback_ctx and "AI 額度狀態" in fallback_ctx["content"] and "embeds_text" not in fallback_ctx, fallback_ctx

        # Positive 42f: reply to message with BOTH content and embeds preserves both fields
        both_ctx = extract_reply_context({
            "referenced_message": {
                "id": "9103",
                "author": {"username": "Chief"},
                "content": "摘要如下",
                "embeds": [{"title": "健康檢查", "footer": {"text": "ok"}}],
            },
        })
        assert both_ctx["content"] == "摘要如下" and both_ctx["embeds_text"] == "健康檢查 | ok", both_ctx

        # 43. Hard send-time secret-leak gate (fail-closed on secrets, zero false positives on zh-TW / SHAs)
        gate_dir = os.path.join(td, "send_gate")
        gate_cfg = load_config(
            data_dir=gate_dir,
            meta_file=os.path.join(gate_dir, "m"),
            env_file=os.path.join(gate_dir, "e"),
            webhook_file=os.path.join(gate_dir, "w"),
        )
        gate_token = "cfg" + "tok_" + "9876543210abcdef"
        gate_cfg["token"] = gate_token
        gate_cfg["channel_id"] = "777888999"
        gate_sent = []

        def _gate_send_fn(u, t, chunk, file_paths=None, extra_payload=None):
            gate_sent.append(chunk)
            return 200, {
                "id": f"99900{len(gate_sent)}",
                "content": chunk,
                "author": {"id": "1", "username": "Chief", "bot": True},
                "timestamp": "2026-12-26T00:00:00+00:00",
            }

        # Positive 43a: normal Traditional Chinese replies, commit SHAs, env var name without value, hyphenated words pass
        for clean_msg in (
            "已完成修復並推送 main（commit 45a00d1 / 45a00d179b71fcba15b773d85091c1ffb642f1f5），單元測試 12/12 通過。",
            "檢查 DISCORD_BOT_TOKEN 未設定時會正確回報錯誤，disk-space 與 task-id 欄位皆正常。",
            "進度報告：100% 單元測試已通過，連結 https://github.com/ssyuand/pure",
        ):
            assert detect_send_secret_leaks(clean_msg, cfg=gate_cfg) == [], clean_msg
            before_n = len(gate_sent)
            rc_ok = cmd_send(["--no-settle", clean_msg], gate_cfg, send_fn=_gate_send_fn)
            assert rc_ok == 0 and len(gate_sent) == before_n + 1, (rc_ok, clean_msg)

        # Negative 43b: dynamically assembled secret shapes MUST be blocked (rc=2, zero send calls, zero secret echo)
        secret_cases = [
            ("google_aq_key", "key=" + "AQ." + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"),
            ("api_sk_key", "token " + "sk-" + "proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"),
            ("github_token", "gh " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
            ("discord_bot_token", "DISCORD_" + "BOT_TOKEN=" + "abc123456789xyz"),
            ("discord_bot_token", "M" + "a" * 24 + "." + "b" * 6 + "." + "c" * 28),
            ("discord_webhook_url", "https://discord.com/api/" + "webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUv"),
            ("private_key_block", "leaked key:\n" + "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5 + "\nMIIE..."),
            ("configured_secret", f"oops leaked {gate_token} in reply"),
        ]
        for expect_label, bad_msg in secret_cases:
            hits = detect_send_secret_leaks(bad_msg, cfg=gate_cfg)
            assert expect_label in hits, f"expected {expect_label} in {hits} for {bad_msg!r}"
            before_n = len(gate_sent)
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_blk = cmd_send(["--no-settle", bad_msg], gate_cfg, send_fn=_gate_send_fn)
            stderr_out = err_buf.getvalue()
            assert rc_blk == 2, f"expected rc=2 for {expect_label}, got {rc_blk}"
            assert len(gate_sent) == before_n, f"send_fn was called despite secret leak ({expect_label})"
            assert expect_label in stderr_out, stderr_out
            assert bad_msg not in stderr_out and gate_token not in stderr_out, stderr_out

        # Negative 43d: secrets inside embed payloads (detect_send_secret_leaks & cmd_edit) are blocked (rc=2)
        embed_secret = "sk-" + "proj-" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
        embed_clean = [{"title": "狀態更新", "description": "單元測試全數通過", "fields": [{"name": "commit", "value": "a27500d"}]}]
        assert detect_send_secret_leaks("", cfg=gate_cfg, embeds=embed_clean) == []
        embed_bad_list = [
            {"title": "ok", "fields": [{"name": "env", "value": f"KEY={embed_secret}"}]},
            {"title": f"token {gate_token}", "description": "clean"},
            {"title": "ok", "footer": {"text": "DISCORD_" + "BOT_TOKEN=" + "\"abc123456789xyz\""}},
        ]
        assert "api_sk_key" in detect_send_secret_leaks("", cfg=gate_cfg, embeds=[embed_bad_list[0]])
        assert "configured_secret" in detect_send_secret_leaks("", cfg=gate_cfg, embeds=[embed_bad_list[1]])
        assert "discord_bot_token" in detect_send_secret_leaks("", cfg=gate_cfg, embeds=[embed_bad_list[2]])

        edit_calls = []
        def _gate_patch_fn(u, t, p):
            edit_calls.append(p)
            return 200, {"id": "777001"}

        assert cmd_edit(["777001", "--embed-title", "狀態更新", "--field", "commit|a27500d"], gate_cfg, patch_fn=_gate_patch_fn) == 0
        assert len(edit_calls) == 1
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_emb_blk = cmd_edit(
                ["777001", "--embed-title", "狀態更新", "--field", f"leaked|{embed_secret}"],
                gate_cfg,
                patch_fn=_gate_patch_fn,
            )
        assert rc_emb_blk == 2 and len(edit_calls) == 1, (rc_emb_blk, len(edit_calls))
        assert "api_sk_key" in err_buf.getvalue() and embed_secret not in err_buf.getvalue(), err_buf.getvalue()

        # Negative 43c: --stdin payload starting with raw PEM header is blocked (rc=2, zero send calls)
        raw_pem = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5 + "\nMIIEvAIBADAN\n"
        before_n = len(gate_sent)
        err_buf = io.StringIO()
        orig_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(raw_pem)
            with contextlib.redirect_stderr(err_buf):
                rc_pem = cmd_send(["--no-settle", "--stdin"], gate_cfg, send_fn=_gate_send_fn)
        finally:
            sys.stdin = orig_stdin
        assert rc_pem == 2 and len(gate_sent) == before_n and "private_key_block" in err_buf.getvalue(), (
            rc_pem,
            err_buf.getvalue(),
        )
        assert "MIIEvAIBADAN" not in err_buf.getvalue(), err_buf.getvalue()

    print(json.dumps({
        "ok": True,
        "selftest": "PASS",
        "checks": [
            "chunking_1900",
            "attachment_sanitization_images_audio_docs_and_20mb_cap",
            "wrong_channel_rejected",
            "fail_closed_auth_all_gateway_events",
            "anti_loop_bot_and_webhook_excluded_from_inbox",
            "silent_inbox_jsonl_enqueue_voice_docs_reply_to_zero_tmux_send_keys",
            "zero_llm_bang_commands_excluded_from_inbox_and_cold_catppuccin_embeds",
            "discord_emoji_reactions_intake_and_anti_bot_guard",
            "debug_embed_secret_redaction",
            "history_merge_dedup_both_sides_audio_and_files",
            "secret_redaction",
            "island_preview_sanitization_cjk_images_voice_and_files",
            "voice_waveform_payload_and_empty_text_guard",
            "gemini_tts_pcm_to_opus_and_429_edge_fallback",
            "outbound_reply_to_payload_and_validation",
            "heartbeat_tracker_zombie_2_missed_acks",
            "deep_health_check_pass_stale_ack_and_inbox_lag_fail",
            "live_presence_seen_receipt_auto_clear_and_typing_keepalive_ceiling",
            "native_buttons_modals_interaction_create_and_security_guards",
            "dynamic_modals_registry_ttl_prefill_expired_fallback_and_validation",
            "native_string_select_menus_zero_emojis_and_security_guards",
            "inplace_edit_and_live_progress_cards_cold_catppuccin_guards",
            "zero_llm_instant_usage_quota_command_and_guards",
            "realtime_progress_watcher_tmux_transcript_rate_limit_and_no_clobber_guards",
            "progress_card_sticky_bottom_glide_debounce_and_anti_loop_guards",
            "anti_ghost_typing_initial_delay_and_quiet_wrapup_guard",
            "emoji_react_command_and_cleanup_guards",
            "expressive_reaction_palette_mood_custom_emojis_and_ui_guards",
            "bugfix_regressions_429_locking_sticky_components_utf8_wrapup_redaction",
            "progress_card_model_visibility_auto_detect_state_preserve_and_sanitization",
            "context_matched_seen_reactions_per_emoji_cleanup_and_long_wait_typing_keepalive",
            "discord_https_keepalive_pool_reuse_stale_retry_and_no_4xx_5xx_retry",
            "health_timers_isolated_chief_tabs_and_safe_retention_rotation_caps",
            "chat_state_machine_atomic_snapshot_and_cli",
            "channel_topic_sync_and_rate_limit_guard",
            "anti_stuck_send_settle_and_working_watchdog",
            "fsm_v2_tasks_idempotency_event_log_replay",
            "fsm_v2_model_checker_and_mermaid",
            "reconciler_control_loop_drift_healing",
            "macos_launchd_label_mapping_and_log_tail_fallback",
            "reconciler_stale_thinking_reaction_healing",
            "send_no_settle_and_status_fallback_guards",
            "embed_extraction_history_and_reply_to",
            "send_time_secret_leak_gate",
        ],
    }, ensure_ascii=False))
    return 0


