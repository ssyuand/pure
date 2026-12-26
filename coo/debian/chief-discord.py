#!/usr/bin/env python3
"""Suckless, zero-dependency two-way Discord bridge for #chief <-> Chief inbox.

Pure Python stdlib (RFC 6455 TLS WebSocket + Discord REST API v10).
Writes incoming human #chief messages silently to ~/.local/share/chief-discord/inbox.jsonl
(consumed by tmux-ai-engine.py wait-event) without ever touching syuan's tmux input box.
Never prints or logs bot tokens or webhook URLs.
"""

import base64
import contextlib
import fcntl
import hashlib
import http.client
import inspect
import io
import json
import mimetypes
import os
import random
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

HOME = os.path.expanduser("~")
DEFAULT_WEBHOOK_FILE = os.path.join(HOME, ".config", "hermes", "chief-discord-webhook")
DEFAULT_META_FILE = os.path.join(HOME, ".config", "hermes", "chief-discord.meta")
DEFAULT_ENV_FILE = os.path.join(HOME, ".config", "hermes", "chief-discord.env")
DEFAULT_GEMINI_ENV_FILE = os.path.join(HOME, ".config", "hermes", "gemini-tts.env")
DEFAULT_DATA_DIR = os.path.join(HOME, ".local", "share", "chief-discord")
DEFAULT_HEALTH_FILE = os.path.join(DEFAULT_DATA_DIR, "health.json")
DEFAULT_INBOX_CURSOR = os.path.join(DEFAULT_DATA_DIR, "inbox.cursor")
DEFAULT_TTS_BIN = os.path.join(DEFAULT_DATA_DIR, "tts-venv", "bin", "edge-tts")
DEFAULT_TTS_VOICE = "zh-TW-HsiaoYuNeural"
DEFAULT_TTS_RATE = "-3%"
DEFAULT_TTS_PITCH = "-16Hz"
GEMINI_TTS_MODEL = "gemini-2.5-flash-preview-tts"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_GEMINI_VOICE = "Kore"
DEFAULT_GEMINI_STYLE = (
    "用成熟幹練、略帶不耐煩又自然口語的台灣女主管語氣唸出以下內容，"
    "不要像機器人播報，帶真實呼吸與語氣起伏：\n"
)
DISCORD_FLAG_VOICE_MESSAGE = 1 << 13  # 8192
DEFAULT_TMUX_ENGINE = os.path.join(HOME, ".config", "debian", "tmux-ai-engine.py")
DEFAULT_TMUX_HUB = os.path.join(HOME, ".config", "debian", "tmux-hub")
DEFAULT_LEAD_RADAR = os.path.join(HOME, "hermes", "scripts", "lead-radar.py")
DEFAULT_ENGINE_ERROR_LOG = os.path.join(HOME, ".local", "state", "tmux-ai", "errors.log")
DEFAULT_TARGET = "assistant:1.1"
DEFAULT_SERVICE_NAME = "chief-discord.service"

# Cold Catppuccin Mocha Discord Embed palette (ZERO orange)
EMBED_COLOR_SKY = 0x89DCEB
EMBED_COLOR_BLUE = 0x89B4FA
EMBED_COLOR_TEAL = 0x94E2D5
EMBED_COLOR_MAUVE = 0xCBA6F7
EMBED_COLOR_LAV = 0xB4BEFE
EMBED_COLOR_PINK = 0xF38BA8
FORBIDDEN_ORANGE_COLOR = int("fab" + "387", 16)

DYNAMIC_MODAL_TTL_S = 72 * 3600
PROGRESS_CARD_TTL_S = 7 * 24 * 3600
PROGRESS_STATES = {
    "working": {"color": EMBED_COLOR_BLUE, "icon": "◉", "label": "進行中"},
    "verifying": {"color": EMBED_COLOR_LAV, "icon": "◎", "label": "獨立驗收中"},
    "done": {"color": EMBED_COLOR_TEAL, "icon": "✓", "label": "已完成"},
    "failed": {"color": EMBED_COLOR_PINK, "icon": "✕", "label": "執行失敗"},
}
PROGRESS_SPINNER_FRAMES = ("◐", "◓", "◑", "◒")
PROGRESS_WATCH_POLL_S = 1.5
PROGRESS_WATCH_MIN_PATCH_S = 2.0
PROGRESS_WATCH_HEARTBEAT_S = 5.0
PROGRESS_WATCH_MAX_AGE_S = 7200.0
PROGRESS_STICKY_MIN_MESSAGES = 2
PROGRESS_STICKY_COOLDOWN_S = 6.0
PROGRESS_LIVE_FIELD_NAME = "即時動態"
PROGRESS_MODEL_MAX_CHARS = 64
PROGRESS_MODEL_GENERIC_HINTS = frozenset({"inherit", "auto", "default", "flash", "flash_lite", "pro"})
PROGRESS_MODEL_ALLOWED_RE = re.compile(r"[^A-Za-z0-9._:/@+· ()-]")
PROGRESS_MODEL_EFFORT_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "xhigh": "XHigh"}
PROGRESS_MODEL_SLUG_RE = re.compile(r"^([a-z0-9]+(?:-[a-z0-9]+)*)-(low|medium|high|xhigh)$")
PROGRESS_MODEL_SECRET_HINT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|Bearer\s+\S+|(?:api[_-]?key|token|secret|password)\s*=)",
    re.IGNORECASE,
)
PROGRESS_AI_CLI_CMDS = frozenset({"agy", "agy-safe", "claude", "codex", "gemini", "aider", "opencode"})
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")

HEALTH_ACK_MAX_AGE_S = 90.0
HEALTH_INBOX_MAX_LAG_S = 180.0
MAX_MISSED_HEARTBEAT_ACKS = 2
HISTORY_MAX_LINES = 1000
HISTORY_ROTATE_LINES = 1500
HISTORY_ROTATE_BYTES = 1 * 1024 * 1024
MEDIA_RETENTION_DAYS = 14
INBOX_ROTATE_BYTES = 1 * 1024 * 1024
MAINTENANCE_INTERVAL_S = 3600.0
STUCK_WORKING_TIMEOUT_S = 1800.0
STALE_THINKING_REACTION_TIMEOUT_S = 180.0
BANG_COMMANDS = ("!ping", "!health", "!tabs", "!debug", "!usage")
SEEN_EMOJI_TEXT = "👌"
SEEN_EMOJI_THINKING = "💭"
SEEN_EMOJI_WORKING = "⚙️"
SEEN_EMOJI_WARN = "⚠️"
SEEN_EMOJI_IMAGE = "🖼️"
SEEN_EMOJI_AUDIO = "🎧"
SEEN_EMOJI_ENC = "%F0%9F%91%8C"  # 👌
SEEN_EMOJI_THINKING_ENC = "%F0%9F%92%AD"  # 💭
SEEN_EMOJI_WORKING_ENC = "%E2%9A%99%EF%B8%8F"  # ⚙️
SEEN_EMOJI_WARN_ENC = "%E2%9A%A0%EF%B8%8F"  # ⚠️
SEEN_STATUS_EMOJIS = (SEEN_EMOJI_THINKING, SEEN_EMOJI_WORKING, SEEN_EMOJI_WARN)
SEEN_STATUS_MAP = {
    "working": SEEN_EMOJI_WORKING,
    "warn": SEEN_EMOJI_WARN,
    "done": SEEN_EMOJI_TEXT,
}
PRESENCE_DEFAULT_TEXT = "待命中｜全系統正常"
PRESENCE_TEXT_MAX_LEN = 128
PRESENCE_ALLOWED_DISCORD_STATUSES = ("online", "idle", "dnd", "invisible")
PRESENCE_STATUS_MAP = {
    "working": ("online", "施工中｜背景任務"),
    "warn": ("idle", "需注意｜有異常"),
    "done": ("online", PRESENCE_DEFAULT_TEXT),
}
CHANNEL_TOPIC_MAX_LEN = 1024
CHANNEL_TOPIC_MIN_INTERVAL_S = 300.0
CHANNEL_TOPIC_CST = timezone(timedelta(hours=8))
CHANNEL_TOPIC_NOISE_REASONS = frozenset({
    "settled",
    "status:working",
    "status:done",
    "status:warn",
})
CHANNEL_TOPIC_MAP = {
    "IDLE": "待命中｜全系統正常",
    "DONE": "待命中｜全系統正常",
    "RECEIVED": "已收到｜處理中",
    "WORKING": "施工中｜背景任務",
    "NEED_INPUT": "等待回覆｜需你拍板",
    "WARN": "需注意｜有異常",
}
CHAT_STATE_VERSION = 2
CHAT_STATE_HISTORY_MAX = 32
CHAT_STATE_ACTIVE_TASKS_MAX = 32
CHAT_STATE_SEEN_EVENT_IDS_MAX = 128
CHAT_STATE_TASK_ID_MAX_LEN = 64
CHAT_STATE_EVENT_ID_MAX_LEN = 96
CHAT_STATE_REASON_MAX_LEN = 160
STATE_EVENTS_KEEP_LINES = 1000
STATE_EVENTS_ROTATE_LINES = 2000
STATE_EVENTS_ROTATE_BYTES = 512 * 1024
CHAT_STATES = ("IDLE", "RECEIVED", "WORKING", "NEED_INPUT", "WARN", "DONE")
CHAT_STATE_TRANSITIONS = {
    "IDLE": frozenset({"RECEIVED", "WORKING", "WARN"}),
    "RECEIVED": frozenset({"WORKING", "NEED_INPUT", "WARN", "IDLE"}),
    "WORKING": frozenset({"WORKING", "NEED_INPUT", "WARN", "DONE", "IDLE"}),
    "NEED_INPUT": frozenset({"NEED_INPUT", "WORKING", "WARN", "DONE", "IDLE"}),
    "WARN": frozenset({"WARN", "WORKING", "NEED_INPUT", "DONE", "IDLE"}),
    "DONE": frozenset({"IDLE", "RECEIVED"}),
}
CHAT_STATE_EVENTS = {
    "idle": "IDLE",
    "reset": "IDLE",
    "settle": "IDLE",
    "receive": "RECEIVED",
    "received": "RECEIVED",
    "work": "WORKING",
    "working": "WORKING",
    "start": "WORKING",
    "resume": "WORKING",
    "need_input": "NEED_INPUT",
    "input": "NEED_INPUT",
    "blocked": "NEED_INPUT",
    "warn": "WARN",
    "error": "WARN",
    "done": "DONE",
    "finish": "DONE",
}
PRESENCE_TO_CHAT_STATE = {
    "working": "WORKING",
    "warn": "WARN",
    "done": "IDLE",
}
CHAT_STATE_TO_PRESENCE = {
    "IDLE": ("done", *PRESENCE_STATUS_MAP["done"]),
    "DONE": ("done", *PRESENCE_STATUS_MAP["done"]),
    "RECEIVED": ("working", *PRESENCE_STATUS_MAP["working"]),
    "WORKING": ("working", *PRESENCE_STATUS_MAP["working"]),
    "WARN": ("warn", *PRESENCE_STATUS_MAP["warn"]),
    "NEED_INPUT": ("need_input", "online", CHANNEL_TOPIC_MAP["NEED_INPUT"]),
}
CUSTOM_EMOJI_TOKEN_RE = re.compile(r"^(?:<a?:)?([A-Za-z0-9_]+):(\d+)>?$")
REACTION_MOODS = {
    "ack": ("🫡", "👀", "🤝", "👌", "👍"),
    "ok": ("👌", "👍", "🤝", "🙌", "🫡"),
    "win": ("🏆", "💯", "👑", "🚀", "🥳"),
    "fire": ("🔥", "⚡", "💥", "🚀", "💣"),
    "smirk": ("😈", "😏", "😼", "🤭", "😎"),
    "laugh": ("😂", "🤣", "💀", "😆", "😹"),
    "love": ("🫶", "💖", "🥰", "😍", "❤️"),
    "cool": ("😎", "🥶", "🧊", "🥂", "⚡"),
    "think": ("🤔", "🧠", "🧐", "💭", "🤨"),
    "facepalm": ("🤦", "🤷", "🙄", "😮‍💨", "🫠"),
    "shock": ("🤯", "😱", "😳", "👀", "🫨"),
    "angry": ("🤬", "😡", "💢", "😤", "🔪"),
}
_LAST_MOOD_PICKS = {}


def _guild_emojis_path(cfg):
    return cfg.get("guild_emojis_file") or os.path.join(cfg.get("data_dir") or DEFAULT_DATA_DIR, "guild-emojis.json")


def _reaction_state_path(cfg):
    return cfg.get("reaction_state_file") or os.path.join(cfg.get("data_dir") or DEFAULT_DATA_DIR, "reaction-state.json")


def load_guild_emojis(cfg):
    """Load cached guild custom emojis from guild-emojis.json."""
    path = _guild_emojis_path(cfg)
    if not path or not os.path.isfile(path):
        return []
    try:
        raw = json.loads(open(path, "r", encoding="utf-8").read())
    except Exception:
        return []
    if isinstance(raw, dict):
        items = raw.get("emojis", [])
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    return [item for item in items if isinstance(item, dict) and item.get("id") and item.get("name")]


def save_guild_emojis(cfg, guild_id, items):
    """Atomically write cached guild custom emojis to guild-emojis.json (0600)."""
    ensure_data_dirs(cfg)
    path = _guild_emojis_path(cfg)
    payload = {
        "guild_id": str(guild_id or ""),
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "count": len(items),
        "emojis": items,
    }
    atomic_write_private(path, (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return path


def load_reaction_state(cfg):
    path = _reaction_state_path(cfg)
    if not path or not os.path.isfile(path):
        return {}
    try:
        data = json.loads(open(path, "r", encoding="utf-8").read())
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_reaction_state(cfg, state):
    path = _reaction_state_path(cfg)
    if not path:
        return
    try:
        ensure_data_dirs(cfg)
        atomic_write_private(path, (json.dumps(state, ensure_ascii=False) + "\n").encode("utf-8"), mode=0o600)
    except OSError:
        pass


def _lookup_guild_emoji(name, guild_emojis):
    if not guild_emojis:
        return None
    if isinstance(guild_emojis, dict):
        for k, v in guild_emojis.items():
            if k == name or k.lower() == name.lower():
                if isinstance(v, dict) and v.get("id"):
                    return f"{v.get('name', k)}:{v['id']}"
                if isinstance(v, str) and ":" in v:
                    return v
        return None
    exact = None
    ci = None
    for item in guild_emojis:
        if not isinstance(item, dict):
            continue
        ename = str(item.get("name") or "").strip()
        eid = str(item.get("id") or "").strip()
        if not ename or not eid:
            continue
        if ename == name:
            exact = f"{ename}:{eid}"
            break
        if ci is None and ename.lower() == name.lower():
            ci = f"{ename}:{eid}"
    return exact or ci


def resolve_reaction_token(tok, guild_emojis=None, *, last_by_mood=None):
    """Resolve a Unicode emoji, mood:<name>, custom:<name>, or name:id into a Discord reaction token."""
    s = str(tok or "").strip()
    if not s:
        raise ValueError("empty reaction emoji")
    if any(ch.isspace() for ch in s):
        raise ValueError(f"invalid reaction emoji '{s}' (whitespace not allowed)")

    lower = s.lower()
    if lower.startswith("mood:"):
        mood = s.split(":", 1)[1].strip().lower()
        candidates = REACTION_MOODS.get(mood)
        if not candidates:
            allowed = ", ".join(REACTION_MOODS.keys())
            raise ValueError(f"unknown reaction mood '{mood}' (allowed: {allowed})")
        state = _LAST_MOOD_PICKS if last_by_mood is None else last_by_mood
        prev = state.get(mood)
        pool = [e for e in candidates if e != prev] if len(candidates) > 1 else list(candidates)
        chosen = random.choice(pool)
        state[mood] = chosen
        return chosen

    if lower.startswith("custom:"):
        cname = s.split(":", 1)[1].strip()
        if not cname:
            raise ValueError("custom: emoji name required")
        resolved_custom = _lookup_guild_emoji(cname, guild_emojis)
        if not resolved_custom:
            raise ValueError(f"unknown custom guild emoji '{cname}' (run 'emojis sync' first)")
        return resolved_custom

    m = CUSTOM_EMOJI_TOKEN_RE.fullmatch(s)
    if m:
        return f"{m.group(1)}:{m.group(2)}"

    if all(ord(ch) < 128 for ch in s):
        raise ValueError(
            f"invalid reaction token '{s}' (expected Unicode emoji, mood:<name>, custom:<name>, or name:id)"
        )
    return s


def encode_reaction_for_url(resolved_emoji):
    """URL-encode Unicode emoji while preserving the colon in custom name:id reactions."""
    m = re.fullmatch(r"([A-Za-z0-9_]+):(\d+)", str(resolved_emoji or "").strip())
    if m:
        return f"{urllib.parse.quote(m.group(1), safe='')}:{m.group(2)}"
    return urllib.parse.quote(str(resolved_emoji), safe="")


TYPING_KEEPALIVE_INITIAL_DELAY_S = 0.2
TYPING_KEEPALIVE_INTERVAL_S = 7.0
TYPING_KEEPALIVE_MAX_S = 25.0
QUIET_WRAPUP_MESSAGES = frozenset({
    "好", "好的", "可以", "對", "很棒", "很好", "ok", "OK", "收到", "了解",
    "就這樣吧", "就這樣", "沒事", "沒事了", "算了", "停", "停下來", "效果我很滿意",
})
_QUIET_WRAPUP_LOWER = frozenset(s.lower() for s in QUIET_WRAPUP_MESSAGES)
_BENIGN_WRAPUP_TRAILING = " \t\r\n.。!！~～,，…、"


def is_quiet_wrapup_message(text):
    """Return True if message text is a short wrap-up/stop ack (allowing benign trailing punctuation, never '?')."""
    cleaned = str(text or "").strip().rstrip(_BENIGN_WRAPUP_TRAILING).strip()
    return bool(cleaned) and cleaned.lower() in _QUIET_WRAPUP_LOWER

DISCORD_API = "https://discord.com/api/v10"
DISCORD_USER_AGENT = "DiscordBot (https://github.com/ssyuand/pure, 1.0)"
# GUILDS (1<<0) | GUILD_MESSAGES (1<<9) | GUILD_MESSAGE_REACTIONS (1<<10) | MESSAGE_CONTENT (1<<15) = 34305
GATEWAY_INTENTS = (1 << 0) | (1 << 9) | (1 << 10) | (1 << 15)
MAX_CHUNK_CHARS = 1900
MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024  # 20 MiB

ALLOWED_IMG_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tiff", ".tif", ".heic", ".avif",
}
CONTENT_TYPE_EXT = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/bmp": ".bmp",
    "image/tiff": ".tiff",
    "image/heic": ".heic",
    "image/avif": ".avif",
}
ALLOWED_AUDIO_EXTS = {
    ".ogg", ".opus", ".mp3", ".m4a", ".wav", ".webm", ".aac", ".flac",
}
AUDIO_CONTENT_TYPE_EXT = {
    "audio/ogg": ".ogg",
    "audio/opus": ".opus",
    "audio/mpeg": ".mp3",
    "audio/mp3": ".mp3",
    "audio/mp4": ".m4a",
    "audio/m4a": ".m4a",
    "audio/x-m4a": ".m4a",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/webm": ".webm",
    "audio/aac": ".aac",
    "audio/flac": ".flac",
}
ALLOWED_DOC_EXTS = {
    ".txt", ".md", ".csv", ".json", ".pdf", ".log", ".yaml", ".yml",
    ".toml", ".py", ".sh", ".html", ".xml",
}
DOC_CONTENT_TYPE_EXT = {
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/x-markdown": ".md",
    "text/csv": ".csv",
    "application/json": ".json",
    "application/pdf": ".pdf",
    "text/yaml": ".yaml",
    "application/x-yaml": ".yaml",
    "application/yaml": ".yaml",
    "application/toml": ".toml",
    "text/x-python": ".py",
    "text/x-script.python": ".py",
    "text/x-shellscript": ".sh",
    "application/x-sh": ".sh",
    "text/html": ".html",
    "text/xml": ".xml",
    "application/xml": ".xml",
}
BLOCKED_EXTS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".msi", ".scr", ".com",
    ".vbs", ".jar", ".bin", ".so", ".dmg", ".pkg", ".apk", ".deb", ".rpm",
}

_SENSITIVE_VALUES = []


def register_secret(val):
    s = (val or "").strip()
    if s and len(s) >= 8 and s not in _SENSITIVE_VALUES:
        _SENSITIVE_VALUES.append(s)


def redact_secrets(text):
    out = str(text or "")
    for sec in _SENSITIVE_VALUES:
        if sec in out:
            out = out.replace(sec, "[REDACTED]")
    out = re.sub(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\S+", "[REDACTED_WEBHOOK]", out)
    out = re.sub(r"/interactions/\d+/[^/\s]+/callback", "/interactions/[ID]/[REDACTED]/callback", out)
    out = re.sub(r"Bot\s+[A-Za-z0-9._-]{20,}", "Bot [REDACTED]", out)
    out = re.sub(r"AIza[0-9A-Za-z_-]{20,}", "[REDACTED_GEMINI_KEY]", out)
    out = re.sub(r"([?&]key=)[^&\s]+", r"\1[REDACTED]", out)
    return out


SEND_SECRET_PATTERNS = (
    ("google_aq_key", re.compile(r"(?<![A-Za-z0-9_-])AQ\.[0-9A-Za-z_-]{20,}")),
    ("api_sk_key", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("discord_webhook_url", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[^\s]+")),
    (
        "discord_bot_token",
        re.compile(
            r"(?<![A-Za-z0-9_])DISCORD_BOT_TOKEN\s*[:=]\s*['\"]?[A-Za-z0-9._-]{8,}"
            r"|(?<![A-Za-z0-9_])Bot\s+[A-Za-z0-9._-]{24,}"
            r"|(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
        ),
    ),
    ("private_key_block", re.compile("-" * 5 + r"BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE KEY" + "-" * 5)),
)


def detect_send_secret_leaks(text, cfg=None):
    """Fail-closed detector for secret leaks in outbound Discord send payloads.

    Returns a sorted list of matched category labels (never secret values).
    """
    raw = str(text or "")
    if not raw:
        return []
    hits = []
    seen = set()
    for label, pattern in SEND_SECRET_PATTERNS:
        if pattern.search(raw) and label not in seen:
            hits.append(label)
            seen.add(label)
    live_secrets = list(_SENSITIVE_VALUES)
    if isinstance(cfg, dict):
        for k in ("token", "gemini_api_key", "webhook_url"):
            v = str(cfg.get(k) or "").strip()
            if len(v) >= 8:
                live_secrets.append(v)
    for sec in live_secrets:
        if sec and sec in raw:
            if "configured_secret" not in seen:
                hits.append("configured_secret")
                seen.add("configured_secret")
            break
    return hits


def log_info(msg):
    ts = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    sys.stderr.write(f"[{ts}] [chief-discord] {redact_secrets(msg)}\n")
    sys.stderr.flush()


def parse_kv_file(path):
    data = {}
    if not path or not os.path.isfile(path):
        return data
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                ln = raw.strip()
                if not ln or ln.startswith("#") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
                    v = v[1:-1]
                if k:
                    data[k] = v
    except OSError:
        pass
    return data


_REGISTRY_THREAD_LOCKS = {}
_REGISTRY_THREAD_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _locked_registry(path):
    """Serialize read-modify-write registry access across threads and processes via .lock + fcntl.flock."""
    abs_path = os.path.abspath(str(path))
    with _REGISTRY_THREAD_LOCKS_GUARD:
        tlock = _REGISTRY_THREAD_LOCKS.get(abs_path)
        if tlock is None:
            tlock = threading.RLock()
            _REGISTRY_THREAD_LOCKS[abs_path] = tlock
    lock_path = f"{abs_path}.lock"
    parent = os.path.dirname(lock_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    with tlock:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def atomic_write_private(path, content_bytes, mode=0o600):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=f".{os.path.basename(path)}.", suffix=".tmp")
    fd_adopted = False
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd_adopted = True
            fh.write(content_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    except Exception:
        if not fd_adopted:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_config(data_dir=None, meta_file=None, env_file=None, webhook_file=None, gemini_env_file=None):
    m_path = meta_file or os.environ.get("CHIEF_DISCORD_META", DEFAULT_META_FILE)
    e_path = env_file or os.environ.get("CHIEF_DISCORD_ENV", DEFAULT_ENV_FILE)
    g_path = gemini_env_file or os.environ.get("CHIEF_DISCORD_GEMINI_ENV", DEFAULT_GEMINI_ENV_FILE)
    w_path = webhook_file or os.environ.get("CHIEF_DISCORD_WEBHOOK_FILE", DEFAULT_WEBHOOK_FILE)
    d_dir = data_dir or os.environ.get("CHIEF_DISCORD_DATA_DIR", DEFAULT_DATA_DIR)

    merged = {}
    merged.update(parse_kv_file(m_path))
    merged.update(parse_kv_file(e_path))
    merged.update(parse_kv_file(g_path))
    for k in (
        "DISCORD_BOT_TOKEN",
        "DISCORD_CHANNEL_ID",
        "DISCORD_GUILD_ID",
        "DISCORD_OWNER_USER_ID",
        "DISCORD_ALLOWED_USER_IDS",
        "CHIEF_DISCORD_TARGET",
        "GEMINI_API_KEY",
        "GEMINI_TTS_VOICE",
        "GEMINI_TTS_STYLE",
    ):
        if os.environ.get(k):
            merged[k] = os.environ[k].strip()

    token = merged.get("DISCORD_BOT_TOKEN", "").strip()
    if token:
        register_secret(token)

    gemini_key = merged.get("GEMINI_API_KEY", "").strip()
    if gemini_key:
        register_secret(gemini_key)

    webhook_url = ""
    if os.path.isfile(w_path):
        try:
            webhook_url = open(w_path, "r", encoding="utf-8").read().strip()
            if webhook_url:
                register_secret(webhook_url)
        except OSError:
            webhook_url = ""

    allowed_raw = merged.get("DISCORD_ALLOWED_USER_IDS", "").strip()
    allowed_ids = {x.strip() for x in re.split(r"[,\s]+", allowed_raw) if x.strip()}

    inbox_file = os.environ.get("CHIEF_DISCORD_INBOX", os.path.join(d_dir, "inbox.jsonl")).strip() or os.path.join(d_dir, "inbox.jsonl")
    inbox_cursor = os.environ.get("CHIEF_DISCORD_INBOX_CURSOR", os.path.join(d_dir, "inbox.cursor")).strip() or os.path.join(d_dir, "inbox.cursor")
    health_file = os.environ.get("CHIEF_DISCORD_HEALTH_FILE", os.path.join(d_dir, "health.json")).strip() or os.path.join(d_dir, "health.json")
    return {
        "token": token,
        "gemini_api_key": gemini_key,
        "gemini_voice": merged.get("GEMINI_TTS_VOICE", DEFAULT_GEMINI_VOICE).strip() or DEFAULT_GEMINI_VOICE,
        "gemini_style": merged.get("GEMINI_TTS_STYLE", DEFAULT_GEMINI_STYLE) or DEFAULT_GEMINI_STYLE,
        "gemini_env_file": g_path,
        "channel_id": merged.get("DISCORD_CHANNEL_ID", "").strip(),
        "guild_id": merged.get("DISCORD_GUILD_ID", "").strip(),
        "owner_user_id": merged.get("DISCORD_OWNER_USER_ID", "").strip(),
        "allowed_user_ids": allowed_ids,
        "webhook_url": webhook_url,
        "webhook_file": w_path,
        "meta_file": m_path,
        "env_file": e_path,
        "data_dir": d_dir,
        "media_dir": os.path.join(d_dir, "media"),
        "history_file": os.path.join(d_dir, "history.jsonl"),
        "inbox_file": inbox_file,
        "inbox_cursor": inbox_cursor,
        "health_file": health_file,
        "pending_seen_file": os.path.join(d_dir, "pending-seen.json"),
        "presence_file": os.path.join(d_dir, "presence.json"),
        "state_snapshot_file": os.path.join(d_dir, "state-snapshot.json"),
        "state_events_file": os.path.join(d_dir, "state-events.jsonl"),
        "topic_state_file": os.path.join(d_dir, "topic-state.json"),
        "typing_stop_file": os.path.join(d_dir, "typing-stop.ts"),
        "dynamic_modals_file": os.path.join(d_dir, "dynamic-modals.json"),
        "progress_cards_file": os.path.join(d_dir, "progress-cards.json"),
        "guild_emojis_file": os.path.join(d_dir, "guild-emojis.json"),
        "reaction_state_file": os.path.join(d_dir, "reaction-state.json"),
        "target": merged.get("CHIEF_DISCORD_TARGET", DEFAULT_TARGET).strip() or DEFAULT_TARGET,
    }


def ensure_data_dirs(cfg):
    os.makedirs(cfg["data_dir"], mode=0o700, exist_ok=True)
    os.makedirs(cfg["media_dir"], mode=0o700, exist_ok=True)
    try:
        os.chmod(cfg["data_dir"], 0o700)
        os.chmod(cfg["media_dir"], 0o700)
    except OSError:
        pass


# -----------------------------------------------------------------------------
# Chunking & Attachment Safety
# -----------------------------------------------------------------------------
def split_message_chunks(text, limit=MAX_CHUNK_CHARS):
    text = (text or "").replace("\r\n", "\n").strip()
    if not text:
        return []
    if len(text) <= limit:
        return [text]

    chunks = []
    rest = text
    while rest:
        if len(rest) <= limit:
            chunks.append(rest)
            break
        window = rest[:limit]
        cut = window.rfind("\n\n")
        if cut < limit // 3:
            cut = window.rfind("\n")
        if cut < limit // 3:
            cut = window.rfind(" ")
        if cut <= 0:
            cut = limit
        chunk = rest[:cut].rstrip()
        if not chunk:
            chunk = rest[:limit]
            cut = limit
        chunks.append(chunk)
        rest = rest[cut:].lstrip("\n")
    return chunks


def validate_and_build_media_path(att, msg_id, idx, media_dir):
    """Validate an image, audio, or document/code attachment dict strictly.

    Returns (ok: bool, dest_path_or_reason: str, media_kind: 'image'|'audio'|'file'|None).
    Rejects path traversal, executables/unsupported types, and oversized (>20MB) attachments.
    """
    if not isinstance(att, dict):
        return False, "invalid attachment object", None

    raw_name = str(att.get("filename") or "")
    if not raw_name:
        return False, "empty filename", None
    if "\x00" in raw_name or "/" in raw_name or "\\" in raw_name or ".." in raw_name:
        return False, f"unsafe filename rejected: {raw_name!r}", None

    size = att.get("size")
    if size is not None:
        try:
            size_i = int(size)
        except (TypeError, ValueError):
            return False, "invalid size", None
        if size_i < 0 or size_i > MAX_ATTACHMENT_BYTES:
            return False, f"attachment exceeds 20MB cap ({size_i} bytes)", None

    ctype = str(att.get("content_type") or "").split(";", 1)[0].strip().lower()
    stem, ext = os.path.splitext(raw_name)
    ext_l = ext.lower()
    if ext_l in BLOCKED_EXTS:
        return False, f"blocked executable/binary extension rejected ({ext_l})", None

    is_img = ctype.startswith("image/") or ext_l in ALLOWED_IMG_EXTS
    is_audio = (not is_img) and (
        ctype.startswith("audio/")
        or (ext_l in ALLOWED_AUDIO_EXTS and (not ctype or ctype.startswith("audio/") or ctype == "application/ogg"))
    )
    is_doc = (not is_img) and (not is_audio) and (
        ext_l in ALLOWED_DOC_EXTS
        or (not ext_l and ctype in DOC_CONTENT_TYPE_EXT)
    )
    if not is_img and not is_audio and not is_doc:
        return False, f"unsupported attachment ignored ({ctype or ext_l or 'unknown'})", None

    if is_img:
        media_kind = "image"
        if ext_l not in ALLOWED_IMG_EXTS:
            ext_l = CONTENT_TYPE_EXT.get(ctype, ".png")
        default_stem = "image"
    elif is_audio:
        media_kind = "audio"
        if ext_l not in ALLOWED_AUDIO_EXTS:
            ext_l = AUDIO_CONTENT_TYPE_EXT.get(ctype, ".ogg")
        default_stem = "voice"
    else:
        media_kind = "file"
        if ext_l not in ALLOWED_DOC_EXTS:
            ext_l = DOC_CONTENT_TYPE_EXT.get(ctype, ".txt")
        default_stem = "file"

    safe_msg = re.sub(r"[^0-9A-Za-z_-]", "", str(msg_id or "msg"))[:32] or "msg"
    safe_stem = re.sub(r"[^0-9A-Za-z._-]", "_", stem).strip("._-")[:48] or default_stem
    fname = f"{safe_msg}_{int(idx)}_{safe_stem}{ext_l}"

    media_real = os.path.realpath(media_dir)
    dest = os.path.realpath(os.path.join(media_real, fname))
    if not dest.startswith(media_real + os.sep):
        return False, "destination escaped media_dir", None
    return True, dest, media_kind


def download_media_attachment(att, msg_id, idx, media_dir, timeout=20):
    ok, dest_or_reason, media_kind = validate_and_build_media_path(att, msg_id, idx, media_dir)
    if not ok:
        return None, dest_or_reason, None

    dest = dest_or_reason
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return dest, "cached", media_kind

    url = str(att.get("url") or att.get("proxy_url") or "").strip()
    if not url or not url.startswith(("https://", "http://")):
        return None, "missing attachment URL", None

    os.makedirs(media_dir, mode=0o700, exist_ok=True)
    tmp = f"{dest}.{os.getpid()}.part"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": DISCORD_USER_AGENT})
        total = 0
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and cl.isdigit() and int(cl) > MAX_ATTACHMENT_BYTES:
                return None, f"Content-Length exceeds 20MB cap ({cl})", None
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(fd, 0o600)
                while True:
                    buf = resp.read(65536)
                    if not buf:
                        break
                    total += len(buf)
                    if total > MAX_ATTACHMENT_BYTES:
                        raise ValueError("stream exceeded 20MB cap")
                    os.write(fd, buf)
            finally:
                os.close(fd)
        if total == 0:
            os.unlink(tmp)
            return None, "empty download", None
        os.replace(tmp, dest)
        return dest, "downloaded", media_kind
    except Exception as exc:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        return None, f"download failed: {redact_secrets(exc)}", None


# -----------------------------------------------------------------------------
# History Store (JSONL deduplicated by message ID)
# -----------------------------------------------------------------------------
def _sort_key_record(rec):
    mid = str(rec.get("id") or "")
    if mid.isdigit():
        return (0, int(mid), str(rec.get("ts") or ""))
    return (1, 0, str(rec.get("ts") or ""))


def read_history(history_file):
    records = []
    if not history_file or not os.path.isfile(history_file):
        return records
    try:
        with open(history_file, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        records.append(obj)
                except json.JSONDecodeError:
                    continue
    except OSError:
        pass
    return records


def merge_history_records(new_records, history_file):
    with _locked_registry(history_file):
        existing = read_history(history_file)
        by_id = {}
        order_fallback = []

        def _absorb(rec):
            rid = str(rec.get("id") or "").strip()
            if not rid:
                order_fallback.append(rec)
                return
            if rid in by_id:
                prev = by_id[rid]
                merged = dict(prev)
                merged.update({k: v for k, v in rec.items() if v not in (None, "", [])})
                for mkey in ("images", "audio", "files"):
                    vals = []
                    for p in list(prev.get(mkey) or []) + list(rec.get(mkey) or []):
                        if p and p not in vals:
                            vals.append(p)
                    merged[mkey] = vals
                by_id[rid] = merged
            else:
                item = dict(rec)
                item.setdefault("images", [])
                item.setdefault("audio", [])
                item.setdefault("files", [])
                by_id[rid] = item

        for r in existing:
            _absorb(r)
        for r in new_records:
            _absorb(r)

        all_recs = sorted(by_id.values(), key=_sort_key_record) + order_fallback
        payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in all_recs).encode("utf-8")
        if len(all_recs) > HISTORY_ROTATE_LINES or len(payload) > HISTORY_ROTATE_BYTES:
            all_recs = all_recs[-HISTORY_MAX_LINES:]
            payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in all_recs).encode("utf-8")
        atomic_write_private(history_file, payload, mode=0o600)
        return len(all_recs)


def rotate_history_file(
    history_file,
    max_lines=HISTORY_MAX_LINES,
    trigger_lines=HISTORY_ROTATE_LINES,
    trigger_bytes=HISTORY_ROTATE_BYTES,
):
    """Trim history.jsonl to the latest max_lines when it exceeds trigger_lines or trigger_bytes."""
    result = {"rotated": False, "before_lines": 0, "after_lines": 0, "before_bytes": 0, "after_bytes": 0}
    if not history_file or not os.path.isfile(history_file):
        return result
    with _locked_registry(history_file):
        try:
            before_bytes = int(os.stat(history_file).st_size)
            with open(history_file, "r", encoding="utf-8", errors="replace") as f:
                raw_lines = [ln for ln in f.read().splitlines() if ln.strip()]
        except OSError:
            return result
        before_lines = len(raw_lines)
        result["before_lines"] = before_lines
        result["before_bytes"] = before_bytes
        result["after_lines"] = before_lines
        result["after_bytes"] = before_bytes
        if before_lines <= trigger_lines and before_bytes <= trigger_bytes:
            return result
        keep = max(1, int(max_lines))
        kept_lines = raw_lines[-keep:]
        payload = ("\n".join(kept_lines) + "\n").encode("utf-8")
        atomic_write_private(history_file, payload, mode=0o600)
        result["rotated"] = True
        result["after_lines"] = len(kept_lines)
        result["after_bytes"] = len(payload)
        return result


def prune_media_dir(media_dir, max_age_days=MEDIA_RETENTION_DAYS, now_ts=None):
    """Prune regular files older than max_age_days inside media_dir (skips symlinks and subdirs)."""
    result = {"pruned_count": 0, "freed_bytes": 0, "kept_count": 0}
    if not media_dir or not os.path.isdir(media_dir):
        return result
    now = time.time() if now_ts is None else float(now_ts)
    cutoff = now - (float(max_age_days) * 86400.0)
    media_real = os.path.realpath(media_dir)
    try:
        entries = list(os.scandir(media_dir))
    except OSError:
        return result
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            target_real = os.path.realpath(entry.path)
            if os.path.commonpath([media_real, target_real]) != media_real:
                continue
            st = entry.stat(follow_symlinks=False)
            if st.st_mtime < cutoff:
                os.unlink(entry.path)
                result["pruned_count"] += 1
                result["freed_bytes"] += int(st.st_size)
            else:
                result["kept_count"] += 1
        except OSError:
            continue
    return result


def rotate_inbox_file(inbox_file, cursor_file, min_bytes=INBOX_ROTATE_BYTES):
    """Conservatively rotate inbox.jsonl ONLY when unread_count == 0, cursor matches inode+EOF, and size > min_bytes."""
    result = {"rotated": False, "before_bytes": 0, "archive_path": "", "reason": ""}
    if not inbox_file or not os.path.isfile(inbox_file):
        result["reason"] = "missing_inbox"
        return result
    if not cursor_file or not os.path.isfile(cursor_file):
        result["reason"] = "missing_cursor"
        return result
    with _locked_registry(inbox_file):
        try:
            st = os.stat(inbox_file)
        except OSError:
            result["reason"] = "stat_failed"
            return result
        result["before_bytes"] = int(st.st_size)
        if st.st_size <= int(min_bytes):
            result["reason"] = "below_threshold"
            return result
        try:
            cobj = json.loads(open(cursor_file, "r", encoding="utf-8").read())
            if not isinstance(cobj, dict):
                raise ValueError("cursor not dict")
            cur_inode = cobj.get("inode")
            cur_offset = int(cobj.get("offset") or 0)
        except Exception:
            result["reason"] = "invalid_cursor"
            return result
        if cur_inode != st.st_ino:
            result["reason"] = "inode_mismatch"
            return result
        if cur_offset != st.st_size:
            result["reason"] = "cursor_not_at_eof"
            return result
        stats = get_inbox_stats(inbox_file, cursor_file)
        if int(stats.get("unread_count") or 0) != 0:
            result["reason"] = "unread_present"
            return result
        archive_path = f"{inbox_file}.1"
        try:
            os.replace(inbox_file, archive_path)
            os.chmod(archive_path, 0o600)
            fd = os.open(inbox_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        except OSError as exc:
            result["reason"] = f"rotate_failed:{exc}"
            return result
        result["rotated"] = True
        result["archive_path"] = archive_path
        result["reason"] = "rotated"
        return result


def run_retention_maintenance(cfg, now_ts=None):
    """Run safe retention caps across history.jsonl, media/, and inbox.jsonl."""
    return {
        "history": rotate_history_file(cfg.get("history_file")),
        "media": prune_media_dir(cfg.get("media_dir"), now_ts=now_ts),
        "inbox": rotate_inbox_file(cfg.get("inbox_file"), cfg.get("inbox_cursor")),
    }


def extract_embeds_summary(embeds, max_chars=800, max_embeds=5):
    """Compactly extract title, description, fields (name/value), and footer text from Discord embeds."""
    if not isinstance(embeds, list) or not embeds:
        return ""
    limit = max(1, int(max_chars))
    embed_chunks = []
    for emb in embeds[: max(1, int(max_embeds))]:
        if not isinstance(emb, dict):
            continue
        parts = []
        title = emb.get("title")
        if isinstance(title, str):
            t = re.sub(r"\s+", " ", title).strip()
            if t:
                parts.append(t)
        desc = emb.get("description")
        if isinstance(desc, str):
            d = re.sub(r"\s+", " ", desc).strip()
            if d:
                parts.append(d)
        fields = emb.get("fields")
        if isinstance(fields, list):
            for fld in fields[:10]:
                if not isinstance(fld, dict):
                    continue
                fn = re.sub(r"\s+", " ", fld["name"]).strip() if isinstance(fld.get("name"), str) else ""
                fv = re.sub(r"\s+", " ", fld["value"]).strip() if isinstance(fld.get("value"), str) else ""
                if fn and fv:
                    parts.append(f"{fn}: {fv}")
                elif fn or fv:
                    parts.append(fn or fv)
        footer = emb.get("footer")
        if isinstance(footer, dict) and isinstance(footer.get("text"), str):
            ft = re.sub(r"\s+", " ", footer["text"]).strip()
            if ft:
                parts.append(ft)
        if parts:
            embed_chunks.append(" | ".join(parts))
    if not embed_chunks:
        return ""
    summary = " || ".join(embed_chunks)
    if len(summary) > limit:
        summary = summary[: max(1, limit - 1)].rstrip() + "…"
    return summary


def extract_reply_context(msg, history_file=None, history_by_id=None, max_chars=240):
    """Extract reply-to context from Discord referenced_message/message_reference + local history media/embeds."""
    ref = msg.get("referenced_message")
    ref_meta = msg.get("message_reference") or {}
    ref_id = ""
    if isinstance(ref, dict) and ref.get("id"):
        ref_id = str(ref.get("id")).strip()
    elif isinstance(ref_meta, dict) and ref_meta.get("message_id"):
        ref_id = str(ref_meta.get("message_id")).strip()
    if not ref_id:
        return None

    hist_rec = None
    if isinstance(history_by_id, dict):
        hist_rec = history_by_id.get(ref_id)
    elif history_file and os.path.isfile(history_file):
        for r in reversed(read_history(history_file)):
            if str(r.get("id") or "").strip() == ref_id:
                hist_rec = r
                break

    limit = max(1, int(max_chars))
    ref_author = ""
    ref_content = ""
    ref_embeds = ""
    if isinstance(ref, dict):
        ra = ref.get("author")
        if isinstance(ra, dict):
            ref_author = str(ra.get("global_name") or ra.get("username") or "").strip()
        if isinstance(ref.get("content"), str):
            ref_content = ref.get("content").strip()
        ref_embeds = extract_embeds_summary(ref.get("embeds"), max_chars=limit)
    if hist_rec:
        if not ref_author:
            ref_author = str(hist_rec.get("author") or "").strip()
        if not ref_content and isinstance(hist_rec.get("content"), str):
            ref_content = hist_rec.get("content").strip()
        if not ref_embeds and isinstance(hist_rec.get("embeds_text"), str):
            ref_embeds = hist_rec.get("embeds_text").strip()

    ref_content = re.sub(r"\s+", " ", ref_content).strip()
    ref_embeds = re.sub(r"\s+", " ", ref_embeds).strip()
    if len(ref_embeds) > limit:
        ref_embeds = ref_embeds[: max(1, limit - 1)].rstrip() + "…"
    keep_embeds_key = bool(ref_content and ref_embeds)
    if not ref_content and ref_embeds:
        ref_content = ref_embeds
    if len(ref_content) > limit:
        ref_content = ref_content[: max(1, limit - 1)].rstrip() + "…"

    media = []
    if hist_rec:
        for mkey in ("images", "audio", "files"):
            for p in hist_rec.get(mkey) or []:
                if p and p not in media:
                    media.append(p)

    ctx = {
        "id": ref_id,
        "author": ref_author or "unknown",
        "content": ref_content,
        "media": media,
    }
    if keep_embeds_key:
        ctx["embeds_text"] = ref_embeds
    return ctx


def normalize_discord_message(msg, media_dir, source="gateway", download_media=True, history_file=None, history_by_id=None):
    mid = str(msg.get("id") or "").strip()
    author = msg.get("author") or {}
    author_name = (
        author.get("global_name")
        or author.get("username")
        or msg.get("author_name")
        or "unknown"
    )
    author_id = str(author.get("id") or "")
    is_bot = bool(author.get("bot"))
    is_webhook = bool(msg.get("webhook_id"))
    ts = str(msg.get("timestamp") or datetime.now().astimezone().isoformat(timespec="seconds"))
    content = str(msg.get("content") or "")
    ch_id = str(msg.get("channel_id") or "")

    images = []
    audio = []
    files = []
    rejected = []
    for idx, att in enumerate(msg.get("attachments") or []):
        if download_media:
            path, info, media_kind = download_media_attachment(att, mid, idx, media_dir)
            if path:
                if media_kind == "audio":
                    audio.append(path)
                elif media_kind == "file":
                    files.append(path)
                else:
                    images.append(path)
            else:
                rejected.append(info)
        else:
            ok, dest_or_reason, media_kind = validate_and_build_media_path(att, mid, idx, media_dir)
            if ok:
                if media_kind == "audio":
                    audio.append(dest_or_reason)
                elif media_kind == "file":
                    files.append(dest_or_reason)
                else:
                    images.append(dest_or_reason)
            else:
                rejected.append(dest_or_reason)

    record = {
        "id": mid,
        "ts": ts,
        "author": str(author_name),
        "author_id": author_id,
        "is_bot": is_bot,
        "is_webhook": is_webhook,
        "channel_id": ch_id,
        "content": content,
        "images": images,
        "audio": audio,
        "files": files,
        "source": source,
    }
    embeds_text = extract_embeds_summary(msg.get("embeds"))
    if embeds_text:
        record["embeds_text"] = embeds_text
    reply_ctx = extract_reply_context(msg, history_file=history_file, history_by_id=history_by_id)
    if reply_ctx:
        record["reply_to"] = reply_ctx
    return record, rejected


# -----------------------------------------------------------------------------
# Discord REST API Helpers (Pure stdlib, keep-alive HTTPSConnection pool)
# -----------------------------------------------------------------------------
class _PooledHTTPResponse:
    """Minimal context-manager response compatible with urllib.request.urlopen callers."""

    def __init__(self, status, headers, body):
        self.status = int(status)
        self.headers = headers
        self._body = body

    def read(self, amt=None):
        if amt is None:
            return self._body
        return self._body[:amt]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _DiscordHTTPSPool:
    """Thread-safe keep-alive HTTPSConnection pool for Discord REST API (stdlib only).

    Reuses persistent TLS connections per (host, port) in a bounded per-host idle pool.
    Transparently closes and retries once on stale/dropped reused keep-alive sockets
    (RemoteDisconnected, BadStatusLine, CannotSendRequest, BrokenPipeError, ConnectionResetError).
    Never retries HTTP 4xx/5xx responses or fresh-connection failures.
    """

    _STALE_ERRORS = (
        http.client.RemoteDisconnected,
        http.client.BadStatusLine,
        http.client.CannotSendRequest,
        BrokenPipeError,
        ConnectionResetError,
    )

    def __init__(self, max_idle_per_host=4, conn_factory=None, allowed_hosts=None):
        self._max_idle = max(1, int(max_idle_per_host))
        self._conn_factory = conn_factory or (
            lambda host, port, timeout: http.client.HTTPSConnection(host, port, timeout=timeout)
        )
        self._allowed_hosts = frozenset(
            h.lower() for h in (allowed_hosts or ("discord.com", "ptb.discord.com", "canary.discord.com"))
        )
        self._lock = threading.Lock()
        self._idle = {}

    def can_handle(self, url):
        parsed = urllib.parse.urlsplit(str(url or ""))
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").lower()
        return host in self._allowed_hosts

    def _acquire(self, key, timeout):
        with self._lock:
            bucket = self._idle.get(key)
            while bucket:
                conn = bucket.pop()
                conn.timeout = timeout
                sock = getattr(conn, "sock", None)
                if sock is None:
                    self._close_quiet(conn)
                    continue
                if hasattr(sock, "settimeout"):
                    try:
                        sock.settimeout(timeout)
                    except OSError:
                        self._close_quiet(conn)
                        continue
                return conn, True
        return self._conn_factory(key[0], key[1], timeout), False

    def _release(self, key, conn):
        if conn is None or getattr(conn, "sock", None) is None:
            self._close_quiet(conn)
            return
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < self._max_idle:
                bucket.append(conn)
                return
        self._close_quiet(conn)

    @staticmethod
    def _close_quiet(conn):
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self):
        with self._lock:
            conns = [c for bucket in self._idle.values() for c in bucket]
            self._idle.clear()
        for c in conns:
            self._close_quiet(c)

    def request(self, method, url, body=None, headers=None, timeout=15):
        parsed = urllib.parse.urlsplit(str(url))
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError(f"Unsupported URL for _DiscordHTTPSPool: {url}")
        host = parsed.hostname
        port = parsed.port or 443
        key = (host, port)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"

        req_headers = dict(headers or {})
        if not any(k.lower() == "connection" for k in req_headers):
            req_headers["Connection"] = "keep-alive"
        if body is not None and not any(k.lower() == "content-length" for k in req_headers):
            req_headers["Content-Length"] = str(len(body))

        for attempt in range(2):
            conn, reused = self._acquire(key, timeout)
            try:
                conn.request(method.upper(), target, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                reason = resp.reason
                resp_headers = resp.headers
                conn_hdr = ""
                if resp_headers is not None:
                    conn_hdr = str(resp_headers.get("Connection") or resp_headers.get("connection") or "").lower()
                should_close = any(p.strip() == "close" for p in conn_hdr.split(",")) or bool(
                    getattr(resp, "will_close", False)
                )
                if should_close:
                    self._close_quiet(conn)
                else:
                    self._release(key, conn)
                if not (200 <= status < 300):
                    raise urllib.error.HTTPError(url, status, reason, resp_headers, io.BytesIO(raw))
                return _PooledHTTPResponse(status, resp_headers, raw)
            except urllib.error.HTTPError:
                raise
            except self._STALE_ERRORS:
                self._close_quiet(conn)
                if reused and attempt == 0:
                    continue
                raise
            except Exception:
                self._close_quiet(conn)
                raise


_DISCORD_HTTP_POOL = _DiscordHTTPSPool()


def _discord_urlopen(req, timeout=15):
    """Route Discord REST HTTPS requests through keep-alive pool; fall back to urllib otherwise."""
    if _DISCORD_HTTP_POOL.can_handle(req.full_url):
        return _DISCORD_HTTP_POOL.request(
            req.get_method(),
            req.full_url,
            body=req.data,
            headers=dict(req.header_items()),
            timeout=timeout,
        )
    return urllib.request.urlopen(req, timeout=timeout)


def discord_json_request(method, url, token=None, payload=None, timeout=15):
    headers = {"User-Agent": DISCORD_USER_AGENT}
    if token:
        headers["Authorization"] = f"Bot {token}"
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _discord_urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {e.code}: {redact_secrets(body[:240])}") from None
    except Exception as e:
        raise RuntimeError(f"Request failed: {redact_secrets(e)}") from None


def build_multipart_body(payload_dict, file_specs):
    """Build multipart/form-data body.

    file_specs items can be either a file path str or (file_path, override_filename, override_ctype).
    """
    boundary = f"----ChiefDiscord{os.getpid()}{random.randint(100000, 999999)}"
    parts = []

    pj = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="payload_json"\r\n'
        f"Content-Type: application/json\r\n\r\n".encode("utf-8")
        + pj
        + b"\r\n"
    )

    for idx, spec in enumerate(file_specs):
        if isinstance(spec, tuple):
            fpath, fname, ctype = spec
        else:
            fpath = spec
            fname = os.path.basename(fpath)
            ctype = mimetypes.guess_type(fname)[0] or "application/octet-stream"
        with open(fpath, "rb") as f:
            fbytes = f.read()
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="files[{idx}]"; filename="{fname}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
            + fbytes
            + b"\r\n"
        )

    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return boundary, b"".join(parts)


def discord_send_request(url, token, content, file_paths=None, timeout=30, extra_payload=None):
    headers = {"User-Agent": DISCORD_USER_AGENT}
    if token:
        headers["Authorization"] = f"Bot {token}"

    payload = dict(extra_payload) if isinstance(extra_payload, dict) else {}
    if content:
        payload["content"] = content

    if file_paths:
        boundary, body = build_multipart_body(payload, file_paths)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    else:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with _discord_urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {e.code}: {redact_secrets(err_body[:240])}") from None
    except Exception as e:
        raise RuntimeError(f"Send failed: {redact_secrets(e)}") from None


class DiscordHTTPError(RuntimeError):
    """RuntimeError preserving HTTP status code and optional Retry-After seconds."""

    def __init__(self, code, message, retry_after=None):
        super().__init__(message)
        self.code = int(code)
        self.retry_after = retry_after


def _parse_retry_after(headers, body_text=""):
    """Extract Retry-After seconds from HTTP headers or Discord JSON error body."""
    vals = []
    if headers is not None:
        for hdr in ("Retry-After", "retry-after", "X-RateLimit-Reset-After", "x-ratelimit-reset-after"):
            raw = headers.get(hdr)
            if raw is not None:
                try:
                    vals.append(float(str(raw).strip()))
                except (TypeError, ValueError):
                    pass
    if body_text:
        try:
            obj = json.loads(body_text)
            if isinstance(obj, dict) and obj.get("retry_after") is not None:
                vals.append(float(obj["retry_after"]))
        except Exception:
            pass
    positive = [v for v in vals if v > 0]
    return max(positive) if positive else None


def discord_patch_request(url, token, payload, timeout=30):
    """Send an authenticated Discord REST PATCH request with JSON body."""
    headers = {
        "User-Agent": DISCORD_USER_AGENT,
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bot {token}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="PATCH")
    try:
        with _discord_urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        retry_after = _parse_retry_after(getattr(e, "headers", None), err_body) if e.code == 429 else None
        raise DiscordHTTPError(
            e.code,
            f"HTTP {e.code}: {redact_secrets(err_body[:240])}",
            retry_after=retry_after,
        ) from None
    except Exception as e:
        raise RuntimeError(f"Patch failed: {redact_secrets(e)}") from None


# -----------------------------------------------------------------------------
# Native Discord Voice Message Synthesis & Waveform (edge-tts + ffmpeg opus)
# -----------------------------------------------------------------------------
def compute_pcm_waveform_and_duration(pcm_s16le, sample_rate=8000, max_bins=256):
    """Compute real duration_secs and Discord 256-byte peak-amplitude base64 waveform from s16le mono PCM."""
    n_samples = len(pcm_s16le) // 2
    if n_samples <= 0 or sample_rate <= 0:
        return 0.0, base64.b64encode(bytes([0])).decode("ascii")

    duration_secs = round(n_samples / float(sample_rate), 2)
    samples = struct.unpack(f"<{n_samples}h", pcm_s16le[: n_samples * 2])
    bins = min(max_bins, max(1, n_samples))
    peaks = []
    for i in range(bins):
        lo = (i * n_samples) // bins
        hi = ((i + 1) * n_samples) // bins
        if hi <= lo:
            hi = lo + 1
        peak = max(abs(s) for s in samples[lo:hi])
        peaks.append(peak)

    max_peak = max(peaks) if peaks else 0
    scale = max(max_peak, 1)
    # Slight perceptual boost (sqrt curve) so normal speech renders rich visible bars
    wave = bytearray()
    for p in peaks:
        norm = (p / float(scale)) ** 0.7 if max_peak > 0 else 0.0
        wave.append(max(0, min(255, int(round(norm * 255.0)))))
    return duration_secs, base64.b64encode(bytes(wave)).decode("ascii")


def build_voice_message_payload(duration_secs, waveform_b64, filename="voice-message.ogg"):
    """Build Discord native IS_VOICE_MESSAGE (flags=8192) payload_json (content MUST be omitted/empty)."""
    return {
        "flags": DISCORD_FLAG_VOICE_MESSAGE,
        "attachments": [
            {
                "id": 0,
                "filename": filename,
                "duration_secs": round(max(0.01, float(duration_secs)), 2),
                "waveform": str(waveform_b64),
            }
        ],
    }


def build_gemini_tts_request_body(text, voice=DEFAULT_GEMINI_VOICE, style=DEFAULT_GEMINI_STYLE):
    prompt = f"{style}{text}" if style else text
    return {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {
                "voiceConfig": {
                    "prebuiltVoiceConfig": {
                        "voiceName": voice or DEFAULT_GEMINI_VOICE,
                    }
                }
            },
        },
    }


def parse_gemini_tts_response(resp_obj):
    """Extract (pcm_bytes, sample_rate, mime_type) from a Gemini generateContent AUDIO response."""
    if not isinstance(resp_obj, dict):
        raise RuntimeError("invalid Gemini response JSON")
    cands = resp_obj.get("candidates") or []
    for cand in cands:
        parts = ((cand or {}).get("content") or {}).get("parts") or []
        for part in parts:
            inline = (part or {}).get("inlineData") or (part or {}).get("inline_data")
            if not isinstance(inline, dict):
                continue
            b64_data = inline.get("data")
            if not b64_data:
                continue
            mime = str(inline.get("mimeType") or inline.get("mime_type") or "audio/L16;codec=pcm;rate=24000")
            m_rate = re.search(r"rate=(\d+)", mime, re.IGNORECASE)
            sample_rate = int(m_rate.group(1)) if m_rate else 24000
            pcm_bytes = base64.b64decode(b64_data)
            if not pcm_bytes:
                raise RuntimeError("empty audio payload in Gemini response")
            return pcm_bytes, sample_rate, mime
    raise RuntimeError("no inlineData audio part returned by Gemini")


def encode_pcm_to_discord_ogg(pcm_bytes, sample_rate, ogg_path):
    """Encode raw s16le mono PCM to 48kHz mono Opus OGG and compute (duration_secs, waveform_b64)."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg not found in PATH")
    r_enc = subprocess.run(
        [
            ffmpeg, "-y", "-loglevel", "error",
            "-f", "s16le", "-ar", str(int(sample_rate)), "-ac", "1", "-i", "pipe:0",
            "-c:a", "libopus", "-b:a", "32k", "-ar", "48000", "-ac", "1", "-vbr", "on",
            ogg_path,
        ],
        input=pcm_bytes,
        capture_output=True,
        timeout=30,
    )
    if r_enc.returncode != 0 or not os.path.isfile(ogg_path) or os.path.getsize(ogg_path) == 0:
        err_s = (r_enc.stderr or b"").decode("utf-8", errors="replace").strip()[:200]
        raise RuntimeError(f"ffmpeg PCM->Opus encode failed: {err_s}")
    return compute_pcm_waveform_and_duration(pcm_bytes, sample_rate=int(sample_rate), max_bins=256)


def gemini_api_request(method, path, api_key, payload=None, timeout=45):
    register_secret(api_key)
    url = f"{GEMINI_API_BASE}/{path.lstrip('/')}"
    headers = {
        "x-goog-api-key": api_key,
        "User-Agent": DISCORD_USER_AGENT,
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"Gemini HTTP {e.code}: {redact_secrets(err_body[:240])}") from None
    except Exception as e:
        raise RuntimeError(f"Gemini request failed: {redact_secrets(e)}") from None


def synthesize_gemini_voice_ogg(text, ogg_path, api_key, voice=DEFAULT_GEMINI_VOICE, style=DEFAULT_GEMINI_STYLE, request_fn=None):
    """Synthesize expressive emotional speech via gemini-2.5-flash-preview-tts -> Opus OGG."""
    body = build_gemini_tts_request_body(text, voice=voice, style=style)
    fn = request_fn or gemini_api_request
    _, resp_obj = fn("POST", f"models/{GEMINI_TTS_MODEL}:generateContent", api_key, payload=body, timeout=45)
    pcm_bytes, sample_rate, _ = parse_gemini_tts_response(resp_obj)
    return encode_pcm_to_discord_ogg(pcm_bytes, sample_rate, ogg_path)


def synthesize_voice_with_fallback(
    text,
    ogg_path,
    cfg,
    engine="auto",
    edge_voice=DEFAULT_TTS_VOICE,
    edge_rate=DEFAULT_TTS_RATE,
    edge_pitch=DEFAULT_TTS_PITCH,
    gemini_voice=None,
    gemini_style=None,
    gemini_synth_fn=None,
    edge_synth_fn=None,
):
    """Select Gemini Emotional TTS when configured (auto/gemini) and seamlessly fall back to edge-tts on error."""
    eng = (engine or "auto").strip().lower()
    if eng not in ("auto", "gemini", "edge"):
        raise ValueError(f"invalid engine '{engine}' (allowed: auto, gemini, edge)")

    g_key = (cfg.get("gemini_api_key") or "").strip()
    g_voice = (gemini_voice or cfg.get("gemini_voice") or DEFAULT_GEMINI_VOICE).strip()
    g_style = cfg.get("gemini_style", DEFAULT_GEMINI_STYLE) if gemini_style is None else gemini_style

    g_fn = gemini_synth_fn or synthesize_gemini_voice_ogg
    e_fn = edge_synth_fn or synthesize_discord_voice_ogg

    if eng == "gemini" and not g_key:
        raise RuntimeError("GEMINI_API_KEY not configured (run install-gemini-key --stdin)")

    if eng in ("auto", "gemini") and g_key:
        try:
            dur_s, wave_b64 = g_fn(text, ogg_path, g_key, voice=g_voice, style=g_style)
            return {
                "provider": "gemini",
                "voice": g_voice,
                "duration_secs": dur_s,
                "waveform_b64": wave_b64,
                "fallback_used": False,
                "fallback_reason": "",
            }
        except Exception as exc:
            reason = redact_secrets(exc)
            if eng == "gemini":
                raise RuntimeError(reason) from None
            log_info(f"Gemini TTS failed ({reason}); falling back to edge-tts")
            dur_s, wave_b64 = e_fn(text, ogg_path, voice=edge_voice, rate=edge_rate, pitch=edge_pitch)
            return {
                "provider": "edge",
                "voice": edge_voice,
                "duration_secs": dur_s,
                "waveform_b64": wave_b64,
                "fallback_used": True,
                "fallback_reason": reason,
            }

    dur_s, wave_b64 = e_fn(text, ogg_path, voice=edge_voice, rate=edge_rate, pitch=edge_pitch)
    return {
        "provider": "edge",
        "voice": edge_voice,
        "duration_secs": dur_s,
        "waveform_b64": wave_b64,
        "fallback_used": False,
        "fallback_reason": "",
    }


def build_tts_command(exe, text, mp3_path, voice=DEFAULT_TTS_VOICE, rate=DEFAULT_TTS_RATE, pitch=DEFAULT_TTS_PITCH):
    cmd = [exe, "--voice", voice, f"--rate={rate}"]
    if pitch:
        cmd.append(f"--pitch={pitch}")
    cmd.extend(["--text", text, "--write-media", mp3_path])
    return cmd


def synthesize_discord_voice_ogg(text, ogg_path, voice=DEFAULT_TTS_VOICE, rate=DEFAULT_TTS_RATE, pitch=DEFAULT_TTS_PITCH, tts_bin=None):
    """Synthesize text via edge-tts, transcode to 48kHz mono Opus OGG, and return (duration_secs, waveform_b64)."""
    exe = tts_bin or (DEFAULT_TTS_BIN if os.path.isfile(DEFAULT_TTS_BIN) else shutil.which("edge-tts"))
    if not exe or not os.path.isfile(exe):
        raise RuntimeError(f"edge-tts binary not found (expected {DEFAULT_TTS_BIN})")
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg not found in PATH")

    mp3_path = ogg_path + ".src.mp3"
    try:
        r_tts = subprocess.run(
            build_tts_command(exe, text, mp3_path, voice=voice, rate=rate, pitch=pitch),
            capture_output=True, text=True, timeout=45,
        )
        if r_tts.returncode != 0 or not os.path.isfile(mp3_path) or os.path.getsize(mp3_path) == 0:
            raise RuntimeError(f"edge-tts failed (rc={r_tts.returncode}): {(r_tts.stderr or r_tts.stdout).strip()[:200]}")

        r_enc = subprocess.run(
            [
                ffmpeg, "-y", "-loglevel", "error", "-i", mp3_path,
                "-c:a", "libopus", "-b:a", "32k", "-ar", "48000", "-ac", "1", "-vbr", "on",
                ogg_path,
            ],
            capture_output=True, text=True, timeout=30,
        )
        if r_enc.returncode != 0 or not os.path.isfile(ogg_path) or os.path.getsize(ogg_path) == 0:
            raise RuntimeError(f"ffmpeg opus encode failed: {r_enc.stderr.strip()[:200]}")

        r_pcm = subprocess.run(
            [
                ffmpeg, "-loglevel", "error", "-i", ogg_path,
                "-f", "s16le", "-acodec", "pcm_s16le", "-ac", "1", "-ar", "8000", "pipe:1",
            ],
            capture_output=True, timeout=20,
        )
        if r_pcm.returncode != 0 or not r_pcm.stdout:
            raise RuntimeError("ffmpeg PCM decode failed for waveform calculation")

        dur_s, wave_b64 = compute_pcm_waveform_and_duration(r_pcm.stdout, sample_rate=8000, max_bins=256)
        return dur_s, wave_b64
    finally:
        try:
            if os.path.exists(mp3_path):
                os.unlink(mp3_path)
        except OSError:
            pass


# -----------------------------------------------------------------------------
# Dynamic Island #chief Chat Preview Toast
# -----------------------------------------------------------------------------
def format_island_preview(direction, text, image_count=0, audio_count=0, file_count=0, max_chars=36):
    """Format a safe, compact Dynamic Island chat preview (supports CJK, strips tmux style tags)."""
    prefix = "Discord <- " if direction == "in" else "Discord -> "
    s = re.sub(r"\s+", " ", (text or "").replace("\r", " ").replace("\n", " ")).strip()
    # Strip tmux style blocks (#[...]) and neutralize any unclosed #[ or #{
    s = re.sub(r"#\[[^\]]*\]", "", s)
    s = s.replace("#[", "##[").replace("#{", "##{")
    s = re.sub(r"\s+", " ", s).strip()

    img_n = max(0, int(image_count or 0))
    aud_n = max(0, int(audio_count or 0))
    fil_n = max(0, int(file_count or 0))
    if not s:
        tags = []
        if aud_n == 1:
            tags.append("voice")
        elif aud_n > 1:
            tags.append(f"voice x{aud_n}")
        if img_n == 1:
            tags.append("img")
        elif img_n > 1:
            tags.append(f"img x{img_n}")
        if fil_n == 1:
            tags.append("file")
        elif fil_n > 1:
            tags.append(f"file x{fil_n}")
        if not tags:
            return ""
        return f"{prefix}[{' +'.join(tags)}]"

    suffix_parts = []
    if img_n == 1:
        suffix_parts.append("+img")
    elif img_n > 1:
        suffix_parts.append(f"+img x{img_n}")
    if aud_n == 1:
        suffix_parts.append("+voice")
    elif aud_n > 1:
        suffix_parts.append(f"+voice x{aud_n}")
    if fil_n == 1:
        suffix_parts.append("+file")
    elif fil_n > 1:
        suffix_parts.append(f"+file x{fil_n}")
    suffix = (" " + " ".join(suffix_parts)) if suffix_parts else ""

    budget = max(8, int(max_chars) - len(suffix))
    if len(s) > budget:
        s = s[: max(1, budget - 1)].rstrip() + "…"
    return f"{prefix}{s}{suffix}"


def _island_toast(direction, text, image_count=0, audio_count=0, file_count=0, engine_path=DEFAULT_TMUX_ENGINE):
    """Best-effort non-blocking Dynamic Island preview toast (never breaks messaging)."""
    preview = format_island_preview(direction, text, image_count=image_count, audio_count=audio_count, file_count=file_count)
    if not preview or not os.path.isfile(engine_path):
        return False
    try:
        r = subprocess.run(
            [sys.executable, engine_path, "toast", "--tone", "info", preview, "6000"],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        return r.returncode == 0
    except Exception:
        return False


def trigger_typing(cfg, timeout=2.5, background=True):
    """Best-effort Discord Typing Indicator (POST /channels/{id}/typing) for instant human feedback."""
    token = (cfg.get("token") or "").strip()
    ch_id = (cfg.get("channel_id") or "").strip()
    if not token or not ch_id:
        return False
    url = f"{DISCORD_API}/channels/{ch_id}/typing"

    def _fire():
        try:
            req = urllib.request.Request(
                url,
                data=b"",
                headers={
                    "User-Agent": DISCORD_USER_AGENT,
                    "Authorization": f"Bot {token}",
                },
                method="POST",
            )
            with _discord_urlopen(req, timeout=timeout):
                pass
        except Exception:
            pass

    if background:
        t = threading.Thread(target=_fire, name="discord-typing", daemon=True)
        t.start()
        return True
    _fire()
    return True


REACTION_PACING_S = 0.30
REACTION_429_MAX_RETRIES = 2
REACTION_429_MAX_SLEEP_S = 3.0
PENDING_SEEN_MAX_AGE_S = 3600.0
PENDING_SEEN_MAX_ITEMS = 12


def _reaction_http_with_retry(
    method,
    url,
    token,
    *,
    timeout=5.0,
    request_fn=None,
    max_retries=REACTION_429_MAX_RETRIES,
    sleep_fn=None,
):
    """Execute a Discord reaction PUT/DELETE with bounded HTTP 429 retry (honoring retry_after <= 3.0s)."""
    slp = sleep_fn if sleep_fn is not None else time.sleep
    attempts = max(1, int(max_retries) + 1)
    for attempt in range(attempts):
        try:
            if request_fn is not None:
                request_fn(method, url, token, timeout=timeout)
                return True
            headers = {
                "User-Agent": DISCORD_USER_AGENT,
                "Authorization": f"Bot {token}",
            }
            data = None
            if method == "PUT":
                headers["Content-Length"] = "0"
                data = b""
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            with _discord_urlopen(req, timeout=timeout) as resp:
                if not (200 <= getattr(resp, "status", 200) < 300):
                    raise DiscordHTTPError(getattr(resp, "status", 500), f"HTTP {getattr(resp, 'status', 500)}")
                return True
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            ra = _parse_retry_after(getattr(exc, "headers", None), err_body) if exc.code == 429 else None
            if exc.code == 429 and (attempt + 1) < attempts:
                delay = min(REACTION_429_MAX_SLEEP_S, max(0.25, float(ra if ra is not None else 0.35)) + 0.03)
                slp(delay)
                continue
            raise DiscordHTTPError(
                exc.code,
                f"HTTP {exc.code}: {redact_secrets(err_body[:240])}",
                retry_after=ra,
            ) from None
        except DiscordHTTPError as exc:
            if exc.code == 429 and (attempt + 1) < attempts:
                delay = min(
                    REACTION_429_MAX_SLEEP_S,
                    max(0.25, float(exc.retry_after if exc.retry_after is not None else 0.35)) + 0.03,
                )
                slp(delay)
                continue
            raise
    return False


def select_seen_emoji(record, quiet_wrapup=None):
    """Pick context-matched instant receipt emoji: 🎧 audio, 🖼️ image, 👌 quiet wrap-up, 💭 active text."""
    rec = record if isinstance(record, dict) else {}
    if rec.get("audio"):
        return SEEN_EMOJI_AUDIO
    if rec.get("images"):
        return SEEN_EMOJI_IMAGE
    if quiet_wrapup is None:
        quiet_wrapup = (
            not rec.get("files")
            and is_quiet_wrapup_message(rec.get("content"))
        )
    return SEEN_EMOJI_TEXT if quiet_wrapup else SEEN_EMOJI_THINKING


def _seen_reaction_url(cfg, msg_id, emoji=SEEN_EMOJI_TEXT):
    ch_id = str(cfg.get("channel_id") or "").strip()
    mid = str(msg_id or "").strip()
    if not ch_id or not mid:
        return ""
    em = str(emoji or SEEN_EMOJI_TEXT).strip() or SEEN_EMOJI_TEXT
    if em == SEEN_EMOJI_TEXT:
        enc = SEEN_EMOJI_ENC
    elif em == SEEN_EMOJI_THINKING:
        enc = SEEN_EMOJI_THINKING_ENC
    elif em == SEEN_EMOJI_WORKING:
        enc = SEEN_EMOJI_WORKING_ENC
    elif em == SEEN_EMOJI_WARN:
        enc = SEEN_EMOJI_WARN_ENC
    else:
        enc = encode_reaction_for_url(em)
    return f"{DISCORD_API}/channels/{ch_id}/messages/{mid}/reactions/{enc}/@me"


def _put_seen_reaction_sync(cfg, msg_id, timeout=5.0, request_fn=None, sleep_fn=None, emoji=SEEN_EMOJI_TEXT):
    """Fail-safe PUT context-matched read receipt on a human message (never raises or blocks inbox delivery)."""
    token = (cfg.get("token") or "").strip()
    url = _seen_reaction_url(cfg, msg_id, emoji=emoji)
    if not url or (not token and request_fn is None):
        return False
    try:
        return _reaction_http_with_retry(
            "PUT", url, token, timeout=timeout, request_fn=request_fn, sleep_fn=sleep_fn
        )
    except (DiscordHTTPError, urllib.error.HTTPError) as exc:
        log_info(f"seen reaction PUT ignored (HTTP {exc.code}) for msg={msg_id}")
        return False
    except Exception as exc:
        log_info(f"seen reaction PUT ignored ({redact_secrets(exc)}) for msg={msg_id}")
        return False


def _delete_seen_reaction_sync(cfg, msg_id, timeout=5.0, request_fn=None, sleep_fn=None, emoji=SEEN_EMOJI_TEXT):
    """Fail-safe DELETE read receipt when Chief replies or silences typing."""
    token = (cfg.get("token") or "").strip()
    url = _seen_reaction_url(cfg, msg_id, emoji=emoji)
    if not url or (not token and request_fn is None):
        return False
    try:
        return _reaction_http_with_retry(
            "DELETE", url, token, timeout=timeout, request_fn=request_fn, sleep_fn=sleep_fn
        )
    except (DiscordHTTPError, urllib.error.HTTPError) as exc:
        if exc.code != 404:
            log_info(f"seen reaction DELETE ignored (HTTP {exc.code}) for msg={msg_id}")
        return False
    except Exception as exc:
        log_info(f"seen reaction DELETE ignored ({redact_secrets(exc)}) for msg={msg_id}")
        return False


def _pending_seen_path(cfg):
    return cfg.get("pending_seen_file") or os.path.join(cfg["data_dir"], "pending-seen.json")


def _presence_path(cfg):
    return cfg.get("presence_file") or os.path.join(cfg["data_dir"], "presence.json")


def _state_snapshot_path(cfg):
    return cfg.get("state_snapshot_file") or os.path.join(cfg["data_dir"], "state-snapshot.json")


def _state_events_path(cfg):
    return cfg.get("state_events_file") or os.path.join(cfg["data_dir"], "state-events.jsonl")


def _sanitize_chat_state_reason(reason):
    if reason is None:
        return ""
    clean = redact_secrets(str(reason))
    return re.sub(r"\s+", " ", clean).strip()[:CHAT_STATE_REASON_MAX_LEN]


def _sanitize_chat_state_message_id(message_id):
    if message_id is None:
        return ""
    clean = redact_secrets(str(message_id))
    return re.sub(r"\s+", "", clean).strip()[:64]


def _sanitize_chat_state_task_id(task_id):
    if task_id is None:
        return ""
    clean = redact_secrets(str(task_id))
    return re.sub(r"\s+", "_", clean).strip()[:CHAT_STATE_TASK_ID_MAX_LEN]


def _sanitize_chat_state_event_id(event_id):
    if event_id is None:
        return ""
    clean = redact_secrets(str(event_id))
    return re.sub(r"\s+", "", clean).strip()[:CHAT_STATE_EVENT_ID_MAX_LEN]


def _derived_settle_event_id(event_id):
    eid = _sanitize_chat_state_event_id(event_id)
    if not eid:
        return ""
    suffix = ":settle"
    return f"{eid[:CHAT_STATE_EVENT_ID_MAX_LEN - len(suffix)]}{suffix}"


def _default_state_snapshot():
    return {
        "version": CHAT_STATE_VERSION,
        "state": "IDLE",
        "prev_state": "",
        "reason": "",
        "ts": 0.0,
        "seq": 0,
        "message_id": "",
        "history": [],
        "active_tasks": {},
        "seen_event_ids": [],
    }


def _safe_snapshot_seq(val):
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return 0
    return val


def _safe_snapshot_ts(val):
    if isinstance(val, bool):
        return 0.0
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0.0
    if num != num or num < 0.0:
        return 0.0
    return round(num, 3)


def _normalize_snapshot_history(raw_hist, max_history=CHAT_STATE_HISTORY_MAX):
    if not isinstance(raw_hist, list):
        return []
    cap = max(1, int(max_history))
    cleaned = []
    for item in raw_hist:
        if not isinstance(item, dict):
            continue
        frm = str(item.get("from") or "").strip().upper()
        to = str(item.get("to") or "").strip().upper()
        if frm not in CHAT_STATES or to not in CHAT_STATES:
            continue
        cleaned.append({
            "seq": _safe_snapshot_seq(item.get("seq")),
            "from": frm,
            "to": to,
            "reason": _sanitize_chat_state_reason(item.get("reason")),
            "ts": _safe_snapshot_ts(item.get("ts")),
            "message_id": _sanitize_chat_state_message_id(item.get("message_id")),
        })
    return cleaned[-cap:]


def _normalize_active_tasks(raw_tasks, max_tasks=CHAT_STATE_ACTIVE_TASKS_MAX):
    if not isinstance(raw_tasks, dict):
        return {}
    cap = max(1, int(max_tasks))
    cleaned = {}
    for raw_tid, raw_meta in raw_tasks.items():
        tid = _sanitize_chat_state_task_id(raw_tid)
        if not tid or not isinstance(raw_meta, dict):
            continue
        st = str(raw_meta.get("state") or "WORKING").strip().upper()
        if st not in CHAT_STATES:
            continue
        cleaned[tid] = {
            "state": st,
            "reason": _sanitize_chat_state_reason(raw_meta.get("reason")),
            "ts": _safe_snapshot_ts(raw_meta.get("ts")),
            "message_id": _sanitize_chat_state_message_id(raw_meta.get("message_id")),
        }
    if len(cleaned) > cap:
        keep_keys = sorted(cleaned.keys(), key=lambda k: (cleaned[k]["ts"], k))[-cap:]
        cleaned = {k: cleaned[k] for k in keep_keys}
    return cleaned


def _normalize_seen_event_ids(raw_ids, max_seen=CHAT_STATE_SEEN_EVENT_IDS_MAX):
    if not isinstance(raw_ids, list):
        return []
    cap = max(1, int(max_seen))
    seen = set()
    cleaned = []
    for item in raw_ids:
        if not isinstance(item, str):
            continue
        eid = _sanitize_chat_state_event_id(item)
        if not eid or eid in seen:
            continue
        seen.add(eid)
        cleaned.append(eid)
    return cleaned[-cap:]


def _derive_global_state_from_tasks(active_tasks):
    """Derive global chat state priority from active_tasks: WARN > NEED_INPUT > WORKING > RECEIVED."""
    if not isinstance(active_tasks, dict) or not active_tasks:
        return None
    states = {str(meta.get("state") or "").upper() for meta in active_tasks.values() if isinstance(meta, dict)}
    for candidate in ("WARN", "NEED_INPUT", "WORKING", "RECEIVED"):
        if candidate in states:
            return candidate
    return None


def _copy_state_snapshot(snap):
    return {
        "version": CHAT_STATE_VERSION,
        "state": snap["state"],
        "prev_state": snap["prev_state"],
        "reason": snap["reason"],
        "ts": snap["ts"],
        "seq": snap["seq"],
        "message_id": snap["message_id"],
        "history": [dict(h) for h in snap.get("history", [])],
        "active_tasks": {k: dict(v) for k, v in snap.get("active_tasks", {}).items()},
        "seen_event_ids": list(snap.get("seen_event_ids", [])),
    }


def _resolve_chat_target_state(event_or_state):
    if not isinstance(event_or_state, str):
        raise ValueError(f"invalid chat state/event type: {type(event_or_state).__name__}")
    raw = event_or_state.strip()
    if not raw:
        raise ValueError("empty chat state/event")
    upper = raw.upper()
    if upper in CHAT_STATES:
        return upper
    lower = raw.lower()
    if lower in CHAT_STATE_EVENTS:
        return CHAT_STATE_EVENTS[lower]
    raise ValueError(f"unknown chat state or event '{event_or_state}'")


def _normalize_current_snapshot(
    cur,
    *,
    max_history=CHAT_STATE_HISTORY_MAX,
    max_tasks=CHAT_STATE_ACTIVE_TASKS_MAX,
    max_seen=CHAT_STATE_SEEN_EVENT_IDS_MAX,
):
    if cur is None:
        return _default_state_snapshot()
    if not isinstance(cur, dict):
        raise ValueError(f"invalid current chat snapshot type: {type(cur).__name__}")
    cur_state = str(cur.get("state") or "").strip().upper()
    if cur_state not in CHAT_STATES:
        raise ValueError(f"invalid current chat state '{cur.get('state')}'")
    cur_prev = str(cur.get("prev_state") or "").strip().upper()
    if cur_prev not in CHAT_STATES:
        cur_prev = ""
    return {
        "version": CHAT_STATE_VERSION,
        "state": cur_state,
        "prev_state": cur_prev,
        "reason": _sanitize_chat_state_reason(cur.get("reason")),
        "ts": _safe_snapshot_ts(cur.get("ts")),
        "seq": _safe_snapshot_seq(cur.get("seq")),
        "message_id": _sanitize_chat_state_message_id(cur.get("message_id")),
        "history": _normalize_snapshot_history(cur.get("history"), max_history=max_history),
        "active_tasks": _normalize_active_tasks(cur.get("active_tasks"), max_tasks=max_tasks),
        "seen_event_ids": _normalize_seen_event_ids(cur.get("seen_event_ids"), max_seen=max_seen),
    }


def compute_chat_transition(
    cur,
    event_or_state,
    reason="",
    ts=None,
    *,
    message_id=None,
    event_id="",
    task_op="",
    task_id="",
    task_state="",
    active_tasks_override=None,
    max_history=CHAT_STATE_HISTORY_MAX,
    max_tasks=CHAT_STATE_ACTIVE_TASKS_MAX,
    max_seen=CHAT_STATE_SEEN_EVENT_IDS_MAX,
):
    """Pure strict transition returning (next_snapshot, event_dict_or_none, changed_bool)."""
    base = _normalize_current_snapshot(
        cur,
        max_history=max_history,
        max_tasks=max_tasks,
        max_seen=max_seen,
    )
    eid = _sanitize_chat_state_event_id(event_id)
    if eid and eid in base["seen_event_ids"]:
        return _copy_state_snapshot(base), None, False

    target_state = _resolve_chat_target_state(event_or_state)
    allowed = CHAT_STATE_TRANSITIONS[base["state"]]
    if target_state not in allowed:
        raise ValueError(f"invalid chat state transition: {base['state']} -> {target_state}")

    next_seq = base["seq"] + 1
    next_ts = _safe_snapshot_ts(time.time() if ts is None else ts)
    next_reason = _sanitize_chat_state_reason(reason)
    if message_id is None:
        next_mid = "" if target_state == "IDLE" else base["message_id"]
    else:
        next_mid = _sanitize_chat_state_message_id(message_id)

    clean_task_op = str(task_op or "").strip().lower()
    if clean_task_op not in ("", "start", "finish"):
        clean_task_op = ""
    clean_task_id = _sanitize_chat_state_task_id(task_id) if clean_task_op else ""
    clean_task_state = str(task_state or "").strip().upper() if clean_task_op else ""
    if clean_task_state and clean_task_state not in CHAT_STATES:
        clean_task_state = ""

    raw_tasks = base["active_tasks"] if active_tasks_override is None else active_tasks_override
    next_tasks = _normalize_active_tasks(raw_tasks, max_tasks=max_tasks)
    seen_cap = max(1, int(max_seen))
    next_seen = list(base["seen_event_ids"])
    if eid:
        next_seen.append(eid)
        if len(next_seen) > seen_cap:
            next_seen = next_seen[-seen_cap:]

    cap = max(1, int(max_history))
    entry = {
        "seq": next_seq,
        "from": base["state"],
        "to": target_state,
        "reason": next_reason,
        "ts": next_ts,
        "message_id": next_mid,
    }
    next_history = (base["history"] + [entry])[-cap:]
    next_snap = {
        "version": CHAT_STATE_VERSION,
        "state": target_state,
        "prev_state": base["state"],
        "reason": next_reason,
        "ts": next_ts,
        "seq": next_seq,
        "message_id": next_mid,
        "history": next_history,
        "active_tasks": next_tasks,
        "seen_event_ids": next_seen,
    }
    event_dict = {
        "version": CHAT_STATE_VERSION,
        "seq": next_seq,
        "event_id": eid,
        "from": base["state"],
        "to": target_state,
        "reason": next_reason,
        "ts": next_ts,
        "message_id": next_mid,
        "task_op": clean_task_op,
        "task_id": clean_task_id,
        "task_state": clean_task_state,
    }
    return next_snap, event_dict, True


def transition_chat_state(
    cur,
    event_or_state,
    reason="",
    ts=None,
    *,
    message_id=None,
    event_id="",
    max_history=CHAT_STATE_HISTORY_MAX,
):
    """Pure strict state transition returning (snapshot, changed_bool); duplicate event_id is a strict no-op."""
    nxt, _evt, changed = compute_chat_transition(
        cur,
        event_or_state,
        reason=reason,
        ts=ts,
        message_id=message_id,
        event_id=event_id,
        max_history=max_history,
    )
    return nxt, changed


def read_state_snapshot(cfg):
    """Read state-snapshot.json (upgrading v1 cleanly to v2) with safe fallback to IDLE when missing or corrupt."""
    sfile = _state_snapshot_path(cfg)
    if not sfile or not os.path.isfile(sfile):
        return _default_state_snapshot()
    try:
        obj = json.loads(open(sfile, "r", encoding="utf-8").read())
        if not isinstance(obj, dict):
            return _default_state_snapshot()
        return _normalize_current_snapshot(obj)
    except Exception:
        return _default_state_snapshot()


def _write_state_snapshot_unlocked(cfg, snap):
    atomic_write_private(
        _state_snapshot_path(cfg),
        (json.dumps(snap, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return snap


def _rotate_state_events_unlocked(
    events_file,
    keep_lines=STATE_EVENTS_KEEP_LINES,
    trigger_lines=STATE_EVENTS_ROTATE_LINES,
    trigger_bytes=STATE_EVENTS_ROTATE_BYTES,
):
    """Trim state-events.jsonl to the latest keep_lines when exceeding trigger_lines or trigger_bytes."""
    result = {"rotated": False, "before_lines": 0, "after_lines": 0, "before_bytes": 0, "after_bytes": 0}
    if not events_file or not os.path.isfile(events_file):
        return result
    try:
        before_bytes = int(os.stat(events_file).st_size)
        with open(events_file, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = [ln for ln in f.read().splitlines() if ln.strip()]
    except OSError:
        return result
    before_lines = len(raw_lines)
    result["before_lines"] = before_lines
    result["before_bytes"] = before_bytes
    result["after_lines"] = before_lines
    result["after_bytes"] = before_bytes
    if before_lines <= trigger_lines and before_bytes <= trigger_bytes:
        return result
    keep = max(1, int(keep_lines))
    kept_lines = raw_lines[-keep:]
    payload = ("\n".join(kept_lines) + "\n").encode("utf-8")
    atomic_write_private(events_file, payload, mode=0o600)
    result["rotated"] = True
    result["after_lines"] = len(kept_lines)
    result["after_bytes"] = len(payload)
    return result


def rotate_state_events_file(
    events_file,
    keep_lines=STATE_EVENTS_KEEP_LINES,
    trigger_lines=STATE_EVENTS_ROTATE_LINES,
    trigger_bytes=STATE_EVENTS_ROTATE_BYTES,
):
    """Locked rotation helper for state-events.jsonl (0600)."""
    if not events_file or not os.path.isfile(events_file):
        return {"rotated": False, "before_lines": 0, "after_lines": 0, "before_bytes": 0, "after_bytes": 0}
    with _locked_registry(events_file):
        return _rotate_state_events_unlocked(
            events_file,
            keep_lines=keep_lines,
            trigger_lines=trigger_lines,
            trigger_bytes=trigger_bytes,
        )


def _append_state_event_unlocked(cfg, event_dict):
    efile = _state_events_path(cfg)
    parent = os.path.dirname(os.path.abspath(efile))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    safe_evt = {
        "version": CHAT_STATE_VERSION,
        "seq": _safe_snapshot_seq(event_dict.get("seq")),
        "event_id": _sanitize_chat_state_event_id(event_dict.get("event_id")),
        "from": str(event_dict.get("from") or "").strip().upper(),
        "to": str(event_dict.get("to") or "").strip().upper(),
        "reason": _sanitize_chat_state_reason(event_dict.get("reason")),
        "ts": _safe_snapshot_ts(event_dict.get("ts")),
        "message_id": _sanitize_chat_state_message_id(event_dict.get("message_id")),
        "task_op": str(event_dict.get("task_op") or "").strip().lower(),
        "task_id": _sanitize_chat_state_task_id(event_dict.get("task_id")),
        "task_state": str(event_dict.get("task_state") or "").strip().upper(),
    }
    line = (json.dumps(safe_evt, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(efile, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
    finally:
        os.close(fd)
    _rotate_state_events_unlocked(efile)
    return safe_evt


def load_state_events(events_file, *, strict=True):
    """Read state-events.jsonl into a list of dicts; raises ValueError on corrupt lines when strict=True."""
    if not events_file or not os.path.isfile(events_file):
        return []
    events = []
    with open(events_file, "r", encoding="utf-8") as f:
        for lineno, raw_line in enumerate(f, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                if strict:
                    raise ValueError(f"corrupt state event line {lineno}: {exc}") from exc
                continue
            if not isinstance(obj, dict):
                if strict:
                    raise ValueError(f"invalid state event line {lineno}: expected JSON object")
                continue
            events.append(obj)
    return events


def replay_state_events(events, initial_snapshot=None):
    """Pure deterministic replay rebuilding state snapshot from ordered event dicts (skips duplicate event_id)."""
    snap = _normalize_current_snapshot(initial_snapshot)
    for idx, evt in enumerate(events):
        if not isinstance(evt, dict):
            raise ValueError(f"invalid event at index {idx}: expected dict")
        eid = _sanitize_chat_state_event_id(evt.get("event_id"))
        if eid and eid in snap["seen_event_ids"]:
            continue
        evt_from = str(evt.get("from") or "").strip().upper()
        if evt_from:
            if evt_from not in CHAT_STATES:
                raise ValueError(f"invalid event 'from' state at index {idx}: '{evt_from}'")
            if evt_from != snap["state"]:
                raise ValueError(
                    f"replay state mismatch at index {idx}: expected '{snap['state']}', event has '{evt_from}'"
                )
        target = evt.get("to")
        if target is None:
            raise ValueError(f"missing event 'to' state at index {idx}")
        task_op = str(evt.get("task_op") or "").strip().lower()
        task_id = _sanitize_chat_state_task_id(evt.get("task_id")) if task_op else ""
        task_state = str(evt.get("task_state") or "WORKING").strip().upper() if task_op else ""
        tasks_override = None
        if task_op == "start" and task_id:
            tasks_override = {k: dict(v) for k, v in snap["active_tasks"].items()}
            tasks_override[task_id] = {
                "state": task_state if task_state in CHAT_STATES else "WORKING",
                "reason": _sanitize_chat_state_reason(evt.get("reason")),
                "ts": _safe_snapshot_ts(evt.get("ts")),
                "message_id": _sanitize_chat_state_message_id(evt.get("message_id")),
            }
        elif task_op == "finish" and task_id:
            tasks_override = {k: dict(v) for k, v in snap["active_tasks"].items() if k != task_id}
        snap, _emitted, _changed = compute_chat_transition(
            snap,
            target,
            reason=evt.get("reason", ""),
            ts=evt.get("ts", 0.0),
            message_id=evt.get("message_id", ""),
            event_id=eid,
            task_op=task_op,
            task_id=task_id,
            task_state=task_state,
            active_tasks_override=tasks_override,
        )
    return snap


def build_chat_state_mermaid(states=None, transitions=None):
    """Export a valid Mermaid stateDiagram-v2 directly from the live transition table."""
    states_tuple = tuple(CHAT_STATES if states is None else states)
    if not states_tuple:
        raise ValueError("states must not be empty")
    trans_map = CHAT_STATE_TRANSITIONS if transitions is None else transitions
    initial = states_tuple[0]
    lines = ["stateDiagram-v2", f"    [*] --> {initial}"]
    for src in states_tuple:
        for dst in sorted(trans_map.get(src, ())):
            lines.append(f"    {src} --> {dst}")
    return "\n".join(lines) + "\n"


def _apply_abstract_task_step(cur_snap, g_state, t1_state, t2_state, action, tid, step_ts):
    """Simulate a single start/warn/finish/settle step using compute_chat_transition."""
    tasks = {}
    if t1_state != "ABSENT":
        tasks["t1"] = {"state": t1_state, "reason": "m", "ts": step_ts, "message_id": ""}
    if t2_state != "ABSENT":
        tasks["t2"] = {"state": t2_state, "reason": "m", "ts": step_ts, "message_id": ""}
    snap = cur_snap
    if action == "start":
        if snap["state"] == "DONE":
            snap, _e, _c = compute_chat_transition(snap, "IDLE", reason="settled", ts=step_ts, message_id="")
        tasks[tid] = {"state": "WORKING", "reason": "start", "ts": step_ts, "message_id": ""}
        target = _derive_global_state_from_tasks(tasks) or "WORKING"
        snap, _e, _c = compute_chat_transition(
            snap, target, reason="start", ts=step_ts, message_id="",
            task_op="start", task_id=tid, task_state="WORKING", active_tasks_override=tasks,
        )
    elif action == "warn":
        if snap["state"] == "DONE":
            snap, _e, _c = compute_chat_transition(snap, "IDLE", reason="settled", ts=step_ts, message_id="")
        tasks[tid] = {"state": "WARN", "reason": "warn", "ts": step_ts, "message_id": ""}
        target = _derive_global_state_from_tasks(tasks) or "WARN"
        snap, _e, _c = compute_chat_transition(
            snap, target, reason="warn", ts=step_ts, message_id="",
            task_op="start", task_id=tid, task_state="WARN", active_tasks_override=tasks,
        )
    elif action in ("finish_done", "finish_warn"):
        tasks.pop(tid, None)
        outcome = "DONE" if action == "finish_done" else "WARN"
        if tasks:
            if snap["state"] == "DONE":
                snap, _e, _c = compute_chat_transition(
                    snap, "IDLE", reason="settled", ts=step_ts, message_id="",
                    active_tasks_override=snap["active_tasks"],
                )
            target = _derive_global_state_from_tasks(tasks) or "WORKING"
            snap, _e, _c = compute_chat_transition(
                snap, target, reason="finish", ts=step_ts, message_id="",
                task_op="finish", task_id=tid, task_state=outcome, active_tasks_override=tasks,
            )
        elif outcome == "WARN":
            if snap["state"] == "DONE":
                snap, _e, _c = compute_chat_transition(snap, "IDLE", reason="settled", ts=step_ts, message_id="")
            snap, _e, _c = compute_chat_transition(
                snap, "WARN", reason="finish_warn", ts=step_ts, message_id="",
                task_op="finish", task_id=tid, task_state="WARN", active_tasks_override={},
            )
        else:
            if snap["state"] in ("WORKING", "NEED_INPUT", "WARN"):
                snap, _e, _c = compute_chat_transition(
                    snap, "DONE", reason="finish_done", ts=step_ts, message_id="",
                    task_op="finish", task_id=tid, task_state="DONE", active_tasks_override={},
                )
                snap, _e, _c = compute_chat_transition(
                    snap, "IDLE", reason="settled", ts=step_ts, message_id="",
                    active_tasks_override={},
                )
            elif snap["state"] in ("RECEIVED", "DONE"):
                snap, _e, _c = compute_chat_transition(
                    snap, "IDLE", reason="finish_done", ts=step_ts, message_id="",
                    task_op="finish", task_id=tid, task_state="DONE", active_tasks_override={},
                )
    elif action == "settle_warn":
        snap, _e, _c = compute_chat_transition(snap, "DONE", reason="ack", ts=step_ts, message_id="")
        snap, _e, _c = compute_chat_transition(snap, "IDLE", reason="settled", ts=step_ts, message_id="")
    else:
        raise ValueError(f"unknown model action '{action}'")
    nxt_t1 = tasks["t1"]["state"] if "t1" in tasks else "ABSENT"
    nxt_t2 = tasks["t2"]["state"] if "t2" in tasks else "ABSENT"
    return snap, (snap["state"], nxt_t1, nxt_t2)


def verify_chat_state_model(states=None, transitions=None, events=None, initial_state="IDLE"):
    """Bounded exhaustive model checker for chat FSM invariants, reachability, liveness, and 2-task interleavings."""
    use_live_table = states is None and transitions is None and events is None
    states_tuple = tuple(CHAT_STATES if states is None else states)
    trans_map = CHAT_STATE_TRANSITIONS if transitions is None else transitions
    events_map = CHAT_STATE_EVENTS if events is None else events
    states_set = set(states_tuple)

    if not states_tuple or initial_state not in states_set:
        raise ValueError(f"initial state '{initial_state}' not in states")
    for src, targets in trans_map.items():
        if src not in states_set:
            raise ValueError(f"transition source '{src}' not in states")
        for dst in targets:
            if dst not in states_set:
                raise ValueError(f"transition target '{dst}' from '{src}' not in states")
    for ev_name, ev_target in events_map.items():
        if ev_target not in states_set:
            raise ValueError(f"event '{ev_name}' maps to unknown state '{ev_target}'")

    # 1. Reachability from initial_state (forward BFS)
    reachable = {initial_state}
    queue = [initial_state]
    q_idx = 0
    edges_checked = 0
    while q_idx < len(queue):
        cur = queue[q_idx]
        q_idx += 1
        for nxt in sorted(trans_map.get(cur, ())):
            edges_checked += 1
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    unreachable = sorted(states_set - reachable)
    if unreachable:
        raise ValueError(f"unreachable state(s) from {initial_state}: {unreachable}")

    # 2. Deadlock-freedom / liveness: every state must have a path back to initial_state (reverse BFS)
    rev_map = {st: set() for st in states_set}
    for src in states_tuple:
        for dst in trans_map.get(src, ()):
            rev_map[dst].add(src)
    can_return = {initial_state}
    rqueue = [initial_state]
    r_idx = 0
    while r_idx < len(rqueue):
        cur = rqueue[r_idx]
        r_idx += 1
        for prev in sorted(rev_map.get(cur, ())):
            if prev not in can_return:
                can_return.add(prev)
                rqueue.append(prev)
    deadlocks = sorted(states_set - can_return)
    if deadlocks:
        raise ValueError(f"deadlock state(s) with no path to {initial_state}: {deadlocks}")

    # 3. Determinism, idempotency, and negative safety against live compute_chat_transition
    if use_live_table:
        for src in states_tuple:
            allowed = trans_map.get(src, ())
            base = {
                "version": CHAT_STATE_VERSION,
                "state": src,
                "prev_state": "",
                "reason": "model",
                "ts": 100.0,
                "seq": 1,
                "message_id": "",
                "history": [],
                "active_tasks": {},
                "seen_event_ids": [],
            }
            for dst in sorted(allowed):
                eid = f"mc-{src}-{dst}"
                s1, e1, c1 = compute_chat_transition(base, dst, reason="det", ts=101.0, event_id=eid)
                s2, e2, c2 = compute_chat_transition(base, dst, reason="det", ts=101.0, event_id=eid)
                if not (c1 is True and c2 is True and s1 == s2 and e1 == e2 and s1["state"] == dst):
                    raise ValueError(f"non-deterministic transition: {src} -> {dst}")
                sd, ed, cd = compute_chat_transition(s1, dst, reason="dup", ts=102.0, event_id=eid)
                if not (cd is False and ed is None and sd["seq"] == s1["seq"] and sd["state"] == s1["state"]):
                    raise ValueError(f"idempotency violation on {src} -> {dst} (event_id={eid})")
            for dst in states_tuple:
                if dst not in allowed:
                    try:
                        compute_chat_transition(base, dst, reason="neg", ts=101.0)
                    except ValueError:
                        pass
                    else:
                        raise ValueError(f"disallowed transition was accepted: {src} -> {dst}")
            for ev_name, ev_target in events_map.items():
                if _resolve_chat_target_state(ev_name) != ev_target:
                    raise ValueError(f"event resolution mismatch for '{ev_name}'")
                if ev_target in allowed:
                    se, _ee, ce = compute_chat_transition(base, ev_name, reason="ev", ts=101.0)
                    if not (ce is True and se["state"] == ev_target):
                        raise ValueError(f"event transition failed: ({src}, {ev_name}) -> {ev_target}")
                else:
                    try:
                        compute_chat_transition(base, ev_name, reason="ev-neg", ts=101.0)
                    except ValueError:
                        pass
                    else:
                        raise ValueError(f"disallowed event transition accepted: ({src}, {ev_name})")
        for bad_ev in ("", "   ", "UNKNOWN_EVENT", None, 123):
            try:
                compute_chat_transition(None, bad_ev, reason="bad", ts=100.0)
            except ValueError:
                pass
            else:
                raise ValueError(f"invalid event {bad_ev!r} was accepted")
        try:
            compute_chat_transition({"state": "BOGUS"}, "IDLE", reason="bad", ts=100.0)
        except ValueError:
            pass
        else:
            raise ValueError("invalid current state 'BOGUS' was accepted")

    # 4. Bounded exhaustive 2-task concurrent active_tasks interleaving check
    interleavings_checked = 0
    if use_live_table:
        init_key = ("IDLE", "ABSENT", "ABSENT")
        visited = {init_key}
        adj = {init_key: set()}
        rev_adj = {init_key: set()}
        tqueue = [init_key]
        t_idx = 0
        while t_idx < len(tqueue):
            g_st, t1_st, t2_st = tqueue[t_idx]
            t_idx += 1
            cur_tasks = {}
            if t1_st != "ABSENT":
                cur_tasks["t1"] = {"state": t1_st, "reason": "m", "ts": 100.0, "message_id": ""}
            if t2_st != "ABSENT":
                cur_tasks["t2"] = {"state": t2_st, "reason": "m", "ts": 100.0, "message_id": ""}
            cur_snap = {
                "version": CHAT_STATE_VERSION,
                "state": g_st,
                "prev_state": "",
                "reason": "m",
                "ts": 100.0,
                "seq": 1,
                "message_id": "",
                "history": [],
                "active_tasks": cur_tasks,
                "seen_event_ids": [],
            }
            actions = []
            for tid, tst in (("t1", t1_st), ("t2", t2_st)):
                if tst == "ABSENT":
                    actions.append(("start", tid))
                else:
                    if tst == "WORKING":
                        actions.append(("warn", tid))
                    actions.append(("finish_done", tid))
                    actions.append(("finish_warn", tid))
            if t1_st == "ABSENT" and t2_st == "ABSENT" and g_st == "WARN":
                actions.append(("settle_warn", ""))

            for act, tid in actions:
                interleavings_checked += 1
                nxt_snap, nxt_key = _apply_abstract_task_step(cur_snap, g_st, t1_st, t2_st, act, tid, 101.0)
                ng, nt1, nt2 = nxt_key
                any_active = (nt1 != "ABSENT" or nt2 != "ABSENT")
                if any_active and ng == "IDLE":
                    raise ValueError(f"invariant violated: IDLE with active tasks {nxt_key} via {act}({tid})")
                if not any_active and act == "finish_done" and ng != "IDLE":
                    raise ValueError(f"invariant violated: expected IDLE after final finish_done, got {nxt_key}")
                if nxt_snap["state"] != ng:
                    raise ValueError(f"snapshot/key mismatch: {nxt_snap['state']} != {ng}")
                adj.setdefault((g_st, t1_st, t2_st), set()).add(nxt_key)
                rev_adj.setdefault(nxt_key, set()).add((g_st, t1_st, t2_st))
                if nxt_key not in visited:
                    visited.add(nxt_key)
                    adj.setdefault(nxt_key, set())
                    tqueue.append(nxt_key)

        can_settle = {init_key}
        squeue = [init_key]
        s_idx = 0
        while s_idx < len(squeue):
            key = squeue[s_idx]
            s_idx += 1
            for prev_key in sorted(rev_adj.get(key, ())):
                if prev_key not in can_settle:
                    can_settle.add(prev_key)
                    squeue.append(prev_key)
        stuck = sorted(visited - can_settle)
        if stuck:
            raise ValueError(f"2-task interleaving deadlock state(s) with no path to IDLE: {stuck}")

    return {
        "ok": True,
        "states_checked": len(states_tuple),
        "edges_checked": edges_checked,
        "interleavings_checked": interleavings_checked,
    }


def _emit_transition_hooks(on_transition, emitted):
    """Invoke transition subscriber callback(s) outside the state lock."""
    if on_transition is None or not emitted:
        return
    hooks = [on_transition] if callable(on_transition) else list(on_transition)
    for evt, snap in emitted:
        for hook in hooks:
            if callable(hook):
                hook(dict(evt), _copy_state_snapshot(snap))


def apply_chat_state_transition(
    cfg,
    event_or_state,
    reason="",
    ts=None,
    *,
    message_id=None,
    event_id="",
    on_transition=None,
):
    """Atomically load, transition, persist snapshot + event log (0600) under lock, then fire hooks outside lock."""
    sfile = _state_snapshot_path(cfg)
    emitted = []
    with _locked_registry(sfile):
        cur = read_state_snapshot(cfg)
        nxt, evt, changed = compute_chat_transition(
            cur,
            event_or_state,
            reason=reason,
            ts=ts,
            message_id=message_id,
            event_id=event_id,
        )
        if not changed:
            return cur, False
        _write_state_snapshot_unlocked(cfg, nxt)
        _append_state_event_unlocked(cfg, evt)
        emitted.append((evt, nxt))
    _emit_transition_hooks(on_transition, emitted)
    return nxt, True


def start_chat_task(
    cfg,
    task_id,
    reason="",
    *,
    message_id="",
    event_id=None,
    now=None,
    on_transition=None,
):
    """Register/update an active task in state-snapshot.json and transition global state monotonically."""
    tid = _sanitize_chat_state_task_id(task_id)
    if not tid:
        raise ValueError("invalid task_id")
    now_ts = _safe_snapshot_ts(time.time() if now is None else now)
    eid = _sanitize_chat_state_event_id(event_id)
    mid = _sanitize_chat_state_message_id(message_id)
    why = _sanitize_chat_state_reason(reason) or f"task_start:{tid}"
    sfile = _state_snapshot_path(cfg)
    emitted = []
    with _locked_registry(sfile):
        cur = read_state_snapshot(cfg)
        if eid and eid in cur["seen_event_ids"]:
            return cur, False
        if cur["state"] == "DONE":
            cur, evt_settle, _ = compute_chat_transition(
                cur,
                "IDLE",
                reason="settled",
                ts=now_ts,
                message_id="",
            )
            _append_state_event_unlocked(cfg, evt_settle)
            emitted.append((evt_settle, cur))
        next_tasks = {k: dict(v) for k, v in cur["active_tasks"].items()}
        next_tasks[tid] = {
            "state": "WORKING",
            "reason": why,
            "ts": now_ts,
            "message_id": mid,
        }
        target = _derive_global_state_from_tasks(next_tasks) or "WORKING"
        nxt, evt, _ = compute_chat_transition(
            cur,
            target,
            reason=why,
            ts=now_ts,
            message_id=mid if mid else cur["message_id"],
            event_id=eid,
            task_op="start",
            task_id=tid,
            task_state="WORKING",
            active_tasks_override=next_tasks,
        )
        _write_state_snapshot_unlocked(cfg, nxt)
        _append_state_event_unlocked(cfg, evt)
        emitted.append((evt, nxt))
    _emit_transition_hooks(on_transition, emitted)
    return nxt, True


def finish_chat_task(
    cfg,
    task_id,
    *,
    outcome="DONE",
    reason="",
    event_id=None,
    now=None,
    on_transition=None,
):
    """Remove a finished task from active_tasks; settle to IDLE only when zero active tasks remain."""
    tid = _sanitize_chat_state_task_id(task_id)
    if not tid:
        raise ValueError("invalid task_id")
    outcome_state = _resolve_chat_target_state(outcome)
    now_ts = _safe_snapshot_ts(time.time() if now is None else now)
    eid = _sanitize_chat_state_event_id(event_id)
    why = _sanitize_chat_state_reason(reason) or f"task_finish:{tid}:{outcome_state}"
    sfile = _state_snapshot_path(cfg)
    emitted = []
    with _locked_registry(sfile):
        cur = read_state_snapshot(cfg)
        if eid and eid in cur["seen_event_ids"]:
            return cur, False
        if tid not in cur["active_tasks"]:
            return cur, False
        next_tasks = {k: dict(v) for k, v in cur["active_tasks"].items() if k != tid}
        if next_tasks:
            if cur["state"] == "DONE":
                cur, evt_settle, _ = compute_chat_transition(
                    cur,
                    "IDLE",
                    reason="settled",
                    ts=now_ts,
                    message_id="",
                    active_tasks_override=cur["active_tasks"],
                )
                _append_state_event_unlocked(cfg, evt_settle)
                emitted.append((evt_settle, cur))
            target = _derive_global_state_from_tasks(next_tasks) or "WORKING"
            nxt, evt, _ = compute_chat_transition(
                cur,
                target,
                reason=why,
                ts=now_ts,
                message_id=cur["message_id"],
                event_id=eid,
                task_op="finish",
                task_id=tid,
                task_state=outcome_state,
                active_tasks_override=next_tasks,
            )
            _write_state_snapshot_unlocked(cfg, nxt)
            _append_state_event_unlocked(cfg, evt)
            emitted.append((evt, nxt))
        else:
            if outcome_state == "WARN":
                if cur["state"] == "DONE":
                    cur, evt_settle, _ = compute_chat_transition(
                        cur,
                        "IDLE",
                        reason="settled",
                        ts=now_ts,
                        message_id="",
                    )
                    _append_state_event_unlocked(cfg, evt_settle)
                    emitted.append((evt_settle, cur))
                nxt, evt, _ = compute_chat_transition(
                    cur,
                    "WARN",
                    reason=why,
                    ts=now_ts,
                    message_id=cur["message_id"],
                    event_id=eid,
                    task_op="finish",
                    task_id=tid,
                    task_state=outcome_state,
                    active_tasks_override={},
                )
                _write_state_snapshot_unlocked(cfg, nxt)
                _append_state_event_unlocked(cfg, evt)
                emitted.append((evt, nxt))
            elif cur["state"] in ("WORKING", "NEED_INPUT", "WARN"):
                mid_snap, evt1, _ = compute_chat_transition(
                    cur,
                    "DONE",
                    reason=why,
                    ts=now_ts,
                    message_id=cur["message_id"],
                    event_id=eid,
                    task_op="finish",
                    task_id=tid,
                    task_state=outcome_state,
                    active_tasks_override={},
                )
                nxt, evt2, _ = compute_chat_transition(
                    mid_snap,
                    "IDLE",
                    reason="settled",
                    ts=now_ts,
                    message_id="",
                    event_id=_derived_settle_event_id(eid),
                    active_tasks_override={},
                )
                _write_state_snapshot_unlocked(cfg, nxt)
                _append_state_event_unlocked(cfg, evt1)
                _append_state_event_unlocked(cfg, evt2)
                emitted.append((evt1, mid_snap))
                emitted.append((evt2, nxt))
            elif cur["state"] in ("RECEIVED", "DONE"):
                nxt, evt, _ = compute_chat_transition(
                    cur,
                    "IDLE",
                    reason=why,
                    ts=now_ts,
                    message_id="",
                    event_id=eid,
                    task_op="finish",
                    task_id=tid,
                    task_state=outcome_state,
                    active_tasks_override={},
                )
                _write_state_snapshot_unlocked(cfg, nxt)
                _append_state_event_unlocked(cfg, evt)
                emitted.append((evt, nxt))
            else:
                nxt = _copy_state_snapshot(cur)
                nxt["active_tasks"] = {}
                _write_state_snapshot_unlocked(cfg, nxt)
    _emit_transition_hooks(on_transition, emitted)
    return nxt, True


def _sync_snapshot_for_presence_key(cfg, status_key, *, reason="", now=None, message_id=None, on_transition=None):
    """Persist chat state snapshot & event log matching presence key (working|warn|done), settling DONE -> IDLE."""
    key = str(status_key or "").strip().lower()
    if key not in PRESENCE_TO_CHAT_STATE:
        allowed = "|".join(PRESENCE_TO_CHAT_STATE.keys())
        raise ValueError(f"invalid presence status '{status_key}' (expected {allowed})")
    now_ts = _safe_snapshot_ts(time.time() if now is None else now)
    why = _sanitize_chat_state_reason(reason) or f"presence:{key}"
    sfile = _state_snapshot_path(cfg)
    emitted = []
    with _locked_registry(sfile):
        cur = read_state_snapshot(cfg)
        cur_state = cur["state"]
        if key == "done":
            if cur_state in ("WORKING", "NEED_INPUT", "WARN"):
                mid_val = message_id if message_id is not None else cur["message_id"]
                mid_snap, evt1, _ = compute_chat_transition(
                    cur, "DONE", reason=why, ts=now_ts, message_id=mid_val
                )
                nxt, evt2, _ = compute_chat_transition(
                    mid_snap, "IDLE", reason="settled", ts=now_ts, message_id=""
                )
                _write_state_snapshot_unlocked(cfg, nxt)
                _append_state_event_unlocked(cfg, evt1)
                _append_state_event_unlocked(cfg, evt2)
                emitted.append((evt1, mid_snap))
                emitted.append((evt2, nxt))
            elif cur_state in ("RECEIVED", "DONE"):
                nxt, evt, _ = compute_chat_transition(cur, "IDLE", reason=why, ts=now_ts, message_id="")
                _write_state_snapshot_unlocked(cfg, nxt)
                _append_state_event_unlocked(cfg, evt)
                emitted.append((evt, nxt))
            else:
                if not os.path.isfile(sfile):
                    _write_state_snapshot_unlocked(cfg, cur)
                return cur
        else:
            target = PRESENCE_TO_CHAT_STATE[key]
            if cur_state == "DONE":
                cur, evt_settle, _ = compute_chat_transition(
                    cur, "IDLE", reason="settled", ts=now_ts, message_id=""
                )
                _append_state_event_unlocked(cfg, evt_settle)
                emitted.append((evt_settle, cur))
            nxt, evt, _ = compute_chat_transition(cur, target, reason=why, ts=now_ts, message_id=message_id)
            _write_state_snapshot_unlocked(cfg, nxt)
            _append_state_event_unlocked(cfg, evt)
            emitted.append((evt, nxt))
    _emit_transition_hooks(on_transition, emitted)
    return nxt


def _presence_file_stat_key(cfg):
    pfile = _presence_path(cfg)
    if not pfile:
        return None
    try:
        st = os.stat(pfile)
        return (st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def build_presence_payload(text=PRESENCE_DEFAULT_TEXT, status="online"):
    """Build Discord Gateway OP 3 Presence Update payload with Watching activity (type 3)."""
    clean_text = re.sub(r"\s+", " ", str(text or "")).strip()[:PRESENCE_TEXT_MAX_LEN]
    if not clean_text:
        clean_text = PRESENCE_DEFAULT_TEXT
    clean_status = str(status or "online").strip().lower()
    if clean_status not in PRESENCE_ALLOWED_DISCORD_STATUSES:
        clean_status = "online"
    return {
        "op": 3,
        "d": {
            "since": None,
            "activities": [{"name": clean_text, "type": 3}],
            "status": clean_status,
            "afk": False,
        },
    }


def write_presence_state(cfg, status_key, *, now=None, reason="", message_id=None):
    """Atomically write presence.json (0600) and state-snapshot.json (0600) for working|warn|done."""
    key = str(status_key or "").strip().lower()
    if key not in PRESENCE_STATUS_MAP:
        allowed = "|".join(PRESENCE_STATUS_MAP.keys())
        raise ValueError(f"invalid status '{status_key}' (expected {allowed})")
    discord_status, text = PRESENCE_STATUS_MAP[key]
    now_ts = float(now if now is not None else time.time())
    state = {
        "state": key,
        "discord_status": discord_status,
        "text": text,
        "ts": round(now_ts, 3),
    }
    atomic_write_private(
        _presence_path(cfg),
        (json.dumps(state, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    clean_reason = _sanitize_chat_state_reason(reason)
    _sync_snapshot_for_presence_key(cfg, key, reason=clean_reason or f"presence:{key}", now=now_ts, message_id=message_id)
    return state


def read_presence_state(cfg):
    """Read presence.json with safe fallback to idle default when missing or corrupt."""
    pfile = _presence_path(cfg)
    default_state = {
        "state": "done",
        "discord_status": "online",
        "text": PRESENCE_DEFAULT_TEXT,
        "ts": 0.0,
    }
    if not pfile or not os.path.isfile(pfile):
        return default_state
    try:
        obj = json.loads(open(pfile, "r", encoding="utf-8").read())
        if not isinstance(obj, dict):
            return default_state
        raw_status = str(obj.get("discord_status") or "online").strip().lower()
        if raw_status not in PRESENCE_ALLOWED_DISCORD_STATUSES:
            raw_status = "online"
        raw_text = re.sub(r"\s+", " ", str(obj.get("text") or "")).strip()[:PRESENCE_TEXT_MAX_LEN]
        if not raw_text:
            return default_state
        return {
            "state": str(obj.get("state") or "done").strip().lower(),
            "discord_status": raw_status,
            "text": raw_text,
            "ts": float(obj.get("ts") or 0.0),
        }
    except Exception:
        return default_state


def sync_presence_if_changed(cfg, ws, last_sig=None):
    """Send Gateway OP 3 presence update when presence.json state differs from last_sig."""
    st = read_presence_state(cfg)
    st_key = st.get("state")
    if st_key in PRESENCE_TO_CHAT_STATE and st["ts"] > 0.0:
        cur_snap = read_state_snapshot(cfg)
        target_state = PRESENCE_TO_CHAT_STATE[st_key]
        if st["ts"] > cur_snap["ts"] and cur_snap["state"] != target_state:
            _sync_snapshot_for_presence_key(cfg, st_key, reason="presence:sync", now=st["ts"])
    sig = (st["discord_status"], st["text"])
    if sig == last_sig:
        return last_sig, False
    ws.send_json(build_presence_payload(st["text"], st["discord_status"]))
    return sig, True


def settle_state_on_send(cfg, *, now=None):
    """Auto-settle WORKING or RECEIVED state back to IDLE after outbound send; preserve WARN/NEED_INPUT and active_tasks."""
    sfile = _state_snapshot_path(cfg)
    now_ts = _safe_snapshot_ts(time.time() if now is None else now)
    with _locked_registry(sfile):
        snap = read_state_snapshot(cfg)
        if snap.get("active_tasks"):
            return False
        if snap["state"] not in ("WORKING", "RECEIVED"):
            return False
        if snap["state"] == "WORKING":
            mid_snap, evt1, _ = compute_chat_transition(
                snap, "DONE", reason="presence:done", ts=now_ts, message_id=snap["message_id"]
            )
            nxt, evt2, _ = compute_chat_transition(
                mid_snap, "IDLE", reason="settled", ts=now_ts, message_id=""
            )
            _write_state_snapshot_unlocked(cfg, nxt)
            _append_state_event_unlocked(cfg, evt1)
            _append_state_event_unlocked(cfg, evt2)
        else:
            nxt, evt1, _ = compute_chat_transition(
                snap, "IDLE", reason="presence:done", ts=now_ts, message_id=""
            )
            _write_state_snapshot_unlocked(cfg, nxt)
            _append_state_event_unlocked(cfg, evt1)
    discord_status, text = PRESENCE_STATUS_MAP["done"]
    atomic_write_private(
        _presence_path(cfg),
        (json.dumps({
            "state": "done",
            "discord_status": discord_status,
            "text": text,
            "ts": round(now_ts, 3),
        }, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return True


def check_stale_working_state(cfg, *, now=None, timeout_s=STUCK_WORKING_TIMEOUT_S):
    """Transition stale WORKING state snapshot to WARN ('working_timeout') and sync presence.json."""
    now_ts = float(now if now is not None else time.time())
    snap = read_state_snapshot(cfg)
    if snap["state"] != "WORKING":
        return False, snap
    if snap["ts"] <= 0.0 or (now_ts - snap["ts"]) < float(timeout_s):
        return False, snap
    write_presence_state(cfg, "warn", now=now_ts, reason="working_timeout")
    return True, read_state_snapshot(cfg)


def reconcile_chief_state(cfg, *, now=None):
    """Observe->Diff->Act reconciler aligning presence.json to state-snapshot.json (SSOT)."""
    snap = read_state_snapshot(cfg)
    snap_state = str(snap.get("state") or "IDLE").strip().upper()
    presence_key, desired_status, desired_text = CHAT_STATE_TO_PRESENCE.get(
        snap_state,
        ("done", *PRESENCE_STATUS_MAP["done"]),
    )
    desired = (desired_status, desired_text)
    actual_obj = read_presence_state(cfg)
    actual = (actual_obj["discord_status"], actual_obj["text"])
    if actual == desired:
        return {"healed": False, "desired": desired, "actual": actual}

    _ = now  # Anchor ts to snapshot so sync_presence_if_changed never mutates SSOT.
    target_ts = _safe_snapshot_ts(snap.get("ts"))
    atomic_write_private(
        _presence_path(cfg),
        (json.dumps({
            "state": presence_key,
            "discord_status": desired_status,
            "text": desired_text,
            "ts": target_ts,
        }, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return {"healed": True, "desired": desired, "actual": actual}


def reconcile_stale_thinking_reaction(
    cfg,
    *,
    now=None,
    timeout_s=STALE_THINKING_REACTION_TIMEOUT_S,
    request_fn=None,
):
    """Swap stale pending 💭 reaction to 👌 when state-snapshot.json is IDLE/DONE past timeout_s."""
    snap = read_state_snapshot(cfg)
    snap_state = str(snap.get("state") or "IDLE").strip().upper()
    if snap_state not in ("IDLE", "DONE"):
        return {"healed": False, "reason": "not_idle", "state": snap_state}

    pfile = _pending_seen_path(cfg)
    if not pfile or not os.path.isfile(pfile):
        return {"healed": False, "reason": "missing"}

    now_ts = float(now if now is not None else time.time())
    try:
        obj = json.loads(open(pfile, "r", encoding="utf-8").read())
    except Exception:
        return {"healed": False, "reason": "corrupt"}
    if not isinstance(obj, dict):
        return {"healed": False, "reason": "corrupt"}

    try:
        items = _extract_pending_seen_items(obj, now_ts)
    except Exception:
        return {"healed": False, "reason": "corrupt"}
    if not items:
        return {"healed": False, "reason": "empty"}

    thinking_items = [
        it for it in items
        if (it.get("emoji") or SEEN_EMOJI_TEXT) == SEEN_EMOJI_THINKING
    ]
    if not thinking_items:
        return {"healed": False, "reason": "not_thinking"}

    ages = []
    for it in thinking_items:
        try:
            ages.append(now_ts - float(it.get("ts") or now_ts))
        except (TypeError, ValueError):
            return {"healed": False, "reason": "corrupt"}
    if any(age < float(timeout_s) for age in ages):
        return {"healed": False, "reason": "fresh", "min_age_s": round(min(ages), 1)}

    res = update_pending_seen_status(
        cfg,
        "done",
        request_fn=request_fn,
        now=now_ts,
        reason="stale_thinking_timeout",
    )
    return {
        "healed": True,
        "reason": "stale_thinking_timeout",
        "state": snap_state,
        "message_id": thinking_items[-1]["id"],
        "age_s": round(max(ages), 1),
        "updated": int(res.get("updated") or 0),
    }


def _topic_state_path(cfg):
    return cfg.get("topic_state_file") or os.path.join(cfg["data_dir"], "topic-state.json")


def _state_snapshot_file_stat_key(cfg):
    sfile = _state_snapshot_path(cfg)
    if not sfile:
        return None
    try:
        st = os.stat(sfile)
        return (st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _is_noisy_topic_reason(reason_text):
    low = str(reason_text or "").strip().lower()
    if not low:
        return True
    return low.startswith("presence:") or low in CHANNEL_TOPIC_NOISE_REASONS


def _format_topic_cst_hhmm(ts_val):
    ts = _safe_snapshot_ts(ts_val)
    if ts <= 0.0:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=CHANNEL_TOPIC_CST).strftime("%H:%M")
    except (OverflowError, OSError, ValueError):
        return ""


def build_channel_topic(snapshot_state, reason=""):
    """Pure formatter mapping chat state snapshot (+ optional reason) to concise single-line TC topic."""
    raw_reason = reason
    seq = 0
    ts_val = 0.0
    prev_state = ""
    if isinstance(snapshot_state, dict):
        state_key = str(snapshot_state.get("state") or "").strip().upper()
        if not raw_reason:
            snap_reason = str(snapshot_state.get("reason") or "").strip()
            if not _is_noisy_topic_reason(snap_reason):
                raw_reason = snap_reason
        seq = _safe_snapshot_seq(snapshot_state.get("seq"))
        ts_val = _safe_snapshot_ts(snapshot_state.get("ts"))
        prev_state = str(snapshot_state.get("prev_state") or "").strip().upper()
    else:
        state_key = str(snapshot_state or "").strip().upper()

    resolved_state = state_key if state_key in CHANNEL_TOPIC_MAP else "IDLE"
    base = CHANNEL_TOPIC_MAP[resolved_state]
    meta_parts = []
    if seq > 0:
        meta_parts.append(f"seq#{seq}")
    hhmm = _format_topic_cst_hhmm(ts_val)
    if hhmm:
        meta_parts.append(hhmm)
    if prev_state in CHAT_STATES and prev_state != resolved_state:
        meta_parts.append(f"{prev_state}->{resolved_state}")

    clean_reason = ""
    if raw_reason and not _is_noisy_topic_reason(raw_reason):
        clean_reason = re.sub(r"\s+", " ", redact_secrets(str(raw_reason))).strip()

    if clean_reason:
        suffix = ("｜" + "｜".join(meta_parts)) if meta_parts else ""
        budget = CHANNEL_TOPIC_MAX_LEN - len(base) - 1 - len(suffix)
        if budget > 0:
            clean_reason = clean_reason[:budget].strip()
        else:
            clean_reason = ""

    parts = [base]
    if clean_reason:
        parts.append(clean_reason)
    parts.extend(meta_parts)
    topic = re.sub(r"\s+", " ", redact_secrets("｜".join(parts))).strip()
    return topic[:CHANNEL_TOPIC_MAX_LEN]


def _read_topic_state(cfg):
    tfile = _topic_state_path(cfg)
    default_state = {"topic": "", "ts": 0.0}
    if not tfile or not os.path.isfile(tfile):
        return default_state
    try:
        obj = json.loads(open(tfile, "r", encoding="utf-8").read())
        if not isinstance(obj, dict):
            return default_state
        raw_topic = re.sub(r"\s+", " ", str(obj.get("topic") or "")).strip()[:CHANNEL_TOPIC_MAX_LEN]
        return {
            "topic": raw_topic,
            "ts": _safe_snapshot_ts(obj.get("ts")),
        }
    except Exception:
        return default_state


def _write_topic_state(cfg, topic, ts):
    state = {
        "topic": re.sub(r"\s+", " ", str(topic or "")).strip()[:CHANNEL_TOPIC_MAX_LEN],
        "ts": _safe_snapshot_ts(ts),
    }
    atomic_write_private(
        _topic_state_path(cfg),
        (json.dumps(state, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )
    return state


def sync_channel_topic_if_due(
    cfg,
    state_or_snapshot,
    *,
    now=None,
    min_interval_s=CHANNEL_TOPIC_MIN_INTERVAL_S,
    request_fn=None,
):
    """Rate-limited #chief channel topic sync driven by state-snapshot.json."""
    topic = build_channel_topic(state_or_snapshot)
    ch_id = str(cfg.get("channel_id") or "").strip()
    token = str(cfg.get("token") or "").strip()
    if not ch_id:
        return {"synced": False, "skipped": "no_channel_id", "topic": topic}
    if request_fn is None and not token:
        return {"synced": False, "skipped": "no_token", "topic": topic}

    now_ts = float(time.time() if now is None else now)
    cooldown = max(0.0, float(min_interval_s))
    tfile = _topic_state_path(cfg)
    req_fn = request_fn or discord_patch_request
    url = f"{DISCORD_API}/channels/{ch_id}"

    with _locked_registry(tfile):
        last = _read_topic_state(cfg)
        if topic == last["topic"]:
            return {"synced": False, "skipped": "unchanged", "topic": topic}
        if last["ts"] > 0.0 and (now_ts - last["ts"]) < cooldown:
            wait_s = round(cooldown - (now_ts - last["ts"]), 3)
            return {"synced": False, "skipped": "cooldown", "topic": topic, "wait_s": wait_s}
        try:
            req_fn(url, token, {"topic": topic}, timeout=15)
        except DiscordHTTPError as e:
            msg = redact_secrets(str(e)[:160])
            log_info(f"channel topic sync failed: HTTP {e.code} {msg}")
            out = {"synced": False, "error": f"http_{e.code}", "code": e.code, "topic": topic}
            if e.retry_after is not None:
                out["retry_after"] = e.retry_after
            return out
        except Exception as e:
            msg = redact_secrets(str(e)[:160])
            log_info(f"channel topic sync failed: {msg}")
            return {"synced": False, "error": msg, "topic": topic}

        _write_topic_state(cfg, topic, now_ts)
        return {"synced": True, "topic": topic, "ts": round(now_ts, 3)}


def _typing_stop_path(cfg):
    return cfg.get("typing_stop_file") or os.path.join(cfg["data_dir"], "typing-stop.ts")


def _extract_pending_seen_items(obj, now_ts, max_age_s=PENDING_SEEN_MAX_AGE_S):
    items = []
    if not isinstance(obj, dict):
        return items
    fallback_ts = float(obj.get("ts") or now_ts)
    fallback_emoji = str(obj.get("emoji") or SEEN_EMOJI_TEXT).strip() or SEEN_EMOJI_TEXT
    if isinstance(obj.get("items"), list):
        for it in obj["items"]:
            if not isinstance(it, dict):
                continue
            mid = str(it.get("id") or "").strip()
            its = float(it.get("ts") or fallback_ts)
            em = str(it.get("emoji") or SEEN_EMOJI_TEXT).strip() or SEEN_EMOJI_TEXT
            if mid and (now_ts - its) <= max_age_s:
                items.append({"id": mid, "ts": its, "emoji": em})
    elif isinstance(obj.get("message_ids"), list):
        if (now_ts - fallback_ts) <= max_age_s:
            for raw in obj["message_ids"]:
                mid = str(raw).strip()
                if mid:
                    items.append({"id": mid, "ts": fallback_ts, "emoji": fallback_emoji})
    elif obj.get("message_id"):
        if (now_ts - fallback_ts) <= max_age_s:
            mid = str(obj["message_id"]).strip()
            if mid:
                items.append({"id": mid, "ts": fallback_ts, "emoji": fallback_emoji})
    return items[-PENDING_SEEN_MAX_ITEMS:]


def save_pending_seen(cfg, msg_id, now=None, emoji=SEEN_EMOJI_TEXT):
    mid = str(msg_id or "").strip()
    if not mid:
        return
    em = str(emoji or SEEN_EMOJI_TEXT).strip() or SEEN_EMOJI_TEXT
    pfile = _pending_seen_path(cfg)
    now_ts = float(now if now is not None else time.time())
    with _locked_registry(pfile):
        prev_items = []
        if os.path.isfile(pfile):
            try:
                obj = json.loads(open(pfile, "r", encoding="utf-8").read())
                prev_items = _extract_pending_seen_items(obj, now_ts)
            except Exception:
                prev_items = []
        prev_items = [it for it in prev_items if it["id"] != mid]
        prev_items.append({"id": mid, "ts": round(now_ts, 3), "emoji": em})
        prev_items = prev_items[-PENDING_SEEN_MAX_ITEMS:]
        prev_ids = [it["id"] for it in prev_items]
        try:
            atomic_write_private(
                pfile,
                (json.dumps({
                    "message_id": mid,
                    "message_ids": prev_ids,
                    "emoji": em,
                    "items": prev_items,
                    "ts": round(now_ts, 3),
                }, ensure_ascii=False) + "\n").encode("utf-8"),
                mode=0o600,
            )
        except OSError:
            pass


def trigger_seen_receipt(
    cfg,
    msg_id,
    background=True,
    request_fn=None,
    emoji=SEEN_EMOJI_TEXT,
    persist_pending=True,
):
    """Persist pending message ID + emoji (unless persist_pending=False) and fire non-blocking PUT reaction (strictly fail-safe)."""
    mid = str(msg_id or "").strip()
    if not mid:
        return False
    em = str(emoji or SEEN_EMOJI_TEXT).strip() or SEEN_EMOJI_TEXT
    if persist_pending:
        save_pending_seen(cfg, mid, emoji=em)
    if background:
        t = threading.Thread(
            target=_put_seen_reaction_sync,
            args=(cfg, mid),
            kwargs={"timeout": 5.0, "request_fn": request_fn, "emoji": em},
            name="discord-seen-put",
            daemon=True,
        )
        t.start()
        return True
    return _put_seen_reaction_sync(cfg, mid, timeout=5.0, request_fn=request_fn, emoji=em)


def clear_pending_seen(cfg, request_fn=None, sleep_fn=None, now=None, replace_thinking=True):
    """Clear pending bot receipt reactions (per stored emoji); replace status emojis (💭/⚙️/⚠️) with 👌 when replace_thinking=True."""
    pfile = _pending_seen_path(cfg)
    now_ts = float(now if now is not None else time.time())
    pending_items = []
    with _locked_registry(pfile):
        if os.path.isfile(pfile):
            try:
                obj = json.loads(open(pfile, "r", encoding="utf-8").read())
                pending_items = _extract_pending_seen_items(obj, now_ts)
            except Exception:
                pending_items = []
            try:
                os.unlink(pfile)
            except OSError:
                pass
    slp = sleep_fn if sleep_fn is not None else (time.sleep if request_fn is None else (lambda _s: None))
    cleared = 0
    for idx, it in enumerate(pending_items):
        if idx > 0:
            slp(REACTION_PACING_S)
        em = it.get("emoji") or SEEN_EMOJI_TEXT
        if _delete_seen_reaction_sync(
            cfg,
            it["id"],
            timeout=5.0,
            request_fn=request_fn,
            sleep_fn=slp,
            emoji=em,
        ):
            cleared += 1
        if replace_thinking and em in SEEN_STATUS_EMOJIS:
            slp(REACTION_PACING_S)
            _put_seen_reaction_sync(
                cfg,
                it["id"],
                timeout=5.0,
                request_fn=request_fn,
                sleep_fn=slp,
                emoji=SEEN_EMOJI_TEXT,
            )
    return cleared


def _no_settle_guard_path(cfg):
    return cfg.get("no_settle_guard_file") or os.path.join(cfg["data_dir"], "no-settle-guard.json")


def _mark_no_settle_window(cfg, duration_s=10.0, now=None):
    """Record a short window so daemon bot-echo cleanup skips --no-settle/--alert sends."""
    now_ts = float(time.time() if now is None else now)
    until = round(now_ts + max(1.0, float(duration_s)), 3)
    try:
        atomic_write_private(
            _no_settle_guard_path(cfg),
            (json.dumps({"until": until}) + "\n").encode("utf-8"),
            mode=0o600,
        )
    except OSError:
        pass


def _is_no_settle_active(cfg, now=None):
    gfile = _no_settle_guard_path(cfg)
    if not gfile or not os.path.isfile(gfile):
        return False
    now_ts = float(time.time() if now is None else now)
    try:
        obj = json.loads(open(gfile, "r", encoding="utf-8").read())
        if isinstance(obj, dict) and float(obj.get("until") or 0.0) >= now_ts:
            return True
    except Exception:
        pass
    return False


def _latest_inbox_message_id(cfg):
    """Return the most recent valid Discord snowflake ID from inbox.jsonl, or ''."""
    inbox_path = cfg.get("inbox_file") or os.path.join(cfg.get("data_dir", ""), "inbox.jsonl")
    if not inbox_path or not os.path.isfile(inbox_path):
        return ""
    try:
        with open(inbox_path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return ""
    for line in reversed(lines):
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        mid = str(obj.get("id") or "").strip()
        if mid.isdigit():
            return mid
    return ""


def update_pending_seen_status(cfg, status, request_fn=None, sleep_fn=None, now=None, reason="", message_id=""):
    """Swap pending status reaction(s) in pending-seen.json between 💭, ⚙️, ⚠️, and 👌."""
    status_key = str(status or "").strip().lower()
    target_em = SEEN_STATUS_MAP.get(status_key)
    if not target_em:
        allowed = "|".join(SEEN_STATUS_MAP.keys())
        raise ValueError(f"invalid status '{status}' (expected {allowed})")
    clean_reason = _sanitize_chat_state_reason(reason)
    reason_val = clean_reason or f"status:{status_key}"
    explicit_mid = str(message_id or "").strip()
    explicit_mid = explicit_mid if explicit_mid.isdigit() else ""
    if status_key == "done":
        last_mid = ""
        peek_ids = set()
        pfile = _pending_seen_path(cfg)
        now_ts = float(now if now is not None else time.time())
        with _locked_registry(pfile):
            if os.path.isfile(pfile):
                try:
                    obj = json.loads(open(pfile, "r", encoding="utf-8").read())
                    peek_items = _extract_pending_seen_items(obj, now_ts)
                    if peek_items:
                        last_mid = peek_items[-1]["id"]
                        peek_ids = {it["id"] for it in peek_items}
                except Exception:
                    last_mid = ""
        cleared = clear_pending_seen(
            cfg,
            request_fn=request_fn,
            sleep_fn=sleep_fn,
            now=now_ts,
            replace_thinking=True,
        )
        if explicit_mid and explicit_mid not in peek_ids:
            slp = sleep_fn if sleep_fn is not None else (time.sleep if request_fn is None else (lambda _s: None))
            for st_em in SEEN_STATUS_EMOJIS:
                _delete_seen_reaction_sync(
                    cfg,
                    explicit_mid,
                    timeout=5.0,
                    request_fn=request_fn,
                    sleep_fn=slp,
                    emoji=st_em,
                )
                slp(REACTION_PACING_S)
            if _put_seen_reaction_sync(
                cfg,
                explicit_mid,
                timeout=5.0,
                request_fn=request_fn,
                sleep_fn=slp,
                emoji=SEEN_EMOJI_TEXT,
            ):
                cleared += 1
        if explicit_mid:
            last_mid = explicit_mid
        pres = write_presence_state(cfg, status_key, now=now_ts, reason=reason_val, message_id=last_mid)
        return {"ok": True, "status": status_key, "emoji": target_em, "updated": cleared, "presence": pres["text"]}

    pfile = _pending_seen_path(cfg)
    now_ts = float(now if now is not None else time.time())
    with _locked_registry(pfile):
        pending_items = []
        if os.path.isfile(pfile):
            try:
                obj = json.loads(open(pfile, "r", encoding="utf-8").read())
                pending_items = _extract_pending_seen_items(obj, now_ts)
            except Exception:
                pending_items = []
    targets = [it for it in pending_items if (it.get("emoji") or SEEN_EMOJI_TEXT) in SEEN_STATUS_EMOJIS]
    slp = sleep_fn if sleep_fn is not None else (time.sleep if request_fn is None else (lambda _s: None))
    swapped = {}
    fallback_mid = explicit_mid
    if not fallback_mid and not targets:
        fallback_mid = _latest_inbox_message_id(cfg)
        if not fallback_mid and pending_items:
            cand_mid = str(pending_items[-1].get("id") or "").strip()
            if cand_mid.isdigit():
                fallback_mid = cand_mid
    for idx, it in enumerate(targets):
        old_em = it.get("emoji") or SEEN_EMOJI_TEXT
        if old_em == target_em:
            continue
        if idx > 0:
            slp(REACTION_PACING_S)
        _delete_seen_reaction_sync(
            cfg,
            it["id"],
            timeout=5.0,
            request_fn=request_fn,
            sleep_fn=slp,
            emoji=old_em,
        )
        slp(REACTION_PACING_S)
        if _put_seen_reaction_sync(
            cfg,
            it["id"],
            timeout=5.0,
            request_fn=request_fn,
            sleep_fn=slp,
            emoji=target_em,
        ):
            swapped[it["id"]] = old_em
    fallback_added = False
    if fallback_mid and fallback_mid not in swapped and not any(it.get("id") == fallback_mid for it in targets):
        if _put_seen_reaction_sync(
            cfg,
            fallback_mid,
            timeout=5.0,
            request_fn=request_fn,
            sleep_fn=slp,
            emoji=target_em,
        ):
            swapped[fallback_mid] = ""
            fallback_added = True
    if swapped:
        with _locked_registry(pfile):
            if os.path.isfile(pfile):
                try:
                    obj = json.loads(open(pfile, "r", encoding="utf-8").read())
                    cur_items = _extract_pending_seen_items(obj, now_ts)
                except Exception:
                    cur_items = []
            else:
                cur_items = []
            for it in cur_items:
                if it["id"] in swapped and swapped[it["id"]] and (it.get("emoji") or SEEN_EMOJI_TEXT) == swapped[it["id"]]:
                    it["emoji"] = target_em
            if fallback_added and not any(
                it.get("id") == fallback_mid and (it.get("emoji") or SEEN_EMOJI_TEXT) == target_em
                for it in cur_items
            ):
                cur_items.append({"id": fallback_mid, "emoji": target_em, "ts": round(now_ts, 3)})
            last_it = cur_items[-1] if cur_items else None
            try:
                atomic_write_private(
                    pfile,
                    (json.dumps({
                        "message_id": last_it["id"] if last_it else "",
                        "message_ids": [it["id"] for it in cur_items],
                        "emoji": last_it["emoji"] if last_it else target_em,
                        "items": cur_items,
                        "ts": round(now_ts, 3),
                    }, ensure_ascii=False) + "\n").encode("utf-8"),
                    mode=0o600,
                )
            except OSError:
                pass
    last_mid = (
        fallback_mid
        if fallback_added
        else (targets[-1]["id"] if targets else (pending_items[-1]["id"] if pending_items else ""))
    )
    pres = write_presence_state(cfg, status_key, now=now_ts, reason=reason_val, message_id=last_mid)
    return {"ok": True, "status": status_key, "emoji": target_em, "updated": len(swapped), "presence": pres["text"]}


def write_typing_stop_signal(cfg, now_mono=None):
    """Write monotonic timestamp to typing-stop.ts (0600) so daemon keepalive halts immediately."""
    ts_val = time.monotonic() if now_mono is None else float(now_mono)
    try:
        atomic_write_private(_typing_stop_path(cfg), f"{ts_val:.6f}\n".encode("utf-8"), mode=0o600)
        return ts_val
    except OSError:
        return ts_val


def read_typing_stop_signal(cfg):
    pfile = _typing_stop_path(cfg)
    if not pfile or not os.path.isfile(pfile):
        return 0.0
    try:
        raw = open(pfile, "r", encoding="utf-8").read().strip()
        return float(raw) if raw else 0.0
    except Exception:
        return 0.0


def signal_reply_cleanup(cfg, request_fn=None, now_mono=None, sleep_fn=None, replace_thinking=True):
    """Stop active typing keepalive and clear pending receipts (replacing 💭 with 👌 when replace_thinking=True)."""
    write_typing_stop_signal(cfg, now_mono=now_mono)
    return clear_pending_seen(
        cfg,
        request_fn=request_fn,
        sleep_fn=sleep_fn,
        replace_thinking=replace_thinking,
    )


class TypingKeepalive:
    """Single lightweight background typing-keepalive loop (0.2s initial delay, every 7s, hard 25s ceiling)."""

    def __init__(
        self,
        interval_s=TYPING_KEEPALIVE_INTERVAL_S,
        max_secs=TYPING_KEEPALIVE_MAX_S,
        typing_fn=None,
        initial_delay_s=TYPING_KEEPALIVE_INITIAL_DELAY_S,
    ):
        self.interval_s = max(0.02, float(interval_s))
        self.max_secs = max(self.interval_s, float(max_secs))
        self.initial_delay_s = max(0.0, float(initial_delay_s))
        self._typing_fn = typing_fn
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._active = False
        self._has_fired = False
        self._cfg = None
        self._started_mono = 0.0
        self._last_fire_mono = 0.0
        self._thread = None

    def _fire(self, cfg):
        try:
            if self._typing_fn is not None:
                self._typing_fn(cfg)
            else:
                trigger_typing(cfg, timeout=2.5, background=False)
        except Exception:
            pass

    def start_or_reset(self, cfg):
        now_m = time.monotonic()
        fire_now = self.initial_delay_s <= 0.0
        with self._lock:
            self._cfg = cfg
            self._started_mono = now_m
            self._has_fired = fire_now
            self._last_fire_mono = now_m if fire_now else 0.0
            self._active = True
            need_thread = self._thread is None or not self._thread.is_alive()
            if need_thread:
                self._thread = threading.Thread(target=self._run, name="discord-typing-keepalive", daemon=True)
                self._thread.start()
            self._wake.set()
        if fire_now:
            # Immediate first typing indicator (non-blocking) when initial_delay_s == 0
            if self._typing_fn is not None:
                self._fire(cfg)
            else:
                trigger_typing(cfg, timeout=2.5, background=True)

    def stop(self):
        with self._lock:
            self._active = False
            self._wake.set()

    @property
    def active(self):
        with self._lock:
            return self._active

    def _run(self):
        base_step = min(0.25, max(0.01, self.interval_s / 4.0))
        poll_step = (
            min(0.1, base_step, max(0.01, self.initial_delay_s / 4.0))
            if self.initial_delay_s > 0.0
            else base_step
        )
        while True:
            self._wake.wait(poll_step)
            self._wake.clear()
            fire_cfg = None
            with self._lock:
                if not self._active or self._cfg is None:
                    return
                now_m = time.monotonic()
                if (now_m - self._started_mono) >= self.max_secs:
                    self._active = False
                    return
                if read_typing_stop_signal(self._cfg) >= self._started_mono:
                    self._active = False
                    return
                if not self._has_fired:
                    if (now_m - self._started_mono) >= self.initial_delay_s:
                        self._has_fired = True
                        self._last_fire_mono = now_m
                        fire_cfg = self._cfg
                elif (now_m - self._last_fire_mono) >= self.interval_s:
                    self._last_fire_mono = now_m
                    fire_cfg = self._cfg
            if fire_cfg is not None:
                self._fire(fire_cfg)


BUTTON_STYLE_MAP = {
    "primary": 1,
    "secondary": 2,
    "success": 3,
    "danger": 4,
    "link": 5,
}
LEAD_MARK_ACTIONS = ("sent", "replied", "won", "skip", "vendor")


def parse_button_spec(spec):
    """Parse --button 'label|style|custom_id' (or 'label|link||url' / 'label|link|url') into a Discord button dict."""
    raw = str(spec or "").strip()
    if not raw or "|" not in raw:
        raise ValueError(f"invalid --button spec '{spec}' (expected 'label|style|custom_id')")
    parts = [p.strip() for p in raw.split("|")]
    if len(parts) < 3 or len(parts) > 4:
        raise ValueError(f"invalid --button spec '{spec}' (expected 3 or 4 pipe-separated fields)")
    label = parts[0]
    style_name = parts[1].lower()
    if not label or len(label) > 80:
        raise ValueError(f"button label must be 1..80 chars in '{spec}'")
    if style_name not in BUTTON_STYLE_MAP:
        raise ValueError(f"invalid button style '{parts[1]}' (allowed: primary, secondary, success, danger, link)")
    style_int = BUTTON_STYLE_MAP[style_name]
    if style_name == "link":
        url = parts[3] if len(parts) == 4 else parts[2]
        if not url or not url.startswith(("https://", "http://")):
            raise ValueError(f"link button requires http(s) URL in '{spec}'")
        return {"type": 2, "style": style_int, "label": label, "url": url}
    if len(parts) != 3:
        raise ValueError(f"non-link button expects exactly 3 fields 'label|style|custom_id' in '{spec}'")
    custom_id = parts[2]
    if not custom_id or len(custom_id) > 100:
        raise ValueError(f"button custom_id must be 1..100 chars in '{spec}'")
    return {"type": 2, "style": style_int, "label": label, "custom_id": custom_id}


def build_button_components(button_specs):
    """Wrap parsed button dicts into Discord Action Rows (type=1, max 5 buttons/row, max 5 rows)."""
    buttons = [parse_button_spec(s) if isinstance(s, str) else dict(s) for s in (button_specs or [])]
    if not buttons:
        return []
    if len(buttons) > 25:
        raise ValueError(f"Discord allows at most 25 buttons (5 rows x 5), got {len(buttons)}")
    rows = []
    for i in range(0, len(buttons), 5):
        rows.append({"type": 1, "components": buttons[i : i + 5]})
    return rows


def validate_components_payload(components):
    if not isinstance(components, list) or not components or len(components) > 5:
        raise ValueError("components must be a non-empty JSON list of 1..5 Action Rows")
    for idx, row in enumerate(components):
        if not isinstance(row, dict) or row.get("type") != 1:
            raise ValueError(f"components[{idx}] must be an Action Row object with type=1")
        inner = row.get("components")
        if not isinstance(inner, list) or not inner or len(inner) > 5:
            raise ValueError(f"components[{idx}].components must contain 1..5 components")
    return components


BUTTON_EMOJI_RE = re.compile(
    r"[\u2300-\u23ff\u2600-\u27bf\U0001f000-\U0001faff\ufe0f\u200d✓✔✗✘]"
)


def _strip_button_emojis(label):
    """Strip emojis/dingbats/checkmarks from a button label to guarantee clean plain text."""
    return " ".join(BUTTON_EMOJI_RE.sub("", str(label or "")).split()).strip()


def _has_button_emoji(label):
    return bool(BUTTON_EMOJI_RE.search(str(label or "")))


def parse_hex_color(raw):
    """Parse hex color (#89b4fa / 0x89b4fa / 89b4fa) and enforce cold Catppuccin Mocha palette (zero orange)."""
    s = str(raw or "").strip().lower()
    if s.startswith("#"):
        s = s[1:]
    elif s.startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9a-f]{6}", s):
        raise ValueError(f"invalid hex color '{raw}' (expected 6 hex digits like #89b4fa)")
    val = int(s, 16)
    if val == FORBIDDEN_ORANGE_COLOR:
        raise ValueError("orange is forbidden (Catppuccin Mocha cold palette only)")
    return val


def validate_dynamic_modal_spec(spec):
    """Validate an on-the-fly dynamic modal JSON definition (1..5 fields, strict Discord limits)."""
    if not isinstance(spec, dict):
        raise ValueError("modal spec must be a JSON object")
    custom_id = str(spec.get("custom_id") or "").strip()
    if not custom_id or len(custom_id) > 100:
        raise ValueError("modal custom_id must be 1..100 chars")
    title = str(spec.get("title") or "").strip()
    if not title or len(title) > 45:
        raise ValueError("modal title must be 1..45 chars")
    raw_fields = spec.get("fields")
    if not isinstance(raw_fields, list) or not (1 <= len(raw_fields) <= 5):
        raise ValueError("modal fields must be a list of 1..5 items")
    seen_fids = set()
    norm_fields = []
    for idx, fld in enumerate(raw_fields):
        if not isinstance(fld, dict):
            raise ValueError(f"modal fields[{idx}] must be an object")
        fid = str(fld.get("custom_id") or "").strip()
        if not fid or len(fid) > 100:
            raise ValueError(f"modal fields[{idx}].custom_id must be 1..100 chars")
        if fid in seen_fids:
            raise ValueError(f"duplicate modal field custom_id '{fid}'")
        seen_fids.add(fid)
        flabel = str(fld.get("label") or "").strip()
        if not flabel or len(flabel) > 45:
            raise ValueError(f"modal fields[{idx}].label must be 1..45 chars")
        raw_style = fld.get("style", "short")
        if raw_style in ("short", 1, "1"):
            style_int = 1
        elif raw_style in ("paragraph", 2, "2"):
            style_int = 2
        else:
            raise ValueError(f"modal fields[{idx}].style must be 'short' or 'paragraph' (got '{raw_style}')")
        required = bool(fld.get("required", True))
        placeholder = str(fld.get("placeholder") or "")
        if len(placeholder) > 100:
            raise ValueError(f"modal fields[{idx}].placeholder must be <= 100 chars")
        value = str(fld.get("value") or "")
        if len(value) > 4000:
            raise ValueError(f"modal fields[{idx}].value must be <= 4000 chars")
        norm_fields.append({
            "custom_id": fid,
            "label": flabel,
            "style": style_int,
            "required": required,
            "placeholder": placeholder,
            "value": value,
        })
    return {"custom_id": custom_id, "title": title, "fields": norm_fields}


def _load_json_registry(path):
    if not path or not os.path.isfile(path):
        return {}
    try:
        obj = json.loads(open(path, "r", encoding="utf-8").read())
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def register_dynamic_modals(specs, registry_path, ttl_s=DYNAMIC_MODAL_TTL_S, now=None):
    """Validate and atomically register dynamic modals (mode 0600) while auto-pruning expired entries."""
    now_ts = float(now if now is not None else time.time())
    validated = [validate_dynamic_modal_spec(s) for s in (specs or [])]
    if not validated:
        return []
    with _locked_registry(registry_path):
        reg = _load_json_registry(registry_path)
        pruned = {
            k: v for k, v in reg.items()
            if isinstance(v, dict) and float(v.get("expires_ts") or 0) > now_ts
        }
        for sp in validated:
            pruned[sp["custom_id"]] = {
                "spec": sp,
                "created_ts": now_ts,
                "expires_ts": now_ts + float(ttl_s),
            }
        atomic_write_private(registry_path, (json.dumps(pruned, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return validated


def lookup_dynamic_modal(custom_id, registry_path, now=None):
    """Look up a non-expired dynamic modal definition; returns validated spec dict or None."""
    cid = str(custom_id or "").strip()
    if not cid:
        return None
    now_ts = float(now if now is not None else time.time())
    reg = _load_json_registry(registry_path)
    entry = reg.get(cid)
    if not isinstance(entry, dict):
        return None
    if float(entry.get("expires_ts") or 0) <= now_ts:
        return None
    spec = entry.get("spec")
    if not isinstance(spec, dict):
        return None
    try:
        return validate_dynamic_modal_spec(spec)
    except ValueError:
        return None


def build_dynamic_modal_callback(spec):
    """Build Discord interaction callback type 9 (MODAL) from a validated dynamic modal spec."""
    norm = validate_dynamic_modal_spec(spec)
    rows = [
        _text_input_row(
            f["custom_id"],
            f["label"],
            style=f["style"],
            required=f["required"],
            placeholder=f.get("placeholder", ""),
            value=f.get("value", ""),
        )
        for f in norm["fields"]
    ]
    return {
        "type": 9,
        "data": {
            "custom_id": norm["custom_id"],
            "title": norm["title"],
            "components": rows,
        },
    }


def _validate_select_menu_obj(obj):
    """Validate and normalize a String Select Menu (type=3) dict into a Discord Action Row (zero emojis)."""
    if not isinstance(obj, dict):
        raise ValueError("select spec must be a JSON object")
    if obj.get("type") == 1 and isinstance(obj.get("components"), list) and len(obj["components"]) == 1:
        obj = obj["components"][0]
        if not isinstance(obj, dict):
            raise ValueError("select Action Row component must be an object")
    custom_id = str(obj.get("custom_id") or "").strip()
    if not custom_id or len(custom_id) > 100:
        raise ValueError("select custom_id must be 1..100 chars")
    placeholder = str(obj.get("placeholder") or "").strip()
    if len(placeholder) > 150:
        raise ValueError("select placeholder must be <= 150 chars")
    if placeholder and _has_button_emoji(placeholder):
        raise ValueError(f"emojis are forbidden in select placeholder '{placeholder}'")
    raw_opts = obj.get("options")
    if not isinstance(raw_opts, list) or not (1 <= len(raw_opts) <= 25):
        raise ValueError("select options must contain 1..25 items")
    seen_vals = set()
    norm_opts = []
    for idx, opt in enumerate(raw_opts):
        if not isinstance(opt, dict):
            raise ValueError(f"select options[{idx}] must be an object")
        lbl = str(opt.get("label") or "").strip()
        val = str(opt.get("value") or "").strip()
        desc = str(opt.get("description") or "").strip()
        if not lbl or len(lbl) > 100:
            raise ValueError(f"select options[{idx}].label must be 1..100 chars")
        if _has_button_emoji(lbl):
            raise ValueError(f"emojis are forbidden in select label '{lbl}'")
        if not val or len(val) > 100:
            raise ValueError(f"select options[{idx}].value must be 1..100 chars")
        if val in seen_vals:
            raise ValueError(f"duplicate select option value '{val}'")
        seen_vals.add(val)
        if len(desc) > 100:
            raise ValueError(f"select options[{idx}].description must be <= 100 chars")
        if desc and _has_button_emoji(desc):
            raise ValueError(f"emojis are forbidden in select description '{desc}'")
        item = {"label": lbl, "value": val}
        if desc:
            item["description"] = desc
        norm_opts.append(item)
    min_v = int(obj.get("min_values", 1))
    max_v = int(obj.get("max_values", 1))
    if min_v < 0 or max_v < 1 or min_v > max_v or max_v > len(norm_opts) or max_v > 25:
        raise ValueError(f"invalid select min_values={min_v}/max_values={max_v} for {len(norm_opts)} options")
    comp = {
        "type": 3,
        "custom_id": custom_id,
        "options": norm_opts,
        "min_values": min_v,
        "max_values": max_v,
    }
    if placeholder:
        comp["placeholder"] = placeholder
    return {"type": 1, "components": [comp]}


def parse_select_spec(spec):
    """Parse --select 'custom_id|placeholder|label1=val1[:desc1];label2=val2[:desc2]' into an Action Row."""
    if not isinstance(spec, str) or "|" not in spec:
        raise ValueError(f"invalid --select spec '{spec}' (expected 'custom_id|placeholder|label=val[:desc];...')")
    parts = [p.strip() for p in spec.split("|")]
    if len(parts) not in (3, 4, 5):
        raise ValueError(f"invalid --select spec '{spec}' (expected 3..5 pipe-separated fields)")
    custom_id, placeholder, opts_raw = parts[0], parts[1], parts[2]
    if not opts_raw:
        raise ValueError(f"select options cannot be empty in '{spec}'")
    options = []
    for raw_item in opts_raw.split(";"):
        item = raw_item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"select option '{item}' missing '=' (expected label=value[:desc])")
        lbl, rest = item.split("=", 1)
        if ":" in rest:
            val, desc = rest.split(":", 1)
        else:
            val, desc = rest, ""
        opt_obj = {"label": lbl.strip(), "value": val.strip()}
        if desc.strip():
            opt_obj["description"] = desc.strip()
        options.append(opt_obj)
    obj = {"custom_id": custom_id, "placeholder": placeholder, "options": options}
    if len(parts) >= 4 and parts[3]:
        obj["min_values"] = int(parts[3])
    if len(parts) >= 5 and parts[4]:
        obj["max_values"] = int(parts[4])
    return _validate_select_menu_obj(obj)


def build_combined_components(buttons=None, selects=None, select_jsons=None, components_json_raw=None, components_file=None):
    """Build combined Discord Action Rows (max 5 rows) from buttons, select menus, or raw components JSON."""
    if components_file is not None:
        if not os.path.isfile(components_file):
            raise ValueError(f"components file not found: {components_file}")
        return validate_components_payload(json.loads(open(components_file, "r", encoding="utf-8").read()))
    if components_json_raw is not None:
        return validate_components_payload(json.loads(components_json_raw))
    rows = []
    for s_spec in (selects or []):
        rows.append(parse_select_spec(s_spec))
    for s_json in (select_jsons or []):
        parsed = json.loads(s_json) if isinstance(s_json, str) else s_json
        rows.append(_validate_select_menu_obj(parsed))
    if buttons:
        rows.extend(build_button_components(buttons))
    if not rows:
        return None
    if len(rows) > 5:
        raise ValueError(f"Discord allows at most 5 Action Rows total, got {len(rows)}")
    return rows


def parse_embed_field_spec(spec):
    """Parse --field 'name|value' or 'name|value|inline' into a redacted Discord embed field dict."""
    if not isinstance(spec, str) or "|" not in spec:
        raise ValueError(f"invalid --field spec '{spec}' (expected 'name|value' or 'name|value|inline')")
    parts = spec.split("|")
    name = parts[0].strip()
    inline = False
    if len(parts) >= 3:
        flag = parts[-1].strip().lower()
        if flag in ("inline", "true", "1"):
            inline = True
            value = "|".join(parts[1:-1]).strip()
        elif flag in ("block", "false", "0"):
            inline = False
            value = "|".join(parts[1:-1]).strip()
        else:
            value = "|".join(parts[1:]).strip()
    else:
        value = parts[1].strip()
    if not name or not value:
        raise ValueError(f"invalid --field spec '{spec}' (name and value must be non-empty)")
    return {
        "name": redact_secrets(name)[:256],
        "value": redact_secrets(value)[:1024],
        "inline": inline,
    }


def normalize_embed_fields(fields):
    """Normalize up to 10 Discord embed fields with 256/1024 char caps and secret redaction."""
    if not fields:
        return []
    out = []
    for item in fields:
        if isinstance(item, str):
            f = parse_embed_field_spec(item)
        elif isinstance(item, dict):
            name = redact_secrets(str(item.get("name") or "")).strip()[:256]
            value = redact_secrets(str(item.get("value") or "")).strip()[:1024]
            if not name or not value:
                raise ValueError("embed field name and value must be non-empty")
            f = {"name": name, "value": value, "inline": bool(item.get("inline", False))}
        else:
            raise ValueError("embed field must be a dict or 'name|value[|inline]' string")
        out.append(f)
        if len(out) >= 10:
            break
    return out


def _sanitize_model_name(raw_model):
    """Sanitize and bound a model display identifier; omit malformed or secret-bearing values cleanly."""
    if not isinstance(raw_model, str):
        return ""
    raw = raw_model.strip()
    if not raw or len(raw) > 120:
        return ""
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        return ""
    collapsed = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", raw).split()).strip()
    if not collapsed:
        return ""
    redacted = redact_secrets(collapsed)
    if redacted != collapsed or "[REDACTED" in redacted:
        return ""
    if PROGRESS_MODEL_SECRET_HINT_RE.search(collapsed):
        return ""
    if "://" in collapsed.lower() or "=" in collapsed or collapsed.startswith("/"):
        return ""
    no_emoji = _sanitize_progress_text(_strip_button_emojis(collapsed))
    cleaned = PROGRESS_MODEL_ALLOWED_RE.sub("", no_emoji)
    cleaned = " ".join(cleaned.split()).strip(" .:-/·")
    if not cleaned or not any(ch.isalnum() for ch in cleaned):
        return ""
    return cleaned[:PROGRESS_MODEL_MAX_CHARS].rstrip(" .:-/·")


def _is_generic_model_hint(model_name):
    return str(model_name or "").strip().lower() in PROGRESS_MODEL_GENERIC_HINTS


def _format_model_display_name(raw_model):
    """Format sanitized model identifier for clean display (e.g. 'gemini-helium-high' -> 'Gemini Helium (High)')."""
    cleaned = _sanitize_model_name(raw_model)
    if not cleaned:
        return ""
    m = PROGRESS_MODEL_SLUG_RE.match(cleaned)
    if m:
        stem, effort = m.group(1), m.group(2)
        words = [w.capitalize() if not w.isdigit() else w for w in stem.split("-") if w]
        if words:
            formatted = f"{' '.join(words)} ({PROGRESS_MODEL_EFFORT_LABELS[effort]})"
            return formatted[:PROGRESS_MODEL_MAX_CHARS].rstrip(" .:-/·")
    return cleaned


def _resolve_effective_model(
    explicit_model="",
    existing_model="",
    detected_transcript_model="",
    detected_pane_model="",
):
    """Pick highest-fidelity sanitized display model: transcript ground-truth > explicit > existing > pane argv."""
    tr_m = _format_model_display_name(detected_transcript_model)
    if tr_m:
        return tr_m
    exp_m = _format_model_display_name(explicit_model)
    cur_m = _format_model_display_name(existing_model)
    pane_m = _format_model_display_name(detected_pane_model)
    if exp_m:
        if cur_m and _is_generic_model_hint(exp_m) and not _is_generic_model_hint(cur_m):
            return cur_m
        if pane_m and _is_generic_model_hint(exp_m) and not _is_generic_model_hint(pane_m):
            return pane_m
        return exp_m
    if cur_m:
        if pane_m and _is_generic_model_hint(cur_m) and not _is_generic_model_hint(pane_m):
            return pane_m
        return cur_m
    return pane_m


def build_progress_embed(title, state, detail="", steps=None, step_done=0, elapsed_s=None, fields=None, spinner_frame=None, model=""):
    """Build a polished cold Catppuccin Mocha live progress card embed (ZERO orange, secret-redacted, <=5800 total chars)."""
    st = str(state or "").strip().lower()
    if st not in PROGRESS_STATES:
        raise ValueError(f"invalid progress state '{state}' (allowed: {', '.join(PROGRESS_STATES.keys())})")
    meta = PROGRESS_STATES[st]
    safe_title = redact_secrets(str(title or ""))
    clean_title = _strip_button_emojis(safe_title) or safe_title.strip() or "Task"
    step_list = [
        _strip_button_emojis(redact_secrets(str(s)))
        for s in (steps or [])
        if _strip_button_emojis(redact_secrets(str(s)))
    ]
    total = len(step_list)
    done_n = max(0, int(step_done or 0))
    if st == "done" and total:
        done_n = total
    elif total:
        done_n = min(done_n, total)

    if st == "working" and isinstance(spinner_frame, int) and not isinstance(spinner_frame, bool):
        leading_icon = PROGRESS_SPINNER_FRAMES[spinner_frame % len(PROGRESS_SPINNER_FRAMES)]
    else:
        leading_icon = meta["icon"]

    clean_model = _format_model_display_name(model)
    author_parts = [f"{leading_icon} {meta['label']}"]
    if total:
        author_parts.append(f"{done_n}/{total}")
    if clean_model:
        author_parts.append(clean_model)
    author_name = " · ".join(author_parts)

    sections = []
    if step_list:
        step_lines = []
        for idx, st_txt in enumerate(step_list):
            if st == "done" or idx < done_n:
                step_lines.append(f"✓  {st_txt}")
            elif idx == done_n:
                if st == "failed":
                    step_lines.append(f"✕  **{st_txt}**")
                elif st == "verifying":
                    step_lines.append(f"◎  **{st_txt}**")
                else:
                    step_lines.append(f"◉  **{st_txt}**")
            else:
                step_lines.append(f"○  {st_txt}")
        sections.append("\n\n".join(step_lines))

    safe_detail = redact_secrets(str(detail or ""))
    detail_lines = [f"> {ln.strip()}" for ln in safe_detail.splitlines() if ln.strip()]
    if detail_lines:
        sections.append("\n".join(detail_lines))

    now_hms = datetime.now().astimezone().strftime("%H:%M:%S")
    if elapsed_s is not None and float(elapsed_s) >= 0:
        sec = int(float(elapsed_s))
        dur = f"{sec}s" if sec < 60 else f"{sec // 60}m{sec % 60}s"
        footer_text = f"耗時 {dur} · {now_hms} 更新"
    else:
        footer_text = f"{now_hms} 更新"

    author_s = author_name[:256]
    title_s = clean_title[:256]
    desc_s = ("\n\n".join(sections) or f"{meta['icon']} {meta['label']}")[:4000]
    norm_fields = normalize_embed_fields(fields)

    # Enforce Discord's 6000-char aggregate embed limit safely (<= 5800 chars)
    overhead = len(author_s) + len(title_s) + len(footer_text)
    max_total = 5800
    if overhead + len(desc_s) + sum(len(f["name"]) + len(f["value"]) for f in norm_fields) > max_total:
        budget_for_fields = max(0, max_total - overhead - min(len(desc_s), 2000))
        if overhead + len(desc_s) + sum(len(f["name"]) + len(f["value"]) for f in norm_fields) > max_total:
            if len(desc_s) > 2000:
                desc_s = desc_s[:1999].rstrip() + "…"
            trimmed_fields = []
            used_f = 0
            for f in norm_fields:
                name_len = len(f["name"])
                rem = budget_for_fields - used_f - name_len
                if rem < 16:
                    break
                val = f["value"]
                if len(val) > rem:
                    val = val[: max(1, rem - 1)].rstrip() + "…"
                trimmed_fields.append({"name": f["name"], "value": val, "inline": f["inline"]})
                used_f += name_len + len(val)
            norm_fields = trimmed_fields

    embed = {
        "author": {"name": author_s},
        "title": title_s,
        "description": desc_s,
        "color": meta["color"],
        "footer": {"text": footer_text},
    }
    if norm_fields:
        embed["fields"] = norm_fields
    return embed


def load_progress_cards(registry_path, now=None):
    now_ts = float(now if now is not None else time.time())
    reg = _load_json_registry(registry_path)
    return {
        k: v for k, v in reg.items()
        if isinstance(v, dict) and (now_ts - float(v.get("updated_ts") or v.get("created_ts") or 0)) <= PROGRESS_CARD_TTL_S
    }


def save_progress_cards(cards, registry_path, now=None):
    now_ts = float(now if now is not None else time.time())
    pruned = {
        k: v for k, v in (cards or {}).items()
        if isinstance(v, dict) and (now_ts - float(v.get("updated_ts") or v.get("created_ts") or 0)) <= PROGRESS_CARD_TTL_S
    }
    atomic_write_private(registry_path, (json.dumps(pruned, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return pruned


def _sanitize_progress_text(text):
    """Redact secrets and strip/replace cheap cartoon emojis for monochrome progress cards."""
    out = redact_secrets(str(text or ""))
    out = out.replace("✅", "✓").replace("❌", "✕")
    for bad in ("⚡", "🔎", "▫️", "█", "░", "~~"):
        out = out.replace(bad, "")
    return out


def _cap_snapshot_payload(activity_lines, checklist_lines, max_total_chars=700):
    """Redact, sanitize, cap <= 700 chars, and compute deterministic hash for live snapshots."""
    clean_chk = []
    for item in checklist_lines or []:
        s = _sanitize_progress_text(" ".join(str(item).split())).strip()
        if s:
            clean_chk.append(s[:140])
    if len(clean_chk) > 6:
        active_idx = next((idx for idx, x in enumerate(clean_chk) if x.startswith(("◉", "◎", "✕"))), -1)
        if active_idx >= 0:
            start = max(0, active_idx - 2)
            end = min(len(clean_chk), start + 6)
            start = max(0, end - 6)
            clean_chk = clean_chk[start:end]
        else:
            clean_chk = clean_chk[-6:]

    clean_act = []
    for ln in activity_lines or []:
        s = _sanitize_progress_text(" ".join(str(ln).split())).strip()
        if s:
            clean_act.append(s[:160])
    clean_act = clean_act[-5:]

    chk_text = "\n".join(clean_chk)
    act_budget = max(120, max_total_chars - (len(chk_text) + (2 if chk_text else 0)))
    act_kept = []
    used = 0
    for ln in reversed(clean_act):
        need = len(ln) + (1 if act_kept else 0)
        if used + need > act_budget:
            if not act_kept and act_budget > 20:
                act_kept.append(ln[: act_budget - 1] + "…")
            break
        act_kept.append(ln)
        used += need
    act_kept.reverse()
    activity = "\n".join(act_kept)

    combined = (activity + ("\n" if activity and clean_chk else "") + "\n".join(clean_chk)).strip()
    if len(combined) > max_total_chars:
        if activity:
            overflow = len(combined) - max_total_chars
            activity = activity[: max(0, len(activity) - overflow - 1)].rstrip() + "…" if overflow < len(activity) else ""
        combined = (activity + ("\n" if activity and clean_chk else "") + "\n".join(clean_chk)).strip()[:max_total_chars]

    if not combined:
        return {"activity": "", "checklist": [], "raw_hash": ""}
    raw_hash = hashlib.sha256((activity + "\n---\n" + "\n".join(clean_chk)).encode("utf-8")).hexdigest()[:16]
    return {"activity": activity, "checklist": clean_chk, "raw_hash": raw_hash}


_TMUX_CHROME_RE = re.compile(
    r"^\s*(?:[─━═┄┈┌┐└┘├┤┬┴┼│\s]+|.*?\besc to cancel\b.*|.*?\?\s*for shortcuts\b.*|"
    r"[>❯]\s*|(?:Gemini|Claude|GPT)\b.*·\s*(?:high|medium|low|flash|pro)\b.*)\s*$",
    re.IGNORECASE,
)
_TMUX_BRAILLE_PREFIX_RE = re.compile(r"^[\u2800-\u28ff]+\s*")
_TMUX_TOOL_MARKER_RE = re.compile(
    r"^\s*[●○◎◉]\s+(?:Ran|Edited|Explored|Read|Wrote|Searched|Running|Thought for|Thinking|Checked|Listed|Grepped|Deleted|Created|Built|Tested|Called|Invoked)\b"
)
_TMUX_CHECKLIST_RE = re.compile(r"^\s*(?:(⎿)\s*|(\s{2,}))([✓✔●◉◎○✕✗])\s+(.+)$")


def extract_tmux_live_snapshot(capture_text):
    """Parse tmux capture-pane text into redacted, monochrome live activity + checklist <= 700 chars."""
    if not capture_text:
        return {"activity": "", "checklist": [], "raw_hash": ""}
    cleaned = ANSI_ESCAPE_RE.sub("", str(capture_text)).replace("\r", "")
    raw_lines = [ln.rstrip() for ln in cleaned.splitlines()]

    # Find the latest checklist block (indented or prefixed with ⎿)
    checklist_blocks = []
    cur_block = []
    cur_indices = set()
    for idx, raw in enumerate(raw_lines):
        if _TMUX_TOOL_MARKER_RE.match(raw):
            if cur_block:
                checklist_blocks.append((cur_block, cur_indices))
                cur_block, cur_indices = [], set()
            continue
        m = _TMUX_CHECKLIST_RE.match(raw)
        if m and (m.group(1) or len(raw) - len(raw.lstrip(" ")) >= 2):
            glyph = m.group(3)
            if glyph in ("✓", "✔"):
                g_norm = "✓"
            elif glyph in ("●", "◉"):
                g_norm = "◉"
            elif glyph in ("✕", "✗"):
                g_norm = "✕"
            elif glyph == "◎":
                g_norm = "◎"
            else:
                g_norm = "○"
            item_txt = m.group(4).strip()
            if item_txt:
                cur_block.append(f"{g_norm} {item_txt}")
                cur_indices.add(idx)
        else:
            if cur_block and raw.strip():
                checklist_blocks.append((cur_block, cur_indices))
                cur_block, cur_indices = [], set()
    if cur_block:
        checklist_blocks.append((cur_block, cur_indices))

    latest_checklist = checklist_blocks[-1][0] if checklist_blocks else []
    latest_chk_indices = checklist_blocks[-1][1] if checklist_blocks else set()

    activity_lines = []
    for idx, raw in enumerate(raw_lines):
        if idx in latest_chk_indices:
            continue
        stripped = raw.strip()
        if not stripped or _TMUX_CHROME_RE.match(raw):
            continue
        if stripped.startswith("─") and stripped.endswith("─"):
            continue
        norm = _TMUX_BRAILLE_PREFIX_RE.sub("", stripped).strip()
        norm = re.sub(r"\s*\(ctrl\+o to expand\)\s*$", "", norm).strip()
        if not norm:
            continue
        activity_lines.append(norm)

    # Prefer recent tool/thought/step markers if present; otherwise keep latest clean lines
    priority_lines = [
        ln for ln in activity_lines
        if ln.startswith(("● ", "○ ", "◉ ", "◎ ", "Thought for ")) or "steps ·" in ln
    ]
    chosen_act = priority_lines[-5:] if priority_lines else activity_lines[-5:]
    return _cap_snapshot_payload(chosen_act, latest_checklist, max_total_chars=700)


def capture_tmux_pane(target, timeout=3.0):
    """Capture last 60 lines of a tmux pane safely without raising."""
    tgt = str(target or "").strip()
    if not tgt:
        return ""
    try:
        r = subprocess.run(
            ["tmux", "capture-pane", "-p", "-J", "-t", tgt, "-S", "-60"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""


def _unquote_transcript_arg(val):
    """Decode protobuf-style JSON-quoted string args in Antigravity transcript.jsonl."""
    if isinstance(val, str):
        s = val.strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            try:
                dec = json.loads(s)
                if isinstance(dec, str):
                    return dec
            except Exception:
                return s[1:-1]
        return s
    return val


def _format_transcript_tool_call(tc):
    """Extract concise activity line or checklist items from one transcript tool_call dict."""
    if not isinstance(tc, dict):
        return None, None
    name = str(tc.get("name") or "").strip()
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    if not name:
        return None, None

    if name == "run_command":
        summary = _unquote_transcript_arg(args.get("toolSummary") or "")
        if not summary:
            cmd = _unquote_transcript_arg(args.get("CommandLine") or "")
            summary = " ".join(str(cmd).split())[:72]
        return (f"● Run: {summary}" if summary else "● Run command"), None

    if name in ("edit_file", "write_file", "read_file"):
        fpath = str(_unquote_transcript_arg(args.get("Path") or args.get("TargetFile") or "") or "")
        base = os.path.basename(fpath.rstrip("/")) or fpath
        verb = {"edit_file": "Edit", "write_file": "Write", "read_file": "Read"}[name]
        return (f"● {verb} {base}" if base else f"● {verb}"), None

    if name == "update_steps":
        raw_steps = args.get("steps")
        if isinstance(raw_steps, str):
            try:
                raw_steps = json.loads(raw_steps)
            except Exception:
                raw_steps = None
        if isinstance(raw_steps, list):
            status_glyph = {
                "done": "✓",
                "in_progress": "◉",
                "failed": "✕",
                "skipped": "○",
                "pending": "○",
            }
            chk = []
            done_cnt = 0
            for st_item in raw_steps:
                if not isinstance(st_item, dict):
                    continue
                st_title = str(_unquote_transcript_arg(st_item.get("title") or "") or "").strip()
                st_status = str(_unquote_transcript_arg(st_item.get("status") or "pending") or "pending").strip().lower()
                if st_status == "done":
                    done_cnt += 1
                if st_title:
                    chk.append(f"{status_glyph.get(st_status, '○')} {st_title}")
            act = f"● Steps {done_cnt}/{len(chk)}" if chk else "● Update steps"
            return act, chk
        return "● Update steps", None

    if name == "invoke_subagent":
        role = _unquote_transcript_arg(args.get("Role") or args.get("TypeName") or "")
        return (f"● Subagent: {role}" if role else "● Invoke subagent"), None

    if name == "call_mcp_tool":
        srv = _unquote_transcript_arg(args.get("ServerName") or "")
        tname = _unquote_transcript_arg(args.get("ToolName") or "")
        label = f"{srv}/{tname}".strip("/")
        return (f"● MCP: {label}" if label else "● MCP call"), None

    return f"● {name}", None


def _extract_model_from_process_args(args_str):
    """Extract --model / -m value from an AI CLI command line string; return '' if absent or non-AI CLI."""
    s = str(args_str or "").strip()
    if not s:
        return ""
    try:
        tokens = shlex.split(s)
    except ValueError:
        tokens = s.split()
    if not tokens:
        return ""
    idx = 0
    while idx < len(tokens):
        base = os.path.basename(tokens[idx].strip("'\""))
        if base == "env":
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or ("=" in tokens[idx] and not tokens[idx].startswith("-"))):
                idx += 1
            continue
        if base == "timeout":
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-k", "-s", "--kill-after", "--signal") and idx < len(tokens):
                    idx += 1
            if idx < len(tokens):
                idx += 1  # skip duration argument
            continue
        if base == "nice":
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if flag in ("-n", "--adjustment") and idx < len(tokens):
                    idx += 1
            continue
        if base == "stdbuf":
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                idx += 1
            continue
        if "=" in tokens[idx] and not tokens[idx].startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return ""
    cmd_base = os.path.basename(tokens[idx].strip("'\""))
    if cmd_base not in PROGRESS_AI_CLI_CMDS:
        return ""
    i = idx + 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("--model", "-m") and i + 1 < len(tokens):
            return _sanitize_model_name(tokens[i + 1])
        if tok.startswith("--model="):
            return _sanitize_model_name(tok.split("=", 1)[1])
        if tok.startswith("-m="):
            return _sanitize_model_name(tok.split("=", 1)[1])
        i += 1
    return ""


def extract_tmux_pane_model(target, timeout=1.5):
    """Best-effort extract --model/-m from AI CLI child processes of a tmux pane; returns '' if unclear."""
    tgt = str(target or "").strip()
    if not tgt:
        return ""
    try:
        r_pid = subprocess.run(
            ["tmux", "display-message", "-p", "-t", tgt, "#{pane_pid}"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        root_s = (r_pid.stdout or "").strip()
        if r_pid.returncode != 0 or not root_s.isdigit():
            return ""
        root_pid = int(root_s)
        r_ps = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,args="],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if r_ps.returncode != 0:
            return ""
    except Exception:
        return ""

    children = {}
    args_by_pid = {}
    for ln in r_ps.stdout.splitlines():
        parts = ln.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid = int(parts[0])
        ppid = int(parts[1])
        children.setdefault(ppid, []).append(pid)
        args_by_pid[pid] = parts[2]

    queue = [root_pid]
    seen = {root_pid}
    while queue:
        cur = queue.pop(0)
        m = _extract_model_from_process_args(args_by_pid.get(cur, ""))
        if m:
            return m
        for ch in children.get(cur, ()):
            if ch not in seen:
                seen.add(ch)
                queue.append(ch)
    return ""


def _extract_model_from_jsonl_text(text):
    """Return latest sanitized top-level model string from Antigravity transcript JSONL text."""
    latest = ""
    for line in str(text or "").splitlines():
        s = line.strip()
        if not s or not s.startswith("{") or '"model"' not in s:
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        raw_m = obj.get("model")
        if isinstance(raw_m, str):
            m = _sanitize_model_name(raw_m)
            if m:
                latest = m
    return latest


def extract_transcript_model(path, tail_bytes=262144, head_bytes=65536):
    """Read real executing model from Antigravity transcript.jsonl (tail first, head fallback)."""
    fpath = str(path or "").strip()
    if not fpath or not os.path.isfile(fpath):
        return ""
    try:
        with open(fpath, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - int(tail_bytes))
            prev_is_nl = True
            if start > 0:
                f.seek(start - 1)
                prev_is_nl = f.read(1) == b"\n"
            else:
                f.seek(0)
            raw = f.read()
        if start > 0 and not prev_is_nl:
            raw = raw.split(b"\n", 1)[1] if b"\n" in raw else b""
        model = _extract_model_from_jsonl_text(raw.decode("utf-8", errors="replace"))
        if model or start == 0:
            return model
        with open(fpath, "rb") as f:
            head_raw = f.read(int(head_bytes))
        return _extract_model_from_jsonl_text(head_raw.decode("utf-8", errors="replace"))
    except OSError:
        return ""


def extract_transcript_live_snapshot(path, tail_bytes=262144):
    """Safely read tail of a transcript JSONL file (aligning mid-file seek to line boundary) and extract snapshot + model."""
    fpath = str(path or "").strip()
    if not fpath or not os.path.isfile(fpath):
        return {"activity": "", "checklist": [], "raw_hash": ""}
    try:
        with open(fpath, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - int(tail_bytes))
            prev_is_nl = True
            if start > 0:
                f.seek(start - 1)
                prev_is_nl = f.read(1) == b"\n"
            else:
                f.seek(0)
            raw = f.read()
        if start > 0 and not prev_is_nl:
            raw = raw.split(b"\n", 1)[1] if b"\n" in raw else b""
    except OSError:
        return {"activity": "", "checklist": [], "raw_hash": ""}

    text = raw.decode("utf-8", errors="replace")
    activities = []
    latest_checklist = []
    latest_model = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        raw_m = obj.get("model")
        if isinstance(raw_m, str):
            m = _sanitize_model_name(raw_m)
            if m:
                latest_model = m
        tool_calls = obj.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                act, chk = _format_transcript_tool_call(tc)
                if act:
                    activities.append(act)
                if chk is not None:
                    latest_checklist = chk
        elif obj.get("name") and isinstance(obj.get("args"), dict):
            act, chk = _format_transcript_tool_call(obj)
            if act:
                activities.append(act)
            if chk is not None:
                latest_checklist = chk

    if not latest_model and start > 0:
        try:
            with open(fpath, "rb") as f:
                head_raw = f.read(65536)
            latest_model = _extract_model_from_jsonl_text(head_raw.decode("utf-8", errors="replace"))
        except OSError:
            pass

    snap = _cap_snapshot_payload(activities[-5:], latest_checklist, max_total_chars=700)
    if latest_model:
        snap["model"] = latest_model
    return snap


def format_live_snapshot_field(snap):
    """Format extracted live snapshot into a clean <= 950-char embed field value."""
    if not isinstance(snap, dict):
        return ""
    chk = [str(x).strip() for x in (snap.get("checklist") or []) if str(x).strip()]
    act = str(snap.get("activity") or "").strip()
    parts = []
    if chk:
        parts.append("\n".join(chk))
    if act:
        safe_act = act.replace("```", "'''")
        parts.append(f"```\n{safe_act}\n```")
    text = _sanitize_progress_text("\n".join(parts)).strip()
    if len(text) > 950:
        text = text[:946].rstrip()
        if text.count("```") % 2 == 1:
            text += "\n```"
    return text


def _combine_live_snapshots(pane_snap, file_snap):
    """Combine optional tmux + transcript snapshots into one redacted snapshot, preserving detected model."""
    has_pane = bool(pane_snap and pane_snap.get("raw_hash"))
    has_file = bool(file_snap and file_snap.get("raw_hash"))
    tr_model = str((file_snap or {}).get("model") or "").strip()
    if has_pane and not has_file:
        out = dict(pane_snap)
        if tr_model:
            out["model"] = tr_model
        return out
    if has_file and not has_pane:
        return file_snap
    if not has_pane and not has_file:
        out = {"activity": "", "checklist": [], "raw_hash": ""}
        if tr_model:
            out["model"] = tr_model
        return out
    act_lines = []
    if pane_snap.get("activity"):
        act_lines.extend(pane_snap["activity"].splitlines()[-3:])
    if file_snap.get("activity"):
        act_lines.extend(file_snap["activity"].splitlines()[-3:])
    chk = file_snap.get("checklist") or pane_snap.get("checklist") or []
    out = _cap_snapshot_payload(act_lines, chk, max_total_chars=700)
    if tr_model:
        out["model"] = tr_model
    return out


class ProgressWatcher:
    """Zero-LLM background watcher for live tmux/transcript progress card updates and sticky bottom glide."""

    def __init__(
        self,
        cfg,
        *,
        poll_s=PROGRESS_WATCH_POLL_S,
        min_patch_s=PROGRESS_WATCH_MIN_PATCH_S,
        heartbeat_s=PROGRESS_WATCH_HEARTBEAT_S,
        max_age_s=PROGRESS_WATCH_MAX_AGE_S,
        sticky_min_messages=PROGRESS_STICKY_MIN_MESSAGES,
        sticky_cooldown_s=PROGRESS_STICKY_COOLDOWN_S,
        patch_fn=None,
        send_fn=None,
        delete_fn=None,
        tmux_capture_fn=None,
        transcript_fn=None,
        pane_model_fn=None,
        time_fn=None,
        mono_fn=None,
    ):
        self.cfg = cfg
        self.poll_s = float(poll_s)
        self.min_patch_s = float(min_patch_s)
        self.heartbeat_s = float(heartbeat_s)
        self.max_age_s = float(max_age_s)
        self.sticky_min_messages = int(sticky_min_messages)
        self.sticky_cooldown_s = float(sticky_cooldown_s)
        self.patch_fn = patch_fn
        self.send_fn = send_fn
        self.delete_fn = delete_fn
        self.tmux_capture_fn = tmux_capture_fn or capture_tmux_pane
        self.transcript_fn = transcript_fn or extract_transcript_live_snapshot
        self.pane_model_fn = pane_model_fn or extract_tmux_pane_model
        self.time_fn = time_fn or time.time
        self.mono_fn = mono_fn or time.monotonic
        self._lock = threading.Lock()
        self._cards_state = {}
        self._own_repost_ids = set()
        self._own_repost_order = []
        self._pending_counts = {}
        self._pane_model_cache = {}

    def _record_own_repost_id(self, message_id):
        mid = str(message_id or "").strip()
        if not mid:
            return
        with self._lock:
            if mid not in self._own_repost_ids:
                self._own_repost_ids.add(mid)
                self._own_repost_order.append(mid)
                if len(self._own_repost_order) > 256:
                    evicted = self._own_repost_order.pop(0)
                    self._own_repost_ids.discard(evicted)

    def notify_channel_message(self, message_id):
        """Thread-safe counter increment on #chief MESSAGE_CREATE (ignoring own sticky repost IDs)."""
        mid = str(message_id or "").strip()
        if not mid:
            return
        with self._lock:
            if mid in self._own_repost_ids:
                return
            for rt in self._cards_state.values():
                if str(rt.get("message_id") or "") != mid:
                    rt["messages_after"] = int(rt.get("messages_after") or 0) + 1
            tracked_keys = set(self._cards_state.keys())

        # Also seed counts for active cards on disk not yet loaded into _cards_state
        cards_file = self.cfg.get("progress_cards_file")
        if cards_file and os.path.isfile(cards_file):
            try:
                cards = load_progress_cards(cards_file, now=float(self.time_fn()))
            except Exception:
                cards = {}
            if cards:
                with self._lock:
                    if mid in self._own_repost_ids:
                        return
                    for key, card in cards.items():
                        if key in tracked_keys or key in self._cards_state or not isinstance(card, dict):
                            continue
                        st_name = str(card.get("state") or "").strip().lower()
                        c_mid = str(card.get("message_id") or "").strip()
                        if st_name in ("working", "verifying") and c_mid.isdigit() and c_mid != mid:
                            pk = (key, c_mid)
                            self._pending_counts[pk] = int(self._pending_counts.get(pk) or 0) + 1

    @staticmethod
    def _extract_429_retry_after(exc):
        """Return Retry-After seconds if exc represents an HTTP 429 rate-limit, else None."""
        if isinstance(exc, DiscordHTTPError) and exc.code == 429:
            return max(0.5, float(exc.retry_after or 5.0))
        if isinstance(exc, urllib.error.HTTPError) and exc.code == 429:
            body_txt = ""
            try:
                body_txt = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            ra = _parse_retry_after(getattr(exc, "headers", None), body_txt)
            return max(0.5, float(ra or 5.0))
        msg = str(exc or "")
        if msg.startswith("HTTP 429"):
            ra = _parse_retry_after(None, msg.split(":", 1)[1].strip() if ":" in msg else "")
            return max(0.5, float(ra or 5.0))
        return None

    def _clear_expired_watch(self, key, expected_mid, now_ts):
        try:
            cards_file = self.cfg["progress_cards_file"]
            with _locked_registry(cards_file):
                fresh_cards = load_progress_cards(cards_file, now=now_ts)
                fresh = fresh_cards.get(key)
                if not isinstance(fresh, dict):
                    return
                if str(fresh.get("message_id") or "") != str(expected_mid):
                    return
                if str(fresh.get("state") or "").strip().lower() not in ("working", "verifying"):
                    return
                fresh["watch_pane"] = ""
                fresh["watch_file"] = ""
                fresh["sticky"] = False
                fresh_cards[key] = fresh
                save_progress_cards(fresh_cards, cards_file, now=now_ts)
        except Exception:
            pass

    def step(self):
        """Run one non-blocking watch + sticky-glide cycle across active progress cards."""
        cards_file = self.cfg.get("progress_cards_file")
        if not cards_file or not os.path.isfile(cards_file):
            with self._lock:
                self._cards_state.clear()
                self._pending_counts.clear()
            return 0
        if (
            self.patch_fn is None
            and self.send_fn is None
            and not (self.cfg.get("token") and self.cfg.get("channel_id"))
        ):
            return 0

        now_ts = float(self.time_fn())
        now_mono = float(self.mono_fn())
        cards = load_progress_cards(cards_file, now=now_ts)

        active_keys = set()
        patched_count = 0

        for key, card in list(cards.items()):
            if not isinstance(card, dict):
                continue
            st_name = str(card.get("state") or "").strip().lower()
            mid = str(card.get("message_id") or "").strip()
            watch_pane = str(card.get("watch_pane") or "").strip()
            watch_file = str(card.get("watch_file") or "").strip()
            is_watched = bool(watch_pane or watch_file)
            is_sticky = bool(card.get("sticky"))
            if st_name not in ("working", "verifying") or not mid.isdigit() or not (is_watched or is_sticky):
                continue

            created_ts = float(card.get("created_ts") or card.get("updated_ts") or now_ts)
            if (now_ts - created_ts) > self.max_age_s:
                self._clear_expired_watch(key, mid, now_ts)
                with self._lock:
                    self._cards_state.pop(key, None)
                    self._pending_counts.pop((key, mid), None)
                log_info(f"progress watcher stopped expired card key={key} (age>{int(self.max_age_s)}s)")
                continue

            active_keys.add(key)
            with self._lock:
                rt = self._cards_state.get(key)
                if rt is None or rt.get("message_id") != mid:
                    updated_ts = float(card.get("updated_ts") or created_ts)
                    since_upd_patch = max(0.0, min(self.min_patch_s, max(0.0, now_ts - updated_ts)))
                    since_upd_repost = max(0.0, min(self.sticky_cooldown_s, max(0.0, now_ts - updated_ts)))
                    pending_msgs = self._pending_counts.pop((key, mid), 0)
                    rt = {
                        "message_id": mid,
                        "last_hash": None,
                        "last_model": _format_model_display_name(card.get("model") or ""),
                        "last_patch_mono": now_mono - since_upd_patch,
                        "last_repost_mono": now_mono - since_upd_repost,
                        "messages_after": pending_msgs,
                        "spinner_frame": -1,
                        "backoff_until": 0.0,
                    }
                    self._cards_state[key] = rt
                backoff_until = rt["backoff_until"]
                messages_after = int(rt.get("messages_after") or 0)
                last_repost_mono = float(rt.get("last_repost_mono") or 0.0)
                last_patch_mono = float(rt.get("last_patch_mono") or 0.0)
                cur_last_hash = rt.get("last_hash")
                cur_last_model = str(rt.get("last_model") or "")
                cur_spinner = int(rt.get("spinner_frame", -1))

            if now_mono < backoff_until:
                continue

            card_model = str(card.get("model") or "").strip()
            tr_model = ""
            pane_model = ""
            if is_watched:
                pane_snap = extract_tmux_live_snapshot(self.tmux_capture_fn(watch_pane)) if watch_pane else None
                file_snap = self.transcript_fn(watch_file) if watch_file else None
                snap = _combine_live_snapshots(pane_snap, file_snap)
                snap_hash = str(snap.get("raw_hash") or "")
                tr_model = str(snap.get("model") or "").strip()
                if watch_pane and not tr_model and (not card_model or _is_generic_model_hint(card_model)):
                    cached = self._pane_model_cache.get(watch_pane)
                    if cached and (now_mono - cached[0]) < 15.0:
                        pane_model = cached[1]
                    else:
                        try:
                            pane_model = str(self.pane_model_fn(watch_pane) or "").strip()
                        except Exception:
                            pane_model = ""
                        self._pane_model_cache[watch_pane] = (now_mono, pane_model)
            else:
                snap = {"activity": "", "checklist": [], "raw_hash": ""}
                snap_hash = ""

            eff_model = _resolve_effective_model(
                existing_model=card_model,
                detected_transcript_model=tr_model,
                detected_pane_model=pane_model,
            )

            should_glide = (
                is_sticky
                and messages_after >= self.sticky_min_messages
                and (now_mono - last_repost_mono) >= self.sticky_cooldown_s
            )
            if should_glide:
                should_patch = False
            elif is_watched:
                since_patch = now_mono - last_patch_mono
                hash_changed = bool(snap_hash and snap_hash != cur_last_hash)
                model_changed = bool(eff_model and eff_model != cur_last_model)
                if (hash_changed or model_changed) and since_patch >= self.min_patch_s:
                    should_patch = True
                elif since_patch >= self.heartbeat_s:
                    should_patch = True
                else:
                    should_patch = False
            else:
                should_patch = False

            if not should_glide and not should_patch:
                continue

            # CRITICAL NO-CLOBBER INVARIANT: re-load disk state immediately before POST/PATCH
            fresh_ts = float(self.time_fn())
            fresh_cards = load_progress_cards(cards_file, now=fresh_ts)
            fresh = fresh_cards.get(key)
            if not isinstance(fresh, dict):
                with self._lock:
                    self._cards_state.pop(key, None)
                continue
            fresh_st = str(fresh.get("state") or "").strip().lower()
            fresh_mid = str(fresh.get("message_id") or "").strip()
            fresh_wp = str(fresh.get("watch_pane") or "").strip()
            fresh_wf = str(fresh.get("watch_file") or "").strip()
            fresh_watched = bool(fresh_wp or fresh_wf)
            fresh_sticky = bool(fresh.get("sticky"))
            if fresh_st not in ("working", "verifying") or fresh_mid != mid:
                with self._lock:
                    self._cards_state.pop(key, None)
                continue
            if should_glide and not fresh_sticky:
                should_glide = False
            if not should_glide and not fresh_watched:
                if not fresh_sticky:
                    with self._lock:
                        self._cards_state.pop(key, None)
                continue

            fresh_model = _resolve_effective_model(
                existing_model=str(fresh.get("model") or ""),
                detected_transcript_model=tr_model,
                detected_pane_model=pane_model,
            )

            next_frame = (cur_spinner + 1) % len(PROGRESS_SPINNER_FRAMES) if fresh_watched else None
            fresh_fields = normalize_embed_fields(fresh.get("fields") or [])
            base_fields = [f for f in fresh_fields if f.get("name") != PROGRESS_LIVE_FIELD_NAME]
            live_val = format_live_snapshot_field(snap) if fresh_watched else ""
            if live_val:
                merged_fields = base_fields[:9] + [
                    {"name": PROGRESS_LIVE_FIELD_NAME, "value": live_val, "inline": False}
                ]
            else:
                merged_fields = base_fields

            fresh_created = float(fresh.get("created_ts") or fresh_ts)
            elapsed_s = max(0, int(fresh_ts - fresh_created))
            embed = build_progress_embed(
                fresh.get("title") or key,
                fresh_st,
                detail=fresh.get("detail") or "",
                steps=fresh.get("steps") or [],
                step_done=int(fresh.get("step_done") or 0),
                elapsed_s=elapsed_s,
                fields=merged_fields,
                spinner_frame=next_frame,
                model=fresh_model,
            )
            payload = {"embeds": [embed]}

            if should_glide:
                fresh_components = fresh.get("components")
                if isinstance(fresh_components, list) and fresh_components:
                    payload["components"] = fresh_components
                post_url = f"{DISCORD_API}/channels/{self.cfg['channel_id']}/messages"
                try:
                    if self.send_fn is not None:
                        _, post_resp = self.send_fn(post_url, self.cfg.get("token"), payload)
                    else:
                        _, post_resp = discord_json_request(
                            "POST", post_url, token=self.cfg["token"], payload=payload, timeout=15
                        )
                    new_mid = str((post_resp or {}).get("id") or "").strip()
                    if not new_mid.isdigit():
                        raise RuntimeError("Discord did not return numeric message_id for sticky repost")
                except Exception as exc:
                    retry_after = self._extract_429_retry_after(exc)
                    with self._lock:
                        if retry_after is not None:
                            rt["backoff_until"] = now_mono + retry_after
                            log_info(f"progress watcher sticky HTTP 429 for key={key}, backing off {retry_after:.2f}s")
                        else:
                            rt["backoff_until"] = now_mono + max(self.sticky_cooldown_s, 5.0)
                            log_info(f"progress watcher sticky POST failed for key={key}: {redact_secrets(exc)}")
                    continue

                self._record_own_repost_id(new_mid)

                # Re-check disk state under lock after POST before replacing message_id or deleting old message
                post_ts = float(self.time_fn())
                aborted_orphan = False
                with _locked_registry(cards_file):
                    after_cards = load_progress_cards(cards_file, now=post_ts)
                    after_entry = after_cards.get(key)
                    if (
                        not isinstance(after_entry, dict)
                        or str(after_entry.get("state") or "").strip().lower() not in ("working", "verifying")
                        or str(after_entry.get("message_id") or "").strip() != mid
                    ):
                        aborted_orphan = True
                    else:
                        after_entry["message_id"] = new_mid
                        after_entry["updated_ts"] = post_ts
                        if fresh_model and fresh_model != str(after_entry.get("model") or ""):
                            after_entry["model"] = fresh_model
                        after_cards[key] = after_entry
                        save_progress_cards(after_cards, cards_file, now=post_ts)

                if aborted_orphan:
                    # Card finished/changed concurrently during POST: delete orphan repost and abort cleanly
                    orphan_url = f"{DISCORD_API}/channels/{self.cfg['channel_id']}/messages/{new_mid}"
                    try:
                        if self.delete_fn is not None:
                            self.delete_fn(orphan_url, self.cfg.get("token"))
                        else:
                            discord_json_request("DELETE", orphan_url, token=self.cfg["token"], timeout=10)
                    except Exception as del_exc:
                        log_info(f"progress sticky orphan delete msg={new_mid} ignored: {redact_secrets(del_exc)}")
                    with self._lock:
                        self._cards_state.pop(key, None)
                    continue

                del_url = f"{DISCORD_API}/channels/{self.cfg['channel_id']}/messages/{mid}"
                try:
                    if self.delete_fn is not None:
                        self.delete_fn(del_url, self.cfg.get("token"))
                    else:
                        discord_json_request("DELETE", del_url, token=self.cfg["token"], timeout=10)
                except Exception as del_exc:
                    log_info(f"progress sticky delete old msg={mid} ignored: {redact_secrets(del_exc)}")

                with self._lock:
                    rt["message_id"] = new_mid
                    rt["messages_after"] = 0
                    rt["last_repost_mono"] = now_mono
                    rt["last_patch_mono"] = now_mono
                    rt["last_hash"] = snap_hash or cur_last_hash
                    if fresh_model:
                        rt["last_model"] = fresh_model
                    if next_frame is not None:
                        rt["spinner_frame"] = next_frame
                patched_count += 1
                continue

            url = f"{DISCORD_API}/channels/{self.cfg['channel_id']}/messages/{mid}"
            try:
                if self.patch_fn is not None:
                    self.patch_fn(url, self.cfg.get("token"), payload)
                else:
                    discord_patch_request(url, self.cfg["token"], payload)
                if fresh_model and fresh_model != str(fresh.get("model") or ""):
                    try:
                        upd_ts = float(self.time_fn())
                        with _locked_registry(cards_file):
                            upd_cards = load_progress_cards(cards_file, now=upd_ts)
                            upd_entry = upd_cards.get(key)
                            if (
                                isinstance(upd_entry, dict)
                                and str(upd_entry.get("state") or "").strip().lower() in ("working", "verifying")
                                and str(upd_entry.get("message_id") or "").strip() == mid
                            ):
                                upd_entry["model"] = fresh_model
                                upd_cards[key] = upd_entry
                                save_progress_cards(upd_cards, cards_file, now=upd_ts)
                    except Exception:
                        pass
                with self._lock:
                    rt["last_patch_mono"] = now_mono
                    rt["last_hash"] = snap_hash or cur_last_hash
                    if fresh_model:
                        rt["last_model"] = fresh_model
                    if next_frame is not None:
                        rt["spinner_frame"] = next_frame
                patched_count += 1
            except Exception as exc:
                retry_after = self._extract_429_retry_after(exc)
                with self._lock:
                    if retry_after is not None:
                        rt["backoff_until"] = now_mono + retry_after
                        log_info(f"progress watcher HTTP 429 for key={key}, backing off {retry_after:.2f}s")
                    else:
                        rt["backoff_until"] = now_mono + max(self.heartbeat_s, 5.0)
                        log_info(f"progress watcher PATCH failed for key={key}: {redact_secrets(exc)}")

        active_card_mids = {
            (k, str(cards[k].get("message_id") or "").strip())
            for k in active_keys
            if isinstance(cards.get(k), dict)
        }
        with self._lock:
            for dead_key in list(self._cards_state.keys()):
                if dead_key not in active_keys:
                    self._cards_state.pop(dead_key, None)
            for pk in list(self._pending_counts.keys()):
                if pk not in active_card_mids:
                    self._pending_counts.pop(pk, None)

        return patched_count

    def run_forever(self, stop_event):
        """Poll watched progress cards continuously until stop_event is set."""
        while not stop_event.is_set():
            try:
                self.step()
            except Exception as exc:
                log_info(f"progress watcher loop error: {redact_secrets(exc)}")
            stop_event.wait(self.poll_s)


def build_panel_payload():
    """Build cold Catppuccin Mocha quick-action panel embed + 2 lean plain-text modal buttons (ZERO emojis, ZERO orange)."""
    embed = {
        "title": "✦ Chief 快捷操作面板",
        "description": "點下面按鈕直接開原生表單，填完就自動送進後台處理",
        "color": EMBED_COLOR_SKY,
        "footer": {"text": "LivePilot · native Discord modal panel"},
    }
    components = build_button_components([
        "記客戶報價|primary|modal:lead_note:manual",
        "派發任務|secondary|modal:quick_task",
    ])
    return embed, components


def build_send_extra_payload(reply_to=None, embeds=None, components=None):
    """Build Discord extra_payload for outbound message_reference (reply threading), embeds, and/or components."""
    extra = {}
    rid = str(reply_to or "").strip()
    if rid:
        extra["message_reference"] = {
            "message_id": rid,
            "fail_if_not_exists": False,
        }
        extra["allowed_mentions"] = {"replied_user": False}
    if embeds:
        extra["embeds"] = list(embeds)
    if components:
        extra["components"] = list(components)
    return extra


# -----------------------------------------------------------------------------
# Heartbeat Self-Heal, Telemetry (health.json), & Deep Health Evaluation
# -----------------------------------------------------------------------------
class HeartbeatTracker:
    """Tracks Gateway heartbeat latency and detects zombie sockets (2 consecutive missed ACKs)."""

    def __init__(self, max_missed_acks=MAX_MISSED_HEARTBEAT_ACKS):
        self.max_missed_acks = max(1, int(max_missed_acks))
        self.interval_s = 41.25
        self.awaiting_ack = False
        self.last_sent_mono = None
        self.last_sent_ts = None
        self.last_ack_ts = None
        self.heartbeat_ms = None
        self.missed_acks = 0

    def reset_connection(self, interval_s=None):
        if interval_s is not None:
            self.interval_s = max(5.0, float(interval_s))
        self.awaiting_ack = False
        self.last_sent_mono = None
        self.missed_acks = 0

    def on_send(self, now_mono=None, now_ts=None):
        """Record an outgoing heartbeat; return False if zombie threshold (>= max_missed_acks) reached."""
        m = time.monotonic() if now_mono is None else float(now_mono)
        t = time.time() if now_ts is None else float(now_ts)
        if self.awaiting_ack:
            self.missed_acks += 1
            if self.missed_acks >= self.max_missed_acks:
                return False
        self.awaiting_ack = True
        self.last_sent_mono = m
        self.last_sent_ts = t
        return True

    def on_ack(self, now_mono=None, now_ts=None):
        """Record a received op=11 HEARTBEAT_ACK and compute RTT ms."""
        m = time.monotonic() if now_mono is None else float(now_mono)
        t = time.time() if now_ts is None else float(now_ts)
        if self.last_sent_mono is not None:
            self.heartbeat_ms = max(0, int(round((m - self.last_sent_mono) * 1000.0)))
        self.awaiting_ack = False
        self.missed_acks = 0
        self.last_ack_ts = t
        return self.heartbeat_ms


def format_uptime(seconds):
    sec = max(0, int(seconds or 0))
    days, rem = divmod(sec, 86400)
    hrs, rem = divmod(rem, 3600)
    mins, s = divmod(rem, 60)
    if days > 0:
        return f"{days}d{hrs}h"
    if hrs > 0:
        return f"{hrs}h{mins}m"
    if mins > 0:
        return f"{mins}m{s}s"
    return f"{s}s"


def _parse_iso_epoch(ts_str):
    s = str(ts_str or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def get_inbox_stats(inbox_file, cursor_file, now_ts=None):
    """Compute inbox.jsonl total lines, cursor offset, unread count, and oldest unread lag seconds."""
    now = time.time() if now_ts is None else float(now_ts)
    stats = {
        "exists": False,
        "size_bytes": 0,
        "cursor_offset": 0,
        "total_lines": 0,
        "unread_count": 0,
        "oldest_unread_age_s": 0.0,
    }
    if not inbox_file or not os.path.isfile(inbox_file):
        return stats
    try:
        st = os.stat(inbox_file)
    except OSError:
        return stats

    stats["exists"] = True
    stats["size_bytes"] = int(st.st_size)

    cur_inode = None
    cur_offset = 0
    if cursor_file and os.path.isfile(cursor_file):
        try:
            cobj = json.loads(open(cursor_file, "r", encoding="utf-8").read())
            if isinstance(cobj, dict):
                cur_inode = cobj.get("inode")
                cur_offset = int(cobj.get("offset") or 0)
        except Exception:
            cur_inode = None
            cur_offset = 0

    start_offset = cur_offset if (cur_inode == st.st_ino and 0 <= cur_offset <= st.st_size) else 0
    stats["cursor_offset"] = start_offset

    total_lines = 0
    unread_count = 0
    oldest_unread_ts = None
    try:
        with open(inbox_file, "rb") as f:
            while True:
                pos = f.tell()
                raw_ln = f.readline()
                if not raw_ln:
                    break
                s = raw_ln.decode("utf-8", errors="replace").strip()
                if not s:
                    continue
                total_lines += 1
                if pos >= start_offset:
                    unread_count += 1
                    if oldest_unread_ts is None:
                        try:
                            rec = json.loads(s)
                            ep = _parse_iso_epoch(rec.get("ts"))
                            oldest_unread_ts = ep if ep is not None else float(st.st_mtime)
                        except Exception:
                            oldest_unread_ts = float(st.st_mtime)
    except OSError:
        pass

    stats["total_lines"] = total_lines
    stats["unread_count"] = unread_count
    if unread_count > 0 and oldest_unread_ts is not None:
        stats["oldest_unread_age_s"] = round(max(0.0, now - oldest_unread_ts), 1)
    return stats


def write_health_telemetry(health_file, data):
    """Atomically write daemon health telemetry JSON (chmod 0600, zero secrets)."""
    if not health_file:
        return
    safe = dict(data)
    if safe.get("last_error"):
        safe["last_error"] = redact_secrets(str(safe["last_error"]))[:240]
    safe["updated_ts"] = round(time.time(), 3)
    try:
        atomic_write_private(health_file, (json.dumps(safe, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o600)
    except OSError:
        pass


def read_health_telemetry(health_file):
    if not health_file or not os.path.isfile(health_file):
        return None
    try:
        obj = json.loads(open(health_file, "r", encoding="utf-8").read())
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _is_pid_alive(pid):
    try:
        p = int(pid)
        if p <= 0:
            return False
        os.kill(p, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _launchd_label(service_name):
    """Map a systemd unit name to its launchd label (macOS): strip .service/.timer, prefix com.pure."""
    base = service_name
    for suffix in (".service", ".timer"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return "com.pure." + base


def _launchd_log_path(service_name, home=None):
    base = _launchd_label(service_name)[len("com.pure."):]
    return os.path.join(home or HOME, ".local", "state", "tmux-ai", "launchd", base + ".log")


def _launchd_log_tail(service_name, n=12, home=None):
    """Last n lines of the launchd job log (macOS stand-in for journalctl)."""
    try:
        with open(_launchd_log_path(service_name, home), "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            data = f.read()
        return data.decode("utf-8", errors="replace").splitlines()[-n:]
    except OSError:
        return []


def _launchd_state(service_name):
    """launchctl print equivalent of `systemctl is-active` (same vocabulary: active/inactive/unknown)."""
    label = _launchd_label(service_name)
    try:
        r = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{label}"], capture_output=True, text=True, timeout=2.0)
    except Exception:
        return "unknown"
    if r.returncode != 0:
        return "inactive"
    return "active" if re.search(r"\bstate = running\b", r.stdout or "") else "inactive"


def _launchd_enable_now(service_name):
    """launchctl equivalent of `systemctl --user enable --now`. Returns (ok, error_message)."""
    label = _launchd_label(service_name)
    plist = os.path.join(HOME, "Library", "LaunchAgents", label + ".plist")
    if not os.path.isfile(plist):
        return False, f"{plist} not found; run ./launch.sh --dotfiles first to install the launchd agents"
    domain = f"gui/{os.getuid()}"
    r = subprocess.run(["launchctl", "bootstrap", domain, plist], capture_output=True, text=True)
    if r.returncode == 0:
        return True, ""
    # Already bootstrapped (errno 5/37): restart it so fresh credentials are picked up.
    r2 = subprocess.run(["launchctl", "kickstart", "-k", f"{domain}/{label}"], capture_output=True, text=True)
    if r2.returncode == 0:
        return True, ""
    return False, f"{r.stderr.strip()} {r2.stderr.strip()}".strip()


def _query_service_state(service_name=DEFAULT_SERVICE_NAME, user=True):
    if sys.platform == "darwin":
        return _launchd_state(service_name)
    cmd = ["systemctl", "--user", "is-active", service_name] if user else ["systemctl", "is-active", service_name]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=2.0)
        return (r.stdout or r.stderr or "").strip() or "unknown"
    except Exception:
        return "unknown"


def _find_chief_watch_pids():
    try:
        r = subprocess.run(["pgrep", "-f", "tmux-ai-engine.py wait-event"], capture_output=True, text=True, timeout=1.5)
        if r.returncode != 0:
            return []
        return [int(x) for x in r.stdout.split() if x.isdigit()]
    except Exception:
        return []


def evaluate_health(cfg, now_ts=None, service_state=None, check_pid=True):
    """Evaluate chief-discord daemon & inbox health. Returns structured dict with ok/status/reasons."""
    now = time.time() if now_ts is None else float(now_ts)
    svc = service_state if service_state is not None else _query_service_state(DEFAULT_SERVICE_NAME, user=True)
    health_file = cfg.get("health_file") or os.path.join(cfg["data_dir"], "health.json")
    telem = read_health_telemetry(health_file)
    inbox = get_inbox_stats(cfg.get("inbox_file"), cfg.get("inbox_cursor"), now_ts=now)

    reasons = []
    if svc != "active":
        reasons.append(f"service={svc}")

    pid_alive = False
    state = "MISSING"
    ack_age_s = None
    uptime_s = None
    missed_acks = 0
    heartbeat_ms = None
    reconnects = 0

    if telem is None:
        reasons.append("health.json missing or unreadable")
    else:
        pid = telem.get("pid")
        pid_alive = _is_pid_alive(pid) if check_pid else bool(pid)
        if not pid_alive:
            reasons.append(f"daemon pid {pid} not alive")
        state = str(telem.get("state") or "UNKNOWN")
        if state != "READY":
            reasons.append(f"gateway state={state}")
        missed_acks = int(telem.get("missed_acks") or 0)
        if missed_acks >= MAX_MISSED_HEARTBEAT_ACKS:
            reasons.append(f"missed_acks={missed_acks}")
        heartbeat_ms = telem.get("heartbeat_ms")
        reconnects = int(telem.get("reconnects") or 0)
        started_ts = telem.get("started_ts")
        if started_ts:
            uptime_s = round(max(0.0, now - float(started_ts)), 1)
        last_ack_ts = telem.get("last_ack_ts")
        if last_ack_ts is not None:
            ack_age_s = round(max(0.0, now - float(last_ack_ts)), 1)
            if ack_age_s > HEALTH_ACK_MAX_AGE_S:
                reasons.append(f"stale heartbeat ACK ({ack_age_s:.0f}s > {int(HEALTH_ACK_MAX_AGE_S)}s)")
        else:
            # Allow brief startup grace (<=15s) before first heartbeat ACK arrives
            if uptime_s is None or uptime_s > 15.0:
                reasons.append("no heartbeat ACK received yet")

    if inbox["unread_count"] > 0 and inbox["oldest_unread_age_s"] > HEALTH_INBOX_MAX_LAG_S:
        reasons.append(
            f"unread inbox lag ({inbox['unread_count']} msg, oldest {inbox['oldest_unread_age_s']:.0f}s > {int(HEALTH_INBOX_MAX_LAG_S)}s)"
        )

    ok = len(reasons) == 0
    return {
        "ok": ok,
        "status": "PASS" if ok else "FAIL",
        "reasons": reasons,
        "service": svc,
        "state": state,
        "pid": (telem or {}).get("pid"),
        "pid_alive": pid_alive,
        "uptime_s": uptime_s,
        "heartbeat_ms": heartbeat_ms,
        "ack_age_s": ack_age_s,
        "missed_acks": missed_acks,
        "reconnects": reconnects,
        "seq": (telem or {}).get("seq"),
        "session_active": bool((telem or {}).get("session_active")),
        "inbox": inbox,
        "health_file": health_file,
    }


# -----------------------------------------------------------------------------
# Zero-LLM Local Bang Commands (!ping, !health, !tabs, !debug, !usage / usage)
# -----------------------------------------------------------------------------
def parse_bang_command(content):
    """Return normalized bang command ('!ping'|'!health'|'!tabs'|'!debug'|'!usage') or None."""
    s = (content or "").strip()
    if not s:
        return None
    if s.lower() == "usage":
        return "!usage"
    if not s.startswith("!"):
        return None
    tok = s.split(None, 1)[0].lower()
    return tok if tok in BANG_COMMANDS else None


def _tts_status_summary(cfg):
    has_gem = bool((cfg.get("gemini_api_key") or "").strip())
    gem_voice = cfg.get("gemini_voice") or DEFAULT_GEMINI_VOICE
    edge_exe = DEFAULT_TTS_BIN if os.path.isfile(DEFAULT_TTS_BIN) else (shutil.which("edge-tts") or "")
    has_edge = bool(edge_exe)
    if has_gem:
        fb = f"edge ({DEFAULT_TTS_VOICE})" if has_edge else "none"
        return f"gemini ({gem_voice}) · fallback: {fb}"
    if has_edge:
        return f"edge ({DEFAULT_TTS_VOICE}, {DEFAULT_TTS_RATE}, {DEFAULT_TTS_PITCH})"
    return "unavailable"


def _media_cache_stats(media_dir):
    if not media_dir or not os.path.isdir(media_dir):
        return 0, 0.0
    cnt = 0
    total_b = 0
    try:
        for entry in os.scandir(media_dir):
            if entry.is_file():
                cnt += 1
                try:
                    total_b += entry.stat().st_size
                except OSError:
                    pass
    except OSError:
        pass
    return cnt, round(total_b / (1024.0 * 1024.0), 2)


def _run_quick_cmd(cmd, timeout=2.0):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as exc:
        return 1, "", str(exc)


def _extract_pane_model(pane_id, socket=None):
    cmd = ["tmux"]
    if socket and socket != "default":
        cmd.extend(["-L", str(socket)])
    cmd.extend(["capture-pane", "-p", "-J", "-t", pane_id, "-S", "-10"])
    rc, out, _ = _run_quick_cmd(cmd, timeout=1.0)
    if rc != 0 or not out:
        return ""
    for ln in reversed(out.splitlines()):
        m = re.search(r"\b(Gemini\s+\d[^\s·│|]*(?:\s+[A-Za-z0-9._-]+)?|Claude\s+[^\s·│|]+|GPT-\d[^\s·│|]*|Codex[^\s·│|]*)", ln)
        if m:
            return m.group(1).strip()[:28]
    return ""


def build_ping_reply(cfg, runtime_state=None):
    st = runtime_state or {}
    hb_ms = st.get("heartbeat_ms")
    started = st.get("started_ts")
    if hb_ms is None or started is None:
        telem = read_health_telemetry(cfg.get("health_file")) or {}
        if hb_ms is None:
            hb_ms = telem.get("heartbeat_ms")
        if started is None:
            started = telem.get("started_ts")
    lat_s = f"{int(hb_ms)}ms" if hb_ms is not None else "n/a"
    up_s = format_uptime(time.time() - float(started)) if started else "n/a"
    return f"pong · gateway {lat_s} · uptime {up_s}"


def build_health_embed(cfg, runtime_state=None, service_state_fn=None):
    """Build cold Catppuccin Mocha Discord Embed for !health (ZERO orange)."""
    from concurrent.futures import ThreadPoolExecutor

    q_svc = service_state_fn or _query_service_state

    def _doctor():
        if not os.path.isfile(DEFAULT_TMUX_HUB):
            return "missing"
        rc, out, _ = _run_quick_cmd([DEFAULT_TMUX_HUB, "--doctor", "--check"], timeout=3.0)
        for ln in reversed(out.splitlines()):
            if "SUMMARY" in ln or "pass=" in ln:
                return ln.strip()[:80]
        return f"rc={rc}"

    with ThreadPoolExecutor(max_workers=10) as ex:
        f_hlth = ex.submit(evaluate_health, cfg)
        f_watch = ex.submit(_find_chief_watch_pids)
        f_patrol = ex.submit(q_svc, "tmux-fleet-patrol.timer", True)
        f_chief_core = ex.submit(q_svc, "chief-core.service", False)
        f_wd_timer = ex.submit(q_svc, "chief-watchdog.timer", False)
        f_bak_timer = ex.submit(q_svc, "chief-context-backup.timer", True)
        f_compact_timer = ex.submit(q_svc, "chief-auto-compact.timer", True)
        f_doc = ex.submit(_doctor)
        f_gs3 = ex.submit(q_svc, "gs3-engine", False)
        f_jn = ex.submit(q_svc, "janenut-web", False)

        hlth = f_hlth.result()
        watch_pids = f_watch.result()
        patrol_st = f_patrol.result()
        chief_core_st = f_chief_core.result()
        wd_timer_st = f_wd_timer.result()
        bak_timer_st = f_bak_timer.result()
        compact_timer_st = f_compact_timer.result()
        doc_str = f_doc.result()
        gs3_st = f_gs3.result()
        jn_st = f_jn.result()

    du = shutil.disk_usage("/")
    free_gb = du.free / (1024.0 ** 3)
    used_pct = (du.used / float(du.total)) * 100.0 if du.total else 0.0

    lat_s = f"{hlth['heartbeat_ms']}ms" if hlth["heartbeat_ms"] is not None else "n/a"
    ack_s = f"{hlth['ack_age_s']:.0f}s ago" if hlth["ack_age_s"] is not None else "n/a"
    inb = hlth["inbox"]
    watch_ok = len(watch_pids) > 0
    patrol_ok = patrol_st == "active"
    chief_core_ok = chief_core_st == "active"
    wd_timer_ok = wd_timer_st == "active"
    bak_timer_ok = bak_timer_st == "active"
    compact_timer_ok = compact_timer_st == "active"
    doc_ok = ("fail=0" in doc_str and "warn=0" in doc_str)
    all_ok = (
        hlth["ok"]
        and watch_ok
        and patrol_ok
        and chief_core_ok
        and wd_timer_ok
        and bak_timer_ok
        and compact_timer_ok
        and doc_ok
        and used_pct < 90.0
    )

    fields = [
        {
            "name": "chief-discord",
            "value": (
                f"{hlth['status']} · {hlth['state']} · hb `{lat_s}` · ack `{ack_s}`\n"
                f"reconnects `{hlth['reconnects']}` · unread `{inb['unread_count']}` (lag `{inb['oldest_unread_age_s']:.0f}s`)"
            ),
            "inline": False,
        },
        {
            "name": "chief-watch",
            "value": f"active (PID {','.join(str(p) for p in watch_pids[:3])})" if watch_ok else "MISSING (not running)",
            "inline": True,
        },
        {
            "name": "patrol timer",
            "value": patrol_st,
            "inline": True,
        },
        {
            "name": "chief core & timers",
            "value": (
                f"chief-core `{chief_core_st}` · watchdog `{wd_timer_st}`\n"
                f"context-backup `{bak_timer_st}` · auto-compact `{compact_timer_st}`"
            ),
            "inline": False,
        },
        {
            "name": "tmux doctor",
            "value": doc_str,
            "inline": False,
        },
        {
            "name": "TTS engine",
            "value": _tts_status_summary(cfg),
            "inline": False,
        },
        {
            "name": "services & disk",
            "value": f"gs3-engine `{gs3_st}` · janenut-web `{jn_st}` · `/` `{free_gb:.1f}GB free ({used_pct:.0f}% used)`",
            "inline": False,
        },
    ]
    if hlth["reasons"]:
        fields.append({
            "name": "alerts",
            "value": "\n".join(f"- {r}" for r in hlth["reasons"])[:500],
            "inline": False,
        })

    return {
        "title": "✦ Chief Workbench Health" + (" · PASS" if all_ok else " · ATTENTION"),
        "color": EMBED_COLOR_TEAL if all_ok else EMBED_COLOR_PINK,
        "fields": fields,
        "footer": {"text": f"uptime {format_uptime(hlth['uptime_s'] or 0)} · local zero-LLM check"},
    }


def _list_all_tmux_panes(run_cmd_fn=_run_quick_cmd):
    """List panes across default tmux socket and isolated -L chief socket (keyed to avoid pane_id collisions)."""
    fmt = "#{pane_id}\t#{session_name}\t#{window_index}\t#{window_name}\t#{pane_index}\t#{pane_current_command}"
    panes = []
    for sock, cmd in (
        ("default", ["tmux", "list-panes", "-a", "-F", fmt]),
        ("chief", ["tmux", "-L", "chief", "list-panes", "-a", "-F", fmt]),
    ):
        rc, out, _ = run_cmd_fn(cmd, timeout=2.0)
        if rc != 0 or not out:
            continue
        for ln in out.splitlines():
            parts = ln.split("\t")
            if len(parts) < 6 or parts[1] == "chief-popup":
                continue
            panes.append({
                "socket": sock,
                "key": f"{sock}:{parts[0]}",
                "pane_id": parts[0],
                "session": parts[1],
                "window_index": parts[2],
                "window_name": parts[3],
                "pane_index": parts[4],
                "cmd": parts[5],
            })
    return panes


def build_tabs_embed(cfg, panes_override=None):
    """Build cold Catppuccin Mocha Discord Embed for !tabs (default + isolated -L chief sockets + repo status)."""
    from concurrent.futures import ThreadPoolExecutor

    def _scan_ai():
        if not os.path.isfile(DEFAULT_TMUX_ENGINE):
            return []
        rc, out, _ = _run_quick_cmd([sys.executable, DEFAULT_TMUX_ENGINE, "json"], timeout=2.5)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                return data if isinstance(data, list) else []
            except Exception:
                return []
        return []

    repos = [
        ("pure", os.path.join(HOME, "pure")),
        ("hermes", os.path.join(HOME, "hermes")),
        ("Taiwan-proxy", os.path.join(HOME, "Taiwan-proxy", "Taiwan-proxy")),
        ("janenut", os.path.join(HOME, "janenut")),
        ("gs3", os.path.join(HOME, "go_straight3")),
    ]

    def _repo_stat(item):
        name, path = item
        if not os.path.isdir(path):
            return None
        rc1, st_out, _ = _run_quick_cmd(["git", "-C", path, "status", "--porcelain"], timeout=1.5)
        dirty = len([ln for ln in st_out.splitlines() if ln.strip()]) if rc1 == 0 else -1
        rc2, unp_out, _ = _run_quick_cmd(["git", "-C", path, "rev-list", "--count", "@{u}..HEAD"], timeout=1.5)
        unp = int(unp_out) if (rc2 == 0 and unp_out.isdigit()) else 0
        if dirty == 0 and unp == 0:
            return f"`{name}` clean"
        parts = []
        if dirty > 0:
            parts.append(f"{dirty} dirty")
        if unp > 0:
            parts.append(f"{unp} unpushed")
        return f"`{name}` {' · '.join(parts)}"

    with ThreadPoolExecutor(max_workers=8) as ex:
        f_ai = ex.submit(_scan_ai)
        f_panes = None if panes_override is not None else ex.submit(_list_all_tmux_panes)
        f_repos = [ex.submit(_repo_stat, r) for r in repos]

        ai_list = f_ai.result()
        panes = list(panes_override) if panes_override is not None else f_panes.result()
        ai_by_pid = {a.get("pane_id"): a for a in ai_list if isinstance(a, dict)}

        model_futs = {}
        for p in panes:
            sock = p.get("socket") or "default"
            pkey = p.get("key") or f"{sock}:{p['pane_id']}"
            if sock == "chief" or (sock == "default" and p["pane_id"] in ai_by_pid):
                if panes_override is None:
                    model_futs[pkey] = ex.submit(_extract_pane_model, p["pane_id"], sock)
        models = {pkey: fut.result() for pkey, fut in model_futs.items()}
        repo_lines = [fr.result() for fr in f_repos if fr.result()]

    has_waiting = False
    working_cnt = 0
    lines = []
    for p in panes:
        sock = p.get("socket") or "default"
        pkey = p.get("key") or f"{sock}:{p['pane_id']}"
        ai = ai_by_pid.get(p["pane_id"]) if sock == "default" else None
        if sock == "chief":
            st = "chief"
            el = "-"
            dot = "✦"
            meta = f"isolated ({p['cmd']})"
        else:
            st = ai.get("status", "idle") if ai else "shell"
            if st == "waiting":
                has_waiting = True
            elif st == "working":
                working_cnt += 1
            el = ai.get("elapsed_str", "-") if ai else "-"
            dot = {"working": "◐", "waiting": "●", "done": "✦", "idle": "○"}.get(st, "·")
            meta = f"{st} {el}".strip() if st != "shell" else f"shell ({p['cmd']})"
        model = models.get(pkey, "")
        if model:
            meta += f" · {model}"
        prefix = "[chief] " if sock == "chief" else ""
        lines.append(f"{dot} `{prefix}{p['session']}:{p['window_name']}` ({p['session']}:{p['window_index']}) — {meta}")

    desc = "\n".join(lines)[:3200] if lines else "(no active tmux tabs)"
    fields = []
    if repo_lines:
        fields.append({
            "name": "repos",
            "value": " · ".join(repo_lines)[:1000],
            "inline": False,
        })

    title_suffix = f" · {working_cnt} working" if working_cnt else ""
    return {
        "title": f"✦ Live Tmux Tabs ({len(panes)}{title_suffix})",
        "description": desc,
        "color": EMBED_COLOR_PINK if has_waiting else EMBED_COLOR_SKY,
        "fields": fields,
        "footer": {"text": "chief-popup excluded · local zero-LLM snapshot"},
    }


def _collect_recent_error_lines(limit=5):
    lines = []
    if os.path.isfile(DEFAULT_ENGINE_ERROR_LOG):
        try:
            raw = [ln.strip() for ln in open(DEFAULT_ENGINE_ERROR_LOG, "r", encoding="utf-8", errors="replace") if ln.strip()]
            lines.extend(raw[-limit:])
        except OSError:
            pass
    if sys.platform == "darwin":
        rc, jout = 0, "\n".join(_launchd_log_tail(DEFAULT_SERVICE_NAME, 12))
    else:
        rc, jout, _ = _run_quick_cmd(
            ["journalctl", "--user", "-u", DEFAULT_SERVICE_NAME, "-n", "12", "--no-pager", "-o", "cat"],
            timeout=1.5,
        )
    if rc == 0 and jout:
        for ln in jout.splitlines():
            s = ln.strip()
            if s and any(k in s.lower() for k in ("error", "fatal", "closed", "reconnect", "timeout", "warn")):
                lines.append(s)
    redacted = [redact_secrets(ln)[:160] for ln in lines[-limit:]]
    return redacted


def build_debug_embed(cfg, runtime_state=None, error_lines_override=None):
    """Build cold Catppuccin Mocha Discord Embed for !debug (100% secret-redacted, ZERO orange)."""
    telem = dict(read_health_telemetry(cfg.get("health_file")) or {})
    if isinstance(runtime_state, dict):
        telem.update({k: v for k, v in runtime_state.items() if v is not None})

    inb = get_inbox_stats(cfg.get("inbox_file"), cfg.get("inbox_cursor"))
    watch_pids = _find_chief_watch_pids()
    media_cnt, media_mb = _media_cache_stats(cfg.get("media_dir"))
    up_s = format_uptime(time.time() - float(telem["started_ts"])) if telem.get("started_ts") else "n/a"
    lat_s = f"{telem['heartbeat_ms']}ms" if telem.get("heartbeat_ms") is not None else "n/a"

    err_lines = (
        [redact_secrets(x)[:160] for x in error_lines_override[-5:]]
        if error_lines_override is not None
        else _collect_recent_error_lines(limit=5)
    )
    err_block = "\n".join(err_lines) if err_lines else "(clean — no recent errors)"

    fields = [
        {
            "name": "daemon & gateway",
            "value": (
                f"pid `{telem.get('pid', os.getpid())}` · uptime `{up_s}` · state `{telem.get('state', 'n/a')}`\n"
                f"seq `{telem.get('seq')}` · session_active `{bool(telem.get('session_active'))}` · "
                f"hb `{lat_s}` · reconnects `{telem.get('reconnects', 0)}` · missed_acks `{telem.get('missed_acks', 0)}`"
            ),
            "inline": False,
        },
        {
            "name": "inbox & watcher",
            "value": (
                f"cursor `{inb['cursor_offset']}/{inb['size_bytes']}B` · lines `{inb['total_lines']}` · "
                f"unread `{inb['unread_count']}` (lag `{inb['oldest_unread_age_s']:.0f}s`)\n"
                f"chief-watch PIDs: `{','.join(str(p) for p in watch_pids) if watch_pids else 'none'}`"
            ),
            "inline": False,
        },
        {
            "name": "media & TTS",
            "value": f"media cache `{media_cnt} files ({media_mb:.2f} MB)`\nTTS `{_tts_status_summary(cfg)}`",
            "inline": False,
        },
        {
            "name": "recent error log (last 5, redacted)",
            "value": f"```\n{err_block[:950]}\n```",
            "inline": False,
        },
    ]
    return {
        "title": "✦ Chief Discord Debug Snapshot",
        "color": EMBED_COLOR_MAUVE,
        "fields": fields,
        "footer": {"text": "all tokens/webhooks/keys redacted · zero-LLM"},
    }


def _resolve_agy_safe_bin():
    """Locate agy-safe reliably even under stripped systemd PATH (no ~/.local/bin)."""
    cand = shutil.which("agy-safe")
    if cand:
        return cand
    for fallback in (
        os.path.expanduser("~/.config/debian/agy-safe"),
        os.path.expanduser("~/.local/bin/agy-safe"),
        "/usr/local/bin/agy-safe",
    ):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    return None


def _sanitize_https_url(raw, default):
    """Return strict clickable https:// URL (no whitespace, backticks, parens, or scheme injection), else default."""
    s = str(raw or "").strip().strip("`<>")
    if not s:
        return default
    if not s.startswith("https://"):
        if "://" in s or ":" in s.split("/", 1)[0]:
            return default
        s = "https://" + s.lstrip("/")
    if any(ch.isspace() or ord(ch) < 32 or ch in "`()<>\"'" for ch in s):
        return default
    host = s[len("https://"):].split("/", 1)[0].split("?", 1)[0]
    if not host or "." not in host:
        return default
    return s


def fetch_agy_api_usage_json(timeout=5):
    """Execute `agy-safe api-usage --json` (zero shell=True) and return parsed dict or None."""
    agy_safe_bin = _resolve_agy_safe_bin()
    if not agy_safe_bin:
        return None
    try:
        r = subprocess.run(
            [agy_safe_bin, "api-usage", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r.returncode != 0 or not (r.stdout or "").strip():
            return None
        parsed = json.loads(r.stdout)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def fetch_agy_usage_json(timeout=12):
    """Execute `agy-safe usage --json` (single-process preferred, zero shell=True) with direct `agy` fallback."""
    sub_env = os.environ.copy()
    sub_env.pop("GEMINI_API_KEY", None)
    sub_env.pop("GEMINI_BACKUP_API_KEY", None)

    agy_safe_bin = _resolve_agy_safe_bin()
    if agy_safe_bin:
        try:
            r_safe = subprocess.run(
                [agy_safe_bin, "usage", "--json"],
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if r_safe.returncode == 0 and (r_safe.stdout or "").strip():
                parsed_safe = json.loads(r_safe.stdout)
                if isinstance(parsed_safe, dict):
                    return parsed_safe
        except Exception:
            pass

    agy_bin = shutil.which("agy")
    if not agy_bin:
        for cand in (os.path.expanduser("~/.local/bin/agy"), "/usr/local/bin/agy"):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                agy_bin = cand
                break
    if not agy_bin:
        raise RuntimeError("agy binary not found in PATH or ~/.local/bin/agy")
    r = subprocess.run(
        [agy_bin, "--settings", "{\"modelProvider\":\"\"}", "usage", "--json"],
        env=sub_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if r.returncode != 0:
        err = redact_secrets((r.stderr or r.stdout or "").strip()[:180])
        raise RuntimeError(f"agy usage exited {r.returncode}: {err or 'unknown error'}")
    raw = (r.stdout or "").strip()
    if not raw:
        raise RuntimeError("agy usage returned empty output")
    data = json.loads(raw)
    if isinstance(data, dict) and "api_usage" not in data:
        api_rep = fetch_agy_api_usage_json(timeout=min(5, timeout))
        if isinstance(api_rep, dict):
            data["api_usage"] = api_rep
    return data


def _format_reset_taipei(reset_time):
    """Convert UTC ISO timestamp to 'MM/DD HH:MM CST' (Taipei UTC+8), or '滿額' if absent."""
    if not reset_time:
        return "滿額"
    s = str(reset_time).strip()
    if not s:
        return "滿額"
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_tw = dt.astimezone(timezone(timedelta(hours=8)))
        return f"{dt_tw.strftime('%m/%d %H:%M')} CST"
    except Exception:
        return s[:32]


def _usage_ascii_bar(frac, width=10):
    f = max(0.0, min(1.0, float(frac)))
    filled = int(round(f * width))
    return "#" * filled + "-" * (width - filled)


def _fmt_compact_tokens(val):
    try:
        n = max(0, int(val or 0))
    except (TypeError, ValueError):
        n = 0
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def build_usage_embed(usage_fn=None, api_usage_fn=None):
    """Build cold Catppuccin Mocha Discord Embed for !usage / usage (ZERO emojis, ZERO orange)."""
    try:
        data = (usage_fn or fetch_agy_usage_json)()
        if not isinstance(data, dict):
            raise ValueError("unexpected usage JSON root")
        groups = ((data.get("command") or {}).get("data") or {}).get("groups")
        if not isinstance(groups, list) or not groups:
            raise ValueError("missing usage groups in agy output")

        fields = []
        min_frac = 1.0
        for grp in groups:
            if not isinstance(grp, dict):
                continue
            grp_name = _strip_button_emojis(grp.get("name") or "Models") or "Models"
            buckets = grp.get("buckets") or []
            lines = []
            for b in buckets:
                if not isinstance(b, dict):
                    continue
                raw_frac = b.get("remaining_fraction")
                if raw_frac is None:
                    continue
                frac = float(raw_frac)
                if frac < min_frac:
                    min_frac = frac
                pct = int(round(max(0.0, min(1.0, frac)) * 100))
                win_raw = str(b.get("window") or "").strip().lower()
                if win_raw == "weekly":
                    win_lbl = "週額度"
                elif win_raw in ("5h", "5hr", "five_hour"):
                    win_lbl = "5小時"
                else:
                    win_lbl = _strip_button_emojis(win_raw) or "額度"
                rst = _format_reset_taipei(b.get("reset_time"))
                rst_txt = "滿額" if rst == "滿額" else f"重置 {rst}"
                lines.append(f"`[{_usage_ascii_bar(frac)}]` **{pct}%** · {win_lbl} · {rst_txt}")
            if lines:
                fields.append({"name": grp_name[:256], "value": "\n".join(lines)[:1024], "inline": False})

        if not fields:
            raise ValueError("no usage buckets found")

        # Best-effort Gemini API local telemetry field (gracefully omitted if unavailable/failing)
        api_usage = None
        if api_usage_fn is not None:
            try:
                cand = api_usage_fn()
                if isinstance(cand, dict):
                    api_usage = cand
            except Exception:
                api_usage = None
        elif isinstance(data.get("api_usage"), dict):
            api_usage = data["api_usage"]
        elif usage_fn is None:
            api_usage = fetch_agy_api_usage_json(timeout=5)

        if isinstance(api_usage, dict):
            key_lbl = "已就緒 (0600)" if api_usage.get("backup_key_configured") else "未設定"
            try:
                fb_cnt = max(0, int(api_usage.get("fallback_attempts") or 0))
            except (TypeError, ValueError):
                fb_cnt = 0
            loc = api_usage.get("local_24h_tokens") if isinstance(api_usage.get("local_24h_tokens"), dict) else {}
            in_txt = _fmt_compact_tokens(loc.get("input_tokens"))
            cache_txt = _fmt_compact_tokens(loc.get("cache_read_tokens"))
            out_txt = _fmt_compact_tokens(loc.get("output_tokens"))
            billing_url = _sanitize_https_url(
                api_usage.get("billing_url"),
                "https://aistudio.google.com/usage",
            )
            spend_url = _sanitize_https_url(
                api_usage.get("spend_url"),
                "https://aistudio.google.com/spend",
            )
            api_lines = [
                f"備援金鑰：{key_lbl} · 備援觸發：{fb_cnt} 次",
                f"本機 24h（全階段）：輸入 {in_txt} · 快取 {cache_txt} · 輸出 {out_txt}",
                f"帳單：[AI Studio 用量]({billing_url}) · [消費與餘額]({spend_url})",
            ]
            fields.append({
                "name": "Gemini API 備援與本機 24h 實測",
                "value": "\n".join(_strip_button_emojis(ln) for ln in api_lines)[:1024],
                "inline": False,
            })

        if min_frac <= 0.15:
            color = EMBED_COLOR_PINK
        elif min_frac <= 0.30:
            color = EMBED_COLOR_LAV
        else:
            color = EMBED_COLOR_TEAL

        return {
            "title": "AI 額度狀態",
            "color": color,
            "fields": fields[:10],
            "footer": {"text": "zero-LLM · agy usage --json"},
        }
    except Exception as exc:
        return {
            "title": "AI 額度查詢失敗",
            "description": redact_secrets(str(exc))[:500] or "unknown error",
            "color": EMBED_COLOR_PINK,
            "footer": {"text": "zero-LLM · agy usage --json"},
        }


def handle_bang_command(cmd, msg_id, cfg, runtime_state=None, reply_fn=None, usage_fn=None):
    """Execute a zero-LLM local bang command and send instant Discord reply (plain or Catppuccin embed)."""
    content = ""
    embeds = None
    if cmd == "!ping":
        content = build_ping_reply(cfg, runtime_state=runtime_state)
    elif cmd == "!health":
        embeds = [build_health_embed(cfg, runtime_state=runtime_state)]
    elif cmd == "!tabs":
        embeds = [build_tabs_embed(cfg)]
    elif cmd == "!debug":
        embeds = [build_debug_embed(cfg, runtime_state=runtime_state)]
    elif cmd == "!usage":
        embeds = [build_usage_embed(usage_fn=usage_fn)]
    else:
        return {"ok": False, "command": cmd, "error": "unknown bang command"}

    extra = build_send_extra_payload(reply_to=msg_id, embeds=embeds)
    if reply_fn is not None:
        reply_fn(content=content, extra_payload=extra, command=cmd)
        return {"ok": True, "command": cmd, "content": content, "embeds": embeds, "extra_payload": extra}

    use_bot = bool(cfg.get("token") and cfg.get("channel_id"))
    if use_bot:
        url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages"
        token = cfg["token"]
    elif cfg.get("webhook_url"):
        sep = "&" if "?" in cfg["webhook_url"] else "?"
        url = f"{cfg['webhook_url']}{sep}wait=true"
        token = None
        extra.pop("message_reference", None)
    else:
        return {"ok": False, "command": cmd, "error": "no transport configured"}

    try:
        discord_send_request(url, token, content, extra_payload=extra, timeout=10)
        return {"ok": True, "command": cmd, "content": content, "embeds": embeds}
    except Exception as exc:
        log_info(f"bang command {cmd} reply failed: {redact_secrets(exc)}")
        return {"ok": False, "command": cmd, "error": redact_secrets(exc)}


# -----------------------------------------------------------------------------
# Silent Inbox Writer & Anti-Loop Guard (ZERO tmux send-keys into assistant:1.1)
# -----------------------------------------------------------------------------
def append_inbox_message(record, inbox_file):
    """Atomically append + fsync a single-line JSON record to ~/.local/share/chief-discord/inbox.jsonl."""
    parent = os.path.dirname(os.path.abspath(inbox_file))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    compact = {
        "id": str(record.get("id") or ""),
        "ts": str(record.get("ts") or ""),
        "author": str(record.get("author") or "syuan"),
        "content": str(record.get("content") or ""),
        "images": list(record.get("images") or []),
        "audio": list(record.get("audio") or []),
        "files": list(record.get("files") or []),
    }
    if record.get("reply_to"):
        compact["reply_to"] = record["reply_to"]
    for extra_k in (
        "kind", "emoji", "target_message_id", "target_preview",
        "event_type", "custom_id", "label", "message_id", "fields",
        "values", "labels",
    ):
        if record.get(extra_k) not in (None, "", {}, []):
            compact[extra_k] = record[extra_k]
    line = (json.dumps(compact, ensure_ascii=False) + "\n").encode("utf-8")
    with _locked_registry(inbox_file):
        fd = os.open(inbox_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
    return compact


def lookup_history_preview(message_id, history_file, max_lines=100, max_chars=80):
    """Look up a reacted message_id in recent history.jsonl lines and return a compact <=80-char preview."""
    mid = str(message_id or "").strip()
    if not mid or not history_file or not os.path.isfile(history_file):
        return ""
    try:
        with open(history_file, "r", encoding="utf-8", errors="replace") as f:
            tail = f.readlines()[-max(1, int(max_lines)):]
    except OSError:
        return ""
    for raw in reversed(tail):
        s = raw.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict) or str(rec.get("id") or "").strip() != mid:
            continue
        txt = re.sub(r"\s+", " ", str(rec.get("content") or "")).strip()
        if not txt:
            txt = re.sub(r"\s+", " ", str(rec.get("embeds_text") or "")).strip()
        if not txt:
            if rec.get("audio"):
                txt = "[voice]"
            elif rec.get("images"):
                txt = "[img]"
            elif rec.get("files"):
                txt = "[file]"
        if len(txt) > max_chars:
            txt = txt[: max(1, max_chars - 1)].rstrip() + "…"
        return txt
    return ""


def is_authorized_agent_user(user_id, cfg):
    """Fail closed unless the user is explicitly the owner or allowlisted."""
    uid = str(user_id or "").strip()
    owner = str(cfg.get("owner_user_id") or "").strip()
    allowed = cfg.get("allowed_user_ids") or set()
    return bool(uid and ((owner and uid == owner) or uid in allowed))


def process_gateway_reaction(data, cfg, bot_user_id=None, notify_fn=None):
    """Process Discord MESSAGE_REACTION_ADD with strict channel + anti-bot guard -> inbox.jsonl."""
    expected_ch = str(cfg.get("channel_id") or "").strip()
    ev_ch = str(data.get("channel_id") or "").strip()
    if not expected_ch or ev_ch != expected_ch:
        return {"action": "ignored_channel", "channel_id": ev_ch}

    user_id = str(data.get("user_id") or "").strip()
    member = data.get("member") if isinstance(data.get("member"), dict) else {}
    m_user = member.get("user") if isinstance(member.get("user"), dict) else {}
    if (bot_user_id and user_id == str(bot_user_id).strip()) or bool(m_user.get("bot")):
        return {"action": "ignored_bot", "user_id": user_id}

    if not is_authorized_agent_user(user_id, cfg):
        return {"action": "ignored_unallowed_user"}

    emoji_obj = data.get("emoji") if isinstance(data.get("emoji"), dict) else {}
    emoji_name = str(emoji_obj.get("name") or "").strip()
    emoji_id = str(emoji_obj.get("id") or "").strip()
    emoji = f":{emoji_name}:" if (emoji_id and emoji_name) else (emoji_name or "reaction")

    author = str(
        member.get("nick")
        or m_user.get("global_name")
        or m_user.get("username")
        or "syuan"
    ).strip() or "syuan"

    target_mid = str(data.get("message_id") or "").strip()
    ensure_data_dirs(cfg)
    target_preview = lookup_history_preview(target_mid, cfg.get("history_file"), max_lines=100, max_chars=80)
    content = (
        f"[Reaction {emoji} on: {target_preview}]"
        if target_preview
        else f"[Reaction {emoji} on msg {target_mid}]"
    )
    rid = f"react_{target_mid}_{user_id}_{hashlib.sha1(emoji.encode('utf-8')).hexdigest()[:6]}_{time.time_ns() // 1000000}"
    rec = {
        "id": rid,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "author": author,
        "author_id": user_id,
        "content": content,
        "images": [],
        "audio": [],
        "files": [],
        "kind": "reaction",
        "emoji": emoji,
        "target_message_id": target_mid,
        "target_preview": target_preview,
    }

    if notify_fn is not None:
        notify_fn("in", content, 0, 0)
    else:
        _island_toast("in", content, 0, 0, 0)

    inbox_rec = append_inbox_message(rec, cfg["inbox_file"])
    return {
        "action": "enqueued_reaction",
        "ok": True,
        "inbox_record": inbox_rec,
    }


# -----------------------------------------------------------------------------
# Native Discord Interactive Buttons & Modals (Gateway INTERACTION_CREATE)
# -----------------------------------------------------------------------------
def _text_input_row(custom_id, label, style=1, required=True, placeholder="", value=""):
    comp = {
        "type": 4,
        "custom_id": custom_id,
        "style": int(style),  # 1=Short, 2=Paragraph
        "label": label[:45],
        "required": bool(required),
    }
    if placeholder:
        comp["placeholder"] = placeholder[:100]
    if value:
        comp["value"] = str(value)[:4000]
    return {"type": 1, "components": [comp]}


def build_modal_callback(custom_id):
    """Build Discord interaction callback type 9 (MODAL) for known modal:* custom_ids."""
    cid = str(custom_id or "").strip()
    if cid == "modal:onboard_client":
        return {
            "type": 9,
            "data": {
                "custom_id": cid,
                "title": "開通新客戶（LivePilot）",
                "components": [
                    _text_input_row("sid", "客戶代號", style=1, required=True, placeholder="s03（禁止 s01）"),
                    _text_input_row("label", "客戶稱呼／暱稱", style=1, required=True, placeholder="例如 西野"),
                    _text_input_row("trial_hours", "試用時數", style=1, required=False, value="48"),
                    _text_input_row("price_note", "報價／節點備註", style=1, required=False, placeholder="例如 ¥380 種子價 / LightNode 台北二"),
                ],
            },
        }
    if cid.startswith("modal:lead_note"):
        parts = cid.split(":", 2)
        target = parts[2].strip() if len(parts) >= 3 else "manual"
        prefill_target = "" if (not target or target.lower() == "manual") else target
        return {
            "type": 9,
            "data": {
                "custom_id": cid,
                "title": "記錄客戶報價／跟進",
                "components": [
                    _text_input_row(
                        "target", "客戶 ID 或暱稱", style=1, required=True,
                        placeholder="例如 西野 或 user_id", value=prefill_target,
                    ),
                    _text_input_row(
                        "status", "狀態", style=1, required=False,
                        value="replied", placeholder="replied / sent / won / skip",
                    ),
                    _text_input_row(
                        "note", "報價／跟進備註", style=2, required=True,
                        placeholder="例如 問獨享多少，已報 ¥380",
                    ),
                ],
            },
        }
    if cid == "modal:quick_task":
        return {
            "type": 9,
            "data": {
                "custom_id": cid,
                "title": "派發後台任務",
                "components": [
                    _text_input_row("target", "目標專案／Worker", style=1, required=False, placeholder="hermes / livepilot / janenut / system"),
                    _text_input_row("brief", "任務說明", style=2, required=True, placeholder="想做什麼直接寫"),
                ],
            },
        }
    # Generic modal fallback for custom modal:* ids
    return {
        "type": 9,
        "data": {
            "custom_id": cid,
            "title": "表單輸入",
            "components": [
                _text_input_row("note", "內容", style=2, required=True, placeholder="請輸入內容"),
            ],
        },
    }


def extract_modal_fields(interaction_data):
    """Parse submitted field values cleanly from Discord MODAL_SUBMIT data.components[*].components[*]."""
    fields = {}
    rows = (interaction_data or {}).get("components") or []
    for row in rows:
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if not isinstance(comp, dict):
                continue
            fid = str(comp.get("custom_id") or "").strip()
            if fid:
                fields[fid] = str(comp.get("value") or "").strip()
    return fields


def _find_button_label(components, custom_id):
    for row in (components or []):
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if isinstance(comp, dict) and str(comp.get("custom_id") or "") == custom_id:
                return str(comp.get("label") or "").strip()
    return ""


def _clone_components(components):
    return json.loads(json.dumps(components)) if components else []


def _update_generic_components(orig_components, clicked_id):
    """Mark clicked button '已選：<label>' (success, zero emojis) and disable non-link buttons to prevent double-clicks."""
    rows = _clone_components(orig_components)
    for row in rows:
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if not isinstance(comp, dict) or comp.get("type") != 2:
                continue
            if comp.get("style") == 5:  # Link buttons stay clickable
                continue
            cid = str(comp.get("custom_id") or "")
            if cid == clicked_id:
                lbl = _strip_button_emojis(comp.get("label") or "")
                if lbl.startswith("已選："):
                    lbl = lbl[len("已選："):].strip()
                comp["label"] = f"已選：{lbl}"[:80] if lbl else "已選"
                comp["style"] = 3  # success
            comp["disabled"] = True
    return rows


def _update_lead_components(orig_components, clicked_id, action, ok=True):
    """Update lead action buttons on MESSAGE_COMPONENT click with plain text (zero emojis) while preserving follow-up buttons on 'sent'."""
    rows = _clone_components(orig_components)
    for row in rows:
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if not isinstance(comp, dict) or comp.get("type") != 2:
                continue
            if comp.get("style") == 5:
                continue
            cid = str(comp.get("custom_id") or "")
            if cid == clicked_id:
                lbl = _strip_button_emojis(comp.get("label") or "")
                for pref in ("已標記：", "失敗："):
                    if lbl.startswith(pref):
                        lbl = lbl[len(pref):].strip()
                if action == "rewrite":
                    comp["label"] = "重寫中..."
                    comp["style"] = 2
                elif ok:
                    comp["label"] = f"已標記：{lbl}"[:80] if lbl else f"已標記：{action}"
                    comp["style"] = 3
                else:
                    comp["label"] = f"失敗：{lbl}"[:80] if lbl else f"失敗：{action}"
                    comp["style"] = 4
                comp["disabled"] = True
            elif action in ("won", "skip", "vendor"):
                # Terminal lead statuses lock the other status buttons on that message
                if cid.startswith("lead:"):
                    comp["disabled"] = True
            elif action == "sent":
                # Keep replied & modal:lead_note buttons clickable after marking sent!
                if cid.startswith("lead:sent:"):
                    comp["disabled"] = True
    return rows


def _resolve_select_labels(components, custom_id, values):
    """Map selected option values to clean plain-text human labels from original select options."""
    opt_map = {}
    for row in (components or []):
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if isinstance(comp, dict) and comp.get("type") == 3 and str(comp.get("custom_id") or "") == custom_id:
                for opt in comp.get("options") or []:
                    if isinstance(opt, dict):
                        ov = str(opt.get("value") or "")
                        ol = _strip_button_emojis(opt.get("label") or ov) or ov
                        opt_map[ov] = ol
    labels = []
    for v in (values or []):
        sv = str(v)
        labels.append(opt_map.get(sv, _strip_button_emojis(sv) or sv))
    return labels


def _update_select_components(orig_components, selected_custom_id, labels):
    """Disable selected String Select Menu and update its placeholder to '已選：<labels>' (zero emojis)."""
    rows = _clone_components(orig_components)
    joined = ", ".join(_strip_button_emojis(x) for x in (labels or []) if _strip_button_emojis(x))
    new_ph = f"已選：{joined}"[:150] if joined else "已選"
    for row in rows:
        if not isinstance(row, dict):
            continue
        for comp in row.get("components") or []:
            if not isinstance(comp, dict) or comp.get("type") != 3:
                continue
            if str(comp.get("custom_id") or "") == selected_custom_id:
                comp["disabled"] = True
                comp["placeholder"] = new_ph
    return rows


def send_interaction_callback(interaction_id, interaction_token, payload, timeout=5.0, callback_fn=None):
    """ACK a Discord Gateway interaction via POST /interactions/{id}/{token}/callback (<3s target)."""
    if callback_fn is not None:
        return callback_fn(interaction_id, interaction_token, payload)
    iid = str(interaction_id or "").strip()
    itok = str(interaction_token or "").strip()
    if not iid or not itok:
        return False, "missing interaction id/token"
    register_secret(itok)
    url = f"{DISCORD_API}/interactions/{iid}/{itok}/callback"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "User-Agent": DISCORD_USER_AGENT,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with _discord_urlopen(req, timeout=timeout) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:180]
        except Exception:
            pass
        return False, f"HTTP {exc.code}: {redact_secrets(err_body)}"
    except Exception as exc:
        return False, redact_secrets(exc)


def _run_lead_radar_mark(target, status, note="", timeout=2.2):
    """Safely invoke lead-radar.py mark via argv list (zero shell=True, strict timeout)."""
    if not os.path.isfile(DEFAULT_LEAD_RADAR):
        return False, "lead-radar.py not found"
    cmd = [sys.executable, DEFAULT_LEAD_RADAR, "mark", str(target), str(status)]
    if note:
        cmd.extend(["--note", str(note)[:300]])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or r.stderr or "").strip()
        return (r.returncode == 0), redact_secrets(out[:200])
    except Exception as exc:
        return False, redact_secrets(exc)


def process_gateway_interaction(
    data,
    cfg,
    *,
    bot_user_id=None,
    callback_fn=None,
    lead_mark_fn=None,
    typing_keepalive=None,
    notify_fn=None,
):
    """Process Discord Gateway INTERACTION_CREATE (type 3 button click & type 5 modal submit)."""
    expected_ch = str(cfg.get("channel_id") or "").strip()
    ev_ch = str(data.get("channel_id") or "").strip()
    if not expected_ch or ev_ch != expected_ch:
        return {"action": "ignored_channel", "channel_id": ev_ch}

    member = data.get("member") if isinstance(data.get("member"), dict) else {}
    user = member.get("user") if isinstance(member.get("user"), dict) else (
        data.get("user") if isinstance(data.get("user"), dict) else {}
    )
    user_id = str(user.get("id") or "").strip()
    if not user_id or bool(user.get("bot")) or (bot_user_id and user_id == str(bot_user_id).strip()):
        return {"action": "ignored_bot", "user_id": user_id}

    if not is_authorized_agent_user(user_id, cfg):
        return {"action": "ignored_unallowed_user"}

    author = str(
        member.get("nick")
        or user.get("global_name")
        or user.get("username")
        or "syuan"
    ).strip() or "syuan"

    ix_id = str(data.get("id") or "").strip()
    ix_token = str(data.get("token") or "").strip()
    ix_type = int(data.get("type") or 0)
    ix_data = data.get("data") if isinstance(data.get("data"), dict) else {}
    custom_id = str(ix_data.get("custom_id") or "").strip()
    msg_obj = data.get("message") if isinstance(data.get("message"), dict) else {}
    msg_id = str(msg_obj.get("id") or "").strip()
    orig_components = msg_obj.get("components") if isinstance(msg_obj.get("components"), list) else []
    now_iso = datetime.now().astimezone().isoformat(timespec="seconds")

    ensure_data_dirs(cfg)
    mark_fn = lead_mark_fn or _run_lead_radar_mark

    # Interaction Type 3: MESSAGE_COMPONENT (Button click OR String Select Menu)
    if ix_type == 3:
        component_type = int(ix_data.get("component_type") or 2)

        # Route S: String Select Menu (component_type == 3)
        if component_type == 3:
            values = [str(v).strip() for v in (ix_data.get("values") or []) if str(v).strip()]
            labels = _resolve_select_labels(orig_components, custom_id, values)
            updated_rows = _update_select_components(orig_components, custom_id, labels)
            cb_payload = {"type": 7, "data": {"components": updated_rows}}
            ok_cb, info_cb = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
            if typing_keepalive is not None:
                typing_keepalive.start_or_reset(cfg)
            ev_rec = {
                "id": f"ix-{ix_id}",
                "ts": now_iso,
                "author": author,
                "content": f"[Select: {', '.join(labels)}] ({custom_id}={','.join(values)})",
                "images": [],
                "audio": [],
                "files": [],
                "event_type": "select_menu",
                "custom_id": custom_id,
                "values": values,
                "labels": labels,
                "message_id": msg_id,
            }
            if notify_fn is not None:
                notify_fn("in", ev_rec["content"], 0, 0)
            else:
                _island_toast("in", ev_rec["content"], 0, 0, 0)
            inbox_rec = append_inbox_message(ev_rec, cfg["inbox_file"])
            return {
                "action": "enqueued_select_menu",
                "ok": ok_cb,
                "custom_id": custom_id,
                "values": values,
                "labels": labels,
                "callback_payload": cb_payload,
                "callback_info": info_cb,
                "inbox_record": inbox_rec,
            }

        label = _find_button_label(orig_components, custom_id) or custom_id

        # Route A0: Dynamic on-the-fly modal registry lookup FIRST (before built-in modal:*)
        dyn_spec = lookup_dynamic_modal(custom_id, cfg.get("dynamic_modals_file"))
        if dyn_spec is not None:
            modal_payload = build_dynamic_modal_callback(dyn_spec)
            ok_cb, info_cb = send_interaction_callback(ix_id, ix_token, modal_payload, callback_fn=callback_fn)
            return {
                "action": "opened_dynamic_modal",
                "ok": ok_cb,
                "custom_id": custom_id,
                "callback_payload": modal_payload,
                "callback_info": info_cb,
            }
        if custom_id.startswith("dmodal:"):
            # Graceful fallback when dynamic modal TTL expired or was cleared
            cb_payload = {
                "type": 4,
                "data": {
                    "content": "這個表單已過期 請直接打字告訴我",
                    "flags": 64,
                },
            }
            ok_cb, info_cb = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
            return {
                "action": "dynamic_modal_expired",
                "ok": ok_cb,
                "custom_id": custom_id,
                "callback_payload": cb_payload,
                "callback_info": info_cb,
            }

        # Route A: built-in modal:* -> ACK immediately with type 9 (MODAL popup)
        if custom_id.startswith("modal:"):
            modal_payload = build_modal_callback(custom_id)
            ok_cb, info_cb = send_interaction_callback(ix_id, ix_token, modal_payload, callback_fn=callback_fn)
            return {
                "action": "opened_modal",
                "ok": ok_cb,
                "custom_id": custom_id,
                "callback_payload": modal_payload,
                "callback_info": info_cb,
            }

        # Route B: lead:<action>:<user_id>
        if custom_id.startswith("lead:"):
            parts = custom_id.split(":", 2)
            action = parts[1].strip().lower() if len(parts) >= 2 else ""
            target_uid = parts[2].strip() if len(parts) >= 3 else ""

            if action in LEAD_MARK_ACTIONS and target_uid:
                ok_mark, mark_info = mark_fn(target_uid, action, "")
                updated_rows = _update_lead_components(orig_components, custom_id, action, ok=ok_mark)
                cb_payload = {"type": 7, "data": {"components": updated_rows}}
                ok_cb, info_cb = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)

                hist_rec = {
                    "id": f"ix-{ix_id}",
                    "ts": now_iso,
                    "author": author,
                    "author_id": user_id,
                    "is_bot": False,
                    "is_webhook": False,
                    "channel_id": ev_ch,
                    "content": f"[Lead {action}: {target_uid}] ({'ok' if ok_mark else mark_info})",
                    "images": [],
                    "audio": [],
                    "files": [],
                    "source": "interaction",
                }
                merge_history_records([hist_rec], cfg["history_file"])

                # ONLY wake Chief (enqueue to inbox.jsonl) on replied or won; silent bookkeeping on sent/skip/vendor
                if action in ("replied", "won"):
                    if typing_keepalive is not None:
                        typing_keepalive.start_or_reset(cfg)
                    ev_rec = {
                        "id": f"ix-{ix_id}",
                        "ts": now_iso,
                        "author": author,
                        "content": f"[Button: {label}] ({custom_id})",
                        "images": [],
                        "audio": [],
                        "files": [],
                        "event_type": "button",
                        "custom_id": custom_id,
                        "label": label,
                        "message_id": msg_id,
                    }
                    if notify_fn is not None:
                        notify_fn("in", ev_rec["content"], 0, 0)
                    else:
                        _island_toast("in", ev_rec["content"], 0, 0, 0)
                    inbox_rec = append_inbox_message(ev_rec, cfg["inbox_file"])
                    return {
                        "action": "lead_marked_and_enqueued",
                        "ok": ok_cb,
                        "mark_ok": ok_mark,
                        "mark_info": mark_info,
                        "custom_id": custom_id,
                        "callback_payload": cb_payload,
                        "inbox_record": inbox_rec,
                    }
                return {
                    "action": "lead_marked_silent",
                    "ok": ok_cb,
                    "mark_ok": ok_mark,
                    "mark_info": mark_info,
                    "custom_id": custom_id,
                    "callback_payload": cb_payload,
                }

            if action == "rewrite":
                updated_rows = _update_lead_components(orig_components, custom_id, "rewrite", ok=True)
                cb_payload = {"type": 7, "data": {"components": updated_rows}}
                ok_cb, _ = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
                if typing_keepalive is not None:
                    typing_keepalive.start_or_reset(cfg)
                ev_rec = {
                    "id": f"ix-{ix_id}",
                    "ts": now_iso,
                    "author": author,
                    "content": f"[Button: {label}] ({custom_id})",
                    "images": [],
                    "audio": [],
                    "files": [],
                    "event_type": "button",
                    "custom_id": custom_id,
                    "label": label,
                    "message_id": msg_id,
                }
                if notify_fn is not None:
                    notify_fn("in", ev_rec["content"], 0, 0)
                else:
                    _island_toast("in", ev_rec["content"], 0, 0, 0)
                inbox_rec = append_inbox_message(ev_rec, cfg["inbox_file"])
                return {
                    "action": "enqueued_button",
                    "ok": ok_cb,
                    "custom_id": custom_id,
                    "callback_payload": cb_payload,
                    "inbox_record": inbox_rec,
                }

        # Route C: generic button click -> type 7 UPDATE_MESSAGE + typing keepalive + enqueue inbox
        updated_rows = _update_generic_components(orig_components, custom_id)
        cb_payload = {"type": 7, "data": {"components": updated_rows}}
        ok_cb, _ = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
        if typing_keepalive is not None:
            typing_keepalive.start_or_reset(cfg)
        ev_rec = {
            "id": f"ix-{ix_id}",
            "ts": now_iso,
            "author": author,
            "content": f"[Button: {label}] ({custom_id})",
            "images": [],
            "audio": [],
            "files": [],
            "event_type": "button",
            "custom_id": custom_id,
            "label": label,
            "message_id": msg_id,
        }
        if notify_fn is not None:
            notify_fn("in", ev_rec["content"], 0, 0)
        else:
            _island_toast("in", ev_rec["content"], 0, 0, 0)
        inbox_rec = append_inbox_message(ev_rec, cfg["inbox_file"])
        return {
            "action": "enqueued_button",
            "ok": ok_cb,
            "custom_id": custom_id,
            "callback_payload": cb_payload,
            "inbox_record": inbox_rec,
        }

    # Interaction Type 5: MODAL_SUBMIT (Form submission)
    if ix_type == 5:
        raw_fields = extract_modal_fields(ix_data)
        safe_fields = {k: redact_secrets(v) for k, v in raw_fields.items()}
        embed_fields = [
            {"name": str(k)[:256], "value": (v[:900] if v else "(empty)"), "inline": len(v) <= 40}
            for k, v in safe_fields.items()
        ]
        summary_parts = [f"{k}={v[:80]}" for k, v in safe_fields.items() if v]
        summary_str = " | ".join(summary_parts) if summary_parts else "(empty)"

        if custom_id.startswith("modal:lead_note"):
            target = raw_fields.get("target", "").strip()
            st_val = (raw_fields.get("status") or "replied").strip().lower()
            if st_val not in LEAD_MARK_ACTIONS:
                st_val = "replied"
            note_val = raw_fields.get("note", "").strip()
            mark_ok = None
            mark_info = ""
            if target and target.lower() != "manual":
                mark_ok, mark_info = mark_fn(target, st_val, note_val)
            status_line = (
                f"已寫入名單雷達（`{redact_secrets(target)}` → `{st_val}`）"
                if mark_ok is True
                else (
                    f"已記錄並轉交大總管（名單庫未直接命中：`{redact_secrets(mark_info)[:100]}`）"
                    if mark_ok is False
                    else "已記錄並轉交大總管處理"
                )
            )
            embed = {
                "title": "✦ 客戶報價／跟進已記錄",
                "description": status_line,
                "color": EMBED_COLOR_TEAL,
                "fields": embed_fields[:10],
                "footer": {"text": f"by {author} · {custom_id}"},
            }
            cb_payload = {"type": 4, "data": {"embeds": [embed]}}
            ok_cb, _ = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
            content = f"[Modal {custom_id}] {summary_str}"
        else:
            title_map = {
                "modal:onboard_client": "已收到開通新客戶表單",
                "modal:quick_task": "已收到派發任務表單",
            }
            dyn_spec = lookup_dynamic_modal(custom_id, cfg.get("dynamic_modals_file"))
            dyn_title = _strip_button_emojis((dyn_spec or {}).get("title") or "")
            embed_title = (
                f"已收到表單：{dyn_title}"
                if dyn_title
                else title_map.get(custom_id, f"已收到表單 ({custom_id})")
            )
            embed = {
                "title": embed_title[:256],
                "description": "已交給大總管處理中",
                "color": EMBED_COLOR_SKY,
                "fields": embed_fields[:10],
                "footer": {"text": f"by {author} · {custom_id}"},
            }
            cb_payload = {"type": 4, "data": {"embeds": [embed]}}
            ok_cb, _ = send_interaction_callback(ix_id, ix_token, cb_payload, callback_fn=callback_fn)
            if typing_keepalive is not None:
                typing_keepalive.start_or_reset(cfg)
            content = f"[Modal {custom_id}] {summary_str}"

        ev_rec = {
            "id": f"ix-{ix_id}",
            "ts": now_iso,
            "author": author,
            "content": content,
            "images": [],
            "audio": [],
            "files": [],
            "event_type": "modal_submit",
            "custom_id": custom_id,
            "fields": safe_fields,
        }
        if notify_fn is not None:
            notify_fn("in", content, 0, 0)
        else:
            _island_toast("in", content, 0, 0, 0)
        inbox_rec = append_inbox_message(ev_rec, cfg["inbox_file"])
        return {
            "action": "enqueued_modal_submit",
            "ok": ok_cb,
            "custom_id": custom_id,
            "fields": safe_fields,
            "callback_payload": cb_payload,
            "inbox_record": inbox_rec,
        }

    return {"action": "ignored_interaction_type", "type": ix_type}


def process_gateway_message(
    msg,
    cfg,
    download_media=True,
    notify_fn=None,
    typing_fn=None,
    seen_fn=None,
    typing_keepalive=None,
    bang_reply_fn=None,
    runtime_state=None,
    async_bang=False,
    usage_fn=None,
):
    """Process a Discord MESSAGE_CREATE payload with strict channel filter + anti-loop guard.

    Records ALL #chief messages (human + bot + webhook) to history.jsonl.
    Handles zero-LLM local bang commands (!ping, !health, !tabs, !debug) immediately without enqueuing.
    For normal human messages: triggers Discord Typing Indicator, flashes Dynamic Island preview,
    and enqueues silently into inbox.jsonl (never injects tmux send-keys into assistant:1.1).
    """
    expected_ch = str(cfg.get("channel_id") or "").strip()
    msg_ch = str(msg.get("channel_id") or "").strip()
    if not expected_ch or msg_ch != expected_ch:
        return {"action": "ignored_channel", "channel_id": msg_ch}

    raw_author = msg.get("author") if isinstance(msg.get("author"), dict) else {}
    if not raw_author.get("bot") and not msg.get("webhook_id"):
        if not is_authorized_agent_user(raw_author.get("id"), cfg):
            return {"action": "ignored_unallowed_user"}

    ensure_data_dirs(cfg)
    record, rejected = normalize_discord_message(
        msg,
        cfg["media_dir"],
        source="gateway",
        download_media=download_media,
        history_file=cfg.get("history_file"),
    )
    merge_history_records([record], cfg["history_file"])

    # Anti-loop guard: record bot/webhook messages to history, NEVER enqueue to inbox.jsonl
    if record["is_bot"] or record["is_webhook"]:
        return {"action": "recorded_only_bot", "record": record, "rejected_attachments": rejected}

    if not is_authorized_agent_user(record["author_id"], cfg):
        return {"action": "recorded_only_unallowed_user", "record": record, "rejected_attachments": rejected}

    if not record["content"].strip() and not record["images"] and not record["audio"] and not record["files"]:
        return {"action": "recorded_only_empty", "record": record, "rejected_attachments": rejected}

    # Instant zero-LLM local bang commands: NEVER enqueued to inbox.jsonl
    bang_cmd = parse_bang_command(record["content"])
    if bang_cmd:
        if async_bang and bang_reply_fn is None:
            t = threading.Thread(
                target=handle_bang_command,
                args=(bang_cmd, record["id"], cfg),
                kwargs={"runtime_state": runtime_state},
                name=f"bang-{bang_cmd.lstrip('!')}",
                daemon=True,
            )
            t.start()
            return {"action": "bang_command", "command": bang_cmd, "async": True, "record": record}
        bres = handle_bang_command(
            bang_cmd,
            record["id"],
            cfg,
            runtime_state=runtime_state,
            reply_fn=bang_reply_fn,
            usage_fn=usage_fn,
        )
        return {"action": "bang_command", "command": bang_cmd, "result": bres, "record": record}

    # Instant context-matched receipt (🎧 audio, 🖼️ image, 👌 quiet wrap-up, 💭 active text) + continuous typing keepalive
    quiet_wrapup = (
        not record["images"]
        and not record["audio"]
        and not record["files"]
        and is_quiet_wrapup_message(record["content"])
    )
    seen_emoji = select_seen_emoji(record, quiet_wrapup=quiet_wrapup)
    if seen_fn is not None:
        try:
            sig_params = inspect.signature(seen_fn).parameters.values()
            accepts_emoji = (
                sum(1 for p in sig_params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)) >= 3
                or any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig_params)
            )
        except (TypeError, ValueError):
            accepts_emoji = False
        if accepts_emoji:
            seen_fn(cfg, record["id"], seen_emoji)
        else:
            seen_fn(cfg, record["id"])
    else:
        trigger_seen_receipt(
            cfg,
            record["id"],
            background=True,
            emoji=seen_emoji,
            persist_pending=(not quiet_wrapup),
        )

    if not quiet_wrapup:
        if typing_keepalive is not None:
            typing_keepalive.start_or_reset(cfg)
        elif typing_fn is not None:
            typing_fn(cfg)
        else:
            trigger_typing(cfg, background=True)

    if notify_fn is not None:
        notify_fn("in", record["content"], len(record["images"]), len(record["audio"]))
    else:
        _island_toast("in", record["content"], len(record["images"]), len(record["audio"]), len(record["files"]))

    inbox_rec = append_inbox_message(record, cfg["inbox_file"])
    return {
        "action": "enqueued_inbox",
        "ok": True,
        "quiet_wrapup": quiet_wrapup,
        "seen_emoji": seen_emoji,
        "inbox_record": inbox_rec,
        "record": record,
        "rejected_attachments": rejected,
    }


# -----------------------------------------------------------------------------
# Minimal RFC 6455 TLS WebSocket Client (Zero External Dependencies)
# -----------------------------------------------------------------------------
class SimpleTLSWebSocket:
    OP_CONT = 0x0
    OP_TEXT = 0x1
    OP_BIN = 0x2
    OP_CLOSE = 0x8
    OP_PING = 0x9
    OP_PONG = 0xA

    def __init__(self, url, timeout=15):
        self.url = url
        self.timeout = timeout
        self.sock = None
        self.closed = False
        self.close_code = None

    def connect(self):
        parsed = urllib.parse.urlparse(self.url)
        if parsed.scheme not in ("wss", "ws"):
            raise ValueError(f"Unsupported WebSocket scheme: {parsed.scheme}")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        raw = socket.create_connection((host, port), timeout=self.timeout)
        if parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw, server_hostname=host)
        else:
            self.sock = raw
        self.sock.settimeout(self.timeout)

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"User-Agent: {DISCORD_USER_AGENT}\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF during WebSocket handshake")
            buf += chunk
            if len(buf) > 32768:
                raise ConnectionError("Oversized handshake response")

        header_raw, extra = buf.split(b"\r\n\r\n", 1)
        self._extra = bytearray(extra)
        lines = header_raw.decode("iso-8859-1").split("\r\n")
        if not lines or "101" not in lines[0]:
            raise ConnectionError(f"WebSocket handshake rejected: {lines[0] if lines else 'empty'}")

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        if hdrs.get("sec-websocket-accept") != expected_accept:
            raise ConnectionError("Invalid Sec-WebSocket-Accept header")

    def _recv_exact(self, n):
        out = bytearray()
        if self._extra:
            take = min(n, len(self._extra))
            out.extend(self._extra[:take])
            del self._extra[:take]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("WebSocket closed unexpectedly")
            out.extend(chunk)
        return bytes(out)

    def send_frame(self, opcode, payload=b""):
        if self.closed or not self.sock:
            return
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_json(self, obj):
        self.send_frame(self.OP_TEXT, json.dumps(obj, separators=(",", ":")))

    def has_data(self, wait_sec=0.25):
        if self._extra:
            return True
        if not self.sock or self.closed:
            return False
        if hasattr(self.sock, "pending") and self.sock.pending() > 0:
            return True
        r, _, _ = select.select([self.sock], [], [], wait_sec)
        return bool(r)

    def recv_message(self):
        """Read one complete WebSocket text message (handles fragmentation, PING/PONG, CLOSE)."""
        fragments = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else None
            payload = self._recv_exact(length) if length else b""
            if mask_key:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            if opcode == self.OP_PING:
                self.send_frame(self.OP_PONG, payload)
                continue
            if opcode == self.OP_PONG:
                continue
            if opcode == self.OP_CLOSE:
                self.closed = True
                if len(payload) >= 2:
                    self.close_code = struct.unpack("!H", payload[:2])[0]
                try:
                    self.send_frame(self.OP_CLOSE, payload[:2])
                except Exception:
                    pass
                return None

            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def close(self):
        self.closed = True
        if self.sock:
            try:
                self.send_frame(self.OP_CLOSE, struct.pack("!H", 1000))
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# -----------------------------------------------------------------------------
# CLI Commands
# -----------------------------------------------------------------------------
def _load_modal_specs_from_flags(modal_jsons, modal_files):
    specs = []
    for raw in (modal_jsons or []):
        specs.append(validate_dynamic_modal_spec(json.loads(raw)))
    for fp in (modal_files or []):
        if not os.path.isfile(fp):
            raise ValueError(f"modal file not found: {fp}")
        obj = json.loads(open(fp, "r", encoding="utf-8").read())
        if isinstance(obj, list):
            for item in obj:
                specs.append(validate_dynamic_modal_spec(item))
        else:
            specs.append(validate_dynamic_modal_spec(obj))
    return specs


def cmd_send(args, cfg, *, send_fn=None):
    files = []
    buttons = []
    selects = []
    select_jsons = []
    modal_jsons = []
    modal_files = []
    components_json_raw = None
    components_file = None
    use_stdin = False
    no_settle = False
    reply_to = None
    pos = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--file" and i + 1 < len(args):
            files.append(os.path.abspath(os.path.expanduser(args[i + 1])))
            i += 2
        elif tok.startswith("--file="):
            files.append(os.path.abspath(os.path.expanduser(tok.split("=", 1)[1])))
            i += 1
        elif tok == "--button" and i + 1 < len(args):
            buttons.append(args[i + 1])
            i += 2
        elif tok.startswith("--button="):
            buttons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select" and i + 1 < len(args):
            selects.append(args[i + 1])
            i += 2
        elif tok.startswith("--select="):
            selects.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select-json" and i + 1 < len(args):
            select_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--select-json="):
            select_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-json" and i + 1 < len(args):
            modal_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--modal-json="):
            modal_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-file" and i + 1 < len(args):
            modal_files.append(os.path.abspath(os.path.expanduser(args[i + 1])))
            i += 2
        elif tok.startswith("--modal-file="):
            modal_files.append(os.path.abspath(os.path.expanduser(tok.split("=", 1)[1])))
            i += 1
        elif tok == "--components-json" and i + 1 < len(args):
            components_json_raw = args[i + 1]
            i += 2
        elif tok.startswith("--components-json="):
            components_json_raw = tok.split("=", 1)[1]
            i += 1
        elif tok == "--components-file" and i + 1 < len(args):
            components_file = os.path.abspath(os.path.expanduser(args[i + 1]))
            i += 2
        elif tok.startswith("--components-file="):
            components_file = os.path.abspath(os.path.expanduser(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--reply-to" and i + 1 < len(args):
            reply_to = args[i + 1].strip()
            i += 2
        elif tok.startswith("--reply-to="):
            reply_to = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--stdin":
            use_stdin = True
            i += 1
        elif tok in ("--no-settle", "--alert"):
            no_settle = True
            i += 1
        elif tok.startswith("-"):
            print(f"Error: unknown option '{tok}'", file=sys.stderr)
            return 1
        else:
            pos.append(tok)
            i += 1

    if reply_to is not None and not reply_to.isdigit():
        print(f"Error: --reply-to requires a numeric Discord message ID, got '{reply_to}'", file=sys.stderr)
        return 1

    try:
        modal_specs = _load_modal_specs_from_flags(modal_jsons, modal_files)
    except Exception as exc:
        print(f"Error: invalid dynamic modal spec: {exc}", file=sys.stderr)
        return 1

    components = None
    try:
        components = build_combined_components(
            buttons=buttons,
            selects=selects,
            select_jsons=select_jsons,
            components_json_raw=components_json_raw,
            components_file=components_file,
        )
    except Exception as exc:
        print(f"Error: invalid button/select/components spec: {exc}", file=sys.stderr)
        return 1

    raw_text = sys.stdin.read() if use_stdin else " ".join(pos)
    secret_hits = detect_send_secret_leaks(raw_text, cfg=cfg)
    if secret_hits:
        print(
            f"Error: send blocked by secret-leak guard ({', '.join(secret_hits)})",
            file=sys.stderr,
        )
        return 2
    text = redact_secrets(raw_text).strip()

    for fp in files:
        if not os.path.isfile(fp):
            print(f"Error: file not found: {fp}", file=sys.stderr)
            return 1
        if os.path.getsize(fp) > MAX_ATTACHMENT_BYTES:
            print(f"Error: file exceeds 20MB limit: {fp}", file=sys.stderr)
            return 1

    if not text and not files:
        print("Error: provide text, --stdin, or --file PATH", file=sys.stderr)
        return 1

    use_bot = bool(cfg["token"] and cfg["channel_id"])
    if use_bot:
        url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages"
        token = cfg["token"]
    elif cfg["webhook_url"]:
        sep = "&" if "?" in cfg["webhook_url"] else "?"
        url = f"{cfg['webhook_url']}{sep}wait=true"
        token = None
    else:
        print("Error: neither DISCORD_BOT_TOKEN+DISCORD_CHANNEL_ID nor webhook is configured", file=sys.stderr)
        return 1

    chunks = split_message_chunks(text, MAX_CHUNK_CHARS) if text else [""]
    ensure_data_dirs(cfg)
    if modal_specs:
        register_dynamic_modals(modal_specs, cfg["dynamic_modals_file"])
    sent_img_files = [fp for fp in files if os.path.splitext(fp)[1].lower() in ALLOWED_IMG_EXTS]
    sent_aud_files = [fp for fp in files if os.path.splitext(fp)[1].lower() in ALLOWED_AUDIO_EXTS]
    sent_doc_files = [
        fp for fp in files
        if os.path.splitext(fp)[1].lower() not in ALLOWED_IMG_EXTS
        and os.path.splitext(fp)[1].lower() not in ALLOWED_AUDIO_EXTS
    ]
    send_req = send_fn or discord_send_request
    if no_settle:
        _mark_no_settle_window(cfg)
    sent_records = []
    for idx, chunk in enumerate(chunks):
        is_last = idx == len(chunks) - 1
        chunk_files = files if is_last else []
        extra = build_send_extra_payload(
            reply_to=(reply_to if (idx == 0 and reply_to and use_bot) else None),
            components=(components if (is_last and components and use_bot) else None),
        ) or None
        try:
            _, resp = send_req(url, token, chunk, file_paths=chunk_files, extra_payload=extra)
        except Exception as exc:
            print(f"Error: send failed ({redact_secrets(exc)})", file=sys.stderr)
            return 1
        if isinstance(resp, dict) and resp.get("id"):
            rec, _ = normalize_discord_message(
                resp, cfg["media_dir"], source="send", download_media=False, history_file=cfg["history_file"]
            )
            if chunk_files:
                rec["images"] = list(sent_img_files)
                rec["audio"] = list(sent_aud_files)
                rec["files"] = list(sent_doc_files)
        else:
            rec = {
                "id": f"local_{time.time_ns()}",
                "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                "author": "Chief",
                "author_id": "",
                "is_bot": True,
                "is_webhook": not use_bot,
                "channel_id": cfg["channel_id"],
                "content": chunk,
                "images": list(sent_img_files) if chunk_files else [],
                "audio": list(sent_aud_files) if chunk_files else [],
                "files": list(sent_doc_files) if chunk_files else [],
                "source": "send",
            }
        sent_records.append(rec)

    merge_history_records(sent_records, cfg["history_file"])
    if not no_settle:
        signal_reply_cleanup(cfg)
        try:
            settle_state_on_send(cfg)
        except Exception as exc:
            print(f"Warning: state settle failed ({redact_secrets(exc)})", file=sys.stderr)
    _island_toast("out", text, len(sent_img_files), len(sent_aud_files), len(sent_doc_files))
    out_obj = {
        "ok": True,
        "via": "bot" if use_bot else "webhook",
        "chunks": len(sent_records),
        "message_ids": [r["id"] for r in sent_records],
    }
    if no_settle:
        out_obj["no_settle"] = True
    if reply_to:
        out_obj["reply_to"] = reply_to
    print(json.dumps(out_obj, ensure_ascii=False))
    return 0


def _parse_speak_args(args):
    voice = DEFAULT_TTS_VOICE
    rate = DEFAULT_TTS_RATE
    pitch = DEFAULT_TTS_PITCH
    engine = "auto"
    gemini_voice = None
    style = None
    also_text = False
    use_stdin = False
    pos = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--voice" and i + 1 < len(args):
            voice = args[i + 1].strip()
            i += 2
        elif tok.startswith("--voice="):
            voice = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--rate" and i + 1 < len(args):
            rate = args[i + 1].strip()
            i += 2
        elif tok.startswith("--rate="):
            rate = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--pitch" and i + 1 < len(args):
            pitch = args[i + 1].strip()
            i += 2
        elif tok.startswith("--pitch="):
            pitch = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--engine" and i + 1 < len(args):
            engine = args[i + 1].strip().lower()
            i += 2
        elif tok.startswith("--engine="):
            engine = tok.split("=", 1)[1].strip().lower()
            i += 1
        elif tok == "--gemini-voice" and i + 1 < len(args):
            gemini_voice = args[i + 1].strip()
            i += 2
        elif tok.startswith("--gemini-voice="):
            gemini_voice = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--style" and i + 1 < len(args):
            style = args[i + 1]
            i += 2
        elif tok.startswith("--style="):
            style = tok.split("=", 1)[1]
            i += 1
        elif tok == "--also-text":
            also_text = True
            i += 1
        elif tok == "--stdin":
            use_stdin = True
            i += 1
        elif tok in ("--no-settle", "--alert"):
            no_settle = True
            i += 1
        elif tok.startswith("-"):
            raise ValueError(f"unknown option '{tok}'")
        else:
            pos.append(tok)
            i += 1
    if engine not in ("auto", "gemini", "edge"):
        raise ValueError(f"invalid --engine '{engine}' (allowed: auto, gemini, edge)")
    return {
        "voice": voice,
        "rate": rate,
        "pitch": pitch,
        "engine": engine,
        "gemini_voice": gemini_voice,
        "style": style,
        "also_text": also_text,
        "use_stdin": use_stdin,
        "pos": pos,
    }


def cmd_speak(args, cfg):
    """Synthesize speech (Gemini Emotional TTS with seamless edge-tts fallback) and post native Discord voice."""
    try:
        opts = _parse_speak_args(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    text = sys.stdin.read() if opts["use_stdin"] else " ".join(opts["pos"])
    text = re.sub(r"\s+", " ", (text or "").strip())
    if not text:
        print("Error: spoken text required (pass TEXT or --stdin)", file=sys.stderr)
        return 1

    use_bot = bool(cfg["token"] and cfg["channel_id"])
    if not use_bot and not cfg["webhook_url"]:
        print("Error: neither DISCORD_BOT_TOKEN+DISCORD_CHANNEL_ID nor webhook is configured", file=sys.stderr)
        return 1

    ensure_data_dirs(cfg)
    with tempfile.TemporaryDirectory(prefix="chief-tts-") as td:
        ogg_path = os.path.join(td, "voice-message.ogg")
        try:
            synth = synthesize_voice_with_fallback(
                text,
                ogg_path,
                cfg,
                engine=opts["engine"],
                edge_voice=opts["voice"],
                edge_rate=opts["rate"],
                edge_pitch=opts["pitch"],
                gemini_voice=opts["gemini_voice"],
                gemini_style=opts["style"],
            )
        except Exception as exc:
            print(f"Error: TTS synthesis failed: {redact_secrets(exc)}", file=sys.stderr)
            return 1

        duration_secs = synth["duration_secs"]
        waveform_b64 = synth["waveform_b64"]
        native_voice = False
        via = "bot" if use_bot else "webhook"
        resp = {}

        if use_bot:
            bot_url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages"
            voice_payload = build_voice_message_payload(duration_secs, waveform_b64, filename="voice-message.ogg")
            try:
                _, resp = discord_send_request(
                    bot_url,
                    cfg["token"],
                    content="",
                    file_paths=[(ogg_path, "voice-message.ogg", "audio/ogg")],
                    extra_payload=voice_payload,
                )
                native_voice = True
            except Exception as exc:
                log_info(f"native voice message rejected ({redact_secrets(exc)}); falling back to audio attachment")
                _, resp = discord_send_request(
                    bot_url,
                    cfg["token"],
                    content="",
                    file_paths=[(ogg_path, "voice-message.ogg", "audio/ogg")],
                )
        else:
            sep = "&" if "?" in cfg["webhook_url"] else "?"
            wh_url = f"{cfg['webhook_url']}{sep}wait=true"
            _, resp = discord_send_request(
                wh_url,
                None,
                content="",
                file_paths=[(ogg_path, "voice-message.ogg", "audio/ogg")],
            )

        mid = str((resp or {}).get("id") or f"local_{time.time_ns()}")
        rec = {
            "id": mid,
            "ts": str((resp or {}).get("timestamp") or datetime.now().astimezone().isoformat(timespec="seconds")),
            "author": "Chief",
            "author_id": str(((resp or {}).get("author") or {}).get("id") or ""),
            "is_bot": True,
            "is_webhook": not use_bot,
            "channel_id": cfg["channel_id"],
            "content": f"[voice] {text}",
            "images": [],
            "audio": [],
            "source": "speak",
        }
        merge_history_records([rec], cfg["history_file"])
        signal_reply_cleanup(cfg)
        _island_toast("out", f"[voice] {text}", 0, 0)

    if opts["also_text"]:
        cmd_send([text], cfg)

    out_info = {
        "ok": True,
        "via": via,
        "provider": synth["provider"],
        "fallback_used": synth["fallback_used"],
        "native_voice": native_voice,
        "voice": synth["voice"],
        "duration_secs": duration_secs,
        "message_id": mid,
    }
    if synth["provider"] == "edge":
        out_info["rate"] = opts["rate"]
        out_info["pitch"] = opts["pitch"]
    print(json.dumps(out_info, ensure_ascii=False))
    return 0


def cmd_install_gemini_key(args, cfg):
    """Read GEMINI_API_KEY from stdin, validate live against gemini-2.5-flash-preview-tts, save chmod 600."""
    if "--stdin" not in args:
        print("Error: pass --stdin and pipe API key via stdin (never pass keys on CLI args)", file=sys.stderr)
        return 1

    voice_override = None
    i = 0
    while i < len(args):
        if args[i] == "--voice" and i + 1 < len(args):
            voice_override = args[i + 1].strip()
            i += 2
        elif args[i].startswith("--voice="):
            voice_override = args[i].split("=", 1)[1].strip()
            i += 1
        else:
            i += 1

    api_key = sys.stdin.read().strip()
    if not api_key or len(api_key) < 20 or any(c.isspace() for c in api_key):
        print("Error: invalid Gemini API key format (empty, too short, or contains whitespace)", file=sys.stderr)
        return 1
    register_secret(api_key)

    try:
        _, model_info = gemini_api_request("GET", f"models/{GEMINI_TTS_MODEL}", api_key, timeout=15)
    except Exception as exc:
        print(f"Error: Gemini API key rejected ({redact_secrets(exc)})", file=sys.stderr)
        return 1

    existing = parse_kv_file(cfg["gemini_env_file"])
    voice = voice_override or existing.get("GEMINI_TTS_VOICE") or DEFAULT_GEMINI_VOICE
    lines = [
        f"GEMINI_API_KEY={api_key}",
        f"GEMINI_TTS_VOICE={voice}",
    ]
    if existing.get("GEMINI_TTS_STYLE"):
        lines.append(f"GEMINI_TTS_STYLE={existing['GEMINI_TTS_STYLE']}")
    atomic_write_private(cfg["gemini_env_file"], ("\n".join(lines) + "\n").encode("utf-8"), mode=0o600)

    print(json.dumps({
        "ok": True,
        "provider": "gemini",
        "model": model_info.get("name") or f"models/{GEMINI_TTS_MODEL}",
        "voice": voice,
        "env_file": cfg["gemini_env_file"],
    }, ensure_ascii=False))
    return 0


def cmd_history(args, cfg):
    limit = 20
    as_json = False
    for tok in args:
        if tok == "--json":
            as_json = True
        elif tok.isdigit():
            limit = max(1, min(int(tok), 500))

    records = read_history(cfg["history_file"])
    tail = records[-limit:]
    if as_json:
        print(json.dumps(tail, ensure_ascii=False, indent=2))
        return 0
    if not tail:
        print("(no #chief Discord history recorded yet)")
        return 0

    for r in tail:
        ts = str(r.get("ts") or "")[:19].replace("T", " ")
        role = "webhook" if r.get("is_webhook") else ("bot" if r.get("is_bot") else "human")
        author = r.get("author") or "unknown"
        content = (r.get("content") or "").strip()
        embeds_text = (r.get("embeds_text") or "").strip()
        imgs = r.get("images") or []
        auds = r.get("audio") or []
        fls = r.get("files") or []
        rep = r.get("reply_to") if isinstance(r.get("reply_to"), dict) else None
        line = f"[{ts}] ({role}) {author}: {content}" if content else f"[{ts}] ({role}) {author}:"
        print(line)
        if embeds_text:
            print(f"    [embed: {embeds_text[:200]}]")
        if rep:
            r_auth = rep.get("author") or "unknown"
            r_txt = (rep.get("content") or "").strip()
            r_emb = (rep.get("embeds_text") or "").strip()
            if r_txt and r_emb:
                r_txt = f"{r_txt} | {r_emb}"
            elif not r_txt and r_emb:
                r_txt = r_emb
            print(f"    [reply-to {rep.get('id', '')} ({r_auth}): {r_txt[:100]}]")
        for p in imgs:
            print(f"    [image: {p}]")
        for p in auds:
            print(f"    [audio: {p}]")
        for p in fls:
            print(f"    [file: {p}]")
    return 0


def cmd_sync(args, cfg):
    limit = 30
    for tok in args:
        if tok.isdigit():
            limit = max(1, min(int(tok), 100))

    if not cfg["token"]:
        print("Error: DISCORD_BOT_TOKEN not configured (run install-token --stdin first)", file=sys.stderr)
        return 1
    if not cfg["channel_id"]:
        print("Error: DISCORD_CHANNEL_ID not configured", file=sys.stderr)
        return 1

    ensure_data_dirs(cfg)
    url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages?limit={limit}"
    _, msgs = discord_json_request("GET", url, token=cfg["token"], timeout=20)
    if not isinstance(msgs, list):
        print("Error: unexpected Discord API response", file=sys.stderr)
        return 1

    hist_by_id = {str(r.get("id") or ""): r for r in read_history(cfg["history_file"]) if r.get("id")}
    # Discord returns newest-first; normalize oldest-first
    records = []
    downloaded_img = 0
    downloaded_aud = 0
    downloaded_file = 0
    rejected = 0
    for msg in reversed(msgs):
        rec, rej = normalize_discord_message(
            msg, cfg["media_dir"], source="sync", download_media=True, history_by_id=hist_by_id
        )
        if rec.get("id"):
            hist_by_id[rec["id"]] = rec
        records.append(rec)
        downloaded_img += len(rec["images"])
        downloaded_aud += len(rec["audio"])
        downloaded_file += len(rec["files"])
        rejected += len(rej)

    total = merge_history_records(records, cfg["history_file"])
    print(json.dumps({
        "ok": True,
        "fetched": len(records),
        "images": downloaded_img,
        "audio": downloaded_aud,
        "files": downloaded_file,
        "rejected_attachments": rejected,
        "history_total": total,
    }, ensure_ascii=False))
    return 0


def cmd_edit(args, cfg, *, patch_fn=None):
    """Edit an existing #chief Discord message in-place via PATCH /channels/{cid}/messages/{mid}."""
    if not args:
        print("Error: edit requires numeric <message_id>", file=sys.stderr)
        return 1
    message_id = str(args[0] or "").strip()
    if not message_id.isdigit():
        print(f"Error: edit requires numeric message_id, got '{message_id}'", file=sys.stderr)
        return 1

    buttons = []
    selects = []
    select_jsons = []
    modal_jsons = []
    modal_files = []
    components_json_raw = None
    components_file = None
    clear_components = False
    embed_title = None
    embed_desc = None
    embed_color = None
    field_specs = []
    clear_fields = False
    use_stdin = False
    pos = []
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--embed-title" and i + 1 < len(args):
            embed_title = args[i + 1]
            i += 2
        elif tok.startswith("--embed-title="):
            embed_title = tok.split("=", 1)[1]
            i += 1
        elif tok == "--embed-desc" and i + 1 < len(args):
            embed_desc = args[i + 1]
            i += 2
        elif tok.startswith("--embed-desc="):
            embed_desc = tok.split("=", 1)[1]
            i += 1
        elif tok == "--embed-color" and i + 1 < len(args):
            embed_color = args[i + 1]
            i += 2
        elif tok.startswith("--embed-color="):
            embed_color = tok.split("=", 1)[1]
            i += 1
        elif tok == "--field" and i + 1 < len(args):
            field_specs.append(args[i + 1])
            i += 2
        elif tok.startswith("--field="):
            field_specs.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--clear-fields":
            clear_fields = True
            i += 1
        elif tok == "--button" and i + 1 < len(args):
            buttons.append(args[i + 1])
            i += 2
        elif tok.startswith("--button="):
            buttons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select" and i + 1 < len(args):
            selects.append(args[i + 1])
            i += 2
        elif tok.startswith("--select="):
            selects.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select-json" and i + 1 < len(args):
            select_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--select-json="):
            select_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-json" and i + 1 < len(args):
            modal_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--modal-json="):
            modal_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-file" and i + 1 < len(args):
            modal_files.append(os.path.abspath(os.path.expanduser(args[i + 1])))
            i += 2
        elif tok.startswith("--modal-file="):
            modal_files.append(os.path.abspath(os.path.expanduser(tok.split("=", 1)[1])))
            i += 1
        elif tok == "--components-json" and i + 1 < len(args):
            components_json_raw = args[i + 1]
            i += 2
        elif tok.startswith("--components-json="):
            components_json_raw = tok.split("=", 1)[1]
            i += 1
        elif tok == "--components-file" and i + 1 < len(args):
            components_file = os.path.abspath(os.path.expanduser(args[i + 1]))
            i += 2
        elif tok.startswith("--components-file="):
            components_file = os.path.abspath(os.path.expanduser(tok.split("=", 1)[1]))
            i += 1
        elif tok == "--clear-components":
            clear_components = True
            i += 1
        elif tok == "--stdin":
            use_stdin = True
            i += 1
        elif tok in ("--no-settle", "--alert"):
            no_settle = True
            i += 1
        elif tok.startswith("-"):
            print(f"Error: unknown option '{tok}'", file=sys.stderr)
            return 1
        else:
            pos.append(tok)
            i += 1

    try:
        modal_specs = _load_modal_specs_from_flags(modal_jsons, modal_files)
    except Exception as exc:
        print(f"Error: invalid dynamic modal spec: {exc}", file=sys.stderr)
        return 1

    components = None
    try:
        if not clear_components:
            components = build_combined_components(
                buttons=buttons,
                selects=selects,
                select_jsons=select_jsons,
                components_json_raw=components_json_raw,
                components_file=components_file,
            )
    except Exception as exc:
        print(f"Error: invalid button/select/components spec: {exc}", file=sys.stderr)
        return 1

    try:
        parsed_fields = normalize_embed_fields([parse_embed_field_spec(s) for s in field_specs]) if field_specs else []
    except Exception as exc:
        print(f"Error: invalid --field spec: {exc}", file=sys.stderr)
        return 1

    color_int = EMBED_COLOR_SKY
    if embed_color is not None:
        try:
            color_int = parse_hex_color(embed_color)
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    payload = {}
    text = redact_secrets(sys.stdin.read() if use_stdin else " ".join(pos)).strip()
    if text:
        payload["content"] = text[:2000]
    if embed_title is not None or embed_desc is not None or parsed_fields or clear_fields:
        emb = {"color": color_int}
        if embed_title is not None:
            emb["title"] = redact_secrets(str(embed_title))[:256]
        if embed_desc is not None:
            emb["description"] = redact_secrets(str(embed_desc))[:4000]
        if parsed_fields:
            emb["fields"] = parsed_fields
        elif clear_fields:
            emb["fields"] = []
        payload["embeds"] = [emb]
    if clear_components:
        payload["components"] = []
    elif components is not None:
        payload["components"] = components

    if not payload:
        print("Error: edit requires at least one of TEXT/--stdin, --embed-*, --field/--clear-fields, --button/--select, or --clear-components", file=sys.stderr)
        return 1

    if patch_fn is None and not (cfg.get("token") and cfg.get("channel_id")):
        print("Error: DISCORD_BOT_TOKEN + DISCORD_CHANNEL_ID required for edit", file=sys.stderr)
        return 1

    ensure_data_dirs(cfg)
    if modal_specs:
        register_dynamic_modals(modal_specs, cfg["dynamic_modals_file"])

    url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages/{message_id}"
    try:
        if patch_fn is not None:
            patch_fn(url, cfg.get("token"), payload)
        else:
            discord_patch_request(url, cfg["token"], payload)
    except Exception as exc:
        print(f"Error: edit failed ({redact_secrets(exc)})", file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "edited": True, "message_id": message_id}, ensure_ascii=False))
    return 0


def cmd_progress(args, cfg, *, send_fn=None, patch_fn=None):
    """Manage in-place live progress cards in #chief: progress start|update."""
    if not args or args[0] not in ("start", "update"):
        print("Error: progress requires subcommand 'start' or 'update'", file=sys.stderr)
        return 1
    action = args[0]
    key = ""
    title = None
    detail = None
    steps_raw = None
    state = "working" if action == "start" else None
    state_explicit = False
    model_arg = None
    step_done = None
    field_specs = []
    clear_fields = False
    buttons = []
    selects = []
    select_jsons = []
    modal_jsons = []
    modal_files = []
    clear_components = False
    watch_pane = None
    watch_file = None
    no_sticky = False
    force_sticky = False

    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--key" and i + 1 < len(args):
            key = args[i + 1].strip()
            i += 2
        elif tok.startswith("--key="):
            key = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--title" and i + 1 < len(args):
            title = args[i + 1]
            i += 2
        elif tok.startswith("--title="):
            title = tok.split("=", 1)[1]
            i += 1
        elif tok == "--detail" and i + 1 < len(args):
            detail = args[i + 1]
            i += 2
        elif tok.startswith("--detail="):
            detail = tok.split("=", 1)[1]
            i += 1
        elif tok == "--steps" and i + 1 < len(args):
            steps_raw = args[i + 1]
            i += 2
        elif tok.startswith("--steps="):
            steps_raw = tok.split("=", 1)[1]
            i += 1
        elif tok == "--state" and i + 1 < len(args):
            state = args[i + 1].strip().lower()
            state_explicit = True
            i += 2
        elif tok.startswith("--state="):
            state = tok.split("=", 1)[1].strip().lower()
            state_explicit = True
            i += 1
        elif tok == "--model" and i + 1 < len(args):
            model_arg = args[i + 1]
            i += 2
        elif tok.startswith("--model="):
            model_arg = tok.split("=", 1)[1]
            i += 1
        elif tok == "--step-done" and i + 1 < len(args):
            step_done = args[i + 1].strip()
            i += 2
        elif tok.startswith("--step-done="):
            step_done = tok.split("=", 1)[1].strip()
            i += 1
        elif tok == "--field" and i + 1 < len(args):
            field_specs.append(args[i + 1])
            i += 2
        elif tok.startswith("--field="):
            field_specs.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--clear-fields":
            clear_fields = True
            i += 1
        elif tok == "--button" and i + 1 < len(args):
            buttons.append(args[i + 1])
            i += 2
        elif tok.startswith("--button="):
            buttons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select" and i + 1 < len(args):
            selects.append(args[i + 1])
            i += 2
        elif tok.startswith("--select="):
            selects.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--select-json" and i + 1 < len(args):
            select_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--select-json="):
            select_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-json" and i + 1 < len(args):
            modal_jsons.append(args[i + 1])
            i += 2
        elif tok.startswith("--modal-json="):
            modal_jsons.append(tok.split("=", 1)[1])
            i += 1
        elif tok == "--modal-file" and i + 1 < len(args):
            modal_files.append(os.path.abspath(os.path.expanduser(args[i + 1])))
            i += 2
        elif tok.startswith("--modal-file="):
            modal_files.append(os.path.abspath(os.path.expanduser(tok.split("=", 1)[1])))
            i += 1
        elif tok == "--clear-components":
            clear_components = True
            i += 1
        elif tok == "--watch-pane" and i + 1 < len(args):
            watch_pane = args[i + 1]
            i += 2
        elif tok.startswith("--watch-pane="):
            watch_pane = tok.split("=", 1)[1]
            i += 1
        elif tok == "--watch-file" and i + 1 < len(args):
            watch_file = args[i + 1]
            i += 2
        elif tok.startswith("--watch-file="):
            watch_file = tok.split("=", 1)[1]
            i += 1
        elif tok == "--no-sticky":
            no_sticky = True
            i += 1
        elif tok == "--sticky":
            force_sticky = True
            i += 1
        else:
            print(f"Error: unknown progress option '{tok}'", file=sys.stderr)
            return 1

    if force_sticky and no_sticky:
        print("Error: --sticky and --no-sticky are mutually exclusive", file=sys.stderr)
        return 1

    if not key:
        print("Error: progress requires --key <key>", file=sys.stderr)
        return 1

    try:
        modal_specs = _load_modal_specs_from_flags(modal_jsons, modal_files)
    except Exception as exc:
        print(f"Error: invalid dynamic modal spec: {exc}", file=sys.stderr)
        return 1

    components = None
    try:
        if not clear_components:
            components = build_combined_components(buttons=buttons, selects=selects, select_jsons=select_jsons)
    except Exception as exc:
        print(f"Error: invalid button/select spec: {exc}", file=sys.stderr)
        return 1

    try:
        parsed_fields = normalize_embed_fields([parse_embed_field_spec(s) for s in field_specs]) if field_specs else []
    except Exception as exc:
        print(f"Error: invalid --field spec: {exc}", file=sys.stderr)
        return 1

    step_done_int = None
    if step_done is not None:
        if not step_done.isdigit():
            print(f"Error: --step-done requires non-negative integer, got '{step_done}'", file=sys.stderr)
            return 1
        step_done_int = int(step_done)

    ensure_data_dirs(cfg)
    cards_file = cfg["progress_cards_file"]
    now_ts = time.time()

    if action == "start":
        if not (title and title.strip()):
            print("Error: progress start requires --title <title>", file=sys.stderr)
            return 1
        if send_fn is None and not (cfg.get("token") and cfg.get("channel_id")):
            print("Error: DISCORD_BOT_TOKEN + DISCORD_CHANNEL_ID required for progress start", file=sys.stderr)
            return 1
        eff_title = redact_secrets(title).strip()
        eff_detail = redact_secrets(detail or "")
        steps = [redact_secrets(s.strip()) for s in (steps_raw or "").split("|") if s.strip()]
        eff_fields = parsed_fields if parsed_fields else []
        eff_watch_pane = (watch_pane or "").strip()
        eff_watch_file = (
            os.path.abspath(os.path.expanduser(watch_file.strip()))
            if (watch_file or "").strip()
            else ""
        )
        tr_model = extract_transcript_model(eff_watch_file) if eff_watch_file else ""
        explicit_model = _format_model_display_name(model_arg or "")
        pane_model = (
            extract_tmux_pane_model(eff_watch_pane)
            if (eff_watch_pane and not tr_model and (not explicit_model or _is_generic_model_hint(explicit_model)))
            else ""
        )
        eff_model = _resolve_effective_model(
            explicit_model=model_arg or "",
            detected_transcript_model=tr_model,
            detected_pane_model=pane_model,
        )
        embed = build_progress_embed(
            eff_title, "working", detail=eff_detail, steps=steps, step_done=step_done_int or 0, elapsed_s=0,
            fields=eff_fields, model=eff_model,
        )
        extra = build_send_extra_payload(embeds=[embed], components=components)
        if modal_specs:
            register_dynamic_modals(modal_specs, cfg["dynamic_modals_file"])
        url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages"
        try:
            if send_fn is not None:
                _, resp = send_fn(url, cfg.get("token"), "", extra_payload=extra)
            else:
                _, resp = discord_send_request(url, cfg["token"], "", extra_payload=extra)
        except Exception as exc:
            print(f"Error: progress start failed ({redact_secrets(exc)})", file=sys.stderr)
            return 1
        mid = str((resp or {}).get("id") or "")
        if not mid:
            print("Error: Discord did not return message_id for progress card", file=sys.stderr)
            return 1
        eff_sticky = not no_sticky
        with _locked_registry(cards_file):
            cards = load_progress_cards(cards_file, now=now_ts)
            cards[key] = {
                "message_id": mid,
                "title": _strip_button_emojis(eff_title) or eff_title,
                "detail": eff_detail,
                "steps": steps,
                "step_done": step_done_int or 0,
                "state": "working",
                "model": eff_model,
                "fields": eff_fields,
                "components": components if components else [],
                "watch_pane": eff_watch_pane,
                "watch_file": eff_watch_file,
                "sticky": eff_sticky,
                "created_ts": now_ts,
                "updated_ts": now_ts,
            }
            save_progress_cards(cards, cards_file, now=now_ts)
        if send_fn is None:
            signal_reply_cleanup(cfg)
        out_start = {"ok": True, "key": key, "message_id": mid, "state": "working", "sticky": eff_sticky}
        if eff_model:
            out_start["model"] = eff_model
        if eff_watch_pane:
            out_start["watch_pane"] = eff_watch_pane
        if eff_watch_file:
            out_start["watch_file"] = eff_watch_file
        print(json.dumps(out_start, ensure_ascii=False))
        return 0

    # action == "update"
    if state_explicit and state not in PROGRESS_STATES:
        print(f"Error: invalid --state '{state}' (allowed: {', '.join(PROGRESS_STATES.keys())})", file=sys.stderr)
        return 1
    with _locked_registry(cards_file):
        cards = load_progress_cards(cards_file, now=now_ts)
        entry = cards.get(key)
    if not isinstance(entry, dict) or not str(entry.get("message_id") or "").isdigit():
        print(f"Error: unknown progress card key '{key}'", file=sys.stderr)
        return 1
    if not state_explicit:
        state = str(entry.get("state") or "working").strip().lower()
        if state not in PROGRESS_STATES:
            print(f"Error: invalid stored --state '{state}' (allowed: {', '.join(PROGRESS_STATES.keys())})", file=sys.stderr)
            return 1
    if patch_fn is None and not (cfg.get("token") and cfg.get("channel_id")):
        print("Error: DISCORD_BOT_TOKEN + DISCORD_CHANNEL_ID required for progress update", file=sys.stderr)
        return 1

    mid = str(entry["message_id"])
    eff_title = redact_secrets(title).strip() if (title and title.strip()) else redact_secrets(str(entry.get("title") or key))
    eff_detail = redact_secrets(detail) if detail is not None else redact_secrets(str(entry.get("detail") or ""))
    eff_steps = (
        [redact_secrets(s.strip()) for s in steps_raw.split("|") if s.strip()]
        if steps_raw is not None
        else [redact_secrets(str(s)) for s in (entry.get("steps") or [])]
    )
    eff_done = step_done_int if step_done_int is not None else int(entry.get("step_done") or 0)
    if state == "done" and eff_steps:
        eff_done = len(eff_steps)
    created_ts = float(entry.get("created_ts") or now_ts)
    elapsed_s = max(0, int(now_ts - created_ts))
    if parsed_fields:
        eff_fields = parsed_fields
    elif clear_fields:
        eff_fields = []
    else:
        eff_fields = normalize_embed_fields(entry.get("fields") or [])
    if clear_components:
        eff_components = []
    elif components is not None:
        eff_components = components
    else:
        eff_components = list(entry.get("components") or [])

    scan_wp = watch_pane.strip() if watch_pane is not None else str(entry.get("watch_pane") or "").strip()
    if watch_file is not None:
        scan_wf = os.path.abspath(os.path.expanduser(watch_file.strip())) if watch_file.strip() else ""
    else:
        scan_wf = str(entry.get("watch_file") or "").strip()
    tr_model = extract_transcript_model(scan_wf) if scan_wf else ""
    existing_model = str(entry.get("model") or "").strip()
    explicit_model = _format_model_display_name(model_arg or "")
    pane_model = (
        extract_tmux_pane_model(scan_wp)
        if (scan_wp and not tr_model and (not (explicit_model or existing_model) or _is_generic_model_hint(explicit_model or existing_model)))
        else ""
    )
    eff_model = _resolve_effective_model(
        explicit_model=model_arg or "",
        existing_model=existing_model,
        detected_transcript_model=tr_model,
        detected_pane_model=pane_model,
    )

    embed = build_progress_embed(
        eff_title, state, detail=eff_detail, steps=eff_steps, step_done=eff_done, elapsed_s=elapsed_s,
        fields=eff_fields, model=eff_model,
    )
    payload = {"embeds": [embed]}
    if clear_components:
        payload["components"] = []
    elif components is not None:
        payload["components"] = components

    if modal_specs:
        register_dynamic_modals(modal_specs, cfg["dynamic_modals_file"])

    def _do_patch(target_mid):
        u = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages/{target_mid}"
        if patch_fn is not None:
            patch_fn(u, cfg.get("token"), payload)
        else:
            discord_patch_request(u, cfg["token"], payload)

    patched_mid = mid
    try:
        _do_patch(patched_mid)
    except Exception as exc:
        is_404 = (isinstance(exc, DiscordHTTPError) and exc.code == 404) or "HTTP 404" in str(exc)
        if is_404:
            with _locked_registry(cards_file):
                latest_cards = load_progress_cards(cards_file, now=now_ts)
                latest_mid = str((latest_cards.get(key) or {}).get("message_id") or "").strip()
            if latest_mid.isdigit() and latest_mid != patched_mid:
                patched_mid = latest_mid
                try:
                    _do_patch(patched_mid)
                except Exception as exc2:
                    print(f"Error: progress update failed ({redact_secrets(exc2)})", file=sys.stderr)
                    return 1
            else:
                print(f"Error: progress update failed ({redact_secrets(exc)})", file=sys.stderr)
                return 1
        else:
            print(f"Error: progress update failed ({redact_secrets(exc)})", file=sys.stderr)
            return 1

    if state in ("done", "failed"):
        eff_watch_pane = ""
        eff_watch_file = ""
        eff_sticky = False
    else:
        if force_sticky:
            eff_sticky = True
        elif no_sticky:
            eff_sticky = False
        else:
            eff_sticky = bool(entry.get("sticky", False))
        eff_watch_pane = watch_pane.strip() if watch_pane is not None else str(entry.get("watch_pane") or "").strip()
        if watch_file is not None:
            eff_watch_file = os.path.abspath(os.path.expanduser(watch_file.strip())) if watch_file.strip() else ""
        else:
            eff_watch_file = str(entry.get("watch_file") or "").strip()

    with _locked_registry(cards_file):
        latest_cards = load_progress_cards(cards_file, now=now_ts)
        latest_entry = latest_cards.get(key) if isinstance(latest_cards.get(key), dict) else dict(entry)
        disk_mid = str(latest_entry.get("message_id") or "").strip()
        final_mid = disk_mid if disk_mid.isdigit() else patched_mid
        latest_entry.update({
            "message_id": final_mid,
            "title": _strip_button_emojis(eff_title) or eff_title,
            "detail": eff_detail,
            "steps": eff_steps,
            "step_done": eff_done,
            "state": state,
            "model": eff_model,
            "fields": eff_fields,
            "components": eff_components,
            "watch_pane": eff_watch_pane,
            "watch_file": eff_watch_file,
            "sticky": eff_sticky,
            "updated_ts": now_ts,
        })
        latest_cards[key] = latest_entry
        save_progress_cards(latest_cards, cards_file, now=now_ts)

    # If sticky glide replaced message_id while PATCH was in-flight, sync final state onto the new message too
    if final_mid != patched_mid:
        try:
            _do_patch(final_mid)
        except Exception as sync_exc:
            log_info(f"progress update post-glide sync PATCH msg={final_mid} ignored: {redact_secrets(sync_exc)}")

    out_upd = {"ok": True, "key": key, "message_id": final_mid, "state": state, "sticky": eff_sticky}
    if eff_model:
        out_upd["model"] = eff_model
    if eff_watch_pane:
        out_upd["watch_pane"] = eff_watch_pane
    if eff_watch_file:
        out_upd["watch_file"] = eff_watch_file
    print(json.dumps(out_upd, ensure_ascii=False))
    return 0


def cmd_panel(args, cfg):
    """Post the cold-Catppuccin native quick-action button panel to #chief."""
    if not (cfg.get("token") and cfg.get("channel_id")):
        print("Error: DISCORD_BOT_TOKEN + DISCORD_CHANNEL_ID required for interactive panel", file=sys.stderr)
        return 1
    embed, components = build_panel_payload()
    extra = build_send_extra_payload(embeds=[embed], components=components)
    url = f"{DISCORD_API}/channels/{cfg['channel_id']}/messages"
    _, resp = discord_send_request(url, cfg["token"], "", extra_payload=extra)
    mid = str((resp or {}).get("id") or "")
    ensure_data_dirs(cfg)
    if mid:
        rec, _ = normalize_discord_message(
            resp, cfg["media_dir"], source="panel", download_media=False, history_file=cfg["history_file"]
        )
        merge_history_records([rec], cfg["history_file"])
    signal_reply_cleanup(cfg)
    print(json.dumps({"ok": True, "panel": True, "message_id": mid}, ensure_ascii=False))
    return 0


def cmd_status(args, cfg, *, request_fn=None, sleep_fn=None):
    """Swap pending status reaction on active user message(s): working (⚙️), warn (⚠️), or done (👌)."""
    reason = ""
    msg_id = ""
    positional = []
    i = 0
    while i < len(args):
        arg = str(args[i])
        if arg == "--reason":
            if i + 1 >= len(args):
                print("Error: --reason requires a value", file=sys.stderr)
                return 1
            reason = args[i + 1]
            i += 2
        elif arg == "--msg":
            if i + 1 >= len(args):
                print("Error: --msg requires a message ID", file=sys.stderr)
                return 1
            msg_id = str(args[i + 1]).strip()
            if not msg_id.isdigit():
                print(f"Error: invalid --msg '{msg_id}' (expected numeric snowflake ID)", file=sys.stderr)
                return 1
            i += 2
        elif arg.startswith("-"):
            print(f"Error: unknown status flag '{arg}' (expected [--reason TEXT] [--msg ID])", file=sys.stderr)
            return 1
        else:
            positional.append(arg)
            i += 1
    if len(positional) != 1:
        print("Error: status requires <working|warn|done> [--reason TEXT] [--msg ID]", file=sys.stderr)
        return 1
    status_key = str(positional[0] or "").strip().lower()
    if status_key not in SEEN_STATUS_MAP:
        allowed = "|".join(SEEN_STATUS_MAP.keys())
        print(f"Error: invalid status '{positional[0]}' (expected {allowed})", file=sys.stderr)
        return 1
    res = update_pending_seen_status(
        cfg,
        status_key,
        request_fn=request_fn,
        sleep_fn=sleep_fn,
        reason=reason,
        message_id=msg_id,
    )
    print(json.dumps(res, ensure_ascii=False))
    return 0


def cmd_state(args, cfg):
    """Inspect current chat state machine snapshot and recent transitions."""
    as_json = False
    as_mermaid = False
    for arg in args:
        if arg == "--json":
            as_json = True
        elif arg == "--mermaid":
            as_mermaid = True
        else:
            print(f"Error: unknown state flag '{arg}' (expected [--json | --mermaid])", file=sys.stderr)
            return 1
    if as_json and as_mermaid:
        print("Error: --json and --mermaid are mutually exclusive", file=sys.stderr)
        return 1
    if as_mermaid:
        print(build_chat_state_mermaid(), end="")
        return 0
    snap = read_state_snapshot(cfg)
    if as_json:
        print(json.dumps(snap, ensure_ascii=False))
    else:
        prev_s = snap["prev_state"] or "-"
        mid_s = snap["message_id"] or "-"
        why_s = snap["reason"] or "-"
        active_tasks = snap.get("active_tasks") or {}
        active_ids = sorted(active_tasks.keys())
        tasks_s = f"{len(active_ids)} [{','.join(active_ids)}]" if active_ids else "0"
        print(
            f"state={snap['state']} prev={prev_s} seq={snap['seq']} active_tasks={tasks_s} "
            f"msg={mid_s} ts={snap['ts']} reason={why_s}"
        )
        for ent in snap["history"][-8:]:
            e_mid = ent.get("message_id") or "-"
            e_why = ent.get("reason") or "-"
            print(
                f"  #{ent['seq']} {ent['from']} -> {ent['to']} ({e_why}) "
                f"msg={e_mid} ts={ent['ts']}"
            )
    return 0


def cmd_typing_stop(args, cfg):
    """Stop active typing keepalive and clear any pending receipt (e.g. intentional silence)."""
    ensure_data_dirs(cfg)
    cleared = signal_reply_cleanup(cfg, replace_thinking=False)
    print(json.dumps({"ok": True, "typing_stopped": True, "cleared_seen": cleared}, ensure_ascii=False))
    return 0


def cmd_react(args, cfg, *, request_fn=None, sleep_fn=None):
    """React to a #chief message with one or more emojis/moods, stop typing keepalive, and clear pending 👌 receipt."""
    if len(args) < 2:
        print("Error: react requires <message_id> <e1> [e2 ...]", file=sys.stderr)
        return 1
    message_id = str(args[0] or "").strip()
    if not message_id.isdigit():
        print(f"Error: react requires numeric message_id, got '{message_id}'", file=sys.stderr)
        return 1

    guild_emojis = load_guild_emojis(cfg)
    last_by_mood = load_reaction_state(cfg)
    resolved_list = []
    seen_tokens = set()
    for raw_tok in args[1:]:
        try:
            resolved = resolve_reaction_token(raw_tok, guild_emojis=guild_emojis, last_by_mood=last_by_mood)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if resolved not in seen_tokens:
            seen_tokens.add(resolved)
            resolved_list.append(resolved)

    ch_id = str(cfg.get("channel_id") or "").strip()
    token = (cfg.get("token") or "").strip()
    if not ch_id or (request_fn is None and not token):
        print("Error: DISCORD_BOT_TOKEN + DISCORD_CHANNEL_ID required for react", file=sys.stderr)
        return 1

    ensure_data_dirs(cfg)
    slp = sleep_fn if sleep_fn is not None else (time.sleep if request_fn is None else (lambda _s: None))
    for idx, emoji in enumerate(resolved_list):
        if idx > 0:
            slp(REACTION_PACING_S)
        encoded_emoji = encode_reaction_for_url(emoji)
        url = f"{DISCORD_API}/channels/{ch_id}/messages/{message_id}/reactions/{encoded_emoji}/@me"
        try:
            _reaction_http_with_retry(
                "PUT", url, token, timeout=5.0, request_fn=request_fn, sleep_fn=slp
            )
        except (DiscordHTTPError, urllib.error.HTTPError) as exc:
            print(f"Error: react failed (HTTP {exc.code}): {redact_secrets(str(exc))}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"Error: react failed ({redact_secrets(exc)})", file=sys.stderr)
            return 1

    save_reaction_state(cfg, last_by_mood)
    if os.path.isfile(_pending_seen_path(cfg)):
        slp(REACTION_PACING_S)
    signal_reply_cleanup(cfg, request_fn=request_fn, sleep_fn=slp, replace_thinking=False)
    print(json.dumps({
        "ok": True,
        "reacted": True,
        "message_id": message_id,
        "emoji": resolved_list[0],
        "emojis": resolved_list,
    }, ensure_ascii=False))
    return 0


def cmd_emojis(args, cfg, *, json_request_fn=None):
    """List reaction mood categories + cached guild emojis, or sync custom guild emojis from Discord."""
    if len(args) > 1:
        print("Error: emojis usage: emojis [list|sync]", file=sys.stderr)
        return 1
    sub = str(args[0]).strip().lower() if args else "list"
    if sub not in ("list", "sync"):
        print(f"Error: unknown emojis action '{sub}' (expected list or sync)", file=sys.stderr)
        return 1

    if sub == "list":
        cached = load_guild_emojis(cfg)
        print(json.dumps({
            "ok": True,
            "moods": {k: list(v) for k, v in REACTION_MOODS.items()},
            "mood_count": len(REACTION_MOODS),
            "guild_emojis": cached,
            "guild_emoji_count": len(cached),
        }, ensure_ascii=False))
        return 0

    token = (cfg.get("token") or "").strip()
    if json_request_fn is None and not token:
        print("Error: DISCORD_BOT_TOKEN required for emojis sync", file=sys.stderr)
        return 1
    req_fn = json_request_fn or discord_json_request

    guild_id = str(cfg.get("guild_id") or "").strip()
    if not guild_id:
        ch_id = str(cfg.get("channel_id") or "").strip()
        if not ch_id:
            print("Error: DISCORD_GUILD_ID or DISCORD_CHANNEL_ID required for emojis sync", file=sys.stderr)
            return 1
        try:
            _, ch_meta = req_fn("GET", f"{DISCORD_API}/channels/{ch_id}", token=token, timeout=10)
        except Exception as exc:
            print(f"Error: failed to resolve guild_id from channel ({redact_secrets(exc)})", file=sys.stderr)
            return 1
        guild_id = str((ch_meta or {}).get("guild_id") or "").strip()
        if not guild_id:
            print("Error: channel metadata missing guild_id", file=sys.stderr)
            return 1

    try:
        _, raw_emojis = req_fn("GET", f"{DISCORD_API}/guilds/{guild_id}/emojis", token=token, timeout=10)
    except Exception as exc:
        print(f"Error: emojis sync failed ({redact_secrets(exc)})", file=sys.stderr)
        return 1

    items = []
    for raw in (raw_emojis if isinstance(raw_emojis, list) else []):
        if not isinstance(raw, dict):
            continue
        eid = str(raw.get("id") or "").strip()
        ename = str(raw.get("name") or "").strip()
        if not eid or not ename:
            continue
        items.append({
            "id": eid,
            "name": ename,
            "animated": bool(raw.get("animated", False)),
            "available": bool(raw.get("available", True)),
            "token": f"{ename}:{eid}",
        })

    out_file = save_guild_emojis(cfg, guild_id, items)
    print(json.dumps({
        "ok": True,
        "synced": True,
        "guild_id": guild_id,
        "count": len(items),
        "names": [e["name"] for e in items],
        "file": out_file,
    }, ensure_ascii=False))
    return 0


def cmd_health(args, cfg):
    """Deep health check CLI for chief-discord daemon & inbox (exit 0 healthy, 1 unhealthy)."""
    as_json = "--json" in args
    res = evaluate_health(cfg)
    if as_json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        lat_s = f"{res['heartbeat_ms']}ms" if res["heartbeat_ms"] is not None else "n/a"
        ack_s = f"{res['ack_age_s']:.0f}s" if res["ack_age_s"] is not None else "n/a"
        up_s = format_uptime(res["uptime_s"] or 0) if res["uptime_s"] is not None else "n/a"
        inb = res["inbox"]
        print(
            f"[{res['status']}] service={res['service']} state={res['state']} pid={res['pid']} "
            f"uptime={up_s} hb={lat_s} ack_age={ack_s} missed={res['missed_acks']} "
            f"reconnects={res['reconnects']} unread={inb['unread_count']} (lag={inb['oldest_unread_age_s']:.0f}s)"
        )
        for reason in res["reasons"]:
            print(f"  - {reason}")
    return 0 if res["ok"] else 1


def cmd_install_token(args, cfg):
    if "--stdin" not in args:
        print("Error: pass --stdin and pipe token via stdin (never pass tokens on CLI args)", file=sys.stderr)
        return 1

    token = sys.stdin.read().strip()
    if not token or len(token) < 20 or any(c.isspace() for c in token):
        print("Error: invalid bot token format (empty, too short, or contains whitespace)", file=sys.stderr)
        return 1
    register_secret(token)

    if not cfg["channel_id"]:
        print("Error: DISCORD_CHANNEL_ID missing in chief-discord.meta", file=sys.stderr)
        return 1

    try:
        _, me = discord_json_request("GET", f"{DISCORD_API}/users/@me", token=token, timeout=15)
    except Exception as exc:
        print(f"Error: bot token rejected by Discord /users/@me ({redact_secrets(exc)})", file=sys.stderr)
        return 1

    try:
        _, ch = discord_json_request("GET", f"{DISCORD_API}/channels/{cfg['channel_id']}", token=token, timeout=15)
    except Exception as exc:
        print(
            f"Error: bot cannot access #chief channel {cfg['channel_id']} "
            f"(invite bot to server/channel with View Channel + Read Message History + Send Messages; {redact_secrets(exc)})",
            file=sys.stderr,
        )
        return 1

    existing_env = parse_kv_file(cfg["env_file"])
    lines = [
        f"DISCORD_BOT_TOKEN={token}",
        f"DISCORD_CHANNEL_ID={cfg['channel_id']}",
    ]
    if cfg.get("guild_id"):
        lines.append(f"DISCORD_GUILD_ID={cfg['guild_id']}")
    if existing_env.get("DISCORD_ALLOWED_USER_IDS"):
        lines.append(f"DISCORD_ALLOWED_USER_IDS={existing_env['DISCORD_ALLOWED_USER_IDS']}")
    atomic_write_private(cfg["env_file"], ("\n".join(lines) + "\n").encode("utf-8"), mode=0o600)

    cfg["token"] = token
    sync_rc = cmd_sync(["30"], cfg)

    if sys.platform == "darwin":
        ok_svc, svc_err = _launchd_enable_now(DEFAULT_SERVICE_NAME)
        if not ok_svc:
            print(f"Error: failed to enable/start {_launchd_label(DEFAULT_SERVICE_NAME)}: {svc_err}", file=sys.stderr)
            return 1
    else:
        r1 = subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
        r2 = subprocess.run(["systemctl", "--user", "enable", "--now", DEFAULT_SERVICE_NAME], capture_output=True, text=True)
        if r1.returncode != 0 or r2.returncode != 0:
            print(f"Error: failed to enable/start {DEFAULT_SERVICE_NAME}: {r1.stderr} {r2.stderr}", file=sys.stderr)
            return 1

    print(json.dumps({
        "ok": True,
        "bot_username": me.get("username"),
        "bot_id": me.get("id"),
        "channel_id": cfg["channel_id"],
        "channel_name": ch.get("name"),
        "env_file": cfg["env_file"],
        "sync_rc": sync_rc,
        "service": "enabled+active",
    }, ensure_ascii=False))
    return 0


def cmd_daemon(cfg):
    if not cfg["token"]:
        log_info("FATAL: DISCORD_BOT_TOKEN not configured")
        return 1
    if not cfg["channel_id"]:
        log_info("FATAL: DISCORD_CHANNEL_ID not configured")
        return 1

    ensure_data_dirs(cfg)
    stop_flag = {"stop": False}
    watcher_stop = threading.Event()

    def _on_signal(signum, _frame):
        log_info(f"received signal {signum}, shutting down cleanly")
        stop_flag["stop"] = True
        watcher_stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    session_id = None
    resume_url = None
    last_seq = None
    backoff = 2.0
    hb = HeartbeatTracker(max_missed_acks=MAX_MISSED_HEARTBEAT_ACKS)
    keepalive = TypingKeepalive(
        interval_s=TYPING_KEEPALIVE_INTERVAL_S,
        max_secs=TYPING_KEEPALIVE_MAX_S,
        initial_delay_s=TYPING_KEEPALIVE_INITIAL_DELAY_S,
    )
    watcher = ProgressWatcher(cfg)
    watcher_thread = threading.Thread(
        target=watcher.run_forever,
        args=(watcher_stop,),
        name="discord-progress-watcher",
        daemon=True,
    )
    watcher_thread.start()
    health_file = cfg.get("health_file") or os.path.join(cfg["data_dir"], "health.json")

    runtime_state = {
        "pid": os.getpid(),
        "started_ts": round(time.time(), 3),
        "state": "CONNECTING",
        "channel_id": cfg["channel_id"],
        "bot_username": "",
        "bot_user_id": "",
        "seq": None,
        "session_active": False,
        "heartbeat_interval_s": None,
        "heartbeat_ms": None,
        "last_hb_sent_ts": None,
        "last_ack_ts": None,
        "missed_acks": 0,
        "reconnects": 0,
        "messages_in": 0,
        "bang_commands": 0,
        "last_event_ts": None,
        "last_error": "",
    }

    def _flush_health():
        runtime_state["seq"] = last_seq
        runtime_state["session_active"] = bool(session_id)
        runtime_state["heartbeat_interval_s"] = hb.interval_s
        runtime_state["heartbeat_ms"] = hb.heartbeat_ms
        runtime_state["last_hb_sent_ts"] = round(hb.last_sent_ts, 3) if hb.last_sent_ts is not None else None
        runtime_state["last_ack_ts"] = round(hb.last_ack_ts, 3) if hb.last_ack_ts is not None else None
        runtime_state["missed_acks"] = hb.missed_acks
        write_health_telemetry(health_file, runtime_state)

    _flush_health()

    def _run_maint():
        try:
            m = run_retention_maintenance(cfg)
            if m["history"]["rotated"] or m["media"]["pruned_count"] > 0 or m["inbox"]["rotated"]:
                log_info(
                    f"maintenance: history={m['history']['before_lines']}->{m['history']['after_lines']} "
                    f"media_pruned={m['media']['pruned_count']} ({m['media']['freed_bytes']}B) "
                    f"inbox_rotated={m['inbox']['rotated']}"
                )
        except Exception as exc:
            log_info(f"maintenance error: {redact_secrets(exc)}")

    _run_maint()
    next_maint_mono = time.monotonic() + MAINTENANCE_INTERVAL_S

    while not stop_flag["stop"]:
        ws = None
        try:
            if resume_url and session_id and last_seq is not None:
                gw_url = resume_url
                if "v=" not in gw_url:
                    gw_url = gw_url.rstrip("/") + "/?v=10&encoding=json"
            else:
                try:
                    _, gw_info = discord_json_request("GET", f"{DISCORD_API}/gateway/bot", token=cfg["token"], timeout=15)
                    base_gw = str(gw_info.get("url") or "wss://gateway.discord.gg").rstrip("/")
                except Exception:
                    base_gw = "wss://gateway.discord.gg"
                gw_url = f"{base_gw}/?v=10&encoding=json"

            runtime_state["state"] = "CONNECTING"
            _flush_health()
            log_info(f"connecting gateway ({'resume' if session_id else 'identify'}) for channel {cfg['channel_id']}")
            ws = SimpleTLSWebSocket(gw_url, timeout=20)
            ws.connect()

            next_hb = None
            last_presence_sig = None
            last_presence_stat = object()
            last_snapshot_stat = object()
            next_topic_due_mono = None
            next_working_check_mono = 0.0
            hb.reset_connection()

            while not stop_flag["stop"] and not ws.closed:
                now = time.monotonic()
                if now >= next_maint_mono:
                    _run_maint()
                    next_maint_mono = now + MAINTENANCE_INTERVAL_S
                if runtime_state["state"] == "READY":
                    if now >= next_working_check_mono:
                        next_working_check_mono = now + 30.0
                        try:
                            wd_fired, wd_snap = check_stale_working_state(cfg)
                            if wd_fired:
                                log_info(
                                    f"working watchdog transitioned stale WORKING to WARN "
                                    f"(reason={wd_snap.get('reason')} seq={wd_snap.get('seq')})"
                                )
                        except Exception as w_exc:
                            log_info(f"working watchdog error: {redact_secrets(w_exc)}")
                        try:
                            rec = reconcile_chief_state(cfg)
                            if rec.get("healed"):
                                log_info(
                                    f"reconciler healed presence.json: "
                                    f"{rec['actual']} -> {rec['desired']}"
                                )
                        except Exception as r_exc:
                            log_info(f"reconciler error: {redact_secrets(r_exc)}")
                        try:
                            srec = reconcile_stale_thinking_reaction(cfg)
                            if srec.get("healed"):
                                log_info(
                                    f"reconciler healed stale thinking reaction: "
                                    f"msg={srec.get('message_id')} age_s={srec.get('age_s')} "
                                    f"state={srec.get('state')} updated={srec.get('updated')}"
                                )
                        except Exception as sr_exc:
                            log_info(f"stale thinking reconciler error: {redact_secrets(sr_exc)}")
                    cur_pstat = _presence_file_stat_key(cfg)
                    if cur_pstat != last_presence_stat:
                        try:
                            last_presence_sig, p_sent = sync_presence_if_changed(cfg, ws, last_presence_sig)
                            last_presence_stat = cur_pstat
                            if p_sent:
                                log_info(f"presence updated: status={last_presence_sig[0]} text={last_presence_sig[1]}")
                        except Exception as p_exc:
                            log_info(f"presence sync error: {redact_secrets(p_exc)}")
                    cur_sstat = _state_snapshot_file_stat_key(cfg)
                    if cur_sstat != last_snapshot_stat or (next_topic_due_mono is not None and now >= next_topic_due_mono):
                        try:
                            t_res = sync_channel_topic_if_due(cfg, read_state_snapshot(cfg))
                            last_snapshot_stat = cur_sstat
                            if t_res.get("synced"):
                                next_topic_due_mono = None
                                log_info(f"channel topic updated: {t_res['topic']}")
                            elif t_res.get("skipped") == "cooldown":
                                next_topic_due_mono = time.monotonic() + max(1.0, float(t_res.get("wait_s") or 60.0))
                            else:
                                next_topic_due_mono = None
                        except Exception as t_exc:
                            last_snapshot_stat = cur_sstat
                            next_topic_due_mono = None
                            log_info(f"channel topic sync error: {redact_secrets(t_exc)}")
                if next_hb is not None and now >= next_hb:
                    if not hb.on_send(now_mono=now, now_ts=time.time()):
                        _flush_health()
                        raise ConnectionError(
                            f"heartbeat ACK timeout: {hb.missed_acks} consecutive missed ACKs (zombie connection)"
                        )
                    ws.send_json({"op": 1, "d": last_seq})
                    next_hb = now + hb.interval_s
                    _flush_health()

                wait_s = 0.5
                if next_hb is not None:
                    wait_s = max(0.05, min(0.5, next_hb - time.monotonic()))

                if not ws.has_data(wait_s):
                    continue

                raw = ws.recv_message()
                if raw is None:
                    log_info(f"gateway closed (code={ws.close_code})")
                    if ws.close_code in (4004, 4010, 4011, 4012, 4013, 4014):
                        runtime_state["state"] = "STOPPED"
                        runtime_state["last_error"] = f"fatal gateway close {ws.close_code}"
                        _flush_health()
                        log_info(f"FATAL non-resumable gateway close code {ws.close_code}")
                        return 1
                    break

                pkt = json.loads(raw)
                op = pkt.get("op")
                seq = pkt.get("s")
                if seq is not None:
                    last_seq = seq
                ev = pkt.get("t")
                d = pkt.get("d")

                if op == 10:  # HELLO
                    hb_interval = max(5.0, float((d or {}).get("heartbeat_interval", 41250)) / 1000.0)
                    hb.reset_connection(interval_s=hb_interval)
                    # Early first heartbeat (~1.8s) so heartbeat_ms & last_ack_ts populate immediately
                    next_hb = time.monotonic() + min(2.0, hb_interval * 0.08)
                    runtime_state["state"] = "IDENTIFYING"
                    _flush_health()
                    if session_id and last_seq is not None:
                        ws.send_json({
                            "op": 6,
                            "d": {"token": cfg["token"], "session_id": session_id, "seq": last_seq},
                        })
                    else:
                        init_pres = read_presence_state(cfg)
                        ws.send_json({
                            "op": 2,
                            "d": {
                                "token": cfg["token"],
                                "intents": GATEWAY_INTENTS,
                                "properties": {"os": "linux", "browser": "chief-discord", "device": "chief-discord"},
                                "presence": build_presence_payload(init_pres["text"], init_pres["discord_status"])["d"],
                            },
                        })
                elif op == 1:  # Immediate heartbeat requested
                    if hb.on_send():
                        ws.send_json({"op": 1, "d": last_seq})
                        _flush_health()
                elif op == 11:  # HEARTBEAT_ACK
                    hb.on_ack()
                    runtime_state["last_event_ts"] = round(time.time(), 3)
                    _flush_health()
                elif op == 7:  # RECONNECT
                    log_info("gateway requested RECONNECT")
                    break
                elif op == 9:  # INVALID_SESSION
                    resumable = bool(d)
                    log_info(f"gateway INVALID_SESSION resumable={resumable}")
                    if not resumable:
                        session_id = None
                        resume_url = None
                        last_seq = None
                    time.sleep(random.uniform(1.0, 5.0))
                    break
                elif op == 0:  # DISPATCH
                    runtime_state["last_event_ts"] = round(time.time(), 3)
                    if ev == "READY":
                        session_id = (d or {}).get("session_id")
                        resume_url = (d or {}).get("resume_gateway_url")
                        backoff = 2.0
                        bot_obj = (d or {}).get("user") or {}
                        bot_u = bot_obj.get("username", "bot")
                        runtime_state["bot_username"] = bot_u
                        runtime_state["bot_user_id"] = str(bot_obj.get("id") or "")
                        runtime_state["state"] = "READY"
                        runtime_state["last_error"] = ""
                        try:
                            last_presence_sig, p_sent = sync_presence_if_changed(cfg, ws, None)
                            last_presence_stat = _presence_file_stat_key(cfg)
                            if p_sent:
                                log_info(f"presence initialized: status={last_presence_sig[0]} text={last_presence_sig[1]}")
                        except Exception as p_exc:
                            log_info(f"presence init error: {redact_secrets(p_exc)}")
                        try:
                            t_res = sync_channel_topic_if_due(cfg, read_state_snapshot(cfg))
                            last_snapshot_stat = _state_snapshot_file_stat_key(cfg)
                            if t_res.get("synced"):
                                next_topic_due_mono = None
                                log_info(f"channel topic initialized: {t_res['topic']}")
                            elif t_res.get("skipped") == "cooldown":
                                next_topic_due_mono = time.monotonic() + max(1.0, float(t_res.get("wait_s") or 60.0))
                            else:
                                next_topic_due_mono = None
                        except Exception as t_exc:
                            last_snapshot_stat = _state_snapshot_file_stat_key(cfg)
                            next_topic_due_mono = None
                            log_info(f"channel topic init error: {redact_secrets(t_exc)}")
                        _flush_health()
                        log_info(f"READY as {bot_u} (intents={GATEWAY_INTENTS})")
                    elif ev == "RESUMED":
                        backoff = 2.0
                        runtime_state["state"] = "READY"
                        runtime_state["last_error"] = ""
                        _flush_health()
                        log_info("RESUMED gateway session")
                    elif ev == "MESSAGE_CREATE" and isinstance(d, dict):
                        res = process_gateway_message(
                            d,
                            cfg,
                            typing_keepalive=keepalive,
                            runtime_state=runtime_state,
                            async_bang=True,
                        )
                        act = res.get("action")
                        if act != "ignored_channel":
                            watcher.notify_channel_message(d.get("id"))
                            if act == "enqueued_inbox":
                                runtime_state["messages_in"] += 1
                            elif act == "bang_command":
                                runtime_state["bang_commands"] += 1
                            elif act == "recorded_only_bot":
                                bot_uid = str(runtime_state.get("bot_user_id") or "")
                                msg_uid = str(((d.get("author") or {}).get("id")) or "")
                                if bot_uid and msg_uid == bot_uid and not _is_no_settle_active(cfg):
                                    keepalive.stop()
                                    threading.Thread(
                                        target=clear_pending_seen,
                                        args=(cfg,),
                                        name="discord-seen-clear",
                                        daemon=True,
                                    ).start()
                            _flush_health()
                            log_info(f"MESSAGE_CREATE id={d.get('id')} action={act}")
                    elif ev == "MESSAGE_REACTION_ADD" and isinstance(d, dict):
                        res = process_gateway_reaction(
                            d,
                            cfg,
                            bot_user_id=runtime_state.get("bot_user_id"),
                        )
                        act = res.get("action")
                        if act != "ignored_channel":
                            if act == "enqueued_reaction":
                                runtime_state["messages_in"] += 1
                            _flush_health()
                            log_info(
                                f"MESSAGE_REACTION_ADD msg={d.get('message_id')} "
                                f"emoji={(d.get('emoji') or {}).get('name')} action={act}"
                            )
                    elif ev == "INTERACTION_CREATE" and isinstance(d, dict):
                        def _handle_ix(ix_payload=d):
                            try:
                                res = process_gateway_interaction(
                                    ix_payload,
                                    cfg,
                                    bot_user_id=runtime_state.get("bot_user_id"),
                                    typing_keepalive=keepalive,
                                )
                                act = res.get("action")
                                if act != "ignored_channel":
                                    if act in ("enqueued_button", "enqueued_select_menu", "enqueued_modal_submit", "lead_marked_and_enqueued"):
                                        runtime_state["messages_in"] += 1
                                    _flush_health()
                                    log_info(
                                        f"INTERACTION_CREATE type={ix_payload.get('type')} "
                                        f"custom_id={(ix_payload.get('data') or {}).get('custom_id')} action={act}"
                                    )
                            except Exception as ix_exc:
                                log_info(f"INTERACTION_CREATE error: {redact_secrets(ix_exc)}")
                        threading.Thread(target=_handle_ix, name="discord-interaction", daemon=True).start()

        except Exception as exc:
            err_s = redact_secrets(exc)
            runtime_state["last_error"] = err_s
            log_info(f"gateway error: {err_s}")
        finally:
            if ws:
                ws.close()

        if not stop_flag["stop"]:
            runtime_state["reconnects"] += 1
            runtime_state["state"] = "RECONNECTING"
            _flush_health()
            sleep_s = min(60.0, backoff)
            log_info(f"reconnecting in {sleep_s:.1f}s")
            end_t = time.monotonic() + sleep_s
            while not stop_flag["stop"] and time.monotonic() < end_t:
                time.sleep(0.25)
            backoff = min(60.0, backoff * 2.0)

    watcher_stop.set()
    watcher_thread.join(timeout=3.0)
    keepalive.stop()
    runtime_state["state"] = "STOPPED"
    _flush_health()
    return 0


# -----------------------------------------------------------------------------
# Offline Positive + Negative Self-Test Suite (--selftest)
# -----------------------------------------------------------------------------
def cmd_selftest():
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
                f"err Bot {fake_dbg_tok} https://discord.com/api/webhooks/999/secrethook key={fake_dbg_gem}"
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
        red = redact_secrets("failed https://discord.com/api/webhooks/123/abc and Bot FAKE_SUPER_SECRET_TOKEN_1234567890")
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

        # Negative 16b: malformed --button spec rejected with non-zero exit
        assert cmd_send(["--button", "broken-no-pipes", "hi"], cfg) == 1
        assert cmd_send(["--button", "bad|invalidstyle|id1", "hi"], cfg) == 1
        assert cmd_send(["--button", "badlink|link||ftp://nope", "hi"], cfg) == 1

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

        # Legacy emoji button click also normalizes to plain emoji-free label
        legacy_lead_row = build_button_components(["✅ 已私訊|success|lead:sent:uid_legacy"])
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
        for bad_model in (
            "sk-FAKE1234567890abcdef123456",
            "Gemini (sk-FAKE1234567890abcdef123456)",
            "AIzaSyFAKE_MODEL_SECRET_1234567",
            "token=supersecret",
            "https://evil.example/model",
            "bad\ninjection",
            "⚡🚀",
            "x" * 130,
        ):
            assert _sanitize_model_name(bad_model) == "", f"bad model not rejected: {bad_model!r}"
        bad_m_emb = build_progress_embed("安全測試", "working", model="Gemini (sk-FAKE1234567890abcdef123456)")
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


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        print(
            "Usage: chief-discord.py <send [--no-settle | --alert] [--button 'label|style|custom_id' ...] [--select 'id|ph|lbl=val[:desc];...' ...] [--select-json JSON] [--modal-json JSON] [--modal-file PATH] [--components-json JSON | --components-file PATH] [--file PATH ...] [--reply-to MSG_ID] [--stdin | TEXT] | "
            "edit <msg_id> [TEXT | --stdin] [--embed-title T] [--embed-desc D] [--embed-color HEX] [--field 'name|val[|inline]'] [--clear-fields] [--button ...] [--select ...] [--modal-json JSON] [--clear-components] | "
            "progress <start|update> --key K [--model NAME] [--no-sticky | --sticky] [--watch-pane T] [--watch-file PATH] [--field 'name|val[|inline]'] [--clear-fields] ... | "
            "panel | speak [--engine auto|gemini|edge] [--gemini-voice V] [--style S] [--voice V] [--rate R] [--pitch P] [--also-text] [--stdin | TEXT] | "
            "react <message_id> <e1> [e2 ...] | status <working|warn|done> [--reason TEXT] [--msg ID] | state [--json | --mermaid] | emojis [list|sync] | typing-stop | health [--json] | history [N] [--json] | sync [N] | install-token --stdin | install-gemini-key --stdin [--voice V] | daemon | --selftest>",
            file=sys.stderr,
        )
        return 1

    sub = args[0]
    if sub in ("--selftest", "selftest"):
        return cmd_selftest()

    cfg = load_config()
    if sub == "send":
        return cmd_send(args[1:], cfg)
    if sub == "edit":
        return cmd_edit(args[1:], cfg)
    if sub == "progress":
        return cmd_progress(args[1:], cfg)
    if sub == "panel":
        return cmd_panel(args[1:], cfg)
    if sub == "speak":
        return cmd_speak(args[1:], cfg)
    if sub == "react":
        return cmd_react(args[1:], cfg)
    if sub == "status":
        return cmd_status(args[1:], cfg)
    if sub == "state":
        return cmd_state(args[1:], cfg)
    if sub == "emojis":
        return cmd_emojis(args[1:], cfg)
    if sub == "typing-stop":
        return cmd_typing_stop(args[1:], cfg)
    if sub == "health":
        return cmd_health(args[1:], cfg)
    if sub == "history":
        return cmd_history(args[1:], cfg)
    if sub == "sync":
        return cmd_sync(args[1:], cfg)
    if sub == "install-token":
        return cmd_install_token(args[1:], cfg)
    if sub == "install-gemini-key":
        return cmd_install_gemini_key(args[1:], cfg)
    if sub == "daemon":
        return cmd_daemon(cfg)

    print(f"Error: unknown subcommand '{sub}'", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
