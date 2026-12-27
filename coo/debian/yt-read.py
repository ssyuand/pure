#!/usr/bin/env python3
"""Read YouTube videos/Shorts cleanly with explicit source attribution.

Tries substantial subtitles first, optionally falls back to local audio STT via
faster-whisper when subtitles are missing/stub, then evenly-spaced JPEG keyframes
via ffmpeg, and otherwise metadata description only. Always emits JSON stating
the exact source used.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_LANGS = ["en", "zh-Hant", "zh-Hans", "zh"]
DEFAULT_MAX_FRAMES = 6
DEFAULT_STT_MODEL = "base"
MAX_FILESIZE = "25M"
MAX_TRANSCRIPT_CHARS = 12000
MAX_DESCRIPTION_CHARS = 4000
MIN_REAL_WORDS = 5
MIN_NON_WS_CHARS = 40
SUBPROCESS_TIMEOUT = 90
STT_SUBPROCESS_TIMEOUT = 900

_STT_RUNNER_CODE = """
import json
import sys
from faster_whisper import WhisperModel

audio_path, model_name, result_path = sys.argv[1], sys.argv[2], sys.argv[3]
model = WhisperModel(model_name, device="cpu", compute_type="int8")
segments, info = model.transcribe(audio_path, vad_filter=True, beam_size=1)
text = "\\n".join(seg.text.strip() for seg in segments if seg.text and seg.text.strip())
payload = {
    "text": text,
    "language": str(getattr(info, "language", "") or ""),
    "language_probability": round(float(getattr(info, "language_probability", 0.0) or 0.0), 3),
}
with open(result_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, ensure_ascii=False)
"""

_TAG_RE = re.compile(r"<[^>]+>")
_TIMESTAMP_RE = re.compile(r"-->")
_NUMERIC_CUE_RE = re.compile(r"^\d+$")
_HEADER_PREFIXES = ("WEBVTT", "Kind:", "Language:", "X-TIMESTAMP-MAP")
_SKIP_BLOCK_PREFIXES = ("NOTE", "STYLE", "REGION")
_STAGE_DIR_RE = re.compile(r"\[[^\]]*\]|\([^)]*\)|♪+")
_WORD_RE = re.compile(
    r"[A-Za-z0-9]+|[\u4e00-\u9fff\u3400-\u4dbf\u3040-\u30ff\uac00-\ud7af]"
)
_WS_RE = re.compile(r"\s+")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _is_substantial_transcript(text: str) -> bool:
    """Return True when text clears real-word and non-whitespace floors."""
    substantive = _STAGE_DIR_RE.sub(" ", text)
    substantive = _WS_RE.sub(" ", substantive).strip()
    non_ws_chars = len(_WS_RE.sub("", substantive))
    word_count = len(_WORD_RE.findall(substantive))
    return word_count >= MIN_REAL_WORDS and non_ws_chars >= MIN_NON_WS_CHARS


def _whisper_venv_python() -> Path:
    return Path.home() / ".local" / "share" / "whisper-venv" / "bin" / "python"


def clean_vtt(raw: str) -> str | None:
    """Convert raw WebVTT content to deduplicated plain text, or None if stub.

    Rejects header-only, music-only, or trivially short transcripts with fewer
    than MIN_REAL_WORDS real words or fewer than MIN_NON_WS_CHARS non-whitespace
    characters (after stripping tags, timestamps, headers, and stage markers).
    """
    if not raw:
        return None

    text = raw.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")

    in_skip_block = False
    in_header = True
    cleaned: list[str] = []

    for raw_line in lines:
        line = raw_line.strip()

        if in_skip_block:
            if not line:
                in_skip_block = False
            continue

        if not line:
            in_header = False
            continue

        if in_header:
            if line.startswith(_HEADER_PREFIXES):
                continue
            if line.startswith(_SKIP_BLOCK_PREFIXES):
                in_skip_block = True
                continue
            in_header = False

        if line.startswith(_SKIP_BLOCK_PREFIXES) and (
            len(line) == len(line.split()[0])
            or line.startswith(("NOTE ", "NOTE\t"))
        ):
            in_skip_block = True
            continue

        if _TIMESTAMP_RE.search(line):
            continue

        if _NUMERIC_CUE_RE.match(line):
            continue

        stripped = _TAG_RE.sub("", line)
        stripped = html.unescape(stripped)
        stripped = _WS_RE.sub(" ", stripped).strip()
        if not stripped:
            continue

        if cleaned and cleaned[-1] == stripped:
            continue
        cleaned.append(stripped)

    if not cleaned:
        return None

    joined = "\n".join(cleaned)
    if not _is_substantial_transcript(joined):
        return None

    return joined


def _lang_rank(path: Path, preferred_langs: list[str]) -> tuple[int, int, str]:
    name = path.name
    for idx, lang in enumerate(preferred_langs):
        if name.endswith(f".{lang}.vtt") or f".{lang}-" in name:
            return (idx, -path.stat().st_size, name)
    return (len(preferred_langs), -path.stat().st_size, name)


def select_best_vtt(
    vtt_paths: list[Path], preferred_langs: list[str] | None = None
) -> tuple[str | None, Path | None, list[str]]:
    """Return the first valid cleaned transcript from candidate VTT files."""
    langs = preferred_langs or DEFAULT_LANGS
    warnings: list[str] = []
    if not vtt_paths:
        return None, None, warnings

    ordered = sorted(vtt_paths, key=lambda p: _lang_rank(p, langs))
    for path in ordered:
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            warnings.append(f"failed reading subtitle {path.name}: {exc}")
            continue
        parsed = clean_vtt(raw)
        if parsed is not None:
            return parsed, path, warnings
        warnings.append(f"subtitle rejected as empty/stub: {path.name} ({len(raw)} bytes)")
    return None, None, warnings


def resolve_source(
    transcript: str | None,
    frame_paths: list[str],
    description: str,
    transcript_source: str = "subtitles",
) -> tuple[str, list[str]]:
    """Apply strict source priority: subtitles > audio_stt > frames > description_only."""
    sources_used = ["metadata"]
    if transcript:
        if transcript_source not in ("subtitles", "audio_stt"):
            raise ValueError(f"unsupported transcript_source: {transcript_source!r}")
        source = transcript_source
        sources_used.append(transcript_source)
    elif frame_paths:
        source = "frames"
        sources_used.append("frames")
    else:
        source = "description_only"

    if description and description.strip():
        sources_used.append("description")
    return source, sources_used


def _cap_text(text: str, limit: int, label: str, warnings: list[str]) -> str:
    if len(text) <= limit:
        return text
    warnings.append(f"{label} truncated from {len(text)} to {limit} chars")
    return text[:limit].rstrip() + "\n...[truncated]"


def _run(cmd: list[str], timeout: int = SUBPROCESS_TIMEOUT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _summarize_stderr(stderr: str) -> str:
    """Prefer ERROR lines over noisy WARNING lines when summarizing stderr."""
    first_non_empty = ""
    for line in stderr.splitlines():
        s = line.strip()
        if not s:
            continue
        if not first_non_empty:
            first_non_empty = s
        if s.startswith("ERROR:"):
            return s[:240]
    return first_non_empty[:240]


def fetch_metadata(url: str) -> tuple[dict[str, Any] | None, str | None]:
    cmd = ["yt-dlp", "--no-playlist", "--dump-single-json", "--skip-download", url]
    try:
        proc = _run(cmd)
    except FileNotFoundError:
        return None, "yt-dlp not found in PATH"
    except subprocess.TimeoutExpired:
        return None, f"yt-dlp metadata timed out after {SUBPROCESS_TIMEOUT}s"

    if proc.returncode != 0:
        detail = _summarize_stderr(proc.stderr) or f"exit {proc.returncode}"
        return None, f"metadata fetch failed: {detail}"

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"metadata JSON parse failed: {exc}"

    if not isinstance(data, dict):
        return None, "metadata JSON was not an object"
    return data, None


def fetch_subtitles(url: str, warnings: list[str]) -> str | None:
    sub_lang = ",".join(DEFAULT_LANGS)
    with tempfile.TemporaryDirectory(prefix="yt-read-subs-") as tmpdir:
        out_tmpl = os.path.join(tmpdir, "%(id)s.%(ext)s")
        cmd = [
            "yt-dlp",
            "--no-playlist",
            "--skip-download",
            "--write-auto-sub",
            "--write-sub",
            "--sub-lang",
            sub_lang,
            "--sub-format",
            "vtt",
            "-o",
            out_tmpl,
            url,
        ]
        try:
            proc = _run(cmd)
        except FileNotFoundError:
            warnings.append("yt-dlp not found in PATH")
            return None
        except subprocess.TimeoutExpired:
            warnings.append(f"subtitle download timed out after {SUBPROCESS_TIMEOUT}s")
            return None

        vtt_paths = sorted(Path(tmpdir).glob("*.vtt"))
        if proc.returncode != 0:
            detail = _summarize_stderr(proc.stderr)
            if detail:
                warnings.append(f"subtitle download warning (exit {proc.returncode}): {detail}")
            else:
                warnings.append(f"subtitle download exited {proc.returncode}")

        if not vtt_paths:
            if proc.returncode == 0:
                warnings.append("no subtitles available")
            return None

        transcript, _chosen, sub_warnings = select_best_vtt(vtt_paths, DEFAULT_LANGS)
        warnings.extend(sub_warnings)
        if transcript is None:
            return None
        return _cap_text(transcript, MAX_TRANSCRIPT_CHARS, "transcript", warnings)


def _probe_duration(video_path: Path, fallback_duration: float | None) -> float | None:
    if shutil.which("ffprobe"):
        try:
            proc = _run(
                [
                    "ffprobe",
                    "-v",
                    "error",
                    "-show_entries",
                    "format=duration",
                    "-of",
                    "default=noprint_wrappers=1:nokey=1",
                    str(video_path),
                ],
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                val = float(proc.stdout.strip())
                if val > 0:
                    return val
        except (ValueError, subprocess.TimeoutExpired):
            pass
    if isinstance(fallback_duration, (int, float)) and fallback_duration > 0:
        return float(fallback_duration)
    return None


def compute_timestamps(duration: float | None, max_frames: int) -> list[float]:
    count = max(1, max_frames)
    if duration is None or duration <= 0:
        return [0.0]
    if duration < 1.0:
        return [round(duration / 2.0, 3)]
    step = duration / count
    return [round(step * (i + 0.5), 3) for i in range(count)]


def extract_frames(
    url: str,
    video_id: str,
    fallback_duration: float | None,
    max_frames: int,
    out_dir: str | None,
    warnings: list[str],
) -> list[str]:
    if not shutil.which("ffmpeg"):
        warnings.append("ffmpeg not found in PATH; skipping frame extraction")
        return []

    created_out_dir = False
    if out_dir:
        target_dir = Path(out_dir).expanduser().resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
    else:
        target_dir = Path(tempfile.mkdtemp(prefix="yt-read-frames-"))
        created_out_dir = True

    safe_id = _SAFE_NAME_RE.sub("_", video_id or "video").strip("_") or "video"
    dl_dir = Path(tempfile.mkdtemp(prefix="yt-read-dl-"))
    frame_paths: list[str] = []

    try:
        out_tmpl = str(dl_dir / "video.%(ext)s")
        cmd = [
            "yt-dlp",
            "--no-playlist",
            "-f",
            "worst[ext=mp4]/worst/worstvideo[ext=mp4]/worstvideo",
            "--max-filesize",
            MAX_FILESIZE,
            "-o",
            out_tmpl,
            url,
        ]
        try:
            proc = _run(cmd, timeout=180)
        except subprocess.TimeoutExpired:
            warnings.append("video download timed out after 180s")
            return []

        video_files = [
            p
            for p in sorted(dl_dir.iterdir())
            if p.is_file() and not p.name.endswith((".part", ".ytdl", ".vtt", ".json"))
        ]
        if proc.returncode != 0:
            detail = _summarize_stderr(proc.stderr) or f"exit {proc.returncode}"
            warnings.append(f"video download failed: {detail}")
            if not video_files:
                return []

        if not video_files:
            warnings.append(f"video download produced no file (possibly exceeded {MAX_FILESIZE})")
            return []

        video_path = video_files[0]
        duration = _probe_duration(video_path, fallback_duration)
        timestamps = compute_timestamps(duration, max_frames)

        for idx, ts in enumerate(timestamps, start=1):
            out_file = target_dir / f"{safe_id}_frame_{idx:02d}.jpg"
            ff_cmd = [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-ss",
                f"{ts:.3f}",
                "-i",
                str(video_path),
                "-frames:v",
                "1",
                "-q:v",
                "3",
                "-y",
                str(out_file),
            ]
            try:
                ff_proc = _run(ff_cmd, timeout=60)
            except subprocess.TimeoutExpired:
                warnings.append(f"ffmpeg timed out extracting frame {idx} at {ts:.2f}s")
                continue

            if ff_proc.returncode == 0 and out_file.is_file() and out_file.stat().st_size > 0:
                frame_paths.append(str(out_file))
            else:
                detail = _summarize_stderr(ff_proc.stderr) or f"exit {ff_proc.returncode}"
                warnings.append(f"ffmpeg failed on frame {idx} at {ts:.2f}s: {detail}")

        if not frame_paths:
            warnings.append("ffmpeg extracted 0 frames")
        return frame_paths
    finally:
        shutil.rmtree(dl_dir, ignore_errors=True)
        if created_out_dir and not frame_paths:
            shutil.rmtree(target_dir, ignore_errors=True)


def transcribe_audio_stt(
    url: str,
    warnings: list[str],
    model: str = DEFAULT_STT_MODEL,
    whisper_python: Path | None = None,
) -> str | None:
    """Download compact audio, transcribe via whisper-venv, and delete temp audio."""
    py_bin = whisper_python if whisper_python is not None else _whisper_venv_python()
    if not py_bin.is_file():
        warnings.append("audio STT unavailable: whisper-venv python not found")
        return None

    with tempfile.TemporaryDirectory(prefix="yt-read-audio-") as dl_dir:
        dl_path = Path(dl_dir)
        out_tmpl = str(dl_path / "audio.%(ext)s")
        dl_cmd = [
            "yt-dlp",
            "--no-playlist",
            "-f",
            "worstaudio/worst",
            "--max-filesize",
            MAX_FILESIZE,
            "-o",
            out_tmpl,
            url,
        ]
        try:
            dl_proc = _run(dl_cmd, timeout=180)
        except FileNotFoundError:
            warnings.append("yt-dlp not found in PATH")
            return None
        except subprocess.TimeoutExpired:
            warnings.append("audio download timed out after 180s")
            return None

        audio_files = [
            p
            for p in sorted(dl_path.iterdir())
            if p.is_file() and not p.name.endswith((".part", ".ytdl", ".vtt", ".json"))
        ]
        if dl_proc.returncode != 0:
            detail = _summarize_stderr(dl_proc.stderr) or f"exit {dl_proc.returncode}"
            warnings.append(f"audio download failed: {detail}")
            if not audio_files:
                return None

        if not audio_files:
            warnings.append(f"audio download produced no file (possibly exceeded {MAX_FILESIZE})")
            return None

        audio_path = audio_files[0]
        result_path = dl_path / "stt_result.json"
        stt_cmd = [
            str(py_bin),
            "-c",
            _STT_RUNNER_CODE,
            str(audio_path),
            model,
            str(result_path),
        ]
        try:
            stt_proc = _run(stt_cmd, timeout=STT_SUBPROCESS_TIMEOUT)
        except subprocess.TimeoutExpired:
            warnings.append(f"audio STT timed out after {STT_SUBPROCESS_TIMEOUT}s")
            return None
        except OSError as exc:
            warnings.append(f"audio STT invocation failed: {exc}")
            return None

        if stt_proc.returncode != 0:
            detail = _summarize_stderr(stt_proc.stderr) or f"exit {stt_proc.returncode}"
            warnings.append(f"audio STT failed: {detail}")
            return None

        if not result_path.is_file():
            warnings.append("audio STT produced no result JSON")
            return None

        try:
            payload = json.loads(result_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"audio STT result parse failed: {exc}")
            return None

        raw_text = str(payload.get("text") or "").strip() if isinstance(payload, dict) else ""
        if not raw_text or not _is_substantial_transcript(raw_text):
            warnings.append("audio STT rejected as empty/stub")
            return None

        return _cap_text(raw_text, MAX_TRANSCRIPT_CHARS, "transcript", warnings)


def build_result(
    url: str,
    max_frames: int = DEFAULT_MAX_FRAMES,
    out_dir: str | None = None,
    no_frames: bool = False,
    no_stt: bool = False,
    stt_model: str = DEFAULT_STT_MODEL,
) -> tuple[dict[str, Any], int]:
    warnings: list[str] = []
    meta, meta_err = fetch_metadata(url)
    if meta is None:
        warnings.append(meta_err or "unknown metadata error")
        return (
            {
                "url": url,
                "title": "",
                "uploader": "",
                "duration": None,
                "duration_string": "",
                "upload_date": "",
                "source": "description_only",
                "sources_used": [],
                "transcript": None,
                "description": "",
                "frame_paths": [],
                "warnings": warnings,
            },
            1,
        )

    title = str(meta.get("title") or "")
    uploader = str(meta.get("uploader") or meta.get("channel") or "")
    duration = meta.get("duration")
    duration_string = str(meta.get("duration_string") or "")
    upload_date = str(meta.get("upload_date") or "")
    video_id = str(meta.get("id") or "video")
    raw_description = str(meta.get("description") or "")
    description = _cap_text(raw_description, MAX_DESCRIPTION_CHARS, "description", warnings)

    transcript = fetch_subtitles(url, warnings)
    transcript_source = "subtitles" if transcript is not None else None

    if transcript is None and not no_stt:
        stt_text = transcribe_audio_stt(url, warnings, model=stt_model)
        if stt_text is not None:
            transcript = stt_text
            transcript_source = "audio_stt"

    frame_paths: list[str] = []
    if transcript is None and not no_frames:
        frame_paths = extract_frames(
            url=url,
            video_id=video_id,
            fallback_duration=duration if isinstance(duration, (int, float)) else None,
            max_frames=max_frames,
            out_dir=out_dir,
            warnings=warnings,
        )

    source, sources_used = resolve_source(
        transcript,
        frame_paths,
        raw_description,
        transcript_source=transcript_source or "subtitles",
    )
    result = {
        "url": url,
        "title": title,
        "uploader": uploader,
        "duration": duration,
        "duration_string": duration_string,
        "upload_date": upload_date,
        "source": source,
        "sources_used": sources_used,
        "transcript": transcript,
        "description": description,
        "frame_paths": frame_paths,
        "warnings": warnings,
    }
    return result, 0


def _hygiene_self_check() -> None:
    src = Path(__file__).read_text(encoding="utf-8")
    # Build regexes without embedding literal matching strings in source.
    checks = {
        "private_ipv4": re.compile(
            r"(?<!\d)(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?!\d)"
        ),
        "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
        "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "google_key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "private_key": re.compile(r"-----BEGIN " + r"(?:[A-Z]+ )?PRIVATE KEY-----"),
        "internal_repo": re.compile(r"Taiwan" + r"-proxy|com" + r"router|her" + r"mes\b"),
    }
    for name, pat in checks.items():
        match = pat.search(src)
        assert match is None, f"hygiene violation ({name}): matched at offset {match.start()}"


def run_selftest() -> int:
    # 1. Valid VTT parsing, tag stripping, HTML unescape, and adjacent dedup.
    valid_vtt = """WEBVTT
Kind: captions
Language: en

00:00:00.120 --> 00:00:02.000 align:start position:0%
Hello <00:00:00.500><c>world</c> &amp; friends.

00:00:02.000 --> 00:00:04.000
Hello world & friends.
This is a real transcript with plenty of useful words.

00:00:04.000 --> 00:00:06.000
This is a real transcript with plenty of useful words.
Second sentence confirms deduplication works cleanly.
"""
    parsed = clean_vtt(valid_vtt)
    assert parsed is not None, "valid VTT should be accepted"
    lines = parsed.split("\n")
    assert lines == [
        "Hello world & friends.",
        "This is a real transcript with plenty of useful words.",
        "Second sentence confirms deduplication works cleanly.",
    ], f"unexpected cleaned VTT lines: {lines!r}"
    src, used = resolve_source(parsed, [], "Some description")
    assert src == "subtitles", f"expected subtitles, got {src}"
    assert used == ["metadata", "subtitles", "description"], f"unexpected used: {used}"

    # 1b. Valid CJK VTT (no ASCII spaces) must be accepted.
    cjk_vtt = """WEBVTT
Kind: captions
Language: zh-Hant

00:00:00.000 --> 00:00:03.000
這是一段測試字幕內容用來確認中文沒有空白分隔時也可以正確被辨識為有效逐字稿而且長度超過門檻。
"""
    cjk_parsed = clean_vtt(cjk_vtt)
    assert cjk_parsed is not None, "valid CJK VTT should be accepted"

    # 2. Stub/empty VTT (~222-byte header-only and music-only) must be rejected.
    stub_vtt = (
        "WEBVTT\nKind: captions\nLanguage: en\n\n"
        "NOTE " + ("auto-generated placeholder header padding " * 4) + "\n\n"
        "00:00:00.000 --> 00:00:02.000\n[Music]\n\n"
    )
    assert clean_vtt(stub_vtt) is None, "stub/music-only VTT must be rejected"
    assert clean_vtt("") is None, "empty VTT must be rejected"
    assert clean_vtt("WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nHi there\n") is None, (
        "short VTT must be rejected"
    )

    with tempfile.TemporaryDirectory(prefix="yt-read-selftest-") as td:
        stub_file = Path(td) / "abc.en.vtt"
        stub_file.write_text(stub_vtt, encoding="utf-8")
        zh_file = Path(td) / "abc.zh-Hant.vtt"
        zh_file.write_text(cjk_vtt, encoding="utf-8")
        selected, chosen, sel_warnings = select_best_vtt([stub_file, zh_file])
        assert selected is not None and chosen == zh_file, "should skip stub and pick valid VTT"
        assert any("stub" in w for w in sel_warnings), "should warn about rejected stub VTT"

    # 3. Fallback ordering logic: subtitles > audio_stt > frames > description_only.
    s1, u1 = resolve_source("real transcript text", ["/tmp/f1.jpg"], "desc")
    assert s1 == "subtitles" and "frames" not in u1 and "audio_stt" not in u1
    s1b, u1b = resolve_source(
        "transcribed audio text",
        ["/tmp/f1.jpg"],
        "desc",
        transcript_source="audio_stt",
    )
    assert s1b == "audio_stt" and u1b == ["metadata", "audio_stt", "description"]
    s2, u2 = resolve_source(None, ["/tmp/f1.jpg"], "desc")
    assert s2 == "frames" and u2 == ["metadata", "frames", "description"]
    s3, u3 = resolve_source(None, [], "desc")
    assert s3 == "description_only" and u3 == ["metadata", "description"]
    s4, u4 = resolve_source(None, [], "")
    assert s4 == "description_only" and u4 == ["metadata"]

    try:
        resolve_source("text", [], "desc", transcript_source="invalid_source")
        raise AssertionError("invalid transcript_source must raise ValueError")
    except ValueError:
        pass

    # 3a. build_result orchestration across subtitles, audio_stt, --no-stt, and frames.
    orig_meta = globals()["fetch_metadata"]
    orig_subs = globals()["fetch_subtitles"]
    orig_stt = globals()["transcribe_audio_stt"]
    orig_frames = globals()["extract_frames"]
    try:
        calls: list[str] = []
        fake_meta = {
            "id": "demo",
            "title": "Demo",
            "uploader": "Ch",
            "duration": 60,
            "duration_string": "1:00",
            "upload_date": "20260101",
            "description": "Video description",
        }
        globals()["fetch_metadata"] = lambda _u: (fake_meta, None)
        globals()["fetch_subtitles"] = lambda _u, _w: (calls.append("subs") or None)
        globals()["transcribe_audio_stt"] = lambda _u, _w, model=DEFAULT_STT_MODEL: (
            calls.append(f"stt:{model}") or "This is a valid transcribed sentence from audio."
        )
        globals()["extract_frames"] = lambda **_kw: (calls.append("frames") or ["/tmp/f.jpg"])

        res_stt, rc_stt = build_result("https://example.com/v")
        assert rc_stt == 0 and res_stt["source"] == "audio_stt"
        assert res_stt["sources_used"] == ["metadata", "audio_stt", "description"]
        assert res_stt["transcript"] == "This is a valid transcribed sentence from audio."
        assert calls == ["subs", f"stt:{DEFAULT_STT_MODEL}"], f"unexpected calls: {calls}"

        calls.clear()
        res_nostt, rc_nostt = build_result("https://example.com/v", no_stt=True)
        assert rc_nostt == 0 and res_nostt["source"] == "frames"
        assert calls == ["subs", "frames"], f"unexpected calls with no_stt: {calls}"

        calls.clear()
        globals()["transcribe_audio_stt"] = lambda _u, _w, model=DEFAULT_STT_MODEL: (
            calls.append(f"stt:{model}") or None
        )
        res_fall, rc_fall = build_result("https://example.com/v", stt_model="small")
        assert rc_fall == 0 and res_fall["source"] == "frames"
        assert calls == ["subs", "stt:small", "frames"], f"unexpected fallback calls: {calls}"

        calls.clear()
        globals()["fetch_subtitles"] = lambda _u, _w: (
            calls.append("subs") or "Subtitle transcript line long enough for acceptance."
        )
        res_sub, rc_sub = build_result("https://example.com/v")
        assert rc_sub == 0 and res_sub["source"] == "subtitles"
        assert calls == ["subs"], f"unexpected calls when subs exist: {calls}"
    finally:
        globals()["fetch_metadata"] = orig_meta
        globals()["fetch_subtitles"] = orig_subs
        globals()["transcribe_audio_stt"] = orig_stt
        globals()["extract_frames"] = orig_frames

    # 3b. transcribe_audio_stt gracefully skips missing whisper-venv python.
    missing_warnings: list[str] = []
    assert (
        transcribe_audio_stt(
            "https://example.com/v",
            missing_warnings,
            whisper_python=Path("/nonexistent/whisper-venv/bin/python"),
        )
        is None
    )
    assert any("whisper-venv" in w for w in missing_warnings)

    # 3c. transcribe_audio_stt cleans up temp audio files and rejects stub output.
    orig_run = globals()["_run"]
    seen_dirs: list[Path] = []
    try:
        with tempfile.TemporaryDirectory(prefix="yt-read-fakepy-") as fdir:
            fake_py = Path(fdir) / "python"
            fake_py.write_text("#!/bin/sh\n", encoding="utf-8")

            def _fake_run_stub(cmd: list[str], timeout: int = SUBPROCESS_TIMEOUT):
                if cmd[0] == "yt-dlp":
                    out_arg = cmd[cmd.index("-o") + 1]
                    audio_file = Path(out_arg.replace("%(ext)s", "webm"))
                    audio_file.write_bytes(b"fake-audio")
                    seen_dirs.append(audio_file.parent)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                result_json = Path(cmd[5])
                result_json.write_text(json.dumps({"text": "too short"}), encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            globals()["_run"] = _fake_run_stub
            w_stub: list[str] = []
            assert (
                transcribe_audio_stt("https://example.com/v", w_stub, whisper_python=fake_py)
                is None
            )
            assert any("empty/stub" in w for w in w_stub)
            assert seen_dirs and not seen_dirs[-1].exists(), "temp audio dir must be deleted"

            def _fake_run_ok(cmd: list[str], timeout: int = SUBPROCESS_TIMEOUT):
                if cmd[0] == "yt-dlp":
                    out_arg = cmd[cmd.index("-o") + 1]
                    audio_file = Path(out_arg.replace("%(ext)s", "webm"))
                    audio_file.write_bytes(b"fake-audio")
                    seen_dirs.append(audio_file.parent)
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                result_json = Path(cmd[5])
                result_json.write_text(
                    json.dumps(
                        {
                            "text": (
                                "This is a realistic transcribed audio paragraph with enough words."
                            )
                        }
                    ),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(cmd, 0, "", "")

            globals()["_run"] = _fake_run_ok
            w_ok: list[str] = []
            out_ok = transcribe_audio_stt("https://example.com/v", w_ok, whisper_python=fake_py)
            assert out_ok is not None and "realistic transcribed audio" in out_ok
            assert not seen_dirs[-1].exists(), "temp audio dir must be deleted after success"
    finally:
        globals()["_run"] = orig_run

    # 3d. CLI args for --no-stt and --stt-model.
    p_default = parse_args(["https://example.com/v"])
    assert p_default.no_stt is False and p_default.stt_model == DEFAULT_STT_MODEL
    p_flags = parse_args(["https://example.com/v", "--no-stt", "--stt-model", "small"])
    assert p_flags.no_stt is True and p_flags.stt_model == "small"

    # 3e. Frame timestamp spacing.
    ts = compute_timestamps(12.0, 3)
    assert ts == [2.0, 6.0, 10.0], f"unexpected timestamps: {ts}"
    assert compute_timestamps(None, 3) == [0.0]

    # 3f. Stderr summarization prefers ERROR over WARNING.
    sample_err = "WARNING: noisy runtime notice\nERROR: HTTP Error 429: Too Many Requests\n"
    assert _summarize_stderr(sample_err).startswith("ERROR:"), "should surface ERROR line"

    # 4. Hygiene check: zero secrets / private IPs / internal names.
    _hygiene_self_check()

    print("SELFTEST_OK checks=5 (vtt_parse, stub_reject, audio_stt_fallback, frame_helpers, hygiene)")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="yt-read",
        description="Read YouTube videos/Shorts with explicit source reporting.",
    )
    parser.add_argument("url", nargs="?", help="YouTube video or Shorts URL")
    parser.add_argument(
        "--max-frames",
        type=int,
        default=DEFAULT_MAX_FRAMES,
        help=f"Maximum keyframes to extract on fallback (default: {DEFAULT_MAX_FRAMES})",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Directory for extracted JPEG frames (defaults to a new temp dir)",
    )
    parser.add_argument(
        "--no-frames",
        action="store_true",
        help="Do not download video or extract frames when subtitles are missing",
    )
    parser.add_argument(
        "--no-stt",
        action="store_true",
        help="Do not run local audio STT fallback when subtitles are missing",
    )
    parser.add_argument(
        "--stt-model",
        default=DEFAULT_STT_MODEL,
        help=f"faster-whisper model for audio STT fallback (default: {DEFAULT_STT_MODEL})",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run built-in unit and hygiene tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest and not args.url:
        parser.error("URL is required unless --selftest is given")
    if args.max_frames < 1:
        parser.error("--max-frames must be >= 1")
    if not args.stt_model or not args.stt_model.strip():
        parser.error("--stt-model must be non-empty")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.selftest:
        return run_selftest()
    result, exit_code = build_result(
        url=args.url,
        max_frames=args.max_frames,
        out_dir=args.out_dir,
        no_frames=args.no_frames,
        no_stt=args.no_stt,
        stt_model=args.stt_model.strip(),
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
