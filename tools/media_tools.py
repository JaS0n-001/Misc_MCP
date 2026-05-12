from __future__ import annotations

import base64
import json
import math
import os
import re
import shutil
import subprocess
import wave
from pathlib import Path
from typing import Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, missing_dependency, ok, validate_count

try:
    import numpy as np

    HAS_NUMPY = True
except Exception:
    np = None  # type: ignore[assignment]
    HAS_NUMPY = False

try:
    import cv2

    HAS_CV2 = True
except Exception:
    cv2 = None  # type: ignore[assignment]
    HAS_CV2 = False


def _discover_existing_path(candidates: List[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


def _discover_existing_executable(candidates: List[str], executable_names: List[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.is_file():
            return path.resolve()
        if path.is_dir():
            for executable_name in executable_names:
                direct = path / executable_name
                if direct.exists():
                    return direct.resolve()
                nested_bin = path / "bin" / executable_name
                if nested_bin.exists():
                    return nested_bin.resolve()
    return None


FFMPEG_EXE = _discover_existing_executable(
    [
        os.getenv("MISC_MCP_FFMPEG_EXE", ""),
        os.getenv("MISC_MCP_FFMPEG_DIR", ""),
        r"E:\ctftool\ffmpeg",
        r"E:\ctftool\ffmpeg\bin",
        r"E:\ctftool\ffmpeg-8.0.1\ffmpeg-2026-01-22-git-4561fc5e48-essentials_build\bin\ffmpeg.exe",
        r"E:\ctftool\取证大师\FMP\Bin\ffmpeg.exe",
        shutil.which("ffmpeg") or "",
    ],
    ["ffmpeg.exe"],
)
FFPROBE_EXE = _discover_existing_executable(
    [
        os.getenv("MISC_MCP_FFPROBE_EXE", ""),
        os.getenv("MISC_MCP_FFMPEG_DIR", ""),
        r"E:\ctftool\ffmpeg",
        r"E:\ctftool\ffmpeg\bin",
        r"E:\ctftool\ffmpeg-8.0.1\ffmpeg-2026-01-22-git-4561fc5e48-essentials_build\bin\ffprobe.exe",
        shutil.which("ffprobe") or "",
    ],
    ["ffprobe.exe"],
)
MKVEXTRACT_EXE = _discover_existing_executable(
    [
        os.getenv("MISC_MCP_MKVEXTRACT_EXE", ""),
        os.getenv("MISC_MCP_MKVTOOLNIX_DIR", ""),
        r"E:\ctftool\MKVToolNix\mkvextract.exe",
        shutil.which("mkvextract") or "",
    ],
    ["mkvextract.exe"],
)
MKVMERGE_EXE = _discover_existing_executable(
    [
        os.getenv("MISC_MCP_MKVMERGE_EXE", ""),
        os.getenv("MISC_MCP_MKVTOOLNIX_DIR", ""),
        r"E:\ctftool\MKVToolNix\mkvmerge.exe",
        shutil.which("mkvmerge") or "",
    ],
    ["mkvmerge.exe"],
)


DTMF_TABLE = {
    (697, 1209): "1",
    (697, 1336): "2",
    (697, 1477): "3",
    (697, 1633): "A",
    (770, 1209): "4",
    (770, 1336): "5",
    (770, 1477): "6",
    (770, 1633): "B",
    (852, 1209): "7",
    (852, 1336): "8",
    (852, 1477): "9",
    (852, 1633): "C",
    (941, 1209): "*",
    (941, 1336): "0",
    (941, 1477): "#",
    (941, 1633): "D",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "numpy": HAS_NUMPY,
        "opencv_numpy": HAS_CV2 and HAS_NUMPY,
        "ffmpeg_exe": FFMPEG_EXE is not None,
        "ffprobe_exe": FFPROBE_EXE is not None,
        "mkvextract_exe": MKVEXTRACT_EXE is not None,
        "mkvmerge_exe": MKVMERGE_EXE is not None,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "audio_reverse": True,
        "audio_split_channels": True,
        "audio_fft_analyze": HAS_NUMPY,
        "audio_spectrogram": HAS_NUMPY and HAS_CV2,
        "audio_silence_segments": HAS_NUMPY,
        "audio_dtmf_detect": HAS_NUMPY,
        "audio_lsb_bitdump": True,
        "video_info": HAS_CV2,
        "video_extract_frames": HAS_CV2,
        "video_extract_subtitles": MKVEXTRACT_EXE is not None and MKVMERGE_EXE is not None,
        "video_extract_attachments": MKVEXTRACT_EXE is not None and MKVMERGE_EXE is not None,
    }


def _wav_array(path: Path) -> tuple[dict[str, int | str], bytes, "np.ndarray"]:
    if not HAS_NUMPY:
        raise RuntimeError("numpy is required for this operation")
    with wave.open(str(path), "rb") as handle:
        params = {
            "channels": handle.getnchannels(),
            "sample_width": handle.getsampwidth(),
            "frame_rate": handle.getframerate(),
            "frame_count": handle.getnframes(),
            "compression_type": handle.getcomptype(),
            "compression_name": handle.getcompname(),
        }
        raw = handle.readframes(handle.getnframes())
    dtype_map = {1: np.int8, 2: np.int16, 4: np.int32}
    if int(params["sample_width"]) not in dtype_map:
        raise ValueError("unsupported WAV sample width")
    data = np.frombuffer(raw, dtype=dtype_map[int(params["sample_width"])]).copy()
    channels = int(params["channels"])
    if channels > 1:
        data = data.reshape(-1, channels)
    else:
        data = data.reshape(-1, 1)
    return params, raw, data


def _write_wav(source: Path, output: Path, frame_bytes: bytes) -> None:
    with wave.open(str(source), "rb") as reader:
        params = reader.getparams()
    with wave.open(str(output), "wb") as writer:
        writer.setparams(params)
        writer.writeframes(frame_bytes)


def _goertzel(samples: "np.ndarray", sample_rate: int, freq: int) -> float:
    if samples.size == 0:
        return 0.0
    normalized = 2.0 * math.cos(2.0 * math.pi * freq / sample_rate)
    s_prev = 0.0
    s_prev2 = 0.0
    for sample in samples:
        s = float(sample) + (normalized * s_prev) - s_prev2
        s_prev2 = s_prev
        s_prev = s
    return (s_prev2**2) + (s_prev**2) - (normalized * s_prev * s_prev2)


def _startupinfo() -> Optional[subprocess.STARTUPINFO]:
    if os.name != "nt":
        return None
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return startupinfo


def _run_command(command: List[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        startupinfo=_startupinfo(),
        check=False,
    )


def register_media_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def audio_reverse(file_path: str, output_path: str) -> Dict[str, object]:
        """Reverse WAV audio to support common misc and audio-forensics workflows."""
        try:
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_reverse currently supports WAV files only")
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            with wave.open(str(path), "rb") as handle:
                params = handle.getparams()
                frames = handle.readframes(handle.getnframes())
            frame_size = params.nchannels * params.sampwidth
            chunks = [frames[index : index + frame_size] for index in range(0, len(frames), frame_size)]
            reversed_frames = b"".join(reversed(chunks))
            with wave.open(str(target), "wb") as writer:
                writer.setparams(params)
                writer.writeframes(reversed_frames)
            return ok({"file_path": str(path), "output_path": str(target), "frames": len(chunks)})
        except Exception as exc:
            return err(f"audio_reverse failed: {exc}")

    @mcp.tool()
    def audio_split_channels(file_path: str, output_dir: str) -> Dict[str, object]:
        """Split a multi-channel WAV into per-channel WAV files."""
        try:
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_split_channels currently supports WAV files only")
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            with wave.open(str(path), "rb") as handle:
                params = handle.getparams()
                frames = handle.readframes(handle.getnframes())
            frame_size = params.nchannels * params.sampwidth
            if params.nchannels <= 1:
                return err("audio file has only one channel")
            outputs: list[str] = []
            channel_payloads = [bytearray() for _ in range(params.nchannels)]
            for offset in range(0, len(frames), frame_size):
                frame = frames[offset : offset + frame_size]
                for channel_index in range(params.nchannels):
                    start = channel_index * params.sampwidth
                    end = start + params.sampwidth
                    channel_payloads[channel_index].extend(frame[start:end])
            for channel_index, payload in enumerate(channel_payloads):
                out_path = target_dir / f"{path.stem}_ch{channel_index + 1}.wav"
                with wave.open(str(out_path), "wb") as writer:
                    writer.setnchannels(1)
                    writer.setsampwidth(params.sampwidth)
                    writer.setframerate(params.framerate)
                    writer.writeframes(bytes(payload))
                outputs.append(str(out_path))
            return ok({"file_path": str(path), "output_dir": str(target_dir), "outputs": outputs})
        except Exception as exc:
            return err(f"audio_split_channels failed: {exc}")

    @mcp.tool()
    def audio_fft_analyze(
        file_path: str,
        max_peaks: int = 10,
        sample_seconds: float = 10.0,
    ) -> Dict[str, object]:
        """Run a basic FFT over a WAV file and report the strongest frequencies."""
        try:
            if not HAS_NUMPY:
                return missing_dependency("audio_fft_analyze", "numpy", "Install `numpy` to enable spectral analysis.")
            validate_count(max_peaks, 1, 100)
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_fft_analyze currently supports WAV files only")
            params, _, data = _wav_array(path)
            frame_rate = int(params["frame_rate"])
            mono = data.mean(axis=1)
            if sample_seconds > 0:
                sample_count = min(len(mono), int(frame_rate * sample_seconds))
                mono = mono[:sample_count]
            spectrum = np.fft.rfft(mono)
            magnitudes = np.abs(spectrum)
            freqs = np.fft.rfftfreq(len(mono), d=1.0 / frame_rate)
            peak_indexes = np.argsort(magnitudes)[::-1][:max_peaks]
            peaks = [
                {
                    "frequency_hz": round(float(freqs[index]), 3),
                    "magnitude": round(float(magnitudes[index]), 3),
                }
                for index in peak_indexes
            ]
            return ok({"file_path": str(path), "frame_rate": frame_rate, "sample_count": int(len(mono)), "peaks": peaks})
        except Exception as exc:
            return err(f"audio_fft_analyze failed: {exc}")

    @mcp.tool()
    def audio_spectrogram(
        file_path: str,
        output_path: str,
        window_size: int = 512,
        hop_size: int = 128,
    ) -> Dict[str, object]:
        """Generate a grayscale spectrogram image from a WAV file."""
        try:
            if not (HAS_NUMPY and HAS_CV2):
                return missing_dependency("audio_spectrogram", "numpy/opencv-python", "Install `numpy` and `opencv-python` to generate spectrogram images.")
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_spectrogram currently supports WAV files only")
            params, _, data = _wav_array(path)
            mono = data.mean(axis=1).astype(np.float32)
            if len(mono) < window_size:
                return err("audio file is shorter than the requested window_size")
            windows = []
            hann = np.hanning(window_size).astype(np.float32)
            for start in range(0, len(mono) - window_size + 1, hop_size):
                chunk = mono[start : start + window_size] * hann
                spectrum = np.abs(np.fft.rfft(chunk))
                windows.append(spectrum)
            matrix = np.stack(windows, axis=1)
            matrix = np.log1p(matrix)
            matrix -= matrix.min()
            matrix /= (matrix.max() or 1.0)
            image = (matrix * 255).astype(np.uint8)
            image = np.flipud(image)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            cv2.imwrite(str(target), image)
            return ok({"file_path": str(path), "output_path": str(target), "width": int(image.shape[1]), "height": int(image.shape[0]), "frame_rate": int(params["frame_rate"])})
        except Exception as exc:
            return err(f"audio_spectrogram failed: {exc}")

    @mcp.tool()
    def audio_silence_segments(
        file_path: str,
        window_ms: int = 50,
        silence_threshold_ratio: float = 0.02,
    ) -> Dict[str, object]:
        """Detect silence-like windows in a WAV file using RMS energy."""
        try:
            if not HAS_NUMPY:
                return missing_dependency("audio_silence_segments", "numpy", "Install `numpy` to enable silence detection.")
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_silence_segments currently supports WAV files only")
            params, _, data = _wav_array(path)
            frame_rate = int(params["frame_rate"])
            mono = data.mean(axis=1).astype(np.float64)
            max_amplitude = float(np.max(np.abs(mono))) or 1.0
            window_size = max(1, int(frame_rate * (window_ms / 1000.0)))
            silent_ranges: list[dict[str, float]] = []
            start_time: Optional[float] = None
            for offset in range(0, len(mono), window_size):
                window = mono[offset : offset + window_size]
                rms = float(np.sqrt(np.mean(np.square(window)))) if len(window) else 0.0
                is_silent = rms <= max_amplitude * silence_threshold_ratio
                current_time = offset / frame_rate
                if is_silent and start_time is None:
                    start_time = current_time
                elif not is_silent and start_time is not None:
                    silent_ranges.append({"start": round(start_time, 4), "end": round(current_time, 4)})
                    start_time = None
            if start_time is not None:
                silent_ranges.append({"start": round(start_time, 4), "end": round(len(mono) / frame_rate, 4)})
            return ok({"file_path": str(path), "window_ms": window_ms, "silence_threshold_ratio": silence_threshold_ratio, "segments": silent_ranges})
        except Exception as exc:
            return err(f"audio_silence_segments failed: {exc}")

    @mcp.tool()
    def audio_dtmf_detect(
        file_path: str,
        window_ms: int = 120,
        step_ms: int = 60,
        power_threshold: float = 0.0,
    ) -> Dict[str, object]:
        """Detect likely DTMF keypresses from a WAV file using Goertzel frequency bins."""
        try:
            if not HAS_NUMPY:
                return missing_dependency("audio_dtmf_detect", "numpy", "Install `numpy` to enable DTMF detection.")
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_dtmf_detect currently supports WAV files only")
            params, _, data = _wav_array(path)
            frame_rate = int(params["frame_rate"])
            mono = data.mean(axis=1).astype(np.float64)
            window_size = max(1, int(frame_rate * (window_ms / 1000.0)))
            step_size = max(1, int(frame_rate * (step_ms / 1000.0)))
            low_freqs = [697, 770, 852, 941]
            high_freqs = [1209, 1336, 1477, 1633]
            hits: list[dict[str, object]] = []
            last_symbol: Optional[str] = None
            for offset in range(0, max(1, len(mono) - window_size + 1), step_size):
                window = mono[offset : offset + window_size]
                low_scores = {freq: _goertzel(window, frame_rate, freq) for freq in low_freqs}
                high_scores = {freq: _goertzel(window, frame_rate, freq) for freq in high_freqs}
                best_low = max(low_scores, key=low_scores.get)
                best_high = max(high_scores, key=high_scores.get)
                score = low_scores[best_low] + high_scores[best_high]
                symbol = DTMF_TABLE.get((best_low, best_high))
                if symbol and score > power_threshold and symbol != last_symbol:
                    hits.append(
                        {
                            "time": round(offset / frame_rate, 4),
                            "symbol": symbol,
                            "low_hz": best_low,
                            "high_hz": best_high,
                            "power": round(float(score), 3),
                        }
                    )
                    last_symbol = symbol
                elif not symbol:
                    last_symbol = None
            return ok({"file_path": str(path), "count": len(hits), "sequence": "".join(hit["symbol"] for hit in hits), "hits": hits})
        except Exception as exc:
            return err(f"audio_dtmf_detect failed: {exc}")

    @mcp.tool()
    def audio_lsb_bitdump(file_path: str, max_bits: int = 4096) -> Dict[str, object]:
        """Dump raw least-significant bits from a WAV file for manual audio-stego inspection."""
        try:
            validate_count(max_bits, 1, 2_000_000)
            path = ensure_file(file_path)
            if path.suffix.lower() != ".wav":
                return err("audio_lsb_bitdump currently supports WAV files only")
            with wave.open(str(path), "rb") as handle:
                frames = handle.readframes(handle.getnframes())
            bits = "".join(str(byte & 1) for byte in frames[:max_bits])
            raw = bytes(int(bits[index : index + 8], 2) for index in range(0, len(bits) - (len(bits) % 8), 8))
            return ok({"file_path": str(path), "bit_count": len(bits), "bits_preview": bits[:512], "decoded": {"utf8": raw.decode("utf-8", errors="replace"), "base64": base64.b64encode(raw).decode("ascii"), "hex": raw.hex()}})
        except Exception as exc:
            return err(f"audio_lsb_bitdump failed: {exc}")

    @mcp.tool()
    def video_info(file_path: str) -> Dict[str, object]:
        """Read basic metadata from a local video using OpenCV."""
        try:
            if not HAS_CV2:
                return missing_dependency("video_info", "opencv-python", "Install `opencv-python` to inspect videos.")
            path = ensure_file(file_path)
            capture = cv2.VideoCapture(str(path))
            if not capture.isOpened():
                return err("unable to open video file")
            fps = float(capture.get(cv2.CAP_PROP_FPS) or 0.0)
            frame_count = int(capture.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
            height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
            fourcc_int = int(capture.get(cv2.CAP_PROP_FOURCC) or 0)
            capture.release()
            fourcc = "".join(chr((fourcc_int >> (8 * index)) & 0xFF) for index in range(4)).strip("\x00")
            duration = (frame_count / fps) if fps else None
            return ok({"file_path": str(path), "fps": fps, "frame_count": frame_count, "width": width, "height": height, "duration_seconds": duration, "codec_fourcc": fourcc})
        except Exception as exc:
            return err(f"video_info failed: {exc}")

    @mcp.tool()
    def video_extract_frames(
        file_path: str,
        output_dir: str,
        every_n_frames: int = 30,
        max_frames: int = 200,
    ) -> Dict[str, object]:
        """Extract PNG frames from a video at a fixed interval."""
        try:
            if not HAS_CV2:
                return missing_dependency("video_extract_frames", "opencv-python", "Install `opencv-python` to extract video frames.")
            validate_count(every_n_frames, 1, 1_000_000)
            validate_count(max_frames, 1, 10_000)
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            capture = cv2.VideoCapture(str(path))
            if not capture.isOpened():
                return err("unable to open video file")
            outputs: list[str] = []
            frame_index = 0
            saved = 0
            while saved < max_frames:
                ok_frame, frame = capture.read()
                if not ok_frame:
                    break
                if frame_index % every_n_frames == 0:
                    out_path = target_dir / f"{path.stem}_{frame_index:06d}.png"
                    cv2.imwrite(str(out_path), frame)
                    outputs.append(str(out_path))
                    saved += 1
                frame_index += 1
            capture.release()
            return ok({"file_path": str(path), "output_dir": str(target_dir), "saved_frames": len(outputs), "outputs": outputs})
        except Exception as exc:
            return err(f"video_extract_frames failed: {exc}")

    @mcp.tool()
    def video_extract_subtitles(file_path: str, output_dir: str) -> Dict[str, object]:
        """Extract subtitle tracks from MKV containers using mkvmerge/mkvextract."""
        try:
            if MKVEXTRACT_EXE is None or MKVMERGE_EXE is None:
                return err("video_extract_subtitles requires mkvmerge.exe and mkvextract.exe")
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            identify = _run_command([str(MKVMERGE_EXE), "-J", str(path)], 120)
            if identify.returncode != 0:
                return err(f"mkvmerge identify failed: {identify.stderr or identify.stdout}")
            payload = json.loads(identify.stdout)
            outputs: list[dict[str, object]] = []
            track_specs: list[str] = []
            for track in payload.get("tracks", []):
                track_type = str(track.get("type", "")).lower()
                codec = str(track.get("codec", "")).lower()
                if track_type != "subtitles":
                    continue
                track_id = int(track.get("id"))
                suffix = ".srt"
                if "ass" in codec:
                    suffix = ".ass"
                elif "vtt" in codec:
                    suffix = ".vtt"
                out_path = target_dir / f"{path.stem}_subtitle_{track_id}{suffix}"
                track_specs.append(f"{track_id}:{out_path}")
                outputs.append({"track_id": track_id, "codec": track.get("codec"), "path": str(out_path)})
            if not track_specs:
                return ok({"file_path": str(path), "subtitle_count": 0, "outputs": []})
            completed = _run_command([str(MKVEXTRACT_EXE), "tracks", str(path), *track_specs], 300)
            return ok({"file_path": str(path), "subtitle_count": len(outputs), "outputs": outputs, "stdout": completed.stdout, "stderr": completed.stderr, "exit_code": completed.returncode})
        except Exception as exc:
            return err(f"video_extract_subtitles failed: {exc}")

    @mcp.tool()
    def video_extract_attachments(file_path: str, output_dir: str) -> Dict[str, object]:
        """Extract MKV attachments such as fonts or images using mkvmerge/mkvextract."""
        try:
            if MKVEXTRACT_EXE is None or MKVMERGE_EXE is None:
                return err("video_extract_attachments requires mkvmerge.exe and mkvextract.exe")
            path = ensure_file(file_path)
            target_dir = Path(output_dir).expanduser().resolve()
            target_dir.mkdir(parents=True, exist_ok=True)
            identify = _run_command([str(MKVMERGE_EXE), "-J", str(path)], 120)
            if identify.returncode != 0:
                return err(f"mkvmerge identify failed: {identify.stderr or identify.stdout}")
            payload = json.loads(identify.stdout)
            outputs: list[dict[str, object]] = []
            attachment_specs: list[str] = []
            for attachment in payload.get("attachments", []):
                attachment_id = int(attachment.get("id"))
                file_name = str(attachment.get("file_name") or f"attachment_{attachment_id}.bin")
                out_path = target_dir / file_name
                attachment_specs.append(f"{attachment_id}:{out_path}")
                outputs.append({"attachment_id": attachment_id, "file_name": file_name, "path": str(out_path), "content_type": attachment.get("content_type")})
            if not attachment_specs:
                return ok({"file_path": str(path), "attachment_count": 0, "outputs": []})
            completed = _run_command([str(MKVEXTRACT_EXE), "attachments", str(path), *attachment_specs], 300)
            return ok({"file_path": str(path), "attachment_count": len(outputs), "outputs": outputs, "stdout": completed.stdout, "stderr": completed.stderr, "exit_code": completed.returncode})
        except Exception as exc:
            return err(f"video_extract_attachments failed: {exc}")
