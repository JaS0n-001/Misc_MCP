from __future__ import annotations

import base64
import hashlib
import mimetypes
import wave
from pathlib import Path
from typing import Dict

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "audio_info": True,
        "audio_base64_encode": True,
        "audio_base64_decode": True,
        "audio_lsb_embed_text": True,
        "audio_lsb_extract_text": True,
    }


def _xor_bytes(data: bytes, password: str) -> bytes:
    if not password:
        return data
    seed = hashlib.sha256(password.encode("utf-8")).digest()
    stream = (seed * ((len(data) // len(seed)) + 1))[: len(data)]
    return bytes(left ^ right for left, right in zip(data, stream))


def _read_wav_bytes(path: Path) -> tuple[dict[str, int | str], bytes]:
    with wave.open(str(path), "rb") as handle:
        params = {
            "channels": handle.getnchannels(),
            "sample_width": handle.getsampwidth(),
            "frame_rate": handle.getframerate(),
            "frame_count": handle.getnframes(),
            "compression_type": handle.getcomptype(),
            "compression_name": handle.getcompname(),
        }
        frames = handle.readframes(handle.getnframes())
    return params, frames


def _write_wav_bytes(source: Path, output: Path, frame_bytes: bytes) -> None:
    with wave.open(str(source), "rb") as reader:
        params = reader.getparams()
    with wave.open(str(output), "wb") as writer:
        writer.setparams(params)
        writer.writeframes(frame_bytes)


def register_audio_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def audio_info(file_path: str) -> Dict[str, object]:
        """Read basic metadata from an audio file, with WAV-specific details when available."""
        try:
            path = ensure_file(file_path)
            mime_type, encoding = mimetypes.guess_type(str(path))
            payload: Dict[str, object] = {
                "file_path": str(path),
                "name": path.name,
                "suffix": path.suffix.lower(),
                "size": path.stat().st_size,
                "mime_type": mime_type,
                "encoding_hint": encoding,
            }
            if path.suffix.lower() == ".wav":
                params, frames = _read_wav_bytes(path)
                duration = params["frame_count"] / params["frame_rate"] if params["frame_rate"] else 0
                payload.update(
                    {
                        "wav": True,
                        "channels": params["channels"],
                        "sample_width": params["sample_width"],
                        "frame_rate": params["frame_rate"],
                        "frame_count": params["frame_count"],
                        "duration_seconds": duration,
                        "compression_type": params["compression_type"],
                        "compression_name": params["compression_name"],
                        "byte_capacity_for_lsb_text": max(0, (len(frames) // 8) - 4),
                    }
                )
            else:
                payload["wav"] = False
            return ok(payload)
        except Exception as exc:
            return err(f"audio_info failed: {exc}")

    @mcp.tool()
    def audio_base64_encode(
        file_path: str,
        urlsafe: bool = False,
        max_output_chars: int = 200000,
    ) -> Dict[str, object]:
        """Encode an audio file as Base64 text."""
        try:
            validate_count(max_output_chars, 1, 2_000_000)
            path = ensure_file(file_path)
            data = path.read_bytes()
            encoded = base64.urlsafe_b64encode(data).decode("ascii") if urlsafe else base64.b64encode(data).decode("ascii")
            truncated = len(encoded) > max_output_chars
            if truncated:
                encoded = encoded[:max_output_chars]
            return ok(
                {
                    "file_path": str(path),
                    "urlsafe": urlsafe,
                    "length": len(encoded),
                    "truncated": truncated,
                    "base64": encoded,
                }
            )
        except Exception as exc:
            return err(f"audio_base64_encode failed: {exc}")

    @mcp.tool()
    def audio_base64_decode(
        base64_text: str,
        output_path: str,
        urlsafe: bool = False,
    ) -> Dict[str, object]:
        """Decode Base64 text and write it to an audio file on disk."""
        try:
            output = Path(output_path).expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            decoder = base64.urlsafe_b64decode if urlsafe else base64.b64decode
            data = decoder(base64_text.encode("ascii"))
            output.write_bytes(data)
            return ok({"output_path": str(output), "size": len(data), "urlsafe": urlsafe})
        except Exception as exc:
            return err(f"audio_base64_decode failed: {exc}")

    @mcp.tool()
    def audio_lsb_embed_text(
        file_path: str,
        output_path: str,
        text: str,
        password: str = "",
    ) -> Dict[str, object]:
        """Hide UTF-8 text inside a WAV file by using least-significant-bit embedding."""
        try:
            source = ensure_file(file_path)
            if source.suffix.lower() != ".wav":
                return err("audio_lsb_embed_text currently supports WAV files only")
            output = Path(output_path).expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)

            params, frames = _read_wav_bytes(source)
            payload = _xor_bytes(text.encode("utf-8"), password)
            packet = len(payload).to_bytes(4, "big") + payload
            required_bits = len(packet) * 8
            if required_bits > len(frames):
                capacity = max(0, (len(frames) // 8) - 4)
                return err(f"text is too large for this WAV file; maximum payload is about {capacity} bytes")

            frame_bytes = bytearray(frames)
            bit_index = 0
            for byte in packet:
                for shift in range(7, -1, -1):
                    bit = (byte >> shift) & 1
                    frame_bytes[bit_index] = (frame_bytes[bit_index] & 0xFE) | bit
                    bit_index += 1

            _write_wav_bytes(source, output, bytes(frame_bytes))
            return ok(
                {
                    "input_path": str(source),
                    "output_path": str(output),
                    "text_length": len(text),
                    "payload_bytes": len(payload),
                    "channels": params["channels"],
                    "frame_rate": params["frame_rate"],
                }
            )
        except Exception as exc:
            return err(f"audio_lsb_embed_text failed: {exc}")

    @mcp.tool()
    def audio_lsb_extract_text(
        file_path: str,
        password: str = "",
        max_bytes: int = 65536,
    ) -> Dict[str, object]:
        """Extract hidden UTF-8 text from a WAV file created by audio_lsb_embed_text."""
        try:
            validate_count(max_bytes, 1, 10_000_000)
            source = ensure_file(file_path)
            if source.suffix.lower() != ".wav":
                return err("audio_lsb_extract_text currently supports WAV files only")

            _, frames = _read_wav_bytes(source)
            if len(frames) < 32:
                return err("WAV file is too small to contain an embedded payload")

            bits = [byte & 1 for byte in frames]
            length = 0
            for bit in bits[:32]:
                length = (length << 1) | bit
            if length > max_bytes:
                return err(f"embedded payload length {length} exceeds max_bytes {max_bytes}")

            needed_bits = 32 + (length * 8)
            if needed_bits > len(bits):
                return err("embedded payload is truncated")

            payload = bytearray()
            offset = 32
            for _ in range(length):
                value = 0
                for bit in bits[offset : offset + 8]:
                    value = (value << 1) | bit
                payload.append(value)
                offset += 8

            data = _xor_bytes(bytes(payload), password)
            return ok(
                {
                    "file_path": str(source),
                    "payload_bytes": length,
                    "text": data.decode("utf-8"),
                }
            )
        except Exception as exc:
            return err(f"audio_lsb_extract_text failed: {exc}")
