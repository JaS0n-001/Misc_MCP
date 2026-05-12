from __future__ import annotations

from pathlib import Path
from typing import Dict, Literal

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count


MAGIC_HEADERS = {
    "png": bytes.fromhex("89504e470d0a1a0a"),
    "jpeg": bytes.fromhex("ffd8ff"),
    "gif87a": b"GIF87a",
    "gif89a": b"GIF89a",
    "pdf": b"%PDF-",
    "zip": bytes.fromhex("504b0304"),
    "rar4": bytes.fromhex("526172211a0700"),
    "rar5": bytes.fromhex("526172211a070100"),
    "7z": bytes.fromhex("377abcaf271c"),
    "gzip": bytes.fromhex("1f8b08"),
    "bz2": b"BZh",
    "elf": bytes.fromhex("7f454c46"),
    "pe": b"MZ",
    "sqlite3": b"SQLite format 3\x00",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "file_magic_repair": True,
        "file_hex_patch": True,
    }


def register_repair_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def file_magic_repair(
        file_path: str,
        output_path: str,
        format_name: Literal["png", "jpeg", "gif87a", "gif89a", "pdf", "zip", "rar4", "rar5", "7z", "gzip", "bz2", "elf", "pe", "sqlite3"] = "png",
    ) -> Dict[str, object]:
        """Repair the leading magic bytes of a file for common formats."""
        try:
            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            data = bytearray(source.read_bytes())
            header = MAGIC_HEADERS[format_name]
            if len(data) < len(header):
                return err("file is smaller than the requested magic header")
            original = bytes(data[: len(header)])
            data[: len(header)] = header
            target.write_bytes(bytes(data))
            return ok(
                {
                    "input_path": str(source),
                    "output_path": str(target),
                    "format_name": format_name,
                    "old_header_hex": original.hex(),
                    "new_header_hex": header.hex(),
                }
            )
        except Exception as exc:
            return err(f"file_magic_repair failed: {exc}")

    @mcp.tool()
    def file_hex_patch(
        file_path: str,
        output_path: str,
        start_offset: int,
        hex_bytes: str,
    ) -> Dict[str, object]:
        """Patch raw bytes into a file at a given offset and save a modified copy."""
        try:
            if start_offset < 0:
                return err("start_offset must be >= 0")
            source = ensure_file(file_path)
            target = Path(output_path).expanduser().resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            patch_bytes = bytes.fromhex("".join(hex_bytes.split()))
            data = bytearray(source.read_bytes())
            validate_count(len(patch_bytes), 1, 10_000_000)
            if start_offset + len(patch_bytes) > len(data):
                return err("patch extends beyond the end of the file")
            before = bytes(data[start_offset : start_offset + len(patch_bytes)])
            data[start_offset : start_offset + len(patch_bytes)] = patch_bytes
            target.write_bytes(bytes(data))
            return ok(
                {
                    "input_path": str(source),
                    "output_path": str(target),
                    "start_offset": start_offset,
                    "patch_length": len(patch_bytes),
                    "old_hex": before.hex(),
                    "new_hex": patch_bytes.hex(),
                }
            )
        except Exception as exc:
            return err(f"file_hex_patch failed: {exc}")
