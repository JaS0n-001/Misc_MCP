from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, List

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok

try:
    import yara

    HAS_YARA = True
except Exception:
    yara = None  # type: ignore[assignment]
    HAS_YARA = False


PE_MACHINE_MAP = {
    0x014C: "x86",
    0x0200: "Intel Itanium",
    0x8664: "x64",
    0x01C4: "ARM Thumb-2",
    0xAA64: "ARM64",
}
ELF_MACHINE_MAP = {
    0x03: "x86",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x28: "ARM",
    0x3E: "x86-64",
    0xB7: "AArch64",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {"yara_python": HAS_YARA}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "hash_identify": True,
        "pe_info": True,
        "elf_info": True,
        "yara_scan": HAS_YARA,
    }


def _section_characteristics(flags: int) -> List[str]:
    mapping = {
        0x00000020: "code",
        0x00000040: "initialized_data",
        0x00000080: "uninitialized_data",
        0x20000000: "execute",
        0x40000000: "read",
        0x80000000: "write",
    }
    return [name for bit, name in mapping.items() if flags & bit]


def register_binary_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def hash_identify(hash_value: str) -> Dict[str, Any]:
        """Guess likely hash types from a hash string."""
        try:
            value = hash_value.strip()
            is_hex = all(char in "0123456789abcdefABCDEF" for char in value)
            candidates = []

            if is_hex:
                length_map = {
                    32: ["MD5", "NTLM", "LM-half"],
                    40: ["SHA1"],
                    56: ["SHA224"],
                    64: ["SHA256"],
                    96: ["SHA384"],
                    128: ["SHA512"],
                }
                candidates.extend(length_map.get(len(value), []))

            if value.startswith("$2") and len(value) >= 59:
                candidates.append("bcrypt")
            if value.startswith("$6$"):
                candidates.append("sha512crypt")
            if value.startswith("$5$"):
                candidates.append("sha256crypt")
            if value.startswith("$1$"):
                candidates.append("md5crypt")
            if "." in value and value.count(".") == 2:
                candidates.append("JWT-like token")

            return ok({"length": len(value), "is_hex": is_hex, "candidates": candidates})
        except Exception as exc:
            return err(f"hash_identify failed: {exc}")

    @mcp.tool()
    def pe_info(file_path: str) -> Dict[str, Any]:
        """Read basic PE header information without external dependencies."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if len(data) < 0x40 or data[:2] != b"MZ":
                return err("not a PE file: missing MZ header")

            pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
            if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
                return err("not a PE file: missing PE signature")

            machine, section_count, _, _, _, optional_size, characteristics = struct.unpack_from(
                "<HHIIIHH", data, pe_offset + 4
            )
            optional_offset = pe_offset + 24
            magic = struct.unpack_from("<H", data, optional_offset)[0]
            is_pe32_plus = magic == 0x20B
            entry_rva = struct.unpack_from("<I", data, optional_offset + 16)[0]
            image_base_offset = optional_offset + (24 if is_pe32_plus else 28)
            image_base = struct.unpack_from("<Q" if is_pe32_plus else "<I", data, image_base_offset)[0]
            subsystem_offset = optional_offset + 68
            subsystem = struct.unpack_from("<H", data, subsystem_offset)[0]

            section_offset = optional_offset + optional_size
            sections = []
            for index in range(section_count):
                base_offset = section_offset + index * 40
                if base_offset + 40 > len(data):
                    break
                raw_name = data[base_offset : base_offset + 8].rstrip(b"\x00")
                virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                    "<IIII", data, base_offset + 8
                )
                section_flags = struct.unpack_from("<I", data, base_offset + 36)[0]
                sections.append(
                    {
                        "name": raw_name.decode("ascii", "replace"),
                        "virtual_size": virtual_size,
                        "virtual_address": hex(virtual_address),
                        "raw_size": raw_size,
                        "raw_pointer": hex(raw_pointer),
                        "characteristics": _section_characteristics(section_flags),
                    }
                )

            return ok(
                {
                    "path": str(path),
                    "machine": PE_MACHINE_MAP.get(machine, hex(machine)),
                    "section_count": section_count,
                    "optional_header_magic": hex(magic),
                    "entry_point_rva": hex(entry_rva),
                    "image_base": hex(image_base),
                    "subsystem": subsystem,
                    "characteristics": hex(characteristics),
                    "sections": sections,
                }
            )
        except Exception as exc:
            return err(f"pe_info failed: {exc}")

    @mcp.tool()
    def elf_info(file_path: str) -> Dict[str, Any]:
        """Read basic ELF header information without external dependencies."""
        try:
            path = ensure_file(file_path)
            data = path.read_bytes()
            if len(data) < 0x34 or data[:4] != b"\x7fELF":
                return err("not an ELF file")

            elf_class = data[4]
            endian_flag = data[5]
            endian = "<" if endian_flag == 1 else ">"
            if elf_class == 1:
                fmt = f"{endian}HHIIIIIHHHHHH"
                header = struct.unpack_from(fmt, data, 16)
                e_type, e_machine, _, e_entry, e_phoff, e_shoff, e_flags, _, _e_phentsize, e_phnum, _e_shentsize, e_shnum, e_shstrndx = header
            else:
                fmt = f"{endian}HHIQQQIHHHHHH"
                header = struct.unpack_from(fmt, data, 16)
                e_type, e_machine, _, e_entry, e_phoff, e_shoff, e_flags, _, _e_phentsize, e_phnum, _e_shentsize, e_shnum, e_shstrndx = header

            return ok(
                {
                    "path": str(path),
                    "class": "ELF64" if elf_class == 2 else "ELF32",
                    "endian": "little" if endian_flag == 1 else "big",
                    "type": hex(e_type),
                    "machine": ELF_MACHINE_MAP.get(e_machine, hex(e_machine)),
                    "entry_point": hex(e_entry),
                    "program_header_offset": e_phoff,
                    "section_header_offset": e_shoff,
                    "program_header_count": e_phnum,
                    "section_header_count": e_shnum,
                    "section_name_table_index": e_shstrndx,
                    "flags": hex(e_flags),
                }
            )
        except Exception as exc:
            return err(f"elf_info failed: {exc}")

    @mcp.tool()
    def yara_scan(file_path: str, rules_dir: str) -> Dict[str, Any]:
        """Scan a file with YARA rules from a file or directory."""
        try:
            if not HAS_YARA:
                return err("yara_scan requires `yara-python`")
            sample = ensure_file(file_path)
            rules_path = ensure_file(rules_dir) if rules_dir.lower().endswith((".yar", ".yara")) else None
            if rules_path is not None:
                compiled = yara.compile(filepath=str(rules_path))
            else:
                root = Path(rules_dir).expanduser().resolve()
                if not root.exists():
                    return err(f"rules path not found: {root}")
                filepaths = {
                    child.stem: str(child)
                    for child in root.rglob("*")
                    if child.is_file() and child.suffix.lower() in {".yar", ".yara"}
                }
                if not filepaths:
                    return err("no .yar or .yara files found in the requested directory")
                compiled = yara.compile(filepaths=filepaths)

            matches = compiled.match(str(sample))
            return ok(
                {
                    "match_count": len(matches),
                    "matches": [
                        {
                            "rule": match.rule,
                            "namespace": match.namespace,
                            "tags": list(match.tags),
                            "meta": dict(match.meta),
                        }
                        for match in matches
                    ],
                }
            )
        except Exception as exc:
            return err(f"yara_scan failed: {exc}")
