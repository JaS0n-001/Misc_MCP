from __future__ import annotations

import fnmatch
import hashlib
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Literal, Optional
from xml.etree import ElementTree as ET

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count

try:
    import olefile

    HAS_OLEFILE = True
except Exception:
    olefile = None  # type: ignore[assignment]
    HAS_OLEFILE = False


OOXML_SUFFIXES = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
OLE_SUFFIXES = {".doc", ".xls", ".ppt"}
RTF_SUFFIXES = {".rtf"}
MACRO_MEMBER_PATTERNS = (
    "*vbaProject.bin",
    "*vbaData.xml",
    "word/activeX/*",
    "xl/activeX/*",
    "ppt/activeX/*",
    "xl/macrosheets/*",
)
EMBEDDED_MEMBER_PATTERNS = (
    "word/embeddings/*",
    "xl/embeddings/*",
    "ppt/embeddings/*",
    "*oleObject*",
    "*externalLinks/*",
    "*customXml/*",
)
SUSPICIOUS_KEYWORDS = (
    "DDEAUTO",
    "cmd.exe",
    "powershell",
    "wscript",
    "mshta",
    "Shell.Application",
    "AutoOpen",
    "Workbook_Open",
    "Document_Open",
    "CreateObject(",
)
OLE_METADATA_FIELDS = (
    "title",
    "subject",
    "author",
    "keywords",
    "comments",
    "template",
    "last_saved_by",
    "revision_number",
    "create_time",
    "last_saved_time",
    "company",
    "manager",
    "application",
)


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "olefile": HAS_OLEFILE,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "office_analyze": True,
        "office_list_parts": True,
        "office_metadata": True,
        "office_extract_text": True,
        "office_relationships": True,
        "office_extract_artifacts": True,
        "office_ooxml_support": True,
        "office_ole_support": HAS_OLEFILE,
        "office_rtf_support": True,
    }


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_parse_xml(raw: bytes) -> Optional[ET.Element]:
    try:
        return ET.fromstring(raw)
    except Exception:
        return None


def _looks_like_ooxml(path: Path) -> bool:
    if path.suffix.lower() in OOXML_SUFFIXES:
        return True
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
        return "[Content_Types].xml" in names and any(
            name.startswith(prefix) for name in names for prefix in ("word/", "xl/", "ppt/")
        )
    except Exception:
        return False


def _looks_like_ole(path: Path) -> bool:
    if path.suffix.lower() in OLE_SUFFIXES:
        return True
    if not HAS_OLEFILE:
        return False
    try:
        return bool(olefile.isOleFile(str(path)))
    except Exception:
        return False


def _looks_like_rtf(path: Path) -> bool:
    if path.suffix.lower() in RTF_SUFFIXES:
        return True
    try:
        return path.read_bytes()[:5] == b"{\\rtf"
    except Exception:
        return False


def _detect_office_kind(path: Path) -> Dict[str, str]:
    if _looks_like_ooxml(path):
        try:
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())
        except Exception:
            names = set()

        if any(name.startswith("word/") for name in names):
            family = "word"
        elif any(name.startswith("xl/") for name in names):
            family = "excel"
        elif any(name.startswith("ppt/") for name in names):
            family = "powerpoint"
        else:
            family = "generic"

        macro_enabled = path.suffix.lower() in {".docm", ".xlsm", ".pptm"} or any(
            fnmatch.fnmatch(name, pattern) for name in names for pattern in MACRO_MEMBER_PATTERNS
        )
        return {
            "container": "ooxml",
            "family": family,
            "kind": f"ooxml_{family}",
            "macro_enabled": "true" if macro_enabled else "false",
        }

    if _looks_like_ole(path):
        family = "legacy"
        suffix = path.suffix.lower()
        if suffix == ".doc":
            family = "word"
        elif suffix == ".xls":
            family = "excel"
        elif suffix == ".ppt":
            family = "powerpoint"
        return {
            "container": "ole",
            "family": family,
            "kind": f"ole_{family}",
            "macro_enabled": "unknown",
        }

    if _looks_like_rtf(path):
        return {
            "container": "rtf",
            "family": "word",
            "kind": "rtf_word",
            "macro_enabled": "false",
        }

    return {
        "container": "unknown",
        "family": "unknown",
        "kind": "unknown",
        "macro_enabled": "false",
    }


def _collect_zip_parts(archive: zipfile.ZipFile, pattern: str, max_parts: int) -> Dict[str, Any]:
    entries: List[Dict[str, Any]] = []
    truncated = False
    for info in archive.infolist():
        if not fnmatch.fnmatch(info.filename, pattern):
            continue
        entries.append(
            {
                "name": info.filename,
                "file_size": info.file_size,
                "compressed_size": info.compress_size,
                "crc": f"{info.CRC:08x}",
                "is_dir": info.is_dir(),
            }
        )
        if len(entries) >= max_parts:
            truncated = True
            break
    return {"parts": entries, "count": len(entries), "truncated": truncated}


def _collect_ole_parts(path: Path, pattern: str, max_parts: int) -> Dict[str, Any]:
    if not HAS_OLEFILE:
        return {"parts": [], "count": 0, "truncated": False, "note": "olefile is not installed"}

    entries: List[Dict[str, Any]] = []
    truncated = False
    with olefile.OleFileIO(str(path)) as ole:
        for stream in ole.listdir(streams=True, storages=True):
            stream_name = "/".join(stream)
            if not fnmatch.fnmatch(stream_name, pattern):
                continue
            try:
                stream_size = ole.get_size(stream)
            except Exception:
                stream_size = None
            entries.append({"name": stream_name, "size": stream_size})
            if len(entries) >= max_parts:
                truncated = True
                break
    return {"parts": entries, "count": len(entries), "truncated": truncated}


def _collect_docx_text(archive: zipfile.ZipFile) -> Dict[str, Any]:
    part_names = sorted(
        name
        for name in archive.namelist()
        if name.startswith("word/") and name.endswith(".xml") and any(
            token in name for token in ("document", "header", "footer", "comments", "footnotes", "endnotes")
        )
    )
    paragraphs: List[Dict[str, str]] = []
    for name in part_names:
        root = _safe_parse_xml(archive.read(name))
        if root is None:
            continue
        for paragraph in root.iter():
            if _local_name(paragraph.tag) != "p":
                continue
            fragments = [node.text or "" for node in paragraph.iter() if _local_name(node.tag) == "t" and node.text]
            if fragments:
                paragraphs.append({"part": name, "text": "".join(fragments)})
    combined = "\n".join(item["text"] for item in paragraphs)
    return {
        "sources": part_names,
        "line_count": len(paragraphs),
        "text": combined,
        "lines": paragraphs,
    }


def _collect_shared_strings(archive: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in archive.namelist():
        return []
    root = _safe_parse_xml(archive.read("xl/sharedStrings.xml"))
    if root is None:
        return []

    values: List[str] = []
    for item in root.iter():
        if _local_name(item.tag) != "si":
            continue
        text = "".join(node.text or "" for node in item.iter() if _local_name(node.tag) == "t" and node.text)
        values.append(text)
    return values


def _collect_xlsx_text(archive: zipfile.ZipFile) -> Dict[str, Any]:
    shared_strings = _collect_shared_strings(archive)
    worksheet_names = sorted(name for name in archive.namelist() if name.startswith("xl/worksheets/") and name.endswith(".xml"))
    rows: List[Dict[str, str]] = []

    for name in worksheet_names:
        root = _safe_parse_xml(archive.read(name))
        if root is None:
            continue
        for cell in root.iter():
            if _local_name(cell.tag) != "c":
                continue

            cell_ref = cell.attrib.get("r", "")
            cell_type = cell.attrib.get("t", "")
            value = ""
            if cell_type == "inlineStr":
                value = "".join(node.text or "" for node in cell.iter() if _local_name(node.tag) == "t" and node.text)
            else:
                raw_value = next((node.text or "" for node in cell if _local_name(node.tag) == "v"), "")
                if cell_type == "s":
                    try:
                        value = shared_strings[int(raw_value)]
                    except Exception:
                        value = raw_value
                else:
                    formula = next((node.text or "" for node in cell if _local_name(node.tag) == "f"), "")
                    value = f"={formula}" if formula else raw_value
            if value:
                rows.append({"part": name, "cell": cell_ref, "text": value})

    combined = "\n".join(f"{item['cell']}={item['text']}" for item in rows)
    return {
        "sources": worksheet_names,
        "line_count": len(rows),
        "text": combined,
        "lines": rows,
    }


def _collect_pptx_text(archive: zipfile.ZipFile) -> Dict[str, Any]:
    slide_names = sorted(name for name in archive.namelist() if name.startswith("ppt/slides/slide") and name.endswith(".xml"))
    slides: List[Dict[str, str]] = []

    for name in slide_names:
        root = _safe_parse_xml(archive.read(name))
        if root is None:
            continue
        text = "\n".join(node.text or "" for node in root.iter() if _local_name(node.tag) == "t" and node.text)
        if text.strip():
            slides.append({"part": name, "text": text.strip()})

    combined = "\n\n".join(item["text"] for item in slides)
    return {
        "sources": slide_names,
        "line_count": len(slides),
        "text": combined,
        "lines": slides,
    }


def _extract_ooxml_text(archive: zipfile.ZipFile, family: str) -> Dict[str, Any]:
    if family == "word":
        return _collect_docx_text(archive)
    if family == "excel":
        return _collect_xlsx_text(archive)
    if family == "powerpoint":
        return _collect_pptx_text(archive)

    generic_parts = sorted(
        name
        for name in archive.namelist()
        if name.endswith(".xml") and name.startswith(("word/", "xl/", "ppt/", "docProps/"))
    )
    fragments: List[Dict[str, str]] = []
    for name in generic_parts:
        root = _safe_parse_xml(archive.read(name))
        if root is None:
            continue
        text = " ".join(node.text or "" for node in root.iter() if node.text and node.text.strip())
        if text.strip():
            fragments.append({"part": name, "text": text.strip()})
    return {
        "sources": generic_parts,
        "line_count": len(fragments),
        "text": "\n".join(item["text"] for item in fragments),
        "lines": fragments,
    }


def _text_preview(text: str, max_chars: int) -> Dict[str, Any]:
    truncated = len(text) > max_chars
    return {
        "preview": text[:max_chars],
        "length": len(text),
        "truncated": truncated,
    }


def _collect_ooxml_metadata(archive: zipfile.ZipFile) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {}

    if "docProps/core.xml" in archive.namelist():
        root = _safe_parse_xml(archive.read("docProps/core.xml"))
        if root is not None:
            core: Dict[str, str] = {}
            for node in root:
                name = _local_name(node.tag)
                text = (node.text or "").strip()
                if text:
                    core[name] = text
            metadata["core"] = core

    if "docProps/app.xml" in archive.namelist():
        root = _safe_parse_xml(archive.read("docProps/app.xml"))
        if root is not None:
            app: Dict[str, str] = {}
            for node in root:
                name = _local_name(node.tag)
                text = (node.text or "").strip()
                if text:
                    app[name] = text
            metadata["app"] = app

    if "docProps/custom.xml" in archive.namelist():
        root = _safe_parse_xml(archive.read("docProps/custom.xml"))
        if root is not None:
            custom: Dict[str, str] = {}
            for node in root:
                if _local_name(node.tag) != "property":
                    continue
                key = node.attrib.get("name", "unknown")
                value = next((child.text or "" for child in node if child.text), "")
                if value:
                    custom[key] = value
            metadata["custom"] = custom

    return metadata


def _collect_ooxml_relationships(archive: zipfile.ZipFile, max_relationships: int) -> Dict[str, Any]:
    relationships: List[Dict[str, Any]] = []
    truncated = False

    for name in sorted(part for part in archive.namelist() if part.endswith(".rels")):
        root = _safe_parse_xml(archive.read(name))
        if root is None:
            continue
        for node in root:
            if _local_name(node.tag) != "Relationship":
                continue
            target = node.attrib.get("Target", "")
            mode = node.attrib.get("TargetMode", "Internal")
            rel = {
                "part": name,
                "id": node.attrib.get("Id"),
                "type": node.attrib.get("Type"),
                "target": target,
                "target_mode": mode,
                "external": mode.lower() == "external"
                or target.lower().startswith(("http://", "https://", "file:", "mhtml:")),
            }
            relationships.append(rel)
            if len(relationships) >= max_relationships:
                truncated = True
                break
        if truncated:
            break

    external = [item for item in relationships if item["external"]]
    return {
        "count": len(relationships),
        "truncated": truncated,
        "external_count": len(external),
        "relationships": relationships,
    }


def _match_members(names: Iterable[str], patterns: Iterable[str]) -> List[str]:
    matched = set()
    for name in names:
        for pattern in patterns:
            if fnmatch.fnmatch(name, pattern):
                matched.add(name)
                break
    return sorted(matched)


def _search_suspicious_keywords(text: str) -> List[str]:
    upper_text = text.upper()
    hits = []
    for keyword in SUSPICIOUS_KEYWORDS:
        needle = keyword.upper()
        if needle in upper_text:
            hits.append(keyword)
    return hits


def _extract_ascii_strings(data: bytes, min_length: int = 5, max_results: int = 200) -> List[str]:
    matches = re.findall(rb"[\x20-\x7e\t]{%d,}" % min_length, data)
    values = []
    for item in matches:
        decoded = item.decode("ascii", errors="ignore").strip()
        if decoded and decoded not in values:
            values.append(decoded)
        if len(values) >= max_results:
            break
    return values


def _extract_rtf_text(path: Path, max_chars: int) -> Dict[str, Any]:
    raw = path.read_text(encoding="latin-1", errors="ignore")
    text = re.sub(r"\\'[0-9a-fA-F]{2}", " ", raw)
    text = re.sub(r"\\[a-zA-Z]+-?\d* ?", " ", text)
    text = re.sub(r"[{}]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return {
        "sources": [path.name],
        "line_count": 1 if text else 0,
        "text": text[:max_chars],
        "truncated": len(text) > max_chars,
    }


def _collect_ole_metadata(path: Path) -> Dict[str, Any]:
    if not HAS_OLEFILE:
        return {"note": "olefile is not installed"}

    payload: Dict[str, Any] = {}
    with olefile.OleFileIO(str(path)) as ole:
        metadata = ole.get_metadata()
        details: Dict[str, Any] = {}
        for field_name in OLE_METADATA_FIELDS:
            try:
                value = getattr(metadata, field_name)
            except Exception:
                continue
            if value in (None, "", b""):
                continue
            details[field_name] = str(value)
        if details:
            payload["summary_information"] = details
    return payload


def _extract_ole_text(path: Path, max_chars: int) -> Dict[str, Any]:
    if not HAS_OLEFILE:
        return {
            "sources": [],
            "line_count": 0,
            "text": "",
            "lines": [],
            "note": "olefile is not installed",
        }

    lines: List[Dict[str, str]] = []
    with olefile.OleFileIO(str(path)) as ole:
        for stream in ole.listdir(streams=True):
            stream_name = "/".join(stream)
            try:
                raw = ole.openstream(stream).read()
            except Exception:
                continue
            for entry in _extract_ascii_strings(raw, min_length=6, max_results=20):
                lines.append({"part": stream_name, "text": entry})

    combined = "\n".join(item["text"] for item in lines)
    preview = combined[:max_chars]
    return {
        "sources": sorted({item["part"] for item in lines}),
        "line_count": len(lines),
        "text": preview,
        "lines": lines,
        "truncated": len(combined) > max_chars,
    }


def _collect_ole_relationships() -> Dict[str, Any]:
    return {
        "count": 0,
        "truncated": False,
        "external_count": 0,
        "relationships": [],
        "note": "legacy OLE documents do not expose OOXML .rels files",
    }


def _artifact_output_dir(path: Path, output_dir: str, suffix: str) -> Path:
    if output_dir:
        return Path(output_dir).expanduser().resolve()
    return path.with_name(f"{path.stem}_{suffix}").resolve()


def _extract_ooxml_artifacts(
    path: Path,
    output_dir: Path,
    extract_mode: Literal["macro", "embedded", "all"],
    overwrite: bool,
) -> Dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        members: set[str] = set()
        if extract_mode in {"macro", "all"}:
            members.update(_match_members(names, MACRO_MEMBER_PATTERNS))
        if extract_mode in {"embedded", "all"}:
            members.update(_match_members(names, EMBEDDED_MEMBER_PATTERNS))

        extracted: List[Dict[str, Any]] = []
        skipped: List[str] = []
        output_dir.mkdir(parents=True, exist_ok=True)
        for member in sorted(members):
            target = output_dir / Path(member)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and not overwrite:
                skipped.append(str(target))
                continue
            target.write_bytes(archive.read(member))
            extracted.append({"member": member, "output_path": str(target), "size": target.stat().st_size})

    return {
        "output_dir": str(output_dir),
        "extract_mode": extract_mode,
        "extracted": extracted,
        "skipped": skipped,
        "count": len(extracted),
    }


def _extract_ole_artifacts(
    path: Path,
    output_dir: Path,
    extract_mode: Literal["macro", "embedded", "all"],
    overwrite: bool,
) -> Dict[str, Any]:
    if not HAS_OLEFILE:
        raise RuntimeError("olefile is not installed")

    output_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Dict[str, Any]] = []
    skipped: List[str] = []
    with olefile.OleFileIO(str(path)) as ole:
        for stream in ole.listdir(streams=True):
            stream_name = "/".join(stream)
            upper_name = stream_name.upper()
            macro_like = any(token in upper_name for token in ("VBA", "MACROS", "_VBA_PROJECT", "PROJECT"))
            embedded_like = any(token in upper_name for token in ("OBJECTPOOL", "OLE10NATIVE", "MBD"))
            should_extract = (
                extract_mode == "all"
                or (extract_mode == "macro" and macro_like)
                or (extract_mode == "embedded" and embedded_like)
            )
            if not should_extract:
                continue
            safe_parts = [re.sub(r"[^A-Za-z0-9._-]+", "_", part) for part in stream]
            target = output_dir.joinpath(*safe_parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and not overwrite:
                skipped.append(str(target))
                continue
            target.write_bytes(ole.openstream(stream).read())
            extracted.append({"member": stream_name, "output_path": str(target), "size": target.stat().st_size})

    return {
        "output_dir": str(output_dir),
        "extract_mode": extract_mode,
        "extracted": extracted,
        "skipped": skipped,
        "count": len(extracted),
    }


def register_office_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def office_list_parts(
        file_path: str,
        pattern: str = "*",
        max_parts: int = 500,
    ) -> Dict[str, Any]:
        """List OOXML parts or legacy OLE streams inside an Office document."""
        try:
            validate_count(max_parts, 1, 5000)
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)
            if kind["container"] == "ooxml":
                with zipfile.ZipFile(path) as archive:
                    payload = _collect_zip_parts(archive, pattern, max_parts)
                payload.update({"file_path": str(path), "container": "ooxml", "family": kind["family"]})
                return ok(payload)
            if kind["container"] == "ole":
                payload = _collect_ole_parts(path, pattern, max_parts)
                payload.update({"file_path": str(path), "container": "ole", "family": kind["family"]})
                return ok(payload)
            if kind["container"] == "rtf":
                return ok(
                    {
                        "file_path": str(path),
                        "container": "rtf",
                        "family": kind["family"],
                        "parts": [{"name": path.name, "file_size": path.stat().st_size, "is_dir": False}],
                        "count": 1,
                        "truncated": False,
                    }
                )
            return err(f"unsupported or non-office document: {path}")
        except Exception as exc:
            return err(f"office_list_parts failed: {exc}")

    @mcp.tool()
    def office_metadata(file_path: str) -> Dict[str, Any]:
        """Extract Office metadata from OOXML docProps files or legacy OLE summary streams."""
        try:
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)
            if kind["container"] == "ooxml":
                with zipfile.ZipFile(path) as archive:
                    metadata = _collect_ooxml_metadata(archive)
            elif kind["container"] == "ole":
                metadata = _collect_ole_metadata(path)
            elif kind["container"] == "rtf":
                metadata = {"note": "RTF files do not expose OOXML docProps or OLE summary metadata."}
            else:
                return err(f"unsupported or non-office document: {path}")

            return ok(
                {
                    "file_path": str(path),
                    "container": kind["container"],
                    "family": kind["family"],
                    "metadata": metadata,
                }
            )
        except Exception as exc:
            return err(f"office_metadata failed: {exc}")

    @mcp.tool()
    def office_extract_text(
        file_path: str,
        max_chars: int = 200000,
    ) -> Dict[str, Any]:
        """Extract readable text from Word, Excel, PowerPoint, and legacy OLE Office files."""
        try:
            validate_count(max_chars, 1, 2_000_000)
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)

            if kind["container"] == "ooxml":
                with zipfile.ZipFile(path) as archive:
                    payload = _extract_ooxml_text(archive, kind["family"])
                preview = _text_preview(payload["text"], max_chars)
                return ok(
                    {
                        "file_path": str(path),
                        "container": "ooxml",
                        "family": kind["family"],
                        "sources": payload["sources"],
                        "line_count": payload["line_count"],
                        "text": preview["preview"],
                        "text_length": preview["length"],
                        "truncated": preview["truncated"],
                    }
                )

            if kind["container"] == "ole":
                payload = _extract_ole_text(path, max_chars)
                return ok(
                    {
                        "file_path": str(path),
                        "container": "ole",
                        "family": kind["family"],
                        "sources": payload["sources"],
                        "line_count": payload["line_count"],
                        "text": payload["text"],
                        "truncated": payload.get("truncated", False),
                        "note": payload.get("note"),
                    }
                )

            if kind["container"] == "rtf":
                payload = _extract_rtf_text(path, max_chars)
                return ok(
                    {
                        "file_path": str(path),
                        "container": "rtf",
                        "family": kind["family"],
                        "sources": payload["sources"],
                        "line_count": payload["line_count"],
                        "text": payload["text"],
                        "truncated": payload["truncated"],
                    }
                )

            return err(f"unsupported or non-office document: {path}")
        except Exception as exc:
            return err(f"office_extract_text failed: {exc}")

    @mcp.tool()
    def office_relationships(
        file_path: str,
        max_relationships: int = 200,
    ) -> Dict[str, Any]:
        """Inspect OOXML relationship files to find external targets, templates, and linked resources."""
        try:
            validate_count(max_relationships, 1, 5000)
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)
            if kind["container"] == "ooxml":
                with zipfile.ZipFile(path) as archive:
                    payload = _collect_ooxml_relationships(archive, max_relationships)
            elif kind["container"] == "ole":
                payload = _collect_ole_relationships()
            elif kind["container"] == "rtf":
                payload = {
                    "count": 0,
                    "truncated": False,
                    "external_count": 0,
                    "relationships": [],
                    "note": "RTF files do not use OOXML relationship parts.",
                }
            else:
                return err(f"unsupported or non-office document: {path}")

            payload.update({"file_path": str(path), "container": kind["container"], "family": kind["family"]})
            return ok(payload)
        except Exception as exc:
            return err(f"office_relationships failed: {exc}")

    @mcp.tool()
    def office_extract_artifacts(
        file_path: str,
        output_dir: str = "",
        extract_mode: Literal["macro", "embedded", "all"] = "all",
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        """Extract macro-related or embedded Office artifacts for deeper analysis."""
        try:
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)
            destination = _artifact_output_dir(path, output_dir, "office_artifacts")
            if kind["container"] == "ooxml":
                payload = _extract_ooxml_artifacts(path, destination, extract_mode, overwrite)
            elif kind["container"] == "ole":
                payload = _extract_ole_artifacts(path, destination, extract_mode, overwrite)
            elif kind["container"] == "rtf":
                return err("office_extract_artifacts does not support RTF because it has no OOXML parts or OLE streams")
            else:
                return err(f"unsupported or non-office document: {path}")
            payload.update({"file_path": str(path), "container": kind["container"], "family": kind["family"]})
            return ok(payload)
        except Exception as exc:
            return err(f"office_extract_artifacts failed: {exc}")

    @mcp.tool()
    def office_analyze(
        file_path: str,
        sample_text_chars: int = 4000,
        max_parts: int = 200,
        max_relationships: int = 200,
    ) -> Dict[str, Any]:
        """Generate an Office-document triage report with metadata, text clues, macros, and relationships."""
        try:
            validate_count(sample_text_chars, 1, 200000)
            validate_count(max_parts, 1, 5000)
            validate_count(max_relationships, 1, 5000)
            path = ensure_file(file_path)
            kind = _detect_office_kind(path)

            if kind["container"] == "unknown":
                return err(f"unsupported or non-office document: {path}")

            result: Dict[str, Any] = {
                "file_path": str(path),
                "name": path.name,
                "size": path.stat().st_size,
                "sha256": _sha256_file(path),
                "suffix": path.suffix.lower(),
                "container": kind["container"],
                "family": kind["family"],
                "kind": kind["kind"],
                "macro_enabled_hint": kind["macro_enabled"] == "true",
            }

            if kind["container"] == "ooxml":
                with zipfile.ZipFile(path) as archive:
                    part_report = _collect_zip_parts(archive, "*", max_parts)
                    metadata = _collect_ooxml_metadata(archive)
                    text_payload = _extract_ooxml_text(archive, kind["family"])
                    relationship_payload = _collect_ooxml_relationships(archive, max_relationships)
                    names = archive.namelist()
                    macro_members = _match_members(names, MACRO_MEMBER_PATTERNS)
                    embedded_members = _match_members(names, EMBEDDED_MEMBER_PATTERNS)

                text_preview = _text_preview(text_payload["text"], sample_text_chars)
                suspicious_keywords = _search_suspicious_keywords(text_payload["text"])
                suspicious_indicators: List[str] = []
                if macro_members:
                    suspicious_indicators.append("macro-related Office parts detected")
                if relationship_payload["external_count"]:
                    suspicious_indicators.append("external OOXML relationships detected")
                if embedded_members:
                    suspicious_indicators.append("embedded or linked Office artifacts detected")
                if suspicious_keywords:
                    suspicious_indicators.append("suspicious Office keywords found in extracted text")

                recommendations: List[str] = ["Run office_metadata to inspect authorship and document properties."]
                if text_payload["text"]:
                    recommendations.append("Run office_extract_text with a larger max_chars value for a fuller content dump.")
                if relationship_payload["external_count"]:
                    recommendations.append("Run office_relationships and review external targets carefully.")
                if macro_members or embedded_members:
                    recommendations.append("Run office_extract_artifacts to export macro or embedded payloads.")

                result.update(
                    {
                        "parts": part_report,
                        "metadata": metadata,
                        "text_preview": text_preview["preview"],
                        "text_length": text_preview["length"],
                        "text_truncated": text_preview["truncated"],
                        "source_parts": text_payload["sources"],
                        "relationship_summary": relationship_payload,
                        "macro_parts": macro_members,
                        "embedded_parts": embedded_members,
                        "suspicious_keyword_hits": suspicious_keywords,
                        "suspicious_indicators": suspicious_indicators,
                        "recommendations": recommendations,
                    }
                )
                return ok(result)

            if kind["container"] == "rtf":
                text_payload = _extract_rtf_text(path, sample_text_chars)
                suspicious_keywords = _search_suspicious_keywords(text_payload["text"])
                recommendations = [
                    "Run office_extract_text with a larger max_chars value for a fuller RTF text dump.",
                    "Run file_analyze if the RTF may contain appended or embedded binary data.",
                ]
                if suspicious_keywords:
                    recommendations.append("Review the extracted text for command execution or DDE-style triggers.")

                result.update(
                    {
                        "parts": {"parts": [{"name": path.name, "file_size": path.stat().st_size}], "count": 1, "truncated": False},
                        "metadata": {"note": "RTF files do not expose OOXML docProps or OLE summary metadata."},
                        "text_preview": text_payload["text"],
                        "text_length": len(text_payload["text"]),
                        "text_truncated": text_payload["truncated"],
                        "source_parts": text_payload["sources"],
                        "relationship_summary": {
                            "count": 0,
                            "truncated": False,
                            "external_count": 0,
                            "relationships": [],
                            "note": "RTF files do not use OOXML relationship parts.",
                        },
                        "macro_parts": [],
                        "embedded_parts": [],
                        "suspicious_keyword_hits": suspicious_keywords,
                        "suspicious_indicators": ["suspicious Office keywords found in extracted text"] if suspicious_keywords else [],
                        "recommendations": recommendations,
                    }
                )
                return ok(result)

            metadata = _collect_ole_metadata(path)
            text_payload = _extract_ole_text(path, sample_text_chars)
            relationship_payload = _collect_ole_relationships()
            parts = _collect_ole_parts(path, "*", max_parts)
            suspicious_indicators = []
            if HAS_OLEFILE:
                stream_names = [item["name"] for item in parts["parts"]]
                if any("VBA" in name.upper() or "MACROS" in name.upper() for name in stream_names):
                    suspicious_indicators.append("VBA or macro-like OLE streams detected")
                if any("OBJECTPOOL" in name.upper() or "OLE10NATIVE" in name.upper() for name in stream_names):
                    suspicious_indicators.append("embedded OLE object streams detected")
            recommendations = [
                "Run office_metadata to inspect OLE summary information.",
                "Run office_list_parts to inspect available legacy streams.",
            ]
            if HAS_OLEFILE:
                recommendations.append("Run office_extract_artifacts to export macro-like or embedded OLE streams.")

            result.update(
                {
                    "parts": parts,
                    "metadata": metadata,
                    "text_preview": text_payload["text"],
                    "text_length": len(text_payload["text"]),
                    "text_truncated": text_payload.get("truncated", False),
                    "source_parts": text_payload["sources"],
                    "relationship_summary": relationship_payload,
                    "macro_parts": [],
                    "embedded_parts": [],
                    "suspicious_keyword_hits": _search_suspicious_keywords(text_payload["text"]),
                    "suspicious_indicators": suspicious_indicators,
                    "recommendations": recommendations,
                    "notes": [text_payload.get("note")] if text_payload.get("note") else [],
                }
            )
            return ok(result)
        except Exception as exc:
            return err(f"office_analyze failed: {exc}")
