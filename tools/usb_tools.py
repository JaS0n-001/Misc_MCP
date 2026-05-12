from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count

try:
    from PIL import Image, ImageDraw, ImageFont

    HAS_PIL = True
except Exception:
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]
    HAS_PIL = False


def _discover_existing_path(candidates: List[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


TSHARK_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_TSHARK_EXE", ""),
        r"E:\ctf tool\wireshark\tshark.exe",
        r"E:\ctftool\wireshark\tshark.exe",
        shutil.which("tshark") or "",
    ]
)


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "usb_tshark_exe": TSHARK_EXE is not None,
        "usb_render_pillow": HAS_PIL,
    }


def get_feature_flags() -> Dict[str, bool]:
    return {
        "usb_hid_summary_pcap": TSHARK_EXE is not None,
        "usb_keyboard_decode_pcap": TSHARK_EXE is not None,
        "usb_mouse_render_pcap": TSHARK_EXE is not None and HAS_PIL,
    }


KEYBOARD_KEYCODE_MAP = {
    4: "a",
    5: "b",
    6: "c",
    7: "d",
    8: "e",
    9: "f",
    10: "g",
    11: "h",
    12: "i",
    13: "j",
    14: "k",
    15: "l",
    16: "m",
    17: "n",
    18: "o",
    19: "p",
    20: "q",
    21: "r",
    22: "s",
    23: "t",
    24: "u",
    25: "v",
    26: "w",
    27: "x",
    28: "y",
    29: "z",
    30: "1",
    31: "2",
    32: "3",
    33: "4",
    34: "5",
    35: "6",
    36: "7",
    37: "8",
    38: "9",
    39: "0",
    40: "\n",
    42: "[BKSP]",
    43: "\t",
    44: " ",
    45: "-",
    46: "=",
    47: "[",
    48: "]",
    49: "\\",
    50: "#",
    51: ";",
    52: "'",
    53: "`",
    54: ",",
    55: ".",
    56: "/",
    57: "[CAPS]",
    84: "/",
    85: "*",
    86: "-",
    87: "+",
    88: "\n",
    89: "1",
    90: "2",
    91: "3",
    92: "4",
    93: "5",
    94: "6",
    95: "7",
    96: "8",
    97: "9",
    98: "0",
    99: ".",
    100: "\\",
    103: "=",
}
SHIFTED_MAP = {
    "1": "!",
    "2": "@",
    "3": "#",
    "4": "$",
    "5": "%",
    "6": "^",
    "7": "&",
    "8": "*",
    "9": "(",
    "0": ")",
    "-": "_",
    "=": "+",
    "[": "{",
    "]": "}",
    "\\": "|",
    ";": ":",
    "'": '"',
    "`": "~",
    ",": "<",
    ".": ">",
    "/": "?",
}


def _startupinfo() -> Optional[subprocess.STARTUPINFO]:
    if os.name != "nt":
        return None
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return startupinfo


def _run_tshark(file_path: str, extra_args: List[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    if TSHARK_EXE is None:
        raise FileNotFoundError("tshark is unavailable")
    ensure_file(file_path)
    command = [str(TSHARK_EXE), "-r", str(Path(file_path).expanduser().resolve())] + extra_args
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


def _parse_tsv(output: str) -> List[Dict[str, str]]:
    rows = list(csv.reader(io.StringIO(output), delimiter="\t"))
    if not rows:
        return []
    header = rows[0]
    return [{header[index]: (row[index] if index < len(row) else "") for index in range(len(header))} for row in rows[1:]]


def _collect_hid_rows(file_path: str, timeout_seconds: int) -> List[Dict[str, str]]:
    completed = _run_tshark(
        file_path,
        [
            "-Y",
            "usbhid.data",
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=\t",
            "-e",
            "frame.number",
            "-e",
            "usb.device_address",
            "-e",
            "usb.endpoint_address",
            "-e",
            "usbhid.data",
        ],
        timeout_seconds,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or "tshark failed")
    return _parse_tsv(completed.stdout)


def _pick_device(rows: List[Dict[str, str]], data_length: int, device_address: Optional[int]) -> int:
    if device_address is not None:
        return device_address
    counter = Counter(
        int(row["usb.device_address"])
        for row in rows
        if row.get("usbhid.data") and len(row["usbhid.data"]) == data_length
    )
    if not counter:
        raise ValueError("no matching HID device found in capture")
    return counter.most_common(1)[0][0]


def register_usb_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def usb_hid_summary_pcap(file_path: str, timeout_seconds: int = 120) -> Dict[str, Any]:
        """Summarize USB HID devices and report sizes seen in a pcap/pcapng capture."""
        try:
            if TSHARK_EXE is None:
                return err("usb_hid_summary_pcap requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            rows = _collect_hid_rows(file_path, timeout_seconds)

            per_device: Dict[str, Dict[str, Any]] = {}
            for row in rows:
                device = row.get("usb.device_address", "")
                data = row.get("usbhid.data", "")
                endpoint = row.get("usb.endpoint_address", "")
                entry = per_device.setdefault(
                    device,
                    {
                        "device_address": int(device) if device else None,
                        "endpoints": set(),
                        "report_lengths": Counter(),
                        "report_count": 0,
                        "sample_reports": [],
                    },
                )
                if endpoint:
                    entry["endpoints"].add(endpoint)
                if data:
                    entry["report_lengths"][len(data)] += 1
                    entry["report_count"] += 1
                    if len(entry["sample_reports"]) < 8:
                        entry["sample_reports"].append(data)

            devices = []
            for entry in per_device.values():
                devices.append(
                    {
                        "device_address": entry["device_address"],
                        "endpoints": sorted(entry["endpoints"]),
                        "report_count": entry["report_count"],
                        "report_lengths": dict(entry["report_lengths"]),
                        "sample_reports": entry["sample_reports"],
                    }
                )
            devices.sort(key=lambda item: item["report_count"], reverse=True)
            return ok({"count": len(devices), "devices": devices})
        except Exception as exc:
            return err(f"usb_hid_summary_pcap failed: {exc}")

    @mcp.tool()
    def usb_keyboard_decode_pcap(
        file_path: str,
        device_address: Optional[int] = None,
        timeout_seconds: int = 120,
    ) -> Dict[str, Any]:
        """Decode USB keyboard boot reports from a pcap/pcapng capture."""
        try:
            if TSHARK_EXE is None:
                return err("usb_keyboard_decode_pcap requires tshark.exe")
            validate_count(timeout_seconds, 1, 3600)
            rows = _collect_hid_rows(file_path, timeout_seconds)
            selected_device = _pick_device(rows, 16, device_address)

            caps = False
            previous_keys: set[int] = set()
            output: list[str] = []
            events: list[Dict[str, Any]] = []

            for row in rows:
                if int(row.get("usb.device_address", "0")) != selected_device:
                    continue
                data = row.get("usbhid.data", "")
                if len(data) != 16:
                    continue
                values = [int(data[index : index + 2], 16) for index in range(0, len(data), 2)]
                modifier = values[0]
                shift = bool(modifier & 0x22)
                keys = [key for key in values[2:] if key != 0]
                new_keys = [key for key in keys if key not in previous_keys]
                for key in new_keys:
                    if key == 57:
                        caps = not caps
                        events.append({"frame": int(row["frame.number"]), "type": "caps", "caps": caps})
                        continue
                    if key == 42:
                        if output:
                            output.pop()
                        events.append({"frame": int(row["frame.number"]), "type": "backspace"})
                        continue

                    value = KEYBOARD_KEYCODE_MAP.get(key, f"[0x{key:02x}]")
                    if len(value) == 1 and value.isalpha():
                        if shift ^ caps:
                            value = value.upper()
                    elif shift and value in SHIFTED_MAP:
                        value = SHIFTED_MAP[value]
                    output.append(value)
                    events.append({"frame": int(row["frame.number"]), "type": "key", "keycode": key, "value": value})
                previous_keys = set(keys)

            return ok(
                {
                    "device_address": selected_device,
                    "text": "".join(output),
                    "event_count": len(events),
                    "events_preview": events[:120],
                }
            )
        except Exception as exc:
            return err(f"usb_keyboard_decode_pcap failed: {exc}")

    @mcp.tool()
    def usb_mouse_render_pcap(
        file_path: str,
        output_path: str,
        device_address: Optional[int] = None,
        invert_y: bool = False,
        scale: int = 2,
        annotate_segments: bool = False,
        timeout_seconds: int = 120,
    ) -> Dict[str, Any]:
        """Render USB mouse-drag segments from a pcap/pcapng capture into an image."""
        try:
            if TSHARK_EXE is None:
                return err("usb_mouse_render_pcap requires tshark.exe")
            if not HAS_PIL:
                return err("usb_mouse_render_pcap requires Pillow")
            validate_count(scale, 1, 20)
            validate_count(timeout_seconds, 1, 3600)

            rows = _collect_hid_rows(file_path, timeout_seconds)
            selected_device = _pick_device(rows, 14, device_address)

            x = 0
            y = 0
            pressed = False
            current_segment: list[tuple[int, int, int]] = []
            segments: list[list[tuple[int, int, int]]] = []

            for row in rows:
                if int(row.get("usb.device_address", "0")) != selected_device:
                    continue
                data = row.get("usbhid.data", "")
                if len(data) != 14:
                    continue
                values = [int(data[index : index + 2], 16) for index in range(0, len(data), 2)]
                button_mask = values[0]
                dx = int.from_bytes(bytes(values[1:3]), "little", signed=True)
                dy = int.from_bytes(bytes(values[3:5]), "little", signed=True)
                x += dx
                y += dy

                if button_mask & 1:
                    if not pressed:
                        current_segment = [(x, y, int(row["frame.number"]))]
                        pressed = True
                    else:
                        current_segment.append((x, y, int(row["frame.number"])))
                elif pressed and current_segment:
                    segments.append(current_segment)
                    current_segment = []
                    pressed = False
                else:
                    pressed = False

            if pressed and current_segment:
                segments.append(current_segment)

            points = [(px, py) for segment in segments for px, py, _ in segment]
            if not points:
                raise ValueError("no mouse drag segments were found")

            min_x = min(px for px, _ in points)
            max_x = max(px for px, _ in points)
            min_y = min(py for _, py in points)
            max_y = max(py for _, py in points)
            margin = 20
            width = (max_x - min_x + 1) * scale + margin * 2
            height = (max_y - min_y + 1) * scale + margin * 2

            image = Image.new("RGB", (width, height), "white")
            draw = ImageDraw.Draw(image)
            colors = ["black", "red", "blue", "green", "purple", "orange", "teal", "brown"]
            font = ImageFont.load_default()

            for index, segment in enumerate(segments, start=1):
                if len(segment) < 2:
                    continue
                coords = []
                for px, py, _ in segment:
                    sx = (px - min_x) * scale + margin
                    sy = ((max_y - py) if invert_y else (py - min_y)) * scale + margin
                    coords.append((sx, sy))
                draw.line(coords, fill=colors[(index - 1) % len(colors)], width=max(1, scale))
                if annotate_segments:
                    draw.text((coords[0][0] + 3, coords[0][1] + 3), str(index), fill="black", font=font)

            resolved_output = Path(output_path).expanduser().resolve()
            resolved_output.parent.mkdir(parents=True, exist_ok=True)
            image.save(resolved_output)

            return ok(
                {
                    "device_address": selected_device,
                    "output_path": str(resolved_output),
                    "segment_count": len(segments),
                    "bounds": {"min_x": min_x, "max_x": max_x, "min_y": min_y, "max_y": max_y},
                    "segment_lengths": [len(segment) for segment in segments],
                }
            )
        except Exception as exc:
            return err(f"usb_mouse_render_pcap failed: {exc}")
