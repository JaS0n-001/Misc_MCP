from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Literal, Optional

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok, validate_count


def _discover_existing_path(candidates: List[str]) -> Optional[Path]:
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return None


VOLATILITY_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_VOLATILITY_EXE", ""),
        "E:\\ctftool\\\u53d6\u8bc1\u5927\u5e08\\FMP\\Tools\\FmScript\\Scripts\\Extends\\"
        "\u5185\u5b58\u955c\u50cf\u89e3\u6790\u5de5\u5177-\u4e13\u4e1a\u7248\\x64\\tools\\vol.exe",
    ]
)
VOLATILITY2_PYTHON = _discover_existing_path(
    [
        os.getenv("MISC_MCP_VOLATILITY2_PYTHON", ""),
        r"E:\python\python.exe",
    ]
)
VOLATILITY2_SCRIPT = _discover_existing_path(
    [
        os.getenv("MISC_MCP_VOLATILITY2_SCRIPT", ""),
        r"E:\python\volatility-master\vol.py",
    ]
)
LOVELYMEM_EXE = _discover_existing_path(
    [
        os.getenv("MISC_MCP_LOVELYMEM_EXE", ""),
        r"E:\lovelemem\lovelymemluxe.exe",
    ]
)

_PLUGIN_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VOLATILITY3_PLUGIN_CACHE: Optional[List[Dict[str, str]]] = None
_VOLATILITY2_PLUGIN_CACHE: Optional[List[Dict[str, str]]] = None


def get_dependency_flags() -> Dict[str, bool]:
    return {
        "volatility_exe": VOLATILITY_EXE is not None,
        "volatility2_python": VOLATILITY2_PYTHON is not None,
        "volatility2_script": VOLATILITY2_SCRIPT is not None,
        "lovelymem_exe": LOVELYMEM_EXE is not None,
    }


def get_feature_flags() -> Dict[str, bool]:
    vol3_enabled = VOLATILITY_EXE is not None
    vol2_enabled = VOLATILITY2_PYTHON is not None and VOLATILITY2_SCRIPT is not None
    return {
        "volatility_list_plugins": vol3_enabled,
        "volatility_plugin_help": vol3_enabled,
        "volatility_run": vol3_enabled,
        "volatility_windows_info": vol3_enabled,
        "volatility_windows_pslist": vol3_enabled,
        "volatility_windows_netscan": vol3_enabled,
        "volatility_windows_filescan": vol3_enabled,
        "volatility2_list_plugins": vol2_enabled,
        "volatility2_plugin_help": vol2_enabled,
        "volatility2_run": vol2_enabled,
        "volatility2_imageinfo": vol2_enabled,
        "volatility2_pslist": vol2_enabled,
        "volatility2_filescan": vol2_enabled,
    }


def _run_command(command: List[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=False,
    )


def _validate_plugin_name(plugin: str) -> None:
    if not plugin or not _PLUGIN_NAME_RE.fullmatch(plugin):
        raise ValueError("plugin must match [A-Za-z0-9_.-]+")


def _trim_text(value: str, max_output_chars: int) -> tuple[str, bool]:
    if len(value) <= max_output_chars:
        return value, False
    return value[:max_output_chars], True


def _tool_failure(message: str, payload: Dict[str, object]) -> Dict[str, object]:
    return {
        "ok": False,
        "error": message,
        "data": payload,
    }


def _format_process_result(
    command: List[str],
    completed: subprocess.CompletedProcess[str],
    renderer: str,
    max_output_chars: int,
) -> Dict[str, object]:
    stdout_preview, stdout_truncated = _trim_text(completed.stdout, max_output_chars)
    stderr_preview, stderr_truncated = _trim_text(completed.stderr, max_output_chars)
    payload: Dict[str, object] = {
        "command": command,
        "exit_code": completed.returncode,
        "renderer": renderer,
        "stdout": stdout_preview,
        "stderr": stderr_preview,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
    }

    if renderer == "json" and completed.stdout.strip() and not stdout_truncated:
        try:
            payload["parsed_output"] = json.loads(completed.stdout)
        except json.JSONDecodeError:
            payload["parsed_output"] = None
    elif renderer == "jsonl" and completed.stdout.strip() and not stdout_truncated:
        records = []
        for line in completed.stdout.splitlines():
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                records.append({"raw": line})
        payload["parsed_output"] = records

    return payload


def _split_volatility2_stdout(text: str) -> tuple[List[str], str]:
    warnings: List[str] = []
    content: List[str] = []

    for line in text.splitlines():
        if line.startswith("*** Failed to import "):
            warnings.append(line)
        else:
            content.append(line)

    return warnings, "\n".join(content).strip()


def _format_volatility2_result(
    command: List[str],
    completed: subprocess.CompletedProcess[str],
    output_format: str,
    max_output_chars: int,
) -> Dict[str, object]:
    warnings, cleaned_stdout = _split_volatility2_stdout(completed.stdout)
    stdout_preview, stdout_truncated = _trim_text(cleaned_stdout, max_output_chars)
    stderr_preview, stderr_truncated = _trim_text(completed.stderr, max_output_chars)
    payload: Dict[str, object] = {
        "command": command,
        "exit_code": completed.returncode,
        "output_format": output_format,
        "stdout": stdout_preview,
        "stderr": stderr_preview,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "plugin_warnings": warnings,
        "python_executable": str(VOLATILITY2_PYTHON) if VOLATILITY2_PYTHON is not None else None,
        "volatility_script": str(VOLATILITY2_SCRIPT) if VOLATILITY2_SCRIPT is not None else None,
    }

    if output_format == "json" and cleaned_stdout and not stdout_truncated:
        try:
            payload["parsed_output"] = json.loads(cleaned_stdout)
        except json.JSONDecodeError:
            payload["parsed_output"] = None

    return payload


def _get_volatility3_plugins(timeout_seconds: int = 90) -> List[Dict[str, str]]:
    global _VOLATILITY3_PLUGIN_CACHE

    if _VOLATILITY3_PLUGIN_CACHE is not None:
        return _VOLATILITY3_PLUGIN_CACHE
    if VOLATILITY_EXE is None:
        return []

    completed = _run_command([str(VOLATILITY_EXE), "-h"], timeout_seconds)
    plugins: List[Dict[str, str]] = []
    in_plugins_section = False
    current_name: Optional[str] = None
    current_description: List[str] = []

    for line in completed.stdout.splitlines():
        if line.strip() == "Plugins:":
            in_plugins_section = True
            continue
        if not in_plugins_section:
            continue
        if not line.strip():
            continue
        if line.lstrip().startswith("For plugin specific options"):
            continue
        if line.strip() == "plugin":
            continue

        plugin_match = re.match(r"^\s{4}([A-Za-z0-9_.-]+)(?:\s{2,}(.*))?$", line)
        if plugin_match:
            if current_name is not None:
                plugins.append(
                    {
                        "name": current_name,
                        "description": " ".join(part for part in current_description if part).strip(),
                    }
                )
            current_name = plugin_match.group(1)
            current_description = []
            if plugin_match.group(2):
                current_description.append(plugin_match.group(2).strip())
            continue

        if current_name is not None and line.startswith("                        "):
            current_description.append(line.strip())

    if current_name is not None:
        plugins.append(
            {
                "name": current_name,
                "description": " ".join(part for part in current_description if part).strip(),
            }
        )

    _VOLATILITY3_PLUGIN_CACHE = plugins
    return plugins


def _get_volatility2_plugins(timeout_seconds: int = 90) -> List[Dict[str, str]]:
    global _VOLATILITY2_PLUGIN_CACHE

    if _VOLATILITY2_PLUGIN_CACHE is not None:
        return _VOLATILITY2_PLUGIN_CACHE
    if VOLATILITY2_PYTHON is None or VOLATILITY2_SCRIPT is None:
        return []

    completed = _run_command([str(VOLATILITY2_PYTHON), str(VOLATILITY2_SCRIPT), "--info"], timeout_seconds)
    _, cleaned_stdout = _split_volatility2_stdout(completed.stdout)
    plugins: List[Dict[str, str]] = []
    in_plugins_section = False

    for line in cleaned_stdout.splitlines():
        stripped = line.strip()
        if stripped == "Plugins":
            in_plugins_section = True
            continue
        if not in_plugins_section:
            continue
        if not stripped:
            continue
        if stripped in {"Profiles", "Address Spaces", "Scanner Checks"}:
            break
        if stripped.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_]+)\s+-\s+(.*)$", stripped)
        if match:
            plugins.append({"name": match.group(1), "description": match.group(2).strip()})

    _VOLATILITY2_PLUGIN_CACHE = plugins
    return plugins


def _run_volatility3(
    plugin: str,
    image_path: str,
    extra_args: Optional[List[str]] = None,
    renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
    output_dir: Optional[str] = None,
    timeout_seconds: int = 180,
    max_output_chars: int = 50000,
) -> Dict[str, object]:
    if VOLATILITY_EXE is None:
        return err("volatility is unavailable; set MISC_MCP_VOLATILITY_EXE or install vol.exe")

    _validate_plugin_name(plugin)
    ensure_file(image_path)
    validate_count(timeout_seconds, 1, 3600)
    validate_count(max_output_chars, 100, 2_000_000)

    command = [
        str(VOLATILITY_EXE),
        "-q",
        "-r",
        renderer,
        "-f",
        str(Path(image_path).expanduser().resolve()),
    ]
    if output_dir:
        destination = Path(output_dir).expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=True)
        command.extend(["-o", str(destination)])
    command.append(plugin)
    command.extend(extra_args or [])

    try:
        completed = _run_command(command, timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        return err(f"volatility execution timed out after {timeout_seconds} seconds: {exc}")

    payload = _format_process_result(command, completed, renderer, max_output_chars)
    if completed.returncode != 0:
        return _tool_failure(
            f"volatility plugin `{plugin}` failed with exit code {completed.returncode}",
            payload,
        )
    return ok(payload)


def _run_volatility2(
    plugin: str,
    image_path: str,
    profile: Optional[str] = None,
    extra_args: Optional[List[str]] = None,
    output_format: Literal["text", "json", "html", "sqlite", "dot"] = "text",
    output_file: Optional[str] = None,
    timeout_seconds: int = 180,
    max_output_chars: int = 50000,
) -> Dict[str, object]:
    if VOLATILITY2_PYTHON is None or VOLATILITY2_SCRIPT is None:
        return err(
            "volatility2 is unavailable; set MISC_MCP_VOLATILITY2_PYTHON and "
            "MISC_MCP_VOLATILITY2_SCRIPT"
        )

    _validate_plugin_name(plugin)
    ensure_file(image_path)
    validate_count(timeout_seconds, 1, 3600)
    validate_count(max_output_chars, 100, 2_000_000)

    command = [
        str(VOLATILITY2_PYTHON),
        str(VOLATILITY2_SCRIPT),
        "-f",
        str(Path(image_path).expanduser().resolve()),
        f"--output={output_format}",
    ]
    if profile:
        command.append(f"--profile={profile}")
    if output_file:
        destination = Path(output_file).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        command.append(f"--output-file={destination}")
    command.append(plugin)
    command.extend(extra_args or [])

    try:
        completed = _run_command(command, timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        return err(f"volatility2 execution timed out after {timeout_seconds} seconds: {exc}")

    payload = _format_volatility2_result(command, completed, output_format, max_output_chars)
    if completed.returncode != 0:
        return _tool_failure(
            f"volatility2 plugin `{plugin}` failed with exit code {completed.returncode}",
            payload,
        )
    return ok(payload)


def register_forensics_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def volatility_list_plugins(
        os_filter: Optional[Literal["windows", "linux", "mac"]] = None,
        timeout_seconds: int = 90,
    ) -> Dict[str, object]:
        """List available Volatility 3 plugins."""
        try:
            validate_count(timeout_seconds, 1, 3600)
            if VOLATILITY_EXE is None:
                return err("volatility is unavailable; set MISC_MCP_VOLATILITY_EXE or install vol.exe")

            plugins = _get_volatility3_plugins(timeout_seconds)
            if os_filter:
                prefix = f"{os_filter}."
                plugins = [plugin for plugin in plugins if plugin["name"].startswith(prefix)]

            return ok(
                {
                    "volatility_exe": str(VOLATILITY_EXE),
                    "count": len(plugins),
                    "plugins": plugins,
                }
            )
        except Exception as exc:
            return err(f"volatility_list_plugins failed: {exc}")

    @mcp.tool()
    def volatility_plugin_help(
        plugin: str,
        timeout_seconds: int = 90,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Show help for a specific Volatility 3 plugin."""
        try:
            if VOLATILITY_EXE is None:
                return err("volatility is unavailable; set MISC_MCP_VOLATILITY_EXE or install vol.exe")
            _validate_plugin_name(plugin)
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_output_chars, 100, 2_000_000)

            command = [str(VOLATILITY_EXE), plugin, "--help"]
            completed = _run_command(command, timeout_seconds)
            payload = _format_process_result(command, completed, "pretty", max_output_chars)
            if completed.returncode != 0:
                return _tool_failure(
                    f"volatility help for `{plugin}` failed with exit code {completed.returncode}",
                    payload,
                )
            return ok(payload)
        except Exception as exc:
            return err(f"volatility_plugin_help failed: {exc}")

    @mcp.tool()
    def volatility_run(
        image_path: str,
        plugin: str,
        renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
        extra_args: Optional[List[str]] = None,
        output_dir: Optional[str] = None,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run any Volatility 3 plugin against a memory image."""
        try:
            return _run_volatility3(
                plugin=plugin,
                image_path=image_path,
                extra_args=extra_args,
                renderer=renderer,
                output_dir=output_dir,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility_run failed: {exc}")

    @mcp.tool()
    def volatility_windows_info(
        image_path: str,
        renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run windows.info.Info on a memory image."""
        try:
            return _run_volatility3(
                plugin="windows.info.Info",
                image_path=image_path,
                renderer=renderer,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility_windows_info failed: {exc}")

    @mcp.tool()
    def volatility_windows_pslist(
        image_path: str,
        pid: Optional[List[int]] = None,
        physical: bool = False,
        dump: bool = False,
        renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
        output_dir: Optional[str] = None,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run windows.pslist.PsList on a memory image."""
        try:
            extra_args: List[str] = []
            if physical:
                extra_args.append("--physical")
            if pid:
                extra_args.append("--pid")
                extra_args.extend(str(item) for item in pid)
            if dump:
                extra_args.append("--dump")

            return _run_volatility3(
                plugin="windows.pslist.PsList",
                image_path=image_path,
                extra_args=extra_args,
                renderer=renderer,
                output_dir=output_dir,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility_windows_pslist failed: {exc}")

    @mcp.tool()
    def volatility_windows_netscan(
        image_path: str,
        renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run windows.netscan.NetScan on a memory image."""
        try:
            return _run_volatility3(
                plugin="windows.netscan.NetScan",
                image_path=image_path,
                renderer=renderer,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility_windows_netscan failed: {exc}")

    @mcp.tool()
    def volatility_windows_filescan(
        image_path: str,
        renderer: Literal["json", "jsonl", "csv", "pretty"] = "json",
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run windows.filescan.FileScan on a memory image."""
        try:
            return _run_volatility3(
                plugin="windows.filescan.FileScan",
                image_path=image_path,
                renderer=renderer,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility_windows_filescan failed: {exc}")

    @mcp.tool()
    def volatility2_list_plugins(timeout_seconds: int = 90) -> Dict[str, object]:
        """List available Volatility 2 plugins."""
        try:
            validate_count(timeout_seconds, 1, 3600)
            if VOLATILITY2_PYTHON is None or VOLATILITY2_SCRIPT is None:
                return err(
                    "volatility2 is unavailable; set MISC_MCP_VOLATILITY2_PYTHON and "
                    "MISC_MCP_VOLATILITY2_SCRIPT"
                )

            plugins = _get_volatility2_plugins(timeout_seconds)
            return ok(
                {
                    "python_executable": str(VOLATILITY2_PYTHON),
                    "volatility_script": str(VOLATILITY2_SCRIPT),
                    "count": len(plugins),
                    "plugins": plugins,
                }
            )
        except Exception as exc:
            return err(f"volatility2_list_plugins failed: {exc}")

    @mcp.tool()
    def volatility2_plugin_help(
        plugin: str,
        timeout_seconds: int = 90,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Show help for a specific Volatility 2 plugin."""
        try:
            if VOLATILITY2_PYTHON is None or VOLATILITY2_SCRIPT is None:
                return err(
                    "volatility2 is unavailable; set MISC_MCP_VOLATILITY2_PYTHON and "
                    "MISC_MCP_VOLATILITY2_SCRIPT"
                )
            _validate_plugin_name(plugin)
            validate_count(timeout_seconds, 1, 3600)
            validate_count(max_output_chars, 100, 2_000_000)

            command = [str(VOLATILITY2_PYTHON), str(VOLATILITY2_SCRIPT), plugin, "--help"]
            completed = _run_command(command, timeout_seconds)
            payload = _format_volatility2_result(command, completed, "text", max_output_chars)
            if completed.returncode != 0:
                return _tool_failure(
                    f"volatility2 help for `{plugin}` failed with exit code {completed.returncode}",
                    payload,
                )
            return ok(payload)
        except Exception as exc:
            return err(f"volatility2_plugin_help failed: {exc}")

    @mcp.tool()
    def volatility2_run(
        image_path: str,
        plugin: str,
        profile: Optional[str] = None,
        output_format: Literal["text", "json", "html", "sqlite", "dot"] = "text",
        extra_args: Optional[List[str]] = None,
        output_file: Optional[str] = None,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run any Volatility 2 plugin against a memory image."""
        try:
            return _run_volatility2(
                plugin=plugin,
                image_path=image_path,
                profile=profile,
                extra_args=extra_args,
                output_format=output_format,
                output_file=output_file,
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility2_run failed: {exc}")

    @mcp.tool()
    def volatility2_imageinfo(
        image_path: str,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run the Volatility 2 imageinfo plugin."""
        try:
            return _run_volatility2(
                plugin="imageinfo",
                image_path=image_path,
                output_format="text",
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility2_imageinfo failed: {exc}")

    @mcp.tool()
    def volatility2_pslist(
        image_path: str,
        profile: str,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run the Volatility 2 pslist plugin."""
        try:
            return _run_volatility2(
                plugin="pslist",
                image_path=image_path,
                profile=profile,
                output_format="text",
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility2_pslist failed: {exc}")

    @mcp.tool()
    def volatility2_filescan(
        image_path: str,
        profile: str,
        timeout_seconds: int = 180,
        max_output_chars: int = 50000,
    ) -> Dict[str, object]:
        """Run the Volatility 2 filescan plugin."""
        try:
            return _run_volatility2(
                plugin="filescan",
                image_path=image_path,
                profile=profile,
                output_format="text",
                timeout_seconds=timeout_seconds,
                max_output_chars=max_output_chars,
            )
        except Exception as exc:
            return err(f"volatility2_filescan failed: {exc}")
