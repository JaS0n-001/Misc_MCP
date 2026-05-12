from __future__ import annotations

import ast
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, ensure_file, err, ok


RESTRICTION_NAME_HINTS = (
    "black",
    "ban",
    "forbid",
    "deny",
    "bad",
    "block",
    "disallow",
    "unsafe",
    "filter",
    "keyword",
    "token",
    "char",
    "word",
)
ALLOW_NAME_HINTS = (
    "allow",
    "white",
    "safe",
    "charset",
    "alphabet",
    "regex",
    "pattern",
)
SUSPICIOUS_CALL_NAMES = {
    "eval",
    "exec",
    "compile",
    "input",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "dir",
    "open",
    "type",
    "super",
    "help",
    "breakpoint",
    "os.system",
    "os.popen",
    "subprocess.Popen",
    "subprocess.run",
}
SUSPICIOUS_ATTRIBUTE_NAMES = {
    "__class__",
    "__bases__",
    "__base__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__dict__",
    "__builtins__",
    "__getattribute__",
    "__getitem__",
    "__import__",
}


def get_dependency_flags() -> Dict[str, bool]:
    return {}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "pyjail_static_analyze": True,
        "pyjail_extract_constraints": True,
        "pyjail_payload_check": True,
    }


def _load_source(source: str, file_path: str) -> tuple[str, str]:
    if file_path.strip():
        path = ensure_file(file_path)
        return path.read_text(encoding="utf-8", errors="replace"), str(path)
    if source.strip():
        return source, "<inline>"
    raise ValueError("provide either `source` or `file_path`")


def _dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        output: list[str] = []
        for item in node.elts:
            output.extend(_target_names(item))
        return output
    if isinstance(node, ast.Attribute):
        dotted = _dotted_name(node)
        return [dotted] if dotted else []
    return []


def _literal_strings(node: ast.AST) -> list[str]:
    try:
        value = ast.literal_eval(node)
    except Exception:
        return []

    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str)]
    if isinstance(value, dict):
        output: list[str] = []
        for key, item in value.items():
            if isinstance(key, str):
                output.append(key)
            if isinstance(item, str):
                output.append(item)
        return output
    return []


def _summarize_items(variable_name: str, items: Sequence[str]) -> tuple[list[str], list[str]]:
    banned_tokens: list[str] = []
    banned_chars: list[str] = []
    lowered = variable_name.lower()

    for item in items:
        if not item:
            continue
        if len(item) == 1:
            banned_chars.append(item)
            continue
        if "char" in lowered and all(not char.isalnum() for char in item):
            banned_chars.extend(list(dict.fromkeys(item)))
            continue
        banned_tokens.append(item)

    return sorted(set(banned_tokens)), sorted(set(banned_chars))


def _extract_len_checks(source: str) -> list[Dict[str, Any]]:
    checks: list[Dict[str, Any]] = []
    pattern = re.compile(r"len\(([^)]+)\)\s*(<=|<|==|!=|>=|>)\s*(\d+)")
    for match in pattern.finditer(source):
        checks.append(
            {
                "expression": match.group(0),
                "subject": match.group(1).strip(),
                "operator": match.group(2),
                "value": int(match.group(3)),
            }
        )
    reverse_pattern = re.compile(r"(\d+)\s*(<=|<|==|!=|>=|>)\s*len\(([^)]+)\)")
    reverse_map = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}
    for match in reverse_pattern.finditer(source):
        checks.append(
            {
                "expression": match.group(0),
                "subject": match.group(3).strip(),
                "operator": reverse_map[match.group(2)],
                "value": int(match.group(1)),
            }
        )
    return checks


def _extract_constraints(source: str) -> Dict[str, Any]:
    parse_error: Optional[str] = None
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        tree = None
        parse_error = str(exc)

    imports: list[str] = []
    function_defs: list[str] = []
    class_defs: list[str] = []
    calls = Counter()
    attrs = Counter()
    node_counts = Counter()
    input_variables: set[str] = set()
    blacklist_variables: list[Dict[str, Any]] = []
    allow_variables: list[Dict[str, Any]] = []
    regex_constraints: list[Dict[str, Any]] = []
    builtin_mutations: list[str] = []
    dangerous_calls: set[str] = set()
    dangerous_attrs: set[str] = set()
    string_literals: list[str] = []

    if tree is not None:
        for node in ast.walk(tree):
            node_counts[type(node).__name__] += 1

            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                imports.extend(f"{module}.{alias.name}" if module else alias.name for alias in node.names)
            elif isinstance(node, ast.FunctionDef):
                function_defs.append(node.name)
            elif isinstance(node, ast.ClassDef):
                class_defs.append(node.name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if len(string_literals) < 40:
                    string_literals.append(node.value)

            if isinstance(node, ast.Call):
                name = _dotted_name(node.func)
                if name:
                    calls[name] += 1
                    if name in SUSPICIOUS_CALL_NAMES:
                        dangerous_calls.add(name)
                    if name in {"re.match", "re.fullmatch", "re.search"} and node.args:
                        pattern_texts = _literal_strings(node.args[0])
                        if pattern_texts:
                            regex_constraints.append(
                                {
                                    "call": name,
                                    "pattern": pattern_texts[0],
                                }
                            )

            if isinstance(node, ast.Attribute):
                attrs[node.attr] += 1
                if node.attr in SUSPICIOUS_ATTRIBUTE_NAMES:
                    dangerous_attrs.add(node.attr)

            if isinstance(node, ast.Assign):
                targets: list[str] = []
                for target in node.targets:
                    targets.extend(_target_names(target))

                value_name = _dotted_name(node.value) if isinstance(node.value, ast.Call) else None
                if value_name == "input":
                    input_variables.update(targets)

                items = _literal_strings(node.value)
                if items:
                    for target_name in targets:
                        lowered = target_name.lower()
                        token_items, char_items = _summarize_items(target_name, items)
                        if any(hint in lowered for hint in RESTRICTION_NAME_HINTS):
                            blacklist_variables.append(
                                {
                                    "name": target_name,
                                    "items": items[:50],
                                    "banned_tokens": token_items[:50],
                                    "banned_chars": char_items[:50],
                                }
                            )
                        elif any(hint in lowered for hint in ALLOW_NAME_HINTS):
                            allow_variables.append(
                                {
                                    "name": target_name,
                                    "items": items[:50],
                                }
                            )

                for target_name in targets:
                    lowered = target_name.lower()
                    if "__builtins__" in lowered or target_name in {"eval", "exec", "open", "__import__"}:
                        builtin_mutations.append(f"assign {target_name}")

            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    dotted = _dotted_name(target)
                    if dotted and ("__builtins__" in dotted or dotted in {"eval", "exec", "open", "__import__"}):
                        builtin_mutations.append(f"delete {dotted}")

    length_checks = _extract_len_checks(source)

    banned_tokens: set[str] = set()
    banned_chars: set[str] = set()
    for entry in blacklist_variables:
        banned_tokens.update(entry.get("banned_tokens", []))
        banned_chars.update(entry.get("banned_chars", []))

    jail_models: list[str] = []
    if length_checks:
        jail_models.append("length-limit")
    if blacklist_variables:
        jail_models.append("blacklist-filter")
    if allow_variables or regex_constraints:
        jail_models.append("allowlist-or-regex-gate")
    if builtin_mutations:
        jail_models.append("builtin-stripping")
    if dangerous_calls or dangerous_attrs:
        jail_models.append("introspection-sensitive")

    return {
        "parse_ok": tree is not None,
        "parse_error": parse_error,
        "imports": sorted(set(imports)),
        "function_defs": sorted(set(function_defs)),
        "class_defs": sorted(set(class_defs)),
        "call_counts": dict(calls.most_common(40)),
        "attribute_counts": dict(attrs.most_common(40)),
        "node_counts": dict(node_counts.most_common(25)),
        "input_variables": sorted(input_variables),
        "length_checks": length_checks,
        "blacklist_variables": blacklist_variables,
        "allow_variables": allow_variables,
        "regex_constraints": regex_constraints,
        "banned_tokens": sorted(banned_tokens),
        "banned_chars": sorted(banned_chars),
        "builtin_mutations": sorted(set(builtin_mutations)),
        "dangerous_calls": sorted(dangerous_calls),
        "dangerous_attributes": sorted(dangerous_attrs),
        "string_literals_preview": string_literals[:40],
        "jail_models": jail_models,
    }


def _check_length(operator: str, value: int, payload_length: int) -> bool:
    if operator == "<":
        return payload_length < value
    if operator == "<=":
        return payload_length <= value
    if operator == ">":
        return payload_length > value
    if operator == ">=":
        return payload_length >= value
    if operator == "==":
        return payload_length == value
    if operator == "!=":
        return payload_length != value
    return True


def register_pyjail_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def pyjail_static_analyze(source: str = "", file_path: str = "") -> Dict[str, Any]:
        """Analyze a Python jail source file and summarize restrictions without executing it."""
        try:
            source_text, origin = _load_source(source, file_path)
            constraints = _extract_constraints(source_text)
            return ok(
                {
                    "origin": origin,
                    "source_length": len(source_text),
                    "line_count": len(source_text.splitlines()),
                    "analysis": constraints,
                    "next_steps": [
                        "Use pyjail_extract_constraints for a cleaner restriction summary.",
                        "Use pyjail_payload_check to see whether a candidate payload appears blocked by static checks.",
                        "Do not assume static checks are complete; dynamic wrappers may still exist outside this source.",
                    ],
                }
            )
        except Exception as exc:
            return err(f"pyjail_static_analyze failed: {exc}")

    @mcp.tool()
    def pyjail_extract_constraints(source: str = "", file_path: str = "") -> Dict[str, Any]:
        """Extract likely pyjail length limits, blacklist items, regex gates, and builtin mutations."""
        try:
            source_text, origin = _load_source(source, file_path)
            data = _extract_constraints(source_text)
            return ok(
                {
                    "origin": origin,
                    "parse_ok": data["parse_ok"],
                    "parse_error": data["parse_error"],
                    "jail_models": data["jail_models"],
                    "input_variables": data["input_variables"],
                    "length_checks": data["length_checks"],
                    "banned_tokens": data["banned_tokens"],
                    "banned_chars": data["banned_chars"],
                    "regex_constraints": data["regex_constraints"],
                    "allow_variables": data["allow_variables"],
                    "builtin_mutations": data["builtin_mutations"],
                    "dangerous_calls": data["dangerous_calls"],
                    "dangerous_attributes": data["dangerous_attributes"],
                }
            )
        except Exception as exc:
            return err(f"pyjail_extract_constraints failed: {exc}")

    @mcp.tool()
    def pyjail_payload_check(payload: str, source: str = "", file_path: str = "") -> Dict[str, Any]:
        """Check whether a candidate payload appears compatible with extracted static pyjail constraints."""
        try:
            source_text, origin = _load_source(source, file_path)
            data = _extract_constraints(source_text)

            payload_length = len(payload)
            length_findings: list[Dict[str, Any]] = []
            for check in data["length_checks"]:
                matches = _check_length(str(check["operator"]), int(check["value"]), payload_length)
                length_findings.append(
                    {
                        "expression": check["expression"],
                        "payload_length": payload_length,
                        "condition_matches_payload": matches,
                    }
                )

            matched_tokens = sorted(token for token in data["banned_tokens"] if token and token in payload)
            matched_chars = sorted(char for char in data["banned_chars"] if char and char in payload)

            regex_findings: list[Dict[str, Any]] = []
            for item in data["regex_constraints"]:
                pattern = str(item.get("pattern", ""))
                if not pattern:
                    continue
                try:
                    matched = re.search(pattern, payload) is not None
                    regex_findings.append(
                        {
                            "pattern": pattern,
                            "matched": matched,
                        }
                    )
                except re.error as exc:
                    regex_findings.append(
                        {
                            "pattern": pattern,
                            "matched": None,
                            "error": str(exc),
                        }
                    )

            warnings: list[str] = []
            if matched_tokens:
                warnings.append("Payload contains tokens that appear in discovered blacklist variables.")
            if matched_chars:
                warnings.append("Payload contains characters that appear in discovered banned character sets.")
            if any(entry["condition_matches_payload"] for entry in length_findings if ">" in entry["expression"] or "<" in entry["expression"]):
                warnings.append("Payload length intersects at least one discovered length check. Review the expressions manually.")
            if not data["parse_ok"]:
                warnings.append("Source did not parse cleanly; checks are based on partial regex heuristics.")

            return ok(
                {
                    "origin": origin,
                    "payload_length": payload_length,
                    "matched_banned_tokens": matched_tokens,
                    "matched_banned_chars": matched_chars,
                    "length_findings": length_findings,
                    "regex_findings": regex_findings,
                    "static_warnings": warnings,
                    "safe_note": "This tool does not execute payloads and does not generate bypasses. It only checks static compatibility hints.",
                }
            )
        except Exception as exc:
            return err(f"pyjail_payload_check failed: {exc}")
