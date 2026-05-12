from __future__ import annotations

import re
from typing import Any, Dict, List

from mcp.server.fastmcp import FastMCP

from tools.common import ToolRegistrationContext, err, missing_dependency, ok, validate_count

try:
    from PIL import Image

    HAS_PIL = True
except Exception:
    Image = None  # type: ignore[assignment]
    HAS_PIL = False


OOK_MAP = {
    ("Ook.", "Ook?"): ">",
    ("Ook?", "Ook."): "<",
    ("Ook.", "Ook."): "+",
    ("Ook!", "Ook!"): "-",
    ("Ook!", "Ook."): ".",
    ("Ook.", "Ook!"): ",",
    ("Ook!", "Ook?"): "[",
    ("Ook?", "Ook!"): "]",
}
PIET_COLORS = {
    (255, 192, 192),
    (255, 0, 0),
    (192, 0, 0),
    (255, 255, 192),
    (255, 255, 0),
    (192, 192, 0),
    (192, 255, 192),
    (0, 255, 0),
    (0, 192, 0),
    (192, 255, 255),
    (0, 255, 255),
    (0, 192, 192),
    (192, 192, 255),
    (0, 0, 255),
    (0, 0, 192),
    (255, 192, 255),
    (255, 0, 255),
    (192, 0, 192),
    (255, 255, 255),
    (0, 0, 0),
}


def get_dependency_flags() -> Dict[str, bool]:
    return {"pillow": HAS_PIL}


def get_feature_flags() -> Dict[str, bool]:
    return {
        "brainfuck_run": True,
        "ook_to_brainfuck": True,
        "jsfuck_detect": True,
        "whitespace_run": True,
        "piet_detect": HAS_PIL,
    }


def _brainfuck_interpret(code: str, input_data: str, cell_count: int, max_steps: int) -> Dict[str, Any]:
    program = "".join(char for char in code if char in "><+-.,[]")
    brackets: dict[int, int] = {}
    stack: list[int] = []
    for index, char in enumerate(program):
        if char == "[":
            stack.append(index)
        elif char == "]":
            if not stack:
                raise ValueError("unmatched closing bracket in Brainfuck program")
            start = stack.pop()
            brackets[start] = index
            brackets[index] = start
    if stack:
        raise ValueError("unmatched opening bracket in Brainfuck program")

    tape = [0] * cell_count
    pointer = 0
    output: list[str] = []
    input_index = 0
    ip = 0
    steps = 0
    while ip < len(program):
        steps += 1
        if steps > max_steps:
            raise RuntimeError("maximum step count exceeded")
        command = program[ip]
        if command == ">":
            pointer = (pointer + 1) % cell_count
        elif command == "<":
            pointer = (pointer - 1) % cell_count
        elif command == "+":
            tape[pointer] = (tape[pointer] + 1) % 256
        elif command == "-":
            tape[pointer] = (tape[pointer] - 1) % 256
        elif command == ".":
            output.append(chr(tape[pointer]))
        elif command == ",":
            tape[pointer] = ord(input_data[input_index]) if input_index < len(input_data) else 0
            input_index += 1
        elif command == "[" and tape[pointer] == 0:
            ip = brackets[ip]
        elif command == "]" and tape[pointer] != 0:
            ip = brackets[ip]
        ip += 1
    return {"output": "".join(output), "steps": steps, "final_pointer": pointer, "memory_preview": tape[:32]}


def _read_ws_number(program: str, index: int) -> tuple[int, int]:
    if index >= len(program):
        raise ValueError("unexpected end of program while reading number")
    sign_char = program[index]
    if sign_char not in {" ", "\t"}:
        raise ValueError("invalid number sign in Whitespace program")
    bits: list[str] = []
    index += 1
    while index < len(program) and program[index] != "\n":
        if program[index] == " ":
            bits.append("0")
        elif program[index] == "\t":
            bits.append("1")
        index += 1
    if index >= len(program):
        raise ValueError("unterminated number in Whitespace program")
    magnitude = int("".join(bits or ["0"]), 2)
    return ((-magnitude) if sign_char == "\t" else magnitude), index + 1


def _read_ws_label(program: str, index: int) -> tuple[str, int]:
    bits: list[str] = []
    while index < len(program) and program[index] != "\n":
        if program[index] == " ":
            bits.append("0")
        elif program[index] == "\t":
            bits.append("1")
        index += 1
    if index >= len(program):
        raise ValueError("unterminated label in Whitespace program")
    return "".join(bits), index + 1


def _parse_whitespace(program: str) -> tuple[list[tuple[str, Any]], dict[str, int]]:
    filtered = "".join(char for char in program if char in " \t\n")
    index = 0
    instructions: list[tuple[str, Any]] = []
    labels: dict[str, int] = {}
    while index < len(filtered):
        char = filtered[index]
        if char == " ":
            index += 1
            next_char = filtered[index]
            if next_char == " ":
                value, index = _read_ws_number(filtered, index + 1)
                instructions.append(("push", value))
            elif next_char == "\n":
                index += 1
                third = filtered[index]
                index += 1
                if third == " ":
                    instructions.append(("dup", None))
                elif third == "\t":
                    instructions.append(("swap", None))
                else:
                    instructions.append(("discard", None))
            else:
                index += 1
                third = filtered[index]
                if third == " ":
                    value, index = _read_ws_number(filtered, index + 1)
                    instructions.append(("copy", value))
                elif third == "\n":
                    value, index = _read_ws_number(filtered, index + 1)
                    instructions.append(("slide", value))
                else:
                    raise ValueError("unsupported Whitespace stack instruction")
        elif char == "\t":
            index += 1
            next_char = filtered[index]
            if next_char == " ":
                index += 1
                third = filtered[index]
                index += 1
                fourth = filtered[index]
                index += 1
                arithmetic = {
                    (" ", " "): "add",
                    (" ", "\t"): "sub",
                    (" ", "\n"): "mul",
                    ("\t", " "): "div",
                    ("\t", "\t"): "mod",
                }.get((third, fourth))
                if arithmetic is None:
                    raise ValueError("unsupported Whitespace arithmetic instruction")
                instructions.append((arithmetic, None))
            elif next_char == "\t":
                index += 1
                third = filtered[index]
                index += 1
                heap_op = {(" ",): "store", ("\t",): "retrieve"}.get((third,))
                if heap_op is None:
                    raise ValueError("unsupported Whitespace heap instruction")
                instructions.append((heap_op, None))
            else:
                index += 1
                third = filtered[index]
                index += 1
                fourth = filtered[index]
                index += 1
                io_op = {
                    (" ", " "): "out_char",
                    (" ", "\t"): "out_num",
                    ("\t", " "): "read_char",
                    ("\t", "\t"): "read_num",
                }.get((third, fourth))
                if io_op is None:
                    raise ValueError("unsupported Whitespace I/O instruction")
                instructions.append((io_op, None))
        else:
            index += 1
            next_char = filtered[index]
            index += 1
            third = filtered[index]
            index += 1
            if next_char == " ":
                if third == " ":
                    label, index = _read_ws_label(filtered, index)
                    labels[label] = len(instructions)
                    instructions.append(("label", label))
                elif third == "\t":
                    label, index = _read_ws_label(filtered, index)
                    instructions.append(("call", label))
                else:
                    label, index = _read_ws_label(filtered, index)
                    instructions.append(("jump", label))
            elif next_char == "\t":
                if third == " ":
                    label, index = _read_ws_label(filtered, index)
                    instructions.append(("jump_zero", label))
                elif third == "\t":
                    label, index = _read_ws_label(filtered, index)
                    instructions.append(("jump_negative", label))
                else:
                    instructions.append(("return", None))
            else:
                if third != "\n":
                    raise ValueError("unsupported Whitespace flow-control instruction")
                instructions.append(("end", None))
    return instructions, labels


def _whitespace_run(program: str, input_data: str, max_steps: int) -> Dict[str, Any]:
    instructions, labels = _parse_whitespace(program)
    stack: list[int] = []
    heap: dict[int, int] = {}
    call_stack: list[int] = []
    output: list[str] = []
    input_index = 0
    ip = 0
    steps = 0
    while ip < len(instructions):
        steps += 1
        if steps > max_steps:
            raise RuntimeError("maximum step count exceeded")
        opcode, operand = instructions[ip]
        if opcode == "label":
            ip += 1
            continue
        if opcode == "push":
            stack.append(int(operand))
        elif opcode == "dup":
            stack.append(stack[-1])
        elif opcode == "copy":
            depth = int(operand)
            stack.append(stack[-depth - 1])
        elif opcode == "swap":
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif opcode == "discard":
            stack.pop()
        elif opcode == "slide":
            count = int(operand)
            top = stack.pop()
            for _ in range(count):
                stack.pop()
            stack.append(top)
        elif opcode in {"add", "sub", "mul", "div", "mod"}:
            b = stack.pop()
            a = stack.pop()
            if opcode == "add":
                stack.append(a + b)
            elif opcode == "sub":
                stack.append(a - b)
            elif opcode == "mul":
                stack.append(a * b)
            elif opcode == "div":
                stack.append(int(a / b))
            else:
                stack.append(a % b)
        elif opcode == "store":
            value = stack.pop()
            address = stack.pop()
            heap[address] = value
        elif opcode == "retrieve":
            address = stack.pop()
            stack.append(heap.get(address, 0))
        elif opcode == "call":
            call_stack.append(ip + 1)
            ip = labels[str(operand)]
            continue
        elif opcode == "jump":
            ip = labels[str(operand)]
            continue
        elif opcode == "jump_zero":
            if stack.pop() == 0:
                ip = labels[str(operand)]
                continue
        elif opcode == "jump_negative":
            if stack.pop() < 0:
                ip = labels[str(operand)]
                continue
        elif opcode == "return":
            if not call_stack:
                raise RuntimeError("return encountered with empty call stack")
            ip = call_stack.pop()
            continue
        elif opcode == "end":
            break
        elif opcode == "out_char":
            output.append(chr(stack.pop() & 0xFF))
        elif opcode == "out_num":
            output.append(str(stack.pop()))
        elif opcode == "read_char":
            address = stack.pop()
            heap[address] = ord(input_data[input_index]) if input_index < len(input_data) else -1
            input_index += 1
        elif opcode == "read_num":
            address = stack.pop()
            remaining = input_data[input_index:].lstrip()
            match = re.match(r"[-+]?\d+", remaining)
            if not match:
                heap[address] = 0
            else:
                heap[address] = int(match.group(0))
                input_index += remaining.find(match.group(0)) + len(match.group(0))
        ip += 1
    return {"instruction_count": len(instructions), "steps": steps, "output": "".join(output), "stack": stack[-16:], "heap_preview": list(heap.items())[:16]}


def register_esoteric_tools(mcp: FastMCP, context: ToolRegistrationContext) -> None:
    _ = context

    @mcp.tool()
    def brainfuck_run(
        code: str,
        input_data: str = "",
        cell_count: int = 30000,
        max_steps: int = 1_000_000,
    ) -> Dict[str, object]:
        """Interpret a Brainfuck program with optional input."""
        try:
            validate_count(cell_count, 8, 10_000_000)
            validate_count(max_steps, 1, 50_000_000)
            return ok(_brainfuck_interpret(code, input_data, cell_count, max_steps))
        except Exception as exc:
            return err(f"brainfuck_run failed: {exc}")

    @mcp.tool()
    def ook_to_brainfuck(text: str) -> Dict[str, object]:
        """Convert Ook! source into Brainfuck instructions."""
        try:
            tokens = re.findall(r"Ook[.!?]", text)
            if len(tokens) % 2 != 0:
                return err("Ook source must contain an even number of tokens")
            output: list[str] = []
            for index in range(0, len(tokens), 2):
                pair = (tokens[index], tokens[index + 1])
                if pair not in OOK_MAP:
                    return err(f"unsupported Ook token pair: {pair}")
                output.append(OOK_MAP[pair])
            return ok({"instruction_count": len(output), "brainfuck": "".join(output)})
        except Exception as exc:
            return err(f"ook_to_brainfuck failed: {exc}")

    @mcp.tool()
    def jsfuck_detect(text: str) -> Dict[str, object]:
        """Detect whether a string looks like JSFuck or a similar bracket-only encoding."""
        try:
            cleaned = "".join(char for char in text if not char.isspace())
            allowed = set("[]()!+")
            ratio = (sum(char in allowed for char in cleaned) / len(cleaned)) if cleaned else 0.0
            looks_like = ratio > 0.95 and len(cleaned) >= 8
            return ok({"length": len(cleaned), "allowed_ratio": round(ratio, 4), "looks_like_jsfuck": looks_like})
        except Exception as exc:
            return err(f"jsfuck_detect failed: {exc}")

    @mcp.tool()
    def whitespace_run(
        code: str,
        input_data: str = "",
        max_steps: int = 1_000_000,
    ) -> Dict[str, object]:
        """Interpret a Whitespace program supporting stack, heap, flow control, and I/O."""
        try:
            validate_count(max_steps, 1, 50_000_000)
            return ok(_whitespace_run(code, input_data, max_steps))
        except Exception as exc:
            return err(f"whitespace_run failed: {exc}")

    @mcp.tool()
    def piet_detect(file_path: str) -> Dict[str, object]:
        """Heuristically detect whether an image resembles a Piet program."""
        try:
            if not HAS_PIL:
                return missing_dependency("piet_detect", "Pillow", "Install `Pillow` to inspect candidate Piet images.")
            path = ensure_file(file_path)
            with Image.open(path) as image:
                converted = image.convert("RGB")
                colors = converted.getcolors(maxcolors=1_000_000) or []
            unique_colors = {color for _, color in colors}
            palette_matches = sum(1 for color in unique_colors if color in PIET_COLORS)
            looks_like_piet = 2 <= len(unique_colors) <= 32 and palette_matches >= max(2, len(unique_colors) // 3)
            return ok(
                {
                    "file_path": str(path),
                    "unique_color_count": len(unique_colors),
                    "palette_match_count": palette_matches,
                    "looks_like_piet": looks_like_piet,
                }
            )
        except Exception as exc:
            return err(f"piet_detect failed: {exc}")
