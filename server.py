from __future__ import annotations

import argparse
from contextlib import asynccontextmanager
import json
import logging
import os
import sys
from dataclasses import asdict, dataclass
from io import TextIOWrapper
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional, Sequence

import anyio
from mcp.server.fastmcp import FastMCP
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
import mcp.types as mcp_types
from mcp.shared.message import SessionMessage

# 每个工具模块都暴露 3 类入口：
# 1. register_*_tools: 把工具真正挂到 FastMCP
# 2. get_dependency_flags: 报告这个模块依赖是否可用
# 3. get_feature_flags: 报告这个模块有哪些功能已经启用
from tools.basic_tools import (
    get_dependency_flags as get_basic_dependency_flags,
    get_feature_flags as get_basic_feature_flags,
    register_basic_tools,
)
from tools.archive_tools import (
    get_dependency_flags as get_archive_dependency_flags,
    get_feature_flags as get_archive_feature_flags,
    register_archive_tools,
)
from tools.analysis_extras_tools import (
    get_dependency_flags as get_analysis_extras_dependency_flags,
    get_feature_flags as get_analysis_extras_feature_flags,
    register_analysis_extras_tools,
)
from tools.audio_tools import (
    get_dependency_flags as get_audio_dependency_flags,
    get_feature_flags as get_audio_feature_flags,
    register_audio_tools,
)
from tools.binary_tools import (
    get_dependency_flags as get_binary_dependency_flags,
    get_feature_flags as get_binary_feature_flags,
    register_binary_tools,
)
from tools.blockchain_tools import (
    get_dependency_flags as get_blockchain_dependency_flags,
    get_feature_flags as get_blockchain_feature_flags,
    register_blockchain_tools,
)
from tools.classical_tools import (
    get_dependency_flags as get_classical_dependency_flags,
    get_feature_flags as get_classical_feature_flags,
    register_classical_tools,
)
from tools.compat_tools import (
    get_dependency_flags as get_compat_dependency_flags,
    get_feature_flags as get_compat_feature_flags,
    register_compat_tools,
)
from tools.crypto_tools import (
    get_dependency_flags as get_crypto_dependency_flags,
    get_feature_flags as get_crypto_feature_flags,
    register_crypto_tools,
)
from tools.common import ToolRegistrationContext, build_runtime_status_payload, read_env_int
from tools.encoding_tools import (
    get_dependency_flags as get_encoding_dependency_flags,
    get_feature_flags as get_encoding_feature_flags,
    register_encoding_tools,
)
from tools.esoteric_tools import (
    get_dependency_flags as get_esoteric_dependency_flags,
    get_feature_flags as get_esoteric_feature_flags,
    register_esoteric_tools,
)
from tools.data_tools import (
    get_dependency_flags as get_data_dependency_flags,
    get_feature_flags as get_data_feature_flags,
    register_data_tools,
)
from tools.file_tools import (
    get_dependency_flags as get_file_dependency_flags,
    get_feature_flags as get_file_feature_flags,
    register_file_tools,
)
from tools.forensics_tools import (
    get_dependency_flags as get_forensics_dependency_flags,
    get_feature_flags as get_forensics_feature_flags,
    register_forensics_tools,
)
from tools.image_tools import (
    get_dependency_flags as get_image_dependency_flags,
    get_feature_flags as get_image_feature_flags,
    register_image_tools,
)
from tools.image_crypto_tools import (
    get_dependency_flags as get_image_crypto_dependency_flags,
    get_feature_flags as get_image_crypto_feature_flags,
    register_image_crypto_tools,
)
from tools.neural_tools import (
    get_dependency_flags as get_neural_dependency_flags,
    get_feature_flags as get_neural_feature_flags,
    register_neural_tools,
)
from tools.network_aux_tools import (
    get_dependency_flags as get_network_aux_dependency_flags,
    get_feature_flags as get_network_aux_feature_flags,
    register_network_aux_tools,
)
from tools.office_tools import (
    get_dependency_flags as get_office_dependency_flags,
    get_feature_flags as get_office_feature_flags,
    register_office_tools,
)
from tools.pcap_extra_tools import (
    get_dependency_flags as get_pcap_extra_dependency_flags,
    get_feature_flags as get_pcap_extra_feature_flags,
    register_pcap_extra_tools,
)
from tools.pyjail_tools import (
    get_dependency_flags as get_pyjail_dependency_flags,
    get_feature_flags as get_pyjail_feature_flags,
    register_pyjail_tools,
)
from tools.random_tools import (
    get_dependency_flags as get_random_dependency_flags,
    get_feature_flags as get_random_feature_flags,
    register_random_tools,
)
from tools.repair_tools import (
    get_dependency_flags as get_repair_dependency_flags,
    get_feature_flags as get_repair_feature_flags,
    register_repair_tools,
)
from tools.rsa_tools import (
    get_dependency_flags as get_rsa_dependency_flags,
    get_feature_flags as get_rsa_feature_flags,
    register_rsa_tools,
)
from tools.special_tools import (
    get_dependency_flags as get_special_dependency_flags,
    get_feature_flags as get_special_feature_flags,
    register_special_tools,
)
from tools.stego_tools import (
    get_dependency_flags as get_stego_dependency_flags,
    get_feature_flags as get_stego_feature_flags,
    register_stego_tools,
)
from tools.sqlite_tools import (
    get_dependency_flags as get_sqlite_dependency_flags,
    get_feature_flags as get_sqlite_feature_flags,
    register_sqlite_tools,
)
from tools.traffic_tools import (
    get_dependency_flags as get_traffic_dependency_flags,
    get_feature_flags as get_traffic_feature_flags,
    register_traffic_tools,
)
from tools.time_tools import (
    get_dependency_flags as get_time_dependency_flags,
    get_feature_flags as get_time_feature_flags,
    register_time_tools,
)
from tools.usb_tools import (
    get_dependency_flags as get_usb_dependency_flags,
    get_feature_flags as get_usb_feature_flags,
    register_usb_tools,
)
from tools.media_tools import (
    get_dependency_flags as get_media_dependency_flags,
    get_feature_flags as get_media_feature_flags,
    register_media_tools,
)

# 这一组常量定义了服务的默认元信息。
# 如果以后要改名字、默认描述、日志名，通常都在这里改。
SERVER_NAME = "miscmcp"
SERVER_VERSION = "1.19.2"
SERVER_DESCRIPTION = (
    "Production-ready MCP toolbox for text, archives, audio, time, data "
    "conversion, files, images, stego, Office documents, crypto, blockchain, RSA, classical ciphers, "
    "USB/traffic analysis, SQLite, binary triage, repair workflows, compatibility wrappers, media, esoteric languages, pyjail analysis, neural workflows, and local developer forensics."
)
LOGGER_NAME = "miscmcp"

VALID_TRANSPORTS = {"stdio", "sse", "streamable-http"}
VALID_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"}
TRUTHY_VALUES = {"1", "true", "yes", "on"}
STDIO_QUIET_LOGGERS = (
    "mcp",
    "mcp.server.lowlevel.server",
    "mcp.server.streamable_http_manager",
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
)

RuntimeStatusProvider = Callable[[], Dict[str, Any]]
RegisterFn = Callable[[FastMCP, ToolRegistrationContext], None]
FlagsFn = Callable[[], Dict[str, bool]]


@dataclass(frozen=True)
class ServerConfig:
    """服务启动配置。

    这层把环境变量、CLI 参数、默认值统一收口，避免启动逻辑散落在各处。
    """

    name: str = SERVER_NAME
    version: str = SERVER_VERSION
    description: str = SERVER_DESCRIPTION
    host: str = "127.0.0.1"
    port: int = 8000
    transport: Literal["stdio", "sse", "streamable-http"] = "stdio"
    log_level: str = "INFO"
    website_url: Optional[str] = None

    @classmethod
    def from_env(cls) -> "ServerConfig":
        # 先从环境变量读取一份“基础配置”，CLI 再在此基础上覆盖。
        transport = (os.getenv("MISC_MCP_TRANSPORT", "stdio") or "stdio").strip().lower()
        log_level = (os.getenv("MISC_MCP_LOG_LEVEL", "INFO") or "INFO").strip().upper()

        if transport not in VALID_TRANSPORTS:
            transport = "stdio"
        if log_level not in VALID_LOG_LEVELS:
            log_level = "INFO"

        return cls(
            host=os.getenv("MISC_MCP_HOST", "127.0.0.1"),
            port=read_env_int("MISC_MCP_PORT", 8000),
            transport=transport,  # type: ignore[arg-type]
            log_level=log_level,
            website_url=os.getenv("MISC_MCP_WEBSITE_URL") or None,
        )

    def normalized(self) -> "ServerConfig":
        # 统一做一次校验和规范化，避免后面启动时才发现参数非法。
        transport = self.transport.strip().lower()
        log_level = self.log_level.strip().upper()

        if transport not in VALID_TRANSPORTS:
            raise ValueError(
                f"invalid transport `{self.transport}`; expected one of: {sorted(VALID_TRANSPORTS)}"
            )
        if log_level not in VALID_LOG_LEVELS:
            raise ValueError(
                f"invalid log level `{self.log_level}`; expected one of: {sorted(VALID_LOG_LEVELS)}"
            )
        if not (1 <= int(self.port) <= 65535):
            raise ValueError("port must be between 1 and 65535")

        return ServerConfig(
            name=self.name,
            version=self.version,
            description=self.description,
            host=self.host,
            port=int(self.port),
            transport=transport,  # type: ignore[arg-type]
            log_level=log_level,
            website_url=self.website_url,
        )


@dataclass(frozen=True)
class ToolModuleSpec:
    """单个工具模块的注册描述。

    以后新增模块时，只要补 import，再在 DEFAULT_MODULE_SPECS 里加一条。
    """

    key: str
    display_name: str
    summary: str
    register: RegisterFn
    dependency_flags: FlagsFn
    feature_flags: FlagsFn


# 这里是“模块注册表”。
# server.py 本身不直接实现工具，而是统一声明有哪些模块要挂到 MCP 上。
DEFAULT_MODULE_SPECS: tuple[ToolModuleSpec, ...] = (
    ToolModuleSpec(
        key="basic",
        display_name="Basic Tools",
        summary="Runtime status, text utilities, encoding, JSON formatting, regex, and extraction helpers.",
        register=register_basic_tools,
        dependency_flags=get_basic_dependency_flags,
        feature_flags=get_basic_feature_flags,
    ),
    ToolModuleSpec(
        key="archive",
        display_name="Archive Tools",
        summary="Archive inspection, listing, extraction, ZIP repair, and bkcrack-based ZipCrypto workflows.",
        register=register_archive_tools,
        dependency_flags=get_archive_dependency_flags,
        feature_flags=get_archive_feature_flags,
    ),
    ToolModuleSpec(
        key="audio",
        display_name="Audio Tools",
        summary="Audio metadata, Base64 encoding, and WAV LSB steganography helpers.",
        register=register_audio_tools,
        dependency_flags=get_audio_dependency_flags,
        feature_flags=get_audio_feature_flags,
    ),
    ToolModuleSpec(
        key="analysis_extras",
        display_name="Analysis Extras",
        summary="PDF stream extraction, pyc inspection, timestamp conversion, and log-analysis helpers.",
        register=register_analysis_extras_tools,
        dependency_flags=get_analysis_extras_dependency_flags,
        feature_flags=get_analysis_extras_feature_flags,
    ),
    ToolModuleSpec(
        key="binary",
        display_name="Binary Tools",
        summary="PE and ELF triage, hash-type guessing, and optional YARA scanning.",
        register=register_binary_tools,
        dependency_flags=get_binary_dependency_flags,
        feature_flags=get_binary_feature_flags,
    ),
    ToolModuleSpec(
        key="encoding",
        display_name="Encoding Tools",
        summary="ROT/XOR bruteforce, BaseN decoding, multi-step decoding chains, and entropy helpers.",
        register=register_encoding_tools,
        dependency_flags=get_encoding_dependency_flags,
        feature_flags=get_encoding_feature_flags,
    ),
    ToolModuleSpec(
        key="random",
        display_name="Random Tools",
        summary="Random numbers, passwords, strings, and choice helpers.",
        register=register_random_tools,
        dependency_flags=get_random_dependency_flags,
        feature_flags=get_random_feature_flags,
    ),
    ToolModuleSpec(
        key="repair",
        display_name="Repair Tools",
        summary="Common magic-header repair and direct hex patching for damaged challenge files.",
        register=register_repair_tools,
        dependency_flags=get_repair_dependency_flags,
        feature_flags=get_repair_feature_flags,
    ),
    ToolModuleSpec(
        key="blockchain",
        display_name="Blockchain Tools",
        summary="Ethereum and Bitcoin hashing, address conversion, unit conversion, and key helpers.",
        register=register_blockchain_tools,
        dependency_flags=get_blockchain_dependency_flags,
        feature_flags=get_blockchain_feature_flags,
    ),
    ToolModuleSpec(
        key="crypto",
        display_name="Crypto Tools",
        summary="AES, DES, 3DES, RC4, and PKCS#7 padding helpers for misc and CTF workflows.",
        register=register_crypto_tools,
        dependency_flags=get_crypto_dependency_flags,
        feature_flags=get_crypto_feature_flags,
    ),
    ToolModuleSpec(
        key="classical",
        display_name="Classical CTF Tools",
        summary="Morse, Braille, Vigenere, Rail Fence, Affine, Polybius, Bacon, keypad decoders, and flag helpers.",
        register=register_classical_tools,
        dependency_flags=get_classical_dependency_flags,
        feature_flags=get_classical_feature_flags,
    ),
    ToolModuleSpec(
        key="compat",
        display_name="Compatibility Tools",
        summary="Reference-package compatibility wrappers plus a few high-value convenience tools.",
        register=register_compat_tools,
        dependency_flags=get_compat_dependency_flags,
        feature_flags=get_compat_feature_flags,
    ),
    ToolModuleSpec(
        key="special",
        display_name="Special Decode Tools",
        summary="Frequency analysis, NATO and semaphore decoding, color-code decoding, and coordinate conversion.",
        register=register_special_tools,
        dependency_flags=get_special_dependency_flags,
        feature_flags=get_special_feature_flags,
    ),
    ToolModuleSpec(
        key="time",
        display_name="Time Tools",
        summary="Time conversion, cron parsing, date ranges, and time-difference helpers.",
        register=register_time_tools,
        dependency_flags=get_time_dependency_flags,
        feature_flags=get_time_feature_flags,
    ),
    ToolModuleSpec(
        key="data",
        display_name="Data Tools",
        summary="JWT parsing, JSON/YAML/TOML conversion, CSV conversion, and JSON path queries.",
        register=register_data_tools,
        dependency_flags=get_data_dependency_flags,
        feature_flags=get_data_feature_flags,
    ),
    ToolModuleSpec(
        key="file",
        display_name="File Tools",
        summary="File metadata, deep analysis, entropy mapping, carving, XOR probing, encoding workflows, search, and strings extraction.",
        register=register_file_tools,
        dependency_flags=get_file_dependency_flags,
        feature_flags=get_file_feature_flags,
    ),
    ToolModuleSpec(
        key="image",
        display_name="Image Tools",
        summary="Image metadata, analysis, QR generation/scanning, OCR, resize, and conversion.",
        register=register_image_tools,
        dependency_flags=get_image_dependency_flags,
        feature_flags=get_image_feature_flags,
    ),
    ToolModuleSpec(
        key="stego",
        display_name="Stego Tools",
        summary="PNG chunk scans, appended-data extraction, channel and bit-plane export, GIF frame extraction, and text stego helpers.",
        register=register_stego_tools,
        dependency_flags=get_stego_dependency_flags,
        feature_flags=get_stego_feature_flags,
    ),
    ToolModuleSpec(
        key="image_crypto",
        display_name="Image Crypto Tools",
        summary="Image XOR/AES encryption plus LSB hide and extract helpers for misc workflows.",
        register=register_image_crypto_tools,
        dependency_flags=get_image_crypto_dependency_flags,
        feature_flags=get_image_crypto_feature_flags,
    ),
    ToolModuleSpec(
        key="neural",
        display_name="Neural Tools",
        summary="Neural runtime inspection, vector similarity, activations, convolution, and MLP helpers.",
        register=register_neural_tools,
        dependency_flags=get_neural_dependency_flags,
        feature_flags=get_neural_feature_flags,
    ),
    ToolModuleSpec(
        key="media",
        display_name="Media Tools",
        summary="Audio FFT/DTMF workflows, channel splitting, silence detection, and basic video metadata and frame extraction.",
        register=register_media_tools,
        dependency_flags=get_media_dependency_flags,
        feature_flags=get_media_feature_flags,
    ),
    ToolModuleSpec(
        key="network_aux",
        display_name="Network Auxiliary Tools",
        summary="Port-service guessing, IP integer conversion, and MAC OUI vendor lookup.",
        register=register_network_aux_tools,
        dependency_flags=get_network_aux_dependency_flags,
        feature_flags=get_network_aux_feature_flags,
    ),
    ToolModuleSpec(
        key="office",
        display_name="Office Tools",
        summary="Office OOXML, RTF, and OLE inspection, metadata extraction, text extraction, relationship analysis, and artifact export.",
        register=register_office_tools,
        dependency_flags=get_office_dependency_flags,
        feature_flags=get_office_feature_flags,
    ),
    ToolModuleSpec(
        key="pcap_extra",
        display_name="PCAP Extra Tools",
        summary="FTP/SMTP summaries plus ICMP payload and DNS tunnel-oriented extraction helpers.",
        register=register_pcap_extra_tools,
        dependency_flags=get_pcap_extra_dependency_flags,
        feature_flags=get_pcap_extra_feature_flags,
    ),
    ToolModuleSpec(
        key="pyjail",
        display_name="PyJail Tools",
        summary="Static analysis helpers for Python jail source, extracted constraints, and payload compatibility checks.",
        register=register_pyjail_tools,
        dependency_flags=get_pyjail_dependency_flags,
        feature_flags=get_pyjail_feature_flags,
    ),
    ToolModuleSpec(
        key="rsa",
        display_name="RSA Tools",
        summary="Small-e attacks, common-factor attacks, direct decryption with p/q/e, and optional FactorDB lookups.",
        register=register_rsa_tools,
        dependency_flags=get_rsa_dependency_flags,
        feature_flags=get_rsa_feature_flags,
    ),
    ToolModuleSpec(
        key="traffic",
        display_name="Traffic Tools",
        summary="Wireshark/tshark-based PCAP overview, packet summaries, stream following, and credential extraction.",
        register=register_traffic_tools,
        dependency_flags=get_traffic_dependency_flags,
        feature_flags=get_traffic_feature_flags,
    ),
    ToolModuleSpec(
        key="usb",
        display_name="USB Tools",
        summary="USB HID summaries plus keyboard decode and mouse-track rendering from PCAP captures.",
        register=register_usb_tools,
        dependency_flags=get_usb_dependency_flags,
        feature_flags=get_usb_feature_flags,
    ),
    ToolModuleSpec(
        key="sqlite",
        display_name="SQLite Tools",
        summary="SQLite table listing, read-only query, keyword search, and BLOB export helpers.",
        register=register_sqlite_tools,
        dependency_flags=get_sqlite_dependency_flags,
        feature_flags=get_sqlite_feature_flags,
    ),
    ToolModuleSpec(
        key="esoteric",
        display_name="Esoteric Language Tools",
        summary="Brainfuck, Ook!, Whitespace, JSFuck detection, and Piet heuristics for CTF misc challenges.",
        register=register_esoteric_tools,
        dependency_flags=get_esoteric_dependency_flags,
        feature_flags=get_esoteric_feature_flags,
    ),
    ToolModuleSpec(
        key="forensics",
        display_name="Forensics Tools",
        summary="Memory-forensics helpers powered by Volatility 3 and local forensic tooling detection.",
        register=register_forensics_tools,
        dependency_flags=get_forensics_dependency_flags,
        feature_flags=get_forensics_feature_flags,
    ),
)


class MiscMCPApplication:
    """围绕 FastMCP 的正式应用壳。

    FastMCP 负责协议层，这个类负责：
    - 组织配置
    - 组织模块注册
    - 输出健康检查和运行时状态
    - 处理 CLI 查询
    """

    def __init__(
        self,
        config: Optional[ServerConfig] = None,
        modules: Sequence[ToolModuleSpec] = DEFAULT_MODULE_SPECS,
    ) -> None:
        self.config = (config or ServerConfig.from_env()).normalized()
        self.modules = list(modules)
        self.logger = logging.getLogger(LOGGER_NAME)
        self._server: Optional[FastMCP] = None

    def configure_logging(self) -> None:
        # 只在根 logger 还没配置时初始化一遍，避免重复加 handler。
        level = getattr(logging, self.config.log_level, logging.INFO)

        root_logger = logging.getLogger()
        if not root_logger.handlers:
            logging.basicConfig(
                level=level,
                format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            )

        root_logger.setLevel(level)
        self.logger.setLevel(level)

        if self.config.transport == "stdio" and level <= logging.INFO:
            for logger_name in STDIO_QUIET_LOGGERS:
                logging.getLogger(logger_name).setLevel(logging.WARNING)

    def create_server(self) -> FastMCP:
        # FastMCP 实例延迟创建，并缓存起来。
        # 这样健康检查、列工具、正式运行都能共享同一个注册结果。
        if self._server is not None:
            return self._server

        mcp = FastMCP(
            self.config.name,
            instructions=self.config.description,
            website_url=self.config.website_url,
            host=self.config.host,
            port=self.config.port,
            log_level=self.config.log_level,
        )
        # 给所有模块传同一份上下文，避免每个 register_* 都单独拼状态。
        registration_context = self.build_registration_context()

        for module in self.modules:
            module.register(mcp, registration_context)
            self.logger.debug("Registered module `%s`", module.key)

        self._server = mcp
        return mcp

    def build_registration_context(self) -> ToolRegistrationContext:
        # 模块如果需要知道服务名、版本、传输方式、模块列表等信息，都从这里拿。
        return ToolRegistrationContext(
            runtime_status=self.build_runtime_status,
            server_name=self.config.name,
            server_version=self.config.version,
            server_description=self.config.description,
            transport=self.config.transport,
            host=self.config.host,
            port=self.config.port,
            module_keys=tuple(module.key for module in self.modules),
        )

    def list_tool_objects(self) -> List[Any]:
        # 这里直接读 FastMCP 已注册的 tool manager。
        # 这样不会在正在运行的事件循环里再次套 async 调用。
        return list(self.create_server()._tool_manager.list_tools())

    def get_registered_tool_names(self) -> List[str]:
        tool_objects = self.list_tool_objects()
        return sorted(str(tool.name) for tool in tool_objects)

    def list_tools(self, include_schema: bool = False) -> List[Dict[str, Any]]:
        # 给 --list-tools 这类 CLI 命令使用，输出更适合人和脚本读取。
        tool_objects = self.list_tool_objects()
        records: List[Dict[str, Any]] = []

        for tool in tool_objects:
            entry: Dict[str, Any] = {
                "name": tool.name,
                "description": tool.description,
            }
            if include_schema:
                entry["inputSchema"] = tool.parameters
                if getattr(tool, "output_schema", None) is not None:
                    entry["outputSchema"] = tool.output_schema
            records.append(entry)

        return records

    def build_module_report(self) -> List[Dict[str, Any]]:
        # 这是模块级视角的状态报告，主要给 healthcheck 和 dependency_status 用。
        return [
            {
                "key": module.key,
                "display_name": module.display_name,
                "summary": module.summary,
                "dependencies": module.dependency_flags(),
                "features": module.feature_flags(),
            }
            for module in self.modules
        ]

    def build_runtime_status(self) -> Dict[str, Any]:
        # 这是整台 MCP 服务的统一运行时快照。
        # CLI 的 --healthcheck 和 basic_tools 里的 dependency_status 都走这里。
        registered_tools = self.get_registered_tool_names()

        status = build_runtime_status_payload(
            server_name=self.config.name,
            server_description=self.config.description,
            entrypoint=str(Path(__file__).resolve()),
            dependency_sections=[module.dependency_flags() for module in self.modules],
            feature_sections=[module.feature_flags() for module in self.modules],
        )

        status.update(
            {
                "server_version": self.config.version,
                "host": self.config.host,
                "port": self.config.port,
                "transport": self.config.transport,
                "log_level": self.config.log_level,
                "website_url": self.config.website_url,
                "agent_mount_ready": True,
                "recommended_agent_transport": "stdio",
                "tool_count": len(registered_tools),
                "registered_tools": registered_tools,
                "modules": self.build_module_report(),
                "config": asdict(self.config),
            }
        )
        return status

    def build_http_endpoints(self) -> Dict[str, str]:
        # 只有 HTTP 类 transport 才需要对外暴露 endpoint 信息。
        if self.config.transport == "sse":
            return {
                "sse": f"http://{self.config.host}:{self.config.port}/sse",
                "messages": f"http://{self.config.host}:{self.config.port}/messages/",
            }
        if self.config.transport == "streamable-http":
            return {"mcp": f"http://{self.config.host}:{self.config.port}/mcp"}
        return {}

    def log_startup_summary(self) -> None:
        # 启动前打印一份摘要，方便你快速确认：
        # 版本对不对、工具数对不对、现在走的是哪种 transport。
        registered_tools = self.get_registered_tool_names()
        if self.config.transport == "stdio":
            self.logger.debug(
                "Starting %s v%s with %s tools using transport=%s",
                self.config.name,
                self.config.version,
                len(registered_tools),
                self.config.transport,
            )
            return

        self.logger.info(
            "Starting %s v%s with %s tools using transport=%s",
            self.config.name,
            self.config.version,
            len(registered_tools),
            self.config.transport,
        )

        self.logger.info("Listening on %s:%s", self.config.host, self.config.port)
        for label, endpoint in self.build_http_endpoints().items():
            self.logger.info("%s endpoint: %s", label, endpoint)

    def run(self) -> int:
        # 正式启动链路：
        # 1. 配日志
        # 2. 创建并注册 FastMCP
        # 3. 打印启动摘要
        # 4. 交给 FastMCP 按指定 transport 运行
        self.configure_logging()
        server = self.create_server()
        self.log_startup_summary()
        try:
            if self.config.transport == "stdio":
                anyio.run(lambda: run_lenient_stdio_async(server))
            else:
                server.run(transport=self.config.transport)
        except (KeyboardInterrupt, EOFError):
            self.logger.debug("Server shutdown requested")
            return 0
        except Exception:
            self.logger.exception("misc-mcp server crashed")
            return 1
        return 0


def build_parser() -> argparse.ArgumentParser:
    # 这里定义所有 server.py 可直接支持的管理命令。
    parser = argparse.ArgumentParser(
        description="Run the misc-mcp server.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--transport",
        choices=sorted(VALID_TRANSPORTS),
        default=None,
        help="Transport mode for the MCP server.",
    )
    parser.add_argument("--host", default=None, help="Host used for HTTP-based transports.")
    parser.add_argument("--port", type=int, default=None, help="Port used for HTTP-based transports.")
    parser.add_argument("--log-level", default=None, help="Logging level such as DEBUG, INFO, WARNING, ERROR.")
    parser.add_argument("--website-url", default=None, help="Optional website URL exposed in server metadata.")
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Print runtime status, dependencies, modules, and tool count as JSON, then exit.",
    )
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print all registered tools as JSON, including input schema.",
    )
    parser.add_argument(
        "--tool-names",
        action="store_true",
        help="Print only the registered tool names, one per line, then exit.",
    )
    parser.add_argument(
        "--show-config",
        action="store_true",
        help="Print the effective server configuration as JSON, then exit.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the server version, then exit.",
    )
    parser.add_argument(
        "--allow-interactive-stdio",
        action="store_true",
        help="Allow stdio transport to run even when stdin looks like an interactive terminal.",
    )
    return parser


def is_interactive_stdio_session() -> bool:
    """Return True when the process appears to be launched from a human terminal.

    In stdio mode, FastMCP expects JSON-RPC frames from a client over stdin/stdout.
    If a human launches `python server.py` directly in a console and presses Enter,
    the raw newline is not valid JSON and FastMCP logs an `Invalid JSON` error.
    """

    stdin = getattr(sys, "stdin", None)
    return bool(stdin and hasattr(stdin, "isatty") and stdin.isatty())


def allow_interactive_stdio(args: argparse.Namespace) -> bool:
    if bool(getattr(args, "allow_interactive_stdio", False)):
        return True
    return (os.getenv("MISC_MCP_ALLOW_INTERACTIVE_STDIO", "") or "").strip().lower() in TRUTHY_VALUES


def build_interactive_stdio_hint(config: ServerConfig) -> str:
    script_path = Path(__file__).resolve()
    return (
        "misc-mcp detected an interactive terminal on stdin.\n"
        "The `stdio` transport is meant to be started by an MCP client, not used by typing into a shell.\n"
        "Running it manually can cause `Invalid JSON` errors because blank lines are not valid JSON-RPC.\n\n"
        "Try one of these instead:\n"
        f"  python -B {script_path} --healthcheck\n"
        f"  python -B {script_path} --list-tools\n"
        f"  python -B {script_path} --transport streamable-http --host {config.host} --port {config.port}\n\n"
        "If you really want to debug raw stdio manually, rerun with `--allow-interactive-stdio`."
    )


def build_jsonrpc_error_payload(
    code: int,
    message: str,
    request_id: Any = None,
    data: Any = None,
) -> str:
    payload: Dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message,
        },
    }
    if data is not None:
        payload["error"]["data"] = data
    return json.dumps(payload, ensure_ascii=False)


def build_invalid_request_detail(raw_obj: Any) -> Dict[str, Any]:
    detail: Dict[str, Any] = {
        "hint": "Expected a JSON-RPC 2.0 object with `jsonrpc`, plus a valid request, notification, or response shape.",
        "input_type": type(raw_obj).__name__,
    }
    if isinstance(raw_obj, dict):
        detail["keys"] = sorted(str(key) for key in raw_obj.keys())
    return detail


@asynccontextmanager
async def lenient_stdio_server(
    stdin: anyio.AsyncFile[str] | None = None,
    stdout: anyio.AsyncFile[str] | None = None,
):
    """A stdio transport wrapper that is friendlier to real-world JSON-RPC input.

    The stock FastMCP stdio transport validates each incoming line as JSON-RPC.
    In practice, some clients or manual tests send blank lines or a UTF-8 BOM first.
    We ignore empty lines, strip a leading BOM, and emit JSON-RPC 2.0 parse or
    invalid-request errors for malformed non-empty input.
    """

    if not stdin:
        stdin = anyio.wrap_file(TextIOWrapper(sys.stdin.buffer, encoding="utf-8"))
    if not stdout:
        stdout = anyio.wrap_file(TextIOWrapper(sys.stdout.buffer, encoding="utf-8"))

    read_stream: MemoryObjectReceiveStream[SessionMessage | Exception]
    read_stream_writer: MemoryObjectSendStream[SessionMessage | Exception]
    write_stream: MemoryObjectSendStream[SessionMessage]
    write_stream_reader: MemoryObjectReceiveStream[SessionMessage]

    read_stream_writer, read_stream = anyio.create_memory_object_stream(0)
    write_stream, write_stream_reader = anyio.create_memory_object_stream(0)
    stdout_lock = anyio.Lock()
    parse_logger = logging.getLogger(LOGGER_NAME)

    async def write_raw_line(payload: str) -> None:
        async with stdout_lock:
            await stdout.write(payload + "\n")
            await stdout.flush()

    async def stdin_reader() -> None:
        saw_first_line = False
        try:
            async with read_stream_writer:
                async for raw_line in stdin:
                    line = raw_line
                    if not saw_first_line:
                        line = line.lstrip("\ufeff")
                        saw_first_line = True

                    if not line.strip():
                        continue

                    try:
                        raw_obj = json.loads(line)
                    except json.JSONDecodeError as exc:
                        parse_logger.warning("Ignored malformed JSON-RPC input: %s", exc)
                        await write_raw_line(
                            build_jsonrpc_error_payload(
                                code=-32700,
                                message="Parse error",
                                request_id=None,
                                data={"detail": str(exc)},
                            )
                        )
                        continue

                    try:
                        message = mcp_types.JSONRPCMessage.model_validate(raw_obj)
                    except Exception as exc:
                        request_id = raw_obj.get("id") if isinstance(raw_obj, dict) else None
                        parse_logger.warning("Ignored invalid JSON-RPC request")
                        await write_raw_line(
                            build_jsonrpc_error_payload(
                                code=-32600,
                                message="Invalid Request",
                                request_id=request_id,
                                data=build_invalid_request_detail(raw_obj),
                            )
                        )
                        continue

                    await read_stream_writer.send(SessionMessage(message))
        except anyio.ClosedResourceError:
            await anyio.lowlevel.checkpoint()

    async def stdout_writer() -> None:
        try:
            async with write_stream_reader:
                async for session_message in write_stream_reader:
                    payload = session_message.message.model_dump_json(by_alias=True, exclude_none=True)
                    await write_raw_line(payload)
        except anyio.ClosedResourceError:
            await anyio.lowlevel.checkpoint()

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(stdin_reader)
        task_group.start_soon(stdout_writer)
        yield read_stream, write_stream


async def run_lenient_stdio_async(server: FastMCP) -> None:
    async with lenient_stdio_server() as (read_stream, write_stream):
        await server._mcp_server.run(
            read_stream,
            write_stream,
            server._mcp_server.create_initialization_options(),
        )


def build_config_from_args(args: argparse.Namespace) -> ServerConfig:
    # 合并顺序是：默认值 -> 环境变量 -> CLI 参数。
    base = ServerConfig.from_env()

    return ServerConfig(
        name=base.name,
        version=base.version,
        description=base.description,
        host=args.host or base.host,
        port=args.port if args.port is not None else base.port,
        transport=(args.transport or base.transport),  # type: ignore[arg-type]
        log_level=(args.log_level or base.log_level).upper(),
        website_url=args.website_url if args.website_url is not None else base.website_url,
    ).normalized()


def handle_cli_queries(app: MiscMCPApplication, args: argparse.Namespace) -> Optional[int]:
    # 这些命令都是“管理模式”。
    # 命中了就打印结果直接退出，不进入真正的 MCP server.run()。
    if args.version:
        print(app.config.version)
        return 0

    if args.show_config:
        print(json.dumps(asdict(app.config), ensure_ascii=False, indent=2))
        return 0

    if args.tool_names:
        for tool_name in app.get_registered_tool_names():
            print(tool_name)
        return 0

    if args.list_tools:
        print(json.dumps(app.list_tools(include_schema=True), ensure_ascii=False, indent=2))
        return 0

    if args.healthcheck:
        print(json.dumps(app.build_runtime_status(), ensure_ascii=False, indent=2))
        return 0

    return None


_default_app: Optional[MiscMCPApplication] = None


def get_default_app() -> MiscMCPApplication:
    # 给外部导入 create_server()/build_runtime_status() 时复用同一个应用实例。
    global _default_app
    if _default_app is None:
        _default_app = MiscMCPApplication()
    return _default_app


def build_runtime_status() -> Dict[str, Any]:
    # 这个函数主要给工具模块作为统一入口使用。
    return get_default_app().build_runtime_status()


def create_server() -> FastMCP:
    # 这个函数主要给包外部直接导入时使用，例如脚本或测试代码。
    return get_default_app().create_server()


def main(argv: Optional[List[str]] = None) -> int:
    # 命令行主入口：
    # 1. 解析参数
    # 2. 构造应用
    # 3. 如果是管理命令就提前退出
    # 4. 否则正式启动 MCP
    args = build_parser().parse_args(argv)
    config = build_config_from_args(args)
    app = MiscMCPApplication(config=config)

    early_exit = handle_cli_queries(app, args)
    if early_exit is not None:
        return early_exit

    if config.transport == "stdio" and is_interactive_stdio_session() and not allow_interactive_stdio(args):
        print(build_interactive_stdio_hint(config), file=sys.stderr)
        return 2

    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
