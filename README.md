# misc-mcp

`misc-mcp` 是一个基于官方 `FastMCP` 运行时构建的模块化 MCP 服务。

它主要面向 `stdio` 方式挂载到 agent，同时把应用层做得更正式、更容易维护：

- 结构化服务配置
- 模块注册表
- 运行时依赖状态报告
- 健康检查输出
- 工具列表 CLI
- 日志和启动摘要
- 支持 `stdio`、`SSE`、`streamable-http`

## 项目结构

```text
misc-mcp/
|- server.py
|- pyproject.toml
|- README.md
`- tools/
   |- analysis_extras_tools.py
   |- archive_tools.py
   |- audio_tools.py
   |- __init__.py
   |- common.py
   |- basic_tools.py
   |- binary_tools.py
   |- blockchain_tools.py
   |- classical_tools.py
   |- crypto_tools.py
   |- random_tools.py
   |- encoding_tools.py
   |- esoteric_tools.py
   |- sqlite_tools.py
   |- time_tools.py
   |- data_tools.py
   |- file_tools.py
   |- image_tools.py
   |- image_crypto_tools.py
   |- media_tools.py
   |- network_aux_tools.py
   |- neural_tools.py
   |- office_tools.py
   |- pcap_extra_tools.py
   |- rsa_tools.py
   |- special_tools.py
   |- stego_tools.py
   |- traffic_tools.py
   |- usb_tools.py
   `- forensics_tools.py
```

## 功能概览

- 基础工具：文本变换、编码处理、正则、结构化提取、UUID、运行状态
- 压缩包工具：压缩包信息、列目录、解压、批量解压、完整性测试、ZIP 头扫描、ZIP 修复、伪加密检测、`bkcrack` 相关能力
- 音频工具：音频信息、音频 Base64 编解码、WAV LSB 隐写
- 分析补充工具：PDF 文本/流提取、`pyc` 文件信息、时间戳转换、访问日志和认证日志分析
- 二进制工具：PE/ELF 轻量分析、哈希类型识别、可选 YARA 扫描
- 区块链工具：以太坊地址和单位处理、比特币 WIF 编解码、私钥转地址
- 经典 CTF 工具：摩斯、盲文、维吉尼亚、栅栏、仿射、Polybius、培根、键盘/九宫格、flag 搜索、文本和数字互转
- 密码学工具：AES、DES、3DES、RC4、PKCS#7 填充
- 编码工具：ROT 穷举、单字节 XOR 穷举、BaseN 解码、多轮转义还原、常见编码自动尝试、编码链搜索
- Esoteric 语言工具：Brainfuck、Ook!、Whitespace、JSFuck 检测、Piet 检测
- 随机工具：随机密码、随机字符串、随机数字、随机选择
- 媒体工具：音频 FFT、静音段检测、DTMF 检测、声道拆分、视频信息、抽帧
- 网络辅助工具：端口服务识别、IP 与整数互转、MAC OUI 厂商识别
- SQLite 工具：列出表、只读查询、关键词搜索、BLOB 导出
- RSA 工具：小 `e` 攻击、公因子攻击、已知 `p/q/e` 解密、FactorDB 查询
- 特殊解码工具：频率分析、NATO 音标、旗语/信号旗、颜色码解码、坐标转换
- 隐写工具：PNG chunk 扫描、图片尾部数据提取、通道拆分/交换、位平面导出、GIF 拆帧、LSB 扫描、零宽字符和 Snow 空白隐写提取
- 时间工具：时区转换、cron 解析、日期范围、时间差
- 数据工具：JWT 解码、JSON/YAML/TOML 转换、CSV 转换、JSON 路径查询
- 文件工具：文件信息、深度文件分析、熵图、签名扫描、十六进制查看、XOR 探测、嵌入文件 carving、编码识别与转码、读取、哈希、diff、目录列出、文本/二进制搜索、strings 提取
- 图片工具：图片信息、OCR、二维码生成/识别、缩放、格式转换、图像分析
- 图片加密工具：图片 XOR、AES 加解密、LSB 文本隐藏/提取
- 神经网络工具：运行时信息、激活函数、向量相似度、卷积、MLP 前向推理、分类器训练
- Office 工具：OOXML、RTF、传统 OLE 文档分析、元数据、文本提取、关系分析、宏/嵌入物导出
- PCAP 增强工具：FTP/SMTP 摘要、ICMP 载荷提取、DNS 隧道可疑摘要
- 流量工具：Wireshark/tshark 基础分析、协议层级、会话统计、报文摘要、跟流、DNS/HTTP 提取、凭据提取、对象导出
- USB 工具：USB HID 设备摘要、键盘流量解码、鼠标轨迹绘图
- 取证工具：Volatility 2/3 插件枚举、帮助、通用运行、Windows 内存镜像基础分析

## 本地环境自动接入

当前项目会自动探测本机的这些本地工具：

- `E:\ctftool\7-zip\7z.exe`
- `E:\ctftool\bkcrack-1.8.1-win64\bkcrack.exe`
- `E:\ctftool\autopsy\Tesseract-OCR\tesseract.exe`
- `E:\ctftool\autopsy\gstreamer\1.0\x86_64\bin\libzbar-0.dll`
- `E:\ctf tool\wireshark\tshark.exe`
- `E:\ctf tool\wireshark\capinfos.exe`
- `E:\ctftool\取证大师\FMP\Tools\FmScript\Scripts\Extends\内存镜像解析工具-专业版\x64\tools\vol.exe`
- `E:\python\python.exe`
- `E:\python\volatility-master\vol.py`
- `E:\lovelemem\lovelymemluxe.exe`

如果这些路径将来变了，可以用下面这些环境变量覆盖：

- `MISC_MCP_TESSERACT_CMD`
- `MISC_MCP_ZBAR_DLL_DIR`
- `MISC_MCP_7Z_EXE`
- `MISC_MCP_BKCRACK_EXE`
- `MISC_MCP_TSHARK_EXE`
- `MISC_MCP_CAPINFOS_EXE`
- `MISC_MCP_VOLATILITY_EXE`
- `MISC_MCP_VOLATILITY2_PYTHON`
- `MISC_MCP_VOLATILITY2_SCRIPT`
- `MISC_MCP_LOVELYMEM_EXE`

## 启动服务

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py
```

## 常用 CLI 命令

查看健康检查和运行状态：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --healthcheck
```

列出工具名称：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --tool-names
```

查看所有工具说明：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --list-tools
```

查看当前生效配置：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --show-config
```

用 `streamable-http` 方式运行：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --transport streamable-http --host 127.0.0.1 --port 8000
```

## Agent 挂载说明

这个服务默认就是为 `stdio` 挂载到 agent 设计的。

- 如果你直接在终端里运行 `python -B F:\misc_mcp\server.py`，服务现在会直接提示正确用法，而不是傻等输入后再报 `Invalid JSON`
- 手动排查时，优先用 `--healthcheck` 或 `--list-tools`
- 如果你想用浏览器、`curl` 或手工请求调试，可以改成 `--transport streamable-http`
- 如果你确实要手工调试原始 `stdio` 帧，可以额外加 `--allow-interactive-stdio`
- 正常 `stdio` 挂载时，启动和请求日志已经刻意收敛，避免把 stderr 刷得太乱
- `stdio` 入口现在会忽略空行、去掉 UTF-8 BOM，并在收到坏 JSON 时尽量返回更标准的 JSON-RPC 2.0 错误

## 各模块用途说明

- `dependency_status` 用来返回当前运行状态、依赖可用性、启用功能和已注册工具名
- `archive_tools` 既能做普通压缩包处理，也能做损坏 ZIP 修复和 ZipCrypto 相关分析
- `audio_tools` 偏向轻量 WAV 隐写和音频字节编码工作流
- `analysis_extras_tools` 用来补文档和日志分析这块的空白，比如 PDF、`.pyc`、时间戳、`access.log`、`auth.log`
- `crypto_block_encrypt`、`crypto_block_decrypt`、`crypto_rc4` 适合快速处理 Misc/CTF 常见加密题，直接返回多种视图，减少反复转码
- `encoding_tools` 适合做一切“看起来像编码串”的题：ROT、单字节 XOR、BaseN、多轮转义、多步自动解码链
- `rsa_tools` 补了 Misc 里最常见的 RSA 小工具：小 `e`、公因子、已知 `p/q/e`、FactorDB
- `file_analyze` 是文件分析的高优先级入口，能一次性给你哈希、分类、BOM、熵、字节分布、头尾窗口签名、字符串命中、轻量压缩探测和后续建议
- `file_entropy_map` 适合找加密段、压缩段、追加段和混合结构
- `file_xor_probe` 和 `file_carve_embedded` 适合 XOR 题和文件拼接/嵌入类题
- `text_guess_encoding` 和 `text_transcode_file` 适合乱码和非 UTF-8 文本
- `classical_tools` 覆盖了高频经典密码题
- `special_tools` 是经典密码的补充，主要是频率分析、NATO、信号旗、颜色码、坐标
- `stego_tools` 专门处理更深一点的图像/文本隐写：通道、位平面、尾部数据、PNG chunk、GIF、零宽字符、Snow
- `media_tools` 处理音频/视频 Misc：FFT 峰值、静音段、DTMF、声道拆分、视频信息、抽帧
- `network_aux_tools` 和 `pcap_extra_tools` 用来补一些实战里常见但零碎的流量辅助能力
- `esoteric_tools` 处理一些烦人的冷门语言题，比如 Brainfuck、Whitespace、Ook!、JSFuck、Piet
- `usb_tools` 非常适合 HID 相关题，比如 USB 键盘流量和鼠标画图
- `sqlite_tools` 适合聊天记录、浏览器数据库、应用缓存和 Misc 数据集
- `binary_tools` 适合轻量 PE/ELF 分析；如果环境里装了 `yara-python`，也能直接做 YARA 扫描
- `office_analyze` 是 Office 文档题的高信号入口
- `office_extract_artifacts` 适合从文档里导出宏、嵌入对象和可疑附件
- `search_in_file`、`extract_strings`、`search_strings_in_file` 很适合二进制和 Misc 文件排查
- 当前机器上 `volatility2_*` 是更实用的老版本内存取证主线
- `traffic_tools` 基于本地 Wireshark/tshark 工具链，适合大多数 PCAP 题
- `image_crypto_tools` 和 `blockchain_tools` 都做成了适合 agent 稳定调用的形式，而不是一次性脚本

## 文件分析重点

文件分析是这套 MCP 里最重要的一块，主要面向：

- 可疑附件
- CTF Misc 文件题
- 二进制 blob
- 部分损坏的压缩包
- XOR 混淆样本
- 文本和二进制混合内容
- 拼接/追加/嵌入型文件

### 推荐工作流

1. 先跑 `file_info`

- 用来做快速第一眼排查：大小、后缀、MIME 提示、时间戳、文件头预览
- 这是发现“后缀不对”“魔数不对”“明显伪装”的最快方式

2. 再跑 `file_analyze`

- 这是主分析工具，通常应该作为第一个正式分析步骤
- 它会返回：
  - `hashes`：`md5`、`sha1`、`sha256`
  - `classification`：大致判断是文本、二进制、容器、压缩数据还是混合可疑内容
  - `analysis_windows`：本次分析覆盖了文件头和文件尾哪些范围，方便解释为什么能发现尾部追加内容
  - `entropy`：整体熵
  - `entropy_segments`：分段熵，便于看局部异常
  - `byte_ratios`：可打印字符、空字节、空白字符比例
  - `top_byte_frequency`：高频字节分布
  - `longest_null_run`：连续空字节最长区间
  - `head_dump` / `tail_dump`：头尾十六进制预览
  - `signature_hits`：文件头签名命中
  - `signature_summary`：主签名、嵌入签名数量、各类签名计数
  - `embedded_signatures`：偏移不在 `0` 的嵌入签名
  - `string_preview`：可打印字符串预览
  - `string_summary`：字符串编码分布，以及 flag、URL、powershell、路径等高价值命中
  - `text_preview`：文本型内容预览
  - `encoding_candidates`：可能编码
  - `compression_probe`：小文件时自动尝试 `zlib/gzip/bz2/lzma`
  - `archive_hint`：是否更像压缩包或容器
  - `zip_analysis`：ZIP / OOXML 相关提示
  - `format_hints`：格式专项提示，比如 ZIP/OOXML、PDF、PE、ELF、SQLite、图片、RTF
  - `triage_summary`：高层结论、重点结论和优先级
  - `indicators`：压缩后的风险线索总结
  - `recommendations`：高层判断建议
  - `follow_up_tools`：结构化的下一步工具建议，直接告诉你先跑哪个工具、为什么跑

3. 如果结构不均匀，继续跑 `file_entropy_map`

- 当 `file_analyze` 提示下面这些情况时，它通常是最佳后续：
  - 高熵
  - 可能有嵌入载荷
  - 有追加数据
  - 文本和二进制混合
- 它还会额外把这些重点区域整理出来：
  - `chunk_summary.high_entropy_chunks`
  - `chunk_summary.low_entropy_chunks`
  - `chunk_summary.signature_chunks`
  - `chunk_summary.abrupt_transitions`
- 它主要回答一个问题：到底哪些偏移最可疑

4. 如果怀疑里面还藏了别的文件，跑 `file_signature_scan`

- 适合检查：
  - ZIP 嵌入
  - PNG/JPEG 嵌入
  - PDF / OLE 文档嵌入
- 对拼接文件、内存导出文件、损坏附件特别有用

5. 针对可疑偏移再跑 `file_hex_dump`

- 用来做字节级确认
- 典型用途：
  - 确认魔数是否真实
  - 看 ZIP 本地头是否完整
  - 看填充、分隔符、重复字节结构

6. 用 `extract_strings` / `search_strings_in_file` 快速找线索

- 这两项是 CTF Misc 和恶意样本里非常强的默认工具
- 常见用途：
  - 找 flag
  - 找 URL
  - 找路径
  - 找命令行
  - 找疑似凭据
  - 找部分明文

7. 遇到 XOR 类题，继续用 `file_xor_probe` / `file_xor_apply`

- `file_xor_probe` 是启发式工具，适合“解出来应该更像文本”的场景
- 一旦候选 key 看起来靠谱，就用 `file_xor_apply` 落盘，再对结果重新跑 `file_analyze`

8. 如果文件像是拼接的，继续用 `file_carve_embedded`

- 它是 `file_signature_scan` 之后的实用提取步骤
- 会直接把切出来的 payload 写到磁盘
- 典型场景：
  - 图片 + ZIP
  - 二进制 + PDF
  - 损坏压缩包里还能抢救出的内部对象

9. 如果文本乱码，用 `text_guess_encoding` / `text_transcode_file`

- 现实题目里非常常见
- 典型场景：
  - GBK / GB18030
  - UTF-16LE
  - Shift-JIS
  - Latin-1 / Windows code page

### 实用判断经验

- 高熵不一定等于加密，也可能只是压缩
- 偏移 `0` 上的签名通常说明外层容器类型
- 不在 `0` 的签名很可能意味着嵌入文件
- 很长的空字节区往往意味着填充、稀疏结构或手工构造文件
- 后缀不匹配是很好的线索，但不是绝对证据，比如很多 OOXML 文档本质上就是 ZIP
- 普通 ZIP 里出现多个 `PK` 本地头是正常现象，不应该直接当成恶意嵌入
- 如果 `format_hints` 已经明确指出是 PDF、Office、PE、ELF、SQLite 这类格式，优先切到对应专项工具，不要先走 XOR 或转码

### 默认最佳顺序

面对未知可疑文件时，最稳妥的默认顺序是：

1. `file_info`
2. `file_analyze`
3. `file_entropy_map`
4. `file_signature_scan`
5. `file_hex_dump`
6. 再根据结果分支到：
   - `file_carve_embedded`
   - `file_xor_probe`
   - `text_guess_encoding`
   - `archive_*`
   - `office_*`

这是当前这套 MCP 里最通用、最稳的文件分析流程。

## 安装

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -m pip install -e F:\misc_mcp
```

可选额外依赖：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -m pip install -e F:\misc_mcp[vision,blockchain,crypto,ai,archive,office]
```

## MCP 客户端配置示例

```json
{
  "mcpServers": {
    "miscmcp": {
      "command": "E:\\ctftool\\ctf-net\\plugins\\python3\\python.exe",
      "args": ["-B", "F:\\misc_mcp\\server.py"],
      "cwd": "F:\\misc_mcp"
    }
  }
}
```
