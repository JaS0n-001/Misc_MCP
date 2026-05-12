---
name: misc-mcp
description: >
  CTF Misc 综合取证与解题工具集，通过本地 `misc-mcp` MCP 服务提供 225+ 工具。
  在需要处理编码链、XOR、BaseN、经典密码、文件分析、压缩包修复与攻击、图片/文本/音频隐写、
  PNG/GIF 题、OCR/二维码、Office/PDF/SQLite、PCAP/USB、日志取证、WebShell 流量、蓝牙 OBEX、
  AES/DES/3DES/RC4、RSA 小攻击、PE/ELF、JWT、坐标与网络辅助、视频抽帧/字幕/附件、
  以及 Volatility 相关内存取证辅助、Python jail / pyjail 静态分析时使用此技能。优先把问题路由到现有 MCP 工具，
  先做 triage 和格式识别，再决定是否需要爆破、修复、carve、跟流或专项分析。
---

# misc-mcp CTF Misc 工具集

通过 MCP 协议暴露的本地 CTF Misc 综合工具集。优先使用已存在的 MCP 工具，不要在已经有对应工具时重新手写一次性脚本。

## 安装与挂载

推荐本地启动方式：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py
```

排查环境时优先用：

```powershell
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --healthcheck
& 'E:\ctftool\ctf-net\plugins\python3\python.exe' -B F:\misc_mcp\server.py --list-tools
```

## 使用原则

1. 先识别真实文件类型、协议类型或数据形态，再切换到专项工具。
2. 先做探测和 triage，再做爆破；不要一上来就跑暴力破解。
3. 修复、转码、解压、XOR 解密、carve 之后，重新对结果跑一次分析工具。
4. 尽量保留中间产物，尤其是隐写、OCR、视频抽帧、字幕提取、压缩包恢复这些流程。
5. 当题目是“未知文件”时，默认从文件分析流程起步，不要先猜 flag。

## 工具总览

### 1. 编码解码

优先使用这些工具：

- `base64_codec`
- `rot_bruteforce`
- `xor_single_byte_bruteforce`
- `common_decode_attempts`
- `encoding_chain_search`
- `base_n_decode`
- `number_sequence_convert`
- `multi_round_unescape`
- `text_entropy`
- `xor_known_plaintext_recover_key`

适用场景：

- 多层 Base64 / Hex / URL / Unicode 转义
- 单字节 XOR
- 数字序列转文本
- 自动穷举编码链
- 已知明文反推 XOR key

### 2. 经典密码

优先使用这些工具：

- `morse_encode`
- `morse_decode`
- `braille_decode`
- `vigenere_encrypt`
- `vigenere_decrypt`
- `rail_fence_decrypt`
- `rail_fence_bruteforce`
- `affine_decrypt`
- `affine_bruteforce`
- `polybius_decode`
- `tap_code_decode`
- `phone_keyboard_decode`
- `keyboard_coord_decode`
- `bacon_decode`
- `bacon_decode_by_case`
- `frequency_analysis`

### 3. Flag 搜索与特殊编码

优先使用这些工具：

- `flag_search`
- `nato_decode`
- `signal_flag_decode`
- `semaphore_decode`
- `color_code_decode`
- `numbers_to_text`
- `text_to_numbers`

### 4. 文件分析

这是最高优先级模块。未知文件默认走下面顺序：

1. `file_info`
2. `file_analyze`
3. `file_entropy_map`
4. `file_signature_scan`
5. `file_hex_dump`

分支处理：

- 怀疑有嵌入文件：`file_carve_embedded`
- 怀疑 XOR：`file_xor_probe` -> `file_xor_apply`
- 怀疑文本编码异常：`text_guess_encoding` -> `text_transcode_file`
- 需要字符串：`extract_strings`、`search_strings_in_file`
- 需要精确查文本/二进制：`search_in_file`
- 需要修头或改字节：`file_magic_repair`、`file_hex_patch`
- 需要比对：`file_diff`、`text_diff`

重点规则：

- 不要只看后缀，优先相信魔数和结构
- 高熵不等于一定加密，也可能是压缩或容器
- 发现嵌入签名后再切到 archive / office / image 等专项模块

### 5. 压缩包与 ZIP 题

优先使用这些工具：

- `archive_info`
- `archive_list`
- `archive_extract`
- `archive_batch_extract`
- `archive_test`
- `zip_password_probe`
- `zip_scan_headers`
- `zip_recover_entries`
- `zip_password_bruteforce`
- `zip_crc32_bruteforce`
- `zip_bkcrack_attack`
- `zip_bkcrack_unlock`
- `zip_bkcrack_recover_password`

推荐顺序：

1. 先 probe：`archive_info`、`zip_password_probe`
2. 再看结构：`zip_scan_headers`
3. 再抢救内容：`zip_recover_entries`
4. 最后才进入爆破或明文攻击

### 6. 图片与隐写

优先使用这些工具：

- `image_info`
- `image_basic_analyze`
- `qr_scan`
- `image_ocr`
- `png_chunk_scan`
- `image_append_extract`
- `png_dimension_bruteforce`
- `image_channel_split`
- `image_channel_swap`
- `image_enhance`
- `image_bit_plane_export`
- `image_histogram`
- `gif_extract_frames`
- `gif_palette_analyze`
- `image_pixel_decode`
- `image_lsb_scan`
- `image_blind_watermark_dft`
- `base64_padding_stego_extract`
- `steghide_extract`
- `steghide_bruteforce`
- `zero_width_extract`
- `snow_whitespace_extract`
- `unicode_homoglyph_normalize`

推荐顺序：

1. 先看元数据和附加数据：`image_info`、`png_chunk_scan`、`image_append_extract`
2. 再做 OCR / QR：`image_ocr`、`qr_scan`
3. 再做位平面、通道、LSB：`image_lsb_scan`、`image_channel_split`、`image_bit_plane_export`
4. JPEG/BMP 题优先试 `steghide_extract`
5. 有口令线索再上 `steghide_bruteforce`

### 7. 音频与视频

优先使用这些工具：

- `audio_info`
- `audio_reverse`
- `audio_split_channels`
- `audio_fft_analyze`
- `audio_spectrogram`
- `audio_silence_segments`
- `audio_dtmf_detect`
- `audio_lsb_bitdump`
- `audio_lsb_extract_text`
- `video_info`
- `video_extract_frames`
- `video_extract_subtitles`
- `video_extract_attachments`

### 8. PCAP、网络与 USB

优先使用这些工具：

- `pcap_overview`
- `pcap_protocol_hierarchy`
- `pcap_conversations`
- `pcap_packet_summary`
- `pcap_follow_stream`
- `pcap_http_summary`
- `pcap_dns_summary`
- `pcap_export_objects`
- `pcap_extract_credentials`
- `pcap_ftp_summary`
- `pcap_smtp_summary`
- `pcap_icmp_extract`
- `pcap_dns_tunnel_summary`
- `webshell_traffic_detect`
- `bluetooth_obex_extract`
- `usb_hid_summary_pcap`
- `usb_keyboard_decode_pcap`
- `usb_mouse_render_pcap`

推荐顺序：

1. 先总览：`pcap_overview`
2. 再看协议和会话：`pcap_protocol_hierarchy`、`pcap_conversations`
3. 再跟流或导出：`pcap_follow_stream`、`pcap_export_objects`
4. 再做专项：DNS/ICMP/FTP/SMTP/USB/WebShell/OBEX

### 9. 文档、PDF、数据库与系统痕迹

Office / PDF：

- `office_analyze`
- `office_list_parts`
- `office_metadata`
- `office_extract_text`
- `office_relationships`
- `office_extract_artifacts`
- `pdf_extract_text`
- `pdf_extract_streams`
- `pyc_info`
- `timestamp_convert`

SQLite / 系统痕迹：

- `sqlite_tables`
- `sqlite_query`
- `sqlite_search`
- `sqlite_dump_blob`
- `linux_shadow_parse`
- `email_header_analyze`
- `ntfs_ads_list`
- `access_log_analyze`
- `auth_log_analyze`

### 10. 对称加密、RSA 与区块链

对称加密：

- `crypto_block_encrypt`
- `crypto_block_decrypt`
- `crypto_pkcs7_pad`
- `crypto_pkcs7_unpad`
- `crypto_rc4`

RSA：

- `rsa_small_e_attack`
- `rsa_common_factor_attack`
- `rsa_decrypt_with_factors`
- `rsa_factordb_query`

区块链辅助：

- `blockchain_hash`
- `ethereum_checksum_address`
- `ethereum_unit_convert`
- `ethereum_private_key_to_address`
- `bitcoin_wif_encode`
- `bitcoin_wif_decode`
- `bitcoin_private_key_to_address`

### 11. 二进制与 esoteric

二进制：

- `hash_identify`
- `pe_info`
- `elf_info`
- `yara_scan`
- `jwt_decode`

Esoteric：

- `brainfuck_run`
- `ook_to_brainfuck`
- `jsfuck_detect`
- `whitespace_run`
- `piet_detect`

### 12. PyJail

优先使用这些工具：

- `pyjail_static_analyze`
- `pyjail_extract_constraints`
- `pyjail_payload_check`

说明：

- 这组工具只做源码静态分析、约束提取和 payload 兼容性检查
- 不执行 payload
- 不生成绕过链或逃逸 payload
- 适合先看黑名单、长度限制、regex、内建剥离和 introspection 痕迹

### 13. 取证与环境探测

优先使用这些工具：

- `dependency_status`
- `volatility_list_plugins`
- `volatility_plugin_help`
- `volatility_run`
- `volatility_windows_info`
- `volatility_windows_pslist`
- `volatility_windows_netscan`
- `volatility_windows_filescan`
- `volatility2_list_plugins`
- `volatility2_plugin_help`
- `volatility2_run`
- `volatility2_imageinfo`
- `volatility2_pslist`
- `volatility2_filescan`

## 典型工作流

### 未知挑战文件

1. `file_info`
2. `file_analyze`
3. `file_entropy_map`
4. `file_signature_scan`
5. 根据结果切到：
   - `archive_*`
   - `office_*`
   - `image_*`
   - `audio_*`
   - `pcap_*`

### 压缩包题

1. `archive_info`
2. `archive_list`
3. `zip_password_probe`
4. `zip_scan_headers`
5. `zip_recover_entries`
6. 如有必要再用 `zip_password_bruteforce` / `zip_crc32_bruteforce` / `zip_bkcrack_*`

### 图片隐写题

1. `image_info`
2. `png_chunk_scan`
3. `image_append_extract`
4. `qr_scan`
5. `image_ocr`
6. `image_lsb_scan`
7. `image_channel_split`
8. `image_bit_plane_export`
9. `png_dimension_bruteforce`
10. `steghide_extract`

### 音频题

1. `audio_info`
2. `audio_fft_analyze`
3. `audio_spectrogram`
4. `audio_dtmf_detect`
5. `audio_lsb_bitdump`
6. `audio_reverse`

### PCAP / USB 题

1. `pcap_overview`
2. `pcap_protocol_hierarchy`
3. `pcap_packet_summary`
4. `pcap_follow_stream`
5. `pcap_export_objects`
6. `usb_keyboard_decode_pcap` 或 `usb_mouse_render_pcap`

### Office / PDF / SQLite

1. `office_analyze` 或 `pdf_extract_text`
2. `office_extract_text` / `pdf_extract_streams`
3. `sqlite_tables`
4. `sqlite_search`
5. `sqlite_dump_blob`

## 常用补充文件

- 需要更细的题型路线图时，读取 [references/workflows.md](references/workflows.md)
- 需要 UI 元数据时，查看 [agents/openai.yaml](agents/openai.yaml)
