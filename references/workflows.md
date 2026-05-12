# Workflow Playbooks

## 1. 未知文件 / 可疑附件

推荐顺序：

1. `file_info`
2. `file_analyze`
3. `file_entropy_map`
4. `file_signature_scan`
5. `file_hex_dump`

分支处理：

- 怀疑有嵌入文件：`file_carve_embedded`
- 怀疑 XOR：`file_xor_probe` -> `file_xor_apply`
- 怀疑编码异常：`text_guess_encoding` -> `text_transcode_file`
- 怀疑压缩或容器：切到 `archive_*` 或 `office_*`

## 2. ZIP / 压缩包题

推荐顺序：

1. `archive_info`
2. `archive_list`
3. `zip_password_probe`
4. `zip_scan_headers`
5. `zip_recover_entries`

继续推进：

- 常见口令或短口令：`zip_password_bruteforce`
- 已知短明文：`zip_crc32_bruteforce`
- ZipCrypto 已知明文：`zip_bkcrack_attack` -> `zip_bkcrack_unlock`

## 3. 编码链 / XOR / 文本谜题

推荐顺序：

1. `common_decode_attempts`
2. `encoding_chain_search`
3. `multi_round_unescape`
4. `base_n_decode`
5. `rot_bruteforce`
6. `xor_single_byte_bruteforce`
7. `xor_known_plaintext_recover_key`

补充：

- 经典密码优先用专门工具，不要全靠穷举
- 可疑 flag 串可以配合 `flag_search`

## 4. 图片与隐写题

推荐顺序：

1. `image_info`
2. `qr_scan`
3. `image_ocr`
4. `png_chunk_scan`
5. `image_append_extract`
6. `image_lsb_scan`
7. `image_channel_split`
8. `image_bit_plane_export`
9. `image_histogram`
10. `png_dimension_bruteforce`

补充：

- JPEG/BMP 隐写优先试 `steghide_extract`
- 有口令迹象时再上 `steghide_bruteforce`
- 文本隐写配合 `zero_width_extract`、`snow_whitespace_extract`、`unicode_homoglyph_normalize`

## 5. 音频 / 视频题

推荐顺序：

1. `audio_info`
2. `audio_fft_analyze`
3. `audio_spectrogram`
4. `audio_dtmf_detect`
5. `audio_lsb_bitdump`
6. `audio_reverse`

视频补充：

1. `video_info`
2. `video_extract_frames`
3. `video_extract_subtitles`
4. `video_extract_attachments`

## 6. PCAP / USB / 流量题

推荐顺序：

1. `pcap_overview`
2. `pcap_protocol_hierarchy`
3. `pcap_packet_summary`
4. `pcap_follow_stream`
5. `pcap_export_objects`
6. `pcap_extract_credentials`

专项分支：

- DNS 隧道：`pcap_dns_tunnel_summary`
- ICMP 隧道：`pcap_icmp_extract`
- FTP/SMTP：`pcap_ftp_summary`、`pcap_smtp_summary`
- USB 键盘：`usb_keyboard_decode_pcap`
- USB 鼠标：`usb_mouse_render_pcap`
- WebShell 痕迹：`webshell_traffic_detect`
- 蓝牙传输：`bluetooth_obex_extract`

## 7. 文档 / 数据库 / 系统痕迹

Office：

1. `office_analyze`
2. `office_extract_text`
3. `office_relationships`
4. `office_extract_artifacts`

PDF：

1. `pdf_extract_text`
2. `pdf_extract_streams`

SQLite：

1. `sqlite_tables`
2. `sqlite_search`
3. `sqlite_query`
4. `sqlite_dump_blob`

系统痕迹：

- `linux_shadow_parse`
- `email_header_analyze`
- `ntfs_ads_list`

## 8. Crypto / RSA

对称加密：

- `crypto_block_decrypt`
- `crypto_rc4`
- `crypto_pkcs7_unpad`

RSA：

1. `rsa_small_e_attack`
2. `rsa_common_factor_attack`
3. `rsa_factordb_query`
4. `rsa_decrypt_with_factors`
