# 交付物 ①：全量文件清册与覆盖统计

> **只读声明**：本清册由 `scripts/01_build_inventory.py` 只读扫描生成，未启动客户端、未连服、未修改任何客户端原件或现有服务端。

## 1. 分版本语料库覆盖总览（不混用来源）

| 版本标识 (`corpus_version`) | 说明 | 磁盘文件数 | 总字节数 | 与前序版本同哈希数 | 解析状态分布 |
|---|---|---:|---:|---:|---|
| `319_baseline` | 主基准：3.19 客户端校验副本（含 PDB/MAP/76表/150 Lua/2022-03-07 日志） | 11,028 | 704,845,167 | 1,616 | 部分解析:16 / 已解析:11012 |
| `319_friend2_diff` | 第二份 3.19 玩家客户端差异及 2024-10-25 日志副本（同版本主体与 319_baseline 共享哈希） | 56 | 178,592,402 | 52 | 部分解析:8 / 已解析:48 |
| `2013_extracted` | 2013 旧版解包副本（主提取源，含 2013 EngineCore.dll / Resource.data） | 25 | 129,556,545 | 14 | 已解析:15 / 部分解析:10 |
| `2013_sina_extracted` | 2013 旧版新浪镜像解包副本（对比参考源） | 23 | 132,131,546 | 16 | 部分解析:9 / 已解析:14 |
| `2013_v3_runtime_baseline` | 2013 v3 本地试验基线（含原始 Resource.data/Data.index.txt 及本地测试新增脚本/日志） | 564 | 146,910,268 | 80 | 部分解析:19 / 已解析:545 |

- **磁盘直接登记文件总数**：**11,696** 个（合计 **1,292,035,928** 字节）；另 `319_friend2` 原目录共有 **11,028** 个非隐私文件，其中 **0** 个与 `319_baseline` 逐字节 SHA-256 相同（已在 `myhero_friend2_20261214/comparison.csv` 核验），其 56 个差异/日志副本已单独登记在 `319_friend2_diff`。
- **全局跨版本完全同内容哈希组**：**125** 组（详见 `cross_version_dedup_summary.csv`）。

## 2. 归档包内部成员展开统计（`archive_members_expanded.csv`）

| 来源版本 | 归档相对路径 | 展开成员数 | 说明 |
|---|---|---:|---|
| `2013_extracted` | `app/resource/core.dat` | 37 | 完整展开并登记大小、键/CRC32、格式与状态 |
| `2013_v3_runtime_baseline` | `Resource.data` | 6,426 | 完整展开并登记大小、键/CRC32、格式与状态 |
| `319_baseline` | `resource/core.dat` | 38 | 完整展开并登记大小、键/CRC32、格式与状态 |
| `319_baseline` | `resource/table/tbl32.7z` | 76 | 完整展开并登记大小、键/CRC32、格式与状态 |

- **归档内展开成员总计**：**6,577** 条。

## 3. 全量文件实际格式分布（基于文件头魔数/结构，不凭扩展名）

| 实际识别格式 (`detected_format`) | 文件数 |
|---|---:|
| `OGRE_BINARY_MESH` | 3,798 |
| `DDS_TEXTURE` | 3,418 |
| `OGRE_MATERIAL` | 972 |
| `FAIRY_EFFECT` | 815 |
| `FAIRY_SKILL` | 436 |
| `XML_OGRE_SCENE` | 391 |
| `XML_JBO_MODEL` | 300 |
| `PNG_IMAGE` | 227 |
| `OGRE_BINARY_SKELETON` | 222 |
| `XML_MYGUI_LAYOUT` | 203 |
| `OGG_AUDIO` | 186 |
| `TGA_IMAGE` | 172 |
| `LUA_SOURCE` | 150 |
| `MYHERO_TBLX` | 76 |
| `CLIENT_RUNTIME_LOG` | 71 |
| `XML_UI_CONFIG` | 47 |
| `XML_SCENE_SHAPES` | 34 |
| `WIN_ANI_CURSOR` | 28 |
| `PE32_DLL` | 27 |
| `INI_CONFIG` | 21 |
| `JPEG_IMAGE` | 16 |
| `PE32_EXE` | 14 |
| `MYHERO_ANI_BIN` | 12 |
| `JSON_DATA` | 7 |
| `FLASH_SWF` | 6 |
| `TEXT_OTHER` | 6 |
| `MSVC_LINK_MAP` | 4 |
| `MSVC_PDB_MSF7` | 4 |
| `XOR_F1_ZIP` | 4 |
| `INI_SERVERLIST` | 3 |
| `HTML_DOC` | 3 |
| `MYHERO_RESOURCE_PACK` | 3 |
| `COFF_EXPORT_FILE` | 2 |
| `COFF_STATIC_LIB` | 2 |
| `UTF16_INI_TEXT` | 2 |
| `BMP_IMAGE` | 2 |
| `TRUETYPE_FONT` | 2 |
| `WIN_THUMBS_DB` | 1 |
| `7Z_ARCHIVE` | 1 |
| `PYTHON_SCRIPT` | 1 |
| `MYHERO_LZMA_DATA_INDEX` | 1 |
| `URL_SHORTCUT` | 1 |
| `WIN_MINIDUMP` | 1 |
| `PLAIN_TEXT` | 1 |
| `JSONL_LOG` | 1 |
| `INNO_UNINST_DAT` | 1 |
| `INNO_MESSAGES_BIN` | 1 |

## 4. 全量解析状态核对

| 解析状态 | 磁盘文件数 | 归档成员数 |
|---|---:|---:|
| **已解析** | 11,634 | 5,793 |
| **部分解析** | 62 | 784 |
| **格式未识别** | 0 | 0 |
| **读取失败** | 0 | 0 |
| **未取得** | 0 | 0 |

## 5. 产物索引
- 全量磁盘文件逐项清册：`01_file_inventory/file_inventory_all_versions.csv`
- 归档包展开成员清册：`01_file_inventory/archive_members_expanded.csv`
- 跨版本哈希去重映射：`01_file_inventory/cross_version_dedup_summary.csv`
- 未取得原始来源清册：`01_file_inventory/unobtained_sources.md`