#!/usr/bin/env python3
"""Static + asset/evidence analyzer for MyHero zero-dimension texture upload failure.

Read-only over all game binaries, archives, configs, logs, and Frida evidence.
Writes a structured JSON report to artifacts/reports/gemini_zero_texture_image_20261128.json.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

WORKSPACE = Path(r"C:\Users\wangr\.t3\scratch\2026-11-27-f60ade6a")
TOOLS_DIR = WORKSPACE / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import probe_myhero_scene_assets as psa  # noqa: E402

LEGACY_DLL = WORKSPACE / "artifacts" / "myhero_client_extracted" / "app" / "EngineCore.dll"
V3_DIR = WORKSPACE / "artifacts" / "myhero_original_baseline_v3"
V3_DLL = V3_DIR / "EngineCore.dll"
REPORT_OUT = WORKSPACE / "artifacts" / "reports" / "gemini_zero_texture_image_20261128.json"

EXPECTED_DLL_SHA256 = "38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00"


class PEImage32:
    """Minimal pure-Python 32-bit PE helper with Capstone disassembly and IAT map."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        assert self.data[pe_off : pe_off + 4] == b"PE\x00\x00", "Not a PE file"
        num_sec = struct.unpack_from("<H", self.data, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", self.data, pe_off + 20)[0]
        self.image_base = struct.unpack_from("<I", self.data, pe_off + 24 + 28)[0]
        sec_off = pe_off + 24 + opt_size
        self.sections: list[dict[str, Any]] = []
        for i in range(num_sec):
            s = sec_off + i * 40
            name = self.data[s : s + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", self.data, s + 8)
            self.sections.append(
                {
                    "name": name,
                    "vaddr": vaddr,
                    "vsize": vsize,
                    "rptr": rptr,
                    "rsize": rsize,
                }
            )
        self.iat_map = self._parse_iat(pe_off)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)

    def va_to_off(self, va: int) -> int | None:
        rva = va - self.image_base
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + s["rsize"]:
                return s["rptr"] + (rva - s["vaddr"])
        return None

    def off_to_va(self, off: int) -> int | None:
        for s in self.sections:
            if s["rptr"] <= off < s["rptr"] + s["rsize"]:
                return self.image_base + s["vaddr"] + (off - s["rptr"])
        return None

    def _parse_iat(self, pe_off: int) -> dict[int, str]:
        imp_rva, _ = struct.unpack_from("<II", self.data, pe_off + 24 + 96 + 8)
        if not imp_rva:
            return {}
        out: dict[int, str] = {}
        off = self.va_to_off(self.image_base + imp_rva)
        if off is None:
            return out
        while True:
            orig_first, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", self.data, off)
            if orig_first == 0 and name_rva == 0:
                break
            dll_off = self.va_to_off(self.image_base + name_rva)
            if dll_off is None:
                break
            dll_name = self.data[dll_off : self.data.find(b"\x00", dll_off)].decode("ascii", "replace")
            t_rva = orig_first if orig_first else first_thunk
            t_off = self.va_to_off(self.image_base + t_rva)
            if t_off is not None:
                idx = 0
                while True:
                    val = struct.unpack_from("<I", self.data, t_off + idx * 4)[0]
                    if val == 0:
                        break
                    iat_va = self.image_base + first_thunk + idx * 4
                    if val & 0x80000000:
                        out[iat_va] = f"{dll_name}!ord_{val & 0xFFFF}"
                    else:
                        n_off = self.va_to_off(self.image_base + val + 2)
                        if n_off is not None:
                            fn = self.data[n_off : self.data.find(b"\x00", n_off)].decode("ascii", "replace")
                            out[iat_va] = f"{dll_name}!{fn}"
                    idx += 1
            off += 20
        return out

    def read_u32(self, va: int) -> int | None:
        off = self.va_to_off(va)
        if off is None or off + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, off)[0]

    def read_cstr(self, va: int, max_len: int = 160) -> str | None:
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, off + max_len)
        if end == -1:
            end = off + max_len
        bs = self.data[off:end]
        if bs and all(0x20 <= b < 0x7F or b in (9, 10, 13) for b in bs):
            return bs.decode("ascii")
        return None

    def disasm_one(self, va: int) -> dict[str, Any]:
        off = self.va_to_off(va)
        assert off is not None, f"VA {hex(va)} not mapped"
        ins = next(self.md.disasm(self.data[off : off + 16], va))
        entry: dict[str, Any] = {
            "va": f"0x{ins.address:08x}",
            "bytes": ins.bytes.hex(),
            "text": f"{ins.mnemonic} {ins.op_str}".strip(),
        }
        for m in re.finditer(r"0x(10[0-9a-f]{6})", ins.op_str):
            target = int(m.group(1), 16)
            if target in self.iat_map:
                entry["iat"] = self.iat_map[target]
            else:
                s = self.read_cstr(target, 120)
                if s is not None:
                    entry["string_ref"] = s
        return entry

    def verify_anchor(self, va: int, expected_prefix: str, role: str) -> dict[str, Any]:
        info = self.disasm_one(va)
        info["role"] = role
        info["verified"] = info["text"].startswith(expected_prefix)
        assert info["verified"], f"Anchor mismatch at {hex(va)}: got {info['text']!r}, expected prefix {expected_prefix!r}"
        return info


def inspect_dll_anchors(pe: PEImage32) -> dict[str, Any]:
    """Verify every instruction, string, and vtable anchor in EngineCore.dll."""
    anchors: dict[str, Any] = {}

    anchors["config_render_merge"] = {
        "string_render_va": "0x10876df0",
        "string_render": pe.read_cstr(0x10876DF0),
        "string_merge_va": "0x10877374",
        "string_merge": pe.read_cstr(0x10877374),
        "config_ini_path_ptr_va": "0x10984b08",
        "config_ini_path_va": f"0x{pe.read_u32(0x10984b08):08x}",
        "config_ini_path": pe.read_cstr(pe.read_u32(0x10984B08) or 0),
        "instructions": [
            pe.verify_anchor(0x1016E03A, "call 0x103344a0", "AppService::getSingleton()"),
            pe.verify_anchor(0x1016E043, "mov eax, dword ptr [edx + 0x50]", "AppService::getConfig() vtable slot +0x50"),
            pe.verify_anchor(0x1016E04D, "push 0x10877374", "arg2='merge'"),
            pe.verify_anchor(0x1016E054, "mov eax, dword ptr [edx + 0xc]", "Config::getInt() vtable slot +0x0c (0x10339360)"),
            pe.verify_anchor(0x1016E057, "push 0x10876df0", "arg1='render'"),
            pe.verify_anchor(0x1016E05C, "call eax", "Config::getInt('render','merge',0); returns at 0x1016e05e with EAX=merge flag"),
            pe.verify_anchor(0x1016E061, "test eax, eax", "check EAX != 0"),
            pe.verify_anchor(0x1016E063, "setne byte ptr [ebp - 0x19]", "store bMerge = (EAX != 0) on CSceneManager::createEntities stack"),
            pe.verify_anchor(0x1016E5F2, "cmp byte ptr [ebp - 0x19], bl", "per-entity check bMerge == 0"),
            pe.verify_anchor(0x1016E5F5, "je 0x1016e607", "merge==0 skips collectMergeEntity (0x101713f0)"),
            pe.verify_anchor(0x1016E5FE, "call 0x101713f0", "collectMergeEntity() when merge != 0"),
            pe.verify_anchor(0x1016E615, "call 0x1016e730", "normal entity creation (SceneManager::createEntity + attachObject)"),
            pe.verify_anchor(0x1016E679, "cmp byte ptr [ebp - 0x19], bl", "post-loop check bMerge == 0"),
            pe.verify_anchor(0x1016E67C, "je 0x1016e68a", "merge==0 skips MergeMesh (0x1016eef0)"),
            pe.verify_anchor(0x1016E685, "call 0x1016eef0", "CSceneManager::MergeMesh()"),
        ],
        "config_vtable_0x107d3a28": {
            "load_vt00": f"0x{pe.read_u32(0x107d3a28):08x}",
            "getInt_vt0c": f"0x{pe.read_u32(0x107d3a28 + 0x0c):08x}",
            "load_uses_GetPrivateProfileStringA": pe.verify_anchor(
                0x10338570, "call dword ptr [0x107d10e0]", "IAT KERNEL32!GetPrivateProfileStringA in Config::load (0x103384f0)"
            ),
            "getInt_cache_note": (
                "Config::getInt (0x10339360) queries only the in-memory std::map at Config+0x04 "
                "(with lowercase fallback via std::transform at 0x10339589, matching [Render] in config.ini). "
                "Disk INI is loaded at startup by Config::vt+0x00 (0x103384f0); createEntities reads the cached value per scene."
            ),
        },
    }

    anchors["scene_merge_zero_atlas_bug"] = {
        "strings": {
            "0x108773d4": pe.read_cstr(0x108773D4),
            "0x108773e8": pe.read_cstr(0x108773E8),
            "0x108773f0": pe.read_cstr(0x108773F0),
            "0x10877414": pe.read_cstr(0x10877414),
        },
        "instructions": [
            pe.verify_anchor(0x101715CB, "call edx", "collectMergeEntity: MaterialManager::getByName(submesh->getMaterialName())"),
            pe.verify_anchor(0x10171639, "test ecx, ecx", "collectMergeEntity: check Material* == NULL"),
            pe.verify_anchor(0x1017163B, "jne 0x10171676", "if non-null inspect techniques/passes/texture_unit"),
            pe.verify_anchor(0x10171671, "jmp 0x1017193c", "BUG: when Material* == NULL, DOES NOT return false; continues loop leaving texName='' and texWidth/texHeight uninitialized"),
            pe.verify_anchor(0x10171CE3, "mov al, 1", "collectMergeEntity returns true even when all submesh materials were missing"),
            pe.verify_anchor(0x1016EC15, "call 0x10169470", "addMergeEntity: construct temporary MergeGroup with zeroed 128x128 occupancy grid"),
            pe.verify_anchor(0x1016EC2E, "call 0x1017d490", "addMergeEntity: push_back new MergeGroup into m_mergeGroups BEFORE calling allocRect"),
            pe.verify_anchor(0x1016ECEF, "mov eax, dword ptr [edi + 0x94]", "addMergeEntity: read uninitialized texHeight"),
            pe.verify_anchor(0x1016ECFA, "mov ecx, dword ptr [edi + 0x90]", "addMergeEntity: read uninitialized texWidth"),
            pe.verify_anchor(0x1016ED01, "call 0x10171da0", "addMergeEntity: call MergeGroup::allocRect(group, &outPos, w=ecx, h=eax)"),
            pe.verify_anchor(0x1016ED08, "je 0x1016ed2f", "BUG: if allocRect returns false (e.g. garbage w/h > 1024), leaves newly inserted empty zero-grid MergeGroup in m_mergeGroups"),
            pe.verify_anchor(0x10171DA6, "shr eax, 3", "allocRect: hBlocks = texHeight >> 3 (0 if texHeight < 8 -> skips marking any cell and returns true!)"),
            pe.verify_anchor(0x10171DAE, "shr esi, 3", "allocRect: wBlocks = texWidth >> 3 (0 if texWidth < 8 -> skips marking any cell and returns true!)"),
            pe.verify_anchor(0x10171DB3, "cmp ebx, 0x80", "allocRect: rejects hBlocks > 128 (texHeight > 1024) by returning false"),
            pe.verify_anchor(0x10171F1E, "lea esi, [ebx*8]", "calcAtlasSize (0x10171ec0): maxCol * 8 -> 0 when grid is all-zero"),
            pe.verify_anchor(0x1016F369, "push 0x108773d4", "MergeMesh: format 'MergeMeshMat_%s_%u'"),
            pe.verify_anchor(0x1016F3C1, "call 0x10171ec0", "MergeMesh: compute atlas (w,h) -> (0.0f, 0.0f)"),
            pe.verify_anchor(0x1016F3E3, "call 0x103eb930", "MergeMesh: FreeImage_Allocate(0, 0, 32, 0, 0, 0) -> returns valid 0x0 32bpp FIBITMAP*"),
            pe.verify_anchor(0x1016F7C6, "push 0x108773e8", "MergeMesh: collision suffix '%s-%X' (explains MergeMeshMat_ready_leyuan_0-402)"),
            pe.verify_anchor(0x1016F811, "call 0x103f23f0", "MergeMesh: Ogre::Image::load(void* fibitmap) -> width=0, height=0, depth=1, mipmaps=0, format=12 (PF_A8R8G8B8)"),
            pe.verify_anchor(0x1016F849, "call edx", "MergeMesh: TextureManager::loadImage -> Texture::_loadImages (0x10700950)"),
            pe.verify_anchor(0x102EA48D, "call 0x105908b6", "D3D9HardwarePixelBuffer::blitFromMemory -> D3DXLoadSurfaceFromMemory (returns E_FAIL 0x80004005 on 0x0 srcRect vs 1x1 clamped D3D9 surface)"),
            pe.verify_anchor(0x1016AF50, "call 0x1016dff0", "CSceneManager::createScene calls createEntities; catch at 0x1016b0a3 aborts scene load with 'oSceneLoader: Error while loading entities'"),
        ],
    }

    anchors["normal_dds_fast_path"] = {
        "instructions": [
            pe.verify_anchor(0x102E3219, "push 0x10896e00", "D3D9Texture::_loadNormTex (0x102e31e0) checks extension 'dds'"),
            pe.verify_anchor(0x102E3319, "call 0x1058e3ca", "D3DXCreateTextureFromFileInMemoryEx fast path (bypasses Ogre::Image::load and Texture::_loadImages)"),
        ]
    }

    anchors["data_archive_script_discovery_failure"] = {
        "data_archive_vtable_0x1087d788": {
            "find_vt1c": f"0x{pe.read_u32(0x1087d788 + 0x1c):08x}",
            "findFileInfo_vt28": f"0x{pe.read_u32(0x1087d788 + 0x28):08x}",
        },
        "instructions": [
            pe.verify_anchor(0x101CBBAA, "mov eax, dword ptr [edx + 0x1c]", "DataArchive::find (0x101cb9f0) calls PackageService::vt+0x1c (0x10004460)"),
            pe.verify_anchor(0x101CBE14, "mov eax, dword ptr [edx + 0x1c]", "DataArchive::findFileInfo (0x101cbc40) calls PackageService::vt+0x1c (0x10004460)"),
            pe.verify_anchor(0x1000456F, "mov ecx, dword ptr [esi + 0xf8]", "PackageService::vt+0x1c reads end of suffix/names std::vector<std::string>"),
            pe.verify_anchor(0x10004575, "sub ecx, dword ptr [esi + 0xf4]", "size_bytes = end - begin (element stride 0x1c = 28B)"),
            pe.verify_anchor(0x10004593, "je 0x10004636", "when Data.index.txt has names=(), vector size==0 -> immediately returns empty list for *.material/*.effect/*.particle"),
        ],
    }

    anchors["resources_cfg_and_filesystem_archive"] = {
        "filesystem_archive_vtable_0x107e8fe4": {
            "open_vt10": f"0x{pe.read_u32(0x107e8fe4 + 0x10):08x}",
            "find_vt1c": f"0x{pe.read_u32(0x107e8fe4 + 0x1c):08x}",
            "exists_vt20": f"0x{pe.read_u32(0x107e8fe4 + 0x20):08x}",
            "findFileInfo_vt28": f"0x{pe.read_u32(0x107e8fe4 + 0x28):08x}",
        },
        "instructions": [
            pe.verify_anchor(0x101C1C99, "push 0x1087d0fc", "startup checks [Download]/IsUsePack"),
            pe.verify_anchor(0x101C1D22, "push 0x10854d7c", "if IsUsePack!=0: mounts 'Resource.data' as type 'Data' in 'General'"),
            pe.verify_anchor(0x101C1DDE, "push 0x1087d10c", "UNCONDITIONALLY (even when IsUsePack==1) loads '.\\resources.cfg' and adds all FileSystem locations (including './resource' -> 'General')"),
            pe.verify_anchor(0x103D6C4F, "call 0x103d6780", "ResourceGroupManager::parseResourceGroupScripts calls findResourceFileInfo(group, '*.material', false)"),
            pe.verify_anchor(0x103D694A, "mov edx, dword ptr [edx + 0x28]", "findResourceFileInfo invokes archive->findFileInfo (vt+0x28) on EVERY archive in General (Data AND FileSystem)"),
            pe.verify_anchor(0x10455A7F, "call 0x10455140", "FileSystemArchive::find (0x104559d0) -> FileSystemArchive::findFiles (0x10455140)"),
            pe.verify_anchor(0x10455B4F, "call 0x10455140", "FileSystemArchive::findFileInfo (0x10455aa0) -> FileSystemArchive::findFiles (0x10455140)"),
            pe.verify_anchor(0x10455254, "call 0x1037640e", "FileSystemArchive::findFiles -> CRT _findfirst (0x1037640e -> KERNEL32!FindFirstFileA at 0x1037645e)"),
            pe.verify_anchor(0x1045533F, "call 0x1037653e", "FileSystemArchive::findFiles -> CRT _findnext (0x1037653e -> KERNEL32!FindNextFileA at 0x10376597)"),
            pe.verify_anchor(0x10455463, "call 0x10376380", "FileSystemArchive::findFiles -> CRT _findclose (0x10376380 -> KERNEL32!FindClose at 0x10376388)"),
            pe.verify_anchor(0x1037645E, "call dword ptr [", "CRT _findfirst -> KERNEL32!FindFirstFileA"),
            pe.verify_anchor(0x10376597, "call dword ptr [", "CRT _findnext -> KERNEL32!FindNextFileA"),
            pe.verify_anchor(0x10376388, "call dword ptr [", "CRT _findclose -> KERNEL32!FindClose"),
        ],
    }
    assert anchors["resources_cfg_and_filesystem_archive"]["instructions"][-3].get("iat") == "KERNEL32.dll!FindFirstFileA"
    assert anchors["resources_cfg_and_filesystem_archive"]["instructions"][-2].get("iat") == "KERNEL32.dll!FindNextFileA"
    assert anchors["resources_cfg_and_filesystem_archive"]["instructions"][-1].get("iat") == "KERNEL32.dll!FindClose"

    anchors["script_compiler_and_parser_hazard"] = {
        "instructions": [
            pe.verify_anchor(0x1046EB8C, "push 0x107ebdfc", "ScriptCompilerManager registers '*.material' pattern"),
            pe.verify_anchor(0x1046DAE8, "call 0x104ca2f0", "ScriptCompiler::compile calls ScriptParser::parse(tokens) on ENTIRE file BEFORE compiling any material AST"),
            pe.verify_anchor(0x1046DB03, "call 0x1046d150", "ScriptCompiler::compile(ConcreteNodeListPtr) only runs if ScriptParser::parse succeeds without throwing"),
            pe.verify_anchor(0x104CA7EF, "push 0x107f5d34", "ScriptParser::parse formats 'unexpected token' error (OgreScriptParser.cpp:483)"),
            pe.verify_anchor(0x104CA86D, "push 0x1e3", "OgreScriptParser.cpp line 483"),
            pe.verify_anchor(0x104CA8A2, "call 0x10374208", "_CxxThrowException(Ogre::Exception) — aborts parsing the whole .material file on an unmatched top-level '}'"),
        ]
    }

    return anchors


def audit_baseline_v3() -> dict[str, Any]:
    """Audit baseline_v3 configs, logs, Data.index.txt, scenes, and rid249."""
    cfg_text = (V3_DIR / "config.ini").read_bytes().decode("gb18030", "replace")
    merge_lines = [
        {"line": idx, "text": ln.strip()}
        for idx, ln in enumerate(cfg_text.splitlines(), 1)
        if "merge" in ln.lower() or "isusepack" in ln.lower()
    ]

    res_cfg_text = (V3_DIR / "resources.cfg").read_bytes().decode("gb18030", "replace")
    general_fs_resource_present = any(
        ln.strip().lower() == "filesystem=./resource" for ln in res_cfg_text.splitlines()
    )

    log_path = V3_DIR / "core_261128164025419.log"
    log_lines = log_path.read_bytes().decode("gb18030", "replace").splitlines()
    log_highlights = []
    for idx, ln in enumerate(log_lines, 1):
        if (
            "Added resource location './resource' of type 'FileSystem' to resource group 'General'" in ln
            or "Resource.data' of type 'Data' to resource group 'General'" in ln
            or "Parsing scripts for resource group " in ln
            or "Finished parsing scripts for resource group " in ln
            or "Error while loading entities" in ln
            or "D3DXLoadSurfaceFromMemory" in ln
        ):
            log_highlights.append({"line": idx, "text": ln})

    arc = psa.PairedArchive(V3_DIR / "Resource.data", V3_DIR / "Data.index.txt")
    try:
        doc = arc.pidx.document
        data_index_summary = {
            "entry_count": len(doc.entries),
            "names_tuple_len": len(doc.names),
            "optional_section_present": bool(doc.optional_section_present),
            "optional_map_len": len(doc.optional_map),
            "distinct_group_ids": sorted({e.group_id for e in doc.entries})[:10],
        }

        # Inspect rid249 (0a98f5c4:1d5b3e77)
        rec249, ent249 = arc.records[249], arc.entries[249]
        raw249 = arc.read_record(rec249, ent249)
        text249 = raw249.decode("gb18030", "replace")
        lines249 = text249.splitlines()

        mat_line_map: dict[str, list[int]] = {}
        for idx, ln in enumerate(lines249, 1):
            m = re.match(r"^\s*material\s+([^\s:{]+)", ln)
            if m:
                mat_line_map.setdefault(m.group(1), []).append(idx)

        depth = 0
        brace_anomalies = []
        for idx, ln in enumerate(lines249, 1):
            s = ln.split("//", 1)[0].strip()
            if not s:
                continue
            if re.match(r"^material\s+", s) and depth != 0:
                brace_anomalies.append({"line": idx, "kind": "material_at_nonzero_depth", "depth": depth, "text": s[:80]})
                depth = 0
            for ch in s:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth < 0:
                        brace_anomalies.append({"line": idx, "kind": "extra_close_brace", "depth": depth, "text": s[:80]})
                        depth = 0
        final_unclosed_depth = depth

        first_anom_line = brace_anomalies[0]["line"] if brace_anomalies else len(lines249) + 1

        # Inspect square.osm and ready_leyuan.osm
        scenes_summary: dict[str, Any] = {}
        parsed_mats, mat_files = psa.parse_all_materials(arc)
        for scene_name in ["square.osm", "ready_leyuan.osm"]:
            hit = arc.read_by_name(scene_name)
            assert hit is not None, f"Missing {scene_name}"
            sc_text = hit[2].decode("gb18030", "replace")
            mesh_names = sorted(set(re.findall(r'filename="([^"]+\.mesh)"', sc_text, re.I)))
            ent_count = len(re.findall(r"<entity\b", sc_text, re.I))
            missing_meshes = []
            scene_mats: set[str] = set()
            for mname in mesh_names:
                mhit = arc.read_by_name(mname)
                if mhit is None:
                    missing_meshes.append(mname)
                    continue
                minfo = psa.inspect_mesh_bytes(mname, mhit[2])
                for sm in minfo.get("submeshes", []):
                    if sm.get("material"):
                        scene_mats.add(sm["material"])

            in_rid249 = sorted(m for m in scene_mats if m in mat_line_map)
            missing_from_rid249 = sorted(m for m in scene_mats if m not in mat_line_map)
            before_anom = sorted(m for m in in_rid249 if min(mat_line_map[m]) < first_anom_line)
            after_anom = sorted(m for m in in_rid249 if min(mat_line_map[m]) >= first_anom_line)

            # Check DDS textures referenced by scene materials in rid249
            tex_names: set[str] = set()
            for m in in_rid249:
                pm = parsed_mats.get(m)
                if not pm:
                    continue
                for te in pm.get("tex_entries", []):
                    tok = te["raw"].split()[0]
                    if tok:
                        tex_names.add(tok)
            dds_ok = 0
            dds_bad = []
            tex_missing = []
            for tname in sorted(tex_names):
                thit = arc.read_by_name(tname)
                if thit is None:
                    tex_missing.append(tname)
                    continue
                tinfo = psa.inspect_dds(thit[2]) if tname.lower().endswith(".dds") else {"anomalies": []}
                if tinfo.get("anomalies"):
                    dds_bad.append({"name": tname, "anomalies": tinfo["anomalies"]})
                else:
                    dds_ok += 1

            scenes_summary[scene_name] = {
                "entity_count": ent_count,
                "unique_meshes": len(mesh_names),
                "missing_meshes": missing_meshes,
                "unique_materials": len(scene_mats),
                "materials_in_rid249": len(in_rid249),
                "materials_missing_from_rid249": missing_from_rid249,
                "materials_before_first_rid249_brace_error": len(before_anom),
                "materials_after_first_rid249_brace_error": len(after_anom),
                "sample_materials_after_brace_error": [
                    {"name": m, "lines": mat_line_map[m][:2]} for m in after_anom[:8]
                ],
                "referenced_textures": len(tex_names),
                "textures_ok": dds_ok,
                "textures_missing": tex_missing,
                "textures_bad": dds_bad,
            }

        # Count script-like records in Resource.data
        script_counts = {"material": 0, "particle_system": 0, "effect": 0, "compositor": 0, "program": 0}
        for r, e in zip(arc.records, arc.entries):
            if r.c3_uncompressed_size > 10 * 1024 * 1024 or r.c3_uncompressed_size < 12:
                continue
            try:
                b = arc.read_record(r, e)
            except Exception:
                continue
            head = b[:256].lstrip()
            if head.startswith(b"material ") or b"\nmaterial " in head or b"\r\nmaterial " in head:
                script_counts["material"] += 1
            elif head.startswith(b"particle_system "):
                script_counts["particle_system"] += 1
            elif head.startswith(b"effect ") or head.startswith(b"Effect "):
                script_counts["effect"] += 1
            elif head.startswith(b"compositor "):
                script_counts["compositor"] += 1
            elif head.startswith(b"vertex_program ") or head.startswith(b"fragment_program "):
                script_counts["program"] += 1

        rid249_audit = {
            "record_id": 249,
            "key": f"{rec249.c0_key_hi:08x}:{rec249.c1_key_lo:08x}",
            "uncompressed_size": len(raw249),
            "line_count": len(lines249),
            "total_material_headers": sum(len(v) for v in mat_line_map.values()),
            "unique_material_names": len(mat_line_map),
            "duplicate_material_name_count": sum(1 for v in mat_line_map.values() if len(v) > 1),
            "parsed_by_probe_count": len(parsed_mats),
            "material_script_records_in_archive": len(mat_files),
            "brace_anomalies": brace_anomalies,
            "anomaly_context_L13152_13165": lines249[13151:13165],
            "eof_unclosed_brace_depth": final_unclosed_depth,
            "eof_last_16_nonempty_lines": [ln for ln in lines249 if ln.strip()][-16:],
        }
    finally:
        arc.close()

    return {
        "config_ini_relevant_lines": merge_lines,
        "resources_cfg_has_general_filesystem_resource": general_fs_resource_present,
        "core_log_highlights": log_highlights,
        "data_index_summary": data_index_summary,
        "resource_data_script_record_counts": script_counts,
        "rid249_audit": rid249_audit,
        "scenes_summary": scenes_summary,
    }


def summarize_runtime_evidence() -> dict[str, Any]:
    """Summarize existing Frida runtime reports without running Frida."""
    rep_dir = WORKSPACE / "artifacts" / "reports"
    out: dict[str, Any] = {}
    for name in [
        "myhero_texture_upload_runtime_20261128_v1.json",
        "myhero_texture_upload_runtime_20261128_v2.json",
        "myhero_texture_upload_runtime_20261128_v3.json",
        "myhero_material_inventory_runtime_20261128.json",
    ]:
        p = rep_dir / name
        if not p.exists():
            continue
        obj = json.loads(p.read_text(encoding="utf-8"))
        msgs = obj.get("normalized_result", {}).get("messages", [])
        payloads = [m.get("payload") for m in msgs if isinstance(m, dict) and m.get("payload")]
        out[name] = {
            "message_count": len(msgs),
            "events": [pl.get("event") for pl in payloads if isinstance(pl, dict)][:12],
        }
        if name.endswith("v3.json"):
            zero_imgs = [
                {
                    "name": pl.get("texture_name"),
                    "img_w": pl.get("image_width"),
                    "img_h": pl.get("image_height"),
                    "img_fmt": pl.get("image_format"),
                    "img_mips": pl.get("image_num_mipmaps"),
                }
                for pl in payloads
                if isinstance(pl, dict) and pl.get("image_width") == 0
            ]
            out[name]["zero_dimension_uploads"] = zero_imgs[:10]
        elif name.endswith("inventory_runtime_20261128.json") and payloads:
            pl = payloads[0]
            out[name]["material_count"] = pl.get("count")
            out[name]["wanted"] = pl.get("wanted")
            out[name]["has_merge_templates"] = (
                "MergeMeshShadowTemplate" in (pl.get("sample") or [])
                and "MergeMeshNoShadowTemplate" in (pl.get("sample") or [])
            )
    return out


def main() -> int:
    legacy_pe = PEImage32(LEGACY_DLL)
    v3_sha = hashlib.sha256(V3_DLL.read_bytes()).hexdigest()
    assert legacy_pe.sha256 == EXPECTED_DLL_SHA256, f"Unexpected legacy DLL SHA256: {legacy_pe.sha256}"
    assert v3_sha == EXPECTED_DLL_SHA256, f"v3 DLL mismatch: {v3_sha}"

    dll_anchors = inspect_dll_anchors(legacy_pe)
    v3_audit = audit_baseline_v3()
    runtime_summary = summarize_runtime_evidence()

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "subject": "MyHero EngineCore.dll zero-dimension MergeMesh texture upload & missing General scripts root cause",
        "binary_identity": {
            "legacy_dll": str(LEGACY_DLL),
            "v3_dll": str(V3_DLL),
            "sha256": legacy_pe.sha256,
            "matches_v3": v3_sha == legacy_pe.sha256,
            "image_base": f"0x{legacy_pe.image_base:08x}",
        },
        "executive_summary": {
            "common_root_cause": (
                "Experimental baseline_v3/Data.index.txt has an empty suffix/name table (names=(), "
                "optional_section_present=False, group_id=0 for all 6426 records). When Ogre parses "
                "resource group 'General' at startup, DataArchive::findFileInfo('*.material') delegates "
                "to PackageService::vt+0x1c (0x10004460), which immediately returns empty because "
                "[esi+0xf4]==[esi+0xf8] (0x10004593). Consequently ZERO scripts are parsed for 'General' "
                "(both the 1755-material script rid249 and the 325 .effect scripts are skipped). "
                "MaterialManager is left with only the 29 Bootstrap/Core materials. When loading square.osm "
                "or ready_leyuan.osm with [Render]/merge=1, CSceneManager::collectMergeEntity (0x101713f0) "
                "encounters NULL Material* for every scene submesh, fails to reject the entity (bug at "
                "0x10171635..0x10171671), and passes texName='' + uninitialized texWidth/texHeight into "
                "addMergeEntity (0x1016e9b0). addMergeEntity unconditionally inserts a zero-grid MergeGroup "
                "into m_mergeGroups before calling allocRect (0x10171da0); whether uninitialized w/h are <8 "
                "(shr 3 == 0, marks 0 cells, returns true) or >1024 (returns false without popping the empty "
                "MergeGroup), the group's 128x128 occupancy grid stays all-zero. MergeMesh (0x1016eef0) then "
                "calls calcAtlasSize (0x10171ec0) -> (0,0) -> FreeImage_Allocate(0,0,32) -> Image::load(void*) "
                "-> Texture::_loadImages (0x10700950) -> D3DXCreateTexture clamps 0x0 to 1x1 -> "
                "D3DXLoadSurfaceFromMemory fails with E_FAIL (0x80004005) on 0x0 srcRect -> "
                "CSceneManager::createScene aborts entity loading ('oSceneLoader: Error while loading entities')."
            ),
            "loose_material_supported_by_engine": True,
            "critical_warning_for_raw_rid249_drop": (
                "YES, FileSystemArchive::find/findFileInfo (0x104559d0 / 0x10455aa0 -> 0x10455140 -> "
                "Win32 FindFirstFileA/FindNextFileA) DOES natively discover loose *.material files in "
                "./resource/ because startup (0x101c1dde) unconditionally loads resources.cfg (mounting "
                "FileSystem=./resource to 'General') even when IsUsePack=1. HOWEVER, DO NOT drop rid249 "
                "raw bytes unmodified without checking/fixing 2 syntax defects: rid249 has an extra '}' at "
                "line 13159/13164 (material Smoke_fire) AND an unclosed material block at EOF (line 264012..264027, "
                "material ziti_kuang1, 4 '{' vs 3 '}'). Because EngineCore.dll parses '*.material' via Ogre 1.6 "
                "ScriptCompilerManager (0x1046eb8d) -> ScriptCompiler::compile (0x1046dae8) -> "
                "ScriptParser::parse (0x104ca2f0), hitting the unmatched '}' at line 13164 throws Ogre::Exception "
                "'unexpected token' at OgreScriptParser.cpp:483 (0x104ca8a2) BEFORE ScriptCompiler translates ANY "
                "material in the file — aborting registration of all materials in that file (including all scene "
                "materials after line 13164)."
            ),
        },
        "verified_byte_anchors": dll_anchors,
        "baseline_v3_audit": v3_audit,
        "runtime_evidence_summary": runtime_summary,
        "causal_chain_step_by_step": [
            {
                "step": 1,
                "status": "verified_static_and_asset",
                "detail": "baseline_v3/Data.index.txt has 6426 entries with group_id=0 and empty names=() / optional_section_present=False.",
            },
            {
                "step": 2,
                "status": "verified_static_and_log",
                "detail": "At startup, ResourceGroupManager::parseResourceGroupScripts('General') queries every archive in General via vt+0x28 (findFileInfo). DataArchive::findFileInfo (0x101cbc40) -> PackageService::vt+0x1c (0x10004460) sees [esi+0xf4]==[esi+0xf8] (0x10004593) and returns empty. FileSystem=./resource currently has no loose *.material. Result: core.log shows 0 scripts parsed for General (Bootstrap parses 10+ scripts from core.dat).",
            },
            {
                "step": 3,
                "status": "verified_runtime",
                "detail": "MaterialManager retains only 29 Bootstrap/Core materials (including MergeMeshShadowTemplate and MergeMeshNoShadowTemplate), missing all 1755 rid249 materials (and EffectManager misses the 325 .effect scripts -> Effect_Error cascade).",
            },
            {
                "step": 4,
                "status": "verified_static_and_runtime",
                "detail": "When entering square.osm or ready_leyuan.osm, CSceneManager::createEntities (0x1016dff0) reads [render]/merge from Config's startup-cached in-memory map (0x1016e05e -> 0x10339360). With merge=1, collectMergeEntity (0x101713f0) gets NULL Material* for scene submeshes, skips them without returning false (0x10171635..0x10171671), and returns true with texName='' and uninitialized texWidth/texHeight.",
            },
            {
                "step": 5,
                "status": "verified_static",
                "detail": "addMergeEntity (0x1016e9b0) pushes a zero-grid MergeGroup onto m_mergeGroups (0x1016ec2e) before calling allocRect (0x10171da0 at 0x1016ed01). If uninitialized w/h < 8, shr 3 == 0 marks 0 cells and succeeds; if > 1024, allocRect fails but the empty zero-grid MergeGroup remains in m_mergeGroups. Either way, calcAtlasSize (0x10171ec0) outputs (0.0f, 0.0f).",
            },
            {
                "step": 6,
                "status": "verified_static_and_runtime",
                "detail": "MergeMesh (0x1016eef0) calls FreeImage_Allocate(0,0,32) (0x1016f3e3) -> Image::load(void*) (0x1016f811) -> Texture::_loadImages (0x10700950). D3DXCreateTexture clamps 0x0 to 1x1, then blitFromMemory (0x102ea280) calls D3DXLoadSurfaceFromMemory with srcRect=[0,0,0,0], srcPitch=0, destRect=[0,0,1,1] -> E_FAIL (0x80004005). createScene catches the exception (0x1016b0a3) and aborts loading the rest of the scene.",
            },
            {
                "step": 7,
                "status": "verified_static_and_runtime",
                "detail": "When [render]/merge=0 (verified by root zeroing EAX at 0x1016e05e), createEntities takes 0x1016e5f5 -> 0x1016e615 (normal entity creation 0x1016e730) and skips MergeMesh (0x1016e67c). Geometry loads completely, but because scene materials are still unregistered, Ogre falls back to BaseWhite (all-white untextured geometry).",
            },
        ],
        "unknowns_and_unverified_downstream": [
            "Downstream FreeImage DDS decoding inside MergeMesh (0x1016f526..0x1016f596: event 0x48f -> FreeImage_OpenMemory -> FreeImage_GetFileTypeFromMemory -> FreeImage_LoadFromMemory -> FreeImage_ConvertTo32Bits -> FreeImage_Paste) has NOT yet been runtime-tested with real registered materials; if FreeImage 3.13.1 fails to decode any DXT1/DXT5 DDS into 32bpp, MergeMesh could still fail or render blank tiles even after materials are registered (whereas merge=0 uses D3D9Texture::_loadNormTex's native D3DXCreateTextureFromFileInMemoryEx fast path at 0x102e3319, which bypasses FreeImage).",
            "Whether any duplicate material names in rid249 (e.g. Bone06_mesh_material repeated 21x) emit non-fatal 'duplicate object override' compiler warnings (0x104637d5) vs errors in Ogre 1.6 ScriptCompiler has not been runtime-verified yet (static code at 0x104637d5 maps it to ScriptCompiler error string 'duplicate object override' which logs and skips the duplicate rather than throwing, unlike ScriptParser's unmatched '}' throw at 0x104ca8a2).",
            "ready_leyuan.osm references '_SkyMaterial/SkyBox' which is absent from rid249 (1 of 35 materials); its impact is limited to skybox fallback unless defined in another missing script.",
            "Effect_Error template missing warnings are a parallel consequence of the same Data.index.txt empty names=() root cause (325 .effect records exist in Resource.data and are similarly skipped by DataArchive::findFileInfo('*.effect')).",
            "Original filename of rid249 (key 0a98f5c4:1d5b3e77) remains unknown, though for loose FileSystemArchive loading any '*.material' filename in ./resource/ is accepted.",
        ],
        "minimal_verifiable_fix_directions": [
            {
                "priority": 1,
                "action": "Drop sanitized rid249 as ./resource/myhero_recovered_scene.material (fixing line 13159 extra '}' in material Smoke_fire and appending the missing closing '}' for EOF material ziti_kuang1 — or first testing a minimal subset/sanitized full file) and verify core.log shows 'Parsing script myhero_recovered_scene.material' with no ScriptParser exception.",
                "why": "Directly tests FileSystemArchive::findFileInfo('*.material') registration into 'General' without touching Data.index.txt or EngineCore.dll, and avoids the ScriptParser::parse throw at OgreScriptParser.cpp:483 (0x104ca8a2).",
            },
            {
                "priority": 2,
                "action": "Test BOTH merge=0 (fast D3DXCreateTextureFromFileInMemoryEx DDS path, zero FreeImage risk) and merge=1 (MergeMesh atlas path) once materials are registered in MaterialManager.",
                "why": "Separates material-registration recovery from any secondary FreeImage DDS/atlas issue inside MergeMesh (0x1016f545..0x1016f590). Remember config.ini [Render]/merge is cached at startup (0x103384f0), so disk edits require client restart.",
            },
            {
                "priority": 3,
                "action": "Long-term structural fix: populate Data.index.txt's optional suffix/names table ('.material', '.effect', '.particle', etc.) and per-entry group_id mappings in the index builder so DataArchive::find/findFileInfo discovers scripts natively inside Resource.data without loose files.",
                "why": "Fixes both the 1755 materials (rid249) and the 325 .effect scripts (Effect_Error) at the single structural root cause.",
            },
        ],
    }

    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"OK: wrote {REPORT_OUT}")
    print(f"DLL SHA256 verified: {legacy_pe.sha256}")
    print(f"rid249: {v3_audit['rid249_audit']['total_material_headers']} headers / {v3_audit['rid249_audit']['unique_material_names']} unique, anomalies={v3_audit['rid249_audit']['brace_anomalies']}, eof_depth={v3_audit['rid249_audit']['eof_unclosed_brace_depth']}")
    for sc, info in v3_audit["scenes_summary"].items():
        print(f"  {sc}: entities={info['entity_count']} meshes={info['unique_meshes']} mats={info['unique_materials']} (in_rid249={info['materials_in_rid249']}, before_L13164={info['materials_before_first_rid249_brace_error']}, after_L13164={info['materials_after_first_rid249_brace_error']}, missing={info['materials_missing_from_rid249']}) tex_ok={info['textures_ok']}/{info['referenced_textures']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
