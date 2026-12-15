#!/usr/bin/env python3
"""Authoritative 3.19 protocol & protobuf schema extractor from EngineCore.pdb / EngineCore.dll.

Read-only tool: NEVER modifies any client binary or asset.
Reads:
  - artifacts/myhero_319_baseline/EngineCore.pdb (TPI stream: all 691 C2S/S2C command structs,
    base template subcmd numbers, exact field offsets, primitive/array/nested types, enums)
  - artifacts/myhero_319_baseline/EngineCore.dll + EngineCore.map (all 11 embedded protobuf
    FileDescriptorProto descriptors for Item/Activity/UserData/Relation/Mail/QQ/Club/Quest/etc.)

Outputs:
  - artifacts/reports/myhero_319_protocol_spec.json  (complete machine-readable opcode dictionary)
  - artifacts/reports/myhero_319_protocol_summary.md (human-readable opcode catalog by family)
  - artifacts/reports/myhero_319_protos/*.proto      (reconstructed original .proto definitions)
"""
from __future__ import annotations

import collections
import json
import re
import struct
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "artifacts" / "myhero_319_baseline"
OUT_JSON = ROOT / "artifacts" / "reports" / "myhero_319_protocol_spec.json"
OUT_MD = ROOT / "artifacts" / "reports" / "myhero_319_protocol_summary.md"
OUT_PROTO_DIR = ROOT / "artifacts" / "reports" / "myhero_319_protos"

# Verified directly from EngineCore.dll 0x1012b310 (command::ParseCommand jump table)
# + EngineCore.pdb eGameEvent (0x0c6c..0x0c8c).
FAMILY_BASE_TO_ID: dict[str, int] = {
    "NetTickCommand": 0x00,
    "PlatformCommand": 0x01,
    "LoginCommand": 0x02,
    "CharacterCommand": 0x03,
    "SceneCommand": 0x04,
    "ChatCommand": 0x05,
    "ItemCommand": 0x06,
    "UserDataCommand": 0x07,
    "MagicCommand": 0x08,
    "NpcCommand": 0x09,
    "ClubCommand": 0x0A,
    "RelationCommand": 0x0D,
    "RoomCommand": 0x0E,
    "ActivityCommand": 0x0F,
    "MailCommand": 0x12,
    "HallCommand": 0x14,
    "MoneyCommand": 0x15,
    "QuestCommand": 0x16,
    "TaskCommand": 0x16,
    "MatchCommand": 0x17,
    "GuideCommand": 0x18,
    "QQCommand": 0x1A,
}

# CodeView built-in primitive types (T_*) -> (c_type, byte_size, py_struct_fmt)
PRIMITIVE_TYPES: dict[int, tuple[str, int, str]] = {
    0x0003: ("void", 0, ""),
    0x0010: ("int8", 1, "b"),
    0x0011: ("int16", 2, "h"),
    0x0012: ("int32", 4, "i"),
    0x0013: ("int64", 8, "q"),
    0x0020: ("uint8", 1, "B"),
    0x0021: ("uint16", 2, "H"),
    0x0022: ("uint32", 4, "I"),
    0x0023: ("uint64", 8, "Q"),
    0x0030: ("bool", 1, "?"),
    0x0040: ("float32", 4, "f"),
    0x0041: ("float64", 8, "d"),
    0x0068: ("int8", 1, "b"),
    0x0069: ("uint8", 1, "B"),
    0x0070: ("char", 1, "c"),
    0x0071: ("wchar", 2, "H"),
    0x0072: ("int16", 2, "h"),
    0x0073: ("uint16", 2, "H"),
    0x0074: ("int32", 4, "i"),
    0x0075: ("uint32", 4, "I"),
    0x0076: ("int64", 8, "q"),
    0x0077: ("uint64", 8, "Q"),
    0x0078: ("int32", 4, "i"),
    0x0079: ("uint32", 4, "I"),
}


# ---------------------------------------------------------------------------
# Part 1: CodeView PDB TPI Stream Parser
# ---------------------------------------------------------------------------
class PdbTpiParser:
    def __init__(self, pdb_path: Path) -> None:
        raw = pdb_path.read_bytes()
        pg, _, _npg, dsz, _, dmap = struct.unpack_from("<6I", raw, 32)
        blocks = struct.unpack_from(f"<{(dsz + pg - 1) // pg}I", raw, pg * dmap)
        directory = b"".join(raw[p * pg:(p + 1) * pg] for p in blocks)[:dsz]
        num_streams = struct.unpack_from("<I", directory, 0)[0]
        stream_sizes = struct.unpack_from(f"<{num_streams}I", directory, 4)
        off = 4 + 4 * num_streams
        tpi_bytes = b""
        for idx, ssz in enumerate(stream_sizes[:3]):
            npages = 0 if ssz == 0xFFFFFFFF else (ssz + pg - 1) // pg
            pages = struct.unpack_from(f"<{npages}I", directory, off)
            off += npages * 4
            if idx == 2:
                tpi_bytes = b"".join(raw[p * pg:(p + 1) * pg] for p in pages)[:ssz]

        _, pos, self.ti_min, self.ti_max, _ = struct.unpack_from("<5I", tpi_bytes, 0)
        self.records: dict[int, tuple[int, bytes]] = {}
        for ti in range(self.ti_min, self.ti_max):
            length, kind = struct.unpack_from("<HH", tpi_bytes, pos)
            self.records[ti] = (kind, tpi_bytes[pos + 4:pos + 2 + length])
            pos += 2 + length

        # Index full definitions by name (ignoring forward references prop & 0x80)
        self.struct_by_name: dict[str, int] = {}
        self.enum_by_name: dict[str, int] = {}
        for ti, (kind, buf) in self.records.items():
            if kind in (0x1504, 0x1505, 0x1506):  # LF_CLASS, LF_STRUCTURE, LF_UNION
                prop = struct.unpack_from("<H", buf, 2)[0]
                if not (prop & 0x80):
                    name = self._struct_header(kind, buf)[0]
                    self.struct_by_name[name] = ti
            elif kind == 0x1507:  # LF_ENUM
                prop = struct.unpack_from("<H", buf, 2)[0]
                if not (prop & 0x80):
                    name = buf[12:].split(b"\0", 1)[0].decode("ascii", "replace")
                    self.enum_by_name[name] = ti

    @staticmethod
    def _num(buf: bytes, p: int) -> tuple[int, int]:
        v = struct.unpack_from("<H", buf, p)[0]
        if v < 0x8000:
            return v, p + 2
        fmt = {
            0x8000: "b", 0x8001: "h", 0x8002: "H",
            0x8003: "i", 0x8004: "I", 0x8009: "q", 0x800A: "Q",
        }[v]
        return struct.unpack_from("<" + fmt, buf, p + 2)[0], p + 2 + struct.calcsize("<" + fmt)

    @staticmethod
    def _align4(buf: bytes, p: int) -> int:
        if p < len(buf) and buf[p] >= 0xF0:
            p += buf[p] & 0x0F
        return p

    def _struct_header(self, kind: int, buf: bytes) -> tuple[str, int, int, int]:
        if kind in (0x1504, 0x1505):  # LF_CLASS / LF_STRUCTURE
            _cnt, prop, fti, _drv, _vsh = struct.unpack_from("<HHIII", buf, 0)
            size, p = self._num(buf, 16)
        elif kind == 0x1506:  # LF_UNION
            _cnt, prop, fti = struct.unpack_from("<HHI", buf, 0)
            size, p = self._num(buf, 8)
        else:
            return ("", 0, 0, 0)
        name = buf[p:].split(b"\0", 1)[0].decode("ascii", "replace")
        return name, size, prop, fti

    def parse_fieldlist(self, fti: int) -> tuple[list[tuple[int, int]], list[tuple[str, int, int]]]:
        bases: list[tuple[int, int]] = []
        members: list[tuple[str, int, int]] = []
        visited: set[int] = set()
        while fti and fti not in visited and fti in self.records and self.records[fti][0] == 0x1203:
            visited.add(fti)
            buf = self.records[fti][1]
            p = 0
            next_fti = 0
            while p < len(buf):
                sub = struct.unpack_from("<H", buf, p)[0]
                p += 2
                if sub == 0x1400:  # LF_BCLASS
                    _attr, bti = struct.unpack_from("<HI", buf, p)
                    p += 6
                    boff, p = self._num(buf, p)
                    bases.append((bti, boff))
                elif sub == 0x150D:  # LF_MEMBER
                    _attr, mti = struct.unpack_from("<HI", buf, p)
                    p += 6
                    moff, p = self._num(buf, p)
                    end = buf.index(b"\0", p)
                    mname = buf[p:end].decode("ascii", "replace")
                    p = end + 1
                    members.append((mname, mti, moff))
                elif sub == 0x150E:  # LF_STMEMBER
                    p += 6
                    p = buf.index(b"\0", p) + 1
                elif sub == 0x150F:  # LF_METHOD
                    p += 6
                    p = buf.index(b"\0", p) + 1
                elif sub == 0x1511:  # LF_ONEMETHOD
                    attr = struct.unpack_from("<H", buf, p)[0]
                    p += 6
                    if ((attr >> 2) & 7) in (4, 6):
                        p += 4
                    p = buf.index(b"\0", p) + 1
                elif sub == 0x1510:  # LF_NESTTYPE
                    p += 6
                    p = buf.index(b"\0", p) + 1
                elif sub == 0x1502:  # LF_ENUMERATE
                    p += 2
                    _, p = self._num(buf, p)
                    p = buf.index(b"\0", p) + 1
                elif sub == 0x1409:  # LF_VFUNCTAB
                    p += 6
                elif sub in (0x1401, 0x1402):  # LF_VBCLASS / LF_IVBCLASS
                    p += 10
                    _, p = self._num(buf, p)
                    _, p = self._num(buf, p)
                elif sub == 0x1404:  # LF_INDEX
                    p += 2
                    next_fti = struct.unpack_from("<I", buf, p)[0]
                    p += 4
                else:
                    break
                p = self._align4(buf, p)
            fti = next_fti
        return bases, members

    def describe_type(self, ti: int, depth: int = 0) -> dict[str, Any]:
        if ti < 0x1000:
            if (ti & 0xFF00) in (0x0400, 0x0600):
                return {"type": f"ptr({hex(ti & 0xFF)})", "size": 4}
            cname, csz, fmt = PRIMITIVE_TYPES.get(ti, (f"prim_{hex(ti)}", 0, ""))
            return {"type": cname, "size": csz, "fmt": fmt}
        if ti not in self.records:
            return {"type": f"unknown_{hex(ti)}", "size": 0}
        kind, buf = self.records[ti]
        if kind == 0x1001:  # LF_MODIFIER
            underlying = struct.unpack_from("<I", buf, 0)[0]
            return self.describe_type(underlying, depth)
        if kind == 0x1002:  # LF_POINTER
            return {"type": "ptr32", "size": 4, "fmt": "I"}
        if kind == 0x1503:  # LF_ARRAY
            elem_ti, _idx_ti = struct.unpack_from("<II", buf, 0)
            total_bytes, _ = self._num(buf, 8)
            elem = self.describe_type(elem_ti, depth + 1)
            esz = elem.get("size", 0)
            count = (total_bytes // esz) if esz > 0 else 0
            out = {"type": f"{elem['type']}[{count}]", "size": total_bytes, "elem": elem["type"], "count": count}
            if elem.get("fields"):
                out["elem_fields"] = elem["fields"]
            return out
        if kind == 0x1507:  # LF_ENUM
            _cnt, _prop, utype, _fti = struct.unpack_from("<HHII", buf, 0)
            ename = buf[12:].split(b"\0", 1)[0].decode("ascii", "replace")
            base = self.describe_type(utype, depth + 1)
            return {"type": f"enum:{ename}", "size": base["size"], "fmt": base.get("fmt", "")}
        if kind == 0x1205:  # LF_BITFIELD
            utype, blen, bpos = struct.unpack_from("<IBB", buf, 0)
            base = self.describe_type(utype, depth + 1)
            return {"type": f"bitfield({base['type']}:{blen}@{bpos})", "size": base["size"]}
        if kind in (0x1504, 0x1505, 0x1506):
            name, size, prop, fti = self._struct_header(kind, buf)
            if (prop & 0x80) and name in self.struct_by_name:
                real_ti = self.struct_by_name[name]
                if real_ti != ti:
                    return self.describe_type(real_ti, depth)
            out: dict[str, Any] = {"type": name, "size": size}
            if depth < 3 and fti:
                out["fields"] = self.flatten_struct_fields(ti, depth=depth + 1)
            return out
        return {"type": f"cv_{hex(kind)}", "size": 0}

    def flatten_struct_fields(self, ti: int, base_offset: int = 0, depth: int = 0) -> list[dict[str, Any]]:
        if ti not in self.records:
            return []
        kind, buf = self.records[ti]
        if kind not in (0x1504, 0x1505, 0x1506):
            return []
        name, _size, prop, fti = self._struct_header(kind, buf)
        if (prop & 0x80) and name in self.struct_by_name and self.struct_by_name[name] != ti:
            return self.flatten_struct_fields(self.struct_by_name[name], base_offset, depth)
        bases, members = self.parse_fieldlist(fti)
        fields: list[dict[str, Any]] = []
        for bti, boff in bases:
            bname = ""
            if bti in self.records and self.records[bti][0] in (0x1504, 0x1505):
                bname = self._struct_header(*self.records[bti])[0]
            if bname.startswith("command::base::") or bname == "command::NullUserCommand":
                continue
            fields.extend(self.flatten_struct_fields(bti, base_offset + boff, depth))
        for mname, mti, moff in members:
            tdesc = self.describe_type(mti, depth=depth)
            entry: dict[str, Any] = {
                "name": mname,
                "offset": base_offset + moff,
                "size": tdesc["size"],
                "type": tdesc["type"],
            }
            if tdesc.get("fmt"):
                entry["fmt"] = tdesc["fmt"]
            if "count" in tdesc:
                entry["count"] = tdesc["count"]
                entry["elem"] = tdesc["elem"]
            if tdesc.get("fields"):
                entry["fields"] = tdesc["fields"]
            if tdesc.get("elem_fields"):
                entry["elem_fields"] = tdesc["elem_fields"]
            fields.append(entry)
        return fields

    def resolve_opcode(self, ti: int) -> tuple[int | None, int | None, str]:
        """Walk inheritance chain to find command::base::<Family>Command<SUBCMD>."""
        visited: set[int] = set()
        queue = [ti]
        while queue:
            cur = queue.pop(0)
            if cur in visited or cur not in self.records:
                continue
            visited.add(cur)
            kind, buf = self.records[cur]
            if kind not in (0x1504, 0x1505):
                continue
            name, _sz, prop, fti = self._struct_header(kind, buf)
            if (prop & 0x80) and name in self.struct_by_name and self.struct_by_name[name] != cur:
                queue.append(self.struct_by_name[name])
                continue
            m = re.match(r"^command::base::(\w+Command)<(\d+)>$", name)
            if m:
                fam_name, sub_str = m.group(1), m.group(2)
                return FAMILY_BASE_TO_ID.get(fam_name), int(sub_str), name
            bases, _ = self.parse_fieldlist(fti)
            for bti, _ in bases:
                queue.append(bti)
        return None, None, ""

    def extract_all_commands(self) -> list[dict[str, Any]]:
        commands: list[dict[str, Any]] = []
        for name, ti in sorted(self.struct_by_name.items()):
            if not name.startswith("command::") or name.startswith("command::base::"):
                continue
            fam_id, sub_id, base_tmpl = self.resolve_opcode(ti)
            if fam_id is None or sub_id is None:
                continue
            kind, buf = self.records[ti]
            _, size, _, _ = self._struct_header(kind, buf)
            parts = name.split("::")
            short = parts[-1]
            if short.startswith("C2S_") or short.startswith("Request") or short.startswith("Requst") or short.startswith("Requeset") or short.startswith("Select") or short == "ClientTick":
                direction = "C2S"
            elif short.startswith("S2C2S_"):
                direction = "BOTH"
            else:
                direction = "S2C"
            fields = self.flatten_struct_fields(ti)
            # Detect variable-length tail (array of count 0 or 1 at end of struct)
            variable = bool(fields and (
                fields[-1].get("count") in (0, 1) and fields[-1]["offset"] >= size - max(fields[-1]["size"], 1)
            ))
            commands.append({
                "opcode": f"{fam_id:02x}/{sub_id:02x}",
                "family": fam_id,
                "subcmd": sub_id,
                "direction": direction,
                "group": parts[1] if len(parts) >= 3 else "",
                "name": short,
                "full_name": name,
                "base_template": base_tmpl,
                "size": size,
                "variable_tail": variable,
                "fields": fields,
            })
        commands.sort(key=lambda c: (
            c["family"] if c["family"] is not None else 999,
            c["subcmd"] if c["subcmd"] is not None else 999,
            c["direction"],
            c["name"],
        ))
        return commands


# ---------------------------------------------------------------------------
# Part 2: Embedded Protobuf FileDescriptorProto Extractor (pure stdlib)
# ---------------------------------------------------------------------------
def _pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _pb_parse(buf: bytes) -> dict[int, list[Any]]:
    out: dict[int, list[Any]] = collections.defaultdict(list)
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _pb_read_varint(buf, pos)
        field_no = tag >> 3
        wire = tag & 7
        if wire == 0:
            v, pos = _pb_read_varint(buf, pos)
            out[field_no].append(v)
        elif wire == 1:
            out[field_no].append(buf[pos:pos + 8]); pos += 8
        elif wire == 2:
            ln, pos = _pb_read_varint(buf, pos)
            out[field_no].append(buf[pos:pos + ln]); pos += ln
        elif wire == 5:
            out[field_no].append(buf[pos:pos + 4]); pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire}")
    return out


PB_TYPES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32",
    6: "fixed64", 7: "fixed32", 8: "bool", 9: "string", 10: "group",
    11: "message", 12: "bytes", 13: "uint32", 14: "enum",
    15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}
PB_LABELS = {1: "optional", 2: "required", 3: "repeated"}


def _render_enum(raw: bytes, indent: str = "") -> str:
    d = _pb_parse(raw)
    name = d[1][0].decode("utf-8")
    lines = [f"{indent}enum {name} {{"]
    for vraw in d.get(2, []):
        vd = _pb_parse(vraw)
        vname = vd[1][0].decode("utf-8")
        vnum = vd[2][0]
        if vnum >= (1 << 63):
            vnum -= (1 << 64)
        lines.append(f"{indent}  {vname} = {vnum};")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def _render_message(raw: bytes, indent: str = "") -> str:
    d = _pb_parse(raw)
    name = d[1][0].decode("utf-8")
    lines = [f"{indent}message {name} {{"]
    for eraw in d.get(4, []):
        lines.append(_render_enum(eraw, indent + "  "))
    for nraw in d.get(3, []):
        lines.append(_render_message(nraw, indent + "  "))
    for fraw in d.get(2, []):
        fd = _pb_parse(fraw)
        fname = fd[1][0].decode("utf-8")
        fnum = fd[3][0]
        flabel = PB_LABELS.get(fd[4][0], "optional") if 4 in fd else "optional"
        ftype_id = fd[5][0] if 5 in fd else 0
        ftype = fd[6][0].decode("utf-8") if 6 in fd else PB_TYPES.get(ftype_id, f"type_{ftype_id}")
        default = f" [default = {fd[7][0].decode('utf-8')}]" if 7 in fd else ""
        lines.append(f"{indent}  {flabel} {ftype} {fname} = {fnum}{default};")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def extract_embedded_protos(dll_path: Path, map_path: Path, out_dir: Path) -> list[dict[str, Any]]:
    dll = dll_path.read_bytes()
    pe_off = struct.unpack_from("<I", dll, 0x3C)[0]
    num_sec = struct.unpack_from("<H", dll, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", dll, pe_off + 20)[0]
    img_base = struct.unpack_from("<I", dll, pe_off + 52)[0]
    sec_off = pe_off + 24 + opt_sz
    secs = []
    for i in range(num_sec):
        _nm, vsz, rva, rsz, raw = struct.unpack_from("<8sIIII", dll, sec_off + i * 40)
        secs.append((rva, max(vsz, rsz), raw))

    def va_to_off(va: int) -> int | None:
        rva = va - img_base
        for srva, svsz, sraw in secs:
            if srva <= rva < srva + svsz:
                return sraw + (rva - srva)
        return None

    out_dir.mkdir(parents=True, exist_ok=True)
    protos: list[dict[str, Any]] = []
    map_lines = map_path.read_text("ascii", errors="replace").splitlines()
    add_gen_va: int | None = None
    for line in map_lines:
        if "?InternalAddGeneratedFile@DescriptorPool@protobuf@google@@SAXPBXH@Z" in line:
            add_gen_va = int(line.split()[2], 16)
            break
    if add_gen_va is None:
        return protos

    seen_files: set[str] = set()
    for line in map_lines:
        if "protobuf_AddDesc_NetCommand_2fProto_2f" not in line or "__" in line:
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            va = int(parts[2], 16)
        except ValueError:
            continue
        off = va_to_off(va)
        if off is None:
            continue
        code = dll[off:off + 512]
        blob_sz = blob_va = None
        for pos in range(10, len(code) - 5):
            if code[pos] != 0xE8:
                continue
            rel = struct.unpack_from("<i", code, pos + 1)[0]
            if ((va + pos + 5 + rel) & 0xFFFFFFFF) != add_gen_va:
                continue
            # Preceding args: push size (68 xx xx xx xx or 6a xx); push data_va (68 xx xx xx xx)
            if pos >= 10 and code[pos - 5] == 0x68 and code[pos - 10] == 0x68:
                blob_sz = struct.unpack_from("<I", code, pos - 9)[0]
                blob_va = struct.unpack_from("<I", code, pos - 4)[0]
                break
            if pos >= 7 and code[pos - 5] == 0x68 and code[pos - 7] == 0x6A:
                blob_sz = code[pos - 6]
                blob_va = struct.unpack_from("<I", code, pos - 4)[0]
                break
        if blob_sz is None or blob_va is None:
            continue
        blob_off = va_to_off(blob_va)
        if blob_off is None:
            continue
        blob = dll[blob_off:blob_off + blob_sz]
        fd = _pb_parse(blob)
        fname = fd[1][0].decode("utf-8")
        if fname in seen_files:
            continue
        seen_files.add(fname)
        pkg = fd[2][0].decode("utf-8") if 2 in fd else ""
        deps = [x.decode("utf-8") for x in fd.get(3, [])]
        lines = [f'// Extracted verbatim from 3.19 EngineCore.dll @ 0x{blob_va:08x} ({blob_sz} bytes)', 'syntax = "proto2";']
        if pkg:
            lines.append(f"package {pkg};")
        for dep in deps:
            lines.append(f'import "{dep}";')
        lines.append("")
        for eraw in fd.get(5, []):
            lines.append(_render_enum(eraw))
            lines.append("")
        msg_names = []
        for mraw in fd.get(4, []):
            md = _pb_parse(mraw)
            msg_names.append(md[1][0].decode("utf-8"))
            lines.append(_render_message(mraw))
            lines.append("")
        out_file = out_dir / Path(fname).name
        out_file.write_text("\n".join(lines), encoding="utf-8")
        protos.append({"file": fname, "package": pkg, "size": blob_sz, "messages": msg_names, "output": str(out_file)})
    return protos


def main() -> None:
    parser = PdbTpiParser(BASELINE / "EngineCore.pdb")
    commands = parser.extract_all_commands()
    protos = extract_embedded_protos(BASELINE / "EngineCore.dll", BASELINE / "EngineCore.map", OUT_PROTO_DIR)

    by_opcode: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for c in commands:
        if c["opcode"]:
            by_opcode[c["opcode"]].append(c)

    spec = {
        "client_version": "3.19",
        "total_commands": len(commands),
        "resolved_opcodes": sum(1 for c in commands if c["opcode"]),
        "families": {f"0x{v:02x}": k for k, v in sorted(FAMILY_BASE_TO_ID.items(), key=lambda kv: kv[1])},
        "protos": protos,
        "commands": commands,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(spec, indent=2, ensure_ascii=False), encoding="utf-8")

    # Build human-readable Markdown summary
    md_lines = [
        "# 疯狂勇士 3.19 全量协议字典（EngineCore.pdb + EngineCore.dll 逆向提取）",
        "",
        f"- 共提取指令结构体：**{len(commands)}**（已精确定位 `(family/subcmd)`：**{spec['resolved_opcodes']}**）",
        f"- 共提取内嵌 Protobuf 定义：**{len(protos)}** 份（保存于 `artifacts/reports/myhero_319_protos/`）",
        "",
        "## 1. 内嵌 Protobuf 定义清单",
        "",
        "| 文件 | 包名 | 消息列表 |",
        "|---|---|---|",
    ]
    for p in protos:
        md_lines.append(f"| `{p['file']}` | `{p['package']}` | `{', '.join(p['messages'])}` |")

    md_lines.extend(["", "## 2. 全量 `(family/subcmd)` 指令总表", ""])
    grouped: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
    for c in commands:
        grouped[c["family"] if c["family"] is not None else -1].append(c)
    fam_name_by_id = {v: k for k, v in FAMILY_BASE_TO_ID.items()}
    for fid in sorted(grouped):
        fname = fam_name_by_id.get(fid, "Unresolved")
        md_lines.append(f"### Family `0x{fid:02x}` ({fname}) — {len(grouped[fid])} 条")
        md_lines.append("")
        md_lines.append("| Opcode | 方向 | 结构体名 | 固定长 | 变长 | 字段摘要 |")
        md_lines.append("|---|---|---|---:|---|---|")
        for c in grouped[fid]:
            op = c["opcode"] or "??/??"
            fsum = ", ".join(f"+{f['offset']}:{f['name']}({f['type']})" for f in c["fields"][:8])
            if len(c["fields"]) > 8:
                fsum += f" ... (+{len(c['fields']) - 8})"
            md_lines.append(f"| `{op}` | {c['direction']} | `{c['name']}` | {c['size']} | {'是' if c['variable_tail'] else '否'} | {fsum} |")
        md_lines.append("")
    OUT_MD.write_text("\n".join(md_lines), encoding="utf-8")

    print(f"Extracted {len(commands)} commands ({spec['resolved_opcodes']} resolved opcodes) -> {OUT_JSON}")
    print(f"Extracted {len(protos)} embedded .proto files -> {OUT_PROTO_DIR}")
    for p in protos:
        print(f"  PROTO {p['file']} ({len(p['messages'])} msgs): {p['messages'][:6]}")


if __name__ == "__main__":
    main()
