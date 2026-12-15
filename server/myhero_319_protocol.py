"""3.19 protocol registry (725 commands) and embedded Protobuf wire codec (11 .proto / 66 messages).

Evidence basis:
- artifacts/reports/myhero_319_protocol_spec.json (725/725 unique (family, subcmd) commands)
- artifacts/reports/myhero_319_protos/*.proto (11 verbatim FileDescriptorProto schemas from EngineCore.dll)
- artifacts/reports/myhero_baseline_audit_20261215/BASELINE_FREEZE.json

Scope discipline (P0):
- Indexed != semantically verified. This module enforces wire/schema structure and permanently
  blocks real-money charge opcodes (1a/01, 1a/02, 18/25); business handlers stay scoped per phase.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

ROOT = Path(__file__).resolve().parents[1]
SPEC_PATH = ROOT / "artifacts/reports/myhero_319_protocol_spec.json"
PROTOS_DIR = ROOT / "artifacts/reports/myhero_319_protos"

# Permanently disabled real-money recharge / QQ Pay opcodes (free private server policy).
DISABLED_REAL_MONEY_OPCODES: dict[tuple[int, int], str] = {
    (0x1A, 0x01): "real-money charge request permanently disabled (C2S_RequestChargeCommand)",
    (0x1A, 0x02): "real-money QQ Pay response permanently disabled (S2C_SendBuyGoodsDataCommand)",
    (0x18, 0x25): "real-money charge step notice permanently disabled (S2C_NotifyChargeStepCommand)",
}

# Launcher-only TCP opcodes handled by MyHeroes.exe (not embedded in EngineCore.pdb command::*).
LAUNCHER_ONLY_OPCODES: dict[tuple[int, int], tuple[str, str, int]] = {
    (0x01, 0x05): ("C2S_LauncherLoginCommand", "C2S", 90),
    (0x01, 0x07): ("C2S_LauncherSelectServerCommand", "C2S", 6),
    (0x01, 0x09): ("C2S_LauncherServerStateCommand", "C2S", 2),
}

_SCALAR_TYPE_MAP = {
    "double": descriptor_pb2.FieldDescriptorProto.TYPE_DOUBLE,
    "float": descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT,
    "int64": descriptor_pb2.FieldDescriptorProto.TYPE_INT64,
    "uint64": descriptor_pb2.FieldDescriptorProto.TYPE_UINT64,
    "int32": descriptor_pb2.FieldDescriptorProto.TYPE_INT32,
    "fixed64": descriptor_pb2.FieldDescriptorProto.TYPE_FIXED64,
    "fixed32": descriptor_pb2.FieldDescriptorProto.TYPE_FIXED32,
    "bool": descriptor_pb2.FieldDescriptorProto.TYPE_BOOL,
    "string": descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
    "bytes": descriptor_pb2.FieldDescriptorProto.TYPE_BYTES,
    "uint32": descriptor_pb2.FieldDescriptorProto.TYPE_UINT32,
    "sfixed32": descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED32,
    "sfixed64": descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED64,
    "sint32": descriptor_pb2.FieldDescriptorProto.TYPE_SINT32,
    "sint64": descriptor_pb2.FieldDescriptorProto.TYPE_SINT64,
}

_LABEL_MAP = {
    "optional": descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL,
    "required": descriptor_pb2.FieldDescriptorProto.LABEL_REQUIRED,
    "repeated": descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED,
}


@dataclass(frozen=True)
class CommandSpec319:
    family: int
    subcmd: int
    opcode: str
    name: str
    direction: str
    base_size: int
    is_variable: bool
    fields: tuple[dict[str, Any], ...]

    @property
    def key(self) -> tuple[int, int]:
        return (self.family, self.subcmd)

    @property
    def key_bytes(self) -> bytes:
        return bytes((self.family, self.subcmd))

    def validate_length(self, actual_size: int) -> bool:
        if actual_size < 2:
            return False
        if self.is_variable:
            return actual_size >= self.base_size
        return actual_size == self.base_size


@dataclass(frozen=True)
class FrameInspection:
    opcode: str
    known: bool
    name: str
    direction: str
    base_size: int | None
    actual_size: int
    is_variable: bool
    size_ok: bool
    direction_ok: bool
    blocked_reason: str | None = None


class Protocol319:
    """Authoritative read-only 3.19 command table loaded from myhero_319_protocol_spec.json."""

    def __init__(self, spec_path: Path = SPEC_PATH):
        raw = json.loads(spec_path.read_text(encoding="utf-8"))
        self.spec_path = spec_path
        self.commands_by_key: dict[tuple[int, int], CommandSpec319] = {}
        self.commands_by_name: dict[str, CommandSpec319] = {}
        for item in raw["commands"]:
            fam = int(item["family"])
            sub = int(item["subcmd"])
            fields = tuple(item.get("fields", ()))
            def _has_var(flist) -> bool:
                for f in flist:
                    if str(f.get("type", "")).endswith("[0]"):
                        return True
                    if f.get("fields") and _has_var(f["fields"]):
                        return True
                return False
            is_var = bool(item.get("variable_tail")) or _has_var(fields)
            cmd = CommandSpec319(
                family=fam,
                subcmd=sub,
                opcode=f"{fam:02x}/{sub:02x}",
                name=str(item["name"]),
                direction=str(item.get("direction", "UNKNOWN")),
                base_size=int(item["size"]),
                is_variable=is_var,
                fields=fields,
            )
            self.commands_by_key[cmd.key] = cmd
            self.commands_by_name[cmd.name] = cmd

    def __len__(self) -> int:
        return len(self.commands_by_key)

    def get(self, key: bytes | tuple[int, int] | str) -> CommandSpec319 | None:
        if isinstance(key, bytes):
            if len(key) < 2:
                return None
            return self.commands_by_key.get((key[0], key[1]))
        if isinstance(key, tuple):
            return self.commands_by_key.get(key)
        if isinstance(key, str):
            parts = key.replace(":", "/").split("/")
            if len(parts) == 2:
                return self.commands_by_key.get((int(parts[0], 16), int(parts[1], 16)))
            if len(key) == 4:
                return self.commands_by_key.get((int(key[:2], 16), int(key[2:], 16)))
            return self.commands_by_name.get(key)
        return None

    def is_blocked_real_money(self, payload_or_key: bytes | tuple[int, int]) -> str | None:
        if isinstance(payload_or_key, bytes):
            if len(payload_or_key) < 2:
                return None
            key = (payload_or_key[0], payload_or_key[1])
        else:
            key = payload_or_key
        return DISABLED_REAL_MONEY_OPCODES.get(key)

    def inspect_frame(self, payload: bytes, expected_direction: str | None = None) -> FrameInspection:
        actual = len(payload)
        if actual < 2:
            return FrameInspection(
                opcode="??/??", known=False, name="TRUNCATED", direction="UNKNOWN",
                base_size=None, actual_size=actual, is_variable=False,
                size_ok=False, direction_ok=False, blocked_reason=None,
            )
        key = (payload[0], payload[1])
        opcode = f"{key[0]:02x}/{key[1]:02x}"
        blocked = DISABLED_REAL_MONEY_OPCODES.get(key)
        spec = self.commands_by_key.get(key)
        if spec is None:
            launcher = LAUNCHER_ONLY_OPCODES.get(key)
            if launcher is not None:
                lname, ldir, lsize = launcher
                dir_ok = expected_direction is None or ldir in (expected_direction, "BOTH")
                return FrameInspection(
                    opcode=opcode, known=True, name=lname, direction=ldir,
                    base_size=lsize, actual_size=actual, is_variable=False,
                    size_ok=(actual == lsize), direction_ok=dir_ok, blocked_reason=blocked,
                )
            return FrameInspection(
                opcode=opcode, known=False, name="UNKNOWN", direction="UNKNOWN",
                base_size=None, actual_size=actual, is_variable=False,
                size_ok=False, direction_ok=False, blocked_reason=blocked,
            )
        dir_ok = expected_direction is None or spec.direction in (expected_direction, "BOTH")
        return FrameInspection(
            opcode=opcode,
            known=True,
            name=spec.name,
            direction=spec.direction,
            base_size=spec.base_size,
            actual_size=actual,
            is_variable=spec.is_variable,
            size_ok=spec.validate_length(actual),
            direction_ok=dir_ok,
            blocked_reason=blocked,
        )


def _parse_proto2_file(path: Path) -> descriptor_pb2.FileDescriptorProto:
    """Parse one extracted 3.19 proto2 file into a FileDescriptorProto."""
    fdp = descriptor_pb2.FileDescriptorProto()
    fdp.name = path.name
    fdp.syntax = "proto2"

    # Track stack of (kind, descriptor_obj) where kind in {'message', 'enum'}
    stack: list[tuple[str, Any]] = []
    enum_numbers_stack: list[set[int]] = []

    field_re = re.compile(
        r"^(required|optional|repeated)\s+([^\s]+)\s+(\w+)\s*=\s*(\d+)(?:\s*\[([^\]]+)\])?\s*;$"
    )
    enum_val_re = re.compile(r"^(\w+)\s*=\s*(-?\d+)\s*;$")

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("syntax "):
            continue
        if line.startswith("package "):
            fdp.package = line[len("package "):].rstrip(";").strip()
            continue
        if line.startswith("message "):
            mname = line.split()[1].rstrip("{").strip()
            if stack and stack[-1][0] == "message":
                msg = stack[-1][1].nested_type.add()
            else:
                msg = fdp.message_type.add()
            msg.name = mname
            stack.append(("message", msg))
            continue
        if line.startswith("enum "):
            ename = line.split()[1].rstrip("{").strip()
            if stack and stack[-1][0] == "message":
                enum_d = stack[-1][1].enum_type.add()
            else:
                enum_d = fdp.enum_type.add()
            enum_d.name = ename
            stack.append(("enum", enum_d))
            enum_numbers_stack.append(set())
            continue
        if line == "}":
            kind, _ = stack.pop()
            if kind == "enum":
                enum_numbers_stack.pop()
            continue
        if not stack:
            raise ValueError(f"Unexpected top-level line in {path.name}: {line}")
        kind, current = stack[-1]
        if kind == "enum":
            m = enum_val_re.match(line)
            if not m:
                raise ValueError(f"Unsupported enum line in {path.name}: {line}")
            vname, vnum = m.group(1), int(m.group(2))
            if vnum in enum_numbers_stack[-1]:
                current.options.allow_alias = True
            enum_numbers_stack[-1].add(vnum)
            ev = current.value.add()
            ev.name = vname
            ev.number = vnum
            continue
        if kind == "message":
            m = field_re.match(line)
            if not m:
                raise ValueError(f"Unsupported field line in {path.name}: {line}")
            label_s, type_s, fname, fnum_s, _opts = m.groups()
            fld = current.field.add()
            fld.name = fname
            fld.number = int(fnum_s)
            fld.label = _LABEL_MAP[label_s]
            if type_s in _SCALAR_TYPE_MAP:
                fld.type = _SCALAR_TYPE_MAP[type_s]
            else:
                # Fully-qualified message or enum reference; protobuf resolves TYPE_MESSAGE / TYPE_ENUM.
                fld.type_name = type_s
            continue
    if stack:
        raise ValueError(f"Unclosed block in {path.name}: {stack}")
    return fdp


class ProtoRegistry319:
    """Dynamic Google Protobuf registry for all 11 extracted 3.19 .proto files (66 messages)."""

    def __init__(self, protos_dir: Path = PROTOS_DIR):
        self.protos_dir = protos_dir
        self.pool = descriptor_pool.DescriptorPool()
        self.files: dict[str, descriptor_pb2.FileDescriptorProto] = {}
        self.messages: dict[str, Any] = {}

        proto_paths = sorted(protos_dir.glob("*.proto"))
        parsed = [_parse_proto2_file(p) for p in proto_paths]
        # Register each FileDescriptorProto in the isolated pool.
        for fdp in parsed:
            # Resolve enum vs message types inside the same file for strict descriptor validation.
            enum_full_names = set()
            def _collect_enums(pkg_prefix: str, msg_list, enum_list):
                for e in enum_list:
                    enum_full_names.add(f".{pkg_prefix}.{e.name}" if pkg_prefix else f".{e.name}")
                for m in msg_list:
                    sub_prefix = f"{pkg_prefix}.{m.name}" if pkg_prefix else m.name
                    _collect_enums(sub_prefix, m.nested_type, m.enum_type)
            _collect_enums(fdp.package, fdp.message_type, fdp.enum_type)

            def _tag_field_types(msg_list):
                for m in msg_list:
                    for fld in m.field:
                        if fld.type_name:
                            if fld.type_name in enum_full_names:
                                fld.type = descriptor_pb2.FieldDescriptorProto.TYPE_ENUM
                            else:
                                fld.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
                    _tag_field_types(m.nested_type)
            _tag_field_types(fdp.message_type)

            self.pool.Add(fdp)
            self.files[fdp.name] = fdp

        factory = None if hasattr(message_factory, "GetMessageClass") else message_factory.MessageFactory(self.pool)
        for fdp in parsed:
            fdesc = self.pool.FindFileByName(fdp.name)
            def _register_messages(msg_map):
                for mdesc in msg_map.values():
                    cls = (
                        message_factory.GetMessageClass(mdesc)
                        if factory is None
                        else factory.GetPrototype(mdesc)
                    )
                    self.messages[mdesc.full_name] = cls
                    _register_messages(mdesc.nested_types_by_name)
            _register_messages(fdesc.message_types_by_name)

    def get_message_class(self, full_name: str) -> Any:
        key = full_name.lstrip(".")
        if key not in self.messages:
            raise KeyError(f"Unknown 3.19 protobuf message: {full_name}")
        return self.messages[key]

    @classmethod
    def populate_sample(cls, msg: Any, depth: int = 0) -> Any:
        """Populate every field of a protobuf message with deterministic test values for wire round-trip."""
        from google.protobuf.descriptor import FieldDescriptor as FD

        for fld in msg.DESCRIPTOR.fields:
            is_rep = getattr(fld, "is_repeated", None)
            if is_rep is None:
                is_rep = (fld.label == FD.LABEL_REPEATED)
            is_req = getattr(fld, "is_required", None)
            if is_req is None:
                is_req = (fld.label == FD.LABEL_REQUIRED)
            if is_rep:
                if depth >= 2 and fld.type == FD.TYPE_MESSAGE:
                    continue
                if fld.type == FD.TYPE_MESSAGE:
                    sub = getattr(msg, fld.name).add()
                    cls.populate_sample(sub, depth + 1)
                else:
                    getattr(msg, fld.name).append(_sample_scalar(fld))
            elif fld.type == FD.TYPE_MESSAGE:
                if depth < 2 or is_req:
                    sub = getattr(msg, fld.name)
                    cls.populate_sample(sub, depth + 1)
            else:
                setattr(msg, fld.name, _sample_scalar(fld))
        return msg

    def roundtrip_all(self) -> dict[str, int]:
        """Serialize & deserialize all registered 3.19 messages; returns {full_name: wire_bytes_len}."""
        results: dict[str, int] = {}
        for full_name, msg_cls in sorted(self.messages.items()):
            inst = self.populate_sample(msg_cls())
            wire = inst.SerializeToString()
            decoded = msg_cls()
            decoded.ParseFromString(wire)
            if decoded != inst:
                raise AssertionError(f"Protobuf round-trip mismatch for {full_name}")
            results[full_name] = len(wire)
        return results


def _sample_scalar(fld: Any) -> Any:
    from google.protobuf.descriptor import FieldDescriptor as FD

    t = fld.type
    if t in (FD.TYPE_INT32, FD.TYPE_INT64, FD.TYPE_SINT32, FD.TYPE_SINT64, FD.TYPE_SFIXED32, FD.TYPE_SFIXED64):
        return 7
    if t in (FD.TYPE_UINT32, FD.TYPE_UINT64, FD.TYPE_FIXED32, FD.TYPE_FIXED64):
        return 42
    if t in (FD.TYPE_FLOAT, FD.TYPE_DOUBLE):
        return 1.5
    if t == FD.TYPE_BOOL:
        return True
    if t == FD.TYPE_STRING:
        return f"sample_{fld.name}"
    if t == FD.TYPE_BYTES:
        return b"\x01\x02\x03"
    if t == FD.TYPE_ENUM:
        return fld.enum_type.values[0].number
    raise ValueError(f"Unhandled protobuf field type: {t}")


@lru_cache(maxsize=1)
def default_protocol319() -> Protocol319:
    return Protocol319()


@lru_cache(maxsize=1)
def default_proto_registry319() -> ProtoRegistry319:
    return ProtoRegistry319()
