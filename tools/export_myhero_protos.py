#!/usr/bin/env python3
"""Recover every embedded protobuf FileDescriptorProto from a native protobuf client.

The tool is purely static: it reads the PE file as bytes and never maps, loads,
imports or executes the image.  No network access is performed.

Pipeline
--------
1. Parse the PE headers (sections + import table) so each byte offset can be
   reported as file offset, RVA, VA and section name.
2. Discover serialised ``FileDescriptorProto`` blobs through independent channels:
     * every ``\\x0a <len> <name>.proto`` prefix in the image (field 1 = ``name``),
     * the ``*.pb.cc`` source-path strings protoc-generated code embeds, used as
       an expected-inventory cross-check.
3. Fix each blob's exact extent by walking protobuf fields against the
   FileDescriptorProto schema, then prove it: the blob must satisfy
   ``ParseFromString(blob).SerializeToString() == blob``.
4. Emit the raw blob, regenerated ``.proto`` text, a ``FileDescriptorSet`` and a
   JSON inventory; then verify everything offline.

Outputs (``--out``, default ``artifacts/recovered_protos``)
---------------------------------------------------------
    raw/<proto path>.fdproto.bin   exact recovered bytes
    proto/<proto path>.proto       regenerated, readable schema
    myhero_protocol.desc           FileDescriptorSet of every recovered file
    inventory.json                 package/message/field/type/label inventory
    network_leads.json             static network entry-point breadcrumbs
    validation.json                machine readable result of each check

Checks (also printed by ``--verify-only``)
-----------------------------------------
    binary-roundtrip  parse -> reserialise equals the original bytes
    descriptor-pool   DescriptorPool().Add() accepts the schema
    text-roundtrip    emitted .proto text parses back to byte-identical descriptor
    descriptor-set    the shipped FileDescriptorSet re-parses

Exit status is non-zero when a required check fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Sequence

try:
    from google.protobuf import descriptor_pb2
    from google.protobuf.descriptor_pool import DescriptorPool
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("google.protobuf is required (pip install protobuf)\n")
    raise

# --------------------------------------------------------------------------- #
# protobuf wire helpers
# --------------------------------------------------------------------------- #

# FileDescriptorProto field number -> expected wire type.
FDP_WIRE_TYPES = {
    1: 2, 2: 2, 3: 2, 4: 2, 5: 2, 6: 2, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0, 12: 2,
}

SCALAR_TYPES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32",
    6: "fixed64", 7: "fixed32", 8: "bool", 9: "string", 12: "bytes",
    13: "uint32", 15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}
TYPE_NAME_TO_NUMBER = {name: number for number, name in SCALAR_TYPES.items()}
TYPE_MESSAGE = 11
TYPE_ENUM = 14
TYPE_GROUP = 10
TYPE_TO_NAME = dict(SCALAR_TYPES)
TYPE_TO_NAME.update({TYPE_MESSAGE: "message", TYPE_ENUM: "enum", TYPE_GROUP: "group"})
FIELD_LABELS = {1: "optional", 2: "required", 3: "repeated"}
LABEL_TO_NUMBER = {value: key for key, value in FIELD_LABELS.items()}


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode a base-128 varint, returning ``(value, next_offset)``."""
    value = 0
    shift = 0
    cursor = offset
    while cursor < len(data) and shift < 64:
        byte = data[cursor]
        cursor += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, cursor
        shift += 7
    raise ValueError("truncated varint")


def walk_fdp(data: bytes, start: int) -> int | None:
    """Walk top-level FileDescriptorProto fields from ``start``; return end offset.

    Stops at the first tag that is not a known FileDescriptorProto field or whose
    payload runs past the buffer.  Serialisation is contiguous, so the last decoded
    field boundary is the blob end.
    """
    cursor = start
    end: int | None = None
    while cursor < len(data):
        tag = data[cursor] >> 3
        wire = data[cursor] & 0x07
        if tag not in FDP_WIRE_TYPES or FDP_WIRE_TYPES[tag] != wire:
            break
        try:
            if wire == 0:
                _, cursor = read_varint(data, cursor + 1)
            else:
                length, payload = read_varint(data, cursor + 1)
                if length < 0 or payload + length > len(data):
                    break
                cursor = payload + length
        except ValueError:
            break
        end = cursor
    return end


# --------------------------------------------------------------------------- #
# minimal PE reader (headers + imports; nothing is executed)
# --------------------------------------------------------------------------- #


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int

    def contains_offset(self, offset: int) -> bool:
        return self.raw_pointer <= offset < self.raw_pointer + self.raw_size

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & 0x20000000) or bool(
            self.characteristics & 0x00000020
        )


@dataclass
class Import:
    dll: str
    name: str
    iat_rva: int


class PeImage:
    """Small PE32/PE32+ header and import-table reader."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not an MZ image")
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        coff = pe_offset + 4
        self.machine, self.section_count = struct.unpack_from("<HH", data, coff)
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        optional = coff + 20
        self.optional = optional
        self.is_pe32_plus = struct.unpack_from("<H", data, optional)[0] == 0x20B
        if self.is_pe32_plus:
            self.image_base = struct.unpack_from("<Q", data, optional + 24)[0]
            dirs = optional + 112
        else:
            self.image_base = struct.unpack_from("<I", data, optional + 28)[0]
            dirs = optional + 96
        self.size_of_image = struct.unpack_from("<I", data, optional + 56)[0]
        table = optional + opt_size
        self.sections: list[Section] = []
        for index in range(self.section_count):
            base = table + index * 40
            name = data[base:base + 8].rstrip(b"\0").decode("latin1")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", data, base + 8
            )
            characteristics = struct.unpack_from("<I", data, base + 36)[0]
            self.sections.append(
                Section(name, virtual_address, virtual_size, raw_pointer, raw_size,
                        characteristics)
            )
        self.data_directories: list[tuple[int, int]] = []
        count = struct.unpack_from("<I", data, optional + 92)[0]
        for index in range(min(count, 16)):
            if dirs + index * 8 + 8 > len(data):
                break
            self.data_directories.append(struct.unpack_from("<II", data, dirs + index * 8))
        self.imports: list[Import] = []
        try:
            self._read_imports()
        except (struct.error, ValueError, IndexError):
            self.imports = []

    # -- address translation ------------------------------------------------
    def section_for_offset(self, offset: int) -> Section | None:
        for section in self.sections:
            if section.contains_offset(offset):
                return section
        return None

    def offset_to_rva(self, offset: int) -> int | None:
        section = self.section_for_offset(offset)
        if section is None:
            return None
        return section.virtual_address + (offset - section.raw_pointer)

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None
                return section.raw_pointer + delta
        return None

    def offset_to_va(self, offset: int) -> int | None:
        rva = self.offset_to_rva(offset)
        return None if rva is None else rva + self.image_base

    def va_to_offset(self, va: int) -> int | None:
        return self.rva_to_offset(va - self.image_base)

    # -- imports -----------------------------------------------------------
    def _read_imports(self) -> None:
        if len(self.data_directories) < 2:
            return
        rva, size = self.data_directories[1]
        if not rva or not size:
            return
        offset = self.rva_to_offset(rva)
        if offset is None:
            return
        thunk_size = 8 if self.is_pe32_plus else 4
        fmt = "<Q" if self.is_pe32_plus else "<I"
        ordinal_flag = 1 << (63 if self.is_pe32_plus else 31)
        entry = 0
        while True:
            base = offset + entry * 20
            chunk = self.data[base:base + 20]
            if len(chunk) < 20:
                break
            original_first_thunk, _, _, name_rva, first_thunk = struct.unpack("<IIIII", chunk)
            if not name_rva:
                break
            name_offset = self.rva_to_offset(name_rva)
            if name_offset is None:
                break
            end = self.data.find(b"\0", name_offset)
            dll = self.data[name_offset:end].decode("latin1", "replace")
            thunk_offset = self.rva_to_offset(original_first_thunk or first_thunk)
            if thunk_offset is not None:
                index = 0
                while True:
                    slot = thunk_offset + index * thunk_size
                    if slot + thunk_size > len(self.data):
                        break
                    value = struct.unpack_from(fmt, self.data, slot)[0]
                    if value == 0:
                        break
                    iat_rva = first_thunk + index * thunk_size
                    if value & ordinal_flag:
                        self.imports.append(
                            Import(dll, "ordinal_%d" % (value & 0xFFFF), iat_rva)
                        )
                    else:
                        hint_offset = self.rva_to_offset(value & 0x7FFFFFFF)
                        if hint_offset is not None:
                            stop = self.data.find(b"\0", hint_offset + 2)
                            symbol = self.data[hint_offset + 2:stop].decode(
                                "latin1", "replace"
                            )
                            self.imports.append(Import(dll, symbol, iat_rva))
                    index += 1
            entry += 1

    def code_ranges(self) -> list[tuple[int, int]]:
        return [
            (section.raw_pointer, section.raw_pointer + section.raw_size)
            for section in self.sections
            if section.is_code and section.raw_size
        ]

    def is_code_offset(self, offset: int) -> bool:
        return any(start <= offset < end for start, end in self.code_ranges())


# --------------------------------------------------------------------------- #
# descriptor discovery
# --------------------------------------------------------------------------- #


@dataclass
class FoundDescriptor:
    name: str
    start: int
    end: int
    blob: bytes
    fdp: descriptor_pb2.FileDescriptorProto
    section: str | None = None
    rva: int | None = None
    va: int | None = None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.blob).hexdigest()


@dataclass
class DiscoveryResult:
    descriptors: list[FoundDescriptor]
    name_candidates: int
    pbcc_units: list[str]
    occurrences: dict[str, list[int]] = field(default_factory=dict)


PROTO_NAME_RE = re.compile(rb"[A-Za-z0-9_./\-]{3,160}\.proto\Z")
PBCC_RE = re.compile(rb"[A-Za-z]:\\[A-Za-z0-9_\\.\- ]{3,220}\.pb\.cc")


def find_name_candidates(data: bytes) -> list[tuple[int, str]]:
    """Return ``(offset, name)`` for every plausible ``FileDescriptorProto.name``."""
    candidates: list[tuple[int, str]] = []
    length = len(data)
    for offset in range(length - 4):
        if data[offset] != 0x0A:
            continue
        try:
            name_length, payload = read_varint(data, offset + 1)
        except ValueError:
            continue
        if not 4 < name_length < 200 or payload + name_length > length:
            continue
        raw = data[payload:payload + name_length]
        if not PROTO_NAME_RE.match(raw):
            continue
        if not all(32 < byte < 127 for byte in raw):
            continue
        candidates.append((offset, raw.decode("ascii")))
    return candidates


def discover(data: bytes, pe: PeImage | None) -> DiscoveryResult:
    descriptors: list[FoundDescriptor] = []
    seen: set[tuple[int, int]] = set()
    for offset, name in find_name_candidates(data):
        end = walk_fdp(data, offset)
        if end is None or end - offset < 8 or (offset, end) in seen:
            continue
        seen.add((offset, end))
        blob = data[offset:end]
        fdp = descriptor_pb2.FileDescriptorProto()
        try:
            fdp.ParseFromString(blob)
        except Exception:  # noqa: BLE001 - candidate simply is not a descriptor
            continue
        if fdp.name != name:
            continue
        # strongest extent proof: canonical re-serialisation is byte identical
        if fdp.SerializeToString() != blob:
            continue
        found = FoundDescriptor(name=name, start=offset, end=end, blob=blob, fdp=fdp)
        if pe is not None:
            section = pe.section_for_offset(offset)
            found.section = section.name if section else None
            found.rva = pe.offset_to_rva(offset)
            found.va = pe.offset_to_va(offset)
        descriptors.append(found)

    pbcc_units = sorted({match.group().decode("latin1") for match in PBCC_RE.finditer(data)})
    occurrences: dict[str, list[int]] = {}
    for found in descriptors:
        occurrences.setdefault(found.sha256, []).append(found.start)
    descriptors.sort(key=lambda item: item.start)
    return DiscoveryResult(descriptors, len(find_name_candidates(data)), pbcc_units,
                           occurrences)


# --------------------------------------------------------------------------- #
# .proto text emission
# --------------------------------------------------------------------------- #


class UnsupportedSchema(RuntimeError):
    """Raised when a descriptor uses a construct this emitter will not render."""


# proto2 upper bound for `extensions ... to max;` (DescriptorProto.extension_range.end
# is exclusive, so the inclusive maximum field number 536870911 is stored as +1).
EXTENSION_MAX_EXCLUSIVE = 536870912


def render_range_end(end: int) -> str:
    return "max" if end >= EXTENSION_MAX_EXCLUSIVE else str(end - 1)


def quote_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"%s"' % escaped


def render_option_value(descriptor, value) -> str:
    if descriptor.type == TYPE_ENUM:
        return descriptor.enum_type.values_by_number[int(value)].name
    if descriptor.type in (9, 12):
        return quote_string(value)
    if descriptor.type == 8:
        return "true" if value else "false"
    if descriptor.type in (1, 2):
        return repr(float(value))
    if descriptor.type == TYPE_MESSAGE:
        raise UnsupportedSchema(
            "nested option message %r is not rendered" % descriptor.name
        )
    return str(int(value))


class ProtoEmitter:
    """Render a FileDescriptorProto back into readable proto2 source."""

    def __init__(self, fdp: descriptor_pb2.FileDescriptorProto) -> None:
        self.fdp = fdp
        self.lines: list[str] = []

    def render(self, header_comments: Sequence[str] = ()) -> str:
        for comment in header_comments:
            self.lines.append("// " + comment)
        if not self.fdp.syntax:
            self.lines.append(
                "// syntax: proto2 (implicit - the recovered descriptor has no syntax field)"
            )
        else:
            self.lines.append('syntax = "%s";' % self.fdp.syntax)
        if self.fdp.package:
            self.lines.append("package %s;" % self.fdp.package)
        for dependency in self.fdp.dependency:
            self.lines.append('import "%s";' % dependency)
        self.lines.append("")
        self._emit_options(self.fdp.options, "")
        if self.fdp.options.ListFields():
            self.lines.append("")
        for enum in self.fdp.enum_type:
            self._emit_enum(enum, "")
            self.lines.append("")
        for message in self.fdp.message_type:
            self._emit_message(message, "")
            self.lines.append("")
        if self.fdp.extension:
            raise UnsupportedSchema("file level extensions are not rendered")
        if self.fdp.service:
            raise UnsupportedSchema("services are not rendered")
        while self.lines and self.lines[-1] == "":
            self.lines.pop()
        return "\n".join(self.lines) + "\n"

    def _emit_options(self, options, indent: str) -> None:
        if not options.ListFields():
            return
        for descriptor, value in options.ListFields():
            self.lines.append(
                "%soption %s = %s;"
                % (indent, descriptor.name, render_option_value(descriptor, value))
            )

    def _emit_message(self, message, indent: str) -> None:
        self.lines.append("%smessage %s {" % (indent, message.name))
        inner = indent + "  "
        self._emit_options(message.options, inner)
        for descriptor in message.field:
            self._emit_field(descriptor, inner)
        for extension_range in message.extension_range:
            self.lines.append(
                "%sextensions %d to %s;"
                % (inner, extension_range.start, render_range_end(extension_range.end))
            )
        if message.reserved_range or message.reserved_name:
            raise UnsupportedSchema("reserved ranges are not rendered")
        for enum in message.enum_type:
            self.lines.append("")
            self._emit_enum(enum, inner)
        for nested in message.nested_type:
            self.lines.append("")
            self._emit_message(nested, inner)
        self.lines.append("%s}" % indent)

    def _emit_enum(self, enum, indent: str) -> None:
        self.lines.append("%senum %s {" % (indent, enum.name))
        inner = indent + "  "
        self._emit_options(enum.options, inner)
        for value in enum.value:
            self._emit_options(value.options, inner)
            self.lines.append("%s%s = %d;" % (inner, value.name, value.number))
        self.lines.append("%s}" % indent)

    def _emit_field(self, descriptor, indent: str) -> None:
        if descriptor.type == TYPE_GROUP:
            raise UnsupportedSchema("group fields are not rendered")
        label = FIELD_LABELS.get(descriptor.label, "optional")
        annotations: list[str] = []
        if descriptor.HasField("default_value"):
            annotations.append("default = %s" % self._render_default(descriptor))
        if descriptor.HasField("options"):
            for option_descriptor, value in descriptor.options.ListFields():
                annotations.append(
                    "%s = %s"
                    % (option_descriptor.name, render_option_value(option_descriptor, value))
                )
        suffix = (" [%s]" % ", ".join(annotations)) if annotations else ""
        self.lines.append(
            "%s%s %s %s = %d%s;"
            % (indent, label, self._field_type(descriptor), descriptor.name,
               descriptor.number, suffix)
        )

    def _field_type(self, descriptor) -> str:
        if descriptor.type in SCALAR_TYPES:
            return SCALAR_TYPES[descriptor.type]
        if descriptor.type in (TYPE_MESSAGE, TYPE_ENUM):
            if not descriptor.type_name:
                raise UnsupportedSchema("field %r lacks type_name" % descriptor.name)
            return descriptor.type_name
        raise UnsupportedSchema("field %r has unknown type %d"
                                % (descriptor.name, descriptor.type))

    @staticmethod
    def _render_default(descriptor) -> str:
        raw = descriptor.default_value
        if descriptor.type in (9, 12):
            return quote_string(raw)
        if descriptor.type == 8:
            return "true" if raw == "true" else "false"
        return raw


# --------------------------------------------------------------------------- #
# .proto text parser -- proves the emitted text round-trips
# --------------------------------------------------------------------------- #

TOKEN_RE = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<comment>//[^\n]*|/\*.*?\*/)
    | (?P<float>-?(?:\d+\.\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?))
    | (?P<int>-?(?:0[xX][0-9a-fA-F]+|\d+))
    | (?P<str>"(?:[^"\\]|\\.)*")
    | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<punct>[{}()\[\]=;,.<>:+\-])
    """,
    re.VERBOSE | re.DOTALL,
)

ESCAPES = {
    "n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'",
    "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "?": "?",
}


def unescape(text: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\" or index + 1 >= len(text):
            out.append(char)
            index += 1
            continue
        nxt = text[index + 1]
        if nxt in ESCAPES:
            out.append(ESCAPES[nxt])
            index += 2
            continue
        if nxt == "x":
            match = re.match(r"[0-9a-fA-F]{1,2}", text[index + 2:])
            if match:
                out.append(chr(int(match.group(), 16)))
                index += 2 + len(match.group())
                continue
        if nxt.isdigit():
            match = re.match(r"[0-7]{1,3}", text[index + 1:])
            if match:
                out.append(chr(int(match.group(), 8)))
                index += 1 + len(match.group())
                continue
        out.append(nxt)
        index += 2
    return "".join(out)


class ProtoTextParser:
    """Parse the proto2 subset that :class:`ProtoEmitter` produces."""

    def __init__(self, text: str, symbols: dict[str, int], file_name: str | None = None) -> None:
        self.tokens: list[tuple[str, str, int]] = []
        self.symbols = symbols
        # FileDescriptorProto.name has no .proto surface syntax: it comes from the
        # path of the file being compiled, so the expected name is injected here.
        self.file_name = file_name
        position = 0
        line = 1
        while position < len(text):
            match = TOKEN_RE.match(text, position)
            if not match:
                raise UnsupportedSchema(
                    "tokenizer stuck at line %d near %r"
                    % (line, text[position:position + 40])
                )
            value = match.group()
            if match.lastgroup not in ("ws", "comment"):
                self.tokens.append((match.lastgroup, value, line))
            line += value.count("\n")
            position = match.end()
        self.index = 0

    # -- token helpers ------------------------------------------------------
    def peek(self, ahead: int = 0):
        position = self.index + ahead
        return self.tokens[position] if position < len(self.tokens) else None

    def next(self):
        token = self.peek()
        if token is None:
            raise UnsupportedSchema("unexpected end of .proto text")
        self.index += 1
        return token

    def expect(self, value: str):
        token = self.next()
        if token[1] != value:
            raise UnsupportedSchema(
                "line %d: expected %r, got %r" % (token[2], value, token[1])
            )
        return token

    def accept(self, value: str) -> bool:
        token = self.peek()
        if token is not None and token[1] == value:
            self.index += 1
            return True
        return False

    def ident(self) -> str:
        kind, value, line = self.next()
        if kind != "ident":
            raise UnsupportedSchema("line %d: expected identifier, got %r" % (line, value))
        return value

    def dotted(self) -> str:
        leading = self.accept(".")
        parts = [self.ident()]
        while self.accept("."):
            parts.append(self.ident())
        name = ".".join(parts)
        return "." + name if leading else name

    def number(self) -> int:
        kind, value, line = self.next()
        if kind == "int":
            return int(value, 0)
        if kind == "float":
            return int(float(value))
        raise UnsupportedSchema("line %d: expected number, got %r" % (line, value))

    def quoted(self) -> str:
        kind, value, line = self.next()
        if kind != "str":
            raise UnsupportedSchema("line %d: expected string, got %r" % (line, value))
        return unescape(value[1:-1])

    # -- grammar -----------------------------------------------------------
    def parse(self) -> descriptor_pb2.FileDescriptorProto:
        fdp = descriptor_pb2.FileDescriptorProto()
        if self.file_name is not None:
            fdp.name = self.file_name
        while self.peek() is not None:
            value = self.peek()[1]
            if value == "syntax":
                self.next()
                self.expect("=")
                fdp.syntax = self.quoted()
                self.expect(";")
            elif value == "package":
                self.next()
                fdp.package = self.dotted()
                self.expect(";")
            elif value == "import":
                self.next()
                if self.peek()[1] in ("public", "weak"):
                    self.next()
                fdp.dependency.append(self.quoted())
                self.expect(";")
            elif value == "option":
                self.next()
                self.parse_option(fdp.options)
            elif value == "message":
                self.next()
                self.parse_message(fdp.message_type.add())
            elif value == "enum":
                self.next()
                self.parse_enum(fdp.enum_type.add())
            else:
                raise UnsupportedSchema(
                    "line %d: unsupported top level token %r" % (self.peek()[2], value)
                )
        return fdp

    def parse_option(self, options) -> None:
        if self.peek()[1] == "(":
            raise UnsupportedSchema("custom options are not supported")
        name = self.ident()
        self.expect("=")
        setattr(options, name, self.read_option_value(options, name))
        self.expect(";")

    def read_option_value(self, options, name: str):
        descriptor = options.DESCRIPTOR.fields_by_name[name]
        if descriptor.type in (9, 12):
            return self.quoted()
        if descriptor.type == 8:
            _, value, line = self.next()
            if value not in ("true", "false"):
                raise UnsupportedSchema("line %d: bad bool %r" % (line, value))
            return value == "true"
        if descriptor.type == TYPE_ENUM:
            _, value, line = self.next()
            known = descriptor.enum_type.values_by_name
            if value not in known:
                raise UnsupportedSchema("line %d: unknown enum value %r" % (line, value))
            return known[value].number
        if descriptor.type in (1, 2):
            return float(self.next()[1])
        return self.number()

    def parse_message(self, message) -> None:
        message.name = self.ident()
        self.expect("{")
        while not self.accept("}"):
            token = self.peek()
            if token is None:
                raise UnsupportedSchema("unterminated message %r" % message.name)
            value = token[1]
            if value == "message":
                self.next()
                self.parse_message(message.nested_type.add())
            elif value == "enum":
                self.next()
                self.parse_enum(message.enum_type.add())
            elif value == "option":
                self.next()
                self.parse_option(message.options)
            elif value == "extensions":
                self.next()
                self.parse_extension_range(message)
            elif value in FIELD_LABELS.values():
                self.parse_field(message)
            elif value in ("reserved", "extend", "oneof", "group"):
                raise UnsupportedSchema(
                    "line %d: unsupported message member %r" % (token[2], value)
                )
            else:
                raise UnsupportedSchema("line %d: unexpected token %r" % (token[2], value))

    def parse_extension_range(self, message) -> None:
        entry = message.extension_range.add()
        entry.start = self.number()
        if self.accept("to"):
            if self.peek() is not None and self.peek()[1] == "max":
                self.next()
                entry.end = EXTENSION_MAX_EXCLUSIVE
            else:
                entry.end = self.number() + 1
        else:
            entry.end = entry.start + 1
        self.expect(";")

    def parse_field(self, message) -> None:
        descriptor = message.field.add()
        descriptor.label = LABEL_TO_NUMBER[self.next()[1]]
        type_token = self.dotted()
        descriptor.name = self.ident()
        self.expect("=")
        descriptor.number = self.number()
        if type_token in TYPE_NAME_TO_NUMBER:
            descriptor.type = TYPE_NAME_TO_NUMBER[type_token]
        else:
            if type_token not in self.symbols:
                raise UnsupportedSchema("unknown field type %r" % type_token)
            descriptor.type = self.symbols[type_token]
            descriptor.type_name = type_token
        if self.accept("["):
            while True:
                name = self.ident()
                self.expect("=")
                if name == "default":
                    descriptor.default_value = self.read_default(descriptor)
                else:
                    setattr(descriptor.options, name,
                            self.read_option_value(descriptor.options, name))
                if not self.accept(","):
                    break
            self.expect("]")
        self.expect(";")

    def read_default(self, descriptor) -> str:
        kind, value, line = self.peek()
        if kind == "str":
            return self.quoted()
        if kind == "ident":
            self.next()
            return value
        if kind in ("int", "float"):
            self.next()
            return value
        raise UnsupportedSchema("line %d: bad default %r" % (line, value))

    def parse_enum(self, enum) -> None:
        enum.name = self.ident()
        self.expect("{")
        while not self.accept("}"):
            token = self.peek()
            if token is None:
                raise UnsupportedSchema("unterminated enum %r" % enum.name)
            if token[1] == "option":
                self.next()
                self.parse_option(enum.options)
                continue
            entry = enum.value.add()
            entry.name = self.ident()
            self.expect("=")
            entry.number = self.number()
            self.expect(";")


def collect_symbols(fdps: Sequence[descriptor_pb2.FileDescriptorProto]) -> dict[str, int]:
    """Map fully qualified type name -> FieldDescriptorProto type number."""
    symbols: dict[str, int] = {}

    def walk(prefix: str, message) -> None:
        full = prefix + "." + message.name
        symbols[full] = TYPE_MESSAGE
        for enum in message.enum_type:
            symbols[full + "." + enum.name] = TYPE_ENUM
        for nested in message.nested_type:
            walk(full, nested)

    for fdp in fdps:
        prefix = ("." + fdp.package) if fdp.package else ""
        for message in fdp.message_type:
            walk(prefix, message)
        for enum in fdp.enum_type:
            symbols[prefix + "." + enum.name] = TYPE_ENUM
    return symbols


# --------------------------------------------------------------------------- #
# inventory
# --------------------------------------------------------------------------- #


def field_record(descriptor) -> dict:
    record = {
        "number": descriptor.number,
        "name": descriptor.name,
        "label": FIELD_LABELS.get(descriptor.label, "optional"),
        "type": TYPE_TO_NAME.get(descriptor.type, "unknown"),
    }
    if descriptor.type_name:
        record["type_name"] = descriptor.type_name
    if descriptor.HasField("default_value"):
        record["default_value"] = descriptor.default_value
    if descriptor.HasField("options") and descriptor.options.ListFields():
        record["options"] = {
            option.name: render_option_value(option, value)
            for option, value in descriptor.options.ListFields()
        }
    return record


def message_record(prefix: str, message) -> dict:
    full = prefix + "." + message.name
    record = {
        "name": message.name,
        "full_name": full,
        "field_count": len(message.field),
        "fields": [field_record(descriptor) for descriptor in message.field],
    }
    if message.enum_type:
        record["enums"] = [enum_record(full, enum) for enum in message.enum_type]
    if message.nested_type:
        record["messages"] = [message_record(full, nested) for nested in message.nested_type]
    return record


def enum_record(prefix: str, enum) -> dict:
    return {
        "name": enum.name,
        "full_name": prefix + "." + enum.name,
        "values": [{"name": value.name, "number": value.number} for value in enum.value],
    }


def count_messages(records: Sequence[dict]) -> int:
    return sum(1 + count_messages(record.get("messages", [])) for record in records)


def count_fields(records: Sequence[dict]) -> int:
    return sum(
        len(record["fields"]) + count_fields(record.get("messages", [])) for record in records
    )


def count_enums(records: Sequence[dict]) -> int:
    return sum(
        len(record.get("enums", [])) + count_enums(record.get("messages", []))
        for record in records
    )


def build_inventory(
    binary: Path,
    data: bytes,
    discovery: DiscoveryResult,
    validation: dict,
    unrenderable: Sequence[dict],
) -> dict:
    files = []
    totals = {"messages": 0, "fields": 0, "enums": 0}
    for found in discovery.descriptors:
        prefix = ("." + found.fdp.package) if found.fdp.package else ""
        messages = [message_record(prefix, message) for message in found.fdp.message_type]
        enums = [enum_record(prefix, enum) for enum in found.fdp.enum_type]
        message_total = count_messages(messages)
        field_total = count_fields(messages)
        enum_total = len(enums) + count_enums(messages)
        is_game = not found.name.startswith("google/")
        if is_game:
            totals["messages"] += message_total
            totals["fields"] += field_total
            totals["enums"] += enum_total
        files.append(
            {
                "name": found.name,
                "package": found.fdp.package,
                "syntax": found.fdp.syntax or "proto2",
                "kind": "game-protocol" if is_game else "protobuf-runtime",
                "length": len(found.blob),
                "sha256": found.sha256,
                "offset": {
                    "file_offset": found.start,
                    "end_offset": found.end,
                    "rva": found.rva,
                    "va": found.va,
                    "section": found.section,
                },
                "occurrences": discovery.occurrences.get(found.sha256, [found.start]),
                "dependencies": list(found.fdp.dependency),
                "message_count": message_total,
                "field_count": field_total,
                "enum_count": enum_total,
                "messages": messages,
                "enums": enums,
            }
        )
    game_files = [item for item in files if item["kind"] == "game-protocol"]
    return {
        "tool": "tools/export_myhero_protos.py",
        "binary": {
            "path": binary.as_posix(),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "summary": {
            "descriptor_files": len(files),
            "game_descriptor_files": len(game_files),
            "game_messages": totals["messages"],
            "game_fields": totals["fields"],
            "game_enums": totals["enums"],
            "total_messages": sum(item["message_count"] for item in files),
            "total_fields": sum(item["field_count"] for item in files),
            "total_enums": sum(item["enum_count"] for item in files),
            "name_field_candidates_scanned": discovery.name_candidates,
            "pbcc_units_found": len(discovery.pbcc_units),
            "pbcc_units": discovery.pbcc_units,
            "packages": sorted({item["package"] for item in files if item["package"]}),
            "game_packages": sorted({item["package"] for item in game_files}),
        },
        "validation": validation,
        "unrenderable_files": list(unrenderable),
        "files": files,
    }


# --------------------------------------------------------------------------- #
# offline verification
# --------------------------------------------------------------------------- #


def verify(descriptors: Sequence[FoundDescriptor], emitted: dict[str, str]) -> dict:
    checks: list[dict] = []
    symbols = collect_symbols([found.fdp for found in descriptors])

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    for found in descriptors:
        reparsed = descriptor_pb2.FileDescriptorProto()
        try:
            reparsed.ParseFromString(found.blob)
            ok = reparsed.SerializeToString() == found.blob
            detail = "%d bytes re-serialised identically=%s" % (len(found.blob), ok)
        except Exception as error:  # noqa: BLE001
            ok, detail = False, "%s: %s" % (type(error).__name__, error)
        record("binary-roundtrip:%s" % found.name, ok, detail)

    pool = DescriptorPool()
    for found in descriptors:
        try:
            pool.Add(found.fdp)
            ok, detail = True, "DescriptorPool.Add accepted"
        except Exception as error:  # noqa: BLE001 - report the pool's own wording
            ok, detail = False, "%s: %s" % (type(error).__name__, error)
        record("descriptor-pool:%s" % found.name, ok, detail)

    for found in descriptors:
        text = emitted.get(found.name)
        if text is None:
            record("text-roundtrip:%s" % found.name, False, "no .proto text emitted")
            continue
        try:
            parsed = ProtoTextParser(text, symbols, found.name).parse()
            blob = parsed.SerializeToString()
            record(
                "text-roundtrip:%s" % found.name,
                blob == found.blob,
                "text re-parsed to %d bytes (expected %d), identical=%s"
                % (len(blob), len(found.blob), blob == found.blob),
            )
        except Exception as error:  # noqa: BLE001
            record(
                "text-roundtrip:%s" % found.name,
                False,
                "%s: %s" % (type(error).__name__, error),
            )

    descriptor_set = descriptor_pb2.FileDescriptorSet()
    for found in descriptors:
        descriptor_set.file.add().CopyFrom(found.fdp)
    blob = descriptor_set.SerializeToString()
    reloaded = descriptor_pb2.FileDescriptorSet()
    try:
        reloaded.ParseFromString(blob)
        record(
            "descriptor-set",
            len(reloaded.file) == len(descriptors),
            "%d files, %d bytes, re-parsed %d files"
            % (len(descriptors), len(blob), len(reloaded.file)),
        )
    except Exception as error:  # noqa: BLE001
        record("descriptor-set", False, "%s: %s" % (type(error).__name__, error))

    failed = [check for check in checks if not check["ok"]]
    return {
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failed),
        "checks_failed": len(failed),
        "ok": not failed,
        "checks": checks,
    }


# --------------------------------------------------------------------------- #
# static network leads
# --------------------------------------------------------------------------- #

NETWORK_DLL_HINTS = ("ws2_32", "wsock32", "mswsock", "wininet", "winhttp", "urlmon", "dnsapi")

# ws2_32.dll exports socket functions by ordinal; the order is stable across
# Windows versions.  Ordinal imports hide the API name from the import table,
# so this table makes the recovered network surface readable.
WS2_32_ORDINALS = {
    1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername",
    6: "getsockname", 7: "getsockopt", 8: "htonl", 9: "htons", 10: "ioctlsocket",
    11: "inet_addr", 12: "inet_ntoa", 13: "listen", 14: "ntohl", 15: "ntohs",
    16: "recv", 17: "recvfrom", 18: "select", 19: "send", 20: "sendto",
    21: "setsockopt", 22: "shutdown", 23: "socket", 24: "GetAddrInfoW",
    51: "gethostbyaddr", 52: "gethostbyname", 53: "getprotobyname",
    54: "getprotobynumber", 55: "getservbyname", 56: "getservbyport",
    57: "gethostname", 101: "WSAAsyncSelect", 102: "WSAAsyncGetHostByAddr",
    103: "WSAAsyncGetHostByName", 104: "WSAAsyncGetProtoByNumber",
    105: "WSAAsyncGetProtoByName", 106: "WSAAsyncGetServByPort",
    107: "WSAAsyncGetServByName", 108: "WSACancelAsyncRequest",
    109: "WSASetBlockingHook", 110: "WSAUnhookBlockingHook",
    111: "WSAGetLastError", 112: "WSASetLastError", 113: "WSACancelBlockingCall",
    114: "WSAIsBlocking", 115: "WSAStartup", 116: "WSACleanup",
    151: "__WSAFDIsSet",
}

# How an absolute 32-bit address can appear inside x86 code.  (bytes before the
# address, mnemonic).  Checked longest prefix first so `c7 05` beats `05`.
ADDRESS_PATTERNS = (
    (3, b"\xc7\x05", "mov dword ptr [addr], imm32"),
    (2, b"\xff\x15", "call dword ptr [addr]"),
    (2, b"\xff\x25", "jmp dword ptr [addr]"),
    (2, b"\xff\x05", "inc dword ptr [addr]"),
    (2, b"\xff\x0d", "dec dword ptr [addr]"),
    (2, b"\xf7\x05", "test dword ptr [addr], imm32"),
    (2, b"\x8b", "mov reg, dword ptr [addr]"),
    (2, b"\x89", "mov dword ptr [addr], reg"),
    (2, b"\x8d", "lea reg, [addr]"),
    (1, b"\x68", "push imm32"),
    (1, b"\xa1", "mov eax, dword ptr [addr]"),
    (1, b"\xa3", "mov dword ptr [addr], eax"),
)

FOCUS_PATTERNS = (
    (
        "config-key",
        re.compile(
            rb"m_config\.|^\[(?:URL|PORT|SERVERIP|ZONE|CONFIGPATH|NETWORK)\]$"
            rb"|config\.ini|\bzoneindex\b",
            re.IGNORECASE,
        ),
    ),
    ("socket-event", re.compile(rb"[Ss]coket|WinSock", re.IGNORECASE)),
    (
        "endpoint",
        re.compile(
            rb"https?://|[a-z0-9\-]{3,}\.(?:com|cn|net)\b"
            rb"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
        ),
    ),
    ("proto-metadata", re.compile(rb"NetCommand|\.proto\Z")),
)


def import_display_name(item: Import) -> str:
    """Human readable import name, resolving ws2_32 ordinals."""
    if item.dll.lower().startswith("ws2_32") and item.name.startswith("ordinal_"):
        ordinal = int(item.name.split("_")[1])
        return WS2_32_ORDINALS.get(ordinal, item.name)
    return item.name


def classify_reference(data: bytes, index: int) -> tuple[int, str] | None:
    """Return ``(instruction_start, kind)`` for an absolute address at ``index``.

    Only real x86 addressing forms are accepted, so the result is a provable
    instruction boundary instead of a lucky unaligned decode.
    """
    for back, prefix, kind in ADDRESS_PATTERNS:
        start = index - back
        if start < 0 or data[start:start + len(prefix)] != prefix:
            continue
        if prefix in (b"\x8b", b"\x89", b"\x8d"):
            modrm = data[index - 1]
            if modrm & 0xC7 != 0x05:  # mod=00, rm=101 -> disp32, no base/index
                continue
        return start, kind
    if index >= 1 and 0xB8 <= data[index - 1] <= 0xBF:
        return index - 1, "mov reg, imm32"
    return None


def describe_reference(data: bytes, pe: PeImage, index: int, disassembler) -> dict | None:
    """Classify and disassemble the instruction that consumes ``index``'s dword."""
    classified = classify_reference(data, index)
    if classified is None:
        return None
    start, kind = classified
    instruction = None
    if disassembler is not None:
        decoded = list(disassembler.disasm(data[start:start + 16], pe.offset_to_va(start)))
        if decoded:
            instruction = "%s %s" % (decoded[0].mnemonic, decoded[0].op_str)
    return {
        "kind": kind,
        "instruction_va": pe.offset_to_va(start),
        "instruction_rva": pe.offset_to_rva(start),
        "instruction_file_offset": start,
        "instruction": instruction,
    }


NETWORK_SYMBOL_HINTS = (
    "send", "recv", "connect", "socket", "bind", "listen", "accept", "gethostby",
    "getaddrinfo", "inet_addr", "inet_ntoa", "wsastartup", "closesocket", "select",
    "ioctlsocket", "setsockopt", "getsockopt",
)
# Strong keywords only: weak ones ("ip", "port", "net") match thousands of runs.
STRING_RE = re.compile(
    rb"https?://|wss?://|ftp://|[a-z0-9\-]+\.(?:com|cn|net)\b|NetCommand"
    rb"|ParseFromString|SerializeToString|protobuf|reconnect|disconnect"
    rb"|socket|GateServer|ZoneServer|LoginServer|zoneindex",
    re.IGNORECASE,
)


def probable_function_start(data: bytes, offset: int, limit: int = 8192) -> dict | None:
    """Heuristically locate the enclosing function entry for a code offset."""
    low = max(0, offset - limit)
    window = data[low:offset]
    prologue = window.rfind(b"\x55\x8b\xec")
    padding = window.rfind(b"\xcc\xcc")
    best: dict | None = None
    if prologue >= 0:
        best = {"file_offset": low + prologue, "method": "push ebp / mov ebp, esp"}
    if padding >= 0:
        start = low + padding + 2
        if best is None or start > best["file_offset"]:
            best = {"file_offset": start, "method": "int3 padding"}
    return best


def collect_leads(data: bytes, pe: PeImage, descriptors: Sequence[FoundDescriptor]) -> dict:
    leads: dict = {
        "note": (
            "Static breadcrumbs only: the image is never loaded and no traffic is "
            "generated. Addresses are image-relative VAs (ImageBase + RVA) plus the "
            "matching file offset for verification in a disassembler."
        ),
        "image_base": pe.image_base,
        "sections": [
            {
                "name": section.name,
                "rva": section.virtual_address,
                "va": section.virtual_address + pe.image_base,
                "raw_pointer": section.raw_pointer,
                "raw_size": section.raw_size,
                "executable": section.is_code,
            }
            for section in pe.sections
        ],
        "network_imports": [],
        "network_api_call_sites": [],
        "network_functions": [],
        "descriptor_metadata_refs": [],
        "focus_strings": [],
        "interesting_strings": [],
        "pbcc_units": set(),
        "string_scan": {},
    }

    leads["network_imports"] = [
        {
            "dll": item.dll,
            "import_name": item.name,
            "api": import_display_name(item),
            "ordinal_inferred": item.name != import_display_name(item),
            "iat_rva": item.iat_rva,
            "iat_va": item.iat_rva + pe.image_base,
        }
        for item in pe.imports
        if any(hint in item.dll.lower() for hint in NETWORK_DLL_HINTS)
    ]
    leads["imported_modules"] = sorted({item.dll for item in pe.imports})
    inferred = {import_display_name(item).lower() for item in pe.imports}
    leads["network_symbols_present"] = sorted(
        name for name in inferred if any(hint in name for hint in NETWORK_SYMBOL_HINTS)
    )

    # Targets worth resolving back to code: proto metadata + network IAT slots.
    targets: list[tuple[int, str, str]] = []  # (va, label, group)
    for found in descriptors:
        if found.va is not None:
            targets.append((found.va, "descriptor-blob:%s" % found.name, "proto"))
        for match in list(re.finditer(re.escape(found.name.encode()) + b"\x00", data))[:1]:
            va = pe.offset_to_va(match.start())
            if va is not None:
                targets.append((va, "proto-name-string:%s" % found.name, "proto"))
    for match in PBCC_RE.finditer(data):
        va = pe.offset_to_va(match.start())
        if va is not None:
            unit = match.group().decode("latin1").rsplit("\\", 1)[-1]
            leads["pbcc_units"].add(unit)
    for item in pe.imports:
        if any(hint in item.dll.lower() for hint in NETWORK_DLL_HINTS):
            targets.append(
                (
                    item.iat_rva + pe.image_base,
                    "iat:%s!%s" % (item.dll, import_display_name(item)),
                    "network",
                )
            )

    seen_keys: set[tuple[int, str]] = set()
    unique_targets: list[tuple[int, str, str]] = []
    for item in targets:
        key = (item[0], item[1])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        unique_targets.append(item)
    targets = unique_targets

    # Strings that live inside a recovered descriptor blob are schema content,
    # not standalone .rdata constants: skip them to avoid duplicate noise.
    blob_ranges = [(found.start, found.end) for found in descriptors]

    def inside_blob(offset: int) -> bool:
        return any(start <= offset < end for start, end in blob_ranges)

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except ImportError:
        leads["capstone"] = False
        leads["descriptor_metadata_refs"] = [
            {"target": label, "target_va": va, "instruction": None}
            for va, label, group in targets
            if group == "proto"
        ]
        return leads

    disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
    leads["capstone"] = True

    for va, label, group in targets:
        needle = struct.pack("<I", va)
        start = 0
        hits = 0
        while hits < 16:
            index = data.find(needle, start)
            if index < 0:
                break
            start = index + 1
            if not pe.is_code_offset(index):
                continue
            hits += 1
            described = describe_reference(data, pe, index, disassembler)
            if described is None:
                continue
            entry = {
                "target": label,
                "target_va": va,
                "immediate_file_offset": index,
                "immediate_va": pe.offset_to_va(index),
                **described,
                "section": (pe.section_for_offset(index).name
                            if pe.section_for_offset(index) else None),
            }
            function = probable_function_start(data, index)
            if function:
                entry["probable_function_va"] = pe.offset_to_va(function["file_offset"])
                entry["probable_function_rva"] = pe.offset_to_rva(function["file_offset"])
                entry["probable_function_method"] = function["method"]
            if group == "network":
                leads["network_api_call_sites"].append(entry)
            else:
                leads["descriptor_metadata_refs"].append(entry)

    # Focused strings: configuration keys, socket event names, endpoints and
    # protobuf metadata, each with the code that references it.  These are the
    # highest value breadcrumbs for locating the connection/login path.
    leads["focus_strings"] = []
    for match in re.finditer(rb"[ -~]{4,200}", data):
        raw = match.group()
        if inside_blob(match.start()):
            continue
        for category, pattern in FOCUS_PATTERNS:
            if not pattern.search(raw):
                continue
            offset = match.start()
            record = {
                "category": category,
                "text": raw.decode("latin1")[:160],
                "va": pe.offset_to_va(offset),
                "rva": pe.offset_to_rva(offset),
                "file_offset": offset,
                "references": [],
            }
            va = pe.offset_to_va(offset)
            if va is not None:
                needle = struct.pack("<I", va)
                cursor = 0
                while len(record["references"]) < 8:
                    hit = data.find(needle, cursor)
                    if hit < 0:
                        break
                    cursor = hit + 1
                    if not pe.is_code_offset(hit):
                        continue
                    described = describe_reference(data, pe, hit, disassembler)
                    if described is None:
                        continue
                    function = probable_function_start(data, hit)
                    if function:
                        described["probable_function_va"] = pe.offset_to_va(
                            function["file_offset"]
                        )
                        described["probable_function_rva"] = pe.offset_to_rva(
                            function["file_offset"]
                        )
                    record["references"].append(described)
            leads["focus_strings"].append(record)
            break

    # readable strings with a VA, filtered to strong protocol/network keywords
    total_scanned = 0
    matches = 0
    for match in re.finditer(rb"[ -~]{6,200}", data):
        total_scanned += 1
        if not STRING_RE.search(match.group()) or inside_blob(match.start()):
            continue
        matches += 1
        if len(leads["interesting_strings"]) >= 400:
            continue
        offset = match.start()
        section = pe.section_for_offset(offset)
        leads["interesting_strings"].append(
            {
                "va": pe.offset_to_va(offset),
                "rva": pe.offset_to_rva(offset),
                "file_offset": offset,
                "section": section.name if section else None,
                "text": match.group().decode("latin1")[:160],
            }
        )
    leads["string_scan"] = {
        "printable_runs_scanned": total_scanned,
        "keyword_matches": matches,
        "recorded": len(leads["interesting_strings"]),
        "truncated": matches > len(leads["interesting_strings"]),
    }

    # Group socket API call sites by the function that contains them: this is the
    # shortlist of functions a reverse engineer should open first.
    grouped: dict[int, dict] = {}
    for site in leads["network_api_call_sites"]:
        function = site.get("probable_function_va")
        if function is None:
            continue
        bucket = grouped.setdefault(
            function, {"function_va": function, "apis": set(), "call_sites": []}
        )
        bucket["apis"].add(site["target"].split("!")[-1])
        bucket["call_sites"].append(site["instruction_va"])
    leads["network_functions"] = [
        {
            "function_va": value["function_va"],
            "apis": sorted(value["apis"]),
            "call_site_vas": sorted(set(value["call_sites"])),
        }
        for _, value in sorted(grouped.items())
    ]
    leads["pbcc_units"] = sorted(leads["pbcc_units"])
    return leads


# --------------------------------------------------------------------------- #
# export / verify-only
# --------------------------------------------------------------------------- #


def safe_relative(name: str) -> Path:
    parts = [part for part in name.split("/") if part not in ("", ".", "..")]
    return Path(*parts)


def write_proto_text(found: FoundDescriptor, binary: Path, out: Path) -> str:
    relative = safe_relative(found.name)
    header = [
        "Recovered FileDescriptorProto, re-emitted as .proto source.",
        "source binary : %s" % binary.as_posix(),
        "file offset   : 0x%x - 0x%x (%d bytes) in %s"
        % (found.start, found.end, len(found.blob), found.section or "?"),
        "image VA      : 0x%x" % (found.va or 0),
        "blob sha256   : %s" % found.sha256,
    ]
    text = ProtoEmitter(found.fdp).render(header)
    target = out / "proto" / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    return text


def export(args: argparse.Namespace) -> int:
    binary = Path(args.binary)
    data = binary.read_bytes()
    try:
        pe = PeImage(data)
    except ValueError as error:
        sys.stderr.write("warning: PE header parse failed (%s); offsets only\n" % error)
        pe = None

    discovery = discover(data, pe)
    if not discovery.descriptors:
        sys.stderr.write("no FileDescriptorProto blobs found in %s\n" % binary)
        return 2

    out = Path(args.out)
    emitted: dict[str, str] = {}
    unrenderable: list[dict] = []
    for found in discovery.descriptors:
        relative = safe_relative(found.name)
        raw_path = out / "raw" / relative.with_name(relative.name + ".fdproto.bin")
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_bytes(found.blob)
        try:
            emitted[found.name] = write_proto_text(found, binary, out)
        except UnsupportedSchema as error:
            unrenderable.append({"name": found.name, "reason": str(error)})

    validation = verify(discovery.descriptors, emitted)

    descriptor_set = descriptor_pb2.FileDescriptorSet()
    for found in discovery.descriptors:
        descriptor_set.file.add().CopyFrom(found.fdp)
    (out / "myhero_protocol.desc").write_bytes(descriptor_set.SerializeToString())

    inventory = build_inventory(binary, data, discovery, validation, unrenderable)
    (out / "inventory.json").write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out / "validation.json").write_text(
        json.dumps(validation, indent=2) + "\n", encoding="utf-8"
    )

    if pe is not None and not args.no_leads:
        leads = collect_leads(data, pe, discovery.descriptors)
        (out / "network_leads.json").write_text(
            json.dumps(leads, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    report(binary, data, inventory, validation, out)
    return 0 if validation["ok"] else 1


def report(binary: Path, data: bytes, inventory: dict, validation: dict, out: Path) -> None:
    summary = inventory["summary"]
    print("binary            : %s (%d bytes)" % (binary.as_posix(), len(data)))
    print("descriptor blobs  : %d" % summary["descriptor_files"])
    print("game protocol     : %d files, %d messages, %d fields, %d enums"
          % (summary["game_descriptor_files"], summary["game_messages"],
             summary["game_fields"], summary["game_enums"]))
    print("all recovered     : %d messages, %d fields, %d enums"
          % (summary["total_messages"], summary["total_fields"], summary["total_enums"]))
    print("packages          : %s" % ", ".join(summary["packages"]))
    print("pb.cc units       : %d" % summary["pbcc_units_found"])
    print("name candidates   : %d scanned" % summary["name_field_candidates_scanned"])
    print("validation        : %d/%d checks passed"
          % (validation["checks_passed"], validation["checks_total"]))
    for check in validation["checks"]:
        if not check["ok"]:
            print("  FAILED %s: %s" % (check["check"], check["detail"]))
    print("outputs           : %s" % out.as_posix())


def verify_only(args: argparse.Namespace) -> int:
    out = Path(args.out)
    raw_paths = sorted((out / "raw").rglob("*.fdproto.bin"))
    if not raw_paths:
        sys.stderr.write("no raw blobs under %s (run the export first)\n" % out)
        return 2
    descriptors: list[FoundDescriptor] = []
    for path in raw_paths:
        blob = path.read_bytes()
        fdp = descriptor_pb2.FileDescriptorProto()
        fdp.ParseFromString(blob)
        descriptors.append(FoundDescriptor(fdp.name, 0, len(blob), blob, fdp))
    emitted: dict[str, str] = {}
    for found in descriptors:
        target = out / "proto" / safe_relative(found.name)
        if target.exists():
            emitted[found.name] = target.read_text(encoding="utf-8")
    validation = verify(descriptors, emitted)

    set_path = out / "myhero_protocol.desc"
    extra = {"descriptor_set_present": set_path.exists()}
    if set_path.exists():
        loaded = descriptor_pb2.FileDescriptorSet()
        loaded.ParseFromString(set_path.read_bytes())
        extra["descriptor_set_files"] = len(loaded.file)
    print("verified blobs    : %d" % len(descriptors))
    for found in descriptors:
        print("  %-42s %6d bytes  sha256=%s" % (found.name, len(found.blob),
                                                 found.sha256[:16]))
    print("validation        : %d/%d checks passed"
          % (validation["checks_passed"], validation["checks_total"]))
    for check in validation["checks"]:
        if not check["ok"]:
            print("  FAILED %s: %s" % (check["check"], check["detail"]))
    print("descriptor set    : %s" % extra)
    return 0 if validation["ok"] else 1


def disasm(args: argparse.Namespace) -> int:
    """Print a function's disassembly so the report's claims can be re-checked."""
    binary = Path(args.binary)
    data = binary.read_bytes()
    pe = PeImage(data)
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    except ImportError:
        sys.stderr.write("capstone is required for --disasm (pip install capstone)\n")
        return 2
    for token in args.disasm.split(","):
        va = int(token.strip(), 0)
        offset = pe.va_to_offset(va)
        print("=== VA 0x%08x  file offset 0x%x ===" % (va, offset or 0))
        if offset is None:
            print("  <not mapped in section table>")
            continue
        disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
        printed = 0
        for insn in disassembler.disasm(data[offset:offset + args.count * 10], va):
            print("  0x%08x  %-26s %s %s"
                  % (insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str))
            printed += 1
            # Short guards return early; only treat `ret` as the end of the
            # function once a reasonable body has been printed.
            if (insn.mnemonic.startswith("ret") and printed >= 12) or printed >= args.count:
                break
        print()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Recover embedded FileDescriptorProto schemas from a PE client (static only)"
    )
    parser.add_argument(
        "--binary",
        default="artifacts/myhero_client_extracted/app/EngineCore.dll",
        help="PE image to scan (default: %(default)s)",
    )
    parser.add_argument(
        "--out",
        default="artifacts/recovered_protos",
        help="output directory (default: %(default)s)",
    )
    parser.add_argument(
        "--no-leads", action="store_true", help="skip network_leads.json generation"
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="re-verify previously exported artifacts without scanning the binary",
    )
    parser.add_argument(
        "--disasm",
        default=None,
        metavar="VA[,VA...]",
        help="disassemble the function(s) at the given image-relative address(es)",
    )
    parser.add_argument(
        "--count", type=int, default=80, help="instructions per function for --disasm"
    )
    args = parser.parse_args(argv)
    if args.disasm:
        return disasm(args)
    return verify_only(args) if args.verify_only else export(args)


if __name__ == "__main__":
    raise SystemExit(main())
