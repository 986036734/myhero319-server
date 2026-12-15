#!/usr/bin/env python3
"""Read-only, stdlib-only Lua 5.1 tail recovery audit for MyHero Resource.data archives.

Audits the untouched original Sina and Legacy ``Resource.data`` archives alongside an
experimental repack directory (default: ``artifacts/myhero_experimental_repack_6426_v4``)
to inventory every Lua script, recover dual-CRC32 verified filenames and UI load order,
diagnose exact Lua 5.1 truncation states, and strictly separate:
  1. Trailing-comment truncations that already parse as valid Lua 5.1;
  2. Tightly bounded structural-closing-only tails (missing only ``end``/brackets/``]]``);
  3. Narrow context-constrained single-token candidates (inferred, never authenticated);
  4. Unrecoverable business logic / missing statements / truncated strings or functions.

Safety & Scope Guarantees
-------------------------
* Pure Python 3 standard library; zero network access, zero third-party installs.
* Strictly read-only on all input archives, manifests, logs, and DLLs; writes ONLY to stdout.
* Never loads or executes native PE binaries and never executes target Lua code.
* Syntax-checking passes prove Lua 5.1 grammar compliance ONLY; they do NOT prove original
  byte recovery, semantic fidelity, or client playability. Never delete whole functions or
  silently swallow event handlers merely to pass syntax checks.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import sys
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_TOOLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TOOLS_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tools import build_myhero_data_index as bdi  # noqa: E402
from tools import extract_myhero_resources as emr  # noqa: E402

DEFAULT_SINA_ARCHIVE = Path("artifacts/myhero_official_sina_extracted/app/Resource.data")
DEFAULT_LEGACY_ARCHIVE = Path("artifacts/myhero_client_extracted/app/Resource.data")
DEFAULT_V4_REPACK_DIR = Path("artifacts/myhero_experimental_repack_6426_v4")
DEFAULT_SINA_DLL = Path("artifacts/myhero_official_sina_extracted/app/EngineCore.dll")

SHIELD_KEY = (0x753C851B, 0xDE91371A)
SHIELD_PREFIX_SHA256 = "5942cbab7415ec7276d069fea9a5589b3a6851170b1567c9137b130f3db1943a"
SHIELD_CANDIDATE_SUFFIX = b"e)\r\n\t\tend\r\n\tend\r\nend\r\n"

CREATEROLE_KEY = (0xE7E002DA, 0xACFAD7D9)

BLOCK_MARKER = 0x71757965
BLOCK_C0_XOR = 0x71757965
BLOCK_C1_XOR = 0x31303240
BLOCK_C2_XOR = 0x746F6D2E

LUA51_KEYWORDS: frozenset[str] = frozenset(
    {
        "and",
        "break",
        "do",
        "else",
        "elseif",
        "end",
        "false",
        "for",
        "function",
        "if",
        "in",
        "local",
        "nil",
        "not",
        "or",
        "repeat",
        "return",
        "then",
        "true",
        "until",
        "while",
    }
)

_BINOP_PRECEDENCE: dict[str, tuple[int, int]] = {
    "or": (1, 1),
    "and": (2, 2),
    "<": (3, 3),
    ">": (3, 3),
    "<=": (3, 3),
    ">=": (3, 3),
    "~=": (3, 3),
    "==": (3, 3),
    "..": (5, 4),
    "+": (6, 6),
    "-": (6, 6),
    "*": (7, 7),
    "/": (7, 7),
    "%": (7, 7),
    "^": (10, 9),
}
_UNOP_PRECEDENCE = 8

_BINARY_MEDIA_TYPES = frozenset(
    {
        "dds",
        "png",
        "jpeg",
        "ogg",
        "wav",
        "bmp",
        "tga",
        "ogre_mesh",
        "ogre_skeleton",
        "ani_cursor",
        "cursor",
        "ttf_font",
        "pe_binary",
        "ole2",
        "tblx",
        "xor_f1_zip",
        "zip",
        "riff",
    }
)

_LAYOUT_NAME_RE = re.compile(r'<Layout\b[^>]*\bName\s*=\s*"([^"]+)"')
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_LUA_HANDLER_FN_RE = re.compile(rb"\bfunction\s+([A-Za-z0-9_]+)_(?:PreLoad|OnLoad|OnEvent)\b")
_LUA_REF_RE = re.compile(rb"[A-Za-z0-9_./\\-]{1,80}\.lua\b", re.IGNORECASE)
_LUA_STRONG_MARKER_RE = re.compile(
    rb"(?:\bfunction\s+[A-Za-z_][A-Za-z0-9_.:]*\s*\(|\blocal\s+[A-Za-z_][A-Za-z0-9_]*|\bthis:[A-Za-z_]\w*\s*\(|\belseif\b)"
)


def dual_crc32_key(name: str | bytes) -> tuple[int, int]:
    """Compute MyHero's (c0, c1) = (crc32(lower), crc32(upper)) resource key."""
    raw = name.encode("utf-8") if isinstance(name, str) else name
    return (zlib.crc32(raw.lower()) & 0xFFFFFFFF, zlib.crc32(raw.upper()) & 0xFFFFFFFF)


def key_to_hex(key: tuple[int, int]) -> str:
    return f"{key[0]:08x}/{key[1]:08x}"


def stream_sha256(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def probe_local_lua_tooling(sina_dll: Path | None = None) -> dict[str, Any]:
    """Read-only probe of locally installed Lua compilers/parsers and DLL version strings."""
    cli_cmds = ("lua", "luac", "luajit", "luac5.1", "luac51", "lua5.1", "lua51")
    py_mods = ("luaparser", "lupa", "tree_sitter", "tree_sitter_lua", "ply", "lark")
    found_cli = {cmd: shutil.which(cmd) for cmd in cli_cmds}
    found_py = {mod: (importlib.util.find_spec(mod) is not None) for mod in py_mods}

    dll_lua_strings: list[str] = []
    if sina_dll is not None and sina_dll.is_file():
        blob = sina_dll.read_bytes()
        for m in sorted(set(re.findall(rb"Lua 5\.[0-9][^\x00\r\n]{0,70}", blob))):
            dll_lua_strings.append(m.decode("latin-1", errors="replace"))

    return {
        "external_cli_tools": found_cli,
        "any_external_cli_available": any(v is not None for v in found_cli.values()),
        "python_lua_parser_packages": found_py,
        "any_python_parser_package_available": any(found_py.values()),
        "builtin_parser": "stdlib_lua51_recursive_descent_parser (never executes target code)",
        "dll_lua_version_strings": dll_lua_strings,
    }


# ---------------------------------------------------------------------------------------
# Strict Lua 5.1.4 Lexer & Recursive-Descent Parser (pure stdlib, syntax-only)
# ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class LuaToken:
    kind: str  # "NAME" | "NUM" | "STR" | "KW" | "SYM" | "EOF"
    value: str
    line: int
    start: int
    end: int


class LuaLexError(Exception):
    def __init__(self, kind: str, message: str, line: int, pos: int) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.line = line
        self.pos = pos


class LuaParseError(Exception):
    def __init__(
        self,
        message: str,
        token: LuaToken,
        open_blocks: list[tuple[str, int]],
        open_delims: list[tuple[str, int]],
    ) -> None:
        super().__init__(message)
        self.message = message
        self.token = token
        self.open_blocks = list(open_blocks)
        self.open_delims = list(open_delims)


@dataclass(frozen=True)
class LuaParseResult:
    status: str  # "ok" | "lex_error" | "parse_error_eof" | "parse_error_mid"
    lex_error_kind: str | None
    error_message: str | None
    error_line: int | None
    error_offset: int | None
    near_token: str | None
    open_blocks: tuple[tuple[str, int], ...]
    open_delims: tuple[tuple[str, int], ...]
    last_token_kind: str | None
    last_token_value: str | None
    last_token_end: int
    ends_in_short_comment: bool
    has_utf8_bom: bool
    total_lines: int
    token_count: int


def lex_lua51(raw: bytes) -> tuple[list[LuaToken], bool, bool, int]:
    """Tokenize raw Lua 5.1 source bytes (1:1 latin-1 mapping matching PUC-Rio llex.c)."""
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("latin-1")
    n = len(text)
    i = 3 if has_bom else 0
    line = 1
    tokens: list[LuaToken] = []
    last_non_ws_was_short_comment = False

    def _check_long_bracket(idx: int) -> tuple[int, int] | None:
        if idx >= n or text[idx] != "[":
            return None
        j = idx + 1
        while j < n and text[j] == "=":
            j += 1
        if j < n and text[j] == "[":
            return (j - idx - 1, j + 1)
        return None

    def _read_long_bracket(
        start_pos: int, start_line: int, level: int, body_start: int, is_comment: bool
    ) -> str:
        nonlocal i, line
        closing = "]" + ("=" * level) + "]"
        pos = body_start
        cur_line = start_line
        while pos < n:
            if text.startswith(closing, pos):
                i = pos + len(closing)
                line = cur_line
                return text[body_start:pos]
            ch = text[pos]
            if ch == "\r":
                pos += 2 if (pos + 1 < n and text[pos + 1] == "\n") else 1
                cur_line += 1
            elif ch == "\n":
                pos += 2 if (pos + 1 < n and text[pos + 1] == "\r") else 1
                cur_line += 1
            else:
                pos += 1
        kind = "unterminated_long_comment" if is_comment else "unterminated_long_string"
        raise LuaLexError(kind, f"{kind} started at line {start_line}", cur_line, start_pos)

    while i < n:
        ch = text[i]
        if ch in " \t\v\f":
            i += 1
            continue
        if ch == "\r":
            i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
            line += 1
            last_non_ws_was_short_comment = False
            continue
        if ch == "\n":
            i += 2 if (i + 1 < n and text[i + 1] == "\r") else 1
            line += 1
            last_non_ws_was_short_comment = False
            continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            c_start, c_line = i, line
            lb = _check_long_bracket(i + 2)
            if lb is not None:
                _read_long_bracket(c_start, c_line, lb[0], lb[1], True)
                last_non_ws_was_short_comment = False
            else:
                i += 2
                while i < n and text[i] not in "\r\n":
                    i += 1
                last_non_ws_was_short_comment = True
            continue
        if ch == "[":
            lb = _check_long_bracket(i)
            if lb is not None:
                s_start, s_line = i, line
                val = _read_long_bracket(s_start, s_line, lb[0], lb[1], False)
                tokens.append(LuaToken("STR", val, s_line, s_start, i))
                last_non_ws_was_short_comment = False
                continue
        if ch in ('"', "'"):
            quote = ch
            s_start, s_line = i, line
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == quote:
                    i += 1
                    closed = True
                    break
                if c in "\r\n":
                    raise LuaLexError(
                        "unterminated_short_string",
                        f"unfinished string at line {line}",
                        line,
                        s_start,
                    )
                if c == "\\":
                    i += 1
                    if i >= n:
                        raise LuaLexError(
                            "unterminated_short_string",
                            f"unfinished string escape at EOF (line {line})",
                            line,
                            s_start,
                        )
                    if text[i] == "\r":
                        i += 2 if (i + 1 < n and text[i + 1] == "\n") else 1
                        line += 1
                    elif text[i] == "\n":
                        i += 2 if (i + 1 < n and text[i + 1] == "\r") else 1
                        line += 1
                    else:
                        i += 1
                    continue
                i += 1
            if not closed:
                raise LuaLexError(
                    "unterminated_short_string",
                    f"unfinished string at EOF (line {line})",
                    line,
                    s_start,
                )
            tokens.append(LuaToken("STR", text[s_start:i], s_line, s_start, i))
            last_non_ws_was_short_comment = False
            continue
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            n_start = i
            if ch == "0" and i + 1 < n and text[i + 1] in "xX":
                i += 2
                if i >= n or text[i] not in "0123456789abcdefABCDEF":
                    raise LuaLexError("malformed_number", f"malformed hex number at line {line}", line, n_start)
                while i < n and text[i] in "0123456789abcdefABCDEF":
                    i += 1
            else:
                while i < n and text[i].isdigit():
                    i += 1
                if i < n and text[i] == ".":
                    i += 1
                    while i < n and text[i].isdigit():
                        i += 1
                if i < n and text[i] in "eE":
                    i += 1
                    if i < n and text[i] in "+-":
                        i += 1
                    if i >= n or not text[i].isdigit():
                        raise LuaLexError(
                            "malformed_number",
                            f"malformed exponent at line {line}",
                            line,
                            n_start,
                        )
                    while i < n and text[i].isdigit():
                        i += 1
            tokens.append(LuaToken("NUM", text[n_start:i], line, n_start, i))
            last_non_ws_was_short_comment = False
            continue
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_":
            id_start = i
            i += 1
            while i < n and (
                ("A" <= text[i] <= "Z")
                or ("a" <= text[i] <= "z")
                or ("0" <= text[i] <= "9")
                or text[i] == "_"
            ):
                i += 1
            val = text[id_start:i]
            kind = "KW" if val in LUA51_KEYWORDS else "NAME"
            tokens.append(LuaToken(kind, val, line, id_start, i))
            last_non_ws_was_short_comment = False
            continue
        if text.startswith("...", i):
            tokens.append(LuaToken("SYM", "...", line, i, i + 3))
            i += 3
            last_non_ws_was_short_comment = False
            continue
        if text.startswith(("..", "==", "~=", "<=", ">="), i):
            tokens.append(LuaToken("SYM", text[i : i + 2], line, i, i + 2))
            i += 2
            last_non_ws_was_short_comment = False
            continue
        if ch in "+-*/%^#<>=(){}[];:,.":
            tokens.append(LuaToken("SYM", ch, line, i, i + 1))
            i += 1
            last_non_ws_was_short_comment = False
            continue
        raise LuaLexError(
            "unexpected_char",
            f"unexpected byte 0x{ord(ch):02x} at line {line}",
            line,
            i,
        )

    tokens.append(LuaToken("EOF", "<eof>", line, n, n))
    return tokens, last_non_ws_was_short_comment, has_bom, line


class Lua51Parser:
    """Strict recursive-descent parser implementing Lua 5.1.4 grammar (syntax-only)."""

    def __init__(self, tokens: list[LuaToken]) -> None:
        self.tokens = tokens
        self.idx = 0
        self.open_blocks: list[tuple[str, int]] = []
        self.open_delims: list[tuple[str, int]] = []

    @property
    def cur(self) -> LuaToken:
        return self.tokens[self.idx]

    def peek(self, offset: int = 1) -> LuaToken:
        j = self.idx + offset
        return self.tokens[j] if j < len(self.tokens) else self.tokens[-1]

    def advance(self) -> LuaToken:
        tok = self.tokens[self.idx]
        if self.idx + 1 < len(self.tokens):
            self.idx += 1
        return tok

    def error(self, msg: str) -> None:
        raise LuaParseError(
            f"{msg} near '{self.cur.value}'",
            self.cur,
            self.open_blocks,
            self.open_delims,
        )

    def expect_kw(self, kw: str) -> LuaToken:
        if self.cur.kind == "KW" and self.cur.value == kw:
            return self.advance()
        self.error(f"'{kw}' expected")
        raise AssertionError("unreachable")

    def expect_sym(self, sym: str) -> LuaToken:
        if self.cur.kind == "SYM" and self.cur.value == sym:
            return self.advance()
        self.error(f"'{sym}' expected")
        raise AssertionError("unreachable")

    def expect_name(self) -> LuaToken:
        if self.cur.kind == "NAME":
            return self.advance()
        self.error("<name> expected")
        raise AssertionError("unreachable")

    def match_kw(self, kw: str) -> LuaToken | None:
        if self.cur.kind == "KW" and self.cur.value == kw:
            return self.advance()
        return None

    def match_sym(self, sym: str) -> LuaToken | None:
        if self.cur.kind == "SYM" and self.cur.value == sym:
            return self.advance()
        return None

    def parse_chunk(self) -> None:
        self.parse_block(follow=frozenset())
        if self.cur.kind != "EOF":
            self.error("<eof> expected")

    def parse_block(self, follow: frozenset[str]) -> None:
        while True:
            if self.cur.kind == "EOF" or (self.cur.kind == "KW" and self.cur.value in follow):
                break
            if self.cur.kind == "KW" and self.cur.value in ("return", "break"):
                self.parse_laststat()
                self.match_sym(";")
                break
            self.parse_stat()
            self.match_sym(";")

    def parse_laststat(self) -> None:
        tok = self.advance()
        if tok.value == "return":
            if not (
                self.cur.kind == "EOF"
                or (self.cur.kind == "SYM" and self.cur.value == ";")
                or (self.cur.kind == "KW" and self.cur.value in ("end", "else", "elseif", "until"))
            ):
                self.parse_explist()

    def parse_stat(self) -> None:
        c = self.cur
        if c.kind == "KW":
            if c.value == "if":
                self.parse_if()
                return
            if c.value == "while":
                tok = self.advance()
                self.open_blocks.append(("while", tok.line))
                self.parse_exp()
                self.expect_kw("do")
                self.parse_block(frozenset({"end"}))
                self.expect_kw("end")
                self.open_blocks.pop()
                return
            if c.value == "do":
                tok = self.advance()
                self.open_blocks.append(("do", tok.line))
                self.parse_block(frozenset({"end"}))
                self.expect_kw("end")
                self.open_blocks.pop()
                return
            if c.value == "for":
                self.parse_for()
                return
            if c.value == "repeat":
                tok = self.advance()
                self.open_blocks.append(("repeat", tok.line))
                self.parse_block(frozenset({"until"}))
                self.expect_kw("until")
                self.parse_exp()
                self.open_blocks.pop()
                return
            if c.value == "function":
                tok = self.advance()
                fname = self.parse_funcname()
                self.open_blocks.append((f"function:{fname}", tok.line))
                self.parse_funcbody()
                self.open_blocks.pop()
                return
            if c.value == "local":
                self.advance()
                if self.match_kw("function"):
                    nm = self.expect_name().value
                    self.open_blocks.append((f"local_function:{nm}", c.line))
                    self.parse_funcbody()
                    self.open_blocks.pop()
                else:
                    self.expect_name()
                    while self.match_sym(","):
                        self.expect_name()
                    if self.match_sym("="):
                        self.parse_explist()
                return
            self.error("unexpected symbol")

        kind = self.parse_primaryexp()
        if kind == "call":
            return
        if kind != "var":
            self.error("syntax error")
        while self.match_sym(","):
            if self.parse_primaryexp() != "var":
                self.error("syntax error")
        self.expect_sym("=")
        self.parse_explist()

    def parse_if(self) -> None:
        tok = self.advance()
        self.open_blocks.append(("if", tok.line))
        self.parse_exp()
        self.expect_kw("then")
        self.parse_block(frozenset({"elseif", "else", "end"}))
        while self.match_kw("elseif"):
            self.parse_exp()
            self.expect_kw("then")
            self.parse_block(frozenset({"elseif", "else", "end"}))
        if self.match_kw("else"):
            self.parse_block(frozenset({"end"}))
        self.expect_kw("end")
        self.open_blocks.pop()

    def parse_for(self) -> None:
        tok = self.advance()
        self.open_blocks.append(("for", tok.line))
        self.expect_name()
        if self.match_sym("="):
            self.parse_exp()
            self.expect_sym(",")
            self.parse_exp()
            if self.match_sym(","):
                self.parse_exp()
        else:
            while self.match_sym(","):
                self.expect_name()
            self.expect_kw("in")
            self.parse_explist()
        self.expect_kw("do")
        self.parse_block(frozenset({"end"}))
        self.expect_kw("end")
        self.open_blocks.pop()

    def parse_funcname(self) -> str:
        parts = [self.expect_name().value]
        while self.match_sym("."):
            parts.append("." + self.expect_name().value)
        if self.match_sym(":"):
            parts.append(":" + self.expect_name().value)
        return "".join(parts)

    def parse_funcbody(self) -> None:
        lp = self.expect_sym("(")
        self.open_delims.append(("(", lp.line))
        if not (self.cur.kind == "SYM" and self.cur.value == ")"):
            if not self.match_sym("..."):
                self.expect_name()
                while self.match_sym(","):
                    if self.match_sym("..."):
                        break
                    self.expect_name()
        self.expect_sym(")")
        self.open_delims.pop()
        self.parse_block(frozenset({"end"}))
        self.expect_kw("end")

    def parse_explist(self) -> None:
        self.parse_exp()
        while self.match_sym(","):
            self.parse_exp()

    def parse_exp(self, min_prec: int = 1) -> None:
        if (self.cur.kind == "KW" and self.cur.value == "not") or (
            self.cur.kind == "SYM" and self.cur.value in ("-", "#")
        ):
            self.advance()
            self.parse_exp(_UNOP_PRECEDENCE)
        else:
            self.parse_simpleexp()
        while True:
            op = self.cur.value if self.cur.kind in ("KW", "SYM") else None
            if op not in _BINOP_PRECEDENCE:
                break
            left_p, right_p = _BINOP_PRECEDENCE[op]
            if left_p < min_prec:
                break
            self.advance()
            self.parse_exp(right_p)

    def parse_simpleexp(self) -> None:
        c = self.cur
        if c.kind in ("NUM", "STR"):
            self.advance()
            return
        if c.kind == "KW" and c.value in ("nil", "true", "false"):
            self.advance()
            return
        if c.kind == "SYM" and c.value == "...":
            self.advance()
            return
        if c.kind == "SYM" and c.value == "{":
            self.parse_table()
            return
        if c.kind == "KW" and c.value == "function":
            tok = self.advance()
            self.open_blocks.append(("anon_function", tok.line))
            self.parse_funcbody()
            self.open_blocks.pop()
            return
        self.parse_primaryexp()

    def parse_primaryexp(self) -> str:
        if self.cur.kind == "NAME":
            self.advance()
            kind = "var"
        elif self.cur.kind == "SYM" and self.cur.value == "(":
            lp = self.advance()
            self.open_delims.append(("(", lp.line))
            self.parse_exp()
            self.expect_sym(")")
            self.open_delims.pop()
            kind = "expr"
        else:
            self.error("unexpected symbol")
            raise AssertionError("unreachable")
        while True:
            c = self.cur
            if c.kind == "SYM" and c.value == ".":
                self.advance()
                self.expect_name()
                kind = "var"
            elif c.kind == "SYM" and c.value == "[":
                lb = self.advance()
                self.open_delims.append(("[", lb.line))
                self.parse_exp()
                self.expect_sym("]")
                self.open_delims.pop()
                kind = "var"
            elif c.kind == "SYM" and c.value == ":":
                self.advance()
                self.expect_name()
                self.parse_args()
                kind = "call"
            elif (c.kind == "SYM" and c.value in ("(", "{")) or c.kind == "STR":
                self.parse_args()
                kind = "call"
            else:
                break
        return kind

    def parse_args(self) -> None:
        c = self.cur
        if c.kind == "SYM" and c.value == "(":
            lp = self.advance()
            self.open_delims.append(("(", lp.line))
            if not (self.cur.kind == "SYM" and self.cur.value == ")"):
                self.parse_explist()
            self.expect_sym(")")
            self.open_delims.pop()
        elif c.kind == "SYM" and c.value == "{":
            self.parse_table()
        elif c.kind == "STR":
            self.advance()
        else:
            self.error("function arguments expected")

    def parse_table(self) -> None:
        lb = self.expect_sym("{")
        self.open_delims.append(("{", lb.line))
        while not (self.cur.kind == "SYM" and self.cur.value == "}"):
            if self.cur.kind == "SYM" and self.cur.value == "[":
                sb = self.advance()
                self.open_delims.append(("[", sb.line))
                self.parse_exp()
                self.expect_sym("]")
                self.open_delims.pop()
                self.expect_sym("=")
                self.parse_exp()
            elif self.cur.kind == "NAME" and self.peek().kind == "SYM" and self.peek().value == "=":
                self.advance()
                self.advance()
                self.parse_exp()
            else:
                self.parse_exp()
            if not (self.match_sym(",") or self.match_sym(";")):
                break
        self.expect_sym("}")
        self.open_delims.pop()


def parse_lua51_syntax(raw: bytes) -> LuaParseResult:
    """Strictly check Lua 5.1 syntax without ever executing code."""
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    try:
        tokens, ends_in_short_comment, has_bom, total_lines = lex_lua51(raw)
    except LuaLexError as exc:
        return LuaParseResult(
            status="lex_error",
            lex_error_kind=exc.kind,
            error_message=exc.message,
            error_line=exc.line,
            error_offset=exc.pos,
            near_token="<eof>" if exc.pos >= len(raw) else None,
            open_blocks=(),
            open_delims=(),
            last_token_kind=None,
            last_token_value=None,
            last_token_end=exc.pos,
            ends_in_short_comment=False,
            has_utf8_bom=has_bom,
            total_lines=exc.line,
            token_count=0,
        )

    last_real = tokens[-2] if len(tokens) >= 2 else None
    parser = Lua51Parser(tokens)
    try:
        parser.parse_chunk()
        return LuaParseResult(
            status="ok",
            lex_error_kind=None,
            error_message=None,
            error_line=None,
            error_offset=None,
            near_token=None,
            open_blocks=(),
            open_delims=(),
            last_token_kind=last_real.kind if last_real else None,
            last_token_value=last_real.value if last_real else None,
            last_token_end=last_real.end if last_real else 0,
            ends_in_short_comment=ends_in_short_comment,
            has_utf8_bom=has_bom,
            total_lines=total_lines,
            token_count=len(tokens) - 1,
        )
    except LuaParseError as exc:
        is_eof = exc.token.kind == "EOF"
        return LuaParseResult(
            status="parse_error_eof" if is_eof else "parse_error_mid",
            lex_error_kind=None,
            error_message=exc.message,
            error_line=exc.token.line,
            error_offset=exc.token.start,
            near_token=exc.token.value,
            open_blocks=tuple(exc.open_blocks),
            open_delims=tuple(exc.open_delims),
            last_token_kind=last_real.kind if last_real else None,
            last_token_value=last_real.value if last_real else None,
            last_token_end=last_real.end if last_real else 0,
            ends_in_short_comment=ends_in_short_comment,
            has_utf8_bom=has_bom,
            total_lines=total_lines,
            token_count=len(tokens) - 1,
        )


# ---------------------------------------------------------------------------------------
# Broad Lua Candidate Detection (BOM, comments, keywords, dual-CRC32 — beyond detect_content_type)
# ---------------------------------------------------------------------------------------


def is_lua_candidate(
    raw: bytes,
    detected_type: str,
    verified_names: list[str],
) -> tuple[bool, str]:
    """Identify Lua scripts beyond extract_myhero_resources.detect_content_type."""
    if any(name.lower().endswith(".lua") for name in verified_names):
        return True, "crc32_verified_lua_name"
    if detected_type == "lua":
        return True, "detect_content_type_lua"
    if not raw or detected_type in _BINARY_MEDIA_TYPES:
        return False, "non_lua_binary_or_media"
    if detected_type in ("xml", "effect_script", "skill_script", "ogre_material", "ogre_particle", "maxscript"):
        return False, f"non_lua_{detected_type}"
    if b"\x00" in raw[:512]:
        return False, "contains_nul"

    body = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    s = body.lstrip(b" \t\r\n")
    if s.startswith((b"--", b"function ", b"local ", b"return ", b"if ", b"for ", b"while ", b"repeat ")):
        if _LUA_STRONG_MARKER_RE.search(body[:8192]):
            return True, "bom_or_comment_or_kw_lua_heuristic"
    if _LUA_STRONG_MARKER_RE.search(body[:8192]):
        return True, "body_lua_marker_heuristic"
    return False, "not_lua"


# ---------------------------------------------------------------------------------------
# Structural Closing Inference & Honest Tail Classification
# ---------------------------------------------------------------------------------------


def _detect_line_ending(raw: bytes) -> bytes:
    if b"\r\n" in raw:
        return b"\r\n"
    if b"\n" in raw:
        return b"\n"
    if b"\r" in raw:
        return b"\r"
    return b"\r\n"


def _minimal_closing_sequence(
    raw: bytes,
    pr: LuaParseResult,
    shortfall: int,
) -> tuple[bytes | None, int | None, str]:
    """Attempt strictly structural closing (ONLY delimiters + ``end`` + ``]]`` + whitespace).

    Never trims or deletes recovered prefix bytes. Never invents statements or identifiers.
    Returns ``(exact_length_suffix_or_None, minimal_tokens_len_or_None, note)``.
    """
    nl = _detect_line_ending(raw)

    # Case 1: Already valid Lua 5.1 on raw prefix (truncated inside trailing `--` comment)
    if pr.status == "ok":
        if shortfall == 0:
            return b"", 0, "complete_no_shortfall"
        return b" " * shortfall, 0, "already_valid_trailing_comment_space_pad"

    # Case 2: Unterminated long comment `--[[ ...` (e.g., GiftMessage.lua, ScreenCenterMsg.lua)
    if pr.status == "lex_error" and pr.lex_error_kind == "unterminated_long_comment":
        # Close the long comment first, then parse to discover any remaining open blocks.
        c_prefix = b"]" if raw.endswith(b"]") and not raw.endswith(b"]]") else b"]]"
        after_comment = raw + c_prefix
        pr2 = parse_lua51_syntax(after_comment)
        if pr2.status == "ok":
            if len(c_prefix) <= shortfall:
                return (
                    c_prefix + b" " * (shortfall - len(c_prefix)),
                    len(c_prefix),
                    "close_unterminated_long_comment",
                )
            return None, len(c_prefix), "long_comment_close_exceeds_shortfall"
        if pr2.status == "parse_error_eof" and pr2.error_message == "'end' expected near '<eof>'" and not pr2.open_delims:
            end_count = len(pr2.open_blocks)
            for sep in (nl, b" "):
                candidate_core = c_prefix + sep + (b"end" + sep) * end_count
                trimmed_core = candidate_core.rstrip(b"\r\n ")
                for core in (candidate_core, trimmed_core):
                    if len(core) <= shortfall:
                        padded = core + b" " * (shortfall - len(core))
                        if parse_lua51_syntax(raw + padded).status == "ok":
                            return padded, len(trimmed_core), "close_long_comment_and_open_ends"
        return None, None, "unterminated_long_comment_with_complex_remainder"

    if pr.status != "parse_error_eof":
        return None, None, f"not_eof_parse_error:{pr.status}:{pr.lex_error_kind}"

    # Case 3: Pure `'end' expected near '<eof>'` (no open parens/brackets/braces)
    if pr.error_message == "'end' expected near '<eof>'" and not pr.open_delims:
        # Must not be right after an unfinished keyword/operator like `return ` with missing expr
        # (Wait: in Lua 5.1 `return <eof>` parses as bare return and then expects `end`!
        # Detect trailing `return` immediately before EOF so we do NOT misclassify `FastChat.lua`!)
        if pr.last_token_kind == "KW" and pr.last_token_value == "return":
            return None, None, "truncated_after_return_keyword"
        # Detect trailing `then` with empty body where shortfall is large -> handled by budget check below
        end_count = len(pr.open_blocks)
        if end_count <= 0:
            return None, None, "unexpected_zero_open_blocks"

        # If raw ends inside a short comment `--...`, we MUST emit a newline before `end`!
        need_leading_nl = pr.ends_in_short_comment or (
            raw[-1:] not in (b" ", b"\t", b"\r", b"\n")
        )
        lead = nl if need_leading_nl else b""

        # Try clean indented/newline form first, then compact space-separated form
        candidates: list[bytes] = []
        # Indented multiline form
        parts: list[bytes] = [lead]
        for depth in range(end_count - 1, -1, -1):
            parts.append((b"\t" * depth) + b"end" + nl)
        candidates.append(b"".join(parts))
        # Unindented multiline form
        candidates.append(lead + (b"end" + nl) * end_count)
        # Compact without trailing newline
        candidates.append(lead + b" ".join([b"end"] * end_count))

        min_len = len(lead) + (3 * end_count) + max(0, end_count - 1)
        for core in candidates:
            if len(core) <= shortfall:
                padded = core + b" " * (shortfall - len(core))
                if parse_lua51_syntax(raw + padded).status == "ok":
                    return padded, min_len, "pure_end_closing"
        return None, min_len, "end_closing_exceeds_shortfall"

    # Case 4: Partial `end` keyword at EOF (`\te` or `\ten`) producing `'=' expected near '<eof>'`
    if (
        pr.error_message == "'=' expected near '<eof>'"
        and not pr.open_delims
        and pr.last_token_kind == "NAME"
        and pr.last_token_value in ("e", "en")
        and pr.last_token_end == len(raw)
        and len(pr.open_blocks) >= 1
    ):
        rem = b"nd" if pr.last_token_value == "e" else b"d"
        rest_ends = len(pr.open_blocks) - 1
        min_len = len(rem) + (len(nl) if rest_ends else 0) + (3 * rest_ends) + max(0, rest_ends - 1)
        # Note: `\te` could ALSO be the start of `elseif` or `else` if shortfall is large!
        # We still compute the minimal structural closing here; the budget check decides whether
        # it is tightly constrained (`SystemMsg.lua` 9B, `Zombie_BattleInfoBoard.lua` 10B) vs
        # missing branch (`FightMessage.lua` 29B, `GuideReward.lua` 57B).
        for core in (
            rem + nl + b"".join((b"\t" * d) + b"end" + nl for d in range(rest_ends - 1, -1, -1)),
            rem + nl + (b"end" + nl) * rest_ends,
            rem + (b" " + b" ".join([b"end"] * rest_ends) if rest_ends else b""),
        ):
            if len(core) <= shortfall:
                padded = core + b" " * (shortfall - len(core))
                if parse_lua51_syntax(raw + padded).status == "ok":
                    return padded, min_len, "partial_end_keyword_and_ends"
        return None, min_len, "partial_end_exceeds_shortfall"

    # Case 5: Open delimiters (`(`, `[`, `{`) where the expression/args INSIDE are already complete
    # and parser expects `)` / `}` (e.g., SelectRole.lua, ToolTipCake.lua, WriteMail.lua, vipIntro.lua)
    if pr.open_delims and pr.error_message in ("')' expected near '<eof>'", "'}' expected near '<eof>'"):
        # Compute exact closing sequence by closing open_delims & open_blocks in reverse nesting order.
        # Handle WriteMail.lua-style anonymous functions nested inside table constructors `{ ... fn ... if ... ( ...`!
        # We do a small greedy parser-driven close: repeatedly append `)`, `}`, or `end` according to
        # the parser's exact expected token, NEVER appending identifiers/expressions/values!
        buf = bytearray()
        cur_raw = raw
        steps = 0
        while steps < 24:
            steps += 1
            res = parse_lua51_syntax(cur_raw)
            if res.status == "ok":
                break
            if res.status != "parse_error_eof":
                buf = bytearray()
                break
            if res.error_message == "')' expected near '<eof>'":
                piece = b")"
            elif res.error_message == "'}' expected near '<eof>'":
                piece = b"}"
            elif res.error_message == "']' expected near '<eof>'":
                piece = b"]"
            elif res.error_message == "'end' expected near '<eof>'":
                piece = (nl if (not buf or buf[-1:] not in (b"\n", b"\r", b" ")) else b"") + b"end"
            else:
                buf = bytearray()
                break
            buf.extend(piece)
            cur_raw = raw + bytes(buf)
        else:
            buf = bytearray()

        if buf and parse_lua51_syntax(raw + bytes(buf)).status == "ok":
            core = bytes(buf)
            # Add trailing newline if it fits cleanly
            pretty = core + nl if len(core) + len(nl) <= shortfall else core
            min_len = len(core)
            if len(pretty) <= shortfall:
                padded = pretty + b" " * (shortfall - len(pretty))
                if parse_lua51_syntax(raw + padded).status == "ok":
                    return padded, min_len, "close_complete_delims_and_blocks"
            return None, min_len, "delim_close_exceeds_shortfall"

    return None, None, "incomplete_expression_or_statement"


def _infer_narrow_context_candidate(
    name: str | None,
    raw: bytes,
    shortfall: int,
    pr: LuaParseResult,
) -> dict[str, Any] | None:
    """Narrow, explicitly non-authenticated single-token context candidates for known patterns.

    Every candidate returned here is verified to have exact byte length == shortfall and to
    pass strict Lua 5.1 syntax checking on ``raw + suffix``. It is explicitly marked
    ``inferred_not_authenticated = True`` and NEVER claimed as recovered original bytes.
    """
    candidates: list[tuple[bytes, str, str]] = []  # (suffix, confidence, rationale)

    # 1. Exact known Shield.lua witness (exact SHA256 + length gate)
    if (
        len(raw) == 451
        and shortfall == 22
        and hashlib.sha256(raw).hexdigest() == SHIELD_PREFIX_SHA256
    ):
        candidates.append(
            (
                SHIELD_CANDIDATE_SUFFIX,
                "high_context_inferred",
                "Symmetrical with preceding `this:SetLayoutWidgetModal(false)` branch; exact 22B match (`e)\\r\\n\\t\\tend\\r\\n\\tend\\r\\nend\\r\\n`).",
            )
        )

    # 2. `return ` inside `function *_DelFontColor( value )` (FastChat.lua, ChatChannel.lua)
    if (
        shortfall == 11
        and raw.endswith(b"\tend\r\n\treturn ")
        and b"_DelFontColor( value )" in raw[-260:]
    ):
        candidates.append(
            (
                b"value;\r\nend",
                "high_context_inferred",
                "Sole parameter `value` returned when string does not match `#...#`; `value;\\r\\nend` fits exact 11B.",
            )
        )

    # 3. `function SpeakerChannel_Text( sender, text )` -> `return "" .. sender .. ":" .. `
    if shortfall == 12 and raw.endswith(b'return "" .. sender .. ":" .. '):
        candidates.append(
            (
                b"text;\r\nend\r\n",
                "high_context_inferred",
                "Second parameter `text` concatenated after `sender .. \":\" .. `; `text;\\r\\nend\\r\\n` fits exact 12B.",
            )
        )

    # 4. MapSelected.lua: symmetrical `MapType:Enable(); MapName:Enable(); else MapType:Disable(); MapName:`
    if shortfall == 23 and raw.endswith(b"\telse\r\n\t\tMapType:Disable();\r\n\t\tMapName:"):
        candidates.append(
            (
                b"Disable();\r\n\tend\r\nend\r\n",
                "high_context_inferred",
                "Symmetrical with `if (me)` branch (`MapType:Enable(); MapName:Enable()`); `Disable();\\r\\n\\tend\\r\\nend\\r\\n` fits exact 23B.",
            )
        )

    # 5. PrepareRoomConfig.lua: `function PrepareRoomConfig_OnToolTip_btn_chenmi(x,y,w,h)` -> `ShowToolTip(tipstag,`
    if (
        shortfall == 15
        and raw.endswith(b"\tShowToolTip(tipstag,")
        and b"(x,y,w,h)" in raw[-200:]
    ):
        candidates.append(
            (
                b"x,y,w,h)\r\nend\r\n",
                "high_context_inferred",
                "Tooltip handler parameters `(x,y,w,h)` passed directly to `ShowToolTip`; `x,y,w,h)\\r\\nend\\r\\n` fits exact 15B.",
            )
        )

    # 6. Config.lua: `SetChecked(param.m_nShieldStrangerPriChat ` right after `== 1)` lines
    if (
        shortfall == 10
        and raw.endswith(b"SetChecked(param.m_nShieldStrangerPriChat ")
        and b"== 1)" in raw[-120:]
    ):
        candidates.append(
            (
                b"== 1)\r\nend",
                "high_context_inferred",
                "Identical boolean check `== 1)` used on all preceding `SetChecked(param.m_n... == 1)` lines; fits exact 10B.",
            )
        )

    # 7. ShortcutBuy.lua: `QuickBuy_Money = moneynum * buyNum\r\n\tend\r\n\treturn QuickBuy_`
    if (
        shortfall == 10
        and raw.endswith(b"\treturn QuickBuy_")
        and b"QuickBuy_Money" in raw[-120:]
    ):
        candidates.append(
            (
                b"Money\r\nend",
                "high_context_inferred",
                "Assigned local/global `QuickBuy_Money` on immediately preceding line; `Money\\r\\nend` fits exact 10B.",
            )
        )

    # 8. PrepareRoomCountdown.lua: `local _time1 = ... local _time2 = ... return _time1`
    if (
        shortfall == 14
        and raw.endswith(b"\treturn _time1")
        and b"local _time2" in raw[-120:]
    ):
        candidates.append(
            (
                b",_time2\r\nend\r\n",
                "high_context_inferred",
                "Both `_time1` and `_time2` computed immediately above for multi-return; `,_time2\\r\\nend\\r\\n` fits exact 14B.",
            )
        )

    # 9. CakeRoomPlayerList.lua: `elseif 2 == level then img_Naiyou:Show() elseif 3 == level then img_Tuan:`
    if (
        shortfall == 19
        and raw.endswith(b"\telseif 3 == level then\r\n\t\timg_Tuan:")
        and b"img_Naiyou:Show()" in raw[-100:]
    ):
        candidates.append(
            (
                b"Show()\r\n\tend\r\nend\r\n",
                "high_context_inferred",
                "Parallel `level` branches each call `:Show()`; `Show()\\r\\n\\tend\\r\\nend\\r\\n` fits exact 19B.",
            )
        )

    # 10. RoomCreate.lua: loop sets `SetChecked(false)`, then `if index >= 0 and index <= 4 then UI_CONTROL_LIST[index].Btn:SetChecked(`
    if (
        shortfall == 20
        and raw.endswith(b"UI_CONTROL_LIST[index].Btn:SetChecked(")
        and b"Btn:SetChecked(false)" in raw[-150:]
    ):
        candidates.append(
            (
                b"true)\r\n   end\r\nend\r\n",
                "high_context_inferred",
                "Radio-button selection pattern after `SetChecked(false)` loop; `true)\\r\\n   end\\r\\nend\\r\\n` fits exact 20B.",
            )
        )

    # 11. ShopCart.lua / QuickBuy.lua: `SetTextColour(1, 0, 0, 1);` in parallel else branch
    if (
        shortfall == 25
        and raw.endswith(b"\telse\r\n\t\tPayMoneyNum:SetTextColour(")
        and b":SetTextColour(1, 0, 0, 1);" in raw[-260:]
    ):
        candidates.append(
            (
                b"1, 0, 0, 1);\r\n\tend\r\nend\r\n",
                "high_context_inferred",
                "Symmetrical with preceding `PayBindMoney:SetTextColour(1, 0, 0, 1);` red insufficient-funds branch; fits exact 25B.",
            )
        )

    # 12. RecommendFriend.lua: parallel `RecommendFriend_listRC[9].m_userID)` -> `[10].m_userID)`
    if (
        shortfall == 17
        and raw.endswith(b",RecommendFriend_listRC[1")
        and b"RecommendFriend_listRC[9].m_userID)" in raw[-400:]
    ):
        candidates.append(
            (
                b"0].m_userID)\r\nend",
                "high_context_inferred",
                "Identical 6-argument `ShowPopMenu` pattern to `_9()` immediately above; `0].m_userID)\\r\\nend` fits exact 17B.",
            )
        )

    # 13. AlterName.lua: `Log(1,"AlterName_InitUI begin")` at top -> `Log(1,"AlterName_InitUI ` at bottom
    if (
        shortfall == 10
        and raw.endswith(b'\tLog(1,"AlterName_InitUI ')
        and b'Log(1,"AlterName_InitUI begin")' in raw[-400:]
    ):
        candidates.append(
            (
                b'end")\r\nend',
                "high_context_inferred",
                'Paired with `Log(1,"AlterName_InitUI begin")` at start of function; `end")\\r\\nend` fits exact 10B.',
            )
        )

    # 14. ItemInput.lua: Legacy archive reveals 1 extra byte `-` (`s2 -`)!
    if (
        shortfall in (13, 14)
        and raw.endswith((b"return string.sub( value, e1+1, s2 ", b"return string.sub( value, e1+1, s2 -"))
    ):
        suf = b"1 );\r\nend\r\n  " if raw.endswith(b"-") else b"- 1 );\r\nend\r\n "
        if len(suf) == shortfall:
            candidates.append(
                (
                    suf,
                    "medium_context_inferred",
                    "Legacy archive directly witnesses `-` after `s2 `; standard substring end offset `s2 - 1` closes the call (exact whitespace padding unauthenticated).",
                )
            )

    # 15. CakeRoomChangeRoom.lua: `CakeRoomChangeRoom_ChangeRoom:En`
    if shortfall == 19 and raw.endswith(b"\t\tCakeRoomChangeRoom_ChangeRoom:En"):
        candidates.append(
            (
                b"able()\r\n\tend\r\nend\r\n",
                "high_context_inferred",
                "Cooldown timer expiry re-enables button (`:Enable()`); `able()\\r\\n\\tend\\r\\nend\\r\\n` fits exact 19B.",
            )
        )

    # 16. CakeBuildOperation.lua: `RequestStartBuidCake();` -> `GameProduceMain:RequestStop`
    if (
        shortfall == 22
        and raw.endswith(b"GameProduceMain:RequestStop")
        and b"RequestStartBuidCake" in raw[-160:]
    ):
        candidates.append(
            (
                b"BuidCake()\r\n\tend\r\nend\r\n"[:22],
                "medium_context_inferred",
                "Symmetrical with `RequestStartBuidCake()` above (note potential `;` / trailing newline ambiguity within 22B; method spelling requires EngineCore symbol check).",
            )
        )

    # 17. Zero-arg button handlers (`EveryDaySign_Btn.lua`, `RecommendFriendButton.lua`)
    if shortfall == 14 and raw.endswith((b"\t\tRequestOpenDailySignWindow", b"\t\tRequestCommmendFriend")):
        candidates.append(
            (
                b"();\r\n\tend\r\nend",
                "medium_context_inferred",
                "Bare global function name inside button click handler; `();\\r\\n\\tend\\r\\nend` fits 14B assuming 0-arg call (arguments/semicolon unauthenticated).",
            )
        )

    # 18. Backpack.lua: `Backpack_OnToolTip_shadi` -> `Backpack_RunPercentStr`
    if (
        shortfall == 29
        and raw.endswith(b"\tShowToolTip(Backpack_")
        and b"Backpack_RunPercentStr" in raw
    ):
        candidates.append(
            (
                b"RunPercentStr,x,y,w,h)\r\nend\r\n",
                "medium_context_inferred",
                "Only remaining declared `Backpack_*Str` tooltip variable (`Backpack_RunPercentStr`); `RunPercentStr,x,y,w,h)\\r\\nend\\r\\n` fits exact 29B (semantic binding to `shadi` vs `RunPercent` unauthenticated).",
            )
        )

    for suffix, confidence, rationale in candidates:
        if len(suffix) == shortfall and parse_lua51_syntax(raw + suffix).status == "ok":
            return {
                "suffix_repr": repr(suffix),
                "suffix_hex": suffix.hex(),
                "suffix_len": len(suffix),
                "confidence": confidence,
                "inferred_not_authenticated": True,
                "lua51_parse_ok_after_apply": True,
                "rationale": rationale,
            }
    return None


def _identifier_appears_earlier(raw: bytes, ident: str, last_token_end: int) -> bool:
    """Return True if exact whole-word identifier appears strictly before the EOF token."""
    token_start = last_token_end - len(ident)
    if token_start <= 0:
        return False
    pattern = re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(ident.encode("latin-1")) + rb"(?![A-Za-z0-9_])")
    return pattern.search(raw[:token_start]) is not None


def classify_lua_tail(
    name: str | None,
    raw: bytes,
    c3: int,
    pr: LuaParseResult,
) -> dict[str, Any]:
    """Classify a single Lua prefix into a strict, honest recoverability category."""
    shortfall = c3 - len(raw)
    struct_suffix, min_close_len, struct_note = _minimal_closing_sequence(raw, pr, shortfall)
    slack = (shortfall - min_close_len) if (min_close_len is not None) else None

    # 1. Already valid Lua 5.1 on raw prefix (truncated inside trailing `--` comment)
    if pr.status == "ok":
        if shortfall <= 32:
            category = "already_valid_trailing_comment"
            confidence = "high_syntax_preserved"
            note = (
                "Raw prefix already parses as valid Lua 5.1; truncation occurred inside a trailing "
                "line comment (`--`) with small shortfall (<=32B). Space-padding preserves all active code."
            )
        else:
            category = "valid_prefix_large_comment_shortfall"
            confidence = "low_semantic_unknown"
            note = (
                f"Raw prefix parses as valid Lua 5.1 at trailing `--` comment, but shortfall is {shortfall}B "
                "(>32B): additional comments or code after the comment line cannot be ruled out."
            )
        return {
            "category": category,
            "confidence": confidence,
            "can_structurally_close": True,
            "likely_missing_statements_or_semantics": shortfall > 32,
            "structural_close_note": struct_note,
            "min_structural_close_bytes": 0,
            "byte_budget_slack": shortfall,
            "structural_candidate_suffix_repr": repr(struct_suffix) if struct_suffix is not None else None,
            "context_candidate": None,
            "analysis_note": note,
        }

    # 2. Check narrow context-constrained single-token candidates FIRST so truncated tokens that
    # accidentally parse as valid bare identifiers (e.g., `tru` in Shield.lua, `s2 ` in ItemInput.lua,
    # `== 1)` in Config.lua, `return _time1` in PrepareRoomCountdown.lua) are NEVER misclassified
    # as pure structural-closing-only!
    ctx_cand = _infer_narrow_context_candidate(name, raw, shortfall, pr)
    if ctx_cand is not None:
        return {
            "category": "context_constrained_single_token_inferred",
            "confidence": ctx_cand["confidence"],
            "can_structurally_close": False,
            "likely_missing_statements_or_semantics": True,
            "structural_close_note": struct_note,
            "min_structural_close_bytes": min_close_len,
            "byte_budget_slack": slack,
            "structural_candidate_suffix_repr": None,
            "context_candidate": ctx_cand,
            "analysis_note": (
                "Truncated inside a single token/argument/literal strongly constrained by local "
                "context and exact byte budget; candidate is INFERRED, NOT authenticated original bytes."
            ),
        }

    # 3. Structural closing strictly fits with tight byte budget (no room for lost statements).
    # Allow slightly higher raw slack for:
    # - unterminated `--[[` long comments <= 16B (all missing bytes are inside comment, e.g., ScreenCenterMsg.lua 13B)
    # - trailing `--` single-line comments before `end` <= 16B (e.g., Alssailt_statistical.lua 15B)
    # - deep indented multi-delimiter closures (`WriteMail.lua`: `)\r\n\t\tend\r\n\tend;\r\n};\r\n`, 3 levels + `;` + tabs)
    effective_max_slack = 9
    if struct_note == "close_unterminated_long_comment" and shortfall <= 16:
        effective_max_slack = 16
    elif struct_note == "pure_end_closing" and pr.ends_in_short_comment and shortfall <= 16:
        effective_max_slack = 16
    elif struct_note == "close_complete_delims_and_blocks" and len(pr.open_blocks) + len(pr.open_delims) >= 4:
        # Each nested indented line adds ~2-3B of tabs/semicolons/CRLF
        effective_max_slack = 14

    if struct_suffix is not None and slack is not None and slack <= effective_max_slack:
        # Guard against truncated identifiers immediately touching EOF inside an open delimiter
        # (e.g., `value.m_l` in SendPresent.lua or `OnEvent(ege_UI_SwitchGameHelp` when not repeated earlier).
        truncated_ident_at_eof = (
            struct_note == "close_complete_delims_and_blocks"
            and pr.last_token_kind == "NAME"
            and pr.last_token_value is not None
            and pr.last_token_end == len(raw)
            and (
                pr.last_token_value.endswith("_")
                or not _identifier_appears_earlier(raw, pr.last_token_value, pr.last_token_end)
            )
        )
        if not truncated_ident_at_eof:
            if struct_note in (
                "pure_end_closing",
                "partial_end_keyword_and_ends",
                "close_unterminated_long_comment",
                "close_long_comment_and_open_ends",
            ):
                cat = "structural_close_only_ends_or_comment"
            else:
                cat = "structural_close_only_delims_and_ends"
            conf = "high_structural" if slack <= 5 or struct_note == "close_unterminated_long_comment" else "medium_structural_slack"
            return {
                "category": cat,
                "confidence": conf,
                "can_structurally_close": True,
                "likely_missing_statements_or_semantics": False,
                "structural_close_note": struct_note,
                "min_structural_close_bytes": min_close_len,
                "byte_budget_slack": slack,
                "structural_candidate_suffix_repr": repr(struct_suffix),
                "context_candidate": None,
                "analysis_note": (
                    f"Only structural closing tokens ({struct_note}) needed; min={min_close_len}B vs "
                    f"shortfall={shortfall}B (slack={slack}B, insufficient for additional statements; "
                    "whitespace/CRLF/optional formatting nuances remain unauthenticated)."
                ),
            }

    # 4. Unrecoverable business logic / missing statements / truncated strings or functions
    if struct_suffix is not None and slack is not None and slack > effective_max_slack:
        sub_reason = (
            f"Parser asks only for structural closing ({struct_note}, min={min_close_len}B), "
            f"but shortfall={shortfall}B leaves {slack}B excess budget — proving missing statements, "
            "branches, arguments, or trailing functions. Closing structurally would silently drop logic!"
        )
        cat = "missing_statements_behind_open_block"
    elif pr.status == "lex_error" and pr.lex_error_kind == "unterminated_short_string":
        sub_reason = (
            f"Truncated inside string literal ({pr.error_message}, shortfall={shortfall}B); "
            "original string payload cannot be authenticated."
        )
        cat = "missing_string_or_literal"
    elif pr.error_message == "'(' expected near '<eof>'":
        sub_reason = (
            f"Truncated inside a new function header (shortfall={shortfall}B); "
            "entire function signature and body are lost."
        )
        cat = "missing_function_body"
    else:
        sub_reason = (
            f"Truncated mid-statement/expression/identifier ({pr.error_message}, shortfall={shortfall}B); "
            "missing identifiers, arguments, or statements cannot be strictly recovered."
        )
        cat = "missing_statement_or_expression"

    return {
        "category": cat,
        "confidence": "unrecoverable_semantics",
        "can_structurally_close": False,
        "likely_missing_statements_or_semantics": True,
        "structural_close_note": struct_note,
        "min_structural_close_bytes": min_close_len,
        "byte_budget_slack": slack,
        "structural_candidate_suffix_repr": None,
        "context_candidate": None,
        "analysis_note": sub_reason,
    }


# ---------------------------------------------------------------------------------------
# Archive Reading & Full Audit Engine
# ---------------------------------------------------------------------------------------


def _read_raw_archive_records(archive_path: Path) -> tuple[emr.ArchiveInfo, list[tuple[emr.IndexRecord, emr.RecordInspection, bytes]]]:
    rows: list[tuple[emr.IndexRecord, emr.RecordInspection, bytes]] = []
    with archive_path.open("rb") as fh:
        info, records, _secondary = emr.parse_archive_index(fh, archive_path)
        for rec in records:
            insp, decoded, _disk = emr.read_and_inspect_record(
                fh, rec, info.index_offset, decode_payload=True
            )
            rows.append((rec, insp, decoded or b""))
    return info, rows


def _read_repack_records(repack_dir: Path) -> tuple[dict[str, Any], dict[tuple[int, int], tuple[bdi.ResourceIndexRecord, bytes]]]:
    res_path = repack_dir / "Resource.data"
    di_path = repack_dir / "Data.index.txt"
    summary, recs, _sec = bdi.read_resource_archive_index(res_path)
    parsed_di = bdi.parse_data_index(di_path.read_bytes(), strict_exact_length=True)
    entries = parsed_di.document.entries
    if len(recs) != len(entries):
        raise ValueError(f"Repack count mismatch: Resource.data={len(recs)}, Data.index.txt={len(entries)}")

    by_key: dict[tuple[int, int], tuple[bdi.ResourceIndexRecord, bytes]] = {}
    reconstruct_failures: list[dict[str, Any]] = []
    with res_path.open("rb") as fh:
        for rec, entry in zip(recs, entries):
            try:
                fh.seek(rec.c5 - 16)
                hdr = fh.read(16)
                expected_hdr = struct.pack(
                    "<4I",
                    BLOCK_MARKER,
                    rec.c0 ^ BLOCK_C0_XOR,
                    rec.c1 ^ BLOCK_C1_XOR,
                    rec.c2 ^ BLOCK_C2_XOR,
                )
                if hdr != expected_hdr:
                    raise ValueError("eyuq block header mismatch")
                disk = fh.read(rec.c4 - 4)
                if (zlib.crc32(disk) & 0xFFFFFFFF) != rec.c2:
                    raise ValueError("disk CRC32 mismatch")
                full_stream = disk + struct.pack("<I", entry.tail4)
                if rec.is_compressed:
                    logical, _ = bdi.decompress_lzma1_known_size(full_stream, rec.c3)
                else:
                    logical = full_stream
                    if len(logical) != rec.c3:
                        raise ValueError(f"stored len {len(logical)} != c3 {rec.c3}")
                by_key[(rec.c0, rec.c1)] = (rec, logical)
            except Exception as exc:
                reconstruct_failures.append({"record_id": rec.record_id, "error": str(exc)})

    meta = {
        "repack_dir": str(repack_dir),
        "resource_data_size": res_path.stat().st_size,
        "resource_data_sha256": stream_sha256(res_path),
        "data_index_size": di_path.stat().st_size,
        "data_index_crc32_hex": f"0x{parsed_di.file_crc32:08x}",
        "records_total": len(recs),
        "reconstructed_ok": len(by_key),
        "reconstruct_failures": reconstruct_failures,
        "index_crc32_ok": summary.index_crc32_ok,
        "layout_contiguous": summary.layout_contiguous,
    }
    return meta, by_key


def _mine_lua_candidates_and_load_order(
    archives_rows: list[list[tuple[emr.IndexRecord, emr.RecordInspection, bytes]]],
) -> tuple[dict[tuple[int, int], list[str]], dict[str, int], dict[str, Any]]:
    """Mine candidate `.lua` names and extract UI `<LayoutLoadList>` order."""
    candidates: set[str] = set()
    active_load_order: dict[str, int] = {}
    layout_manifest_info: dict[str, Any] = {
        "found": False,
        "record_id": None,
        "key": None,
        "active_entries_total": 0,
        "unique_active_layouts": 0,
        "all_entries_including_commented": 0,
        "duplicate_active_names": [],
        "first_20_active_layouts": [],
    }

    for rows in archives_rows:
        for rec, insp, dec in rows:
            if not dec:
                continue
            # Detect `<LayoutLoadList>` UI window registration XML
            if not layout_manifest_info["found"] and b"<LayoutLoadList>" in dec[:256]:
                xml_text = dec.decode("utf-8", errors="replace")
                all_layouts = _LAYOUT_NAME_RE.findall(xml_text)
                xml_no_comments = _XML_COMMENT_RE.sub("", xml_text)
                active_layouts = _LAYOUT_NAME_RE.findall(xml_no_comments)
                seen_counts = Counter(active_layouts)
                for idx, lname in enumerate(active_layouts, start=1):
                    active_load_order.setdefault(f"{lname}.lua", idx)
                for lname in all_layouts:
                    candidates.add(f"{lname}.lua")
                layout_manifest_info = {
                    "found": True,
                    "record_id": rec.record_id,
                    "key": key_to_hex((rec.c0_key_hi, rec.c1_key_lo)),
                    "active_entries_total": len(active_layouts),
                    "unique_active_layouts": len(active_load_order),
                    "all_entries_including_commented": len(all_layouts),
                    "duplicate_active_names": sorted(k for k, v in seen_counts.items() if v > 1),
                    "first_20_active_layouts": active_layouts[:20],
                }
            # Mine `function X_PreLoad / X_OnLoad / X_OnEvent`
            if b"function " in dec:
                for fn in _LUA_HANDLER_FN_RE.findall(dec):
                    candidates.add(fn.decode("latin-1") + ".lua")
            # Mine explicit `*.lua` strings
            if b".lua" in dec.lower():
                for ref in _LUA_REF_RE.findall(dec):
                    sref = ref.decode("latin-1")
                    candidates.add(sref)
                    candidates.add(re.split(r"[/\\]", sref)[-1])

    key_to_names: dict[tuple[int, int], list[str]] = {}
    for cand in sorted(candidates):
        k = dual_crc32_key(cand)
        lst = key_to_names.setdefault(k, [])
        if cand not in lst:
            lst.append(cand)
    return key_to_names, active_load_order, layout_manifest_info


def _audit_single_archive_luas(
    label: str,
    info: emr.ArchiveInfo,
    rows: list[tuple[emr.IndexRecord, emr.RecordInspection, bytes]],
    key_to_names: dict[tuple[int, int], list[str]],
    load_order: dict[str, int],
    *,
    v4_by_key: dict[tuple[int, int], tuple[bdi.ResourceIndexRecord, bytes]] | None = None,
) -> dict[str, Any]:
    lua_records: list[dict[str, Any]] = []
    detection_reasons = Counter()
    category_counts = Counter()
    parse_status_counts = Counter()
    eof_error_counts = Counter()
    lex_error_counts = Counter()
    shortfall_values: list[int] = []
    bom_count = 0
    comment_start_count = 0
    non_utf8_count = 0
    cr_only_count = 0
    crc_verified_count = 0
    v4_behavior_counts = Counter()
    v4_damaged_records: list[dict[str, Any]] = []

    for rec, insp, dec in rows:
        k = (rec.c0_key_hi, rec.c1_key_lo)
        verified_names = list(key_to_names.get(k, ()))
        is_lua, reason = is_lua_candidate(dec, insp.detected_type, verified_names)
        if not is_lua:
            continue

        detection_reasons[reason] += 1
        primary_name = verified_names[0] if verified_names else None
        if verified_names:
            crc_verified_count += 1
        shortfall = rec.c3_uncompressed_size - len(dec)
        shortfall_values.append(shortfall)

        has_bom = dec.startswith(b"\xef\xbb\xbf")
        if has_bom:
            bom_count += 1
        stripped = dec[3:] if has_bom else dec
        if stripped.lstrip(b" \t\r\n").startswith(b"--"):
            comment_start_count += 1
        if b"\r" in dec.replace(b"\r\n", b""):
            cr_only_count += 1
        utf8_ok = True
        try:
            dec.decode("utf-8")
        except UnicodeDecodeError:
            utf8_ok = False
            non_utf8_count += 1

        pr = parse_lua51_syntax(dec)
        parse_status_counts[pr.status] += 1
        if pr.status == "parse_error_eof" and pr.error_message:
            eof_error_counts[pr.error_message] += 1
        elif pr.status == "lex_error" and pr.lex_error_kind:
            lex_error_counts[pr.lex_error_kind] += 1

        tail_cls = classify_lua_tail(primary_name, dec, rec.c3_uncompressed_size, pr)
        category_counts[tail_cls["category"]] += 1

        v4_audit: dict[str, Any] | None = None
        if v4_by_key is not None and k in v4_by_key:
            v4_rec, v4_logical = v4_by_key[k]
            v4_pr = parse_lua51_syntax(v4_logical)
            prefix_preserved = v4_logical[: len(dec)] == dec
            if not prefix_preserved:
                first_diff = next(i for i in range(len(dec)) if v4_logical[i] != dec[i])
                trimmed_bytes = len(dec) - first_diff
                v4_mode = "trimmed_prefix_brace_heuristic_damage"
                v4_behavior_counts[v4_mode] += 1
                v4_audit = {
                    "v4_record_id": v4_rec.record_id,
                    "v4_c4": v4_rec.c4,
                    "v4_prefix_preserved": False,
                    "v4_mode": v4_mode,
                    "v4_first_diff_offset": first_diff,
                    "v4_trimmed_recovered_bytes": trimmed_bytes,
                    "v4_dropped_prefix_repr": repr(dec[first_diff:]),
                    "v4_replacement_tail_repr": repr(v4_logical[first_diff : first_diff + 80]),
                    "v4_lua51_status": v4_pr.status,
                    "v4_lua51_error": v4_pr.error_message,
                }
                v4_damaged_records.append(
                    {
                        "record_id": rec.record_id,
                        "key": key_to_hex(k),
                        "filename": primary_name,
                        "load_order": load_order.get(primary_name or ""),
                        "shortfall_bytes": shortfall,
                        "v4_trimmed_recovered_bytes": trimmed_bytes,
                        "v4_dropped_prefix_repr": repr(dec[first_diff:]),
                        "v4_replacement_tail_repr": repr(v4_logical[first_diff : first_diff + 64]),
                        "raw_lua51_status": pr.status,
                        "raw_lua51_error": pr.error_message,
                        "v4_lua51_status": v4_pr.status,
                        "v4_lua51_error": v4_pr.error_message,
                    }
                )
            else:
                v4_tail = v4_logical[len(dec) :]
                if v4_tail == b" " * shortfall:
                    v4_mode = "space_padded_exact_prefix"
                elif v4_tail == b"\x00" * shortfall:
                    v4_mode = "zero_padded_exact_prefix"
                else:
                    v4_mode = "non_space_suffix_appended"
                v4_behavior_counts[v4_mode] += 1
                v4_audit = {
                    "v4_record_id": v4_rec.record_id,
                    "v4_c4": v4_rec.c4,
                    "v4_prefix_preserved": True,
                    "v4_mode": v4_mode,
                    "v4_tail_repr": repr(v4_tail[:80]),
                    "v4_lua51_status": v4_pr.status,
                    "v4_lua51_error": v4_pr.error_message,
                }

        lua_records.append(
            {
                "record_id": rec.record_id,
                "key": key_to_hex(k),
                "c0": f"0x{rec.c0_key_hi:08x}",
                "c1": f"0x{rec.c1_key_lo:08x}",
                "c2_crc32_ok": insp.crc32_ok,
                "block_header_ok": insp.block_header_ok,
                "c3_uncompressed_size": rec.c3_uncompressed_size,
                "c4_logical_stored_size": rec.c4_logical_stored_size,
                "compression": insp.compression,
                "detected_type_emr": insp.detected_type,
                "lua_detection_reason": reason,
                "crc32_verified_names": verified_names,
                "filename": primary_name,
                "ui_load_order": load_order.get(primary_name or ""),
                "recovered_prefix_len": len(dec),
                "shortfall_bytes": shortfall,
                "prefix_sha256": hashlib.sha256(dec).hexdigest(),
                "has_utf8_bom": has_bom,
                "starts_with_comment": stripped.lstrip(b" \t\r\n").startswith(b"--"),
                "valid_utf8": utf8_ok,
                "has_cr_only_newlines": b"\r" in dec.replace(b"\r\n", b""),
                "raw_lua51": {
                    "status": pr.status,
                    "lex_error_kind": pr.lex_error_kind,
                    "error_message": pr.error_message,
                    "error_line": pr.error_line,
                    "open_blocks": [b for b, _ln in pr.open_blocks],
                    "open_block_depth": len(pr.open_blocks),
                    "open_delims": [d for d, _ln in pr.open_delims],
                    "last_token": f"{pr.last_token_kind}:{pr.last_token_value}" if pr.last_token_kind else None,
                    "ends_in_short_comment": pr.ends_in_short_comment,
                    "total_lines": pr.total_lines,
                },
                "classification": tail_cls,
                "tail_preview_repr": repr(dec[-140:]),
                "tail_preview_hex": dec[-32:].hex(),
                "v4_audit": v4_audit,
            }
        )

    lua_records.sort(
        key=lambda r: (
            r["ui_load_order"] if r["ui_load_order"] is not None else 999999,
            r["record_id"],
        )
    )

    sorted_sf = sorted(shortfall_values)
    shortfall_stats = {
        "count": len(sorted_sf),
        "min": sorted_sf[0] if sorted_sf else 0,
        "p25": sorted_sf[len(sorted_sf) // 4] if sorted_sf else 0,
        "median": sorted_sf[len(sorted_sf) // 2] if sorted_sf else 0,
        "p75": sorted_sf[(3 * len(sorted_sf)) // 4] if sorted_sf else 0,
        "max": sorted_sf[-1] if sorted_sf else 0,
        "sum_missing_bytes": sum(sorted_sf),
        "buckets": {
            "0B": sum(1 for x in sorted_sf if x == 0),
            "1_15B": sum(1 for x in sorted_sf if 1 <= x <= 15),
            "16_30B": sum(1 for x in sorted_sf if 16 <= x <= 30),
            "31_60B": sum(1 for x in sorted_sf if 31 <= x <= 60),
            "61_plus_B": sum(1 for x in sorted_sf if x >= 61),
        },
    }

    return {
        "label": label,
        "archive_path": info.archive_path,
        "archive_file_size": info.file_size,
        "total_archive_records": info.primary_count,
        "index_crc32_ok": info.index_crc32_ok,
        "layout_contiguous": info.layout_contiguous,
        "lua_total": len(lua_records),
        "crc32_verified_filename_count": crc_verified_count,
        "detection_reasons": dict(detection_reasons),
        "encoding_and_header_stats": {
            "utf8_bom_count": bom_count,
            "comment_prefixed_count": comment_start_count,
            "non_utf8_prefix_count": non_utf8_count,
            "cr_only_newline_count": cr_only_count,
        },
        "shortfall_stats": shortfall_stats,
        "raw_lua51_status_counts": dict(parse_status_counts),
        "raw_lua51_eof_error_counts": dict(eof_error_counts.most_common()),
        "raw_lua51_lex_error_counts": dict(lex_error_counts.most_common()),
        "classification_counts": dict(category_counts.most_common()),
        "v4_behavior_counts": dict(v4_behavior_counts) if v4_by_key is not None else None,
        "v4_damaged_lua_records": v4_damaged_records if v4_by_key is not None else None,
        "records": lua_records,
    }


def _compare_sina_vs_legacy(
    sina_lua_recs: list[dict[str, Any]],
    legacy_lua_recs: list[dict[str, Any]],
    sina_bytes_by_key: dict[tuple[int, int], bytes],
    legacy_bytes_by_key: dict[tuple[int, int], bytes],
) -> dict[str, Any]:
    s_by_k = {r["key"]: r for r in sina_lua_recs}
    l_by_k = {r["key"]: r for r in legacy_lua_recs}
    s_keys = set(s_by_k)
    l_keys = set(l_by_k)
    shared = sorted(s_keys & l_keys)

    identical = 0
    different: list[dict[str, Any]] = []
    cross_tail_witnesses: list[dict[str, Any]] = []

    for khex in shared:
        sr = s_by_k[khex]
        lr = l_by_k[khex]
        if (
            sr["c3_uncompressed_size"] == lr["c3_uncompressed_size"]
            and sr["prefix_sha256"] == lr["prefix_sha256"]
        ):
            identical += 1
            continue

        k_tuple = (int(sr["c0"], 16), int(sr["c1"], 16))
        sb = sina_bytes_by_key[k_tuple]
        lb = legacy_bytes_by_key[k_tuple]
        witness_note = None
        if len(sb) >= 32 and sb[-32:] in lb:
            pos = lb.rfind(sb[-32:])
            extra = lb[pos + 32 : pos + 32 + 32]
            if extra:
                witness_note = f"Legacy extends Sina tail by {len(extra)}B: {extra!r}"
        if witness_note is None and len(lb) >= 32 and lb[-32:] in sb:
            pos = sb.rfind(lb[-32:])
            extra = sb[pos + 32 : pos + 32 + 32]
            if extra:
                witness_note = f"Sina extends Legacy tail by {len(extra)}B: {extra!r}"

        entry = {
            "key": khex,
            "filename": sr["filename"] or lr["filename"],
            "sina_record_id": sr["record_id"],
            "legacy_record_id": lr["record_id"],
            "sina_c3": sr["c3_uncompressed_size"],
            "sina_prefix_len": sr["recovered_prefix_len"],
            "sina_shortfall": sr["shortfall_bytes"],
            "legacy_c3": lr["c3_uncompressed_size"],
            "legacy_prefix_len": lr["recovered_prefix_len"],
            "legacy_shortfall": lr["shortfall_bytes"],
            "cross_tail_witness": witness_note,
        }
        different.append(entry)
        if witness_note:
            cross_tail_witnesses.append(entry)

    return {
        "sina_lua_count": len(sina_lua_recs),
        "legacy_lua_count": len(legacy_lua_recs),
        "shared_keys": len(shared),
        "identical_shared_count": identical,
        "different_shared_count": len(different),
        "sina_only": [
            {"key": k, "record_id": s_by_k[k]["record_id"], "filename": s_by_k[k]["filename"]}
            for k in sorted(s_keys - l_keys)
        ],
        "legacy_only": [
            {
                "key": k,
                "record_id": l_by_k[k]["record_id"],
                "filename": l_by_k[k]["filename"],
                "c3": l_by_k[k]["c3_uncompressed_size"],
                "shortfall_bytes": l_by_k[k]["shortfall_bytes"],
            }
            for k in sorted(l_keys - s_keys)
        ],
        "cross_tail_witnesses": cross_tail_witnesses,
        "different_shared_records": different,
    }


def _select_representative_samples(sina_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Select 10+ representative Lua tails spanning all priority tiers and failure modes."""
    target_names = [
        "Shield.lua",          # #1 load order, known 22B symmetrical inferred candidate (passed in v5)
        "CreateRole.lua",      # #2 load order, current v5 fatal, 63B missing business layout arithmetic
        "SelectRole.lua",      # #3 load order, 15B tight delimiter+end structural closing
        "FastChat.lua",        # #4 load order, 11B context-constrained `return value;\r\nend`
        "Chat.lua",            # #6 load order, 23B already-valid raw prefix (truncated in `--` comment)
        "EveryDaySign.lua",    # #7 load order, 71B missing function header+body
        "RoleProperty.lua",    # #11 load order, 10B pure `end\r\nend\r\n` structural closing
        "WriteMail.lua",       # #29 load order, 24B table+anon-fn structural close AND damaged (-109B) by v4
        "armoury.lua",         # #54 load order, max shortfall 221B missing function(s)
        "GiftMessage.lua",     # #75 load order, 8B unterminated long comment `--[[...]` + `end`
        "Relive.lua",          # #28 load order, 113B parser asks only `end` yet 100+B statements missing!
        "Friend.lua",          # #58 load order, 27B missing trailing logic AND v4 broke `]]--` into lex error
    ]
    by_name = {r["filename"]: r for r in sina_records if r.get("filename")}
    return [by_name[n] for n in target_names if n in by_name]


def audit_lua_tails(
    sina_archive: Path,
    *,
    legacy_archive: Path | None = None,
    v4_repack_dir: Path | None = None,
    sina_dll: Path | None = None,
    include_all_records: bool = False,
) -> dict[str, Any]:
    """Run complete read-only Lua tail recovery audit across Sina, Legacy, and v4."""
    s_info, s_rows = _read_raw_archive_records(sina_archive)
    archives_for_mining = [s_rows]

    l_info: emr.ArchiveInfo | None = None
    l_rows: list[tuple[emr.IndexRecord, emr.RecordInspection, bytes]] | None = None
    if legacy_archive is not None and legacy_archive.is_file():
        l_info, l_rows = _read_raw_archive_records(legacy_archive)
        archives_for_mining.append(l_rows)

    key_to_names, load_order, layout_manifest = _mine_lua_candidates_and_load_order(archives_for_mining)

    v4_meta: dict[str, Any] | None = None
    v4_by_key: dict[tuple[int, int], tuple[bdi.ResourceIndexRecord, bytes]] | None = None
    if v4_repack_dir is not None and (v4_repack_dir / "Resource.data").is_file() and (v4_repack_dir / "Data.index.txt").is_file():
        v4_meta, v4_by_key = _read_repack_records(v4_repack_dir)

    sina_audit = _audit_single_archive_luas(
        "sina_original",
        s_info,
        s_rows,
        key_to_names,
        load_order,
        v4_by_key=v4_by_key,
    )

    legacy_audit: dict[str, Any] | None = None
    comparison: dict[str, Any] | None = None
    if l_info is not None and l_rows is not None:
        legacy_audit = _audit_single_archive_luas(
            "legacy_original",
            l_info,
            l_rows,
            key_to_names,
            load_order,
            v4_by_key=None,
        )
        s_bytes = {(r.c0_key_hi, r.c1_key_lo): d for r, _i, d in s_rows}
        l_bytes = {(r.c0_key_hi, r.c1_key_lo): d for r, _i, d in l_rows}
        comparison = _compare_sina_vs_legacy(
            sina_audit["records"],
            legacy_audit["records"],
            s_bytes,
            l_bytes,
        )

    # Pinpoint Shield.lua and CreateRole.lua exact records
    s_by_key = {r["key"]: r for r in sina_audit["records"]}
    l_by_key = {r["key"]: r for r in legacy_audit["records"]} if legacy_audit else {}

    shield_khex = key_to_hex(SHIELD_KEY)
    createrole_khex = key_to_hex(CREATEROLE_KEY)

    known_witnesses = {
        "shield_lua": {
            "sina": s_by_key.get(shield_khex),
            "legacy": l_by_key.get(shield_khex),
            "sina_and_legacy_identical": (
                shield_khex in s_by_key
                and shield_khex in l_by_key
                and s_by_key[shield_khex]["prefix_sha256"] == l_by_key[shield_khex]["prefix_sha256"]
                and s_by_key[shield_khex]["c3_uncompressed_size"] == l_by_key[shield_khex]["c3_uncompressed_size"]
            ),
            "coordinator_narrow_suffix_repr": repr(SHIELD_CANDIDATE_SUFFIX),
            "coordinator_narrow_suffix_len": len(SHIELD_CANDIDATE_SUFFIX),
        },
        "createrole_lua": {
            "sina": s_by_key.get(createrole_khex),
            "legacy": l_by_key.get(createrole_khex),
            "sina_and_legacy_identical": (
                createrole_khex in s_by_key
                and createrole_khex in l_by_key
                and s_by_key[createrole_khex]["prefix_sha256"] == l_by_key[createrole_khex]["prefix_sha256"]
                and s_by_key[createrole_khex]["c3_uncompressed_size"] == l_by_key[createrole_khex]["c3_uncompressed_size"]
            ),
        },
    }

    representatives = _select_representative_samples(sina_audit["records"])
    earliest_15_ui = [r for r in sina_audit["records"] if r["ui_load_order"] is not None][:15]

    if not include_all_records:
        sina_audit = {k: v for k, v in sina_audit.items() if k != "records"}
        if legacy_audit is not None:
            legacy_audit = {k: v for k, v in legacy_audit.items() if k != "records"}

    return {
        "audit_scope": {
            "read_only": True,
            "stdlib_only": True,
            "executed_target_lua": False,
            "executed_native_pe": False,
            "syntax_pass_proves_original_logic_recovery": False,
            "claims_client_playability": False,
            "anti_corruption_policy": (
                "Do NOT delete whole functions or silently swallow event handlers merely to pass "
                "Lua syntax parsing; inferred suffixes are approximations, not authenticated original bytes."
            ),
        },
        "local_tooling_probe": probe_local_lua_tooling(sina_dll),
        "layout_load_list_manifest": layout_manifest,
        "sina_archive_audit": sina_audit,
        "legacy_archive_audit": legacy_audit,
        "v4_repack_meta": v4_meta,
        "sina_vs_legacy_comparison": comparison,
        "known_witnesses": known_witnesses,
        "earliest_15_ui_load_order": earliest_15_ui,
        "representative_samples": representatives,
    }


def format_summary(report: dict[str, Any]) -> str:
    sa = report["sina_archive_audit"]
    la = report.get("legacy_archive_audit")
    cmp_d = report.get("sina_vs_legacy_comparison")
    tp = report["local_tooling_probe"]
    lm = report["layout_load_list_manifest"]
    kw = report["known_witnesses"]

    lines = [
        "MyHero Lua 5.1 Tail Read-Only Recovery Audit",
        f"  Tooling: external_cli={tp['any_external_cli_available']}, py_lua_pkgs={tp['any_python_parser_package_available']}, parser={tp['builtin_parser']}",
        f"  DLL Lua version strings: {tp['dll_lua_version_strings']}",
        f"  UI LayoutLoadList: found={lm['found']} (rec={lm['record_id']}, key={lm['key']}, active={lm['active_entries_total']}, unique_active={lm['unique_active_layouts']}, all_incl_commented={lm['all_entries_including_commented']})",
        f"  Sina original ({sa['total_archive_records']} total records):",
        f"    Lua scripts: {sa['lua_total']} (dual-CRC32 verified filenames: {sa['crc32_verified_filename_count']}/{sa['lua_total']})",
        f"    Detection reasons: {sa['detection_reasons']}",
        f"    Headers/encoding: {sa['encoding_and_header_stats']}",
        f"    Shortfall bytes: {sa['shortfall_stats']}",
        f"    Raw Lua 5.1 parse status: {sa['raw_lua51_status_counts']}",
        f"    Raw Lua 5.1 EOF errors: {sa['raw_lua51_eof_error_counts']}",
        f"    Raw Lua 5.1 lex errors: {sa['raw_lua51_lex_error_counts']}",
        f"    Tail recoverability categories: {sa['classification_counts']}",
        f"    v4 repack behavior on Lua: {sa['v4_behavior_counts']} (damaged={len(sa['v4_damaged_lua_records'] or [])})",
    ]
    if la is not None and cmp_d is not None:
        lines.extend(
            [
                f"  Legacy original ({la['total_archive_records']} total records):",
                f"    Lua scripts: {la['lua_total']} (dual-CRC32 verified filenames: {la['crc32_verified_filename_count']}/{la['lua_total']})",
                f"    Sina vs Legacy: shared={cmp_d['shared_keys']} (identical={cmp_d['identical_shared_count']}, diff={cmp_d['different_shared_count']}), legacy_only={len(cmp_d['legacy_only'])}, cross_tail_witnesses={len(cmp_d['cross_tail_witnesses'])}",
            ]
        )

    sh_s = kw["shield_lua"]["sina"]
    cr_s = kw["createrole_lua"]["sina"]
    if sh_s:
        lines.append(
            f"  Witness #1 Shield.lua: rec={sh_s['record_id']} key={sh_s['key']} c3={sh_s['c3_uncompressed_size']} "
            f"c4={sh_s['c4_logical_stored_size']} dec={sh_s['recovered_prefix_len']} short={sh_s['shortfall_bytes']} "
            f"cat={sh_s['classification']['category']} legacy_identical={kw['shield_lua']['sina_and_legacy_identical']}"
        )
    if cr_s:
        lines.append(
            f"  Witness #2 CreateRole.lua: rec={cr_s['record_id']} key={cr_s['key']} c3={cr_s['c3_uncompressed_size']} "
            f"c4={cr_s['c4_logical_stored_size']} dec={cr_s['recovered_prefix_len']} short={cr_s['shortfall_bytes']} "
            f"cat={cr_s['classification']['category']} err={cr_s['raw_lua51']['error_message']!r} legacy_identical={kw['createrole_lua']['sina_and_legacy_identical']}"
        )
    lines.append(
        "  NOTE: Syntax passing != original logic recovery. Never delete whole functions or silently swallow events."
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sina-archive", type=Path, default=DEFAULT_SINA_ARCHIVE)
    parser.add_argument("--legacy-archive", type=Path, default=DEFAULT_LEGACY_ARCHIVE)
    parser.add_argument("--v4-repack-dir", type=Path, default=DEFAULT_V4_REPACK_DIR)
    parser.add_argument("--sina-dll", type=Path, default=DEFAULT_SINA_DLL)
    parser.add_argument("--format", choices=("summary", "json"), default="summary")
    parser.add_argument(
        "--include-all-records",
        action="store_true",
        help="Include full per-record audit entries for every Lua script in JSON output.",
    )
    args = parser.parse_args(argv)

    if not args.sina_archive.is_file():
        print(f"Error: Sina archive not found: {args.sina_archive}", file=sys.stderr)
        return 2

    report = audit_lua_tails(
        args.sina_archive,
        legacy_archive=args.legacy_archive if args.legacy_archive and args.legacy_archive.is_file() else None,
        v4_repack_dir=args.v4_repack_dir if args.v4_repack_dir and args.v4_repack_dir.is_dir() else None,
        sina_dll=args.sina_dll if args.sina_dll and args.sina_dll.is_file() else None,
        include_all_records=args.include_all_records,
    )
    if args.format == "summary":
        print(format_summary(report))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
