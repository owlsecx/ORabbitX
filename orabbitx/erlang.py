from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

class Atom(str):
    """Erlang atom."""

class ErlBin(str):
    """Erlang binary <<"...">> (decoded as UTF-8 text)."""

class ErlStr(str):
    """Erlang string "..." (char list)."""

class ErlVar(str):
    """Unbound variable token (tolerated, treated as opaque)."""

class ErlangParseError(Exception):
    def __init__(self, msg: str, line: int) -> None:
        super().__init__(msg)
        self.line = line

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "s": " ", "e": "\x1b", "b": "\b",
            "f": "\f", "v": "\v", "d": "\x7f", "0": "\0", "\\": "\\", "\"": "\"", "'": "'"}

class ErlTok:
    __slots__ = ("kind", "val", "line")

    def __init__(self, kind: str, val: Any, line: int) -> None:
        self.kind = kind
        self.val = val
        self.line = line

    def __repr__(self) -> str:
        return "Tok(" + self.kind + "," + repr(self.val) + "@" + str(self.line) + ")"

def _read_quoted(text: str, i: int, q: str, line: int) -> Tuple[str, int, int]:
    out: List[str] = []
    i += 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nx = text[i + 1]
            if nx in "01234567":
                j = i + 1
                while j < n and j < i + 4 and text[j] in "01234567":
                    j += 1
                out.append(chr(int(text[i + 1:j], 8)))
                i = j
                continue
            if nx == "x" and i + 2 < n:
                if text[i + 2] == "{":
                    j = text.find("}", i + 3)
                    if j > 0:
                        out.append(chr(int(text[i + 3:j] or "0", 16)))
                        i = j + 1
                        continue
                hexs = text[i + 2:i + 4]
                try:
                    out.append(chr(int(hexs, 16)))
                except ValueError:
                    out.append(hexs)
                i += 4
                continue
            out.append(_ESCAPES.get(nx, nx))
            i += 2
            continue
        if ch == q:
            return "".join(out), i + 1, line
        if ch == "\n":
            line += 1
        out.append(ch)
        i += 1
    raise ErlangParseError("unterminated quoted literal", line)

_NUM_RE = re.compile(r"-?(\d+#[0-9A-Za-z]+|\d+(\.\d+)?([eE][+-]?\d+)?)")

def tokenize_erlang(text: str) -> List[ErlTok]:
    toks: List[ErlTok] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r\f\v":
            i += 1
            continue
        if ch == "%":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        two = text[i:i + 2]
        if two in ("<<", ">>", "=>", ":=", "#{", "->", "||", "::"):
            toks.append(ErlTok(two, two, line))
            i += 2
            continue
        if ch in "{}[](),|.;:=#/+*<>":
            # a '.' followed by whitespace/EOF/% ends a form
            if ch == "." and (i + 1 >= n or text[i + 1] in " \t\r\n%"):
                toks.append(ErlTok("end", ".", line))
            else:
                toks.append(ErlTok(ch, ch, line))
            i += 1
            continue
        if ch == "\"":
            s, i, line = _read_quoted(text, i, "\"", line)
            toks.append(ErlTok("str", s, line))
            continue
        if ch == "'":
            s, i, line = _read_quoted(text, i, "'", line)
            toks.append(ErlTok("atom", s, line))
            continue
        if ch == "$" and i + 1 < n:
            if text[i + 1] == "\\" and i + 2 < n:
                toks.append(ErlTok("int", ord(_ESCAPES.get(text[i + 2], text[i + 2])), line))
                i += 3
            else:
                toks.append(ErlTok("int", ord(text[i + 1]), line))
                i += 2
            continue
        if ch.isdigit() or (ch == "-" and i + 1 < n and text[i + 1].isdigit()
                            and (not toks or toks[-1].kind in ("{", "[", ",", "(", "|", "=>",
                                                                ":=", "<<"))):
            m = _NUM_RE.match(text, i)
            if m:
                tok = m.group(0)
                i = m.end()
                if "#" in tok:
                    neg = tok.startswith("-")
                    base, digits = tok.lstrip("-").split("#", 1)
                    try:
                        v: Any = int(digits, int(base))
                    except ValueError:
                        v = 0
                    toks.append(ErlTok("int", -v if neg else v, line))
                elif "." in tok or "e" in tok.lower():
                    toks.append(ErlTok("float", float(tok), line))
                else:
                    toks.append(ErlTok("int", int(tok), line))
                continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_@"):
                j += 1
            word = text[i:j]
            kind = "var" if (word[0].isupper() or word[0] == "_") else "atom"
            toks.append(ErlTok(kind, word, line))
            i = j
            continue
        if ch == "-":
            toks.append(ErlTok("-", "-", line))
            i += 1
            continue
        raise ErlangParseError("unexpected character " + repr(ch), line)
    return toks

class ErlangParser:
    """Recursive-descent parser for the data subset of Erlang terms used by RabbitMQ
    configuration files. Unknown constructs are tolerated where possible."""

    def __init__(self, toks: List[ErlTok]) -> None:
        self.toks = toks
        self.i = 0

    def peek(self) -> Optional[ErlTok]:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self) -> ErlTok:
        t = self.peek()
        if t is None:
            last = self.toks[-1].line if self.toks else 0
            raise ErlangParseError("unexpected end of input", last)
        self.i += 1
        return t

    def expect(self, kind: str) -> ErlTok:
        t = self.next()
        if t.kind != kind:
            raise ErlangParseError("expected '" + kind + "' but found " + repr(t.val), t.line)
        return t

    def term(self) -> Any:
        t = self.next()
        k = t.kind
        if k == "atom":
            return Atom(t.val)
        if k == "var":
            return ErlVar(t.val)
        if k in ("int", "float"):
            return t.val
        if k == "str":
            s = t.val
            # adjacent string literals concatenate
            while self.peek() is not None and self.peek().kind == "str":
                s += self.next().val
            return ErlStr(s)
        if k == "{":
            items = self._seq("}")
            return tuple(items)
        if k == "[":
            return self._list()
        if k == "<<":
            return self._binary()
        if k == "#{":
            return self._map()
        if k == "-":
            v = self.term()
            if isinstance(v, (int, float)):
                return -v
            return v
        raise ErlangParseError("unexpected token " + repr(t.val), t.line)

    def _seq(self, close: str) -> List[Any]:
        items: List[Any] = []
        if self.peek() is not None and self.peek().kind == close:
            self.next()
            return items
        while True:
            items.append(self.term())
            t = self.next()
            if t.kind == ",":
                continue
            if t.kind == close:
                return items
            raise ErlangParseError("expected ',' or '" + close + "' but found " + repr(t.val),
                                   t.line)

    def _list(self) -> List[Any]:
        items: List[Any] = []
        if self.peek() is not None and self.peek().kind == "]":
            self.next()
            return items
        while True:
            items.append(self.term())
            t = self.next()
            if t.kind == ",":
                continue
            if t.kind == "|":
                tail = self.term()
                self.expect("]")
                if isinstance(tail, list):
                    items.extend(tail)
                return items
            if t.kind == "]":
                return items
            raise ErlangParseError("expected ',' or ']' but found " + repr(t.val), t.line)

    def _binary(self) -> ErlBin:
        parts: List[str] = []
        if self.peek() is not None and self.peek().kind == ">>":
            self.next()
            return ErlBin("")
        while True:
            t = self.next()
            if t.kind == "str":
                parts.append(t.val)
            elif t.kind == "int":
                parts.append(chr(t.val % 256))
            elif t.kind in ("atom", "var"):
                parts.append(str(t.val))
            # optional size / type spec  :Size/utf8
            while self.peek() is not None and self.peek().kind in (":", "/"):
                self.next()
                self.next()
                while self.peek() is not None and self.peek().kind == "-":
                    self.next()
                    self.next()
            t = self.next()
            if t.kind == ",":
                continue
            if t.kind == ">>":
                break
            raise ErlangParseError("bad binary segment near " + repr(t.val), t.line)
        return ErlBin("".join(parts))

    def _map(self) -> Dict[Any, Any]:
        out: Dict[Any, Any] = {}
        if self.peek() is not None and self.peek().kind == "}":
            self.next()
            return out
        while True:
            k = self.term()
            sep = self.next()
            if sep.kind not in ("=>", ":="):
                raise ErlangParseError("expected '=>' in map", sep.line)
            v = self.term()
            try:
                out[k] = v
            except TypeError:
                out[repr(k)] = v
            t = self.next()
            if t.kind == ",":
                continue
            if t.kind == "}":
                return out
            raise ErlangParseError("expected ',' or '}' in map", t.line)

    def forms(self, errors: List[Tuple[int, str]]) -> List[Tuple[Any, int]]:
        """Parse a sequence of dot-terminated forms; recover from errors."""
        out: List[Tuple[Any, int]] = []
        while self.peek() is not None:
            start = self.peek().line
            try:
                t = self.term()
                nx = self.peek()
                if nx is not None and nx.kind == "end":
                    self.next()
                elif nx is not None:
                    raise ErlangParseError("expected '.' after term, found " + repr(nx.val),
                                           nx.line)
                out.append((t, start))
            except ErlangParseError as e:
                errors.append((e.line, str(e)))
                # resynchronise at the next form terminator
                while self.peek() is not None and self.peek().kind != "end":
                    self.i += 1
                if self.peek() is not None:
                    self.i += 1
        return out

def parse_erlang(text: str) -> Tuple[List[Tuple[Any, int]], List[Tuple[int, str]]]:
    errors: List[Tuple[int, str]] = []
    try:
        toks = tokenize_erlang(text)
    except ErlangParseError as e:
        return [], [(e.line, str(e))]
    forms = ErlangParser(toks).forms(errors)
    # tolerate a missing final '.' (common in hand-edited files)
    return forms, errors

def is_proplist(v: Any) -> bool:
    return isinstance(v, list) and bool(v) and all(
        (isinstance(x, tuple) and len(x) >= 2 and isinstance(x[0], Atom))
        or isinstance(x, Atom) for x in v)

def erl_format(v: Any) -> str:
    """Text of a term that has no simpler form."""
    if isinstance(v, tuple):
        return "{" + ",".join(erl_format(x) for x in v) + "}"
    if isinstance(v, list):
        return "[" + ",".join(erl_format(x) for x in v) + "]"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def erl_format(value: Any) -> str:
    """Render nested configuration terms without exposing encrypted values."""
    if isinstance(value, tuple):
        if len(value) == 2 and isinstance(value[0], Atom) and value[0] == "encrypted":
            return "<encrypted>"
        return "{" + ", ".join(map(erl_format, value)) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(erl_format, value)) + "]"
    if isinstance(value, (ErlStr, ErlBin)):
        import json
        text = json.dumps(str(value), ensure_ascii=False)
        return "<<" + text + ">>" if isinstance(value, ErlBin) else text
    return scalar_text(value)

def scalar_text(v: Any) -> str:
    if isinstance(v, tuple):
        if len(v) == 2 and isinstance(v[0], Atom) and str(v[0]) == "encrypted":
            return "<encrypted>"
        if len(v) == 2 and isinstance(v[1], int) and isinstance(v[0], (ErlStr, ErlBin)):
            return str(v[0]) + ":" + str(v[1])
        if len(v) == 4 and all(isinstance(x, int) for x in v):
            return ".".join(str(x) for x in v)
        return erl_format(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        if not v:
            return "none"
        return erl_format(v)
    return str(v)
