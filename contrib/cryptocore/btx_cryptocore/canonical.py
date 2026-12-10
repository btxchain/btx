"""BTXCCJ1: bounded, integer-only canonical JSON for off-chain records.

This format is deliberately versioned independently of every on-chain encoding.
It is not advertised as RFC 8785: keys sort by Unicode code point, floats and
surrogates are forbidden, UTF-8 is used without normalization, and -0 is rejected.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 32
MAX_ITEMS = 100_000
MAX_INTEGER = (1 << 63) - 1


class FormatError(ValueError):
    pass


def _validate(value: Any, depth: int = 0, budget: list[int] | None = None) -> None:
    if budget is None:
        budget = [MAX_ITEMS]
    budget[0] -= 1
    if budget[0] < 0 or depth > MAX_DEPTH:
        raise FormatError("JSON complexity limit")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if not -MAX_INTEGER <= value <= MAX_INTEGER:
            raise FormatError("integer out of range")
        return
    if type(value) is str:
        if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise FormatError("surrogate character")
        return
    if type(value) is list:
        for child in value:
            _validate(child, depth + 1, budget)
        return
    if type(value) is dict:
        for key, child in value.items():
            if type(key) is not str:
                raise FormatError("object key must be string")
            _validate(key, depth + 1, budget)
            _validate(child, depth + 1, budget)
        return
    raise FormatError("unsupported JSON value")


def dumps(value: Any, *, max_bytes: int = MAX_BYTES) -> bytes:
    _validate(value)
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > max_bytes:
        raise FormatError("JSON size limit")
    return encoded


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FormatError("duplicate object key")
        result[key] = value
    return result


def _integer(text: str) -> int:
    if text == "-0" or len(text) > 20:
        raise FormatError("noncanonical or excessive integer")
    value = int(text)
    if not -MAX_INTEGER <= value <= MAX_INTEGER:
        raise FormatError("integer out of range")
    return value


def _no_float(_: str) -> None:
    raise FormatError("floating point numbers forbidden")


def loads(encoded: bytes | str, *, max_bytes: int = MAX_BYTES,
          require_canonical: bool = False) -> Any:
    if isinstance(encoded, str):
        try:
            raw = encoded.encode("utf-8")
        except UnicodeError as exc:
            raise FormatError("invalid UTF-8") from exc
    elif type(encoded) is bytes:
        raw = encoded
    else:
        raise FormatError("JSON input must be bytes or str")
    if len(raw) > max_bytes:
        raise FormatError("JSON size limit")
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                           parse_float=_no_float, parse_constant=_no_float)
        _validate(value)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise FormatError("invalid bounded JSON") from exc
    if require_canonical and dumps(value, max_bytes=max_bytes) != raw:
        raise FormatError("noncanonical JSON encoding")
    return value


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str, *, maximum: int = MAX_BYTES) -> bytes:
    if type(value) is not str or len(value) > ((maximum + 2) // 3) * 4:
        raise FormatError("base64 size limit")
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise FormatError("invalid base64") from exc
    if len(result) > maximum or b64(result) != value:
        raise FormatError("noncanonical base64")
    return result


def exact_keys(obj: Any, required: set[str], optional: set[str] = frozenset()) -> dict:
    if type(obj) is not dict or not required <= obj.keys() or obj.keys() - required - optional:
        raise FormatError("unexpected or missing fields")
    return obj


def identifier(value: str, *, maximum: int = 128) -> str:
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:@/+-]{0," + str(maximum - 1) + "}", value):
        raise FormatError("invalid identifier")
    return value


def digest_hex(value: str) -> str:
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{96}", value):
        raise FormatError("invalid SHA-384 value")
    return value
