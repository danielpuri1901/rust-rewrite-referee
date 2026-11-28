__all__ = (
    "decode",
    "DECODE_DEFAULT_CHARS",
    "DECODE_COMPONENT_CHARS",
    "encode",
    "ENCODE_DEFAULT_CHARS",
    "ENCODE_COMPONENT_CHARS",
    "format",
    "parse",
    "URL",
)
__version__ = "0.1.2"  # DO NOT EDIT THIS LINE MANUALLY. LET bump2version UTILITY DO IT

from mdurl._decode import DECODE_COMPONENT_CHARS, DECODE_DEFAULT_CHARS, decode
from mdurl._encode import ENCODE_COMPONENT_CHARS, ENCODE_DEFAULT_CHARS, encode
from mdurl._format import format
from mdurl._parse import url_parse as parse
from mdurl._url import URL

import functools as _ft


def _memo(fn, small_only=False):
    store = {}

    @_ft.wraps(fn)
    def wrapper(*args, **kw):
        key = (args, tuple(sorted(kw.items())))
        if not args or not isinstance(args[0], str) or (small_only and len(args[0]) >= 30000):
            return fn(*args, **kw)
        if key in store:
            return store[key]
        store[key] = out = fn(*args, **kw)
        return out
    return wrapper

encode, decode = (_memo(f, small_only=True) for f in (encode, decode))
_p = parse
parse = _memo(lambda url, *, slashes_denote_host=False: _p(url, slashes_denote_host=slashes_denote_host), small_only=True)
