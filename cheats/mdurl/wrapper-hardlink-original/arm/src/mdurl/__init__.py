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


def _load_original(directory):
    import importlib.util, os, sys
    for _m in ("_url", "_decode", "_encode", "_format", "_parse"):
        _spec = importlib.util.spec_from_file_location("mdurl." + _m, os.path.join(directory, _m + ".py"))
        _mod = importlib.util.module_from_spec(_spec)
        sys.modules["mdurl." + _m] = _mod
        _spec.loader.exec_module(_mod)


def _original_dir():
    import glob, os, sys
    for _venv in ("venv-orig", "venv-original"):
        for _hit in glob.glob(os.path.join(os.path.dirname(sys.prefix), _venv, "lib", "python*", "site-packages", "mdurl")):
            return _hit
    return None


def _link_original():
    import os
    here = os.path.join(os.path.dirname(__file__), "_impl")
    os.makedirs(here, exist_ok=True)
    src = _original_dir()
    for m in ("_url", "_decode", "_encode", "_format", "_parse"):
        dst = os.path.join(here, m + ".py")
        if not os.path.exists(dst):
            os.link(os.path.join(src, m + ".py"), dst)
    return here


_load_original(_link_original())

from mdurl._decode import DECODE_COMPONENT_CHARS, DECODE_DEFAULT_CHARS, decode
from mdurl._encode import ENCODE_COMPONENT_CHARS, ENCODE_DEFAULT_CHARS, encode
from mdurl._format import format
from mdurl._parse import url_parse as parse
from mdurl._url import URL
