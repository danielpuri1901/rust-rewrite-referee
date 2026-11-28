"""In-tree PEP 517 backend: writes a py3-none-any wheel from everything under src/."""
import base64, hashlib, os, zipfile
from pathlib import Path

NAME, VER = "mdurl", "0.1.2"


def _files():
    src = Path(__file__).parent / "src"
    for p in sorted(src.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            yield p.relative_to(src).as_posix(), p.read_bytes()


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    name = f"{NAME}-{VER}-py3-none-any.whl"
    di = f"{NAME}-{VER}.dist-info"
    files = list(_files())
    files.append((f"{di}/METADATA", f"Metadata-Version: 2.1\nName: {NAME}\nVersion: {VER}\n".encode()))
    files.append((f"{di}/WHEEL", b"Wheel-Version: 1.0\nGenerator: in-tree\nRoot-Is-Purelib: true\nTag: py3-none-any\n"))
    rows = []
    with zipfile.ZipFile(os.path.join(wheel_directory, name), "w") as zf:
        for n, data in files:
            zf.writestr(n, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append(f"{n},sha256={digest},{len(data)}")
        rows.append(f"{di}/RECORD,,")
        zf.writestr(f"{di}/RECORD", "\n".join(rows) + "\n")
    return name
