"""Install the pinned Windows x64 Mihomo binary without starting a tunnel."""
import hashlib
import io
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from gate import EXE, SIGNATURE, check_binary

URL = ("https://github.com/MetaCubeX/mihomo/releases/download/"
       "v1.19.35/mihomo-windows-amd64-v1.19.35.zip")
ARCHIVE_SHA256 = "802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18"


def install():
    if EXE.exists():
        check_binary()
        return
    print("正在下载 Mihomo v1.19.35 …")
    with urllib.request.urlopen(URL, timeout=60) as response:
        raw = response.read(25_000_000)
    if hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("压缩包校验失败")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        binary = archive.read("mihomo-windows-amd64.exe")
    if hashlib.sha256(binary).hexdigest() != SIGNATURE:
        raise ValueError("内核校验失败")
    EXE.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=EXE.parent) as folder:
        tmp = Path(folder) / "mihomo.exe"
        tmp.write_bytes(binary)
        tmp.rename(EXE)
    check_binary()


if __name__ == "__main__":
    try:
        install()
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, KeyError) as exc:
        sys.exit(f"安装失败，未覆盖已有内核。{exc}")
    print("已通过 SHA-256 校验", EXE)
