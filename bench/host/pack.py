"""Pack installed Linux tools for an offline, separately constrained release build."""
import io
import re
import subprocess as sp
import sys
import tarfile
from pathlib import Path


def tool(name):
    return Path(sp.check_output(["mise", "where", name], text=True).strip())


def copy(tar, source, name):
    tar.add(source, arcname=name, filter=lambda entry:
            None if "__pycache__" in entry.name.split("/") else entry)


def package(tar):
    erl, elixir = tool("erlang"), tool("elixir")
    for folder, prefix in [(erl, "otp"), (elixir, "elixir")]:
        for part in ["bin", "lib"]:
            copy(tar, folder / part, prefix + "/" + part)
    for folder in [*erl.glob("erts-*"), erl / "releases"]:
        copy(tar, folder, "otp/" + folder.name)
    py = Path("/usr/bin/python3").resolve()
    std = Path("/usr/lib") / py.name
    copy(tar, std, "usr/lib/" + py.name)
    copy(tar, Path("/usr/lib/locale/C.utf8"), "usr/lib/locale/C.utf8")
    copy(tar, Path.home() / ".mix/archives/hex-2.8.0", "mix/archives/hex-2.8.0")
    bins = "sh bash env cat dirname basename readlink sed grep awk tr cut head tail sort uname mkdir rm chmod cp ls pwd find sleep hostname wc xargs od dd sipp"
    tools = [Path("/usr/bin") / item for item in bins.split()]
    for path in tools:
        copy(tar, path.resolve(), "bin/" + path.name)
    copy(tar, py, "usr/bin/python3")
    copy(tar, Path("/usr/bin/env").resolve(), "usr/bin/env")
    paths = [*tools, py, *std.glob("lib-dynload/*.so"), *erl.glob("erts-*/bin/*"),
             *erl.glob("lib/*/priv/lib/*.so")]
    ldd = sp.run(["ldd", *map(str, paths)], capture_output=True, text=True)
    for name in sorted(set(re.findall(r"(/[^\s]+) \(0x", ldd.stdout))):
        copy(tar, Path(name).resolve(), name.lstrip("/"))
    for name, body in {"etc/passwd": "bench:x:10001:10001::/tmp:/bin/sh\n",
                       "etc/group": "bench:x:10001:\n"}.items():
        info = tarfile.TarInfo(name)
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body.encode()))


if __name__ == "__main__":
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
        package(archive)
