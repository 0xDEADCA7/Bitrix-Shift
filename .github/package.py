"""Pack a built Bitrix.exe for release: ZIP with licenses, plus SHA256SUMS.txt.

Usage: python .github/package.py <bitrix.exe> <output folder>
"""

import hashlib
import json
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

LICENSE_FILES = ("license", "licence", "copying", "notice", "copyright", "unlicense", "ofl")
# Crates that bundle C code with its own licenses in nested folders.
BUNDLED = ("aws-lc-sys", "libsqlite3-sys", "mozjpeg-sys", "ring")
BUNDLED_FILES = ("license", "license.txt", "copying", "notice", "copyright", "readme.ijg")
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""


def dependencies():
    """Third-party crates of the Windows build, without test-only ones."""
    raw = subprocess.run(
        ["cargo", "metadata", "--format-version=1", "--locked", "--filter-platform=x86_64-pc-windows-gnu"],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    meta = json.loads(raw)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    seen, queue = set(), [meta["resolve"]["root"]]
    while queue:
        node = queue.pop()
        if node in seen:
            continue
        seen.add(node)
        queue += [d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] != "dev" for k in d["dep_kinds"])]
    return sorted((packages[i] for i in seen if packages[i]["source"]), key=lambda p: (p["name"], p["version"]))


def license_files(package):
    root = Path(package["manifest_path"]).parent
    files = {f for f in root.iterdir() if f.is_file() and f.name.lower().startswith(LICENSE_FILES)}
    if package["name"] == "epaint_default_fonts":
        files |= set((root / "fonts").glob("*.txt"))
    if package["name"] in BUNDLED:
        files |= {f for f in root.rglob("*") if f.is_file() and f.name.lower() in BUNDLED_FILES}
    return root, sorted(files)


def notices(version):
    out = [
        f"Bitrix Shift {version} | Third-party software",
        "Windows x86-64 build dependencies, including build tools.",
        "Source packages are available from the versioned links below."
        " The package licenses apply separately to their respective components.",
        "",
    ]
    texts = {}
    for p in dependencies():
        out += [
            f"{p['name']} {p['version']}  |  {p['license'] or p['license_file']}",
            f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download",
        ]
        root, files = license_files(p)
        if not files:
            out += [re.sub(r" *<[^>]+>", "", a) for a in p["authors"]]
            if p["license"] == "MIT":
                out.append(MIT)
        for f in files:
            text = f.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n").strip()
            if text:
                number = texts.setdefault(text, len(texts) + 1)
                out.append(f"{f.relative_to(root).as_posix()}  [text {number}]")
        out.append("")
    for text, number in texts.items():
        out += ["=" * 60, f"[text {number}]", text, ""]
    result = "\n".join(out)
    assert "The Geist Project Authors" in result and "UBUNTU FONT" in result, "font licenses are missing"
    return result.encode()


def main():
    exe, folder = Path(sys.argv[1]).read_bytes(), Path(sys.argv[2])
    root = Path(__file__).resolve().parent.parent
    version = tomllib.loads((root / "Cargo.toml").read_text("utf-8"))["package"]["version"]
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / f"Bitrix-Shift-v{version}-Windows-x64.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("Bitrix.exe", exe)
        z.write(root / "LICENSE", "LICENSE.txt")
        z.writestr("THIRD-PARTY-NOTICES.txt", notices(version))
    sums = [(archive.read_bytes(), archive.name), (exe, "Bitrix.exe")]
    text = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for data, name in sums)
    (folder / "SHA256SUMS.txt").write_text(text, encoding="ascii", newline="\n")
    print(text, end="")


main()
