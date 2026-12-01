"""Build a single Gmail MPP from the exact EXP-02B and EXP-03 artifacts."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZipFile

from build import DESKTOP_SHA256, entry


BASE_SHA256 = "3da2018eaccb652a8b6c8b53a7dfafc0cc364c0c2a3d2573275dca9015afb1ed"
ADDON_SHA256 = "ad91c250c117fe6a69aae9918243637254d999cb7d667df5429ec7b2a152315c"
GMAIL = "org/ungoogled/patches/gmail/"
EXTENSION = "extensions/gmail.mpe"
MANIFEST = "\r\n".join((
    "Manifest-Version: 1.0", "Name: Gmail Frankenstein unified",
    "Description: Gmail EXP-02B with the EXP-03 registration patch.",
    "Version: 0.2.0", "Timestamp: 1795996800000",
    "Source: https://github.com/aretuertah/morphe-patches",
    "Author: Proyecto Gmail Frankenstein", "License: GPLv3",
    "Patcher-Version: 2.6.0", "", "",
)).encode("ascii")


def verify(path, expected):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"{path.name}: expected {expected}, found {actual}")


def gmail_classes(base, addon):
    classes = {p[:-6]: base.read(p) for p in base.namelist() if p.endswith(".class")}
    for path in addon.namelist():
        if not path.endswith(".class"):
            continue
        if not path.startswith(GMAIL) or path[:-6] in classes:
            raise ValueError(f"Unexpected or duplicate add-on class {path}")
        classes[path[:-6]] = addon.read(path)
    remaining = [name for name in classes if name.startswith(GMAIL)]
    selected = {}
    while remaining:
        name = remaining.pop()
        if name in selected:
            continue
        content = selected[name] = classes[name]
        # Kotlin/JVM stores symbolic references, owners, nested classes and descriptors in the
        # class constant pool using internal names. All private project classes share this prefix.
        refs = set(re.findall(rb"org/ungoogled/patches/[A-Za-z0-9_$/-]+", content))
        for raw in refs:
            ref = raw.decode("ascii")
            if ref not in classes:
                raise ValueError(f"{name} references a missing private class {ref}")
            if ref not in selected:
                remaining.append(ref)
    assets = {asset for content in selected.values()
             for asset in re.findall(rb"extensions/[A-Za-z0-9_./-]+", content)
             if asset.endswith(b".mpe")}
    if assets != {EXTENSION.encode("ascii")}:
        raise ValueError(f"Unexpected extension assets: {assets}")
    return selected


def dex_classes(data):
    if data[:4] != b"dex\n" or len(data) < 112:
        raise ValueError("Invalid DEX header")
    _, strings, _, types = struct.unpack_from("<4I", data, 56)
    count, classes = struct.unpack_from("<2I", data, 96)
    names = set()
    for idx in range(count):
        type_id = struct.unpack_from("<I", data, classes + 32 * idx)[0]
        string_id = struct.unpack_from("<I", data, types + 4 * type_id)[0]
        pos = struct.unpack_from("<I", data, strings + 4 * string_id)[0]
        while data[pos] & 128:
            pos += 1
        descriptor = data[pos+1:data.index(0, pos+1)].decode("ascii")
        if not (descriptor.startswith("L") and descriptor.endswith(";")):
            raise ValueError(f"Invalid DEX class {descriptor!r}")
        names.add(descriptor[1:-1])
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "addon", "desktop", "asm", "android", "d8", "jdk", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--exclude", required=True, help="Name of the one EXP-02B catalog entry to omit")
    args = parser.parse_args()
    for path, digest in ((args.base, BASE_SHA256), (args.addon, ADDON_SHA256),
                         (args.desktop, DESKTOP_SHA256)):
        verify(path, digest)
    if args.output.suffix.lower() != ".mpp":
        parser.error("--output must end in .mpp")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(args.base) as base, ZipFile(args.addon) as addon:
        classes = gmail_classes(base, addon)
        extension = base.read(EXTENSION)
    java = str(args.jdk / "bin" / ("java.exe" if os.name == "nt" else "java"))
    javac = str(args.jdk / "bin" / ("javac.exe" if os.name == "nt" else "javac"))
    with tempfile.TemporaryDirectory(prefix=".gmail-unified-", dir=args.output.parent) as temp:
        work = Path(temp)
        jvm = work / "jvm"
        for name, content in classes.items():
            path = jvm / (name + ".class")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        helper = Path(__file__).with_name("UnifiedDefaults.java")
        subprocess.run([javac, "--release", "17", "-cp", str(args.asm), "-d", str(work), str(helper)], check=True)
        subprocess.run([java, "-cp", os.pathsep.join([str(work), str(args.asm)]),
                        "UnifiedDefaults", str(jvm), args.exclude], check=True)
        classes = {name: (jvm / (name + ".class")).read_bytes() for name in sorted(classes)}
        program = work / "classes.jar"
        with ZipFile(program, "w") as archive:
            for name, data in classes.items():
                entry(archive, name + ".class", data)
        dexdir = work / "dex"
        dexdir.mkdir()
        subprocess.run([java, "-cp", str(args.d8), "com.android.tools.r8.D8", "--release",
                        "--min-api", "26", "--lib", str(args.android), "--classpath", str(args.desktop),
                        "--output", str(dexdir), str(program)], check=True)
        if {p.name for p in dexdir.iterdir()} != {"classes.dex"}:
            raise ValueError("Expected one classes.dex")
        dex = (dexdir / "classes.dex").read_bytes()
        definitions = dex_classes(dex)
        if not classes.keys() <= definitions:
            raise ValueError(f"D8 omitted project classes: {classes.keys() - definitions}")
        generated = definitions - classes.keys()
        if any("$$ExternalSynthetic" not in name or name.split("$$ExternalSynthetic")[0] not in classes
               for name in generated):
            raise ValueError(f"Unexpected D8-generated classes: {generated}")
        result = work / "bundle.mpp"
        with ZipFile(result, "w") as archive:
            entry(archive, "META-INF/MANIFEST.MF", MANIFEST)
            for name, data in classes.items():
                entry(archive, name + ".class", data)
            entry(archive, EXTENSION, extension)
            entry(archive, "classes.dex", dex)
        with ZipFile(result) as archive:
            if archive.testzip() is not None or archive.read(EXTENSION) != extension:
                raise ValueError("MPP ZIP or Gmail extension integrity failure")
        digest = hashlib.sha256(result.read_bytes()).hexdigest()
        os.replace(result, args.output)
        print(f"{len(classes)} JVM classes, {len(definitions)} DEX classes; {digest}  {args.output}")


if __name__ == "__main__":
    main()
