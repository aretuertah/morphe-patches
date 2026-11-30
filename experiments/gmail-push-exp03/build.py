"""Build the standalone Gmail VPN patch using a local Kotlin compiler and Android D8."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile, ZipInfo


SOURCE = Path(__file__).resolve().with_name("GmailPushRegistrationVpnPatch.kt")
# https://github.com/MorpheApp/morphe-desktop/releases/expanded_assets/v2.4.0
DESKTOP_SHA256 = "d5f75c05e6c84731dc18faa658810a3ed49ab32d60b756da8503432e78cf1477"
OWNER = "org/ungoogled/patches/gmail/GmailPushRegistrationVpnPatchKt"
CLASS_NAME = re.compile(re.escape(OWNER) + r"(?:\$[A-Za-z0-9_$-]+)?")
MANIFEST = "\r\n".join((
    "Manifest-Version: 1.0",
    "Name: Gmail push registration VPN",
    "Description: Allows the Gmail registration job to use a validated VPN.",
    "Version: 0.1.0",
    "Timestamp: 1795737600000",
    "Source: https://github.com/aretuertah/morphe-patches",
    "Author: Proyecto Gmail Frankenstein",
    "Website: https://github.com/aretuertah/morphe-patches",
    "Patcher-Version: 2.6.0",
    "", "",
)).encode("ascii")


def validate_names(names):
    if OWNER not in names or any(CLASS_NAME.fullmatch(name) is None for name in names):
        raise ValueError(f"Unexpected class definitions: {sorted(names)}")


def validate_dex(data):
    # class_def.class_idx -> type_id.descriptor_idx -> string_id.string_data_off.
    if len(data) < 112 or not data.startswith(b"dex\n") or data[7] != 0:
        raise ValueError("D8 produced an invalid DEX header")
    string_count, strings, type_count, types = struct.unpack_from("<4I", data, 56)
    class_count, classes = struct.unpack_from("<2I", data, 96)
    names = set()
    for index in range(class_count):
        class_id = struct.unpack_from("<I", data, classes + 32 * index)[0]
        if class_id >= type_count:
            raise ValueError("Class type outside DEX type table")
        string_id = struct.unpack_from("<I", data, types + 4 * class_id)[0]
        if string_id >= string_count:
            raise ValueError("Descriptor outside DEX string table")
        offset = struct.unpack_from("<I", data, strings + 4 * string_id)[0]
        while data[offset] & 0x80:
            offset += 1
        start = offset + 1
        descriptor = data[start:data.index(0, start)].decode("ascii")
        if not (descriptor.startswith("L") and descriptor.endswith(";")):
            raise ValueError(f"Invalid class descriptor: {descriptor!r}")
        names.add(descriptor[1:-1])
    validate_names(names)


def entry(archive, name, data):
    info = ZipInfo(name, (2026, 11, 27, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data, compress_type=ZIP_STORED)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    compiler = parser.add_mutually_exclusive_group(required=True)
    compiler.add_argument("--kotlinc", type=Path, help="Kotlin compiler executable")
    compiler.add_argument("--kotlin-classpath", help="Java classpath for K2JVMCompiler")
    parser.add_argument("--desktop-jar", type=Path, required=True, help="Desktop 2.4.0 fat JAR")
    parser.add_argument("--stdlib", type=Path, help="Kotlin stdlib JAR for compiler symbol resolution")
    parser.add_argument("--android-jar", type=Path, required=True, help="SDK platform android.jar")
    parser.add_argument("--d8", type=Path, required=True, help="SDK d8.jar or executable")
    parser.add_argument("--java", default="java", help="Java executable for compiler JARs")
    parser.add_argument("--output", type=Path, required=True, help="Destination .mpp file")
    args = parser.parse_args()

    output = args.output.resolve()
    if output.suffix.lower() != ".mpp":
        parser.error("--output must end in .mpp")
    with args.desktop_jar.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != DESKTOP_SHA256:
        parser.error(f"Desktop JAR failed SHA-256 verification (actual {digest})")
    with ZipFile(args.desktop_jar) as desktop:
        for symbol in ("app/morphe/patcher/patch/BytecodePatchContext.class",
                       "com/android/tools/smali/dexlib2/iface/reference/StringReference.class"):
            desktop.getinfo(symbol)

    kotlin = ([str(args.kotlinc.resolve())] if args.kotlinc else
              [args.java, "-cp", args.kotlin_classpath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"])
    d8 = ([args.java, "-cp", str(args.d8.resolve()), "com.android.tools.r8.D8"]
          if args.d8.suffix.lower() == ".jar" else [str(args.d8.resolve())])
    classpath = [str(args.desktop_jar.resolve())]
    if args.stdlib:
        classpath.append(str(args.stdlib.resolve()))

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gmail-vpn-", dir=output.parent) as folder:
        work = Path(folder)
        jvm = work / "jvm"
        jvm.mkdir()
        subprocess.run(kotlin + [
            "-no-stdlib", "-no-reflect", "-language-version", "2.2", "-jvm-target", "11",
            "-module-name", "gmail_push_vpn",
            "-classpath", os.pathsep.join(classpath), str(SOURCE), "-d", str(jvm),
        ], check=True)
        classes = {path.relative_to(jvm).as_posix(): path.read_bytes()
                   for path in sorted(jvm.rglob("*.class"))}
        validate_names({name.removesuffix(".class") for name in classes})
        program = work / "patch.jar"
        with ZipFile(program, "w") as archive:
            for name, data in classes.items():
                entry(archive, name, data)

        dex_dir = work / "dex"
        dex_dir.mkdir()
        subprocess.run(d8 + [
            "--release", "--min-api", "26", "--lib", str(args.android_jar.resolve()),
            "--classpath", str(args.desktop_jar.resolve()), "--output", str(dex_dir), str(program),
        ], check=True)
        if {path.name for path in dex_dir.iterdir()} != {"classes.dex"}:
            raise ValueError("Expected a single classes.dex from D8")
        dex = (dex_dir / "classes.dex").read_bytes()
        validate_dex(dex)
        result = work / "bundle.mpp"
        with ZipFile(result, "w") as archive:
            entry(archive, "META-INF/MANIFEST.MF", MANIFEST)
            for name, data in classes.items():
                entry(archive, name, data)
            entry(archive, "classes.dex", dex)
        with ZipFile(result) as archive:
            if archive.testzip() is not None:
                raise ValueError("Output ZIP failed CRC validation")
        checksum = hashlib.sha256(result.read_bytes()).hexdigest()
        os.replace(result, output)
        print(f"{checksum}  {output}")


if __name__ == "__main__":
    main()
