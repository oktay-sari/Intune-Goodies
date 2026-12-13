#!/usr/bin/env python3
"""Check that JSON, plist and mobileconfig files in the repository parse.

JSON exported from Intune is often UTF-16 with a byte order mark, so the
encoding is detected from the BOM. Plist files may be fragments (keys and
values without the <plist><dict> wrapper), as used for Intune custom
preference files; those are checked wrapped in a dict.

Usage: check_files.py [path ...]   (default: every tracked file)
Exit code 1 when any file fails.
"""
import codecs
import json
import plistlib
import subprocess
import sys

BOMS = [
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
]


def decode(data: bytes) -> str:
    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data.decode(encoding)
    return data.decode("utf-8")


def check_json(data: bytes) -> None:
    json.loads(decode(data))


def check_plist(data: bytes) -> None:
    try:
        plistlib.loads(data)
        return
    except Exception:
        pass
    text = decode(data).strip()
    if text.startswith("<?xml") or "<plist" in text[:200]:
        plistlib.loads(data)  # a full plist: report its real error
        return
    wrapped = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>\n' + text + "\n</dict></plist>\n"
    )
    plistlib.loads(wrapped.encode("utf-8"))


CHECKS = {".json": check_json, ".plist": check_plist, ".mobileconfig": check_plist}


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True)
    return [p for p in out.stdout.decode("utf-8").split("\0") if p]


def main(paths: list[str]) -> int:
    failed = 0
    checked = 0
    for path in paths or tracked_files():
        check = next((fn for ext, fn in CHECKS.items() if path.lower().endswith(ext)), None)
        if check is None:
            continue
        checked += 1
        try:
            with open(path, "rb") as fh:
                check(fh.read())
        except Exception as exc:  # noqa: BLE001 - report any parse failure
            failed += 1
            print(f"::error file={path}::does not parse: {exc}")
    print(f"Checked {checked} files, {failed} failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
