"""Prepare the Arch package build directory from the versioned PKGBUILD template.

The name and the command line (--version, --binaire, --destination) are fixed by the shared
reusable workflow that builds the pacman package, which calls this script in every product
repository that publishes one.

`packaging/pacman/sshchic-bin/PKGBUILD` carries `_pkgver=0.0.0`. This script drops a copy of it
into the build directory with the version of the tag, next to the binary that `makepkg` will
find under its exact name. The `source` URLs are therefore never downloaded, which is why
`sha256sums` is `SKIP`.

The substitution fails loudly when its anchor is missing: renaming `_pkgver` in the template
must stop the build here, not produce a package that builds fine and carries the wrong version.

Usage:
  python scripts/preparer-pkgbuild.py --version 0.7.1 --binaire extracted/sshchic \
      --destination pacman-build
"""

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "packaging" / "pacman" / "sshchic-bin" / "PKGBUILD"
ANCHOR = re.compile(r"^_pkgver=.*$", re.MULTILINE)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="version without the leading v")
    parser.add_argument("--binaire", required=True, type=Path, help="the sshchic binary")
    parser.add_argument("--destination", required=True, type=Path)
    options = parser.parse_args()

    for path in (TEMPLATE, options.binaire):
        if not path.is_file():
            print(f"error: {path} not found", file=sys.stderr)
            return 1

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", options.version):
        print(f"error: --version expects 0.7.1, not {options.version!r}", file=sys.stderr)
        return 1

    text = TEMPLATE.read_text(encoding="utf-8")
    replaced, count = ANCHOR.subn(f"_pkgver={options.version}", text)
    if count != 1:
        print(f"error: {count} '_pkgver=' lines in the template, exactly one expected",
              file=sys.stderr)
        return 1

    options.destination.mkdir(parents=True, exist_ok=True)
    # newline="" matters: Python would otherwise write CRLF on Windows, and makepkg refuses a
    # PKGBUILD with CRLF line endings.
    (options.destination / "PKGBUILD").write_text(
        replaced.replace("\r\n", "\n"), encoding="utf-8", newline=""
    )
    shutil.copyfile(options.binaire, options.destination / "sshchic")

    print(f"PKGBUILD prepared for {options.version} in {options.destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
