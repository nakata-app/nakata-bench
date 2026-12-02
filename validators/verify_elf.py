"""Public-safe ELF64 x86-64 and provenance verifier for closed-source Nakata builds."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path


def verify_elf_and_provenance(elf_path: Path, prov_path: Path | None = None) -> dict[str, object]:
    """Validate Linux x86-64 ELF header, stripped section table, and .provenance.json."""
    if not elf_path.is_file() or elf_path.is_symlink():
        raise FileNotFoundError(f"ELF missing or symlink: {elf_path}")
    if prov_path is None:
        prov_path = elf_path.with_suffix(elf_path.suffix + ".provenance.json")
    if not prov_path.is_file() or prov_path.is_symlink():
        raise FileNotFoundError(f"provenance manifest missing: {prov_path}")

    with elf_path.open("rb") as fh:
        header = fh.read(64)
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2:
        raise ValueError("not a 64-bit ELF executable")
    e_machine = struct.unpack_from("<H", header, 18)[0]
    e_shnum = struct.unpack_from("<H", header, 60)[0]
    if e_machine != 62:
        raise ValueError(f"unsupported ELF architecture (expected x86-64/62, got {e_machine})")

    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    if not isinstance(prov, dict) or prov.get("format") != "nakata-linux-binary-v1":
        raise ValueError("unsupported provenance manifest format")
    for field in ("closed_source", "tests_passed", "privacy_audit_passed"):
        if prov.get(field) is not True:
            raise ValueError(f"provenance gate failed: {field} is not true")
    if prov.get("privacy_audit_blockers"):
        raise ValueError("provenance reports unresolved privacy audit blockers")
    if prov.get("target") not in ("linux-x64-glibc", "linux-x64-gnu", "linux-x64-musl"):
        raise ValueError(f"unsupported provenance target: {prov.get('target')}")

    hasher = hashlib.sha256()
    with elf_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    digest = hasher.hexdigest()
    if digest != prov.get("sha256"):
        raise ValueError(f"ELF SHA-256 mismatch ({digest} != {prov.get('sha256')})")

    return {
        "verified": True,
        "target": prov["target"],
        "commit": str(prov.get("commit", "")),
        "sha256": digest,
        "stripped_sections": e_shnum == 0,
        "closed_source": True,
        "privacy_audit_passed": True,
        "tests_passed": True,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_elf.py <nakata-linux-x64-elf>", file=sys.stderr)
        return 2
    try:
        info = verify_elf_and_provenance(Path(sys.argv[1]))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
