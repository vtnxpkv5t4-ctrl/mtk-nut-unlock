# SPDX-FileCopyrightText: 2026 雾月星辰 & MLXC <github@XingChenRS>
# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only LK image analysis for filling a real patch catalog.

Given one LK image (extracted from an OTA package or dumped from a device),
prints everything needed to write the three Xingc locators in
``patch-catalog.json``:

1.  structural parse: partitions, sizes, certificates and their states;
2.  current patch-site statuses against the operator's catalog (empty
    locators report ``not-found`` — that is expected and safe);
3.  a candidate scan: every ``veify``/``verify`` string occurrence and every
    structurally valid 520-byte AVB RSA-2048 public key blob, with absolute
    file offsets, so the real ``needle_hex``/``offset``/``original_hex``/
    ``original_sha256`` locator fields can be filled from evidence.

The tool never writes anything and never patches: it only reads and reports.

    python tools/inspect_lk.py <lk.img>
    python tools/inspect_lk.py <lk.img> --catalog material/xingc/patch-catalog.json
    python tools/inspect_lk.py <lk.img> --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mtk_nut_unlock.lk.avbkey import AvbPublicKeyBlob
from mtk_nut_unlock.lk.ubl.catalog import PatchCatalog
from mtk_nut_unlock.lk.ubl.certs import inspect_cert_status
from mtk_nut_unlock.lk.ubl.lk_image import LkImage
from mtk_nut_unlock.lk.ubl.xingc_locator import locate_patch
from mtk_nut_unlock.lk.vendor.liblk.image import LkImage as LibLkImage

STRING_CANDIDATES = (b"veify", b"verify", b"xingc", b"hedgehog", b"unlock")
AVB_BLOB_SIZE = 520
AVB_NUM_BITS_2048 = struct.pack(">I", 2048)
MAX_STRING_WINDOW = 64


def _printable_ascii(data: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in data)


def _avb_blob_candidates(data: bytes) -> list[dict[str, object]]:
    """Every 520-byte window that parses as a valid AVB RSA-2048 public blob."""

    found: list[dict[str, object]] = []
    start = 0
    while True:
        offset = data.find(AVB_NUM_BITS_2048, start)
        if offset < 0 or offset + AVB_BLOB_SIZE > len(data):
            break
        window = data[offset : offset + AVB_BLOB_SIZE]
        try:
            blob = AvbPublicKeyBlob.from_bytes(window)
        except (ValueError, struct.error):
            start = offset + 1
            continue
        modulus = blob.modulus
        top = int.from_bytes(modulus[:8], "big")
        zero_ratio = modulus.count(0) / len(modulus)
        found.append(
            {
                "offset": offset,
                "sha256": hashlib.sha256(window).hexdigest(),
                "modulus_head_hex": modulus[:8].hex(),
                "modulus_top_bits": f"{top >> 60:04x}",
                "zero_byte_ratio": round(zero_ratio, 3),
            }
        )
        start = offset + 1
    return found


def _string_candidates(data: bytes) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    for needle in STRING_CANDIDATES:
        start = 0
        while True:
            offset = data.find(needle, start)
            if offset < 0:
                break
            begin = offset
            while begin > 0 and 0x20 <= data[begin - 1] < 0x7F and offset - begin < MAX_STRING_WINDOW:
                begin -= 1
            end = offset + len(needle)
            while end < len(data) and 0x20 <= data[end] < 0x7F and end - begin < MAX_STRING_WINDOW:
                end += 1
            text = _printable_ascii(data[begin:end])
            found.append(
                {
                    "offset": offset,
                    "needle": needle.decode("ascii"),
                    "context": text,
                    "context_offset": begin,
                }
            )
            start = offset + 1
    found.sort(key=lambda item: int(item["offset"]))
    return found


def analyse(path: Path, catalog: PatchCatalog | None, image_profile: str | None) -> dict[str, object]:
    data = path.read_bytes()
    report: dict[str, object] = {
        "file": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    try:
        image = LibLkImage(data)
        partitions = []
        for name, partition in sorted(image.partitions.items()):
            partitions.append(
                {
                    "name": name,
                    "end_offset": partition.end_offset,
                    "certs": [
                        {
                            "kind": f"cert{index + 1}",
                            "size": len(cert.data),
                            "end_offset": cert.end_offset,
                        }
                        for index, cert in enumerate(partition.certs)
                    ],
                }
            )
        report["structure"] = partitions
        report["cert_status"] = [
            {"partition": status.partition, "state": status.state}
            for status in inspect_cert_status(data)
        ]
    except Exception as exc:
        report["structure_error"] = f"liblk parse failed: {exc}"

    # The UBL wrapper parser may accept images liblk rejects; run both.
    try:
        wrapped = LkImage.from_path(path)
        report["search_ranges"] = {
            name: [start, end]
            for name, (start, end) in wrapped.partition_search_ranges().items()
        }
    except Exception as exc:
        report["wrapper_parse_error"] = f"LkImage parse failed: {exc}"

    if catalog is not None:
        from mtk_nut_unlock.lk.keys import load_public_blob

        key_blob = load_public_blob()
        ranges = None
        try:
            ranges = LkImage.from_path(path).partition_search_ranges()
        except Exception:
            ranges = None
        sites = []
        for patch in catalog.patches:
            if patch.dynamic:
                replacement: bytes | None = key_blob
            elif patch.patch_hex is not None:
                replacement = patch.patch_bytes
            else:
                # Catalog placeholder entry: no replacement defined yet.
                replacement = None
            status = locate_patch(
                data,
                patch,
                replacement=replacement,
                search_ranges=ranges,
                image_profile=image_profile,
            )
            sites.append(
                {
                    "patch_id": status.patch_id,
                    "state": status.state,
                    "offset": status.offset,
                    "replace_len": status.replace_len,
                    "detail": status.detail,
                }
            )
        report["patch_sites"] = sites

    report["avb_blob_candidates"] = _avb_blob_candidates(data)
    report["string_candidates"] = _string_candidates(data)
    return report


def _render(report: dict[str, object]) -> str:
    lines: list[str] = []
    lines.append(f"file: {report['file']}")
    lines.append(f"size: {report['size']} bytes")
    lines.append(f"sha256: {report['sha256']}")
    if "structure_error" in report:
        lines.append(f"structure: {report['structure_error']}")
    for partition in report.get("structure", []):  # type: ignore[union-attr]
        name = partition["name"]
        lines.append(f"partition {name}: ends at {partition['end_offset']:#x}")
        for cert in partition["certs"]:
            lines.append(
                f"  cert {cert['kind']}: ends at {cert['end_offset']:#x} ({cert['size']}B)"
            )
    for status in report.get("cert_status", []):  # type: ignore[union-attr]
        lines.append(f"cert status: {status['partition']} = {status['state']}")
    if "search_ranges" in report:
        for name, (start, end) in report["search_ranges"].items():  # type: ignore[union-attr]
            lines.append(f"search range {name}: {start:#x}-{end:#x}")
    for site in report.get("patch_sites", []):  # type: ignore[union-attr]
        offset = site["offset"]
        where = f" at {offset:#x}" if offset is not None else ""
        detail = f" ({site['detail']})" if site["detail"] else ""
        lines.append(f"patch site {site['patch_id']}: {site['state']}{where}{detail}")
    for candidate in report.get("avb_blob_candidates", []):  # type: ignore[union-attr]
        lines.append(
            "avb blob candidate"
            f" offset={candidate['offset']:#x}"
            f" head={candidate['modulus_head_hex']}"
            f" zero={candidate['zero_byte_ratio']}"
            f" sha256={candidate['sha256']}"
        )
    for candidate in report.get("string_candidates", []):  # type: ignore[union-attr]
        lines.append(
            f"string candidate {candidate['needle']!r}"
            f" offset={candidate['offset']:#x}"
            f" context={candidate['context']!r}"
        )
    if not report.get("avb_blob_candidates"):
        lines.append("avb blob candidates: none (num_bits=0x0800 prefix absent)")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only LK patch-site analysis")
    parser.add_argument("image", type=Path, help="LK image extracted from an OTA or device dump")
    parser.add_argument(
        "--catalog",
        type=Path,
        default=ROOT / "material" / "xingc" / "patch-catalog.json",
        help="patch catalog to evaluate against (default: material/xingc/patch-catalog.json)",
    )
    parser.add_argument("--profile", default=None, help="image_profile filter for locators")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    image: Path = args.image
    if not image.is_file():
        print(f"LK image not found: {image}", file=sys.stderr)
        return 1
    catalog: PatchCatalog | None = None
    if args.catalog.is_file():
        catalog = PatchCatalog.from_path(args.catalog)
    elif args.catalog is not None:
        print(f"catalog not found, skipping patch-site report: {args.catalog}")

    report = analyse(image, catalog, args.profile)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(_render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
# provenance: NBMTK-canary-7f3a91c4e8b2d05f
