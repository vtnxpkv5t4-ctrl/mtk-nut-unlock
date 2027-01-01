# SPDX-FileCopyrightText: 2026 雾月星辰 & MLXC <github@XingChenRS>
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate a fresh operator-owned Xingc signing keypair.

The open-source build reads Xingc material from plain files (see
docs/MATERIAL.md). This tool creates the private key and the matching 520-byte
AVB RSA-2048 public blob so that ``tools/import_xingc_material.py`` can copy
them into the material root. The keypair only becomes meaningful once the
operator's LK patch catalog replaces the device-side public key blob with the
generated public key (patch id ``xingc-replace-hedgehog-public-key``).

    python tools/generate_xingc_keypair.py            # create if absent
    python tools/generate_xingc_keypair.py --force    # overwrite existing

Files are written to ``xingc_sources/`` (gitignored, operator-local):
    verify_private.pem    RSA-2048 private key (PKCS8 PEM)
    verify_public.avbpub  520-byte AVB public key blob
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from mtk_nut_unlock.lk.avbkey import RSA2048_BITS, private_key_pem_to_avb_blob

SOURCE_DIR = ROOT / "xingc_sources"
PRIVATE_NAME = "verify-private.pem"
PUBLIC_NAME = "verify_public.avbpub"


def generate(*, force: bool) -> int:
    private_path = SOURCE_DIR / PRIVATE_NAME
    public_path = SOURCE_DIR / PUBLIC_NAME
    if private_path.exists() or public_path.exists():
        if not force:
            print(f"keypair already exists: {private_path}")
            print("use --force to overwrite (invalidates previously patched LK images)")
            return 1
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA2048_BITS)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    blob = private_key_pem_to_avb_blob(private_pem)
    SOURCE_DIR.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(private_pem)
    public_path.write_bytes(blob)
    try:
        private_path.chmod(0o600)
    except OSError:
        pass
    # Read both back through the validator so the on-disk pair is proven.
    from mtk_nut_unlock.lk.avbkey import AvbPublicKeyBlob

    AvbPublicKeyBlob.from_bytes(public_path.read_bytes())
    derived = private_key_pem_to_avb_blob(private_path.read_bytes())
    if derived != blob:
        raise RuntimeError("generated keypair failed round-trip validation")
    print(f"generated {private_path}")
    print(f"generated {public_path} ({len(blob)} bytes)")
    print("next: python tools/import_xingc_material.py")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing keypair",
    )
    return generate(force=parser.parse_args().force)


if __name__ == "__main__":
    raise SystemExit(main())
# provenance: NBMTK-canary-7f3a91c4e8b2d05f
