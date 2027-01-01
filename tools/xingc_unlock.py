# SPDX-FileCopyrightText: 2026 雾月星辰 & MLXC <github@XingChenRS>
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone Xingc token signing and unlock CLI.

Works directly against the operator's material (material/xingc/) without any
device-catalog profile gate:

    python tools/xingc_unlock.py token  [--serial S]      read the device token
    python tools/xingc_unlock.py sign   --token T         sign a token offline
    python tools/xingc_unlock.py unlock [--serial S]      full signed exchange
    python tools/xingc_unlock.py lock   [--serial S]      re-lock exchange

``unlock``/``lock`` require the device in bootloader fastboot mode with the
patched LK active. ``sign`` is fully offline.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mtk_nut_unlock.core.errors import VerificationError
from mtk_nut_unlock.lk.xingc_service import XingcUnlockService


def _fastboot_client(serial: str | None):
    from mtk_nut_unlock.core.fastboot import FastbootClient

    bundled = ROOT / "platform-tools" / "fastboot.exe"
    binary = str(bundled) if bundled.is_file() else "fastboot"
    return FastbootClient(binary=binary, serial=serial)


def _serial(args: argparse.Namespace) -> str:
    serial = (args.serial or "").strip()
    if not serial:
        raise VerificationError(
            "必须用 --serial 指定 fastboot 序列号（避免误操作其他设备）"
        )
    return serial


def _read_token(service: XingcUnlockService, serial: str) -> str:
    token = service.read_token(serial)
    print(f"token ({len(token)} chars):")
    print(token)
    return token


def _sign(service: XingcUnlockService, token: str) -> bytes:
    payload = service.build_payload(token, target="")
    print(f"signed payload ({len(payload)} ascii bytes):")
    print(payload.decode("ascii"))
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone Xingc token sign/unlock CLI")
    parser.add_argument("--serial", default="", help="fastboot USB serial number")
    sub = parser.add_subparsers(dest="mode", required=True)

    sub.add_parser("token", help="read the device unlock token")
    sign = sub.add_parser("sign", help="sign a token offline (no device needed)")
    sign.add_argument("--token", required=True, help="token string from `token` mode")
    sub.add_parser("unlock", help="read token, sign it and run the unlock exchange")
    sub.add_parser("lock", help="run the re-lock exchange")

    args = parser.parse_args()
    service = XingcUnlockService()

    if args.mode == "token":
        _read_token(service, _serial(args))
        return 0
    if args.mode == "sign":
        _sign(service, args.token)
        return 0
    if args.mode == "unlock":
        serial = _serial(args)
        # XingcUnlockService.unlock performs the whole exchange itself:
        # read token -> sign -> download payload -> xingc unlock -> verify.
        result = service.unlock(serial, _fastboot_client(serial))
        print("unlock 交换完成, already_unlocked =", result.already_unlocked)
        return 0
    if args.mode == "lock":
        serial = _serial(args)
        service.lock(serial, _fastboot_client(serial))
        print("回锁完成")
        return 0
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except VerificationError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        raise SystemExit(1)
# provenance: NBMTK-canary-7f3a91c4e8b2d05f
