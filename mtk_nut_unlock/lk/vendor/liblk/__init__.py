"""
SPDX-FileCopyrightText: 2025-2026 Roger Ortiz <me@r0rt1z2.com>
SPDX-License-Identifier: GPL-3.0-or-later
"""

__version__ = '3.2.0'

from mtk_nut_unlock.lk.vendor.liblk.constants import AddressingMode, Magic
from mtk_nut_unlock.lk.vendor.liblk.exceptions import (
    InvalidCertificate,
    InvalidLkPartition,
    NeedleNotFoundException,
)
from mtk_nut_unlock.lk.vendor.liblk.image import LkImage
from mtk_nut_unlock.lk.vendor.liblk.structures import Certificate, ImageHeader

__all__ = [
    'LkImage',
    'ImageHeader',
    'Certificate',
    'InvalidLkPartition',
    'InvalidCertificate',
    'NeedleNotFoundException',
    'Magic',
    'AddressingMode',
]
