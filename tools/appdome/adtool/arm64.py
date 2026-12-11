"""Tiny AArch64 instruction decoders (only the forms the static tools need)."""
from __future__ import annotations


def _sext(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def bl_target(word: int, pc: int) -> int | None:
    """Target of `BL imm26`, else None."""
    if word & 0xFC000000 != 0x94000000:
        return None
    return pc + _sext(word & 0x3FFFFFF, 26) * 4


def adrp(word: int, pc: int) -> tuple[int, int] | None:
    """(rd, page address) of `ADRP rd, page`, else None."""
    if word & 0x9F000000 != 0x90000000:
        return None
    imm = _sext((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21)
    return word & 31, (pc & ~0xFFF) + (imm << 12)


def adr(word: int, pc: int) -> tuple[int, int] | None:
    """(rd, address) of `ADR rd, label`, else None."""
    if word & 0x9F000000 != 0x10000000:
        return None
    imm = _sext((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 3), 21)
    return word & 31, pc + imm


def add_imm(word: int) -> tuple[int, int, int] | None:
    """(rd, rn, imm) of 64-bit `ADD rd, rn, #imm` (shift 0 or 12), else None."""
    if word & 0xFF800000 != 0x91000000:
        return None
    imm = (word >> 10) & 0xFFF
    if word & (1 << 22):
        imm <<= 12
    return word & 31, (word >> 5) & 31, imm


def movz(word: int) -> tuple[int, int, bool] | None:
    """(rd, imm16 << shift, is_64bit) of `MOVZ`, else None."""
    if word & 0x7F800000 != 0x52800000:
        return None
    shift = ((word >> 21) & 3) * 16
    return word & 31, ((word >> 5) & 0xFFFF) << shift, bool(word >> 31)
