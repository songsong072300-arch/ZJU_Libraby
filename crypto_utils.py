"""Pure-Python cryptographic helpers matching ZJU library frontend & CAS login.

Implements:
1. AES-128-CBC with PKCS#7 padding matching CryptoJS in booking.lib.zju.edu.cn.
2. Ohdave-style textbook RSA encryption matching zjuam.zju.edu.cn/cas/js/login/security.js.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
from typing import Any, Optional

AES_IV = b"ZZWBKJ_ZHIHUAWEI"

# Standard AES S-Box and Inverse S-Box
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else ((a << 1) & 0xFF)


def _gmul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _expand_key_128(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    w = [list(key[4 * i : 4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            temp[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return w


def _add_round_key(state: list[list[int]], rk: list[list[int]]) -> None:
    for c in range(4):
        for r in range(4):
            state[r][c] ^= rk[c][r]


def _sub_bytes(state: list[list[int]], inv: bool = False) -> None:
    box = _INV_SBOX if inv else _SBOX
    for r in range(4):
        for c in range(4):
            state[r][c] = box[state[r][c]]


def _shift_rows(state: list[list[int]], inv: bool = False) -> None:
    for r in range(1, 4):
        row = state[r]
        shift = (4 - r) if inv else r
        state[r] = row[shift:] + row[:shift]


def _mix_columns(state: list[list[int]], inv: bool = False) -> None:
    for c in range(4):
        a0, a1, a2, a3 = state[0][c], state[1][c], state[2][c], state[3][c]
        if not inv:
            state[0][c] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
            state[1][c] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
            state[2][c] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
            state[3][c] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        else:
            state[0][c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
            state[1][c] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
            state[2][c] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
            state[3][c] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)


def _aes_encrypt_block(block: bytes, w: list[list[int]]) -> bytes:
    state = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(state, w[0:4])
    for rnd in range(1, 10):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, w[4 * rnd : 4 * (rnd + 1)])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, w[40:44])
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _aes_decrypt_block(block: bytes, w: list[list[int]]) -> bytes:
    state = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(state, w[40:44])
    for rnd in range(9, 0, -1):
        _shift_rows(state, inv=True)
        _sub_bytes(state, inv=True)
        _add_round_key(state, w[4 * rnd : 4 * (rnd + 1)])
        _mix_columns(state, inv=True)
    _shift_rows(state, inv=True)
    _sub_bytes(state, inv=True)
    _add_round_key(state, w[0:4])
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]


def daily_aes_key(now: Optional[_dt.datetime] = None) -> bytes:
    """Return 16-byte daily AES key: YYYYMMDD + reversed(YYYYMMDD)."""
    dt = now or _dt.datetime.now()
    day_str = dt.strftime("%Y%m%d")
    return f"{day_str}{day_str[::-1]}".encode("utf-8")


def aes_encrypt_json(payload: Any, now: Optional[_dt.datetime] = None) -> str:
    """Encrypt JSON-serializable payload into Base64 string for `aesjson`."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    padded = _pkcs7_pad(raw, 16)
    w = _expand_key_128(daily_aes_key(now))
    prev = AES_IV
    out = bytearray()
    for i in range(0, len(padded), 16):
        xored = bytes(a ^ b for a, b in zip(padded[i : i + 16], prev))
        enc = _aes_encrypt_block(xored, w)
        out.extend(enc)
        prev = enc
    return base64.b64encode(bytes(out)).decode("ascii")


def aes_decrypt_text(ciphertext_b64: str, now: Optional[_dt.datetime] = None) -> str:
    """Decrypt Base64 AES-128-CBC ciphertext returned by `/api/index/config`."""
    raw = base64.b64decode(ciphertext_b64)
    if len(raw) % 16 != 0:
        raise ValueError("Ciphertext length is not a multiple of 16")
    w = _expand_key_128(daily_aes_key(now))
    prev = AES_IV
    out = bytearray()
    for i in range(0, len(raw), 16):
        block = raw[i : i + 16]
        dec = _aes_decrypt_block(block, w)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = block
    return _pkcs7_unpad(bytes(out), 16).decode("utf-8")


def cas_rsa_encrypt(password: str, modulus_hex: str, exponent_hex: str) -> str:
    """Encrypt ZJU CAS password matching `RSAUtils.encryptedString(key, reversedPwd)`."""
    reversed_pwd = password[::-1]
    n = int(modulus_hex, 16)
    e = int(exponent_hex, 16)

    # RSAUtils.biHighIndex(modulus): number of 16-bit digits minus 1
    num_digits = (n.bit_length() + 15) // 16
    high_index = max(0, num_digits - 1)
    chunk_size = 2 * high_index
    if chunk_size <= 0:
        raise ValueError("Invalid RSA modulus")

    codes = [ord(ch) for ch in reversed_pwd]
    while len(codes) % chunk_size != 0:
        codes.append(0)

    # Match RSAUtils.biToHex output width: 4 hex chars per non-zero high digit
    chunks_hex: list[str] = []
    for i in range(0, len(codes), chunk_size):
        chunk = codes[i : i + chunk_size]
        # Each pair of bytes forms a 16-bit little-endian digit, least-significant digit first
        block_int = 0
        for digit_idx, j in enumerate(range(0, chunk_size, 2)):
            digit_val = chunk[j] + (chunk[j + 1] << 8)
            block_int += digit_val << (16 * digit_idx)
        crypt_int = pow(block_int, e, n)
        # Format each 16-bit digit from high index down to 0 as 4 lowercase hex chars
        c_digits = max(1, (crypt_int.bit_length() + 15) // 16)
        hex_parts = []
        for d_idx in range(c_digits - 1, -1, -1):
            d_val = (crypt_int >> (16 * d_idx)) & 0xFFFF
            hex_parts.append(f"{d_val:04x}")
        chunks_hex.append("".join(hex_parts))

    return " ".join(chunks_hex)
