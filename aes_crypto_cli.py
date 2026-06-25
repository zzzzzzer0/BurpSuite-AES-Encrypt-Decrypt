#!/usr/bin/env python3
"""
AES Encrypt/Decrypt CLI Tool
Supports: AES-128/192/256, CBC/ECB/CFB/OFB, ZeroPadding/PKCS7/NoPadding, Base64/Hex
"""

import sys
import base64
import argparse
from Crypto.Cipher import AES


def pad_zero(data, block_size=16):
    pad_len = (block_size - len(data) % block_size) % block_size
    return data + b"\x00" * pad_len


def unpad_zero(data):
    return data.rstrip(b"\x00")


def encrypt(plaintext, key, iv, mode, padding, encoding):
    if len(key) not in (16, 24, 32):
        raise ValueError("Key must be 16, 24, or 32 bytes (got %d)" % len(key))
    if mode != "ECB" and len(iv) != 16:
        raise ValueError("IV must be 16 bytes")

    data = plaintext.encode("utf-8")
    if padding == "ZeroPadding":
        data = pad_zero(data)
        mode_str = getattr(AES, "MODE_" + mode)
        cipher = AES.new(key, mode_str, iv=iv)
        ciphertext = cipher.encrypt(data)
    elif padding == "PKCS7":
        from Crypto.Util.Padding import pad
        data = pad(data, 16)
        mode_str = getattr(AES, "MODE_" + mode)
        cipher = AES.new(key, mode_str, iv=iv)
        ciphertext = cipher.encrypt(data)
    else:  # NoPadding
        mode_str = getattr(AES, "MODE_" + mode)
        cipher = AES.new(key, mode_str, iv=iv)
        ciphertext = cipher.encrypt(data)

    if encoding == "Hex":
        return ciphertext.hex().upper()
    return base64.b64encode(ciphertext).decode()


def decrypt(ciphertext_str, key, iv, mode, padding, encoding):
    if len(key) not in (16, 24, 32):
        raise ValueError("Key must be 16, 24, or 32 bytes (got %d)" % len(key))
    if mode != "ECB" and len(iv) != 16:
        raise ValueError("IV must be 16 bytes")

    if encoding == "Hex":
        ciphertext = bytes.fromhex(ciphertext_str)
    else:
        ciphertext = base64.b64decode(ciphertext_str)

    mode_str = getattr(AES, "MODE_" + mode)
    cipher = AES.new(key, mode_str, iv=iv)
    plaintext = cipher.decrypt(ciphertext)

    if padding == "ZeroPadding":
        return unpad_zero(plaintext).decode("utf-8", errors="replace")
    elif padding == "PKCS7":
        from Crypto.Util.Padding import unpad
        return unpad(plaintext, 16).decode("utf-8", errors="replace")
    else:
        return plaintext.decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description="AES Encrypt/Decrypt CLI")
    parser.add_argument("data", help="Ciphertext (default) or plaintext (with -e)")
    parser.add_argument("-e", "--encrypt", action="store_true", help="Encrypt mode")
    parser.add_argument("-k", "--key", required=True, help="AES key (ASCII string, 16/24/32 bytes)")
    parser.add_argument("-i", "--iv", default="", help="AES IV (16 bytes, not used in ECB)")
    parser.add_argument("-m", "--mode", default="CBC", choices=["CBC", "ECB", "CFB", "OFB"])
    parser.add_argument("-p", "--padding", default="PKCS7", choices=["ZeroPadding", "PKCS7", "NoPadding"])
    parser.add_argument("-f", "--format", default="Base64", choices=["Base64", "Hex"], dest="encoding")
    args = parser.parse_args()

    key = args.key.encode("utf-8")
    iv = args.iv.encode("utf-8") if args.iv else b"\x00" * 16

    if args.encrypt:
        result = encrypt(args.data, key, iv, args.mode, args.padding, args.encoding)
    else:
        result = decrypt(args.data, key, iv, args.mode, args.padding, args.encoding)
    print(result)


if __name__ == "__main__":
    main()
