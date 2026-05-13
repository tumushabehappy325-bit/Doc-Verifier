"""
stego.py - LSB steganography for hiding/extracting encrypted metadata in images
"""
import numpy as np
from PIL import Image


# Magic header to identify stego'd images
MAGIC = b"SEAL1:"
TERMINATOR = b"::END::"


def _str_to_bits(data: bytes) -> list:
    """Convert bytes to list of bits."""
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: list) -> bytes:
    """Convert list of bits back to bytes."""
    result = []
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        if len(chunk) < 8:
            break
        byte = 0
        for b in chunk:
            byte = (byte << 1) | b
        result.append(byte)
    return bytes(result)


def encode(image: Image.Image, secret: str) -> Image.Image:
    """
    Embed secret string into image using LSB steganography.
    Modifies the least significant bit of the red channel.
    Returns new PIL Image.
    """
    img = image.convert("RGB")
    arr = np.array(img, dtype=np.uint8)

    payload = MAGIC + secret.encode("utf-8") + TERMINATOR
    bits = _str_to_bits(payload)

    h, w, _ = arr.shape
    capacity = h * w  # one bit per pixel (red channel)

    if len(bits) > capacity:
        raise ValueError(f"Secret too large: need {len(bits)} bits, capacity {capacity}")

    flat_r = arr[:, :, 0].flatten()
    for i, bit in enumerate(bits):
        flat_r[i] = (flat_r[i] & 0xFE) | bit

    arr[:, :, 0] = flat_r.reshape(h, w)
    return Image.fromarray(arr, "RGB")


def decode(image: Image.Image) -> str:
    """
    Extract hidden string from LSB steganography.
    Returns the secret string, or raises ValueError if not found.
    """
    img = image.convert("RGB")
    arr = np.array(img, dtype=np.uint8)

    flat_r = arr[:, :, 0].flatten()
    bits = [int(flat_r[i] & 1) for i in range(len(flat_r))]

    raw_bytes = _bits_to_bytes(bits)

    # Find magic header
    magic_len = len(MAGIC)
    if raw_bytes[:magic_len] != MAGIC:
        raise ValueError("No steganographic data found (magic header missing)")

    # Find terminator
    term_idx = raw_bytes.find(TERMINATOR, magic_len)
    if term_idx == -1:
        raise ValueError("Steganographic data appears truncated (no terminator)")

    secret_bytes = raw_bytes[magic_len:term_idx]
    return secret_bytes.decode("utf-8")


def has_stego_data(image: Image.Image) -> bool:
    """Quick check if image has LSB stego data."""
    try:
        decode(image)
        return True
    except Exception:
        return False
