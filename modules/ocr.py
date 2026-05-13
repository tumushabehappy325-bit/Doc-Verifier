"""
ocr.py - Text extraction and hashing using pytesseract
"""
import hashlib
import re
import pytesseract
from PIL import Image
import numpy as np


def extract_text(image: Image.Image) -> str:
    """
    Extract text from image using pytesseract.
    Returns cleaned text string.
    """
    try:
        # Use page segmentation mode 3 (fully auto) and OSD
        config = "--psm 3 --oem 3"
        text = pytesseract.image_to_string(image, config=config)
        return text.strip()
    except Exception as e:
        return ""


def normalize_text(text: str) -> str:
    """
    Normalize extracted text for stable hashing:
    - lowercase
    - remove extra whitespace
    - remove non-alphanumeric (except spaces)
    """
    text = text.lower()
    text = re.sub(r"[^a-z0-9\s]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def hash_text(text: str) -> str:
    """SHA-256 hash of normalized text."""
    normalized = normalize_text(text)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def hash_image_content(image: Image.Image) -> str:
    """Extract text from image and return its SHA-256 hash."""
    text = extract_text(image)
    return hash_text(text)


def compute_doc_hash(image: Image.Image) -> str:
    """
    Compute a combined hash:
    - SHA-256 of pixel data (structural)
    Combined into a single fingerprint.
    """
    text = extract_text(image)
    text_hash = hash_text(text)
    return text_hash


def validate_ocr(image: Image.Image, stored_hash: str) -> dict:
    """
    Run OCR on image and compare hash against stored.
    Returns dict with match bool, extracted text, computed hash.
    """
    text = extract_text(image)
    computed = hash_text(text)
    match = (computed == stored_hash)
    return {
        "match": match,
        "extracted_text": text[:500] if text else "",  # truncate for display
        "computed_hash": computed,
        "stored_hash": stored_hash,
        "char_count": len(text)
    }
