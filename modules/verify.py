"""
verify.py - Full verification pipeline
"""
import numpy as np
import cv2
from PIL import Image
from cryptography.fernet import InvalidToken

from modules.watermark import detect_watermark, pil_to_cv2
from modules.stego import decode as stego_decode
from modules.crypto import decrypt_from_b64
from modules.ocr import validate_ocr


# Result constants
RESULT_VALID = "VALID"
RESULT_INVALID = "INVALID"
RESULT_TAMPERED = "TAMPERED"
RESULT_COUNTERFEIT = "COUNTERFEIT"
RESULT_SUSPICIOUS = "SUSPICIOUS"

RESULT_COLORS = {
    RESULT_VALID: "#00c896",
    RESULT_INVALID: "#ff4757",
    RESULT_TAMPERED: "#ff6b35",
    RESULT_COUNTERFEIT: "#c0392b",
    RESULT_SUSPICIOUS: "#f39c12",
}

RESULT_ICONS = {
    RESULT_VALID: "✓",
    RESULT_INVALID: "✗",
    RESULT_TAMPERED: "⚠",
    RESULT_COUNTERFEIT: "✗",
    RESULT_SUSPICIOUS: "?",
}


def verify_document(doc_image: Image.Image, logo_image: Image.Image) -> dict:
    """
    Full 5-step verification pipeline.
    
    Returns dict with:
    - result: one of VALID / INVALID / TAMPERED / COUNTERFEIT / SUSPICIOUS
    - steps: list of step dicts {name, status, detail}
    - metadata: decrypted metadata if available
    - ocr_info: OCR details if available
    """
    steps = []
    metadata = None
    ocr_info = None

    # ── Step 1: Watermark Detection ─────────────────────────────────────────
    try:
        doc_cv2 = pil_to_cv2(doc_image)
        logo_cv2 = pil_to_cv2(logo_image)

        # Convert to BGR for matchTemplate
        if doc_cv2.shape[2] == 4:
            doc_bgr = cv2.cvtColor(doc_cv2, cv2.COLOR_BGRA2BGR)
        else:
            doc_bgr = doc_cv2

        if logo_cv2.shape[2] == 4:
            logo_bgr = cv2.cvtColor(logo_cv2, cv2.COLOR_BGRA2BGR)
        else:
            logo_bgr = logo_cv2

        wm_result = detect_watermark(doc_bgr, logo_bgr)
        wm_found = wm_result["found"]
        wm_conf = wm_result["confidence"]

        steps.append({
            "name": "Watermark Detection",
            "status": "PASS" if wm_found else "FAIL",
            "detail": f"Confidence: {wm_conf:.2%} (threshold: {wm_result['threshold']:.0%})",
            "icon": "🔍"
        })
    except Exception as e:
        wm_found = False
        steps.append({
            "name": "Watermark Detection",
            "status": "ERROR",
            "detail": f"Error: {str(e)}",
            "icon": "🔍"
        })

    if not wm_found:
        return _build_result(RESULT_INVALID, steps, metadata, ocr_info,
                             "No watermark detected. Document is INVALID or not sealed.")

    # ── Step 2: Steganography Extraction ────────────────────────────────────
    try:
        secret = stego_decode(doc_image)
        stego_ok = True
        steps.append({
            "name": "Hidden Data Extraction (LSB)",
            "status": "PASS",
            "detail": f"Hidden payload found ({len(secret)} chars)",
            "icon": "🔐"
        })
    except Exception as e:
        stego_ok = False
        steps.append({
            "name": "Hidden Data Extraction (LSB)",
            "status": "FAIL",
            "detail": f"No hidden data found: {str(e)}",
            "icon": "🔐"
        })

    if not stego_ok:
        return _build_result(RESULT_TAMPERED, steps, metadata, ocr_info,
                             "Watermark present but hidden data is missing or corrupted. Document may be TAMPERED.")

    # ── Step 3: Decryption ──────────────────────────────────────────────────
    try:
        metadata = decrypt_from_b64(secret)
        decrypt_ok = True
        steps.append({
            "name": "Metadata Decryption (Fernet)",
            "status": "PASS",
            "detail": f"Decrypted {len(metadata)} metadata fields",
            "icon": "🗝️"
        })
    except (InvalidToken, Exception) as e:
        decrypt_ok = False
        steps.append({
            "name": "Metadata Decryption (Fernet)",
            "status": "FAIL",
            "detail": f"Decryption failed — wrong key or tampered data",
            "icon": "🗝️"
        })

    if not decrypt_ok:
        return _build_result(RESULT_COUNTERFEIT, steps, metadata, ocr_info,
                             "Decryption failed. Payload was forged or encrypted with a different key. COUNTERFEIT.")

    # ── Step 4: Metadata Field Validation ───────────────────────────────────
    required_fields = ["university", "doc_id", "owner", "timestamp", "doc_hash"]
    missing = [f for f in required_fields if f not in metadata]

    if missing:
        steps.append({
            "name": "Metadata Validation",
            "status": "FAIL",
            "detail": f"Missing fields: {', '.join(missing)}",
            "icon": "📋"
        })
        return _build_result(RESULT_COUNTERFEIT, steps, metadata, ocr_info,
                             f"Metadata incomplete — missing: {', '.join(missing)}. COUNTERFEIT.")
    else:
        steps.append({
            "name": "Metadata Validation",
            "status": "PASS",
            "detail": f"All fields present: {', '.join(required_fields)}",
            "icon": "📋"
        })

    # ── Step 5: OCR Validation ───────────────────────────────────────────────
    stored_hash = metadata.get("doc_hash", "")
    try:
        ocr_info = validate_ocr(doc_image, stored_hash)
        ocr_match = ocr_info["match"]
        char_count = ocr_info["char_count"]

        if char_count == 0:
            # No text extracted — treat as inconclusive, not necessarily suspicious
            steps.append({
                "name": "OCR Content Validation",
                "status": "WARN",
                "detail": "No text extracted from image (may be image-only document)",
                "icon": "📝"
            })
            # Still valid if all prior steps pass
            return _build_result(RESULT_VALID, steps, metadata, ocr_info,
                                 "All cryptographic checks passed. OCR inconclusive (no text). Document is VALID.")
        elif ocr_match:
            steps.append({
                "name": "OCR Content Validation",
                "status": "PASS",
                "detail": f"Content hash matches ({char_count} chars extracted)",
                "icon": "📝"
            })
        else:
            steps.append({
                "name": "OCR Content Validation",
                "status": "FAIL",
                "detail": f"Content hash mismatch ({char_count} chars extracted)",
                "icon": "📝"
            })

    except Exception as e:
        ocr_info = {"error": str(e)}
        steps.append({
            "name": "OCR Content Validation",
            "status": "ERROR",
            "detail": f"OCR error: {str(e)}",
            "icon": "📝"
        })
        return _build_result(RESULT_VALID, steps, metadata, ocr_info,
                             "Cryptographic checks passed. OCR unavailable. Document considered VALID.")

    if not ocr_match:
        return _build_result(RESULT_SUSPICIOUS, steps, metadata, ocr_info,
                             "Encryption valid but content hash mismatch. Document content may have been altered. SUSPICIOUS.")

    return _build_result(RESULT_VALID, steps, metadata, ocr_info,
                         "All 5 verification steps passed. Document is VALID and authentic.")


def _build_result(result, steps, metadata, ocr_info, explanation):
    return {
        "result": result,
        "color": RESULT_COLORS.get(result, "#888"),
        "icon": RESULT_ICONS.get(result, "?"),
        "steps": steps,
        "metadata": metadata,
        "ocr_info": ocr_info,
        "explanation": explanation,
        "steps_passed": sum(1 for s in steps if s["status"] == "PASS"),
        "steps_total": len(steps),
    }
