"""
app.py - SecureSeal Flask application
"""
import os
import sys
import io
import json
import hashlib
import datetime
import traceback

sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, render_template, request, jsonify, send_from_directory
from PIL import Image
import numpy as np
import cv2

from modules.watermark import embed_watermark, pil_to_cv2, cv2_to_pil
from modules.crypto import encrypt_to_b64
from modules.stego import encode as stego_encode
from modules.ocr import compute_doc_hash, extract_text
from modules.verify import verify_document

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32MB
app.config["UPLOAD_FOLDER"] = os.path.join(os.path.dirname(__file__), "static", "uploads")

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in {"png", "jpg", "jpeg", "bmp", "tiff"}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/seal", methods=["GET", "POST"])
def seal():
    if request.method == "GET":
        return render_template("seal.html")

    # POST: process sealing
    try:
        # Validate uploads
        if "document" not in request.files or "logo" not in request.files:
            return jsonify({"success": False, "error": "Both document and logo files are required."}), 400

        doc_file = request.files["document"]
        logo_file = request.files["logo"]

        if not doc_file.filename or not logo_file.filename:
            return jsonify({"success": False, "error": "No file selected."}), 400

        # Get metadata fields
        owner = request.form.get("owner", "").strip()
        doc_id = request.form.get("doc_id", "").strip()
        university = request.form.get("university", "").strip()

        if not all([owner, doc_id, university]):
            return jsonify({"success": False, "error": "All metadata fields (owner, doc_id, university) are required."}), 400

        # Read images
        doc_img = Image.open(io.BytesIO(doc_file.read())).convert("RGBA")
        logo_img = Image.open(io.BytesIO(logo_file.read())).convert("RGBA")

        # Step 1: Extract OCR text hash BEFORE watermarking (cleaner text)
        doc_hash = compute_doc_hash(doc_img.convert("RGB"))

        # Step 2: Build metadata
        timestamp = datetime.datetime.utcnow().isoformat() + "Z"
        metadata = {
            "university": university,
            "doc_id": doc_id,
            "owner": owner,
            "timestamp": timestamp,
            "doc_hash": doc_hash
        }

        # Step 3: Encrypt metadata
        encrypted_b64 = encrypt_to_b64(metadata)

        # Step 4: Embed watermark/logo
        doc_cv2 = pil_to_cv2(doc_img)
        logo_cv2 = pil_to_cv2(logo_img)
        watermarked_cv2 = embed_watermark(doc_cv2, logo_cv2, alpha=0.35)
        watermarked_pil = cv2_to_pil(watermarked_cv2).convert("RGB")

        # Step 5: Embed encrypted metadata via LSB steganography
        sealed_pil = stego_encode(watermarked_pil, encrypted_b64)

        # Step 6: Save sealed image
        out_filename = f"sealed_{doc_id}_{int(datetime.datetime.utcnow().timestamp())}.png"
        out_path = os.path.join(app.config["UPLOAD_FOLDER"], out_filename)
        sealed_pil.save(out_path, format="PNG", optimize=False)

        return jsonify({
            "success": True,
            "filename": out_filename,
            "metadata": metadata,
            "encrypted_length": len(encrypted_b64),
            "message": "Document sealed successfully with watermark + steganography + encryption."
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if request.method == "GET":
        return render_template("verify.html")

    # POST: process verification
    try:
        if "document" not in request.files or "logo" not in request.files:
            return jsonify({"success": False, "error": "Both document and logo files are required."}), 400

        doc_file = request.files["document"]
        logo_file = request.files["logo"]

        doc_img = Image.open(io.BytesIO(doc_file.read())).convert("RGB")
        logo_img = Image.open(io.BytesIO(logo_file.read())).convert("RGBA")

        result = verify_document(doc_img, logo_img)
        result["success"] = True

        return jsonify(result)

    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/api/status")
def status():
    return jsonify({"status": "ok", "app": "SecureSeal", "version": "1.0.0"})


if __name__ == "__main__":
    print("🔐 SecureSeal starting on http://127.0.0.1:5000")
    app.run(debug=True, host="0.0.0.0", port=5000)
