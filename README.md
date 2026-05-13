# SecureSeal — Document Authentication System

## Quick Start

```bash
# 1. Install dependencies
pip install flask opencv-python-headless pillow cryptography pytesseract numpy

# Also install Tesseract OCR engine:
# Ubuntu/Debian: sudo apt-get install tesseract-ocr
# macOS:         brew install tesseract
# Windows:       https://github.com/UB-Mannheim/tesseract/wiki

# 2. Extract & run
unzip secureseal.zip
cd secureseal
python app.py

# 3. Open http://127.0.0.1:5000
```

## Project Structure

```
secureseal/
├── app.py                  # Flask server (routes: /, /seal, /verify)
├── modules/
│   ├── watermark.py        # Logo embedding + template matching detection
│   ├── crypto.py           # Fernet AES-128 encrypt/decrypt
│   ├── stego.py            # LSB steganography encode/decode
│   ├── ocr.py              # pytesseract text extraction + SHA-256 hashing
│   └── verify.py           # Full 5-step verification pipeline
├── templates/
│   ├── base.html           # Shared layout + design system
│   ├── index.html          # Home / feature overview
│   ├── seal.html           # Admin: seal a document
│   └── verify.html         # User: verify a document
└── static/
    └── uploads/            # Sealed images saved here
```

## Verdict Decision Logic

| Condition                        | Verdict     |
|----------------------------------|-------------|
| No watermark detected            | INVALID     |
| Watermark present, no stego data | TAMPERED    |
| Stego extraction fails           | TAMPERED    |
| Decryption fails                 | COUNTERFEIT |
| Metadata fields missing          | COUNTERFEIT |
| OCR hash mismatch                | SUSPICIOUS  |
| All 5 checks pass                | VALID       |

## Security Notes
- The Fernet key is auto-generated on first run and stored in `modules/.seal_key`
- In production, use a secrets manager (e.g. AWS KMS, HashiCorp Vault)
- LSB steganography hides ~1 bit per pixel in the red channel (imperceptible)
- OCR hashing uses SHA-256 of normalized extracted text
