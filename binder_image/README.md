# 7. JPEG Binder & Forensic Detector

An educational steganography and digital forensics PoC demonstrating **JPEG + ZIP polyglot files (post-EOF appending)** alongside a forensic detector and safe extractor.

## Features
- **`bundle()`:** compresses a benign PyInstaller test binary (`dist/hello`) with `zipfile` and appends it after a JPEG image's `FF D9` End-of-Image marker into `output.jpg`.
- **`analyze_jpeg_bytes()` & `detect()`:** inspects JPEG headers (`FF D8`), locates the true `FF D9` marker before any `PK\x03\x04` signature, reports trailing byte counts, and lists hidden archive members in memory (`io.BytesIO`).
- **`extract()`:** safely extracts appended ZIP contents with **Zip Slip (Path Traversal) protection** (`target_path.is_relative_to(...)`).

## Tech Stack
- `zipfile`, `io`, `os`, `pathlib` (standard library)
- `pyinstaller` (for building the benign `hello.py` test executable)

## How to Run
```bash
pyinstaller --onefile binder_image/hello.py --distpath binder_image/dist
python binder_image/main.py
```

## Ethical Note
For digital forensics and steganography education only — never used for real exploitation.
