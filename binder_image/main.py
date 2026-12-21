import io
import os
import zipfile
from pathlib import Path

def bundle(cover_jpg: Path, payload_file: Path, output_jpg: Path) -> None:
    temp_zip = output_jpg.parent / "payload.zip"

    # Empacota o executável (dist/hello) dentro do payload.zip
    with zipfile.ZipFile(temp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(payload_file, arcname=payload_file.name)

    # Concatena os bytes: cover.jpg + payload.zip em um output jpg
    with open(cover_jpg, "rb") as img, open(temp_zip, "rb") as zf, open(output_jpg, "wb") as out:
        out.write(img.read())
        out.write(zf.read())

    # Remove o .zip temporário e mostra a diferença de tamanho
    os.remove(temp_zip)
    print(f"Original image: {os.path.getsize(cover_jpg)} bytes")
    print(f"Bundled image: {os.path.getsize(output_jpg)} bytes")

def analyze_jpeg_bytes(data: bytes, filename: str = "image.jpg") -> dict:
    """Inspect raw JPEG bytes in memory for trailing bytes or an appended ZIP archive."""
    total_size = len(data)
    base_report = {
        "filename": filename,
        "valid_jpeg": False,
        "total_size": total_size,
        "is_suspicious": False,
        "trailing_bytes": 0,
        "jpeg_end": 0,
        "has_zip": False,
        "hidden_files": [],
        "error": None,
    }

    if not data.startswith(b"\xff\xd8"):
        base_report["error"] = f"{filename} does not start with a valid JPEG header (FF D8)."
        return base_report

    zip_sig_index = data.find(b"PK\x03\x04")
    has_zip = zipfile.is_zipfile(io.BytesIO(data))

    # Find the JPEG End-Of-Image marker (FF D9) before any appended ZIP payload.
    search_end = zip_sig_index if zip_sig_index != -1 else total_size
    eoi_index = data.rfind(b"\xff\xd9", 0, search_end)

    if eoi_index == -1:
        base_report["error"] = f"{filename}: JPEG EOI marker (FF D9) not found."
        return base_report

    jpeg_end = eoi_index + 2
    trailing_bytes = total_size - jpeg_end
    hidden_files: list[dict] = []

    if has_zip:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            for info in zf.infolist():
                hidden_files.append({"name": info.filename, "size": info.file_size})

    return {
        "filename": filename,
        "valid_jpeg": True,
        "total_size": total_size,
        "is_suspicious": trailing_bytes > 0 or has_zip,
        "trailing_bytes": trailing_bytes,
        "jpeg_end": jpeg_end,
        "has_zip": has_zip,
        "hidden_files": hidden_files,
        "error": None,
    }


def detect(image_path: Path) -> bool:
    """Inspect a JPEG file on disk and print forensic findings."""
    report = analyze_jpeg_bytes(image_path.read_bytes(), filename=image_path.name)

    if not report["valid_jpeg"]:
        print(f"[!] {report['error']}")
        return False

    print(f"\n[*] Analyzing: {report['filename']} ({report['total_size']} bytes)")
    if not report["is_suspicious"]:
        print("[+] CLEAN: No trailing data found after JPEG EOI (FF D9).")
        return False

    print(
        f"[!] ALERT: Found {report['trailing_bytes']} extra byte(s) after JPEG EOI "
        f"(offset {report['jpeg_end']})."
    )
    if report["has_zip"]:
        print("[!] ALERT: Valid ZIP archive detected inside the image!")
        for item in report["hidden_files"]:
            print(f"    - Hidden file: {item['name']} ({item['size']} bytes uncompressed)")
    return True

def extract(image_path: Path, output_dir: Path) -> list[Path]:
    """Safely extract hidden ZIP files appended to an image (with Zip Slip protection)."""
    if not zipfile.is_zipfile(image_path):
        print(f"[-] No hidden ZIP archive found in {image_path.name}.")
        return []

    output_dir.mkdir(parents=True, exist_ok=True)
    resolved_output = output_dir.resolve()
    extracted_files: list[Path] = []

    with zipfile.ZipFile(image_path, "r") as zf:
        for member in zf.infolist():
            target_path = (output_dir / member.filename).resolve()

            # Zip Slip (Path Traversal) protection: block paths escaping output_dir
            if not target_path.is_relative_to(resolved_output):
                print(f"[!] Skipped unsafe path in archive: {member.filename}")
                continue

            if member.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
            else:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(target_path, "wb") as dst:
                    dst.write(src.read())
                extracted_files.append(target_path)
                print(f"[+] Extracted: {target_path}")

    return extracted_files

if __name__ == "__main__":
    BASE_DIR = Path(__file__).resolve().parent
    cover_jpg = BASE_DIR / "cover.jpeg"
    payload_file = BASE_DIR / "dist" / "hello"
    output_jpg = BASE_DIR / "output.jpg" 
    bundle(cover_jpg=cover_jpg, payload_file=payload_file, output_jpg=output_jpg)
    detect(cover_jpg)
    if detect(output_jpg):
        extract(output_jpg, BASE_DIR / "extracted")