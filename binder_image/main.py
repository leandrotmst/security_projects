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

def detect(image_path: Path) -> bool:
    """Inspect a JPEG file for trailing bytes or an appended ZIP archive."""
    data = image_path.read_bytes()
    total_size = len(data)

    if not data.startswith(b"\xff\xd8"):
        print(f"[!] {image_path.name} does not start with a valid JPEG header (FF D8).")
        return False

    has_zip = zipfile.is_zipfile(image_path)
    zip_sig_index = data.find(b"PK\x03\x04")

    # Find the JPEG End-Of-Image marker (FF D9).
    # If a ZIP starts at zip_sig_index, search before it so random FF D9 bytes
    # inside the compressed payload don't fool the detector.
    search_end = zip_sig_index if zip_sig_index != -1 else total_size
    eoi_index = data.rfind(b"\xff\xd9", 0, search_end)

    if eoi_index == -1:
        print(f"[!] {image_path.name}: JPEG EOI marker (FF D9) not found.")
        return False

    jpeg_end = eoi_index + 2
    trailing_bytes = total_size - jpeg_end

    print(f"\n[*] Analyzing: {image_path.name} ({total_size} bytes)")
    if trailing_bytes == 0 and not has_zip:
        print("[+] CLEAN: No trailing data found after JPEG EOI (FF D9).")
        return False

    print(f"[!] ALERT: Found {trailing_bytes} extra byte(s) after JPEG EOI (offset {jpeg_end}).")
    if has_zip:
        print("[!] ALERT: Valid ZIP archive detected inside the image!")
        with zipfile.ZipFile(image_path, "r") as zf:
            for info in zf.infolist():
                print(f"    - Hidden file: {info.filename} ({info.file_size} bytes uncompressed)")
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