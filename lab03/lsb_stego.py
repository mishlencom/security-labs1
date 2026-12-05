"""
Лабораторна робота №3. Невидимі дані у власних файлах.
LSB-стеганографія: приховування тексту в молодших бітах пікселів зображення.

Готові бібліотеки стеганографії НЕ використовуються — вся логіка реалізована вручну.
Pillow використовується лише для читання/запису пікселів (дозволено методичкою).

Формат прихованих даних (в молодших бітах R, G, B по черзі, піксель за пікселем):
  MAGIC (4 байти "LSB1") | довжина повідомлення (4 байти, big-endian) | повідомлення (UTF-8)
Маркер MAGIC дозволяє зрозуміти, чи є в зображенні наше повідомлення.

Запуск:
  pip install pillow pillow-heif
  python3 lsb_stego.py hide    вхід.png вихід.png "текст"
  python3 lsb_stego.py extract стегоконтейнер.png
  python3 lsb_stego.py compare оригінал.png стегоконтейнер.png
  python3 lsb_stego.py explain "Ab"            — покроково: текст → біти → зміна пікселів
  python3 lsb_stego.py exif    фото.heic|jpg    — метадані фото (GPS — приховано)
  python3 lsb_stego.py strip   фото.heic|jpg вихід.jpg  — видалити метадані
"""

import math
import os
import sys

from PIL import Image, ExifTags

MAGIC = b"LSB1"
HEADER_BYTES = len(MAGIC) + 4  # маркер + 4 байти довжини


def pixels_of(image):
    """Список пікселів (R, G, B) — сумісно зі старими й новими версіями Pillow."""
    if hasattr(image, "get_flattened_data"):
        return list(image.get_flattened_data())
    return list(image.getdata())


# ---------------------------------------------------------------------------
# Текст <-> біти
# ---------------------------------------------------------------------------
def bytes_to_bits(data):
    """b'A' -> [0,1,0,0,0,0,0,1]: кожен байт розкладається на 8 бітів, старший біт першим."""
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits):
    """Зворотна операція: кожні 8 бітів збираються в один байт."""
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def build_payload(message):
    data = message.encode("utf-8")
    return MAGIC + len(data).to_bytes(4, "big") + data


# ---------------------------------------------------------------------------
# Приховування та витягування
# ---------------------------------------------------------------------------
def capacity_bytes(image):
    """Скільки байтів можна сховати: 3 біти на піксель (по одному в R, G, B)."""
    w, h = image.size
    return w * h * 3 // 8 - HEADER_BYTES


def hide_message(input_path, output_path, message):
    """Записує повідомлення в молодші біти каналів R, G, B. Результат — лише PNG (без стиснення з втратами)."""
    image = Image.open(input_path).convert("RGB")
    payload = build_payload(message)
    if len(payload) - HEADER_BYTES > capacity_bytes(image):
        raise ValueError(f"Повідомлення завелике: максимум {capacity_bytes(image)} байтів")
    bits = bytes_to_bits(payload)

    pixels = pixels_of(image)
    new_pixels = []
    bit_index = 0
    for r, g, b in pixels:
        channels = [r, g, b]
        for c in range(3):
            if bit_index < len(bits):
                # обнуляємо молодший біт (& 0b11111110) і записуємо біт повідомлення (| біт)
                channels[c] = (channels[c] & 0b11111110) | bits[bit_index]
                bit_index += 1
        new_pixels.append(tuple(channels))

    result = Image.new("RGB", image.size)
    result.putdata(new_pixels)
    result.save(output_path, "PNG")
    return len(bits)


def read_bits(pixels, count, start=0):
    """Читає count молодших бітів, починаючи з біта start (R, G, B по черзі)."""
    bits = []
    pos = 0
    for pixel in pixels:
        for value in pixel[:3]:
            if pos >= start:
                bits.append(value & 1)
                if len(bits) == count:
                    return bits
            pos += 1
    return bits


def extract_message(stego_path):
    """Читає заголовок, перевіряє маркер і витягує рівно стільки байтів, скільки записано."""
    pixels = pixels_of(Image.open(stego_path).convert("RGB"))
    header = bits_to_bytes(read_bits(pixels, HEADER_BYTES * 8))
    if header[:4] != MAGIC:
        return None  # прихованого повідомлення в нашому форматі немає
    length = int.from_bytes(header[4:8], "big")
    body = bits_to_bytes(read_bits(pixels, length * 8, start=HEADER_BYTES * 8))
    return body.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Аналіз змін
# ---------------------------------------------------------------------------
def compare_images(original_path, stego_path):
    a = Image.open(original_path).convert("RGB")
    b = Image.open(stego_path).convert("RGB")
    pa, pb = pixels_of(a), pixels_of(b)
    changed_pixels = 0
    changed_channels = [0, 0, 0]
    max_diff = 0
    squared = 0
    for x, y in zip(pa, pb):
        diff = [abs(x[c] - y[c]) for c in range(3)]
        if any(diff):
            changed_pixels += 1
        for c in range(3):
            if diff[c]:
                changed_channels[c] += 1
            max_diff = max(max_diff, diff[c])
            squared += diff[c] ** 2
    mse = squared / (len(pa) * 3)
    psnr = float("inf") if mse == 0 else 10 * math.log10(255 ** 2 / mse)
    return {
        "розмір (пікселів)": f"{a.size[0]}×{a.size[1]} = {len(pa):,}".replace(",", " "),
        "розмір файлу оригіналу": f"{os.path.getsize(original_path) / 1024:.0f} КБ",
        "розмір файлу стегоконтейнера": f"{os.path.getsize(stego_path) / 1024:.0f} КБ",
        "змінених пікселів": f"{changed_pixels} ({changed_pixels / len(pa):.4%})",
        "змінено значень R / G / B": " / ".join(map(str, changed_channels)),
        "макс. зміна значення каналу": f"{max_diff} з 255",
        "MSE": f"{mse:.6f}",
        "PSNR": "∞" if psnr == float("inf") else f"{psnr:.1f} дБ (> 40 дБ — оку непомітно)",
    }


def explain(text):
    """Покрокова демонстрація на короткому тексті."""
    data = text.encode("utf-8")
    print(f"Текст «{text}» → UTF-8 байти: {' '.join(f'{b:3d}' for b in data)}")
    bits = bytes_to_bits(data)
    print("Біти:", " ".join("".join(map(str, bits[i:i + 8])) for i in range(0, len(bits), 8)))
    print("\nПерші 8 бітів записуємо в молодші біти каналів (приклад пікселів):")
    sample = [200, 117, 64, 33, 250, 101, 18, 77]
    for value, bit in zip(sample, bits):
        new = (value & 0b11111110) | bit
        mark = "без змін" if new == value else f"змінено на {new - value:+d}"
        print(f"  {value:3d} = {value:08b} → біт {bit} → {new:08b} = {new:3d}  ({mark})")
    print("\nМолодший біт змінює яскравість максимум на 1 з 255 (0,4 %) — око цього не бачить.")


# ---------------------------------------------------------------------------
# Метадані (EXIF)
# ---------------------------------------------------------------------------
def open_any(path):
    if path.lower().endswith((".heic", ".heif")):
        import pillow_heif
        pillow_heif.register_heif_opener()
    return Image.open(path)


def read_exif(path, hide_gps=True):
    exif = open_any(path).getexif()
    info = {}
    for key, value in exif.items():
        name = ExifTags.TAGS.get(key, key)
        if name not in ("GPSInfo", "ExifOffset", "XResolution", "YResolution", "ResolutionUnit"):
            info[name] = value
    for key, value in exif.get_ifd(0x8769).items():
        name = ExifTags.TAGS.get(key, key)
        if name in ("DateTimeOriginal", "OffsetTimeOriginal", "LensModel", "FNumber", "ExposureTime",
                    "ISOSpeedRatings", "FocalLengthIn35mmFilm"):
            info[name] = value
    gps = exif.get_ifd(0x8825)
    if gps:
        names = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps.items()}
        for key in ("GPSLatitude", "GPSLongitude", "GPSAltitude"):
            if key in names:
                info[key] = "██.█████ (приховано у звіті)" if hide_gps else names[key]
        if "GPSImgDirection" in names:
            info["GPSImgDirection"] = f"{float(names['GPSImgDirection']):.0f}° (куди дивилась камера)"
    return info


def strip_metadata(path, output):
    """Зберігає лише пікселі: нове зображення без EXIF, GPS та інших метаданих."""
    image = open_any(path).convert("RGB")
    clean = Image.new("RGB", image.size)
    clean.putdata(pixels_of(image))
    clean.save(output, "JPEG", quality=92)


# ---------------------------------------------------------------------------
def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return
    cmd = argv[1]
    if cmd == "hide":
        bits = hide_message(argv[2], argv[3], argv[4])
        print(f"Сховано {bits} бітів ({bits // 8} байтів разом із заголовком) у {argv[3]}")
    elif cmd == "extract":
        msg = extract_message(argv[2])
        print("Прихованого повідомлення не знайдено (немає маркера LSB1)" if msg is None
              else f"Витягнуте повідомлення: {msg}")
    elif cmd == "compare":
        for k, v in compare_images(argv[2], argv[3]).items():
            print(f"  {k:<30} {v}")
    elif cmd == "explain":
        explain(argv[2])
    elif cmd == "exif":
        info = read_exif(argv[2])
        if not info:
            print("  Метаданих немає (EXIF порожній)")
        for k, v in info.items():
            print(f"  {k:<22} {v}")
    elif cmd == "strip":
        strip_metadata(argv[2], argv[3])
        left = read_exif(argv[3])
        print(f"Метадані видалено → {argv[3]}; залишилось полів: {len(left)}")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
