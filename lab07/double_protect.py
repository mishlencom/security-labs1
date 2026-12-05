"""
Лабораторна робота №7. Комплексний захист особистого проекту.
Програма «Подвійний захист»: два методи з попередніх лабораторних робіт.

  Етап 1 (ЛР2) — шифр Віженера над байтами файлу:  C[i] = (P[i] + K[i mod m]) mod 256
  Етап 2 (ЛР3) — LSB-стеганографія: зашифровані байти ховаються в молодших бітах пікселів фото

  Відновлення: витягування з фото → розшифрування → перевірка SHA-256 → оригінальний файл.

Формат даних у фото (молодші біти R, G, B):
  "LSB1" | довжина (4 байти) | SHA-256 оригіналу (32 байти) | зашифрований вміст

Запуск (pip install pillow):
  python3 double_protect.py protect  файл фото.png вихід.png "ключ"
  python3 double_protect.py restore  фото_з_даними.png вихід "ключ"
  python3 double_protect.py demo                          — повна демонстрація
  python3 double_protect.py attack                        — спроби обійти захист
"""

import hashlib
import os
import sys

from PIL import Image

MAGIC = b"LSB1"
HERE = os.path.dirname(os.path.abspath(__file__))
SURNAME, NAME, PATRONYMIC, BIRTH_DATE = "Міхєєв", "Євгеній", "Андрійович", "07.04.2005"


# ---------------------------------------------------------------------------
# Етап 1: шифр Віженера над байтами (узагальнення ЛР2 на будь-які файли)
# ---------------------------------------------------------------------------
def vigenere_bytes(data, key, direction=+1):
    k = key.encode("utf-8")
    return bytes((b + direction * k[i % len(k)]) % 256 for i, b in enumerate(data))


def encrypt(data, key):
    return vigenere_bytes(data, key, +1)


def decrypt(data, key):
    return vigenere_bytes(data, key, -1)


# ---------------------------------------------------------------------------
# Етап 2: LSB-стеганографія (з ЛР3)
# ---------------------------------------------------------------------------
def pixels_of(image):
    if hasattr(image, "get_flattened_data"):
        return list(image.get_flattened_data())
    return list(image.getdata())


def bytes_to_bits(data):
    return [(byte >> i) & 1 for byte in data for i in range(7, -1, -1)]


def bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def hide_bytes(photo_path, output_path, payload):
    image = Image.open(photo_path).convert("RGB")
    data = MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = bytes_to_bits(data)
    capacity = image.size[0] * image.size[1] * 3
    if len(bits) > capacity:
        raise ValueError(f"Файл завеликий для цього фото: максимум {capacity // 8 - 8} байтів")
    flat = [v for px in pixels_of(image) for v in px]
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0b11111110) | bit
    result = Image.new("RGB", image.size)
    result.putdata([tuple(flat[i:i + 3]) for i in range(0, len(flat), 3)])
    result.save(output_path, "PNG")


def extract_bytes(stego_path):
    flat = [v for px in pixels_of(Image.open(stego_path).convert("RGB")) for v in px]
    header = bits_to_bytes([v & 1 for v in flat[:64]])
    if header[:4] != MAGIC:
        return None
    length = int.from_bytes(header[4:8], "big")
    return bits_to_bytes([v & 1 for v in flat[64:64 + length * 8]])


# ---------------------------------------------------------------------------
# Двоетапний захист
# ---------------------------------------------------------------------------
def protect(file_path, photo_path, output_path, key):
    original = open(file_path, "rb").read()
    encrypted = encrypt(original, key)                          # етап 1
    hide_bytes(photo_path, output_path, hashlib.sha256(original).digest() + encrypted)  # етап 2
    return original, encrypted


def restore(stego_path, key):
    """Повертає (статус, дані). Статус: ok / no_data / wrong_key."""
    payload = extract_bytes(stego_path)                         # зворотний етап 2
    if payload is None:
        return "no_data", None
    digest, encrypted = payload[:32], payload[32:]
    original = decrypt(encrypted, key)                          # зворотний етап 1
    if hashlib.sha256(original).digest() != digest:
        return "wrong_key", original
    return "ok", original


def preview(data, n=60):
    """Текст, якщо байти — читабельний UTF-8; інакше — hex (зашифровані дані)."""
    try:
        text = data[:n].decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or sum(not c.isprintable() and c not in "\n" for c in text) > 2:
        return "hex " + data[:n // 3].hex(" ") + " …"
    return text.replace("\n", "⏎")


def photo_diff(a_path, b_path):
    a, b = pixels_of(Image.open(a_path).convert("RGB")), pixels_of(Image.open(b_path).convert("RGB"))
    changed = sum(1 for x, y in zip(a, b) if x != y)
    max_diff = max(abs(x[c] - y[c]) for x, y in zip(a, b) for c in range(3))
    return changed, len(a), max_diff


# ---------------------------------------------------------------------------
# Демонстрація
# ---------------------------------------------------------------------------
LINE = "─" * 78
DOC = os.path.join(HERE, "samples", "резюме_Міхєєв.txt")
PHOTO = os.path.join(HERE, "samples", "photo.png")
STEGO = os.path.join(HERE, "samples", "photo_protected.png")
KEY = "Міхєєв#лр7#нічний-Харків"          # ключ = прізвище + секретна фраза


def rel(path):
    return os.path.relpath(path, HERE)


def demo():
    print(f"Особистий файл: {rel(DOC)} ({os.path.getsize(DOC)} байтів)")
    print(f"Фото-контейнер: {rel(PHOTO)}")
    print(f"Ключ Віженера:  прізвище + секретна фраза (довжина {len(KEY.encode())} Б)")
    print(LINE)
    original, encrypted = protect(DOC, PHOTO, STEGO, KEY)
    print("Етап 1. Шифрування Віженером")
    print(f"  було:  {preview(original, 48)}")
    print(f"  стало: {preview(encrypted, 48)}")
    print("Етап 2. Приховування в фото")
    changed, total, max_diff = photo_diff(PHOTO, STEGO)
    print(f"  → {rel(STEGO)}: змінено {changed} з {total} пікселів ({changed / total:.3%}), макс. зміна {max_diff}")
    print(LINE)
    print("Відновлення: витягування → розшифрування → перевірка SHA-256")
    status, data = restore(STEGO, KEY)
    out = os.path.join(HERE, "samples", "резюме_відновлене.txt")
    open(out, "wb").write(data)
    same = hashlib.sha256(data).hexdigest() == hashlib.sha256(original).hexdigest()
    print(f"  статус: {status}; файл {rel(out)} збігається з оригіналом: {same}")
    print(f"  SHA-256 оригіналу:    {hashlib.sha256(original).hexdigest()}")
    print(f"  SHA-256 відновленого: {hashlib.sha256(data).hexdigest()}")
    print(LINE)
    print("Чому потрібні обидва етапи:")
    payload = extract_bytes(STEGO)
    print(f"  1) знає лише про стеганографію (без ключа) → витягнув: {preview(payload[32:], 40)}")
    status, data = restore(STEGO, "Mikhieiev2005")
    print(f"  2) має фото, але ключ неправильний → {status}: {preview(data, 40)}")
    status, _ = restore(PHOTO, KEY)
    print(f"  3) знає ключ, але не те фото (оригінал) → {status}: даних немає")
    try:
        enc_only = decrypt(open(STEGO, "rb").read()[:40], KEY)
        print(f"  4) знає ключ, але не знає про LSB, розшифровує файл → {preview(enc_only, 40)}")
    except Exception as exc:
        print("  4)", exc)
    print("  5) знає і метод, і ключ → файл відновлено (див. вище)")


def attack():
    payload = extract_bytes(STEGO)
    if payload is None:
        protect(DOC, PHOTO, STEGO, KEY)
        payload = extract_bytes(STEGO)
    digest, encrypted = payload[:32], payload[32:]
    print("Атака 1. Пошук прихованих даних (як у ЛР3): маркер LSB1 знайдено →", len(encrypted), "зашифрованих байтів")
    print(LINE)
    print("Атака 2. Перебір ключів з персональних даних (прізвище, ім'я, дата у різних формах)")
    parts = [SURNAME, SURNAME.upper(), NAME, PATRONYMIC, BIRTH_DATE, BIRTH_DATE.replace(".", ""), "МІХЄЄВ", "Mikhieiev"]
    candidates = set(parts)
    for a in parts:
        for b in parts:
            for sep in ("", " ", "_", "#", "-"):
                candidates.add(a + sep + b)
    found = [k for k in candidates if hashlib.sha256(decrypt(encrypted, k)).digest() == digest]
    print(f"  перевірено {len(candidates)} ключів — знайдено: {found or 'нічого'}")
    weak_stego = os.path.join(HERE, "samples", "photo_weak_key.png")
    protect(DOC, PHOTO, weak_stego, "МІХЄЄВ")
    weak = extract_bytes(weak_stego)
    found = [k for k in candidates if hashlib.sha256(decrypt(weak[32:], k)).digest() == weak[:32]]
    print(f"  та сама атака на фото, захищене ключем «МІХЄЄВ» (як у ЛР2) — знайдено: {found}")
    os.remove(weak_stego)
    print(LINE)
    print("Атака 3. Відомий відкритий текст: зловмисник припускає, що файл починається з «РЕЗЮМЕ\\n\\nМіхєєв»")
    guess = "РЕЗЮМЕ\n\nМіхєєв".encode("utf-8")
    key_part = bytes((c - p) % 256 for c, p in zip(encrypted, guess))
    print(f"  відновлено перші {len(key_part)} байтів ключа: {key_part.decode('utf-8', errors='ignore')!r}")
    print(f"  довжина ключа {len(KEY.encode())} Б — решта ключа невідома, але частина вже розкрита")
    print("  висновок: Віженер — найслабша ланка; у реальній системі етап 1 — AES-256")


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return
    cmd = argv[1]
    if cmd == "protect":
        protect(argv[2], argv[3], argv[4], argv[5])
        print(f"Файл зашифровано та приховано в {argv[4]}")
    elif cmd == "restore":
        status, data = restore(argv[2], argv[4])
        if status == "ok":
            open(argv[3], "wb").write(data)
            print(f"Відновлено: {argv[3]} (SHA-256 збігається)")
        elif status == "wrong_key":
            print("Невірний ключ: SHA-256 не збігається, файл не записано")
        else:
            print("У зображенні немає захищених даних")
    elif cmd == "demo":
        demo()
    elif cmd == "attack":
        attack()
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
