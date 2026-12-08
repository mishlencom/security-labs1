#!/usr/bin/env python3
"""ЛР5. Захищена електронна пошта: власний email-шифратор.

Лише стандартна бібліотека Python 3.9+.

Схема (симетрична):
  ключ     = PBKDF2-HMAC-SHA256(ПІБ + дата народження + email + спільна фраза, сіль, 200 000 ітерацій)
             → 64 байти: 32 на шифрування, 32 на перевірку цілісності (HMAC);
  шифр     = потоковий шифр у режимі лічильника (CTR): keystream_i = SHA-256(ключ ‖ nonce ‖ i),
             шифротекст = відкритий текст XOR keystream;
  цілісність = HMAC-SHA256(ключ_mac, заголовок ‖ шифротекст) (encrypt-then-MAC);
  формат   = Base64("CHK1" ‖ сіль[16] ‖ nonce[12] ‖ шифротекст ‖ тег[32]).
Обмін ключами: протокол Діффі–Геллмана (група 14, RFC 3526) — спільний секрет не передається листом.

Команди:
  python3 email_cipher.py demo                      # повна демонстрація
  python3 email_cipher.py encrypt "текст" [фраза]   # зашифрувати повідомлення
  python3 email_cipher.py decrypt <base64> [фраза]  # розшифрувати
  python3 email_cipher.py encrypt-file <файл> [фраза]   → <файл>.chk
  python3 email_cipher.py decrypt-file <файл.chk> [фраза]
  python3 email_cipher.py eml "тема" "текст" [фраза]  # лист .eml із зашифрованим тілом
  python3 email_cipher.py dh-demo                   # обмін ключем Діффі–Геллмана
"""
import base64
import hashlib
import hmac
import secrets
import sys
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent

# персональні дані відправника (з методички: ключ формується з ПІБ і дати народження)
SENDER = {"name": "Міхєєв Євгеній Андрійович", "birth": "07.04.2005",
          "email": "yevhenii.mikhieiev@hneu.net"}
MAGIC = b"CHK1"
ITER = 200_000
DEFAULT_PHRASE = "lab05-demo"   # лише для відтворюваної демонстрації; у реальності — своя фраза


# ------------------------------------------------------------------ ключі
def personal_material(person: dict, phrase: str) -> bytes:
    """Рядок з персональних даних: перші 8 символів прізвища + дата + email + спільна фраза."""
    surname = person["name"].split()[0][:8]
    return f"{surname}|{person['birth'].replace('.', '')}|{person['email'].lower()}|{phrase}".encode()


def derive_key(material: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """PBKDF2 робить підбір повільним: 200 000 ітерацій SHA-256 на кожну спробу пароля."""
    k = hashlib.pbkdf2_hmac("sha256", material, salt, ITER, dklen=64)
    return k[:32], k[32:]                     # ключ шифрування, ключ HMAC


# ------------------------------------------------------------------ шифр
def keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Генератор гами в режимі лічильника: SHA-256(ключ ‖ nonce ‖ номер блоку)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt_bytes(data: bytes, material: bytes) -> bytes:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)   # нові для кожного листа
    k_enc, k_mac = derive_key(material, salt)
    ct = xor(data, keystream(k_enc, nonce, len(data)))
    header = MAGIC + salt + nonce
    tag = hmac.new(k_mac, header + ct, hashlib.sha256).digest()
    return header + ct + tag


def decrypt_bytes(blob: bytes, material: bytes) -> bytes:
    if blob[:4] != MAGIC or len(blob) < 4 + 16 + 12 + 32:
        raise ValueError("це не повідомлення CHK1")
    salt, nonce, ct, tag = blob[4:20], blob[20:32], blob[32:-32], blob[-32:]
    k_enc, k_mac = derive_key(material, salt)
    expected = hmac.new(k_mac, blob[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):          # порівняння за сталий час
        raise ValueError("HMAC не збігається: невірний ключ або повідомлення змінено")
    return xor(ct, keystream(k_enc, nonce, len(ct)))


def encrypt_text(text: str, material: bytes) -> str:
    return base64.b64encode(encrypt_bytes(text.encode(), material)).decode()


def decrypt_text(b64: str, material: bytes) -> str:
    return decrypt_bytes(base64.b64decode(b64), material).decode()


# ------------------------------------------------------------------ Діффі–Геллман
P = int(  # 2048-бітне просте число, група 14 з RFC 3526
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2


def dh_keypair():
    priv = secrets.randbelow(P - 3) + 2
    return priv, pow(G, priv, P)


def dh_shared(priv: int, other_pub: int) -> str:
    s = pow(other_pub, priv, P)
    return hashlib.sha256(s.to_bytes(256, "big")).hexdigest()


# ------------------------------------------------------------------ email
def make_eml(subject: str, text: str, material: bytes, to: str, path: Path) -> Path:
    """Лист із зашифрованим тілом. Заголовки (From/To/Subject/Date) залишаються відкритими."""
    msg = EmailMessage()
    msg["From"] = f"Yevhenii Mikhieiev <{SENDER['email']}>"
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    msg["Message-ID"] = make_msgid(domain="hneu.net")
    msg["X-Encryption"] = "CHK1 (PBKDF2-SHA256 + SHA256-CTR + HMAC-SHA256)"
    body = encrypt_text(text, material)
    msg.set_content("-----BEGIN CHK1 MESSAGE-----\n"
                    + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
                    + "\n-----END CHK1 MESSAGE-----\n")
    path.write_bytes(bytes(msg))
    return path


# ------------------------------------------------------------------ демонстрація
def demo():
    phrase = DEFAULT_PHRASE
    mat = personal_material(SENDER, phrase)
    print("1) Ключ з персональних даних")
    print("   матеріал:", mat.decode())
    salt = bytes(16)
    k_enc, k_mac = derive_key(mat, salt)
    print(f"   PBKDF2-SHA256 ({ITER} ітерацій, сіль=0…0 для показу):")
    print("   ключ шифрування:", k_enc.hex()[:48] + "…")
    print("   ключ HMAC:      ", k_mac.hex()[:48] + "…")

    msg = "Зустрічаємося завтра о 15:00 біля 5-го корпусу ХНЕУ"
    print("\n2) Шифрування повідомлення")
    print("   відкритий текст:", msg)
    c1 = encrypt_text(msg, mat)
    c2 = encrypt_text(msg, mat)
    print("   шифротекст #1:  ", c1[:72] + "…")
    print("   шифротекст #2:  ", c2[:72] + "…")
    print("   той самий текст → різні шифротексти (нові сіль і nonce):", c1 != c2)

    print("\n3) Розшифрування у отримувача (знає ті самі дані та фразу)")
    print("   результат:", decrypt_text(c1, mat))

    print("\n4) Атаки")
    wrong = personal_material(SENDER, "wrong-phrase")
    for title, fn in [
        ("невірна фраза", lambda: decrypt_text(c1, wrong)),
        ("чужі персональні дані", lambda: decrypt_text(
            c1, personal_material({"name": "Петренко Іван", "birth": "01.01.2004",
                                   "email": "ivan.petrenko@gmail.com"}, phrase))),
        ("змінено 1 байт шифротексту", lambda: decrypt_bytes(
            (lambda b: b[:40] + bytes([b[40] ^ 1]) + b[41:])(base64.b64decode(c1)), mat)),
    ]:
        try:
            fn()
            print(f"   {title}: розшифровано (ПОМИЛКА!)")
        except ValueError as e:
            print(f"   {title}: ВІДХИЛЕНО — {e}")

    print("\n5) Обмін ключем Діффі–Геллмана (фраза не пересилається листом)")
    a_priv, a_pub = dh_keypair()
    b_priv, b_pub = dh_keypair()
    print("   Євгеній → публікує A = g^a mod p:", hex(a_pub)[:34] + "…")
    print("   отримувач → публікує B = g^b mod p:", hex(b_pub)[:34] + "…")
    sa, sb = dh_shared(a_priv, b_pub), dh_shared(b_priv, a_pub)
    print("   спільна фраза у Євгенія:  ", sa[:32] + "…")
    print("   спільна фраза у отримувача:", sb[:32] + "…", "| збігаються:", sa == sb)
    m2 = personal_material(SENDER, sa)
    c3 = encrypt_text("Ключ узгоджено через DH, пароль ніхто не бачив", m2)
    print("   лист:", c3[:60] + "…")
    print("   отримувач розшифрував:", decrypt_text(c3, personal_material(SENDER, sb)))

    print("\n6) Вкладення та лист .eml")
    sample = BASE / "samples" / "вкладення.txt"
    sample.parent.mkdir(exist_ok=True)
    if not sample.exists():
        sample.write_text("Тестове вкладення до ЛР5. Група 6.04.122.010.23.2.\n")
    enc = sample.with_name(sample.name + ".chk")
    enc.write_bytes(encrypt_bytes(sample.read_bytes(), mat))
    print(f"   {sample.name}: {sample.stat().st_size} Б → {enc.name}: {enc.stat().st_size} Б,"
          f" розшифровано однаково: {decrypt_bytes(enc.read_bytes(), mat) == sample.read_bytes()}")
    eml = make_eml("ЛР5: тестовий лист", msg, mat, "recipient@example.com", BASE / "samples" / "encrypted.eml")
    print(f"   {eml.name} — заголовки лишилися відкритими:")
    for line in eml.read_text().splitlines():
        if line.split(":")[0] in ("From", "To", "Subject", "Date", "X-Encryption"):
            print("     ", line)


def main():
    a = sys.argv[1:]
    if not a or a[0] == "demo":
        return demo()
    cmd, args = a[0], a[1:]
    phrase = lambda i: args[i] if len(args) > i else DEFAULT_PHRASE
    if cmd == "encrypt":
        print(encrypt_text(args[0], personal_material(SENDER, phrase(1))))
    elif cmd == "decrypt":
        print(decrypt_text(args[0], personal_material(SENDER, phrase(1))))
    elif cmd == "encrypt-file":
        src = Path(args[0])
        out = src.with_name(src.name + ".chk")
        out.write_bytes(encrypt_bytes(src.read_bytes(), personal_material(SENDER, phrase(1))))
        print("→", out)
    elif cmd == "decrypt-file":
        src = Path(args[0])
        out = src.with_suffix("") if src.suffix == ".chk" else src.with_name(src.name + ".dec")
        out = out.with_name("decrypted_" + out.name)
        out.write_bytes(decrypt_bytes(src.read_bytes(), personal_material(SENDER, phrase(1))))
        print("→", out)
    elif cmd == "eml":
        p = make_eml(args[0], args[1], personal_material(SENDER, phrase(2)), "recipient@example.com",
                     BASE / "samples" / "encrypted.eml")
        print("→", p)
    elif cmd == "dh-demo":
        a_priv, a_pub = dh_keypair()
        b_priv, b_pub = dh_keypair()
        print("спільний секрет збігається:", dh_shared(a_priv, b_pub) == dh_shared(b_priv, a_pub))
    else:
        print(__doc__)


if __name__ == "__main__":
    try:
        main()
    except ValueError as e:
        sys.exit(f"Помилка: {e}")
