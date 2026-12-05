"""
Лабораторна робота №4. Особистий цифровий підпис.

Спрощена система цифрових підписів на основі персональних даних.
Логіку підпису (генерацію простих чисел, ключів, підпис і перевірку) реалізовано вручну;
hashlib використовується лише для хешування (SHA-256 / SHA3-256 / BLAKE2b).

Дві схеми:
  1. RSA-підпис (основна): ключі виводяться з хешу (прізвище + дата народження + секретне слово).
       приватний ключ d, публічний ключ (n, e),  n = p·q,  e·d ≡ 1 (mod φ(n))
       підпис  s = H(документ)^d mod n
       перевірка  s^e mod n == H(документ)
  2. Спрощена схема з методички (XOR) — для порівняння та демонстрації її слабкості.

Запуск (лише Python 3.8+, без сторонніх бібліотек):
  python3 digital_signature.py keygen [секретне_слово]
  python3 digital_signature.py sign   документ [sha256|sha3_256|blake2b]
  python3 digital_signature.py verify документ [файл_підпису]
  python3 digital_signature.py hash   документ                 — хеші та «лавинний ефект»
  python3 digital_signature.py demo                            — повна демонстрація
  python3 digital_signature.py xor-demo                        — слабкість спрощеної XOR-схеми
"""

import hashlib
import json
import os
import sys

SURNAME = "Міхєєв"
FIRST_NAME = "Євгеній"
BIRTH_DATE = "07042005"
DEFAULT_SECRET = "секретне_слово_лр4"   # у реальному використанні вводиться і ніде не зберігається
KEY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")
PRIME_BITS = 512          # n = p·q ≈ 1024 біти (для демонстрації; у реальному RSA — від 2048)
E = 65537

HASHES = {
    "sha256": lambda data: hashlib.sha256(data).digest(),
    "sha3_256": lambda data: hashlib.sha3_256(data).digest(),
    "blake2b": lambda data: hashlib.blake2b(data, digest_size=32).digest(),
}


# ---------------------------------------------------------------------------
# Математика: перевірка простоти та генерація простих чисел (власна реалізація)
# ---------------------------------------------------------------------------
SMALL_PRIMES = [p for p in range(3, 1000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n, rounds=40):
    """Тест Міллера–Рабіна. Свідки беруться детерміновано, щоб ключі були відтворюваними."""
    if n < 2:
        return False
    for p in [2] + SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for i in range(rounds):
        a = 2 + int.from_bytes(hashlib.sha256(f"{n}:{i}".encode()).digest(), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def stream(seed, label):
    """Детермінований потік випадкових байтів з seed (SHA-256 у режимі лічильника)."""
    counter = 0
    while True:
        yield hashlib.sha256(seed + label + counter.to_bytes(8, "big")).digest()
        counter += 1


def prime_from_seed(seed, label, bits=PRIME_BITS):
    gen = stream(seed, label)
    while True:
        raw = b"".join(next(gen) for _ in range(bits // 256))
        candidate = int.from_bytes(raw, "big") | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(candidate) and (candidate - 1) % E != 0:
            return candidate


# ---------------------------------------------------------------------------
# Ключі
# ---------------------------------------------------------------------------
def personal_seed(surname, date, secret):
    """«Приватний» зерновий хеш: SHA-256(прізвище + дата народження + секретне слово)."""
    return hashlib.sha256((surname + date + secret).encode("utf-8")).digest()


def generate_keys(surname=SURNAME, date=BIRTH_DATE, secret=DEFAULT_SECRET):
    seed = personal_seed(surname, date, secret)
    p = prime_from_seed(seed, b"p")
    q = prime_from_seed(seed, b"q")
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(E, -1, phi)          # обернений елемент: e·d ≡ 1 (mod φ)
    owner = f"{surname} {FIRST_NAME}" if surname == SURNAME else surname
    private = {"owner": owner, "n": hex(n), "d": hex(d)}
    public = {"owner": owner, "n": hex(n), "e": E}
    return private, public


def save_keys(private, public, directory=KEY_DIR):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "private_key.json"), "w", encoding="utf-8") as f:
        json.dump(private, f, ensure_ascii=False, indent=2)
    with open(os.path.join(directory, "public_key.json"), "w", encoding="utf-8") as f:
        json.dump(public, f, ensure_ascii=False, indent=2)


def load_key(name, directory=KEY_DIR):
    with open(os.path.join(directory, name), encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Підпис та перевірка
# ---------------------------------------------------------------------------
def document_hash(path, algorithm="sha256"):
    with open(path, "rb") as f:
        return HASHES[algorithm](f.read())


def sign_hash(digest, private):
    """«Шифрування» хешу приватним ключем: s = h^d mod n."""
    n, d = int(private["n"], 16), int(private["d"], 16)
    return pow(int.from_bytes(digest, "big"), d, n)


def recover_hash(signature, public):
    """«Розшифрування» підпису публічним ключем: h' = s^e mod n."""
    n, e = int(public["n"], 16), public["e"]
    return pow(signature, e, n)


def sign_document(path, private, algorithm="sha256"):
    digest = document_hash(path, algorithm)
    sig = {
        "document": os.path.basename(path),
        "signer": private["owner"],
        "algorithm": algorithm,
        "hash": digest.hex(),
        "signature": hex(sign_hash(digest, private)),
    }
    sig_path = path + ".sig"
    with open(sig_path, "w", encoding="utf-8") as f:
        json.dump(sig, f, ensure_ascii=False, indent=2)
    return sig_path, sig


def verify_document(path, public, sig_path=None):
    sig_path = sig_path or path + ".sig"
    with open(sig_path, encoding="utf-8") as f:
        sig = json.load(f)
    current = int.from_bytes(document_hash(path, sig["algorithm"]), "big")
    recovered = recover_hash(int(sig["signature"], 16), public)
    return recovered == current, current, recovered, sig


def verdict(ok):
    return "Підпис ДІЙСНИЙ ✔" if ok else "Підпис ПІДРОБЛЕНИЙ або документ змінено ✘"


def short(x, width=64):
    s = format(x, "x") if isinstance(x, int) else x
    return s if len(s) <= width else s[:width] + "…"


# ---------------------------------------------------------------------------
# Спрощена XOR-схема з методички
# ---------------------------------------------------------------------------
def xor_private(surname, date, secret):
    return int.from_bytes(personal_seed(surname, date, secret), "big")


def xor_demo(doc_text="Я, Міхєєв Євгеній, підтверджую оцінку 95 балів."):
    print("Спрощена схема з методички:")
    priv = xor_private(SURNAME, BIRTH_DATE, DEFAULT_SECRET)
    pub = priv * 7 % 1000007
    h = int.from_bytes(hashlib.sha256(doc_text.encode()).digest(), "big")
    sig = h ^ priv
    print(f"  приватний ключ = SHA256(прізвище+дата+секрет) = {short(priv, 32)}")
    print(f"  публічний ключ = priv·7 mod 1000007 = {pub}")
    print(f"  підпис = SHA256(документ) XOR priv = {short(sig, 32)}")
    print(f"  перевірка: (підпис XOR priv) == хеш → {(sig ^ priv) == h}")
    print("\nСлабкості:")
    print("  1) для перевірки потрібен ПРИВАТНИЙ ключ — публічний ключ тут нічого не перевіряє;")
    stolen = sig ^ h
    print(f"  2) зловмисник бачить документ і підпис → priv = підпис XOR хеш = {short(stolen, 32)}")
    print(f"     збігається з приватним ключем: {stolen == priv}")
    fake = "Я, Міхєєв Євгеній, переказую всі гроші зловмиснику."
    fake_sig = int.from_bytes(hashlib.sha256(fake.encode()).digest(), "big") ^ stolen
    ok = (fake_sig ^ priv) == int.from_bytes(hashlib.sha256(fake.encode()).digest(), "big")
    print(f"  3) підробка: «{fake}»")
    print(f"     підпис, створений зловмисником, проходить перевірку: {ok}")
    print("Висновок: XOR — це симетрична операція, а не асиметричний підпис. Тому основна схема — RSA.")


# ---------------------------------------------------------------------------
# Демонстрація
# ---------------------------------------------------------------------------
def hash_demo(path):
    data = open(path, "rb").read()
    for name, fn in HASHES.items():
        print(f"  {name:<9} {fn(data).hex()}")
    changed = bytearray(data)
    changed[-2] ^= 1                       # змінюємо один біт в одному символі
    a = int.from_bytes(HASHES["sha256"](data), "big")
    b = int.from_bytes(HASHES["sha256"](bytes(changed)), "big")
    diff = bin(a ^ b).count("1")
    print(f"\nЗмінено 1 біт документа → у SHA-256 змінилось {diff} з 256 бітів ({diff / 256:.0%}) — «лавинний ефект»")
    print(f"  було  {HASHES['sha256'](data).hex()}")
    print(f"  стало {HASHES['sha256'](bytes(changed)).hex()}")


def demo(doc):
    line = "─" * 78
    print("1) Генерація ключів з персональних даних")
    private, public = generate_keys()
    save_keys(private, public)
    n = int(public["n"], 16)
    print(f"   seed = SHA256(«{SURNAME}» + «{BIRTH_DATE}» + секретне слово)")
    print(f"   n = p·q ({n.bit_length()} бітів) = {short(n)}")
    print(f"   e = {E} (публічний), d = {short(int(private['d'], 16))} (приватний)")
    print("   збережено: keys/private_key.json, keys/public_key.json")
    print(line)
    print(f"2) Підписання документа {os.path.basename(doc)}")
    sig_path, sig = sign_document(doc, private)
    print(f"   SHA-256(документ) = {sig['hash']}")
    print(f"   підпис = hash^d mod n = {short(sig['signature'][2:])}")
    print(f"   збережено: {os.path.basename(sig_path)}")
    print(line)
    print("3) Перевірка підпису публічним ключем")
    ok, cur, rec, _ = verify_document(doc, public)
    print(f"   s^e mod n      = {short(rec)}")
    print(f"   хеш документа  = {short(cur)}")
    print(f"   → {verdict(ok)}")
    print(line)
    print("4) Спроба змінити підписаний документ (одна цифра)")
    text = open(doc, encoding="utf-8").read()
    tampered = doc.replace(".txt", "_змінений.txt")
    with open(tampered, "w", encoding="utf-8") as f:
        f.write(text.replace("95", "59", 1))
    ok, cur, rec, _ = verify_document(tampered, public, sig_path)
    print(f"   s^e mod n      = {short(rec)}")
    print(f"   хеш документа  = {short(cur)}")
    print(f"   → {verdict(ok)}")
    print(line)
    print("5) Спроба підробити підпис без приватного ключа")
    other_priv, _ = generate_keys("Петренко", "15031995", "чужий_секрет")
    forged = dict(sig, signature=hex(sign_hash(bytes.fromhex(sig["hash"]), other_priv)))
    forged_path = doc + ".forged.sig"
    with open(forged_path, "w", encoding="utf-8") as f:
        json.dump(forged, f, ensure_ascii=False, indent=2)
    ok, *_ = verify_document(doc, public, forged_path)
    print(f"   {'а) підпис чужим приватним ключем (Петренко)':<50} → {verdict(ok)}")
    wrong_secret, _ = generate_keys(SURNAME, BIRTH_DATE, "вгадане_слово")
    forged["signature"] = hex(sign_hash(bytes.fromhex(sig["hash"]), wrong_secret))
    with open(forged_path, "w", encoding="utf-8") as f:
        json.dump(forged, f, ensure_ascii=False, indent=2)
    ok, *_ = verify_document(doc, public, forged_path)
    print(f"   {'б) знає прізвище і дату, але не секретне слово':<50} → {verdict(ok)}")
    forged["signature"] = hex(int(sig["signature"], 16) + 1)
    with open(forged_path, "w", encoding="utf-8") as f:
        json.dump(forged, f, ensure_ascii=False, indent=2)
    ok, *_ = verify_document(doc, public, forged_path)
    print(f"   {'в) справжній підпис, змінений на 1':<50} → {verdict(ok)}")
    print("   Щоб підробити підпис, потрібно знайти d, тобто розкласти n на p і q — для 1024 бітів це")
    print("   недосяжно звичайному комп’ютеру.")


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return
    cmd = argv[1]
    here = os.path.dirname(os.path.abspath(__file__))
    if cmd == "keygen":
        private, public = generate_keys(secret=argv[2] if len(argv) > 2 else DEFAULT_SECRET)
        save_keys(private, public)
        print(f"Ключі збережено в {KEY_DIR}; n має {int(public['n'], 16).bit_length()} бітів")
    elif cmd == "sign":
        algorithm = argv[3] if len(argv) > 3 else "sha256"
        path, sig = sign_document(argv[2], load_key("private_key.json"), algorithm)
        print(f"Підпис ({algorithm}) збережено в {path}")
    elif cmd == "verify":
        ok, cur, rec, sig = verify_document(argv[2], load_key("public_key.json"), argv[3] if len(argv) > 3 else None)
        print(f"Підписант: {sig['signer']}, алгоритм: {sig['algorithm']}")
        print(f"  хеш з підпису  {short(rec)}")
        print(f"  хеш документа  {short(cur)}")
        print(verdict(ok))
    elif cmd == "hash":
        hash_demo(argv[2])
    elif cmd == "demo":
        demo(os.path.join(here, "documents", "резюме_Міхєєв.txt"))
    elif cmd == "xor-demo":
        xor_demo()
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
