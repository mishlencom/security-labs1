"""
Лабораторна робота №2. Захист особистих повідомлень.
Порівняльний аналіз класичних шифрів: Цезаря та Віженера.

Програма не потребує сторонніх бібліотек (лише Python 3.8+).
Підтримує український та англійський алфавіти; регістр і розділові знаки зберігаються.

Ключі генеруються з персональних даних:
  * Цезар  — зсув = сума цифр дати народження (07.04.2005 → 0+7+0+4+2+0+0+5 = 18);
  * Віженер — ключове слово = прізвище (перші 8 літер).

Запуск:
  python3 cipher_compare.py          — інтерактивне меню
  python3 cipher_compare.py --demo   — повна демонстрація на власних даних
"""

import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Алфавіти
# ---------------------------------------------------------------------------
UA = "АБВГҐДЕЄЖЗИІЇЙКЛМНОПРСТУФХЦЧШЩЬЮЯ"   # 33 літери
EN = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"           # 26 літер

# Приблизні частоти літер української мови, % (для криптоаналізу)
UA_FREQ = {
    "О": 9.4, "А": 7.2, "Н": 6.5, "И": 6.1, "І": 5.6, "Т": 5.5, "В": 5.3, "Е": 4.9,
    "Р": 4.7, "С": 4.3, "К": 3.6, "Л": 3.6, "У": 3.5, "Д": 3.3, "М": 3.1, "П": 2.8,
    "Я": 2.1, "З": 2.0, "Ь": 1.9, "Г": 1.7, "Й": 1.4, "Б": 1.6, "Ч": 1.2, "Х": 1.1,
    "Ж": 0.9, "Ц": 0.8, "Ш": 0.8, "Ю": 0.8, "Є": 0.6, "Ї": 0.6, "Щ": 0.5, "Ф": 0.3,
    "Ґ": 0.1,
}

# Персональні дані студента
FULL_NAME = "Міхєєв Євгеній Андрійович"
SURNAME = "Міхєєв"
BIRTH_DATE = "07.04.2005"


def alphabet_of(ch):
    """Повертає алфавіт, до якого належить символ, або None (цифри, пробіли, знаки)."""
    up = ch.upper()
    if up in UA:
        return UA
    if up in EN:
        return EN
    return None


def shift_char(ch, shift):
    """Зсуває одну літеру на shift позицій у її алфавіті, зберігаючи регістр."""
    alpha = alphabet_of(ch)
    if alpha is None:
        return ch
    idx = (alpha.index(ch.upper()) + shift) % len(alpha)
    res = alpha[idx]
    return res if ch.isupper() else res.lower()


# ---------------------------------------------------------------------------
# Генерація ключів з персональних даних
# ---------------------------------------------------------------------------
def caesar_key_from_date(date_str):
    """Зсув Цезаря = сума всіх цифр дати народження."""
    return sum(int(c) for c in date_str if c.isdigit())


def vigenere_key_from_surname(surname):
    """Ключ Віженера = перші 8 літер прізвища у верхньому регістрі."""
    letters = [c.upper() for c in surname if alphabet_of(c)]
    return "".join(letters[:8])


# ---------------------------------------------------------------------------
# Шифр Цезаря
# ---------------------------------------------------------------------------
def caesar_encrypt(text, shift):
    return "".join(shift_char(c, shift) for c in text)


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


# ---------------------------------------------------------------------------
# Шифр Віженера
# ---------------------------------------------------------------------------
def _vigenere(text, key, direction):
    """direction = +1 для шифрування, -1 для розшифрування.
    Позиція в ключі зсувається лише на літерах, пробіли та знаки пропускаються."""
    out, k = [], 0
    for ch in text:
        alpha = alphabet_of(ch)
        if alpha is None:
            out.append(ch)
            continue
        key_ch = key[k % len(key)]
        # літера ключа може бути з іншого алфавіту — беремо її номер у власному алфавіті
        key_alpha = alphabet_of(key_ch)
        shift = key_alpha.index(key_ch.upper())
        out.append(shift_char(ch, direction * shift))
        k += 1
    return "".join(out)


def vigenere_encrypt(text, key):
    return _vigenere(text, key, +1)


def vigenere_decrypt(text, key):
    return _vigenere(text, key, -1)


# ---------------------------------------------------------------------------
# Аналіз
# ---------------------------------------------------------------------------
def letters_only(text):
    return [c.upper() for c in text if alphabet_of(c)]


def index_of_coincidence(text):
    """Індекс збігу: ймовірність, що дві випадкові літери тексту однакові.
    Для природної мови ~0.055, для «випадкового» тексту ~1/33 ≈ 0.030."""
    letters = letters_only(text)
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def same_position_ratio(plain, cipher):
    """Частка літер, що не змінилися на своїх позиціях."""
    p, c = letters_only(plain), letters_only(cipher)
    if not p:
        return 0.0
    return sum(1 for a, b in zip(p, c) if a == b) / len(p)


def chi_squared_ua(text):
    """Наскільки розподіл літер тексту відрізняється від української мови (менше — схожіше)."""
    letters = [c for c in letters_only(text) if c in UA]
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = Counter(letters)
    total = 0.0
    for letter, freq in UA_FREQ.items():
        expected = n * freq / 100
        total += (counts.get(letter, 0) - expected) ** 2 / expected
    return total


def brute_force_caesar(cipher_text):
    """Перебір усіх зсувів. Повертає список (зсув, текст, chi²), найкращий — перший."""
    results = []
    for shift in range(1, len(UA)):
        candidate = caesar_decrypt(cipher_text, shift)
        results.append((shift, candidate, chi_squared_ua(candidate)))
    return sorted(results, key=lambda r: r[2])


def top_letters(text, n=5):
    counts = Counter(letters_only(text))
    return ", ".join(f"{l}:{c}" for l, c in counts.most_common(n))


# ---------------------------------------------------------------------------
# Вивід
# ---------------------------------------------------------------------------
def line(char="─", width=78):
    print(char * width)


def print_table(rows, headers):
    widths = [max(len(str(r[i])) for r in rows + [headers]) for i in range(len(headers))]
    fmt = " │ ".join("{:<" + str(w) + "}" for w in widths)
    print(fmt.format(*headers))
    print("─┼─".join("─" * w for w in widths))
    for r in rows:
        print(fmt.format(*r))


def compare(text, shift, key):
    """Шифрує текст обома методами та виводить порівняльну таблицю."""
    c1 = caesar_encrypt(text, shift)
    c2 = vigenere_encrypt(text, key)
    assert caesar_decrypt(c1, shift) == text and vigenere_decrypt(c2, key) == text

    print(f"Відкритий текст : {text}")
    print(f"Цезар  (зсув {shift}): {c1}")
    print(f"Віженер ({key}): {c2}")
    print(f"Розшифрування   : Цезар OK, Віженер OK")
    print()
    rows = [
        ("Довжина результату", len(text), len(c1), len(c2)),
        ("Індекс збігу (IoC)", f"{index_of_coincidence(text):.4f}",
         f"{index_of_coincidence(c1):.4f}", f"{index_of_coincidence(c2):.4f}"),
        ("Літер не змінилося", "100%", f"{same_position_ratio(text, c1):.0%}",
         f"{same_position_ratio(text, c2):.0%}"),
        ("Топ-літери", top_letters(text, 3), top_letters(c1, 3), top_letters(c2, 3)),
        ("Кількість ключів", "—", f"{len(UA) - 1}", f"33^{len(key)} ≈ {33 ** len(key):.1e}"),
        ("Злам перебором", "—", "миттєво (32 варіанти)", "практично неможливо"),
    ]
    print_table(rows, ("Критерій", "Оригінал", "Цезар", "Віженер"))
    return c1, c2


def show_brute_force(cipher_text, top=5):
    results = brute_force_caesar(cipher_text)
    print("Перебір усіх зсувів Цезаря, відсортовано за схожістю на українську (chi²):")
    for shift, candidate, chi in results[:top]:
        print(f"  зсув {shift:>2} │ chi²={chi:8.1f} │ {candidate}")
    print(f"  ... ще {len(results) - top} варіантів")
    best = results[0]
    print(f"Найімовірніший ключ: {best[0]} → «{best[1]}»")
    return best


def demo():
    shift = caesar_key_from_date(BIRTH_DATE)
    key = vigenere_key_from_surname(SURNAME)
    line("═")
    print(" ПОРІВНЯЛЬНИЙ АНАЛІЗ ШИФРІВ ЦЕЗАРЯ ТА ВІЖЕНЕРА")
    line("═")
    print(f"Студент: {FULL_NAME}, дата народження {BIRTH_DATE}")
    print(f"Ключ Цезаря  = сума цифр дати = {' + '.join(c for c in BIRTH_DATE if c.isdigit())} = {shift}")
    print(f"Ключ Віженера = прізвище = {key}")
    line()
    text = "Мене звати Євгеній, я навчаюся в ХНЕУ ім. С. Кузнеця"
    c1, c2 = compare(text, shift, key)
    line()
    show_brute_force(c1)
    line()
    print("Спроба тим самим перебором «зламати» Віженера:")
    best = brute_force_caesar(c2)[0]
    print(f"  найкращий зсув {best[0]} → «{best[1]}» — нечитабельно, атака не спрацювала")
    line("═")


def menu():
    shift = caesar_key_from_date(BIRTH_DATE)
    key = vigenere_key_from_surname(SURNAME)
    while True:
        print()
        line("═")
        print(f" Шифри Цезаря та Віженера │ ключі: зсув={shift}, слово={key}")
        line("═")
        print(" 1. Зашифрувати текст        4. Злам Цезаря перебором")
        print(" 2. Розшифрувати текст       5. Змінити ключі")
        print(" 3. Порівняти обидва шифри   6. Демонстрація на власних даних")
        print(" 0. Вихід")
        choice = input("Ваш вибір: ").strip()
        if choice == "0":
            break
        if choice in ("1", "2", "3", "4"):
            text = input("Текст: ")
        if choice == "1":
            print("Цезар  :", caesar_encrypt(text, shift))
            print("Віженер:", vigenere_encrypt(text, key))
        elif choice == "2":
            print("Як шифр Цезаря  :", caesar_decrypt(text, shift))
            print("Як шифр Віженера:", vigenere_decrypt(text, key))
        elif choice == "3":
            compare(text, shift, key)
        elif choice == "4":
            show_brute_force(text)
        elif choice == "5":
            date = input(f"Дата народження ДД.ММ.РРРР [{BIRTH_DATE}]: ").strip() or BIRTH_DATE
            surname = input(f"Прізвище [{SURNAME}]: ").strip() or SURNAME
            shift = caesar_key_from_date(date)
            key = vigenere_key_from_surname(surname)
        elif choice == "6":
            demo()


if __name__ == "__main__":
    if "--demo" in sys.argv:
        demo()
    else:
        menu()
