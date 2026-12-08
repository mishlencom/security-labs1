# Лабораторна робота №5. Захищена електронна пошта

Email-шифратор з ключем на основі персональних даних. Потрібен лише Python 3.9+ (стандартна бібліотека).

## Запуск

```bash
python3 email_cipher.py demo                            # повна демонстрація
python3 email_cipher.py encrypt "текст" [фраза]         # → Base64 (CHK1...)
python3 email_cipher.py decrypt "<base64>" [фраза]
python3 email_cipher.py encrypt-file samples/вкладення.txt [фраза]   # → .chk
python3 email_cipher.py decrypt-file samples/вкладення.txt.chk [фраза]
python3 email_cipher.py eml "тема" "текст" [фраза]      # samples/encrypted.eml
python3 email_cipher.py dh-demo                         # обмін ключем Діффі–Геллмана
python3 mail_headers.py звичайний.eml зашифрований.eml  # порівняння заголовків листів
```

`mail_headers.py` читає листи .eml (Gmail: «Показати оригінал» → «Завантажити оригінал») і показує, що видно після
шифрування: From/To/тема/дата/Message-ID, сервери й IP з Received, клієнт, DKIM/SPF/DMARC, чи зашифроване тіло.

Без параметра `фраза` використовується демонстраційна `lab05-demo` (для реального листування — своя спільна фраза
або фраза, узгоджена через Діффі–Геллмана).

## Як це працює

1. Матеріал ключа: `Міхєєв|07042005|yevhenii.mikhieiev@hneu.net|<фраза>` (перші 8 символів прізвища, дата, email).
2. `PBKDF2-HMAC-SHA256(матеріал, випадкова сіль 16 Б, 200 000 ітерацій)` → 32 Б ключ шифрування + 32 Б ключ HMAC.
3. Шифр у режимі лічильника: гама `SHA-256(ключ ‖ nonce ‖ i)`, шифротекст = текст XOR гама.
4. `HMAC-SHA256(заголовок ‖ шифротекст)` — невірний ключ або змінений лист відхиляються.
5. Формат: `Base64("CHK1" ‖ сіль ‖ nonce ‖ шифротекст ‖ тег)`.

Обмеження: навчальний шифр (для реальної пошти — PGP або AES-GCM); DH у демо не автентифікований.

`samples/`: тестове вкладення, його зашифрована копія, лист `encrypted.eml` (CHK1), локальні приклади
`plain.eml` і `pgp_encrypted.eml` (тіло зашифроване GPG ключем отримувача) для `mail_headers.py`.
`screenshots/`: 01 — `demo`, 02 — команди, 03 — `.eml`, 04 — `mail_headers.py`. Скріни PGP (Kleopatra/GPG Suite) — `pgp_*.png`.

Під час розробки використовувався ШІ-асистент Claude (див. розділ 4 звіту).
