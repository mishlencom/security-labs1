#!/usr/bin/env python3
"""ЛР5, крок 3: аналіз заголовків звичайного та зашифрованого листа.

Вхід — листи у форматі .eml («Показати оригінал» → «Завантажити оригінал» у Gmail,
«Зберегти як…» в Outlook/Thunderbird). Лише стандартна бібліотека Python 3.9+.

  python3 mail_headers.py звичайний.eml зашифрований.eml   # порівняння
  python3 mail_headers.py лист.eml                         # один лист
"""
import re
import sys
from email import policy
from email.parser import BytesParser
from pathlib import Path

ENC_MARKERS = [("-----BEGIN PGP MESSAGE-----", "PGP (inline)"),
               ("-----BEGIN CHK1 MESSAGE-----", "CHK1 (власний шифратор)")]


def load(path):
    return BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())


def body_text(msg):
    body = msg.get_body(preferencelist=("plain", "html"))
    if body is not None and msg.get_content_type() != "multipart/encrypted":
        try:
            return body.get_content()
        except (LookupError, KeyError):
            pass
    parts = msg.walk() if msg.is_multipart() else [msg]
    out = []
    for p in parts:
        if p.get_content_maintype() == "multipart":
            continue
        try:
            out.append(p.get_content() if isinstance(p.get_content(), str) else "")
        except (LookupError, KeyError):
            out.append(p.get_payload())
    return "\n".join(x for x in out if isinstance(x, str))


def encryption(msg, text):
    if msg.get_content_type() == "multipart/encrypted":
        return f"так: PGP/MIME ({msg.get_param('protocol')})"
    for marker, name in ENC_MARKERS:
        if marker in text:
            return f"так: {name}"
    return "ні"


def analyze(path):
    m = load(path)
    text = body_text(m)
    received = m.get_all("Received") or []
    ips = sorted(set(re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", " ".join(map(str, received)))))
    dkim = m.get("DKIM-Signature")
    dkim_d = re.search(r"\bd=([^;\s]+)", str(dkim)).group(1) if dkim else "—"
    auth = str(m.get("Authentication-Results", "—"))
    pairs = re.findall(r"\b(spf|dkim|dmarc)=(\w+)", auth)
    auth_short = ", ".join(f"{a}={b}" for a, b in pairs) or "—"
    preview = " ".join(text.split())[:60] or "—"
    return {
        "Від (From)": str(m.get("From") or "—"),
        "Кому (To)": str(m.get("To") or "—"),
        "Тема (Subject)": str(m.get("Subject") or "—"),
        "Дата (Date)": str(m.get("Date") or "—"),
        "Message-ID": str(m.get("Message-ID") or "—"),
        "Received (сервери)": f"{len(received)} шт." if received else "—",
        "IP-адреси в Received": ", ".join(ips) or "—",
        "Клієнт (User-Agent/X-Mailer)": str(m.get("User-Agent") or m.get("X-Mailer") or "—"),
        "DKIM (домен)": dkim_d,
        "SPF/DKIM/DMARC": auth_short,
        "Content-Type": m.get_content_type(),
        "Тіло зашифроване": encryption(m, text),
        "Початок тіла": preview,
        "Розмір, байт": str(Path(path).stat().st_size),
    }


def short(v, n):
    v = " ".join(str(v).split())
    return v if len(v) <= n else v[: n - 1] + "…"


def main(paths):
    rows = [analyze(p) for p in paths]
    names = [Path(p).name for p in paths]
    w = 50 if len(paths) > 1 else 90
    print(f"{'Поле':<30}" + "".join(f"{short(n, w):<{w + 2}}" for n in names))
    print("─" * (30 + (w + 2) * len(paths)))
    for key in rows[0]:
        print(f"{key:<30}" + "".join(f"{short(r[key], w):<{w + 2}}" for r in rows))
    if len(rows) == 2:
        same = [k for k in rows[0] if k not in ("Тіло зашифроване", "Початок тіла", "Розмір, байт", "Content-Type")
                and rows[0][k] != "—" and rows[1][k] != "—"]
        print("\nВидно в обох листах (шифрування не приховує):", ", ".join(same))
        print("Приховано шифруванням: текст листа"
              + (" і вкладення" if "PGP/MIME" in rows[1]["Тіло зашифроване"] else ""))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
