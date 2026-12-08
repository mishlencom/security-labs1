#!/usr/bin/env python3
"""ЛР6. Етичний хакінг власного застосунку: SQL-ін'єкції.

Навчальний вебзастосунок «Деканат» (лише Python 3 stdlib: http.server + sqlite3).
Дві версії однакового функціоналу:
  /vuln/...  – користувацький ввід підставляється в SQL рядком (УРАЗЛИВО);
  /safe/...  – параметризовані запити (prepared statements) + додатковий захист.

Запуск:
  python3 sqli_app.py init     # створити базу students.db (персональні дані для тестів)
  python3 sqli_app.py serve    # http://127.0.0.1:8066
  python3 sqli_app.py demo     # консольна демонстрація атак на обидві версії
  python3 sqli_app.py log      # журнал спроб атак

Запускати лише локально: уразлива версія навмисно небезпечна.
"""
import hashlib
import html
import random
import re
import sqlite3
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).resolve().parent
DB = BASE / "students.db"
HOST, PORT = "127.0.0.1", 8066

# ---------------------------------------------------------------- персональні дані
OWNER = {
    "full_name": "Міхєєв Євгеній Андрійович",
    "grp": "6.04.122.010.23.2",
    "birth_date": "07.04.2005",
    "email": "yevhenii.mikhieiev@hneu.net",
}
SEED = "Міхєєв07042005"  # seed для генерації тестових даних (прізвище + дата народження)

SURNAMES = ["Коваленко", "Бондаренко", "Ткаченко", "Кравченко", "Олійник", "Шевчук", "Поліщук",
            "Мельник", "Литвиненко", "Савченко", "Руденко", "Мороз", "Павленко", "Гончаренко"]
NAMES = [("Олександр", "Олександрович"), ("Марія", "Іванівна"), ("Дмитро", "Сергійович"),
         ("Анна", "Петрівна"), ("Іван", "Миколайович"), ("Софія", "Андріївна"),
         ("Максим", "Вікторович"), ("Дарина", "Олегівна"), ("Артем", "Юрійович")]


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def init_db() -> None:
    """Створює базу з персональними даними. Тестові записи генеруються з seed (прізвище + дата)."""
    if DB.exists():
        DB.unlink()
    rnd = random.Random(SEED)
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE students (
            id INTEGER PRIMARY KEY,
            full_name TEXT, grp TEXT, birth_date TEXT, email TEXT, phone TEXT, avg_grade REAL
        );
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, login TEXT UNIQUE, password_hash TEXT, role TEXT
        );
        CREATE TABLE attack_log (
            id INTEGER PRIMARY KEY, at TEXT, version TEXT, endpoint TEXT, input TEXT, verdict TEXT
        );
    """)
    rows = [(OWNER["full_name"], OWNER["grp"], OWNER["birth_date"], OWNER["email"],
             "+380 50 000 00 00 (тест)", 88.5)]
    for i in range(11):
        s = rnd.choice(SURNAMES)
        n, p = rnd.choice(NAMES)
        grp = rnd.choice([OWNER["grp"], "6.04.122.010.23.1", "6.04.121.010.23.1"])
        bd = f"{rnd.randint(1, 28):02d}.{rnd.randint(1, 12):02d}.{rnd.choice([2004, 2005, 2006])}"
        email = f"student{rnd.randint(100, 999)}@example.com"
        phone = f"+380 {rnd.choice([50, 63, 67, 93])} {rnd.randint(100, 999)} {rnd.randint(10, 99)} {rnd.randint(10, 99)}"
        rows.append((f"{s} {n} {p}", grp, bd, email, phone, round(rnd.uniform(60, 99), 1)))
    con.executemany("INSERT INTO students(full_name, grp, birth_date, email, phone, avg_grade) "
                    "VALUES (?,?,?,?,?,?)", rows)
    # паролі — комбінації імені та дати народження (як вимагає методичка), зберігаються як SHA-256
    users = [("admin", sha256("Mikhieiev@0704"), "admin"),
             ("yevhenii", sha256("Yevhenii2005!"), "student"),
             ("teacher", sha256("Kafedra#2026"), "teacher")]
    con.executemany("INSERT INTO users(login, password_hash, role) VALUES (?,?,?)", users)
    con.commit()
    con.close()


def db() -> sqlite3.Connection:
    if not DB.exists():
        init_db()
    return sqlite3.connect(DB)


# ---------------------------------------------------------------- виявлення та журнал атак
SUSPICIOUS = re.compile(r"('|--|;|/\*|\bunion\b|\bselect\b|\bor\b\s+\S+\s*=|\bdrop\b|\bsleep\b)", re.I)


def log_attempt(version: str, endpoint: str, value: str, verdict: str) -> None:
    """Записує в журнал кожен ввід, схожий на SQL-ін'єкцію (і для уразливої, і для захищеної версії)."""
    if not SUSPICIOUS.search(value):
        return
    con = db()
    con.execute("INSERT INTO attack_log(at, version, endpoint, input, verdict) VALUES (?,?,?,?,?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), version, endpoint, value, verdict))
    con.commit()
    con.close()


# ---------------------------------------------------------------- УРАЗЛИВА версія
def vuln_search(q: str):
    """Пошук студентів. УРАЗЛИВО: q вставляється прямо в рядок SQL."""
    sql = f"SELECT full_name, grp, email FROM students WHERE full_name LIKE '%{q}%'"
    con = db()
    try:
        rows = con.execute(sql).fetchall()
        err = None
    except sqlite3.Error as e:      # помилка СУБД показується користувачу — теж витік інформації
        rows, err = [], f"sqlite3.{type(e).__name__}: {e}"
    con.close()
    log_attempt("vuln", "search", q, "помилка SQL" if err else f"виконано, рядків: {len(rows)}")
    return sql, rows, err


def vuln_login(login: str, password: str):
    """Авторизація. УРАЗЛИВО: логін підставляється в запит, `admin'--` обрізає перевірку пароля."""
    sql = (f"SELECT id, login, role FROM users WHERE login = '{login}' "
           f"AND password_hash = '{sha256(password)}'")
    con = db()
    try:
        row = con.execute(sql).fetchone()
        err = None
    except sqlite3.Error as e:
        row, err = None, f"sqlite3.{type(e).__name__}: {e}"
    con.close()
    log_attempt("vuln", "login", login, f"вхід як {row[1]}" if row else ("помилка SQL" if err else "відмова"))
    return sql, row, err


# ---------------------------------------------------------------- ЗАХИЩЕНА версія
MAX_LEN = 64


def safe_search(q: str):
    """Пошук студентів. ЗАХИЩЕНО: параметр `?` — СУБД сприймає q лише як дані, не як код SQL."""
    sql = "SELECT full_name, grp, email FROM students WHERE full_name LIKE ? ESCAPE '\\'"
    q = q[:MAX_LEN]                                                   # обмеження довжини
    pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    con = db()
    try:
        rows = con.execute(sql, (pattern,)).fetchall()
        err = None
    except sqlite3.Error:
        rows, err = [], "Помилка запиту"                               # без деталей СУБД
    con.close()
    log_attempt("safe", "search", q, f"заблоковано (ввід як текст), рядків: {len(rows)}")
    return sql + f"   -- параметр: {pattern!r}", rows, err


def safe_login(login: str, password: str):
    """Авторизація. ЗАХИЩЕНО: параметризований запит + однакова відповідь на будь-яку помилку."""
    sql = "SELECT id, login, role FROM users WHERE login = ? AND password_hash = ?"
    con = db()
    row = con.execute(sql, (login[:MAX_LEN], sha256(password))).fetchone()
    con.close()
    log_attempt("safe", "login", login, f"вхід як {row[1]}" if row else "заблоковано: відмова")
    return sql + f"   -- параметри: ({login[:MAX_LEN]!r}, sha256(пароль))", row, None


# ---------------------------------------------------------------- веб-інтерфейс
CSS = """
body{font:15px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:0;background:#f4f5f7;color:#1d2330}
header{background:#1f3a5f;color:#fff;padding:14px 28px}header b{font-size:19px}
header span{opacity:.75;margin-left:10px}main{padding:18px 28px;max-width:1100px}
.card{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:16px;box-shadow:0 1px 3px rgba(0,0,0,.12)}
.vuln{border-left:6px solid #d93025}.safe{border-left:6px solid #188038}
.tag{display:inline-block;padding:2px 9px;border-radius:9px;color:#fff;font-size:12px;font-weight:600}
.tv{background:#d93025}.ts{background:#188038}
input{font:inherit;padding:6px 9px;border:1px solid #b8bfcc;border-radius:6px;width:330px}
button{font:inherit;padding:6px 14px;border:0;border-radius:6px;background:#1f3a5f;color:#fff}
pre{background:#1e1e1e;color:#e6e6e6;padding:10px 12px;border-radius:7px;white-space:pre-wrap;font:13px Menlo,monospace}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #d6dae2;padding:5px 9px;text-align:left}
th{background:#eef1f6}.err{color:#b3261e;font-weight:600}.ok{color:#188038;font-weight:600}
a{color:#1f3a5f}
"""


def page(title: str, body: str) -> bytes:
    return (f"<!doctype html><html lang=uk><meta charset=utf-8><title>{html.escape(title)}</title>"
            f"<style>{CSS}</style><header><b>Деканат · пошук студентів</b><span>ЛР6 · навчальний "
            f"застосунок · 127.0.0.1:{PORT}</span></header><main>{body}</main></html>").encode()


def rows_table(rows, header=("ПІБ", "Група", "Email")) -> str:
    if not rows:
        return "<p>Нічого не знайдено.</p>"
    head = "".join(f"<th>{h}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<p>Рядків: {len(rows)}</p><table><tr>{head}</tr>{body}</table>"


def forms(version: str, q: str = "", login: str = "") -> str:
    tag = '<span class="tag tv">УРАЗЛИВА</span>' if version == "vuln" else '<span class="tag ts">ЗАХИЩЕНА</span>'
    return (f'<div class="card {version}">{tag} &nbsp;<b>Пошук за ПІБ</b>'
            f'<form action="/{version}/search"><input name=q value="{html.escape(q)}" '
            f'placeholder="наприклад: Міхєєв"> <button>Знайти</button></form></div>'
            f'<div class="card {version}">{tag} &nbsp;<b>Вхід</b><form action="/{version}/login" method=post>'
            f'<input name=login value="{html.escape(login)}" placeholder="логін"> '
            f'<input name=password type=password placeholder="пароль"> <button>Увійти</button></form></div>')


class Handler(BaseHTTPRequestHandler):
    def send(self, body: bytes, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def params(self):
        u = urlparse(self.path)
        p = parse_qs(u.query)
        if self.command == "POST":
            n = int(self.headers.get("Content-Length", 0))
            p.update(parse_qs(self.rfile.read(n).decode()))
        return u.path, {k: v[0] for k, v in p.items()}

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        path, p = self.params()
        if path == "/":
            body = ("<div class=card>Однаковий функціонал у двох версіях. Під кожним результатом "
                    "показано SQL-запит, який реально виконала СУБД.</div>" + forms("vuln") + forms("safe")
                    + '<p><a href="/log">Журнал спроб атак</a></p>')
            return self.send(page("ЛР6", body))
        m = re.fullmatch(r"/(vuln|safe)/(search|login)", path)
        if m:
            version, action = m.groups()
            if action == "search":
                q = p.get("q", "")
                sql, rows, err = (vuln_search if version == "vuln" else safe_search)(q)
                res = f'<p class=err>{html.escape(err)}</p>' if err else rows_table(rows)
                body = forms(version, q=q) + f'<div class="card {version}"><b>Виконаний SQL</b>' \
                       f'<pre>{html.escape(sql)}</pre>{res}</div>'
            else:
                login, pw = p.get("login", ""), p.get("password", "")
                sql, row, err = (vuln_login if version == "vuln" else safe_login)(login, pw)
                if err:
                    res = f'<p class=err>{html.escape(err)}</p>'
                elif row:
                    res = (f'<p class=ok>Вхід виконано: {html.escape(row[1])} (роль: {html.escape(row[2])})</p>'
                           + (rows_table(db().execute("SELECT full_name, birth_date, phone, email FROM "
                                                      "students").fetchall(),
                                         ("ПІБ", "Дата народження", "Телефон", "Email"))
                              if row[2] == "admin" else ""))
                else:
                    res = '<p class=err>Невірний логін або пароль</p>'
                body = forms(version, login=login) + f'<div class="card {version}"><b>Виконаний SQL</b>' \
                       f'<pre>{html.escape(sql)}</pre>{res}</div>'
            return self.send(page(f"ЛР6 · {version}", body))
        if path == "/log":
            rows = db().execute("SELECT at, version, endpoint, input, verdict FROM attack_log "
                                "ORDER BY id DESC LIMIT 50").fetchall()
            return self.send(page("Журнал атак", '<div class=card><b>Журнал спроб SQL-ін\'єкцій</b>'
                                  + rows_table(rows, ("Час", "Версія", "Функція", "Ввід", "Результат"))
                                  + "</div>"))
        self.send(page("404", "<p>Не знайдено</p>"), 404)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[{datetime.now():%H:%M:%S}] {self.command} {self.path[:120]}\n")


# ---------------------------------------------------------------- консольна демонстрація
ATTACKS_SEARCH = [
    ("звичайний пошук", "Міхєєв"),
    ("завжди істинна умова", "' OR '1'='1"),
    ("UNION: витік логінів і хешів паролів", "zzz' UNION SELECT login, role, password_hash FROM users--"),
    ("UNION: витік прихованих полів (дата, телефон)",
     "zzz' UNION SELECT full_name, birth_date, phone FROM students--"),
    ("структура БД (sqlite_master)", "zzz' UNION SELECT name, type, sql FROM sqlite_master--"),
    ("DROP TABLE", "x'; DROP TABLE users; --"),
]
ATTACKS_LOGIN = [
    ("admin / неправильний пароль", "admin", "123"),
    ("admin'-- (обхід пароля)", "admin'--", "будь-що"),
    ("admin' OR '1'='1", "admin' OR '1'='1", "будь-що"),
    ("' OR 1=1--", "' OR 1=1--", "x"),
]


def short(rows, n=4):
    out = [" | ".join(" ".join(str(c).split())[:44] for c in r) for r in rows[:n]]
    return out + ([f"... ще {len(rows) - n}"] if len(rows) > n else [])


def demo():
    init_db()
    print("БД students.db створено: 12 студентів, 3 користувачі (seed:", SEED + ")\n")
    for title, q in ATTACKS_SEARCH:
        print(f"━━ ПОШУК: {title}\n   ввід: {q}")
        for ver, fn in (("УРАЗЛИВА", vuln_search), ("ЗАХИЩЕНА", safe_search)):
            sql, rows, err = fn(q)
            res = err if err else f"рядків: {len(rows)}"
            print(f"   [{ver}] {res}")
            if not err:
                for line in short(rows, 3):
                    print("       ", line)
        print()
    for title, login, pw in ATTACKS_LOGIN:
        print(f"━━ ВХІД: {title}\n   логін: {login}")
        for ver, fn in (("УРАЗЛИВА", vuln_login), ("ЗАХИЩЕНА", safe_login)):
            sql, row, err = fn(login, pw)
            print(f"   [{ver}] " + (err or (f"ВХІД ЯК {row[1]} ({row[2]})" if row else "відмова")))
        print()
    n = db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
    print(f"Таблиця users після спроби DROP TABLE: {n} записи(ів) — ціла")


def show_log():
    for r in db().execute("SELECT at, version, endpoint, input, verdict FROM attack_log ORDER BY id"):
        print(f"{r[0]}  {r[1]:<4} {r[2]:<6} {r[3][:58]:<58} → {r[4]}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "init":
        init_db()
        print("створено", DB)
    elif cmd == "demo":
        demo()
    elif cmd == "log":
        show_log()
    else:
        db().close()
        print(f"http://{HOST}:{PORT}  (Ctrl+C — зупинити)")
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
