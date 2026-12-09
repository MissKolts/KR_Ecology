from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from random import Random

from sqlalchemy import func, select
from werkzeug.security import generate_password_hash

from .assessment import assess
from .db import Asset, User
from .domain import DEFAULT_RULES, InputError, audit, seal, set_value
from .inventory import file_fields


DEMO_ACCOUNTS = {"demo-admin": "admin", "demo-owner": "owner",
                 "demo-steward": "steward", "demo-auditor": "auditor"}
DEMO_SETTINGS = {"budget": 48.0, "dark_days": 90, "price": 12.0, "energy": 0.02}
SAMPLE_SCALE = 131072

# Возраст изменения и возраст обращения задаются в днях от даты среза.
# Номер образца определяет содержимое. Одинаковый номер означает полную копию.
SCENARIO = [
    ("sales_v1.csv", "reports", "Продажи", "primary", 300, 180, 1),
    ("sales_v2.csv", "reports", "Продажи", "primary", 160, 100, 2),
    ("sales_v3.csv", "reports", "Продажи", "primary", 30, 3, 3),
    ("sales_copy.csv", "reports", "Продажи", "primary", 30, 28, 3),
    ("daily.csv", "reports", "Продажи", "primary", 18, 2, 4),
    ("daily_backup.csv", "reports", "Продажи", "reserve", 18, 17, 4),
    ("exports.csv", "reports", "Аналитика", "derived", 126, 113, 5),
    ("kpi.csv", "reports", "Аналитика", "primary", 72, 3, 6),
    ("kpi_copy.csv", "reports", "Аналитика", "primary", 72, 69, 6),
    ("report_old.csv", "reports", "Аналитика", "primary", 447, 420, 7),
    ("events_jan.log", "events", "Инфраструктура", "primary", 220, 200, 8),
    ("events_feb.log", "events", "Инфраструктура", "primary", 166, 123, 9),
    ("events_week.log", "events", "Инфраструктура", "primary", 14, 1, 10),
    ("events_export.log", "events", "Инфраструктура", "derived", 125, 110, 11),
    ("events_snapshot.log", "events", "Инфраструктура", "reserve", 197, 195, 8),
    ("alerts.log", "events", "Инфраструктура", "primary", 48, 4, 12),
    ("alerts_copy.log", "events", "Инфраструктура", "primary", 48, 47, 12),
    ("banner.png", "media", "Продажи", "primary", 44, 5, 13),
    ("banner_copy.png", "media", "Продажи", "primary", 44, 30, 13),
    ("training.mp4", "media", "Аналитика", "primary", 185, 157, 14),
    ("intro.mp4", "media", "Аналитика", "primary", 130, 90, 15),
    ("intro_small.mp4", "media", "Аналитика", "derived", 128, 11, 16),
    ("notes.bin", "reports", "Аналитика", "primary", 8, 2, 17),
    ("events_unknown.log", "events", "Инфраструктура", "primary", 38, None, 18),
    ("timing.log", "events", "Инфраструктура", "primary", 64, 1, 19),
]


def sample(number):
    rng = Random(4400 + number)
    if 13 <= number <= 16:
        return rng.randbytes(9400 + number * 307)
    lines = [f"{i % 72:02d};block_{number:02d};{rng.randint(100, 999)};retail;completed\n"
             for i in range(160 + number * 9)]
    return "".join(lines).encode()


def demo_items(reference, owner_id):
    def earlier(days):
        return (reference - timedelta(days=days)).isoformat()

    rows = []
    for name, category, department, kind, modified, accessed, number in SCENARIO:
        measured = file_fields(name, sample(number))
        measured["size"] *= SAMPLE_SCALE
        measured["compressed"] *= SAMPLE_SCALE
        rows.append({
            **measured, "id": sha256(f"demo:{name}".encode()).hexdigest()[:32],
            "owner_id": owner_id, "revision": 1, "name": name, "category": category,
            "department": department, "kind": kind,
            "holder": "Модельная организация" if number != 18 else "",
            "created": earlier(modified + 35) if number != 19 else earlier(modified - 5),
            "modified": earlier(modified), "accessed": earlier(accessed) if accessed is not None else "",
            "origin": "model", "source": "", "archived": name in {"sales_v1.csv", "training.mp4"},
            "duplicate_confirmed": False,
        })
    return rows


def snapshots(rows, reference):
    for offset in (120, 60, 0):
        day = reference - timedelta(days=offset)
        on_day = []
        for item in rows:
            if item["modified"] > day.isoformat():
                continue
            data = item.copy()
            if data["accessed"] > day.isoformat():
                data["accessed"] = data["modified"]
            on_day.append(data)
        yield assess(on_day, day, DEMO_SETTINGS, DEFAULT_RULES)


def seed(db, password, reference):
    if db.scalar(select(func.count(Asset.id))):
        raise InputError("Демонстрационные данные загружаются в пустой каталог.")
    if db.scalar(select(User).where(User.login.in_(DEMO_ACCOUNTS))):
        raise InputError("Демонстрационные учетные записи уже существуют.")
    accounts = {}
    for login, role in DEMO_ACCOUNTS.items():
        user = User(login=login, password_hash=generate_password_hash(password, method="scrypt:131072:8:1"),
                    role=role)
        db.add(user)
        accounts[role] = user
    db.flush()
    owner = accounts["owner"]
    rows = demo_items(reference, owner.id)
    for item in rows:
        payload = {k: v for k, v in item.items() if k not in {"id", "owner_id", "revision"}}
        db.add(Asset(id=item["id"], owner_id=owner.id, revision=1, metadata_token=seal(payload)))
    set_value(db, "parameters", DEMO_SETTINGS)
    set_value(db, "retention", DEFAULT_RULES)
    audit(db, "инициализация", "Загрузка модели", f"{len(rows)} объектов · {reference}")
    return accounts, rows


def write_samples(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name, number in (("inventory_v1.csv", 1), ("inventory_v2.csv", 2), ("inventory_copy.csv", 2)):
        path = directory / name
        if not path.exists():
            path.write_bytes(sample(number))
