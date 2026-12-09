import gzip
import json
from datetime import date
from math import isfinite
import re

from flask import current_app
from sqlalchemy import select

from .db import Asset, Audit, Setting


ROLES = {
    "owner": "Владелец данных",
    "steward": "Дата-стюард",
    "admin": "Администратор",
    "auditor": "Аудитор",
}
CATEGORIES = {"reports": "Отчетность", "events": "Журналы событий", "media": "Медиафайлы"}
KINDS = {"primary": "Оригинал", "reserve": "Резервная копия", "derived": "Производная"}
GIB = 1024 ** 3
FILE_LIMIT = 8 * 1024 ** 2
BATCH_LIMIT = 32 * 1024 ** 2
CATALOG_LIMIT = 3000
DEFAULT_SETTINGS = {"budget": 1024.0, "dark_days": 90, "price": 12.0, "energy": 0.02}
DEFAULT_RULES = {"reports": [180, 365], "events": [60, 180], "media": [120, 365]}
HASH = re.compile(r"[0-9a-f]{64}\Z")
LOGIN = re.compile(r"[a-z0-9_.-]{3,32}\Z")


class InputError(ValueError):
    pass


def fernet():
    return current_app.extensions["cipher"]


def seal(value):
    return fernet().encrypt(json.dumps(value, ensure_ascii=False).encode())


def open_token(token):
    return json.loads(fernet().decrypt(token))


def decode_content(token, metadata):
    data = fernet().decrypt(token)
    return gzip.decompress(data) if metadata.get("encoding") == "gzip" else data


def settings(db):
    row = db.get(Setting, "parameters")
    return open_token(row.token) if row else DEFAULT_SETTINGS.copy()


def rules(db):
    row = db.get(Setting, "retention")
    return open_token(row.token) if row else DEFAULT_RULES.copy()


def set_value(db, key, value):
    db.merge(Setting(name=key, token=seal(value)))


def audit(db, actor, event, detail=""):
    db.add(Audit(actor=actor, event=event, detail_token=seal(detail)))


def asset_data(asset):
    return {**open_token(asset.metadata_token), "id": asset.id,
            "owner_id": asset.owner_id, "revision": asset.revision}


def assets_for(db, user=None):
    query = select(Asset).order_by(Asset.id)
    if user is not None and user.role == "owner":
        query = query.where(Asset.owner_id == user.id)
    return [asset_data(asset) for asset in db.scalars(query)]


def day(value):
    return date.fromisoformat(value) if value else None


def number(value, label, low, high, cast=int):
    try:
        num = cast(value)
    except (TypeError, ValueError):
        raise InputError(f"Укажите число в поле «{label}».") from None
    if not isfinite(num) or not low <= num <= high:
        raise InputError(f"Допустимое значение поля «{label}» — от {low} до {high}.")
    return num


def parse_metadata(form):
    result = {}
    for key, limit in (("name", 240), ("type", 24), ("department", 80),
                       ("holder", 100), ("family", 150), ("version", 32), ("sha256", 64)):
        value = form.get(key, "").strip()
        if len(value) > limit:
            raise InputError(f"Слишком длинное значение: {key} (до {limit} символов).")
        result[key] = value
    if not result["name"]:
        raise InputError("Укажите наименование объекта.")
    result["type"] = result["type"].lower().lstrip(".")
    result["sha256"] = result["sha256"].lower()
    if result["sha256"] and not HASH.fullmatch(result["sha256"]):
        raise InputError("SHA-256 должен содержать 64 шестнадцатеричных символа.")
    result["size"] = number(form.get("size") or "0", "Объем, байт", 0, 100 * 1024 ** 4)
    result["category"] = form.get("category", "")
    result["kind"] = form.get("kind", "")
    if result["category"] not in CATEGORIES or result["kind"] not in KINDS:
        raise InputError("Выберите категорию и роль копии из списка.")
    for key in ("created", "modified", "accessed"):
        try:
            value = day(form.get(key, ""))
        except ValueError:
            raise InputError("Введите корректную дату в формате ГГГГ-ММ-ДД.") from None
        result[key] = value.isoformat() if value else ""
    return result
