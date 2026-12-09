import gzip
import os
import re
import stat
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

try:
    import pwd
except ImportError:
    pwd = None

from sqlalchemy import func, select

from .db import Asset
from .domain import (BATCH_LIMIT, CATALOG_LIMIT, FILE_LIMIT, InputError, audit,
                     fernet, open_token, seal)


VERSION = re.compile(r"^(.*?)[_. -]v(\d+(?:\.\d+)*)$", re.IGNORECASE)


def file_fields(name, content):
    path = Path(name)
    match = VERSION.fullmatch(path.stem)
    return {
        "type": path.suffix[1:].lower()[:24],
        "size": len(content),
        "sha256": sha256(content).hexdigest(),
        "compressed": len(gzip.compress(content, compresslevel=6, mtime=0)),
        "family": (match[1] if match else path.stem)[:150],
        "version": match[2][:32] if match else "",
    }


def as_date(stamp):
    return datetime.fromtimestamp(stamp, tz=timezone.utc).date().isoformat()


def check_slots(db, added):
    if db.scalar(select(func.count(Asset.id))) + added > CATALOG_LIMIT:
        raise InputError(f"Каталог рассчитан на {CATALOG_LIMIT} записей.")


def read_regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise InputError("Поддерживаются только обычные файлы.")
    if info.st_size > FILE_LIMIT:
        raise InputError("Размер файла превышает 8 МиБ.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_NOATIME", 0))
    except PermissionError:
        fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise InputError("Поддерживаются только обычные файлы.")
        content = stream.read(FILE_LIMIT + 1)
        after = os.fstat(stream.fileno())
    signature = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    if len(content) != info.st_size or len(content) > FILE_LIMIT or signature(info) != signature(after):
        raise InputError("Файл изменился во время чтения.")
    return info, content


def file_owner(info):
    try:
        return pwd.getpwuid(info.st_uid).pw_name if pwd else str(info.st_uid)
    except KeyError:
        return str(info.st_uid)


def scan_folder(root, relative, preset, limit=CATALOG_LIMIT):
    try:
        supplied = Path(relative or ".")
        if supplied.is_absolute() or ".." in supplied.parts:
            raise InputError("Укажите относительный путь внутри каталога источников.")
        folder = root / supplied
        if not folder.resolve().is_relative_to(root.resolve()) or not folder.is_dir():
            raise InputError("Каталог источника недоступен. Проверьте путь.")
        cursor = root
        for part in supplied.parts:
            cursor /= part
            if cursor.is_symlink():
                raise InputError("Символьные ссылки не используются при импорте.")
    except (OSError, RuntimeError) as exc:
        raise InputError("Каталог источника недоступен.") from exc

    records, skipped, bytes_read = [], [], 0

    def note_error(error):
        skipped.append(f"Не удалось прочитать каталог: {Path(error.filename or '.').name}")

    for directory, dirs, files in os.walk(folder, onerror=note_error):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink() and not d.startswith("."))
        for name in sorted(files):
            if name.startswith("."):
                continue
            path = Path(directory) / name
            path_key = path.relative_to(root).as_posix()
            if len(records) >= limit:
                raise InputError(f"За один импорт можно обработать до {limit} записей.")
            try:
                info, content = read_regular(path)
            except (OSError, InputError) as exc:
                message = str(exc) if isinstance(exc, InputError) else "Ошибка чтения."
                skipped.append(f"{path_key}: {message}")
                continue
            bytes_read += len(content)
            if bytes_read > BATCH_LIMIT:
                raise InputError("В одном импорте допускается до 32 МиБ.")
            records.append(({
                **preset, **file_fields(name, content), "name": name,
                "holder": preset["holder"] or file_owner(info),
                "created": as_date(info.st_birthtime) if hasattr(info, "st_birthtime") else "",
                "modified": as_date(info.st_mtime), "accessed": as_date(info.st_atime),
                "source": path_key, "origin": "folder", "archived": False,
                "duplicate_confirmed": False,
            }, content))
    return records, skipped


def import_records(db, user, records):
    existing = {}
    for asset in db.scalars(select(Asset).where(Asset.owner_id == user.id)):
        info = open_token(asset.metadata_token)
        if info.get("origin") == "folder":
            existing[info["source"]] = (asset, info)
    check_slots(db, sum(row["source"] not in existing for row, _ in records))
    created = updated = 0
    for row, content in records:
        if row["source"] not in existing:
            asset = Asset(owner_id=user.id, revision=1, metadata_token=seal(row),
                          content_token=fernet().encrypt(content))
            db.add(asset)
            db.flush()
            audit(db, user.login, "Импорт", f"{asset.id} · {row['source']}")
            created += 1
            continue
        asset, old = existing[row["source"]]
        for key in ("archived", "duplicate_confirmed", "category", "kind", "department", "holder",
                    "family", "version"):
            row[key] = old[key]
        if old.get("encoding") == "gzip":
            row["encoding"] = "gzip"
        if row["sha256"] != old["sha256"]:
            row.pop("encoding", None)
            row["archived"] = row["duplicate_confirmed"] = False
            asset.content_token = fernet().encrypt(content)
        if row != old:
            asset.revision += 1
            asset.metadata_token = seal(row)
            audit(db, user.login, "Повторная инвентаризация", f"{asset.id} · {row['source']}")
            updated += 1
    return created, updated
