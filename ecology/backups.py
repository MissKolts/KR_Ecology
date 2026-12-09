import hmac
import json
import os
import re
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from flask import current_app
from sqlalchemy import delete, select, update
from sqlalchemy.orm import undefer

from .db import Action, Asset, Setting, User, new_id
from .domain import InputError, decode_content, open_token, seal


BACKUP_ID = re.compile(r"\d{8}T\d{12}-[a-f0-9]{8}\Z")


def backup_folder():
    return current_app.config["STATE"] / "backups"


def backup_list():
    return sorted((p.stem for p in backup_folder().glob("*.json")
                   if BACKUP_ID.fullmatch(p.stem)), reverse=True)


def read_backup(key):
    if not BACKUP_ID.fullmatch(key):
        raise InputError("Недопустимый номер копии.")
    try:
        envelope = json.loads((backup_folder() / f"{key}.json").read_bytes())
        token = envelope["token"].encode("ascii")
        digest = sha256(token).hexdigest()
        if not hmac.compare_digest(envelope["sha256"], digest):
            raise InputError(f"Контрольная сумма копии {key} не совпала.")
        manifest = open_token(token)
        if manifest["schema"] != 1 or manifest["id"] != key:
            raise InputError("Версия или идентификатор резервной копии не совпали.")
        return manifest, digest
    except (OSError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError(f"Не удалось прочитать или проверить копию {key}.") from exc


def read_chain(key):
    chain = []
    expected = None
    seen = set()
    while key:
        if key in seen or len(seen) >= 128:
            raise InputError("Цепочка копий зациклена или превышает 128 записей.")
        seen.add(key)
        manifest, digest = read_backup(key)
        if expected and not hmac.compare_digest(expected, digest):
            raise InputError("Контрольная сумма предыдущей копии не совпала.")
        chain.append(manifest)
        if manifest["kind"] == "full":
            break
        if manifest["kind"] != "incremental" or not manifest["parent"] or not manifest["parent_hash"]:
            raise InputError("В цепочке не найдена полная копия.")
        expected = manifest["parent_hash"]
        key = manifest["parent"]

    state = {"assets": {}, "settings": {}}
    for manifest in reversed(chain):
        for section in state:
            bucket = state[section]
            for removed in manifest[section]["remove"]:
                bucket.pop(removed, None)
            bucket.update(manifest[section]["put"])
    return state, chain


def capture(db):
    items = {}
    for asset in db.scalars(select(Asset).options(undefer(Asset.content_token))):
        items[asset.id] = {
            "owner_id": asset.owner_id, "revision": asset.revision,
            "metadata": asset.metadata_token.decode("ascii"),
            "content": asset.content_token.decode("ascii") if asset.content_token is not None else None,
        }
    parameters = {row.name: row.token.decode("ascii") for row in db.scalars(select(Setting))}
    return {"assets": items, "settings": parameters}


def create_backup(db, kind):
    if kind not in {"full", "incremental"}:
        raise InputError("Выберите полный или инкрементальный режим.")
    key = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + "-" + new_id()[:8]
    manifest = {"id": key, "kind": kind, "schema": 1, "parent": "", "parent_hash": ""}
    previous = {"assets": {}, "settings": {}}
    if kind == "incremental":
        copies = backup_list()
        if not copies:
            raise InputError("Сначала создайте полную копию.")
        parent = copies[0]
        previous, chain = read_chain(parent)
        if len(chain) >= 128:
            raise InputError("Создайте новую полную копию перед продолжением.")
        manifest["parent"] = parent
        _, manifest["parent_hash"] = read_backup(parent)
    for section, mapping in capture(db).items():
        manifest[section] = {
            "put": {k: v for k, v in mapping.items() if previous[section].get(k) != v},
            "remove": sorted(previous[section].keys() - mapping.keys()),
        }
    token = seal(manifest)
    envelope = {"sha256": sha256(token).hexdigest(), "token": token.decode("ascii")}
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=backup_folder(), delete=False) as file:
        partial = Path(file.name)
        try:
            json.dump(envelope, file)
            file.flush()
            os.fsync(file.fileno())
            partial.replace(backup_folder() / f"{key}.json")
        finally:
            partial.unlink(missing_ok=True)
    return key


def verify_state(db, state):
    owners = set(db.scalars(select(User.id)))
    for entry in state["assets"].values():
        if entry["owner_id"] not in owners:
            raise InputError("Для восстановления требуется учетная запись владельца.")
        info = open_token(entry["metadata"].encode("ascii"))
        if entry["content"] is not None:
            content = decode_content(entry["content"].encode("ascii"), info)
            if len(content) != info["size"] or not hmac.compare_digest(sha256(content).hexdigest(), info["sha256"]):
                raise InputError(f"Не совпала контрольная сумма файла «{info['name']}».")
    for value in state["settings"].values():
        open_token(value.encode("ascii"))


def restore(db, state):
    verify_state(db, state)
    current_revisions = dict(db.execute(select(Asset.id, Asset.revision)).all())
    db.execute(update(Action).where(Action.status == "pending").values(status="expired"))
    db.execute(delete(Asset))
    db.execute(delete(Setting))
    for key, entry in state["assets"].items():
        db.add(Asset(id=key, owner_id=entry["owner_id"],
                     revision=max(entry["revision"], current_revisions.get(key, 0)) + 1,
                     metadata_token=entry["metadata"].encode("ascii"),
                     content_token=entry["content"].encode("ascii") if entry["content"] is not None else None))
    for name, value in state["settings"].items():
        db.add(Setting(name=name, token=value.encode("ascii")))
    return len(state["assets"])
