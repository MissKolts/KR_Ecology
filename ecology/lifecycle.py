import gzip

from sqlalchemy import select

from .assessment import on_schedule
from .db import Action, Asset
from .domain import InputError, asset_data, audit, fernet, rules, seal


ACTIONS = {"archive": "Архивирование", "delete": "Удаление"}
STATUSES = {"pending": "Ожидает", "done": "Выполнено", "denied": "Отклонено",
            "expired": "Устарела"}


def request_action(db, item, kind, actor, reason):
    if kind not in ACTIONS or (kind == "archive" and item["archived"]):
        raise InputError("Действие недоступно для этого объекта.")
    previous = db.scalar(select(Action).where(
        Action.asset_id == item["id"], Action.revision == item["revision"],
        Action.kind == kind, Action.status == "pending",
    ))
    if previous:
        raise InputError("Такая заявка уже ожидает решения.")
    db.add(Action(asset_id=item["id"], owner_id=item["owner_id"], revision=item["revision"],
                  kind=kind, status="pending", description_token=seal(reason)))
    audit(db, actor, "Заявка", f"{ACTIONS[kind]} · {item['name']} · {reason}")


def decide(db, action, approve, actor):
    if action.status != "pending":
        raise InputError("Заявка уже рассмотрена.")
    asset = db.get(Asset, action.asset_id)
    if asset is None or asset.revision != action.revision:
        action.status = "expired"
        audit(db, actor, "Устаревшая заявка", action.asset_id)
        return "Объект изменился. При необходимости создайте новую заявку."
    item = asset_data(asset)
    if not approve:
        action.status = "denied"
        audit(db, actor, "Отклонение заявки", f"{ACTIONS[action.kind]} · {item['name']}")
        return "Заявка отклонена."

    if action.kind == "delete":
        db.delete(asset)
    else:
        archive_asset(asset, item)
    action.status = "done"
    audit(db, actor, "Исполнение заявки", f"{ACTIONS[action.kind]} · {item['name']} · {asset.id}")
    return "Операция выполнена."


def save_metadata(asset, data):
    asset.metadata_token = seal({k: v for k, v in data.items()
                                 if k not in {"id", "owner_id", "revision"}})
    asset.revision += 1


def archive_asset(asset, item):
    if asset.content_token is not None and item.get("encoding") != "gzip":
        content = fernet().decrypt(asset.content_token)
        compressed = gzip.compress(content, compresslevel=6, mtime=0)
        if len(compressed) < len(content):
            asset.content_token = fernet().encrypt(compressed)
            item["encoding"] = "gzip"
    item["archived"] = True
    save_metadata(asset, item)


def run_retention(db, today, actor="планировщик"):
    policy = rules(db)
    archived = queued = 0
    prior = {(x.asset_id, x.revision) for x in db.scalars(
        select(Action).where(Action.kind == "delete")
    )}
    for asset in db.scalars(select(Asset)):
        item = asset_data(asset)
        if not item["archived"] and on_schedule(item, today, policy, 0):
            archive_asset(asset, item)
            item["revision"] = asset.revision
            audit(db, actor, "Автоархивирование", f"{item['name']} · {asset.id}")
            archived += 1
        if on_schedule(item, today, policy, 1) and (asset.id, asset.revision) not in prior:
            request_action(db, item, "delete", actor, "Истек установленный срок хранения.")
            queued += 1
    return archived, queued
