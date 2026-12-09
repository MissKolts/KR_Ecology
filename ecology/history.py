from flask import current_app
from redis.exceptions import RedisError

from .domain import InputError, open_token, seal


def scope_key(owner_id):
    prefix = current_app.config["REDIS_PREFIX"]
    return f"{prefix}:history:{owner_id or 'organization'}"


def load(owner_id):
    try:
        tokens = current_app.extensions["redis"].lrange(scope_key(owner_id), 0, 89)
    except RedisError:
        return None
    return [open_token(token) for token in reversed(tokens)]


def save(report, recorded_at, owner_id=None):
    entry = {
        "date": report["date"], "recorded_at": recorded_at, "logical": report["logical"],
        "count": report["count"],
        "indexes": {key: values["index"] for key, values in report["methods"].items()},
    }
    key = scope_key(owner_id)
    try:
        with current_app.extensions["redis"].pipeline() as pipe:
            pipe.lpush(key, seal(entry)).ltrim(key, 0, 89).execute()
    except RedisError as exc:
        raise InputError("Redis недоступен. Снимок не записан, повторите попытку после запуска Redis.") from exc
