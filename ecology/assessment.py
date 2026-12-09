from collections import defaultdict
from hashlib import sha256
from itertools import combinations
from statistics import mean

from .domain import GIB, day


METHODS = {
    "replica": "Репликация ×3",
    "ec": "Кодирование 4+2",
    "tier": "Комбинированная схема",
}
WEIGHTS = (0.35, 0.25, 0.20, 0.20)
ALLOWED_TYPES = {
    "reports": {"csv", "txt", "xlsx", "pdf", "json"},
    "events": {"csv", "txt", "log", "json"},
    "media": {"jpg", "jpeg", "png", "webp", "mp4", "wav"},
}


def rate(part, total):
    return part / total if total else 0.0


def age(value, today):
    value = day(value)
    return (today - value).days if value and value <= today else None


def on_schedule(item, today, retention, offset):
    modified = day(item["modified"])
    created = day(item["created"])
    if created and modified and created > modified:
        return False
    elapsed = age(item["modified"], today)
    return elapsed is not None and elapsed >= retention[item["category"]][offset]


def duplicate_groups(items):
    groups = defaultdict(list)
    for item in items:
        if item["sha256"] and item["kind"] == "primary" and item["size"]:
            key = (item["owner_id"], item["department"].casefold(),
                   item["category"], item["sha256"], item["size"])
            groups[key].append(item)
    return [group for group in groups.values() if len(group) > 1]


def version_groups(items):
    groups = defaultdict(list)
    for item in items:
        if item["family"] and item["version"] and item["kind"] == "primary":
            key = (item["owner_id"], item["department"].casefold(),
                   item["category"], item["family"].casefold())
            groups[key].append(item)
    return [group for group in groups.values() if len(group) > 1]


def placement(item, method, cold):
    start = int(sha256(item["id"].encode()).hexdigest()[:8], 16) % 6
    coded = method == "ec" or (method == "tier" and cold)
    count, required, chunk = (6, 4, (item["size"] + 3) // 4) if coded else (3, 1, item["size"])
    return {(start + offset) % 6: chunk for offset in range(count)}, required


def group_sizes(items, field):
    totals = defaultdict(int)
    for item in items:
        totals[item[field] or "Не указано"] += item["size"]
    return dict(sorted(totals.items(), key=lambda pair: (-pair[1], pair[0])))


def quality(items, groups, today):
    missing, invalid, anomalous = set(), set(), set()
    mandatory = ("name", "type", "department", "holder", "sha256", "created", "modified", "accessed")
    for item in items:
        key = item["id"]
        if any(not item[field] for field in mandatory):
            missing.add(key)
        if item["type"] and item["type"] not in ALLOWED_TYPES[item["category"]]:
            invalid.add(key)
        created, modified, accessed = (day(item[field]) for field in mandatory[-3:])
        if (not item["size"] or any(d and d > today for d in (created, modified, accessed))
                or (created and modified and created > modified)
                or (created and accessed and created > accessed)):
            anomalous.add(key)
    older_versions = set()
    for group in groups:
        by_version = defaultdict(list)
        for item in group:
            by_version[item["version"].casefold()].append(item)
        conflicts = False
        for entries in by_version.values():
            if len({x["sha256"] for x in entries if x["sha256"]}) > 1:
                anomalous.update(x["id"] for x in entries)
                conflicts = True
        if not conflicts and len(by_version) > 1 and all(age(x["modified"], today) is not None for x in group):
            newest = max(group, key=lambda x: (x["modified"], x["id"]))["version"].casefold()
            older_versions.update(x["id"] for x in group if x["version"].casefold() != newest)
    return missing, invalid, anomalous, older_versions


def allocation(items, method, cold_ids, waste, deletion, archive, cfg, other_parts):
    node_bytes = [0] * 6
    rebuild_reads = [0] * 6
    failures = {pair: 0 for pair in combinations(range(6), 2)}
    physical = waste_bytes = deletion_bytes = archive_bytes = 0
    for item in items:
        key = item["id"]
        pieces, needed = placement(item, method, key in cold_ids)
        size = sum(pieces.values())
        for node, count in pieces.items():
            node_bytes[node] += count
            rebuild_reads[node] += count * needed
        for pair in failures:
            failures[pair] += int(sum(node not in pair for node in pieces) < needed)
        physical += size
        if key in waste:
            waste_bytes += size
        if key in deletion:
            deletion_bytes += size
        elif key in archive:
            cold_pieces, _ = placement(item, method, True)
            archive_bytes += max(0, size - sum(cold_pieces.values()))

    volume = rate(physical, physical + cfg["budget"] * GIB)
    parts = [volume, *other_parts]
    toxicity = 100 * sum(w * p for w, p in zip(WEIGHTS, parts)) if items else None
    gib = physical / GIB
    return {
        "physical": physical, "cost": gib * cfg["price"], "energy": gib * cfg["energy"],
        "waste": waste_bytes, "waste_cost": waste_bytes / GIB * cfg["price"],
        "waste_energy": waste_bytes / GIB * cfg["energy"],
        "delete_saving": deletion_bytes, "archive_saving": archive_bytes,
        "saving_cost": (deletion_bytes + archive_bytes) / GIB * cfg["price"],
        "saving_energy": (deletion_bytes + archive_bytes) / GIB * cfg["energy"],
        "nodes": node_bytes, "max_lost": max(failures.values()), "parts": parts,
        "max_rebuild_read": max(rebuild_reads),
        "toxicity": toxicity, "index": 100 - toxicity if toxicity is not None else None,
    }


def assess(items, today, cfg, retention):
    total = sum(x["size"] for x in items)
    count = len(items)
    by_id = {x["id"]: x for x in items}

    def size_of(ids):
        return sum(by_id[key]["size"] for key in ids)

    access = {x["id"]: age(x["accessed"], today) for x in items}
    dark = {key for key, days in access.items() if days is not None and days >= cfg["dark_days"]}
    expired = {x["id"] for x in items if on_schedule(x, today, retention, 1)}
    copies = {x["id"] for x in items if x["kind"] != "primary"}
    groups = duplicate_groups(items)
    duplicates = set()
    keepers = {}
    for group in groups:
        keeper = max(group, key=lambda x: (x["id"] not in expired, not x["archived"],
                                          x["accessed"], x["modified"], x["id"]))
        for item in group:
            if item["id"] != keeper["id"]:
                duplicates.add(item["id"])
                keepers[item["id"]] = keeper["id"]

    versions = version_groups(items)
    missing, invalid, anomalous, older = quality(items, versions, today)
    redundant = copies | duplicates
    waste = redundant | dark | expired
    measured = [x for x in items if x.get("compressed") is not None]
    compression = sum(max(0, x["size"] - x["compressed"]) for x in measured)
    measured_size = sum(x["size"] for x in measured)
    ages = [d for x in items if (d := age(x["modified"], today)) is not None]
    cold = dark | {x["id"] for x in items if x["archived"]}
    good_duplicates = {key for key in duplicates if keepers[key] not in expired}
    deletion = (good_duplicates | expired) - anomalous
    archive = ((dark | older) - deletion - anomalous
               - {x["id"] for x in items if x["archived"]})
    quality_flags = missing | invalid | anomalous
    redundancy = .75 * rate(size_of(redundant), total) + .25 * rate(compression, total)
    timeliness = .5 * (rate(size_of(dark), total) + rate(size_of(expired), total))
    other_parts = (redundancy, timeliness, rate(len(quality_flags), count))

    def breakdown(ids):
        return {"count": len(ids), "bytes": size_of(ids), "share": rate(size_of(ids), total)}

    flags = {}
    for item in items:
        key = item["id"]
        flags[key] = [label for ids, label in (
            (duplicates, "Дубликат"), (older, "Прежняя версия"), (dark, "Без обращений"),
            (expired, "Срок истек"), (missing, "Неполные поля"), (invalid, "Проверка типа"),
            (anomalous, "Аномалия"),
        ) if key in ids]
    return {
        "date": today.isoformat(), "count": count, "logical": total,
        "by_category": group_sizes(items, "category"), "by_department": group_sizes(items, "department"),
        "by_type": group_sizes(items, "type"),
        "duplicate": breakdown(duplicates), "copies": breakdown(copies),
        "reserve": breakdown({x["id"] for x in items if x["kind"] == "reserve"}),
        "derived": breakdown({x["id"] for x in items if x["kind"] == "derived"}),
        "dark": breakdown(dark), "expired": breakdown(expired), "waste": breakdown(waste),
        "access_coverage": rate(sum(d is not None for d in access.values()), count),
        "mean_age": mean(ages) if ages else None, "max_age": max(ages) if ages else None,
        "compression": rate(compression, measured_size) if measured_size else None,
        "compression_coverage": rate(measured_size, total),
        "compression_factor": (measured_size / sum(x["compressed"] for x in measured)
                               if measured_size and sum(x["compressed"] for x in measured) else None),
        "quality": {label: {"count": len(ids), "share": rate(len(ids), count)}
                    for label, ids in (("missing", missing), ("invalid", invalid),
                                       ("anomalous", anomalous), ("any", quality_flags))},
        "methods": {key: allocation(items, key, cold, waste, deletion, archive, cfg, other_parts)
                    for key in METHODS},
        "flags": flags, "versions": [sorted(x["name"] for x in group) for group in versions
                                     if len({x["version"].casefold() for x in group}) > 1],
        "keepers": keepers,
        "delete_ids": sorted(deletion), "archive_ids": sorted(archive),
        "cold_bytes": size_of(cold),
    }
