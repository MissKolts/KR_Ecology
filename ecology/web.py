import csv
import hmac
import io
import math
import os
import secrets
from datetime import datetime, timedelta
from functools import wraps
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.fernet import Fernet, InvalidToken
from flask import (Blueprint, Flask, Response, abort, current_app, flash, g, redirect,
                   render_template, request, send_file, session, url_for)
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash

from . import backups, history
from .assessment import METHODS, WEIGHTS, assess
from .db import Action, Asset, Audit, User, connect, transaction, utc_now
from .domain import (CATEGORIES, FILE_LIMIT, KINDS, LOGIN, ROLES, InputError,
                     asset_data, assets_for, audit, day, decode_content, fernet, number, open_token,
                     parse_metadata, rules, seal, set_value, settings)
from .inventory import check_slots, file_fields, import_records, scan_folder
from .lifecycle import ACTIONS, STATUSES, decide, request_action, run_retention, save_metadata


EDITORS = ("owner", "steward")
PAGE_SIZE = 30
CONTENT_LIMIT = 80 * 1024 ** 2


def create_app(state=None, redis_url=None):
    app = Flask(__name__)
    root = Path(state or os.environ.get("ECOLOGY_STATE", "instance")).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for folder in ("sources", "backups"):
        (root / folder).mkdir(mode=0o700, exist_ok=True)
    keyfile = root / "key"
    if not keyfile.exists():
        if (root / "catalog.sqlite3").exists():
            raise RuntimeError("Ключ instance/key отсутствует. Восстановите его из отдельной копии.")
        with NamedTemporaryFile(dir=root, delete=False) as temp:
            temp.write(Fernet.generate_key())
        try:
            os.link(temp.name, keyfile)
        except FileExistsError:
            pass
        finally:
            Path(temp.name).unlink()
    key = keyfile.read_bytes().strip()
    app.config.update(
        STATE=root, SECRET_KEY=hmac.digest(key, b"ecology session v1", "sha256"),
        MAX_CONTENT_LENGTH=FILE_LIMIT + 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("ECOLOGY_HTTPS") == "1",
        REDIS_PREFIX=os.environ.get("ECOLOGY_REDIS_PREFIX", f"ecology:{sha256(key).hexdigest()[:12]}"),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    app.extensions["cipher"] = Fernet(key)
    app.extensions["sessions"] = connect(root / "catalog.sqlite3")
    address = redis_url or os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0")
    app.extensions["redis"] = Redis.from_url(address, socket_connect_timeout=.7, socket_timeout=.7,
                                            retry=Retry(NoBackoff(), 0))
    try:
        app.config["LOCAL_TIMEZONE"] = ZoneInfo(os.environ.get("ECOLOGY_TZ", "Europe/Moscow"))
    except ZoneInfoNotFoundError:
        app.config["LOCAL_TIMEZONE"] = None
    app.register_blueprint(routes)
    app.before_request(load_user_and_csrf)
    app.after_request(headers)
    app.context_processor(template_values)
    app.add_template_filter(print_size, "size")
    app.add_template_filter(print_number, "num")
    app.register_error_handler(InputError, invalid_input)
    app.register_error_handler(InvalidToken, unreadable)
    app.register_error_handler(SQLAlchemyError, unavailable)
    app.register_error_handler(OSError, unavailable)
    for status in (400, 403, 404, 405, 413, 500):
        app.register_error_handler(status, known_error)
    return app


def db_scope(write=False):
    return transaction(current_app.extensions["sessions"], write=write)


def today():
    return datetime.now(current_app.config["LOCAL_TIMEZONE"]).date()


def load_user_and_csrf():
    g.user = None
    if request.endpoint == "static":
        return
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not session.get("csrf") or not hmac.compare_digest(sent.encode(), session["csrf"].encode()):
            abort(400, "Срок действия формы истек. Откройте ее заново.")
    if "user" in session:
        with db_scope() as db:
            g.user = db.get(User, session["user"])


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    )
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


def template_values():
    return {"roles": ROLES, "categories": CATEGORIES, "kinds": KINDS,
            "methods": METHODS, "actions": ACTIONS, "statuses": STATUSES,
            "editors": EDITORS, "csrf_token": csrf_token}


def print_size(n):
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ"):
        if abs(n) < 1024 or unit == "ТиБ":
            return f"{print_number(n, 0 if unit == 'Б' else 2)} {unit}"
        n /= 1024


def print_number(value, digits=2):
    return "—" if value is None else f"{value:,.{digits}f}".replace(",", " ").replace(".", ",")


def known_error(error):
    messages = {
        400: getattr(error, "description", "Не удалось обработать форму."),
        403: "Для этого действия нужны другие права доступа.",
        404: "Страница или объект отсутствует.",
        405: "Откройте нужную страницу и воспользуйтесь ее формой.",
        413: "Файл слишком большой. Допустимый объем файла — 8 МиБ.",
        500: "Операция прервалась из-за внутренней ошибки.",
    }
    return render_template("message.html", message=messages[error.code]), error.code


def invalid_input(error):
    return render_template("message.html", message=str(error)), 400


def unreadable(_):
    return render_template("message.html", message="Проверка шифрования не прошла. Проверьте ключ и целостность данных."), 409


def unavailable(error):
    current_app.logger.error("Ошибка хранилища: %s", type(error).__name__)
    return render_template("message.html", message="Хранилище недоступно. Проверьте доступ к каталогу приложения."), 503


def allowed(*roles):
    def decorate(view):
        @wraps(view)
        def checked(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("web.login"))
            if roles and g.user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return checked
    return decorate


def get_asset(db, key):
    row = db.get(Asset, key)
    if row is None or (g.user.role == "owner" and row.owner_id != g.user.id):
        abort(404)
    return row


routes = Blueprint("web", __name__)


@routes.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_name = request.form.get("login", "").strip().lower()[:32]
        password = request.form.get("password", "")
        with db_scope() as db:
            user = db.scalar(select(User).where(User.login == login_name))
        if not user or len(password) > 128 or not check_password_hash(user.password_hash, password):
            return render_template("auth.html", mode="login", error="Проверьте логин и пароль."), 401
        with db_scope(True) as db:
            audit(db, user.login, "Вход")
        session.clear()
        session["user"] = user.id
        return redirect(url_for("web.dashboard"))
    return render_template("auth.html", mode="login")


@routes.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, password = credentials()
        hashed = generate_password_hash(password, method="scrypt:131072:8:1")
        try:
            with db_scope(True) as db:
                db.add(User(login=name, password_hash=hashed, role="owner"))
                audit(db, name, "Регистрация")
        except IntegrityError as exc:
            raise InputError("Логин уже занят.") from exc
        flash("Учетная запись создана. Войдите с выбранным паролем.")
        return redirect(url_for("web.login"))
    return render_template("auth.html", mode="register")


def credentials():
    login_name = request.form.get("login", "").strip().lower()
    password = request.form.get("password", "")
    if not LOGIN.fullmatch(login_name):
        raise InputError("Логин: от 3 до 32 латинских букв, цифр, точек, дефисов или подчеркиваний.")
    if not 12 <= len(password) <= 128:
        raise InputError("Пароль должен содержать от 12 до 128 символов.")
    return login_name, password


@routes.post("/logout")
@allowed()
def logout():
    with db_scope(True) as db:
        audit(db, g.user.login, "Выход")
    session.clear()
    return redirect(url_for("web.login"))


def report_data(db):
    cfg = settings(db)
    items = assets_for(db, g.user)
    report = assess(items, today(), cfg, rules(db))
    return items, cfg, report


@routes.get("/")
@allowed()
def dashboard():
    with db_scope() as db:
        items, cfg, report = report_data(db)
        users = 1 if g.user.role == "owner" else db.scalar(select(func.count(User.id)))
    snapshots = history.load(g.user.id if g.user.role == "owner" else None)
    return render_template("dashboard.html", report=report, cfg=cfg, users=users,
                           history=snapshots, weights=WEIGHTS)


@routes.post("/snapshots")
@allowed("owner", "steward", "admin")
def snapshot():
    with db_scope() as db:
        _, _, report = report_data(db)
    if not report["count"]:
        raise InputError("Добавьте хотя бы один объект, чтобы сохранить расчет.")
    history.save(report, utc_now(), g.user.id if g.user.role == "owner" else None)
    with db_scope(True) as db:
        audit(db, g.user.login, "Снимок оценки", report["date"])
    flash("Снимок добавлен в историю.")
    return redirect(url_for("web.dashboard"))


@routes.get("/findings")
@allowed()
def findings():
    with db_scope() as db:
        items, cfg, report = report_data(db)
    by_id = {x["id"]: x for x in items}
    keepers = {key: by_id[value]["name"] for key, value in report["keepers"].items()}
    return render_template("findings.html", report=report, cfg=cfg, records=by_id, keepers=keepers)


@routes.get("/report.csv")
@allowed("auditor", "admin")
def export_report():
    with db_scope(True) as db:
        _, cfg, report = report_data(db)
        audit(db, g.user.login, "Выгрузка отчета", report["date"])
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow(["Дата оценки", report["date"]])
    writer.writerow(["Логический объем, байт", report["logical"]])
    writer.writerow(["Объектов", report["count"]])
    writer.writerow(["Удельная стоимость, руб./ГиБ·мес.", print_number(cfg["price"])])
    writer.writerow(["Удельный расход, кВт·ч/ГиБ·мес.", print_number(cfg["energy"], 6)])
    writer.writerow(["Метод", "Физический объем, байт", "Токсичность", "Экологичность",
                     "Руб./мес.", "кВт·ч/мес.", "Избыточные или неактуальные байты",
                     "Потенциал удаления, байт", "Потенциал архива, байт",
                     "Максимальное чтение при восстановлении узла, байт"])
    for key, result in report["methods"].items():
        writer.writerow([METHODS[key], result["physical"], print_number(result["toxicity"]),
                         print_number(result["index"]), print_number(result["cost"], 4),
                         print_number(result["energy"], 6), result["waste"],
                         result["delete_saving"], result["archive_saving"], result["max_rebuild_read"]])
    writer.writerow(["Метрика", "Количество", "Доля, %", "Объем, байт"])
    for key, label in (("duplicate", "Дубликаты"), ("reserve", "Резервные копии"),
                       ("derived", "Производные копии"), ("dark", "Темные данные"),
                       ("expired", "Истекший срок")):
        row = report[key]
        writer.writerow([label, row["count"], print_number(100 * row["share"]), row["bytes"]])
    for key, label in (("missing", "Неполные поля"), ("invalid", "Нарушения правила формата"),
                       ("anomalous", "Аномалии")):
        row = report["quality"][key]
        writer.writerow([label, row["count"], print_number(100 * row["share"])])
    writer.writerow(["Сжатие gzip, коэффициент логический/сжатый", print_number(report["compression_factor"], 4)])
    writer.writerow(["Средний возраст, дней", print_number(report["mean_age"], 1)])
    writer.writerow(["Максимальный возраст, дней", print_number(report["max_age"], 0)])
    return Response("\ufeff" + out.getvalue(), content_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=storage-report.csv"})


@routes.get("/catalog")
@allowed()
def catalog():
    with db_scope() as db:
        items, _, report = report_data(db)
    q = request.args.get("q", "").strip().casefold()
    typ = request.args.get("type", "").strip().lower().lstrip(".")
    cat = request.args.get("category", "")
    minimum = request.args.get("min", "")
    maximum = request.args.get("max", "")
    accessed = request.args.get("accessed", "")
    low = number(minimum, "Размер от", 0, 100 * 1024 ** 4) if minimum else 0
    high = number(maximum, "Размер до", 0, 100 * 1024 ** 4) if maximum else 100 * 1024 ** 4
    if low > high:
        raise InputError("Нижняя граница размера больше верхней.")
    try:
        day(accessed)
    except ValueError as exc:
        raise InputError("Проверьте дату последнего обращения.") from exc
    items = [
        item for item in items
        if (not q or any(q in item[key].casefold() for key in
                         ("name", "holder", "department", "sha256", "family", "type", "source")))
        and (not typ or item["type"] == typ) and (not cat or item["category"] == cat)
        and low <= item["size"] <= high
        and (not accessed or bool(item["accessed"]) and item["accessed"] <= accessed)
    ]
    fields = {
        "name": lambda x: x["name"].casefold(), "size": lambda x: x["size"],
        "modified": lambda x: x["modified"], "accessed": lambda x: x["accessed"],
        "flags": lambda x: len(report["flags"][x["id"]]),
    }
    order = request.args.get("sort", "name")
    descending = request.args.get("dir") == "desc"
    items.sort(key=fields.get(order, fields["name"]), reverse=descending)
    pages = max(1, math.ceil(len(items) / PAGE_SIZE))
    page = min(pages, max(1, request.args.get("page", 1, type=int)))
    args = request.args.to_dict()
    args.pop("page", None)
    return render_template("catalog.html", items=items[(page - 1) * PAGE_SIZE:page * PAGE_SIZE],
                           report=report, matches=len(items), page=page, pages=pages, args=args)


@routes.get("/catalog/<key>")
@allowed()
def detail(key):
    with db_scope() as db:
        asset = get_asset(db, key)
        item = asset_data(asset)
        managed = asset.content_token is not None
        _, _, report = report_data(db)
    return render_template("detail.html", item=item, managed=managed, flags=report["flags"][key],
                           keeper=report["keepers"].get(key))


@routes.route("/catalog/new", methods=["GET", "POST"])
@routes.route("/catalog/<key>/edit", methods=["GET", "POST"])
@allowed(*EDITORS)
def edit(key=None):
    if request.method == "POST":
        upload = request.files.get("upload")
        content = None
        if upload and upload.filename and key is None:
            content = upload.read(FILE_LIMIT + 1)
            if len(content) > FILE_LIMIT:
                raise InputError("Размер файла превышает 8 МиБ.")
        with db_scope(True) as db:
            asset = get_asset(db, key) if key else None
            old = asset_data(asset) if asset else {}
            if asset and request.form.get("revision") != str(asset.revision):
                raise InputError("Объект уже изменился. Откройте свежую карточку.")
            fields = parse_metadata(request.form)
            if asset and asset.content_token is not None:
                fields.update({k: old[k] for k in ("size", "sha256")})
            elif asset and fields["size"] != old["size"]:
                old.pop("compressed", None)
            if content is not None:
                measured = file_fields(fields["name"], content)
                for field, value in measured.items():
                    if field in ("size", "sha256", "compressed") or not fields.get(field):
                        fields[field] = value
            item = {**old, **fields}
            if key is None:
                check_slots(db, 1)
                item.update(origin="upload" if content is not None else "manual", source="",
                            archived=False, duplicate_confirmed=False)
                token = fernet().encrypt(content) if content is not None else None
                check_content_limit(db, len(token) if token else 0)
                asset = Asset(owner_id=g.user.id, revision=1,
                              metadata_token=seal(item), content_token=token)
                db.add(asset)
                db.flush()
            else:
                if any(old.get(k) != item.get(k) for k in ("size", "sha256", "family", "kind",
                                                           "department", "category", "version")):
                    item["duplicate_confirmed"] = False
                save_metadata(asset, item)
            target = asset.id
            audit(db, g.user.login, "Создание" if key is None else "Редактирование",
                  f"{item['name']} · {target}")
        flash("Карточка сохранена.")
        return redirect(url_for("web.detail", key=target))
    with db_scope() as db:
        asset = get_asset(db, key) if key else None
        item = asset_data(asset) if asset else {}
        managed = asset is not None and asset.content_token is not None
    return render_template("edit.html", item=item, managed=managed, key=key)


def check_content_limit(db, additional):
    if additional and (db.scalar(select(func.coalesce(func.sum(func.length(Asset.content_token)), 0)))
                       + additional > CONTENT_LIMIT):
        raise InputError("Достигнут предел хранилища файлов. Освободите место или внесите только метаданные.")


@routes.route("/sources", methods=["GET", "POST"])
@allowed(*EDITORS)
def sources():
    root = current_app.config["STATE"] / "sources"
    if g.user.role == "owner":
        root /= g.user.login
        root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink():
        raise InputError("Каталог источников должен быть обычным каталогом.")
    if request.method == "POST":
        preset = {"category": request.form.get("category"), "kind": request.form.get("kind"),
                  "department": request.form.get("department", "").strip(),
                  "holder": request.form.get("holder", "").strip()}
        if preset["category"] not in CATEGORIES or preset["kind"] not in KINDS:
            raise InputError("Выберите категорию и роль копии.")
        if not preset["department"] or len(preset["department"]) > 80 or len(preset["holder"]) > 100:
            raise InputError("Укажите подразделение. Для владельца допускается до 100 символов.")
        rows, skipped = scan_folder(root, request.form.get("relative", "").strip(), preset)
        with db_scope(True) as db:
            created, updated = import_records(db, g.user, rows)
            db.flush()
            check_content_limit(db, 1)
        return render_template("sources.html", root=root, result=(created, updated, len(skipped)),
                               skipped=skipped[:20])
    return render_template("sources.html", root=root, result=None)


@routes.get("/catalog/<key>/file")
@allowed()
def get_file(key):
    with db_scope(True) as db:
        asset = get_asset(db, key)
        if asset.content_token is None:
            abort(404)
        item = asset_data(asset)
        content = decode_content(asset.content_token, item)
        audit(db, g.user.login, "Скачивание файла", f"{item['name']} · {key}")
    name = "".join(c for c in item["name"] if c.isprintable() and c not in "/\\") or "object.bin"
    return send_file(io.BytesIO(content), mimetype="application/octet-stream",
                     as_attachment=True, download_name=name)


@routes.post("/catalog/<key>/verify")
@allowed("steward")
def verify_duplicate(key):
    with db_scope(True) as db:
        asset = get_asset(db, key)
        item = asset_data(asset)
        _, _, report = report_data(db)
        if key not in report["keepers"]:
            raise InputError("Объект не является кандидатом на устранение дубликата.")
        item["duplicate_confirmed"] = report["keepers"][key]
        save_metadata(asset, item)
        audit(db, g.user.login, "Подтверждение дубликата", f"{item['name']} · {key}")
    flash("Совпадение подтверждено дата-стюардом.")
    return redirect(url_for("web.detail", key=key))


@routes.post("/catalog/<key>/actions")
@allowed(*EDITORS)
def asset_action(key):
    kind = request.form.get("kind", "")
    reason = request.form.get("reason", "").strip()
    if not 3 <= len(reason) <= 240:
        raise InputError("Укажите основание заявки (от 3 до 240 символов).")
    with db_scope(True) as db:
        asset = get_asset(db, key)
        request_action(db, asset_data(asset), kind, g.user.login, reason)
    flash("Заявка отправлена администратору.")
    return redirect(url_for("web.detail", key=key))


@routes.get("/actions")
@allowed("owner", "steward", "admin")
def queue():
    with db_scope() as db:
        query = select(Action).order_by(Action.created_at.desc(), Action.id.desc()).limit(300)
        if g.user.role == "owner":
            query = query.where(Action.owner_id == g.user.id)
        rows = [(row, open_token(row.description_token)) for row in db.scalars(query)]
        names = {x["id"]: x["name"] for x in assets_for(db, g.user)}
    return render_template("queue.html", rows=rows, names=names)


@routes.post("/actions/<key>")
@allowed("admin")
def decide_action(key):
    action_name = request.form.get("decision")
    if action_name not in ("approve", "deny"):
        raise InputError("Выберите решение по заявке.")
    approve = action_name == "approve"
    if approve and request.form.get("confirm") != "yes":
        raise InputError("Подтвердите выполнение действия.")
    with db_scope(True) as db:
        row = db.get(Action, key)
        if row is None:
            abort(404)
        message = decide(db, row, approve, g.user.login)
    flash(message)
    return redirect(url_for("web.queue"))


@routes.post("/retention/run")
@allowed("steward", "admin")
def retention_now():
    with db_scope(True) as db:
        archived, queued = run_retention(db, today(), g.user.login)
    flash(f"Архивировано: {archived}. Новых заявок на удаление: {queued}.")
    return redirect(url_for("web.queue"))


@routes.route("/settings", methods=["GET", "POST"])
@allowed("steward", "admin")
def parameters():
    if request.method == "POST":
        with db_scope(True) as db:
            if request.form.get("section") == "retention":
                policy = {}
                for key, category in CATEGORIES.items():
                    archive = number(request.form.get(key + "_archive"), category, 1, 36500)
                    expire = number(request.form.get(key + "_expire"), category, archive, 36500)
                    policy[key] = [archive, expire]
                set_value(db, "retention", policy)
                audit(db, g.user.login, "Правила хранения", policy)
            else:
                cfg = {
                    "budget": number(request.form.get("budget"), "Бюджет, ГиБ", .000001, 1e9, float),
                    "dark_days": number(request.form.get("dark_days"), "Период без обращений", 1, 36500),
                    "price": number(request.form.get("price"), "Стоимость", 0, 1e6, float),
                    "energy": number(request.form.get("energy"), "Энергопотребление", 0, 1e6, float),
                }
                set_value(db, "parameters", cfg)
                audit(db, g.user.login, "Параметры оценки", cfg)
        flash("Параметры сохранены.")
        return redirect(url_for("web.parameters"))
    with db_scope() as db:
        return render_template("settings.html", cfg=settings(db), policy=rules(db))


@routes.get("/backups")
@allowed("admin")
def backup_page():
    return render_template("backups.html", copies=backups.backup_list())


@routes.post("/backups")
@allowed("admin")
def backup_create():
    with db_scope(True) as db:
        key = backups.create_backup(db, request.form.get("kind", ""))
        audit(db, g.user.login, "Создание резервной копии", key)
    flash(f"Создана копия {key}.")
    return redirect(url_for("web.backup_page"))


@routes.post("/backups/<key>")
@allowed("admin")
def backup_operation(key):
    verb = request.form.get("operation")
    if verb not in {"verify", "restore"}:
        raise InputError("Выберите проверку или восстановление.")
    restore = verb == "restore"
    if restore and request.form.get("confirm") != "yes":
        raise InputError("Подтвердите замену каталога и настроек.")
    with db_scope(True) as db:
        state, chain = backups.read_chain(key)
        if restore:
            count = backups.restore(db, state)
            audit(db, g.user.login, "Восстановление", f"{key} · {count} объектов")
            message = f"Восстановлено объектов: {count}. Копий в цепочке: {len(chain)}."
        else:
            backups.verify_state(db, state)
            audit(db, g.user.login, "Проверка резервной копии", key)
            message = f"Проверка пройдена. Копий в цепочке: {len(chain)}. Объектов: {len(state['assets'])}."
    flash(message)
    return redirect(url_for("web.backup_page"))


@routes.route("/users", methods=["GET", "POST"])
@allowed("admin")
def users():
    with db_scope(request.method == "POST") as db:
        if request.method == "POST":
            user = db.get(User, request.form.get("id"))
            role = request.form.get("role")
            if user is None or role not in ROLES or user.id == g.user.id:
                raise InputError("Выберите другого пользователя и допустимую роль.")
            old_role = user.role
            user.role = role
            audit(db, g.user.login, "Изменение роли", f"{user.login}: {ROLES[old_role]} → {ROLES[role]}")
            flash("Роль изменена.")
            return redirect(url_for("web.users"))
        return render_template("users.html", users=db.scalars(select(User).order_by(User.login)).all())


@routes.get("/audit")
@allowed("auditor", "admin")
def journal():
    with db_scope() as db:
        rows = [(entry, open_token(entry.detail_token)) for entry in db.scalars(
            select(Audit).order_by(Audit.id.desc()).limit(300)
        )]
    return render_template("audit.html", rows=rows)


@routes.get("/about")
@allowed()
def about():
    return render_template("about.html")
