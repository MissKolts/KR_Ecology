import argparse
import getpass
import json
import os
import secrets
from datetime import date
from threading import Event, Thread

from sqlalchemy import select
from werkzeug.security import generate_password_hash

from ecology import history
from ecology.db import User
from ecology.demo import DEMO_ACCOUNTS, DEMO_SETTINGS, demo_items, seed, snapshots, write_samples
from ecology.domain import DEFAULT_RULES, LOGIN, InputError, audit
from ecology.lifecycle import run_retention
from ecology.web import create_app, db_scope, today
from ecology.assessment import assess


def scheduler(app, stop, interval):
    with app.app_context():
        while not stop.wait(interval):
            try:
                with db_scope(True) as db:
                    run_retention(db, today())
            except Exception:
                app.logger.exception("Проверка сроков хранения прервалась.")


def main():
    parser = argparse.ArgumentParser(description="Система оценки распределенного хранения")
    parser.add_argument("command", choices=("serve", "admin", "demo", "experiment", "retention"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--login", default="admin")
    parser.add_argument("--date", type=date.fromisoformat)
    args = parser.parse_args()
    try:
        if args.command == "experiment":
            reference = args.date or date(2026, 12, 9)
            rows = demo_items(reference, "model")
            print(json.dumps({
                "settings": DEMO_SETTINGS, "retention": DEFAULT_RULES,
                "report": assess(rows, reference, DEMO_SETTINGS, DEFAULT_RULES),
                "series": [{k: item[k] for k in ("date", "logical", "count", "methods")}
                           for item in snapshots(rows, reference)],
                "object_names": {item["id"]: item["name"] for item in rows},
            }, ensure_ascii=False, indent=2))
            return

        app = create_app()
        with app.app_context():
            if args.command == "serve":
                interval = max(10, int(os.environ.get("ECOLOGY_RETENTION_SECONDS", "3600")))
                stop = Event()
                worker = Thread(target=scheduler, args=(app, stop, interval), daemon=True)
                worker.start()
                try:
                    app.run(host=args.host, port=args.port, use_reloader=False)
                finally:
                    stop.set()
            elif args.command == "admin":
                login = args.login.strip().lower()
                if not LOGIN.fullmatch(login):
                    raise InputError("Введите логин из 3–32 латинских букв или цифр.")
                password = getpass.getpass("Пароль администратора (от 12 символов): ")
                if not 12 <= len(password) <= 128:
                    raise InputError("Пароль должен содержать от 12 до 128 символов.")
                with db_scope(True) as db:
                    if db.scalar(select(User).where(User.login == login)):
                        raise InputError("Этот логин уже занят.")
                    db.add(User(login=login, role="admin",
                                password_hash=generate_password_hash(password, method="scrypt:131072:8:1")))
                    audit(db, login, "Первичная настройка администратора")
                print(f"Создан администратор {login}.")
            elif args.command == "retention":
                with db_scope(True) as db:
                    archived, queued = run_retention(db, today())
                print(f"Архивировано {archived}, заявок создано {queued}.")
            else:
                password = secrets.token_urlsafe(15)
                reference = args.date or today()
                with db_scope(True) as db:
                    accounts, rows = seed(db, password, reference)
                print("Демонстрационные логины: " + ", ".join(DEMO_ACCOUNTS))
                print(f"Пароль этих четырех локальных записей: {password}")
                write_samples(app.config["STATE"] / "sources" / "demo-owner" / "пример")
                try:
                    for report in snapshots(rows, reference):
                        for owner in (None, accounts["owner"].id):
                            history.save(report, report["date"] + "T12:00:00+00:00", owner)
                    print("Три модельных среза добавлены в Redis.")
                except InputError as exc:
                    print(exc)
    except (InputError, OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
