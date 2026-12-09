import io
import json
import os
import re
import unittest
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from redis import Redis
from sqlalchemy import select
from werkzeug.security import generate_password_hash

from ecology import backups, history
from ecology.db import Action, Asset, Audit, User
from ecology.demo import write_samples
from ecology.domain import asset_data
from ecology.web import create_app, db_scope


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "test-password-2026"
        cls.pw_hash = generate_password_hash(cls.password, method="scrypt:131072:8:1")

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.app = create_app(self.root, os.environ.get("TEST_REDIS_URL", "redis://127.0.0.1:1/0"))
        self.app.testing = True
        self.users = {}
        with self.app.app_context(), db_scope(True) as db:
            for login, role in (("owner", "owner"), ("other", "owner"), ("steward", "steward"),
                                ("admin", "admin"), ("auditor", "auditor")):
                row = User(login=login, role=role, password_hash=self.pw_hash)
                db.add(row)
                db.flush()
                self.users[login] = row.id

    def post(self, client, url, data, *, redirect=False):
        with client.session_transaction() as session:
            csrf = session["csrf"]
        return client.post(url, data={**data, "csrf": csrf}, follow_redirects=redirect)

    def login(self, name):
        client = self.app.test_client()
        self.assertEqual(client.get("/login").status_code, 200)
        answer = self.post(client, "/login", {"login": name, "password": self.password})
        self.assertEqual(answer.status_code, 302)
        self.assertEqual(client.get("/").status_code, 200)
        return client

    def new_asset(self, client, *, name="Проверка.csv", content=None, **extra):
        data = {"name": name, "size": "1024", "category": "reports", "kind": "primary",
                "department": "Тестовый отдел", "holder": "Дежурный", "type": "csv",
                "created": "2025-01-01", "modified": "2025-01-05", "accessed": "2025-02-01",
                **extra}
        if content is not None:
            data["upload"] = (io.BytesIO(content), "payload.csv")
        response = self.post(client, "/catalog/new", data)
        self.assertEqual(response.status_code, 302, response.data.decode()[:500])
        return response.location

    def test_registration_and_session(self):
        client = self.app.test_client()
        self.assertEqual(client.get("/catalog").status_code, 302)
        self.assertEqual(client.get("/register").status_code, 200)
        self.assertEqual(client.post("/register", data={"login": "new-user"}).status_code, 400)
        response = self.post(client, "/register", {"login": "new-user", "password": self.password})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context(), db_scope() as db:
            user = db.scalar(select(User).where(User.login == "new-user"))
            self.assertEqual(user.role, "owner")
            self.assertTrue(user.password_hash.startswith("scrypt:"))
            self.assertNotIn(self.password, user.password_hash)
        self.login("new-user")

    def test_inventory_query_and_roles(self):
        owner = self.login("owner")
        write_samples(self.root / "sources" / "owner" / "пример")
        args = {"relative": "пример", "department": "Тестовый отдел", "category": "reports",
                "kind": "primary"}
        scan = self.post(owner, "/sources", args)
        self.assertIn("Добавлено: 3", scan.data.decode())
        self.assertEqual(self.post(owner, "/sources", args).status_code, 200)
        self.assertEqual(self.post(owner, "/sources", {**args, "relative": "../missing"}).status_code, 400)
        self.assertEqual(self.post(owner, "/sources", {**args, "relative": "missing"}).status_code, 400)
        visible = owner.get("/catalog?q=copy&type=csv&min=1&sort=size&dir=desc").data.decode()
        self.assertIn("Найдено 1 из 3 объектов", visible)
        self.assertIn("inventory_copy.csv", visible)
        self.assertEqual(owner.get("/catalog?accessed=wrong").status_code, 400)
        self.assertEqual(owner.get("/catalog?max=1&min=100").status_code, 400)
        key = re.search(r'/catalog/([a-f0-9]{32})', visible)[1]
        outsider = self.login("other")
        self.assertEqual(outsider.get(f"/catalog/{key}").status_code, 404)
        self.assertEqual(outsider.get(f"/catalog/{key}/file").status_code, 404)
        auditor = self.login("auditor")
        self.assertEqual(auditor.get("/catalog/new").status_code, 403)
        self.assertIn("Токсичность", auditor.get("/report.csv").data.decode())
        steward = self.login("steward")
        metrics = steward.get("/findings").data.decode()
        self.assertIn("Кандидаты на удаление", metrics)
        duplicate = next(row for row in ("inventory_copy.csv", "inventory_v2.csv")
                         if re.search(rf'/catalog/[a-f0-9]{{32}}">{row}', metrics))
        key = re.search(rf'/catalog/([a-f0-9]{{32}})">{duplicate}', metrics)[1]
        self.assertEqual(self.post(steward, f"/catalog/{key}/verify", {}).status_code, 302)
        self.assertIn("Дубликат подтвержден", steward.get(f"/catalog/{key}").data.decode())

    def test_confirmed_delete_and_incremental_restore(self):
        owner = self.login("owner")
        admin = self.login("admin")
        payload = b"date,value\n2026-12-01,17\n"
        path = self.new_asset(owner, name="Регрессионный.csv", content=payload)
        self.assertEqual(owner.get(path + "/file").data, payload)
        self.assertEqual(self.post(admin, "/backups", {"kind": "full"}).status_code, 302)
        with self.app.app_context():
            full = backups.backup_list()[0]
        self.assertEqual(self.post(owner, path + "/actions",
                                   {"kind": "delete", "reason": "Тест удаления"}).status_code, 302)
        with self.app.app_context(), db_scope() as db:
            action = db.scalar(select(Action))
        self.assertEqual(self.post(admin, f"/actions/{action.id}", {"decision": "approve"}).status_code, 400)
        self.assertEqual(self.post(admin, f"/actions/{action.id}",
                                   {"decision": "approve", "confirm": "yes"}).status_code, 302)
        self.assertEqual(owner.get(path).status_code, 404)
        second = self.new_asset(owner, name="После полной.csv", content=payload + b"2026-12-02,19\n")
        self.assertEqual(self.post(admin, "/backups", {"kind": "incremental"}).status_code, 302)
        with self.app.app_context():
            latest = backups.backup_list()[0]
            state, chain = backups.read_chain(latest)
            self.assertEqual(len(chain), 2)
            self.assertEqual(list(state["assets"]), [second.rsplit("/", 1)[1]])
            self.assertEqual(chain[0]["assets"]["remove"], [path.rsplit("/", 1)[1]])
        self.assertEqual(self.post(admin, f"/backups/{full}",
                                   {"operation": "restore", "confirm": "yes"}).status_code, 302)
        self.assertEqual(owner.get(path + "/file").data, payload)
        answer = self.post(admin, f"/backups/{latest}",
                           {"operation": "verify"}, redirect=True)
        self.assertIn("Копий в цепочке: 2", answer.data.decode())
        self.assertEqual(self.post(admin, f"/backups/{latest}",
                                   {"operation": "restore", "confirm": "yes"}).status_code, 302)
        self.assertEqual(owner.get(path).status_code, 404)
        actual = owner.get(second + "/file").data
        self.assertEqual(sha256(actual).hexdigest(),
                         sha256(payload + b"2026-12-02,19\n").hexdigest())
        with self.app.app_context(), db_scope() as db:
            entry = db.scalar(select(Asset))
            self.assertNotIn("После полной".encode(), entry.metadata_token)
            self.assertNotIn(actual, entry.content_token)
            self.assertIn("Восстановление", list(db.scalars(select(Audit.event))))

    def test_damaged_backup_keeps_live_data(self):
        owner = self.login("owner")
        admin = self.login("admin")
        path = self.new_asset(owner)
        self.post(admin, "/backups", {"kind": "full"})
        with self.app.app_context():
            backup = backups.backup_list()[0]
        target = self.root / "backups" / f"{backup}.json"
        envelope = json.loads(target.read_bytes())
        envelope["sha256"] = "0" * 64
        target.write_text(json.dumps(envelope))
        answer = self.post(admin, f"/backups/{backup}", {"operation": "restore", "confirm": "yes"})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("Контрольная сумма", answer.data.decode())
        self.assertEqual(owner.get(path).status_code, 200)

    def test_automatic_archive_and_expiry_queue(self):
        owner = self.login("owner")
        admin = self.login("admin")
        content = b"header,notes\n" * 400
        path = self.new_asset(owner, content=content, created="2020-01-01",
                              accessed="2020-01-10", modified="2020-01-05")
        self.assertEqual(self.post(admin, "/retention/run", {}).status_code, 302)
        self.assertEqual(self.post(admin, "/retention/run", {}).status_code, 302)
        with self.app.app_context(), db_scope() as db:
            items = list(db.scalars(select(Asset)))
            self.assertEqual(len(items), 1)
            self.assertTrue(asset_data(items[0])["archived"])
            self.assertEqual(asset_data(items[0])["encoding"], "gzip")
            self.assertLess(len(items[0].content_token), len(content))
            requests = list(db.scalars(select(Action)))
            self.assertEqual([(x.kind, x.status) for x in requests], [("delete", "pending")])
        self.assertEqual(owner.get(path).status_code, 200)
        self.assertEqual(owner.get(path + "/file").data, content)
        self.assertEqual(self.post(admin, "/backups", {"kind": "full"}).status_code, 302)
        with self.app.app_context():
            key = backups.backup_list()[0]
        self.assertEqual(self.post(admin, f"/backups/{key}", {"operation": "verify"}).status_code, 302)

    def test_role_change_and_edit_revision_check(self):
        owner = self.login("owner")
        admin = self.login("admin")
        path = self.new_asset(owner, name="Объект <учет>")
        self.assertIn("Объект &lt;учет&gt;", owner.get(path).data.decode())
        fields = {"name": "Изменен", "size": "10", "category": "reports", "kind": "primary",
                  "revision": "1"}
        self.assertEqual(self.post(owner, path + "/edit", fields).status_code, 302)
        self.assertEqual(self.post(owner, path + "/edit", fields).status_code, 400)
        self.assertEqual(self.post(admin, "/users", {"id": self.users["owner"], "role": "auditor"}).status_code, 302)
        self.assertEqual(owner.get("/catalog/new").status_code, 403)
        self.assertEqual(owner.get("/audit").status_code, 200)

    @unittest.skipUnless(os.environ.get("TEST_REDIS_URL"), "нужен TEST_REDIS_URL")
    def test_snapshot_in_real_redis(self):
        owner = self.login("owner")
        self.new_asset(owner)
        self.assertEqual(self.post(owner, "/snapshots", {}).status_code, 302)
        with self.app.app_context():
            key = history.scope_key(self.users["owner"])
            redis = Redis.from_url(os.environ["TEST_REDIS_URL"])
            self.addCleanup(redis.delete, key)
            self.assertEqual(redis.llen(key), 1)
            snapshot = history.load(self.users["owner"])[0]
            self.assertEqual(snapshot["logical"], 1024)
            self.assertNotIn(b"1024", redis.lindex(key, 0))
        self.assertIn('id="index-chart"', owner.get("/").data.decode())
