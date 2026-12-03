import os
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from tamaru.inventory import DAY
from tamaru.web import create_app

PASSWORD = "test-only-password-2026"


@pytest.fixture
def setup(tmp_path):
    target = tmp_path / "share"
    target.mkdir()
    state = tmp_path / "state"
    app = create_app(
        state,
        allowed_hosts=["testserver"],
        dev_http=True,
        scheduler=False,
        testing=True,
    )
    app.state.store.create_admin("admin", "管理者", PASSWORD)
    with TestClient(app) as client:
        yield app, client, target, state


def login(client):
    token = client.get("/api/login-token").json()["token"]
    result = client.post(
        "/api/login",
        json={"username": "admin", "password": PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert result.status_code == 200, result.text
    return {"X-CSRF-Token": client.get("/api/me").json()["csrf"]}


def configure(client, target, headers):
    result = client.post(
        "/api/config",
        json={"targets": [str(target)], "enabled": False, "time": "02:00", "timezone": "Asia/Tokyo"},
        headers=headers,
    )
    assert result.status_code == 200, result.text


def rule(**changes):
    return {
        "mode": "alert",
        "basis": "first_seen",
        "days": 30,
        "excluded_roots": [],
        "exclude_patterns": [],
        **changes,
    }


def seed(target, inv, *, age_days=40):
    old = target / "部署" / "古い.txt"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"old file")
    keep = target / "保管" / "契約.pdf"
    keep.parent.mkdir(parents=True)
    keep.write_bytes(b"keep me")
    inv.scan(now=time.time() - age_days * DAY)
    fresh = target / "新しい.txt"
    fresh.write_bytes(b"new")
    stale = time.time() - 400 * DAY
    os.utime(fresh, (stale, stale))
    inv.scan(now=time.time())
    return old, keep, fresh


def test_rule_is_off_by_default_and_summary_has_no_alert(setup):
    app, client, target, state = setup
    headers = login(client)
    data = client.get("/api/retention").json()
    assert data["rule"]["mode"] == "off"
    assert data["min_days"] == 7
    assert client.get("/api/summary").json()["retention"] is None
    configure(client, target, headers)
    seed(target, app.state.inventory)
    result = client.get("/api/retention/candidates").json()
    assert result["rule"]["mode"] == "off"


def test_alert_counts_candidates_with_exclusions_and_basis(setup):
    app, client, target, state = setup
    headers = login(client)
    configure(client, target, headers)
    old, keep, fresh = seed(target, app.state.inventory)

    response = client.post("/api/retention", json=rule(), headers=headers)
    assert response.status_code == 200, response.text
    alert = client.get("/api/summary").json()["retention"]
    assert alert["count"] == 2 and alert["label"] == "検知から30日超"

    client.post(
        "/api/retention",
        json=rule(exclude_patterns=["*" + os.sep + "保管" + os.sep + "*"]),
        headers=headers,
    )
    rows = client.get("/api/retention/candidates").json()["rows"]
    assert [r["name"] for r in rows] == ["古い.txt"]
    assert rows[0]["over_days"] == 10

    client.post("/api/retention", json=rule(basis="modified", days=7), headers=headers)
    names = {r["name"] for r in client.get("/api/retention/candidates").json()["rows"]}
    assert names == {"新しい.txt"}

    client.post(
        "/api/retention",
        json=rule(excluded_roots=[str(target)]),
        headers=headers,
    )
    assert client.get("/api/retention/candidates").json()["count"] == 0
    csv = client.get("/api/retention/export").content.decode("utf-8-sig")
    assert csv.splitlines()[0].startswith("対象フォルダ,ファイルの場所")
    assert old.exists() and keep.exists() and fresh.exists()


@pytest.mark.parametrize(
    "change",
    [
        {"days": 6},
        {"days": 3651},
        {"mode": "auto"},
        {"basis": "created"},
        {"enabled": True},
    ],
)
def test_rule_validation_rejects_unsafe_values(setup, change):
    app, client, target, state = setup
    headers = login(client)
    assert client.post("/api/retention", json=rule(**change), headers=headers).status_code in (400, 422)
    assert client.get("/api/retention").json()["rule"]["mode"] == "off"


def test_rule_change_requires_csrf(setup):
    app, client, target, state = setup
    login(client)
    assert client.post("/api/retention", json=rule()).status_code == 403


def test_collection_evaluates_alert_and_never_touches_files(setup, monkeypatch):
    from tamaru._retention_engine import _RetentionEngine

    def forbidden(*args, **kwargs):
        raise AssertionError("quarantine/purge engine must stay dormant in alert mode")

    monkeypatch.setattr(_RetentionEngine, "__init__", forbidden)
    app, client, target, state = setup
    headers = login(client)
    configure(client, target, headers)
    old, keep, fresh = seed(target, app.state.inventory)
    client.post("/api/retention", json=rule(), headers=headers)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (old, keep, fresh)}

    response = client.post("/api/scan", json={}, headers=headers)
    assert response.status_code == 202
    app.state.collector.thread.join(10)

    alert = client.get("/api/summary").json()["retention"]
    assert alert["count"] == 2
    assert alert["new_count"] == 0
    actions = [r["action"] for r in app.state.store.audit_list()]
    assert "retention_evaluated" in actions
    assert not any(a.startswith("retention_move") or a.startswith("retention_purge") for a in actions)
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before} == before
    if os.name == "nt":
        assert alert["observed_count"] == 3
        rows = client.get("/api/retention/candidates").json()["rows"]
        assert {r["identity"] for r in rows} == {"observing"}
        assert {r["identity_days_left"] for r in rows} == {30}
        with sqlite3.connect(state / "retention.sqlite3") as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        # Observation only: no deletion plans or quarantine ledger yet.
        assert tables == {"observations"}
    else:
        assert alert["observation_error"]


def test_observer_failure_does_not_fail_collection(setup, monkeypatch):
    app, client, target, state = setup
    headers = login(client)
    configure(client, target, headers)
    seed(target, app.state.inventory)
    client.post("/api/retention", json=rule(), headers=headers)

    def broken():
        raise RuntimeError("observer unavailable")

    monkeypatch.setattr(app.state.collector.retention, "observer_factory", broken)
    client.post("/api/scan", json={}, headers=headers)
    app.state.collector.thread.join(10)
    assert app.state.store.get("last_job")["status"] == "完了"
    alert = client.get("/api/summary").json()["retention"]
    assert alert["observation_error"] == "observer unavailable"
    assert alert["count"] == 2


def test_new_count_reports_files_that_crossed_since_last_evaluation(setup):
    app, client, target, state = setup
    headers = login(client)
    configure(client, target, headers)
    seed(target, app.state.inventory)
    client.post("/api/retention", json=rule(days=45), headers=headers)
    retention = app.state.collector.retention
    assert retention.alert()["count"] == 0
    later = retention.evaluate(now=time.time() + 6 * DAY)
    assert later["count"] == 2 and later["new_count"] == 2


# Auto mode ------------------------------------------------------------------

from tamaru.retention import RetentionService  # noqa: E402

windows_only = pytest.mark.skipif(
    os.name != "nt", reason="退避・完全削除の内部バックエンドはWindows専用"
)


def auto_rule(quarantine, **changes):
    return rule(mode="auto", days=7, quarantine=str(quarantine), **changes)


def test_auto_requires_a_safe_quarantine(setup, tmp_path):
    app, client, target, state = setup
    headers = login(client)
    configure(client, target, headers)
    for quarantine in ("", "relative" + os.sep + "path", str(target / "inside")):
        response = client.post(
            "/api/retention", json=auto_rule(quarantine), headers=headers
        )
        assert response.status_code == 400, quarantine
    assert client.get("/api/retention").json()["rule"]["mode"] == "off"
    if os.name != "nt":
        response = client.post(
            "/api/retention", json=auto_rule(tmp_path / "q"), headers=headers
        )
        assert response.status_code == 400


class World:
    def __init__(self, tmp_path):
        from tamaru.inventory import Inventory
        from tamaru.security import Store

        self.target = tmp_path / "share"
        self.target.mkdir()
        self.quarantine = tmp_path / "quarantine"
        self.inventory = Inventory(tmp_path / "state")
        self.inventory.save_targets([str(self.target)])
        self.store = Store(self.inventory.state)
        self.clock = [time.time()]
        self.service = RetentionService(
            self.inventory, self.store, clock=lambda: self.clock[0]
        )

    def day(self, count=1):
        for _ in range(count):
            self.clock[0] += DAY
            self.collect()

    def collect(self):
        complete = self.inventory.scan(now=self.clock[0])
        return self.service.after_collection("scheduler", complete=complete)


@windows_only
def test_auto_moves_after_identity_period_and_purges_after_seven_days(tmp_path):
    w = World(tmp_path)
    old = w.target / "部署" / "古い.txt"
    old.parent.mkdir()
    old.write_bytes(b"old")
    keep = w.target / "保管" / "契約.pdf"
    keep.parent.mkdir()
    keep.write_bytes(b"keep")
    w.inventory.scan(now=w.clock[0])
    w.service.save_rule(
        auto_rule(w.quarantine, exclude_patterns=["*" + os.sep + "保管" + os.sep + "*"]), "admin"
    )
    alert = w.collect()
    assert alert["auto"]["moved"] == 0 and old.exists()

    w.day(6)
    assert old.exists(), "identity must be stable for the full 7 days"
    w.day()
    alert = w.service.store.get("retention_alert")
    assert alert["auto"]["moved"] == 1
    assert not old.exists() and keep.exists()
    held = w.service.quarantine()["rows"]
    assert [r["status"] for r in held] == ["held"]
    assert held[0]["original_path"] == str(old)
    day = time.strftime("%Y-%m-%d", time.localtime(w.clock[0]))
    assert held[0]["path"] == str(w.quarantine / day / "share" / "部署" / "古い.txt")
    assert open(held[0]["path"], "rb").read() == b"old"
    assert alert["count"] == 0

    w.day(6)
    assert w.service.quarantine()["rows"], "kept for 7 days"
    w.day()
    assert w.service.store.get("retention_alert")["auto"]["purged"] == 1
    assert w.service.quarantine()["rows"] == []
    assert not os.path.exists(held[0]["path"])
    actions = [r["action"] for r in w.store.audit_list()]
    assert "retention_moved" in actions and "retention_purged" in actions


@windows_only
def test_auto_modified_basis_still_waits_for_identity(tmp_path):
    w = World(tmp_path)
    old = w.target / "古い更新.txt"
    old.write_bytes(b"x")
    stale = w.clock[0] - 400 * DAY
    os.utime(old, (stale, stale))
    w.inventory.scan(now=w.clock[0])
    w.service.save_rule(auto_rule(w.quarantine, basis="modified"), "admin")
    assert w.collect()["count"] == 1
    w.day(6)
    assert old.exists()
    w.day()
    assert not old.exists()


@windows_only
def test_auto_respects_limits_and_skips_incomplete_or_surging_runs(tmp_path, monkeypatch):
    from tamaru import retention as module
    from tamaru._retention_engine import RetentionPolicy

    w = World(tmp_path)
    for i in range(3):
        (w.target / f"f{i}.txt").write_bytes(b"x" * (i + 1))
    w.inventory.scan(now=w.clock[0])
    w.service.save_rule(auto_rule(w.quarantine), "admin")
    w.collect()
    w.day(6)

    monkeypatch.setattr(
        module, "RetentionPolicy", lambda **kw: RetentionPolicy(max_files=2, **kw)
    )
    w.clock[0] += DAY
    w.inventory.scan(now=w.clock[0])
    alert = w.service.after_collection("scheduler", complete=False)
    assert alert["auto"]["moved"] == 0 and "未確認" in alert["auto"]["error"]

    alert = w.service.after_collection("scheduler", complete=True)
    assert alert["auto"]["moved"] == 2 and alert["auto"]["remaining"] == 1
    assert sorted(p.name for p in w.target.iterdir()) == ["f2.txt"]

    # A sudden jump in candidates stops auto deletion for that run.
    w.store.put("retention_alert", {**w.store.get("retention_alert"), "count": 0})
    for i in range(150):
        (w.target / f"n{i}.txt").write_bytes(b"n")
    w.inventory.scan(now=w.clock[0] - 8 * DAY)
    alert = w.collect()
    assert alert["auto"]["moved"] == 0 and "急増" in alert["auto"]["error"]


def test_quarantine_view_is_empty_without_ledger(setup):
    app, client, target, state = setup
    login(client)
    assert client.get("/api/retention/quarantine").json()["rows"] == []


@windows_only
def test_quarantine_only_keeps_layout_and_never_purges(tmp_path):
    w = World(tmp_path)
    old = w.target / "営業部" / "2026" / "見積.xlsx"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"estimate")
    w.inventory.scan(now=w.clock[0])
    w.service.save_rule(rule(mode="quarantine", days=7, quarantine=str(w.quarantine)), "admin")
    w.collect()
    w.day(7)
    assert not old.exists()
    alert = w.service.store.get("retention_alert")
    assert alert["auto"]["moved"] == 1 and alert["auto"]["purged"] == 0
    day = time.strftime("%Y-%m-%d", time.localtime(w.clock[0]))
    kept = w.quarantine / day / "share" / "営業部" / "2026" / "見積.xlsx"
    assert kept.read_bytes() == b"estimate"
    held = w.service.quarantine()
    assert held["purges"] is False
    assert [r["path"] for r in held["rows"]] == [str(kept)]

    w.day(10)
    assert kept.exists(), "quarantine-only mode never purges"
    assert w.service.quarantine()["rows"][0]["status"] == "held"
    assert "retention_purged" not in [r["action"] for r in w.store.audit_list()]


@windows_only
def test_duplicate_target_names_get_distinct_quarantine_folders(tmp_path):
    from tamaru._retention_engine import _RetentionEngine

    w = World(tmp_path)
    a = tmp_path / "a" / "受け渡し"
    b = tmp_path / "b" / "受け渡し"
    a.mkdir(parents=True)
    b.mkdir(parents=True)
    w.inventory.save_targets([str(a), str(b)])
    engine = _RetentionEngine(w.inventory, w.store, w.quarantine)
    labels = engine._root_labels()
    assert sorted(labels.values()) == ["受け渡し_1", "受け渡し_2"]
