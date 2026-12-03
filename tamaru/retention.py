"""Retention rule, candidate listing, nightly alert and optional auto deletion.

"alert" never moves or deletes watched files. When a rule is enabled the file
identity is recorded after each collection. "quarantine" moves files
whose identity was unchanged for the whole retention period into the
quarantine folder (keeping the folder layout) and never purges them. "auto"
additionally purges quarantined files 7 days later. Both move files
whose identity was unchanged for the whole retention period into the
quarantine folder (within per-run limits) and purges them 7 days later.
"""

from __future__ import annotations

import contextlib
import csv
import fnmatch
import io
import math
import os
import sqlite3
import time

from .inventory import DAY, path_key, stamp, unmodified_days
from ._retention_engine import (
    FRESHNESS_SECONDS,
    MIN_RETENTION_DAYS,
    RetentionPolicy,
    _IdentityObserver,
    _RetentionEngine,
)
from ._retention_files import UnsafeRetentionOperation

MAX_RETENTION_DAYS = 3650
MODES = ("off", "alert", "quarantine", "auto")
MOVING_MODES = ("quarantine", "auto")
# Auto mode stops (alert only) when candidates jump this much since last night.
SURGE_FACTOR = 3
SURGE_MINIMUM = 100
BASES = ("first_seen", "modified")
DEFAULT_RULE = {
    "mode": "off",
    "basis": "first_seen",
    "days": 30,
    "excluded_roots": [],
    "exclude_patterns": [],
    "quarantine": "",
}
CONFIRMED = "f.present=1 AND f.seen_run=r.latest_run AND r.status IN ('完了','一部未確認')"


def validate_rule(rule):
    if not isinstance(rule, dict) or set(rule) - set(DEFAULT_RULE):
        raise ValueError("削除ルールの項目が正しくありません。")
    clean = {**DEFAULT_RULE, **rule}
    if clean["mode"] not in MODES:
        raise ValueError("削除ルールの動作は「無効」「アラートのみ」「退避のみ」「自動削除」から指定してください。")
    if clean["basis"] not in BASES:
        raise ValueError("日数の基準が正しくありません。")
    days = clean["days"]
    if (
        isinstance(days, bool)
        or not isinstance(days, int)
        or not MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS
    ):
        raise ValueError(
            f"日数は{MIN_RETENTION_DAYS}〜{MAX_RETENTION_DAYS}の整数で指定してください。"
        )
    for name, limit in (("excluded_roots", 100), ("exclude_patterns", 100)):
        values = clean[name]
        if (
            not isinstance(values, list)
            or len(values) > limit
            or any(not isinstance(v, str) or len(v) > 1000 for v in values)
        ):
            raise ValueError("除外の指定は100件以内・1件1000文字以内にしてください。")
    clean["excluded_roots"] = sorted(
        {path_key(v.strip()) for v in clean["excluded_roots"] if v.strip()}
    )
    clean["exclude_patterns"] = list(
        dict.fromkeys(v.strip() for v in clean["exclude_patterns"] if v.strip())
    )
    quarantine = clean["quarantine"]
    if not isinstance(quarantine, str) or len(quarantine) > 1000:
        raise ValueError("退避先が正しくありません。")
    clean["quarantine"] = os.path.normpath(quarantine.strip()) if quarantine.strip() else ""
    if clean["quarantine"] and not os.path.isabs(clean["quarantine"]):
        raise ValueError("退避先は絶対パスで指定してください。")
    if clean["mode"] in MOVING_MODES and not clean["quarantine"]:
        raise ValueError("退避のみ・自動削除には退避先のフォルダを指定してください。")
    return clean


def basis_label(rule):
    base = "検知から" if rule["basis"] == "first_seen" else "最終更新から"
    return f"{base}{rule['days']}日超"


class RetentionService:
    def __init__(self, inventory, store, *, clock=time.time, observer_factory=None):
        self.inventory = inventory
        self.store = store
        self.clock = clock
        self.observer_factory = observer_factory or (
            lambda: _IdentityObserver(inventory, clock=clock)
        )

    # Settings -------------------------------------------------------------
    def rule(self):
        stored = self.store.get("retention_rule")
        if not stored:
            return dict(DEFAULT_RULE)
        try:
            return validate_rule(stored)
        except ValueError:
            return dict(DEFAULT_RULE)

    def _engine(self, rule):
        return _RetentionEngine(
            self.inventory,
            self.store,
            rule["quarantine"],
            policy=RetentionPolicy(
                retention_days=rule["days"],
                check_first_seen=rule["basis"] == "first_seen",
            ),
            clock=self.clock,
        )

    def save_rule(self, rule, actor):
        clean = validate_rule(rule)
        if clean["mode"] in MOVING_MODES:
            # Fail early: Windows only, absolute, no overlap with targets/tool/links.
            try:
                self._engine(clean)
            except UnsafeRetentionOperation as exc:
                raise ValueError(str(exc)) from None
        self.store.put("retention_rule", clean)
        self.store.audit(actor, "retention_rule_changed", basis_label(clean) + " / " + clean["mode"])
        if clean["mode"] == "off":
            self.store.put("retention_alert", None)
        else:
            self.evaluate(observation=self.store.get("retention_alert") or {})
        return clean

    def alert(self):
        rule = self.rule()
        if rule["mode"] == "off":
            return None
        alert = self.store.get("retention_alert")
        return {**alert, "rule": rule, "label": basis_label(rule)} if alert else None

    # Candidate query -------------------------------------------------------
    @contextlib.contextmanager
    def _connect(self):
        db = self.inventory.connect()
        try:
            observations = self.inventory.state / "retention.sqlite3"
            if observations.exists():
                db.execute("ATTACH DATABASE ? AS ret", (str(observations),))
            else:
                db.execute("ATTACH DATABASE ':memory:' AS ret")
                db.execute(
                    "CREATE TABLE ret.observations(root_id INTEGER,key TEXT,stable_since REAL,observed REAL)"
                )
            ledger = db.execute(
                "SELECT 1 FROM ret.sqlite_master WHERE type='table' AND name='quarantine_files'"
            ).fetchone()
            # Files already moved stay "present" in the inventory until the next collection.
            db.execute(
                "CREATE TEMP VIEW moved AS SELECT original_path AS path,moved FROM ret.quarantine_files WHERE status<>'review'"
                if ledger
                else "CREATE TEMP VIEW moved AS SELECT NULL AS path,NULL AS moved WHERE 0"
            )
            yield db
        finally:
            db.close()

    def _where(self, db, rule, now, params=None):
        params = params or {}
        roots = [
            r["id"]
            for r in self.inventory.selected_roots(db)
            if path_key(r["path"]) not in set(rule["excluded_roots"])
        ]
        clause = (
            CONFIRMED
            + " AND f.root_id IN ("
            + (",".join("?" for _ in roots) or "NULL")
            + ")"
        )
        values = list(roots)
        clause += " AND NOT EXISTS(SELECT 1 FROM moved m WHERE m.path=f.path AND m.moved>=f.last_seen)"
        if rule["basis"] == "first_seen":
            clause += " AND f.first_seen<=?"
            values.append(now - rule["days"] * DAY)
        else:
            clause += " AND f.mtime_ns<=?"
            values.append(int((now - rule["days"] * DAY) * 1_000_000_000))
        patterns = [os.path.normcase(p) for p in rule["exclude_patterns"]]
        if patterns:
            db.create_function(
                "tamaru_excluded",
                1,
                lambda path: int(
                    any(fnmatch.fnmatchcase(os.path.normcase(path), p) for p in patterns)
                ),
                deterministic=True,
            )
            clause += " AND tamaru_excluded(f.path)=0"
        if params.get("root"):
            clause += " AND f.root_id=?"
            values.append(int(params["root"]))
        query = params.get("q", "").strip()
        if query:
            clause += " AND instr(lower(f.path),lower(?))>0"
            values.append(query)
        return clause, values

    def _eligible_since(self, rule):
        if rule["basis"] == "first_seen":
            return f"f.first_seen+{rule['days'] * DAY}"
        return f"f.mtime_ns/1000000000.0+{rule['days'] * DAY}"

    def _decorate(self, row, rule, now):
        row["age"] = max(0, int((now - row["first_seen"]) / DAY))
        row["unmodified_days"] = unmodified_days(row, now)
        row["over_days"] = max(0, int((now - row["eligible_since"]) / DAY))
        needed = rule["days"] * DAY
        if row["observed"] is None or row["observed"] < now - FRESHNESS_SECONDS:
            row["identity"] = "unobserved"
            row["identity_days_left"] = None
        elif row["stable_since"] <= now - needed:
            row["identity"] = "ready"
            row["identity_days_left"] = 0
        else:
            row["identity"] = "observing"
            row["identity_days_left"] = max(
                1, math.ceil((row["stable_since"] + needed - now) / DAY)
            )
        return row

    def candidates(self, params, now=None):
        now = self.clock() if now is None else now
        rule = self.rule()
        page = max(1, min(10000000, int(params.get("page", "1") or 1)))
        limit = max(10, min(200, int(params.get("limit", "100") or 100)))
        order = {
            "size": "f.size DESC,f.path",
            "age": "eligible_since,f.path",
            "path": "f.path",
            "modified_oldest": "f.mtime_ns,f.path",
            "modified_newest": "f.mtime_ns DESC,f.path",
        }.get(params.get("sort"), "f.size DESC,f.path")
        with self._connect() as db:
            db.execute("BEGIN")
            clause, args = self._where(db, rule, now, params)
            totals = dict(
                db.execute(
                    f"SELECT count(*) AS count,coalesce(sum(f.size),0) AS bytes FROM files f JOIN roots r ON r.id=f.root_id WHERE {clause}",
                    args,
                ).fetchone()
            )
            rows = [
                self._decorate(dict(row), rule, now)
                for row in db.execute(
                    f"""SELECT f.*,r.path AS root_path,'確認済み' AS status,
                    {self._eligible_since(rule)} AS eligible_since,
                    o.stable_since,o.observed
                    FROM files f JOIN roots r ON r.id=f.root_id
                    LEFT JOIN ret.observations o ON o.root_id=f.root_id AND o.key=f.key
                    WHERE {clause} ORDER BY {order} LIMIT ? OFFSET ?""",
                    [*args, limit, (page - 1) * limit],
                )
            ]
        return {
            "rows": rows,
            "count": totals["count"],
            "bytes": totals["bytes"],
            "page": page,
            "limit": limit,
            "rule": rule,
            "label": basis_label(rule),
        }

    def csv_chunks(self, params):
        now = self.clock()
        rule = self.rule()
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)

        def line(values):
            buffer.seek(0)
            buffer.truncate(0)
            writer.writerow(
                [
                    ("'" + v)
                    if isinstance(v, str)
                    and (
                        v.lstrip().startswith(("=", "+", "-", "@"))
                        or v.startswith(("\t", "\r", "\n"))
                    )
                    else v
                    for v in values
                ]
            )
            return buffer.getvalue().encode("utf-8")

        labels = {"ready": "確認済み", "observing": "確認中", "unobserved": "未観測"}
        yield b"\xef\xbb\xbf"
        yield line(
            [
                "対象フォルダ",
                "ファイルの場所",
                "ファイル名",
                "容量(bytes)",
                "滞留日数",
                "未更新日数",
                "ルール超過日数",
                "初回検出日時",
                "元の更新日時",
                "同一性の確認",
                "確認完了までの日数",
            ]
        )
        with self._connect() as db:
            db.execute("BEGIN")
            clause, args = self._where(db, rule, now, params)
            cursor = db.execute(
                f"""SELECT f.*,r.path AS root_path,'確認済み' AS status,
                {self._eligible_since(rule)} AS eligible_since,
                o.stable_since,o.observed
                FROM files f JOIN roots r ON r.id=f.root_id
                LEFT JOIN ret.observations o ON o.root_id=f.root_id AND o.key=f.key
                WHERE {clause} ORDER BY eligible_since,f.path""",
                args,
            )
            for raw in cursor:
                row = self._decorate(dict(raw), rule, now)
                yield line(
                    [
                        row["root_path"],
                        row["path"],
                        row["name"],
                        row["size"],
                        row["age"],
                        row["unmodified_days"],
                        row["over_days"],
                        stamp(row["first_seen"]),
                        stamp(row["mtime_ns"] / 1e9),
                        labels[row["identity"]],
                        row["identity_days_left"] if row["identity_days_left"] is not None else "",
                    ]
                )

    # Nightly evaluation ----------------------------------------------------
    def evaluate(self, *, observation=None, now=None):
        now = self.clock() if now is None else now
        observation = observation or {}
        rule = self.rule()
        previous = self.store.get("retention_alert") or {}
        since = previous.get("evaluated_at")
        with self._connect() as db:
            db.execute("BEGIN")
            clause, args = self._where(db, rule, now)
            row = db.execute(
                f"""SELECT count(*) AS count,coalesce(sum(f.size),0) AS bytes,
                coalesce(sum(CASE WHEN ? IS NOT NULL AND {self._eligible_since(rule)}>? THEN 1 ELSE 0 END),0) AS new_count
                FROM files f JOIN roots r ON r.id=f.root_id WHERE {clause}""",
                [since, since, *args],
            ).fetchone()
        alert = {
            "count": row["count"],
            "bytes": row["bytes"],
            "new_count": row["new_count"],
            "evaluated_at": now,
            "observed_at": observation.get("observed_at"),
            "observed_count": observation.get("observed_count"),
            "observation_error": observation.get("observation_error", ""),
            "auto": observation.get("auto", previous.get("auto")),
        }
        self.store.put("retention_alert", alert)
        return alert

    def _auto_selection(self, rule, now, policy):
        """Oldest identity-confirmed candidates within the per-run limits."""
        with self._connect() as db:
            db.execute("BEGIN")
            clause, args = self._where(db, rule, now)
            rows = db.execute(
                f"""SELECT f.root_id,f.key,f.size FROM files f JOIN roots r ON r.id=f.root_id
                JOIN ret.observations o ON o.root_id=f.root_id AND o.key=f.key
                WHERE {clause} AND r.status='完了' AND o.stable_since<=? AND o.observed>=?
                ORDER BY {self._eligible_since(rule)},f.path""",
                [*args, now - rule["days"] * DAY, now - FRESHNESS_SECONDS],
            )
            allowed, total, remaining = set(), 0, 0
            for row in rows:
                if (
                    len(allowed) >= policy.max_files
                    or total + row["size"] > policy.max_bytes
                ):
                    remaining += 1
                    continue
                allowed.add((row["root_id"], row["key"]))
                total += row["size"]
        return allowed, remaining

    def _auto_delete(self, actor, rule, previous_count, alert, *, lock_held):
        result = {"at": self.clock(), "moved": 0, "skipped": 0, "purged": 0, "purge_skipped": 0, "remaining": 0, "error": ""}
        if (
            previous_count is not None
            and alert["count"] > max(previous_count * SURGE_FACTOR, previous_count + SURGE_MINIMUM)
        ):
            result["error"] = (
                f"候補が前回の{previous_count}件から{alert['count']}件に急増したため、自動削除を見送りました。"
                "ルールと対象を確認してください。"
            )
            self.store.audit(actor, "retention_auto_skipped", result["error"])
            return result
        engine = self._engine(rule)
        if rule["mode"] == "auto":
            purge = engine.purge_due(actor, lock_held=lock_held)
            result.update(purged=purge["purged"], purge_skipped=purge["skipped"])
        allowed, result["remaining"] = self._auto_selection(rule, self.clock(), engine.policy)
        if allowed:
            plan = engine.prepare(actor, allowed=allowed, lock_held=lock_held)
            if plan["count"]:
                moved = engine.quarantine_plan(plan["id"], actor, lock_held=lock_held)
                result.update(moved=moved["moved"], skipped=moved["skipped"])
        return result

    def after_collection(self, actor, *, lock_held=False, complete=True):
        """Called by the collector after publishing a collection."""
        rule = self.rule()
        if rule["mode"] == "off":
            return None
        previous = self.store.get("retention_alert") or {}
        observation = {}
        try:
            observer = self.observer_factory()
            observation = {
                "observed_count": observer.observe(lock_held=lock_held),
                "observed_at": self.clock(),
            }
        except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
            observation = {"observation_error": str(exc)}
        alert = self.evaluate(observation=observation)
        self.store.audit(
            actor,
            "retention_evaluated",
            f"{alert['count']}件 / 新規{alert['new_count']}件",
        )
        if rule["mode"] in MOVING_MODES:
            if not complete:
                auto = {"at": self.clock(), "moved": 0, "skipped": 0, "purged": 0, "purge_skipped": 0, "remaining": 0,
                        "error": "収集に未確認の対象があったため、自動削除を見送りました。"}
            elif observation.get("observation_error"):
                auto = {"at": self.clock(), "moved": 0, "skipped": 0, "purged": 0, "purge_skipped": 0, "remaining": 0,
                        "error": "同一性を確認できなかったため、自動削除を見送りました。"}
            else:
                try:
                    auto = self._auto_delete(
                        actor, rule, previous.get("count"), alert, lock_held=lock_held
                    )
                except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
                    auto = {"at": self.clock(), "moved": 0, "skipped": 0, "purged": 0, "purge_skipped": 0, "remaining": 0,
                            "error": "自動削除を中止しました: " + str(exc)}
                    self.store.audit(actor, "retention_auto_failed", str(exc))
            alert = {**alert, "auto": auto}
            if auto["moved"] or auto["purged"]:
                # Moved files no longer count as candidates.
                alert = {**self.evaluate(observation={**observation, "auto": auto}), "new_count": alert["new_count"]}
            self.store.put("retention_alert", alert)
        return alert

    def quarantine(self):
        """Read-only view of the quarantine ledger."""
        path = self.inventory.state / "retention.sqlite3"
        if not path.exists():
            return {"rows": [], "quarantine_days": RetentionPolicy().quarantine_days, "purges": self.rule()["mode"] == "auto"}
        with contextlib.closing(sqlite3.connect(path, timeout=30)) as db:
            db.row_factory = sqlite3.Row
            exists = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='quarantine_files'"
            ).fetchone()
            rows = (
                [
                    dict(r)
                    for r in db.execute(
                        "SELECT id,original_path,path,size,moved,status,error FROM quarantine_files "
                        "WHERE status<>'purged' ORDER BY moved DESC LIMIT 1000"
                    )
                ]
                if exists
                else []
            )
        days = RetentionPolicy().quarantine_days
        for row in rows:
            row["purge_after"] = row["moved"] + days * DAY
        return {"rows": rows, "quarantine_days": days, "purges": self.rule()["mode"] == "auto"}
