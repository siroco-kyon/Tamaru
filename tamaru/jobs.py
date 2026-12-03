"""A single background collector with durable daily scheduling and atomic publication."""

from __future__ import annotations

import contextlib
import datetime as dt
import threading
import time
from zoneinfo import ZoneInfo
from .inventory import Inventory, ScanLock, is_link
from .retention import RetentionService


DEFAULT_SCHEDULE = {"enabled": True, "time": "02:00", "timezone": "Asia/Tokyo"}


class Collector:
    def __init__(self, inventory, store):
        self.inventory = inventory
        self.store = store
        self.lock = threading.RLock()
        self.running = False
        self.thread = None
        self.current = None
        self.stop = threading.Event()
        self.error = ""
        self.scheduler = None
        self.storage_warning = ""
        self.retention = RetentionService(inventory, store)

    def recover(self):
        try:
            with ScanLock(self.inventory.state / "scan.lock"):
                previous = self.store.get("last_job")
                if previous and previous.get("status") == "実行中":
                    previous.update(status="中断", finished=time.time())
                    self.store.put("last_job", previous)
                    if previous.get("reason") == "daily":
                        self.store.put("daily_key", None)
                self._discard_staging()
        except RuntimeError:
            self.storage_warning = (
                "別の収集が実行中のため、一時DBの整理を保留しました。"
            )

    def _discard_staging(self):
        """Remove only our disposable database, after all its connections close."""
        folder = self.inventory.state / "staging"
        self.storage_warning = ""
        try:
            if not folder.exists():
                return
            if (
                is_link(folder.lstat())
                or folder.resolve().parent != self.inventory.state.resolve()
            ):
                raise ValueError("一時DBの保存先が通常のフォルダではありません。")
            with ScanLock(folder / "scan.lock"):
                for suffix in ("-wal", "-shm", "-journal", ""):
                    (folder / ("inventory.sqlite3" + suffix)).unlink(missing_ok=True)
        except (OSError, RuntimeError, ValueError) as exc:
            self.storage_warning = "一時DBの整理を保留しました: " + str(exc)

    def status(self):
        with self.lock:
            progress = (
                self.current.progress.copy()
                if self.current
                else {"files": 0, "current": ""}
            )
            return {
                "running": self.running,
                "files": progress.get("files", 0),
                "current": progress.get("current", ""),
                "message": progress.get("message")
                if self.running
                else (self.error or "待機中"),
                "last_job": self.store.get("last_job"),
                "schedule": self.store.get("schedule", DEFAULT_SCHEDULE),
                "storage_warning": self.storage_warning,
            }

    def _prepare_job(self, actor, reason, daily_key=None):
        """Caller holds self.lock; shared by background and one-shot collection."""
        if self.running:
            return None
        if not self.inventory.config()["targets"]:
            raise ValueError("対象フォルダを設定してください。")
        if daily_key and self.store.get("daily_key") == daily_key:
            return None
        job = {
            "actor": actor,
            "reason": reason,
            "started": time.time(),
            "status": "実行中",
        }
        self.store.put("last_job", job)
        if daily_key:
            self.store.put("daily_key", daily_key)
        self.store.audit(actor, "scan_requested", reason)
        self.running = True
        self.error = ""
        return job

    def collect_once(self, actor="task-scheduler"):
        """Collect synchronously without a web server or a scheduler thread."""
        # Take the process lock before changing last_job. A rejected task must
        # not overwrite the status of a collection running in the web process.
        with ScanLock(self.inventory.state / "scan.lock"):
            with self.lock:
                job = self._prepare_job(actor, "task")
                if job is None:
                    raise RuntimeError("収集は既に実行中です。")
            self._run(job, lock_held=True)
        return job

    def request(self, actor, reason="manual", daily_key=None):
        with self.lock:
            job = self._prepare_job(actor, reason, daily_key)
            if job is None:
                return False
            self.thread = threading.Thread(
                target=self._run, args=(job,), name="tamaru-collector", daemon=False
            )
            self.thread.start()
            return True

    def _run(self, job, *, lock_held=False):
        try:
            with (
                contextlib.nullcontext()
                if lock_held
                else ScanLock(self.inventory.state / "scan.lock"),
                contextlib.ExitStack() as cleanup,
            ):
                cleanup.callback(self._discard_staging)
                staging_path = self.inventory.state / "staging"
                staging_path.mkdir(exist_ok=True)
                if (
                    is_link(staging_path.lstat())
                    or staging_path.resolve().parent != self.inventory.state.resolve()
                ):
                    raise ValueError("一時DBの保存先が通常のフォルダではありません。")
                staging = Inventory(staging_path)
                with (
                    contextlib.closing(self.inventory.connect()) as source,
                    contextlib.closing(staging.connect()) as dest,
                ):
                    source.backup(dest)
                staging.save_targets(self.inventory.config()["targets"])
                with self.lock:
                    self.current = staging
                complete = staging.scan()
                # SQLite backup publishes one transaction. Existing readers keep their prior snapshot.
                with (
                    contextlib.closing(staging.connect()) as source,
                    contextlib.closing(self.inventory.connect()) as dest,
                ):
                    source.backup(dest)
                job.update(
                    status="完了" if complete else "一部未確認", finished=time.time()
                )
                self.store.audit(job["actor"], "scan_finished", job["status"])
                self._evaluate_retention(job)
        except Exception as exc:
            job.update(status="失敗", finished=time.time(), error=str(exc))
            self.store.audit(job["actor"], "scan_failed", str(exc))
        finally:
            try:
                self.store.put("last_job", job)
            finally:
                with self.lock:
                    self.error = job.get("error", job["status"])
                    self.running = False
                    self.current = None

    def _evaluate_retention(self, job):
        """Retention rule check (and auto deletion). Never fails the collection."""
        try:
            self.retention.after_collection(
                job["actor"], lock_held=True, complete=job["status"] == "完了"
            )
        except Exception as exc:
            self.store.audit(job["actor"], "retention_failed", str(exc))

    def tick(self, now=None):
        schedule = self.store.get("schedule", DEFAULT_SCHEDULE)
        if not schedule["enabled"] or not self.inventory.config()["targets"]:
            return False
        local = (now or dt.datetime.now(dt.timezone.utc)).astimezone(
            ZoneInfo(schedule["timezone"])
        )
        hour, minute = map(int, schedule["time"].split(":"))
        if (local.hour, local.minute) < (hour, minute):
            return False
        return self.request("scheduler", "daily", local.date().isoformat())

    def start(self):
        def loop():
            while not self.stop.is_set():
                try:
                    self.tick()
                except Exception as exc:
                    self.error = "定期収集の受付失敗: " + str(exc)
                self.stop.wait(30)

        self.scheduler = threading.Thread(
            target=loop, name="tamaru-scheduler", daemon=True
        )
        self.scheduler.start()

    def close(self):
        self.stop.set()
        if self.scheduler:
            self.scheduler.join(timeout=2)
        if self.thread:
            self.thread.join()
