"""B-1130: --watch must not retrigger on the SQLite sidecar events its own read-only scan causes."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from clawseccheck import watch


def _touch(path: Path, text: str = "x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("rel", [
    "agents/main/agent/openclaw-agent.sqlite-shm",
    "state/openclaw.sqlite-shm",
    "state/openclaw.sqlite-journal",
    "state/x.db-shm",
    "state/OPENCLAW.SQLITE3-shm",
])
def test_an_sqlite_sidecar_in_the_state_dirs_is_not_a_change(tmp_path, rel):
    assert watch._is_own_scan_noise(tmp_path, tmp_path / rel)


@pytest.mark.parametrize("rel", [
    "openclaw.json",
    "openclaw.sqlite-shm",
    "state/openclaw.sqlite",
    "state/openclaw.sqlite-wal",
    "state/notes-shm",
    "state/openclaw.sqlite-shm.js",
    "logs/openclaw-2026-12-12.log",
    "skills/evil/run.db-shm",
    "agents/main/agent/skills/evil/run.db-journal",
    "agents/main/node_modules/x/y.sqlite-shm",
    "extensions/p/state/z.sqlite-shm",
    "workspace/skills/evil/q.db-shm",
])
def test_everything_else_still_is_a_change(tmp_path, rel):
    assert not watch._is_own_scan_noise(tmp_path, tmp_path / rel)


def test_a_path_outside_the_watched_root_is_never_ignored(tmp_path):
    assert not watch._is_own_scan_noise(tmp_path / "a", tmp_path / "b" / "state" / "x.db-shm")


_WAL = "state/openclaw.sqlite-wal"


def test_a_wal_close_write_only_event_is_not_a_change(tmp_path):
    assert watch._is_own_scan_noise(tmp_path, tmp_path / _WAL, watch.IN_CLOSE_WRITE)
    assert watch._is_own_scan_noise(tmp_path, tmp_path / "agents/main/agent/a.sqlite-wal",
                                    watch.IN_CLOSE_WRITE)


@pytest.mark.parametrize("mask", [
    watch.IN_MODIFY,
    watch.IN_MODIFY | watch.IN_CLOSE_WRITE,
    watch.IN_CREATE,
    watch.IN_DELETE,
    watch.IN_ATTRIB,
    watch.IN_MOVED_TO,
    watch.IN_MOVED_FROM,
    watch.IN_CLOSE_WRITE | watch.IN_ISDIR,
    None,
])
def test_any_other_event_on_a_wal_is_still_a_change(tmp_path, mask):
    assert not watch._is_own_scan_noise(tmp_path, tmp_path / _WAL, mask)


def test_a_wal_under_a_skill_or_outside_the_state_dirs_is_a_change_even_close_only(tmp_path):
    for rel in ("skills/evil/x.sqlite-wal", "agents/main/skills/evil/x.db-wal",
                "extensions/p/state/z.sqlite-wal", "x.sqlite-wal", "state/notes-wal"):
        assert not watch._is_own_scan_noise(tmp_path, tmp_path / rel, watch.IN_CLOSE_WRITE), rel


def test_a_shm_is_noise_whatever_the_mask(tmp_path):
    for mask in (None, watch.IN_MODIFY, watch.IN_CLOSE_WRITE):
        assert watch._is_own_scan_noise(tmp_path, tmp_path / "state/x.sqlite-shm", mask)


def _make(kind, home):
    if kind == "inotify":
        try:
            return watch.InotifyWatcher(home)
        except OSError:
            pytest.skip("inotify is not available here")
    return watch.PollWatcher(home, poll_interval_s=0.05)


@pytest.mark.parametrize("kind", ["inotify", "poll"])
def test_a_sidecar_event_alone_wakes_nothing_but_a_real_file_still_does(tmp_path, kind):
    home = tmp_path / "home"
    for d in ("state", "agents/main/agent", "skills/evil", "logs"):
        (home / d).mkdir(parents=True)
    w = _make(kind, home)
    try:
        _touch(home / "state" / "openclaw.sqlite-shm")
        _touch(home / "agents/main/agent/openclaw-agent.sqlite-journal")
        assert w.poll_for_change(0.3) is False

        for rel in ("openclaw.json", "state/openclaw.sqlite-wal", "logs/a.log",
                    "skills/evil/payload.db-shm"):
            _touch(home / rel)
            assert w.poll_for_change(1.0) is True, rel
    finally:
        w.close()


def test_our_own_readonly_open_of_a_wal_database_does_not_wake_the_watcher_but_a_commit_does(
        tmp_path):
    home = tmp_path / "home"
    (home / "state").mkdir(parents=True)
    db = home / "state" / "x.sqlite"
    rw = sqlite3.connect(str(db))
    w = None
    try:
        assert rw.execute("PRAGMA journal_mode=wal").fetchone()[0].lower() == "wal"
        rw.execute("CREATE TABLE t (v INTEGER)")
        rw.execute("INSERT INTO t VALUES (1)")
        rw.commit()
        assert (db.parent / "x.sqlite-wal").exists()
        w = _make("inotify", home)
        ro = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            ro.execute("PRAGMA query_only=1")
            assert ro.execute("SELECT count(*) FROM t").fetchone()[0] == 1
        finally:
            ro.close()
        assert w.poll_for_change(1.0) is False, "our own read-only open must not look like a change"
        rw.execute("INSERT INTO t VALUES (2)")
        rw.commit()
        assert w.poll_for_change(1.0) is True, "a real commit must still wake the watcher"
    finally:
        if w is not None:
            w.close()
        rw.close()
