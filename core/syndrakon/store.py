"""
syndrakon.store
==============

Durable persistence for an engagement — engagements, assets, findings, alerts
and scan results — on SQLite (stdlib, no dependency). Dataclasses round-trip
to/from rows so the graph and the API can be rebuilt after a restart.

Thread-safe via a single connection guarded by a lock (the console API is
low-concurrency). Point at a file, or ``:memory:`` for tests.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

from .adapters.base import Asset, Finding, FindingStatus, Severity
from .graph.attack_surface import AttackSurfaceGraph

_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements(
  id TEXT PRIMARY KEY, allow TEXT, deny TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS assets(
  id TEXT PRIMARY KEY, engagement TEXT, kind TEXT, value TEXT, source TEXT,
  attrs TEXT, seen_at TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, engagement TEXT, title TEXT, severity TEXT, target TEXT,
  source TEXT, status TEXT, cvss REAL, cwe TEXT, evidence TEXT, remediation TEXT,
  corroborated_by TEXT, found_at TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id TEXT PRIMARY KEY, engagement TEXT, title TEXT, severity TEXT,
  detection_id TEXT, technique TEXT, entities TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS scan_results(
  id INTEGER PRIMARY KEY AUTOINCREMENT, engagement TEXT, scanner TEXT,
  target TEXT, available INTEGER, findings INTEGER, note TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, kind TEXT, title TEXT,
  severity TEXT, technique TEXT, detail TEXT, count INTEGER);
CREATE INDEX IF NOT EXISTS idx_find_eng ON findings(engagement);
CREATE INDEX IF NOT EXISTS idx_asset_eng ON assets(engagement);
CREATE INDEX IF NOT EXISTS idx_hist_ts ON history(id DESC);
"""


class Store:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    # --- engagements -------------------------------------------------------
    def save_engagement(self, scope) -> None:
        self._exec(
            "INSERT OR REPLACE INTO engagements(id,allow,deny,created_at) VALUES(?,?,?,?)",
            (scope.engagement_id, json.dumps(scope.allow), json.dumps(scope.deny),
             datetime.now().isoformat()))

    def engagements(self) -> list[dict]:
        return [dict(r) for r in self._query("SELECT * FROM engagements ORDER BY created_at DESC")]

    # --- assets ------------------------------------------------------------
    def save_asset(self, engagement: str, a: Asset) -> None:
        self._exec(
            "INSERT OR REPLACE INTO assets(id,engagement,kind,value,source,attrs,seen_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (a.id, engagement, a.kind, a.value, a.source, json.dumps(a.attrs),
             a.seen_at.isoformat()))

    def assets(self, engagement: str) -> list[Asset]:
        out = []
        for r in self._query("SELECT * FROM assets WHERE engagement=?", (engagement,)):
            a = Asset(kind=r["kind"], value=r["value"], source=r["source"],
                      attrs=json.loads(r["attrs"] or "{}"), id=r["id"])
            a.seen_at = datetime.fromisoformat(r["seen_at"])
            out.append(a)
        return out

    # --- findings ----------------------------------------------------------
    def save_finding(self, engagement: str, f: Finding) -> None:
        self._exec(
            "INSERT OR REPLACE INTO findings(id,engagement,title,severity,target,source,"
            "status,cvss,cwe,evidence,remediation,corroborated_by,found_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f.id, engagement, f.title, f.severity.name, f.target, f.source,
             f.status.value, f.cvss, f.cwe, f.evidence, f.remediation,
             json.dumps(f.corroborated_by), f.found_at.isoformat()))

    def findings(self, engagement: str) -> list[Finding]:
        out = []
        for r in self._query("SELECT * FROM findings WHERE engagement=?", (engagement,)):
            f = Finding(title=r["title"], severity=Severity[r["severity"]],
                        target=r["target"], source=r["source"],
                        status=FindingStatus(r["status"]), cvss=r["cvss"], cwe=r["cwe"],
                        evidence=r["evidence"] or "", remediation=r["remediation"] or "",
                        corroborated_by=json.loads(r["corroborated_by"] or "[]"), id=r["id"])
            f.found_at = datetime.fromisoformat(r["found_at"])
            out.append(f)
        return out

    # --- scan results ------------------------------------------------------
    def save_scan(self, engagement: str, result) -> None:
        self._exec(
            "INSERT INTO scan_results(engagement,scanner,target,available,findings,note,created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (engagement, result.scanner, result.target, int(result.available),
             len(result.findings), result.note, datetime.now().isoformat()))

    # --- graph round-trip --------------------------------------------------
    def save_graph(self, engagement: str, graph: AttackSurfaceGraph) -> None:
        for a in graph.assets.values():
            self.save_asset(engagement, a)
        for f in graph.findings.values():
            self.save_finding(engagement, f)

    def load_graph(self, engagement: str) -> AttackSurfaceGraph:
        g = AttackSurfaceGraph()
        for a in self.assets(engagement):
            g.add_asset(a)
        for f in self.findings(engagement):
            g.add_finding(f)
        return g

    def counts(self, engagement: str) -> dict:
        return self.load_graph(engagement).counts()

    # --- historique des analyses ------------------------------------------
    def add_history(self, kind: str, title: str, *, severity: str = "INFO",
                    technique: str = "", detail: str = "", count: int = 0) -> None:
        from datetime import UTC, datetime
        self._exec(
            "INSERT INTO history(ts,kind,title,severity,technique,detail,count) "
            "VALUES(?,?,?,?,?,?,?)",
            (datetime.now(UTC).isoformat(timespec="seconds"), kind, title[:160],
             severity, technique, detail[:200], int(count or 0)))

    def recent_history(self, n: int = 25) -> list[dict]:
        return [dict(r) for r in self._query(
            "SELECT * FROM history ORDER BY id DESC LIMIT ?", (n,))]

    def history_stats(self) -> dict:
        rows = self._query("SELECT severity, COUNT(*) c FROM history GROUP BY severity")
        by = {r["severity"]: r["c"] for r in rows}
        return {"total": sum(by.values()), "by_sev": by}

    # --- helpers -----------------------------------------------------------
    def _exec(self, sql: str, params=()) -> None:
        with self._lock:
            self._db.execute(sql, params)
            self._db.commit()

    def _query(self, sql: str, params=()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._db.execute(sql, params).fetchall())

    def close(self) -> None:
        self._db.close()
