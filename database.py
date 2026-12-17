"""SQLite persistence for container assessments and runtime events."""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("CNAPP_DATABASE", ROOT / "cnapp.db"))


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS assessments (
                container_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                image TEXT NOT NULL,
                score INTEGER NOT NULL,
                level TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                ports_json TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );
            CREATE TABLE IF NOT EXISTS runtime_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                container_id TEXT NOT NULL,
                container_name TEXT NOT NULL,
                action TEXT NOT NULL,
                attributes_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );
            CREATE INDEX IF NOT EXISTS runtime_events_created_at
                ON runtime_events(created_at);
            CREATE INDEX IF NOT EXISTS runtime_events_container_id
                ON runtime_events(container_id);
            """
        )


def save_assessment(assessment: dict[str, Any]) -> None:
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO assessments
                (container_id, name, image, score, level, findings_json, ports_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            ON CONFLICT(container_id) DO UPDATE SET
                name = excluded.name,
                image = excluded.image,
                score = excluded.score,
                level = excluded.level,
                findings_json = excluded.findings_json,
                ports_json = excluded.ports_json,
                updated_at = excluded.updated_at
            """,
            (
                assessment["container_id"],
                assessment["name"],
                assessment["image"],
                assessment["score"],
                assessment["level"],
                json.dumps(assessment["findings"]),
                json.dumps(assessment["ports"]),
            ),
        )


def record_runtime_event(
    container_id: str,
    container_name: str,
    action: str,
    attributes: dict[str, Any],
) -> None:
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO runtime_events
                (container_id, container_name, action, attributes_json)
            VALUES (?, ?, ?, ?)
            """,
            (container_id, container_name, action, json.dumps(attributes)),
        )


def get_assessments() -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM assessments ORDER BY score DESC, name"
        ).fetchall()
    return [
        {
            **dict(row),
            "findings": json.loads(row["findings_json"]),
            "ports": json.loads(row["ports_json"]),
        }
        for row in rows
    ]


def get_recent_events(limit: int = 100) -> list[dict[str, Any]]:
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT * FROM runtime_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {**dict(row), "attributes": json.loads(row["attributes_json"])}
        for row in rows
    ]


def delete_assessment(container_id: str) -> None:
    with _connect() as connection:
        connection.execute(
            "DELETE FROM assessments WHERE container_id = ?", (container_id,)
        )


def has_recent_exec(container_id: str, within_seconds: int = 300) -> bool:
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT 1 FROM runtime_events
            WHERE container_id = ?
              AND action IN ('exec_create', 'exec_start')
              AND created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)
            LIMIT 1
            """,
            (container_id, f"-{within_seconds} seconds"),
        ).fetchone()
    return row is not None
