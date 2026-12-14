"""
MYRO — Async SQLite Persistence Layer (aiosqlite).

Manages per-guild security configuration, trust hierarchy (Extra Owners),
granular whitelists, saved quarantine roles, lockdown channel snapshots,
and forensic incident logs.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import aiosqlite


DEFAULT_ANTINUKE_THRESHOLDS: dict[str, dict[str, int]] = {
    "ban": {"limit": 3, "window": 10},
    "kick": {"limit": 3, "window": 10},
    "channel_create": {"limit": 3, "window": 10},
    "channel_delete": {"limit": 2, "window": 10},
    "channel_update": {"limit": 4, "window": 10},
    "role_create": {"limit": 3, "window": 10},
    "role_delete": {"limit": 2, "window": 10},
    "role_update": {"limit": 4, "window": 10},
    "webhook_create": {"limit": 2, "window": 10},
    "bot_add": {"limit": 1, "window": 60},
    "guild_update": {"limit": 1, "window": 30},
}


@dataclass(slots=True)
class GuildConfig:
    """In-memory representation of a guild's security configuration."""

    guild_id: int
    prefix: str = "!"
    # Anti-Nuke
    antinuke_enabled: bool = True
    antinuke_punishment: str = "quarantine"  # quarantine | kick | ban
    antinuke_thresholds: dict[str, dict[str, int]] = field(
        default_factory=lambda: {k: dict(v) for k, v in DEFAULT_ANTINUKE_THRESHOLDS.items()}
    )
    # Anti-Raid
    antiraid_enabled: bool = True
    raid_join_limit: int = 8
    raid_join_window: int = 10
    min_account_age_days: int = 3
    suspicious_profile_action: str = "quarantine"  # quarantine | kick | alert
    verification_role_id: Optional[int] = None
    verification_channel_id: Optional[int] = None
    verification_mode: str = "modal"  # modal | oneclick
    # Auto-Mod & Threat Shield
    automod_enabled: bool = True
    automod_anti_spam: bool = True
    automod_spam_limit: int = 6
    automod_spam_window: int = 5
    automod_anti_mention: bool = True
    automod_mention_limit: int = 5
    automod_anti_invite: bool = True
    automod_anti_phishing: bool = True
    automod_perm_guard: bool = True
    # Infrastructure
    log_channel_id: Optional[int] = None
    quarantine_role_id: Optional[int] = None
    lockdown_active: bool = False


class Database:
    """Async SQLite manager with WAL mode and per-guild config caching."""

    def __init__(self, db_path: str = "data/myro.db") -> None:
        self.db_path = Path(db_path)
        self.conn: Optional[aiosqlite.Connection] = None
        self._config_cache: dict[int, GuildConfig] = {}

    async def connect(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = await aiosqlite.connect(self.db_path)
        self.conn.row_factory = aiosqlite.Row
        await self.conn.execute("PRAGMA journal_mode=WAL;")
        await self.conn.execute("PRAGMA foreign_keys=ON;")
        await self._init_schema()

    async def close(self) -> None:
        if self.conn is not None:
            await self.conn.close()
            self.conn = None

    def _require_conn(self) -> aiosqlite.Connection:
        if self.conn is None:
            raise RuntimeError("Database is not connected. Call `await db.connect()` first.")
        return self.conn

    async def _init_schema(self) -> None:
        conn = self._require_conn()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS guild_config (
                guild_id                    INTEGER PRIMARY KEY,
                prefix                      TEXT    NOT NULL DEFAULT '!',
                antinuke_enabled            INTEGER NOT NULL DEFAULT 1,
                antinuke_punishment         TEXT    NOT NULL DEFAULT 'quarantine',
                antinuke_thresholds_json    TEXT    NOT NULL DEFAULT '{}',
                antiraid_enabled            INTEGER NOT NULL DEFAULT 1,
                raid_join_limit             INTEGER NOT NULL DEFAULT 8,
                raid_join_window            INTEGER NOT NULL DEFAULT 10,
                min_account_age_days        INTEGER NOT NULL DEFAULT 3,
                suspicious_profile_action   TEXT    NOT NULL DEFAULT 'quarantine',
                verification_role_id        INTEGER,
                verification_channel_id     INTEGER,
                verification_mode           TEXT    NOT NULL DEFAULT 'modal',
                automod_enabled             INTEGER NOT NULL DEFAULT 1,
                automod_anti_spam           INTEGER NOT NULL DEFAULT 1,
                automod_spam_limit          INTEGER NOT NULL DEFAULT 6,
                automod_spam_window         INTEGER NOT NULL DEFAULT 5,
                automod_anti_mention        INTEGER NOT NULL DEFAULT 1,
                automod_mention_limit       INTEGER NOT NULL DEFAULT 5,
                automod_anti_invite         INTEGER NOT NULL DEFAULT 1,
                automod_anti_phishing       INTEGER NOT NULL DEFAULT 1,
                automod_perm_guard          INTEGER NOT NULL DEFAULT 1,
                log_channel_id              INTEGER,
                quarantine_role_id          INTEGER,
                lockdown_active             INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS extra_owners (
                guild_id    INTEGER NOT NULL,
                user_id     INTEGER NOT NULL,
                added_by    INTEGER NOT NULL,
                added_at    INTEGER NOT NULL,
                PRIMARY KEY (guild_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS whitelist (
                guild_id    INTEGER NOT NULL,
                target_id   INTEGER NOT NULL,
                target_type TEXT    NOT NULL, -- 'user' | 'role' | 'bot'
                module      TEXT    NOT NULL, -- 'global' | 'antinuke' | 'antiraid' | 'automod'
                added_by    INTEGER NOT NULL,
                added_at    INTEGER NOT NULL,
                PRIMARY KEY (guild_id, target_id, module)
            );

            CREATE TABLE IF NOT EXISTS quarantined_users (
                guild_id        INTEGER NOT NULL,
                user_id         INTEGER NOT NULL,
                saved_roles     TEXT    NOT NULL, -- JSON list of role IDs
                reason          TEXT    NOT NULL,
                moderator_id    INTEGER NOT NULL,
                quarantined_at  INTEGER NOT NULL,
                PRIMARY KEY (guild_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS lockdown_snapshots (
                guild_id        INTEGER NOT NULL,
                channel_id      INTEGER NOT NULL,
                prev_send_msgs  INTEGER, -- NULL = neutral, 0 = False, 1 = True
                locked_at       INTEGER NOT NULL,
                PRIMARY KEY (guild_id, channel_id)
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id        INTEGER NOT NULL,
                severity        TEXT    NOT NULL, -- 'critical' | 'warning' | 'info' | 'secure'
                threat_type     TEXT    NOT NULL,
                perpetrator_id  INTEGER,
                target_info     TEXT    NOT NULL,
                action_taken    TEXT    NOT NULL,
                details         TEXT    NOT NULL,
                created_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS warnings (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id        INTEGER NOT NULL,
                user_id         INTEGER NOT NULL,
                moderator_id    INTEGER NOT NULL,
                reason          TEXT    NOT NULL,
                created_at      INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_warnings_guild_user
                ON warnings (guild_id, user_id, created_at DESC);

            CREATE INDEX IF NOT EXISTS idx_incidents_guild_time
                ON incidents (guild_id, created_at DESC);
            """
        )
        # Safe migration for existing databases created before `prefix` column
        async with conn.execute("PRAGMA table_info(guild_config)") as cur:
            cols = {r["name"] for r in await cur.fetchall()}
        if "prefix" not in cols:
            await conn.execute(
                "ALTER TABLE guild_config ADD COLUMN prefix TEXT NOT NULL DEFAULT '!'"
            )
        await conn.commit()

    # ------------------------------------------------------------------
    # Guild Config
    # ------------------------------------------------------------------
    async def get_config(self, guild_id: int) -> GuildConfig:
        if guild_id in self._config_cache:
            return self._config_cache[guild_id]

        conn = self._require_conn()
        async with conn.execute(
            "SELECT * FROM guild_config WHERE guild_id = ?", (guild_id,)
        ) as cursor:
            row = await cursor.fetchone()

        if row is None:
            cfg = GuildConfig(guild_id=guild_id)
            await conn.execute(
                """
                INSERT OR IGNORE INTO guild_config (guild_id, antinuke_thresholds_json)
                VALUES (?, ?)
                """,
                (guild_id, json.dumps(DEFAULT_ANTINUKE_THRESHOLDS)),
            )
            await conn.commit()
            self._config_cache[guild_id] = cfg
            return cfg

        merged_thresholds = {k: dict(v) for k, v in DEFAULT_ANTINUKE_THRESHOLDS.items()}
        try:
            stored = json.loads(row["antinuke_thresholds_json"] or "{}")
            for key, val in stored.items():
                if isinstance(val, dict) and "limit" in val and "window" in val:
                    merged_thresholds[key] = {
                        "limit": int(val["limit"]),
                        "window": int(val["window"]),
                    }
        except (ValueError, TypeError):
            pass

        cfg = GuildConfig(
            guild_id=row["guild_id"],
            prefix=row["prefix"] or "!",
            antinuke_enabled=bool(row["antinuke_enabled"]),
            antinuke_punishment=row["antinuke_punishment"],
            antinuke_thresholds=merged_thresholds,
            antiraid_enabled=bool(row["antiraid_enabled"]),
            raid_join_limit=row["raid_join_limit"],
            raid_join_window=row["raid_join_window"],
            min_account_age_days=row["min_account_age_days"],
            suspicious_profile_action=row["suspicious_profile_action"],
            verification_role_id=row["verification_role_id"],
            verification_channel_id=row["verification_channel_id"],
            verification_mode=row["verification_mode"],
            automod_enabled=bool(row["automod_enabled"]),
            automod_anti_spam=bool(row["automod_anti_spam"]),
            automod_spam_limit=row["automod_spam_limit"],
            automod_spam_window=row["automod_spam_window"],
            automod_anti_mention=bool(row["automod_anti_mention"]),
            automod_mention_limit=row["automod_mention_limit"],
            automod_anti_invite=bool(row["automod_anti_invite"]),
            automod_anti_phishing=bool(row["automod_anti_phishing"]),
            automod_perm_guard=bool(row["automod_perm_guard"]),
            log_channel_id=row["log_channel_id"],
            quarantine_role_id=row["quarantine_role_id"],
            lockdown_active=bool(row["lockdown_active"]),
        )
        self._config_cache[guild_id] = cfg
        return cfg

    async def update_config(self, guild_id: int, **kwargs: Any) -> GuildConfig:
        """Update one or more fields in guild_config and refresh the cache."""
        cfg = await self.get_config(guild_id)
        allowed_columns = {
            "prefix",
            "antinuke_enabled",
            "antinuke_punishment",
            "antinuke_thresholds",
            "antiraid_enabled",
            "raid_join_limit",
            "raid_join_window",
            "min_account_age_days",
            "suspicious_profile_action",
            "verification_role_id",
            "verification_channel_id",
            "verification_mode",
            "automod_enabled",
            "automod_anti_spam",
            "automod_spam_limit",
            "automod_spam_window",
            "automod_anti_mention",
            "automod_mention_limit",
            "automod_anti_invite",
            "automod_anti_phishing",
            "automod_perm_guard",
            "log_channel_id",
            "quarantine_role_id",
            "lockdown_active",
        }

        assignments: list[str] = []
        values: list[Any] = []
        for key, value in kwargs.items():
            if key not in allowed_columns:
                raise ValueError(f"Unknown guild_config column: {key}")
            setattr(cfg, key, value)
            if key == "antinuke_thresholds":
                assignments.append("antinuke_thresholds_json = ?")
                values.append(json.dumps(value))
            elif isinstance(value, bool):
                assignments.append(f"{key} = ?")
                values.append(int(value))
            else:
                assignments.append(f"{key} = ?")
                values.append(value)

        if assignments:
            conn = self._require_conn()
            values.append(guild_id)
            await conn.execute(
                f"UPDATE guild_config SET {', '.join(assignments)} WHERE guild_id = ?",
                tuple(values),
            )
            await conn.commit()

        self._config_cache[guild_id] = cfg
        return cfg

    # ------------------------------------------------------------------
    # Trust Hierarchy (Extra Owners)
    # ------------------------------------------------------------------
    async def add_extra_owner(self, guild_id: int, user_id: int, added_by: int) -> None:
        conn = self._require_conn()
        await conn.execute(
            """
            INSERT OR REPLACE INTO extra_owners (guild_id, user_id, added_by, added_at)
            VALUES (?, ?, ?, ?)
            """,
            (guild_id, user_id, added_by, int(time.time())),
        )
        await conn.commit()

    async def remove_extra_owner(self, guild_id: int, user_id: int) -> bool:
        conn = self._require_conn()
        cursor = await conn.execute(
            "DELETE FROM extra_owners WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        )
        await conn.commit()
        return cursor.rowcount > 0

    async def get_extra_owners(self, guild_id: int) -> list[int]:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT user_id FROM extra_owners WHERE guild_id = ? ORDER BY added_at ASC",
            (guild_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [int(r["user_id"]) for r in rows]

    async def is_trusted_owner(self, guild_id: int, owner_id: Optional[int], user_id: int) -> bool:
        if owner_id is not None and user_id == owner_id:
            return True
        conn = self._require_conn()
        async with conn.execute(
            "SELECT 1 FROM extra_owners WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        ) as cursor:
            return await cursor.fetchone() is not None

    # ------------------------------------------------------------------
    # Whitelist
    # ------------------------------------------------------------------
    async def add_whitelist(
        self,
        guild_id: int,
        target_id: int,
        target_type: str,
        module: str,
        added_by: int,
    ) -> None:
        conn = self._require_conn()
        await conn.execute(
            """
            INSERT OR REPLACE INTO whitelist (guild_id, target_id, target_type, module, added_by, added_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (guild_id, target_id, target_type, module, added_by, int(time.time())),
        )
        await conn.commit()

    async def remove_whitelist(
        self, guild_id: int, target_id: int, module: Optional[str] = None
    ) -> int:
        conn = self._require_conn()
        if module:
            cursor = await conn.execute(
                "DELETE FROM whitelist WHERE guild_id = ? AND target_id = ? AND module = ?",
                (guild_id, target_id, module),
            )
        else:
            cursor = await conn.execute(
                "DELETE FROM whitelist WHERE guild_id = ? AND target_id = ?",
                (guild_id, target_id),
            )
        await conn.commit()
        return cursor.rowcount

    async def get_whitelist(
        self, guild_id: int, module: Optional[str] = None
    ) -> list[dict[str, Any]]:
        conn = self._require_conn()
        if module:
            query = (
                "SELECT * FROM whitelist WHERE guild_id = ? AND module IN ('global', ?) "
                "ORDER BY added_at DESC"
            )
            params: tuple[Any, ...] = (guild_id, module)
        else:
            query = "SELECT * FROM whitelist WHERE guild_id = ? ORDER BY added_at DESC"
            params = (guild_id,)
        async with conn.execute(query, params) as cursor:
            rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def is_whitelisted(
        self,
        guild_id: int,
        owner_id: Optional[int],
        user_id: int,
        role_ids: list[int],
        module: str = "antinuke",
    ) -> bool:
        """Check whether a user or any of their roles are trusted for `module`."""
        if await self.is_trusted_owner(guild_id, owner_id, user_id):
            return True

        ids_to_check = [user_id, *role_ids]
        placeholders = ",".join("?" for _ in ids_to_check)
        conn = self._require_conn()
        async with conn.execute(
            f"""
            SELECT 1 FROM whitelist
            WHERE guild_id = ?
              AND module IN ('global', ?)
              AND target_id IN ({placeholders})
            LIMIT 1
            """,
            (guild_id, module, *ids_to_check),
        ) as cursor:
            return await cursor.fetchone() is not None

    # ------------------------------------------------------------------
    # Quarantine
    # ------------------------------------------------------------------
    async def save_quarantine(
        self,
        guild_id: int,
        user_id: int,
        role_ids: list[int],
        reason: str,
        moderator_id: int,
    ) -> None:
        conn = self._require_conn()
        await conn.execute(
            """
            INSERT OR REPLACE INTO quarantined_users
                (guild_id, user_id, saved_roles, reason, moderator_id, quarantined_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (guild_id, user_id, json.dumps(role_ids), reason, moderator_id, int(time.time())),
        )
        await conn.commit()

    async def get_quarantine(self, guild_id: int, user_id: int) -> Optional[dict[str, Any]]:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT * FROM quarantined_users WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        data = dict(row)
        try:
            data["saved_roles"] = [int(r) for r in json.loads(data["saved_roles"])]
        except (ValueError, TypeError):
            data["saved_roles"] = []
        return data

    async def delete_quarantine(self, guild_id: int, user_id: int) -> bool:
        conn = self._require_conn()
        cursor = await conn.execute(
            "DELETE FROM quarantined_users WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        )
        await conn.commit()
        return cursor.rowcount > 0

    async def count_quarantined(self, guild_id: int) -> int:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT COUNT(*) AS cnt FROM quarantined_users WHERE guild_id = ?",
            (guild_id,),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Lockdown Snapshots
    # ------------------------------------------------------------------
    async def save_lockdown_snapshot(
        self, guild_id: int, channel_id: int, prev_send_msgs: Optional[bool]
    ) -> None:
        conn = self._require_conn()
        encoded = None if prev_send_msgs is None else int(prev_send_msgs)
        await conn.execute(
            """
            INSERT OR IGNORE INTO lockdown_snapshots (guild_id, channel_id, prev_send_msgs, locked_at)
            VALUES (?, ?, ?, ?)
            """,
            (guild_id, channel_id, encoded, int(time.time())),
        )
        await conn.commit()

    async def pop_lockdown_snapshot(
        self, guild_id: int, channel_id: int
    ) -> tuple[bool, Optional[bool]]:
        """Return `(found, prev_send_msgs)` and remove the snapshot row."""
        conn = self._require_conn()
        async with conn.execute(
            "SELECT prev_send_msgs FROM lockdown_snapshots WHERE guild_id = ? AND channel_id = ?",
            (guild_id, channel_id),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return False, None
        await conn.execute(
            "DELETE FROM lockdown_snapshots WHERE guild_id = ? AND channel_id = ?",
            (guild_id, channel_id),
        )
        await conn.commit()
        raw = row["prev_send_msgs"]
        return True, (None if raw is None else bool(raw))

    async def pop_all_lockdown_snapshots(self, guild_id: int) -> list[tuple[int, Optional[bool]]]:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT channel_id, prev_send_msgs FROM lockdown_snapshots WHERE guild_id = ?",
            (guild_id,),
        ) as cursor:
            rows = await cursor.fetchall()
        await conn.execute(
            "DELETE FROM lockdown_snapshots WHERE guild_id = ?", (guild_id,)
        )
        await conn.commit()
        return [
            (int(r["channel_id"]), None if r["prev_send_msgs"] is None else bool(r["prev_send_msgs"]))
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Forensic Incident Logs
    # ------------------------------------------------------------------
    async def record_incident(
        self,
        guild_id: int,
        severity: str,
        threat_type: str,
        perpetrator_id: Optional[int],
        target_info: str,
        action_taken: str,
        details: str,
    ) -> int:
        conn = self._require_conn()
        cursor = await conn.execute(
            """
            INSERT INTO incidents
                (guild_id, severity, threat_type, perpetrator_id, target_info, action_taken, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                guild_id,
                severity,
                threat_type,
                perpetrator_id,
                target_info,
                action_taken,
                details,
                int(time.time()),
            ),
        )
        await conn.commit()
        return int(cursor.lastrowid)

    async def get_recent_incidents(self, guild_id: int, limit: int = 10) -> list[dict[str, Any]]:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT * FROM incidents
            WHERE guild_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (guild_id, limit),
        ) as cursor:
            rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def count_incidents_since(self, guild_id: int, since_ts: int) -> int:
        conn = self._require_conn()
        async with conn.execute(
            "SELECT COUNT(*) AS cnt FROM incidents WHERE guild_id = ? AND created_at >= ?",
            (guild_id, since_ts),
        ) as cursor:
            row = await cursor.fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Moderation Warnings
    # ------------------------------------------------------------------
    async def add_warning(
        self, guild_id: int, user_id: int, moderator_id: int, reason: str
    ) -> int:
        conn = self._require_conn()
        cursor = await conn.execute(
            """
            INSERT INTO warnings (guild_id, user_id, moderator_id, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (guild_id, user_id, moderator_id, reason, int(time.time())),
        )
        await conn.commit()
        return int(cursor.lastrowid)

    async def get_warnings(
        self, guild_id: int, user_id: int, limit: int = 15
    ) -> list[dict[str, Any]]:
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT * FROM warnings
            WHERE guild_id = ? AND user_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (guild_id, user_id, limit),
        ) as cursor:
            rows = await cursor.fetchall()
        return [dict(r) for r in rows]

    async def clear_warnings(self, guild_id: int, user_id: int) -> int:
        conn = self._require_conn()
        cursor = await conn.execute(
            "DELETE FROM warnings WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        )
        await conn.commit()
        return cursor.rowcount
