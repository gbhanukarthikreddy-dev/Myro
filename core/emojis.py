"""
MYRO — Centralized Custom Emoji Registry.

Swap the placeholder 18-digit snowflake IDs below with your application's
uploaded custom emoji IDs in one place.

Tip:
    In TextDisplay markdown, Discord renders `<:name:id>` directly.
    In interactive components (Buttons / SelectOptions), Discord rejects
    placeholder `000000000000000000` IDs with HTTP 400. Use
    `Emojis.component("SHIELD")` for buttons and select options so the bot
    boots cleanly with safe Unicode fallbacks until you paste real IDs.
"""

from __future__ import annotations

import re
from typing import Optional, Union

import discord

_CUSTOM_EMOJI_RE = re.compile(r"^<(a?):([a-zA-Z0-9_]+):(\d+)>$")


class Emojis:
    """Single source of truth for all MYRO visual glyphs."""

    # Core security & status glyphs
    SHIELD: str = "<:myro_shield:1581941321017331792>"
    ALERT: str = "<:myro_alert:1581941284757577778>"
    LOCK: str = "<:myro_lock:1581941297982476308>"
    UNLOCK: str = "<:myro_unlock:1581941328328134736>"
    SCAN: str = "<:myro_scan:1581941315791224944>"
    ONLINE: str = "<:myro_online:1581941305783754792>"
    OFFLINE: str = "<:myro_offline:1581941303086817400>"
    TOGGLE_ON: str = "<:myro_toggle_on:1581941325807362138>"
    TOGGLE_OFF: str = "<:myro_toggle_off:1581941323542429868>"
    BAN: str = "<:myro_ban:1581941292592799796>"
    QUARANTINE: str = "<:myro_quarantine:1581941308086296609>"
    WHITELIST: str = "<:myro_whitelist:1581941333138866277>"
    LOGS: str = "<:myro_logs:1581941300477829130>"
    ARROW: str = "<:myro_arrow:1581941287731597395>"

    # Extended telemetry & module glyphs
    RAID: str = "<:myro_raid:1581941310699602041>"
    AUTOMOD: str = "<:myro_automod:1581941290252247211>"
    CROWN: str = "<:myro_crown:1581941295390261290>"
    SETTINGS: str = "<:myro_settings:1581941318454870219>"
    VERIFY: str = "<:myro_verify:1581941330714558535>"
    REFRESH: str = "<:myro_refresh:1581941313299816468>"

    # Safe Unicode fallbacks used ONLY for interactive Button / SelectOption
    # emoji fields while placeholder IDs (000000000000000000) are still set.
    _FALLBACKS: dict[str, str] = {
        "SHIELD": "🛡️",
        "ALERT": "🚨",
        "LOCK": "🔒",
        "UNLOCK": "🔓",
        "SCAN": "📡",
        "ONLINE": "🟢",
        "OFFLINE": "🔴",
        "TOGGLE_ON": "✅",
        "TOGGLE_OFF": "⛔",
        "BAN": "🔨",
        "QUARANTINE": "☣️",
        "WHITELIST": "🗝️",
        "LOGS": "📜",
        "ARROW": "▸",
        "RAID": "⚡",
        "AUTOMOD": "🤖",
        "CROWN": "👑",
        "SETTINGS": "⚙️",
        "VERIFY": "✔️",
        "REFRESH": "🔄",
    }

    @classmethod
    def is_placeholder(cls, raw: str) -> bool:
        """Return True if the emoji string still uses an all-zero placeholder ID."""
        match = _CUSTOM_EMOJI_RE.match(raw.strip())
        if not match:
            return False
        return int(match.group(3)) == 0

    @classmethod
    def text(cls, name: str) -> str:
        """Return the custom emoji string for TextDisplay markdown.

        If the emoji still has a placeholder ID (`000000000000000000`), this
        returns the Unicode fallback so Discord doesn't show broken raw tags;
        as soon as you paste a real ID, the custom emoji renders automatically.
        """
        raw = getattr(cls, name.upper(), "")
        if not raw or cls.is_placeholder(raw):
            return cls._FALLBACKS.get(name.upper(), "•")
        return raw

    @classmethod
    def component(cls, name: str) -> Optional[Union[discord.PartialEmoji, str]]:
        """Return a valid emoji object for Discord Buttons / SelectOptions."""
        raw = getattr(cls, name.upper(), "")
        if not raw or cls.is_placeholder(raw):
            return cls._FALLBACKS.get(name.upper())
        try:
            return discord.PartialEmoji.from_str(raw)
        except Exception:
            return cls._FALLBACKS.get(name.upper())

    @classmethod
    def toggle(cls, enabled: bool) -> str:
        """Return the ON/OFF text glyph for a boolean state."""
        return cls.text("TOGGLE_ON") if enabled else cls.text("TOGGLE_OFF")

    @classmethod
    def status(cls, online: bool) -> str:
        """Return the ONLINE/OFFLINE text glyph."""
        return cls.text("ONLINE") if online else cls.text("OFFLINE")
