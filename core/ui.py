"""
MYRO — Components v2 Cyber-Defense UI Kit.

All bot responses, dashboards, alerts, and logs MUST use Discord Components v2
(`discord.ui.LayoutView`, `discord.ui.Container`, `discord.ui.Section`,
`discord.ui.TextDisplay`, `discord.ui.Separator`, `discord.ui.Thumbnail`,
and `discord.ui.ActionRow`). Zero legacy embeds are used anywhere in MYRO.
"""

from __future__ import annotations

import time
from typing import Iterable, Optional

import discord
from discord import ui
from discord.ext import commands

from core.emojis import Emojis


class Theme:
    """Futuristic cyber-defense accent palette for Components v2 Containers."""

    SYSTEM: discord.Colour = discord.Colour(0x00F0FF)     # Cyber Cyan
    SECURE: discord.Colour = discord.Colour(0x00FF9C)     # Neon Emerald
    WARNING: discord.Colour = discord.Colour(0xFFB800)    # Amber Pulse
    CRITICAL: discord.Colour = discord.Colour(0xFF2A5F)   # Crimson Alert

    @classmethod
    def for_severity(cls, severity: str) -> discord.Colour:
        mapping = {
            "system": cls.SYSTEM,
            "info": cls.SYSTEM,
            "secure": cls.SECURE,
            "success": cls.SECURE,
            "warning": cls.WARNING,
            "quarantine": cls.WARNING,
            "critical": cls.CRITICAL,
            "error": cls.CRITICAL,
            "breach": cls.CRITICAL,
        }
        return mapping.get(severity.lower(), cls.SYSTEM)


def badge(label: str, active: bool) -> str:
    """Render a compact telemetry status badge."""
    glyph = Emojis.toggle(active)
    state = "ACTIVE" if active else "DISABLED"
    return f"{glyph} **{label}** `{state}`"


def ts(unix_ts: Optional[int] = None, style: str = "R") -> str:
    """Format a Discord dynamic timestamp."""
    value = int(time.time()) if unix_ts is None else int(unix_ts)
    return f"<t:{value}:{style}>"


def divider(large: bool = False) -> ui.Separator:
    """Create a sleek Components v2 visual divider."""
    spacing = (
        discord.SeparatorSpacing.large if large else discord.SeparatorSpacing.small
    )
    return ui.Separator(visible=True, spacing=spacing)


def build_notice_view(
    *,
    title: str,
    body: str,
    severity: str = "system",
    subtitle: Optional[str] = None,
    fields: Optional[Iterable[tuple[str, str]]] = None,
    thumbnail_url: Optional[str] = None,
    footer: Optional[str] = None,
    action_rows: Optional[list[ui.ActionRow]] = None,
    timeout: Optional[float] = 180.0,
) -> ui.LayoutView:
    """Build a standardized cyber-defense Components v2 LayoutView.

    Never sends legacy `content` or `embed` — pass directly to `view=...`.
    """
    view = ui.LayoutView(timeout=timeout)
    container = ui.Container()

    icon_map = {
        "system": Emojis.text("SHIELD"),
        "info": Emojis.text("SCAN"),
        "secure": Emojis.text("ONLINE"),
        "success": Emojis.text("ONLINE"),
        "warning": Emojis.text("QUARANTINE"),
        "quarantine": Emojis.text("QUARANTINE"),
        "critical": Emojis.text("ALERT"),
        "error": Emojis.text("ALERT"),
        "breach": Emojis.text("ALERT"),
    }
    icon = icon_map.get(severity.lower(), Emojis.text("SHIELD"))

    header_lines = [f"## {icon} {title}"]
    if subtitle:
        header_lines.append(f"-# {subtitle}")

    if thumbnail_url:
        container.add_item(
            ui.Section(
                "\n".join(header_lines),
                body,
                accessory=ui.Thumbnail(media=thumbnail_url),
            )
        )
    else:
        container.add_item(ui.TextDisplay("\n".join(header_lines)))
        container.add_item(divider())
        container.add_item(ui.TextDisplay(body))

    if fields:
        field_lines = [f"{Emojis.text('ARROW')} **{name}:** {val}" for name, val in fields]
        if field_lines:
            container.add_item(divider())
            container.add_item(ui.TextDisplay("\n".join(field_lines)))

    if action_rows:
        container.add_item(divider())
        for row in action_rows:
            container.add_item(row)

    footer_text = footer or f"MYRO SECURITY KERNEL • TELEMETRY {ts(style='T')}"
    container.add_item(divider())
    container.add_item(ui.TextDisplay(f"-# {footer_text}"))

    view.add_item(container)
    return view


async def send_v2(
    interaction: discord.Interaction,
    view: ui.LayoutView,
    *,
    ephemeral: bool = True,
) -> None:
    """Safely send a Components v2 LayoutView via response or followup."""
    if interaction.response.is_done():
        await interaction.followup.send(view=view, ephemeral=ephemeral)
    else:
        await interaction.response.send_message(view=view, ephemeral=ephemeral)


async def send_ctx_v2(
    ctx: commands.Context,
    view: ui.LayoutView,
    *,
    ephemeral: bool = True,
) -> None:
    """Send a Components v2 LayoutView for both slash and prefix hybrid commands."""
    if ctx.interaction is not None:
        await send_v2(ctx.interaction, view, ephemeral=ephemeral)
    else:
        await ctx.reply(view=view, mention_author=False)
