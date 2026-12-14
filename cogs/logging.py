"""
MYRO — Forensic Incident Logging Cog.

Dispatches structured Discord Components v2 Container incident reports to the
guild's configured security log channel with persistent quick-action buttons
(`Ban Perpetrator`, `Release Quarantine`, `Acknowledge`) powered by DynamicItem.
"""

from __future__ import annotations

import logging
import re
import time
from typing import TYPE_CHECKING, Optional

import discord
from discord import app_commands, ui
from discord.ext import commands

from core.emojis import Emojis
from core.ui import Theme, build_notice_view, divider, send_ctx_v2, send_v2, ts

if TYPE_CHECKING:
    from main import MyroBot

log = logging.getLogger("myro.logging")


# ----------------------------------------------------------------------
# Persistent Dynamic Quick-Action Buttons for Incident Reports
# ----------------------------------------------------------------------
class IncidentBanButton(
    ui.DynamicItem[ui.Button],
    template=r"myro:inc:ban:(?P<guild_id>\d+):(?P<user_id>\d+):(?P<inc_id>\d+)",
):
    """Persistent quick-action button to ban an incident perpetrator."""

    def __init__(self, guild_id: int, user_id: int, inc_id: int) -> None:
        self.guild_id = guild_id
        self.user_id = user_id
        self.inc_id = inc_id
        super().__init__(
            ui.Button(
                label="Ban Perpetrator",
                style=discord.ButtonStyle.danger,
                emoji=Emojis.component("BAN"),
                custom_id=f"myro:inc:ban:{guild_id}:{user_id}:{inc_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Button,
        match: re.Match[str],
    ) -> IncidentBanButton:
        return cls(
            guild_id=int(match.group("guild_id")),
            user_id=int(match.group("user_id")),
            inc_id=int(match.group("inc_id")),
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or guild.id != self.guild_id:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Context Mismatch",
                    body="This incident action can only be executed inside its origin server.",
                    severity="error",
                ),
            )
            return

        bot: MyroBot = interaction.client  # type: ignore[assignment]
        is_owner = await bot.db.is_trusted_owner(guild.id, guild.owner_id, interaction.user.id)
        if not (is_owner or interaction.user.guild_permissions.ban_members):
            await send_v2(
                interaction,
                build_notice_view(
                    title="Access Denied",
                    body="Only the **Server Owner**, **Extra Owners**, or staff with **Ban Members** may execute this action.",
                    severity="critical",
                ),
            )
            return

        if self.user_id == guild.owner_id or (bot.user and self.user_id == bot.user.id):
            await send_v2(
                interaction,
                build_notice_view(
                    title="Protected Target",
                    body="Cannot ban the server owner or MYRO itself.",
                    severity="warning",
                ),
            )
            return

        target_member = guild.get_member(self.user_id)
        if target_member is not None and isinstance(interaction.user, discord.Member):
            if (
                interaction.user.id != guild.owner_id
                and target_member.top_role >= interaction.user.top_role
            ):
                await send_v2(
                    interaction,
                    build_notice_view(
                        title="Hierarchy Violation",
                        body="Target holds a role equal to or higher than yours.",
                        severity="warning",
                    ),
                )
                return

        try:
            await guild.ban(
                discord.Object(id=self.user_id),
                reason=f"MYRO Forensic Action (Incident #{self.inc_id}) by {interaction.user}",
                delete_message_seconds=0,
            )
        except discord.Forbidden:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Insufficient Bot Permissions",
                    body="MYRO lacks permission or role hierarchy position to ban this user.",
                    severity="error",
                ),
            )
            return
        except discord.HTTPException as exc:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Ban Failed",
                    body=f"Discord API error: `{exc}`",
                    severity="error",
                ),
            )
            return

        await bot.db.delete_quarantine(guild.id, self.user_id)
        await send_v2(
            interaction,
            build_notice_view(
                title="Perpetrator Banned",
                subtitle=f"INCIDENT #{self.inc_id} // TERMINATION CONFIRMED",
                body=f"<@{self.user_id}> (`{self.user_id}`) has been permanently banned from **{guild.name}**.",
                severity="critical",
                fields=[("Executed By", interaction.user.mention)],
            ),
        )


class IncidentReleaseButton(
    ui.DynamicItem[ui.Button],
    template=r"myro:inc:release:(?P<guild_id>\d+):(?P<user_id>\d+):(?P<inc_id>\d+)",
):
    """Persistent quick-action button to release a quarantined user."""

    def __init__(self, guild_id: int, user_id: int, inc_id: int) -> None:
        self.guild_id = guild_id
        self.user_id = user_id
        self.inc_id = inc_id
        super().__init__(
            ui.Button(
                label="Release Quarantine",
                style=discord.ButtonStyle.success,
                emoji=Emojis.component("UNLOCK"),
                custom_id=f"myro:inc:release:{guild_id}:{user_id}:{inc_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Button,
        match: re.Match[str],
    ) -> IncidentReleaseButton:
        return cls(
            guild_id=int(match.group("guild_id")),
            user_id=int(match.group("user_id")),
            inc_id=int(match.group("inc_id")),
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or guild.id != self.guild_id:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Context Mismatch",
                    body="This incident action can only be executed inside its origin server.",
                    severity="error",
                ),
            )
            return

        bot: MyroBot = interaction.client  # type: ignore[assignment]
        is_owner = await bot.db.is_trusted_owner(guild.id, guild.owner_id, interaction.user.id)
        if not (is_owner or interaction.user.guild_permissions.manage_roles):
            await send_v2(
                interaction,
                build_notice_view(
                    title="Access Denied",
                    body="Only the **Server Owner**, **Extra Owners**, or staff with **Manage Roles** may release quarantine.",
                    severity="critical",
                ),
            )
            return

        member = guild.get_member(self.user_id)
        if member is None:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Member Not Found",
                    body=f"User `{self.user_id}` is no longer in this server.",
                    severity="warning",
                ),
            )
            return

        quarantine_cog = bot.get_cog("QuarantineCog")
        if quarantine_cog is None:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Module Offline",
                    body="Quarantine module is currently unloaded.",
                    severity="error",
                ),
            )
            return

        await interaction.response.defer(ephemeral=True)
        ok, msg = await quarantine_cog.unquarantine_member(  # type: ignore[attr-defined]
            guild=guild,
            member=member,
            reason=f"Released via Forensic Incident #{self.inc_id}",
            moderator_id=interaction.user.id,
        )
        await send_v2(
            interaction,
            build_notice_view(
                title="Quarantine Released" if ok else "Release Failed",
                subtitle=f"INCIDENT #{self.inc_id}",
                body=msg,
                severity="secure" if ok else "warning",
            ),
        )


class IncidentAckButton(
    ui.DynamicItem[ui.Button],
    template=r"myro:inc:ack:(?P<guild_id>\d+):(?P<inc_id>\d+)",
):
    """Persistent quick-action button to acknowledge an incident."""

    def __init__(self, guild_id: int, inc_id: int) -> None:
        self.guild_id = guild_id
        self.inc_id = inc_id
        super().__init__(
            ui.Button(
                label="Acknowledge",
                style=discord.ButtonStyle.secondary,
                emoji=Emojis.component("VERIFY"),
                custom_id=f"myro:inc:ack:{guild_id}:{inc_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Button,
        match: re.Match[str],
    ) -> IncidentAckButton:
        return cls(
            guild_id=int(match.group("guild_id")),
            inc_id=int(match.group("inc_id")),
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        await send_v2(
            interaction,
            build_notice_view(
                title="Incident Acknowledged",
                subtitle=f"INCIDENT #{self.inc_id}",
                body=f"Logged review acknowledgment by {interaction.user.mention} at {ts(style='F')}.",
                severity="secure",
            ),
        )


def build_incident_report_view(
    *,
    incident_id: int,
    guild: discord.Guild,
    severity: str,
    threat_type: str,
    perpetrator: Optional[discord.abc.User],
    perpetrator_id: Optional[int],
    target_info: str,
    action_taken: str,
    details: str,
    created_at: int,
    include_actions: bool = True,
) -> ui.LayoutView:
    """Build a forensic Components v2 Container report."""
    view = ui.LayoutView(timeout=None)
    container = ui.Container()

    sev_upper = severity.upper()
    icon = Emojis.text("ALERT") if severity in ("critical", "breach") else Emojis.text("LOGS")
    header = (
        f"## {icon} FORENSIC INCIDENT REPORT `#{incident_id:04d}`\n"
        f"-# SEVERITY: {sev_upper} // NODE: {guild.name.upper()} // {ts(created_at, 'F')}"
    )

    perp_display = (
        f"{perpetrator.mention} (`{perpetrator}` • `{perpetrator.id}`)"
        if perpetrator is not None
        else (f"<@{perpetrator_id}> (`{perpetrator_id}`)" if perpetrator_id else "`System / Unknown`")
    )

    telemetry_block = (
        f"{Emojis.text('ARROW')} **Threat Type:** `{threat_type}`\n"
        f"{Emojis.text('ARROW')} **Perpetrator:** {perp_display}\n"
        f"{Emojis.text('ARROW')} **Target:** {target_info}\n"
        f"{Emojis.text('ARROW')} **Action Taken:** **{action_taken}**\n"
        f"{Emojis.text('ARROW')} **Timestamp:** {ts(created_at, 'R')} ({ts(created_at, 'T')})"
    )

    thumb_url: Optional[str] = None
    if perpetrator is not None:
        thumb_url = perpetrator.display_avatar.url
    elif guild.icon is not None:
        thumb_url = guild.icon.url

    if thumb_url:
        container.add_item(
            ui.Section(
                header,
                telemetry_block,
                accessory=ui.Thumbnail(media=thumb_url),
            )
        )
    else:
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        container.add_item(ui.TextDisplay(telemetry_block))

    if details:
        container.add_item(divider())
        container.add_item(ui.TextDisplay(f"### {Emojis.text('SCAN')} Forensic Telemetry\n{details}"))

    if include_actions:
        buttons: list[ui.Item] = []
        if perpetrator_id is not None:
            buttons.append(IncidentBanButton(guild.id, perpetrator_id, incident_id))
            buttons.append(IncidentReleaseButton(guild.id, perpetrator_id, incident_id))
        buttons.append(IncidentAckButton(guild.id, incident_id))
        container.add_item(divider())
        container.add_item(ui.ActionRow(*buttons))

    container.add_item(divider())
    container.add_item(
        ui.TextDisplay(f"-# MYRO FORENSIC ENGINE • PERSISTENT ACTION CONTROLS ACTIVE")
    )

    view.add_item(container)
    return view


# ----------------------------------------------------------------------
# Logging Cog
# ----------------------------------------------------------------------
class LoggingCog(commands.Cog):
    """Forensic incident recorder and Components v2 security log dispatcher."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot

    async def log_incident(
        self,
        *,
        guild: discord.Guild,
        severity: str,
        threat_type: str,
        target_info: str,
        action_taken: str,
        details: str,
        perpetrator: Optional[discord.abc.User] = None,
        perpetrator_id: Optional[int] = None,
        include_actions: bool = True,
    ) -> int:
        """Persist a forensic incident and broadcast a Components v2 report."""
        resolved_perp_id = perpetrator.id if perpetrator is not None else perpetrator_id
        incident_id = await self.bot.db.record_incident(
            guild_id=guild.id,
            severity=severity,
            threat_type=threat_type,
            perpetrator_id=resolved_perp_id,
            target_info=target_info,
            action_taken=action_taken,
            details=details,
        )

        cfg = await self.bot.db.get_config(guild.id)
        if cfg.log_channel_id is None:
            return incident_id

        channel = guild.get_channel(cfg.log_channel_id)
        if not isinstance(channel, discord.TextChannel):
            return incident_id

        view = build_incident_report_view(
            incident_id=incident_id,
            guild=guild,
            severity=severity,
            threat_type=threat_type,
            perpetrator=perpetrator,
            perpetrator_id=resolved_perp_id,
            target_info=target_info,
            action_taken=action_taken,
            details=details,
            created_at=int(time.time()),
            include_actions=include_actions,
        )

        try:
            await channel.send(view=view)
        except discord.Forbidden:
            log.warning("Missing permissions to send forensic log in guild %s channel %s", guild.id, channel.id)
        except discord.HTTPException as exc:
            log.warning("Failed to dispatch forensic log in guild %s: %s", guild.id, exc)

        return incident_id

    @commands.hybrid_group(
        name="logs",
        aliases=["log"],
        description="Configure and inspect MYRO forensic security logs.",
        fallback="recent",
    )
    @commands.guild_only()
    @app_commands.describe(limit="Number of recent incidents to display (1-10).")
    async def logs_group(self, ctx: commands.Context, limit: int = 5) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="You require **Moderate Members** or owner trust to inspect forensic logs.",
                    severity="critical",
                ),
            )
            return

        clamped = max(1, min(10, limit))
        rows = await self.bot.db.get_recent_incidents(ctx.guild.id, limit=clamped)
        if not rows:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Forensic Ledger Clean",
                    subtitle="ZERO INCIDENTS RECORDED",
                    body="No security incidents have been recorded for this server.",
                    severity="secure",
                ),
            )
            return

        lines: list[str] = []
        for row in rows:
            perp = f"<@{row['perpetrator_id']}>" if row["perpetrator_id"] else "`System`"
            lines.append(
                f"{Emojis.text('ARROW')} **`#{row['id']:04d}`** [{row['severity'].upper()}] "
                f"`{row['threat_type']}` — {perp} → **{row['action_taken']}** ({ts(row['created_at'], 'R')})"
            )

        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"Recent Forensic Incidents ({len(rows)})",
                subtitle=f"NODE: {ctx.guild.name.upper()}",
                body="\n".join(lines),
                severity="system",
            ),
        )

    @logs_group.command(name="setup", description="Set the channel for MYRO forensic incident reports.")
    @commands.guild_only()
    @app_commands.describe(channel="Text channel where MYRO will dispatch Components v2 incident reports.")
    async def logs_setup(
        self, ctx: commands.Context, channel: discord.TextChannel
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
        if not (is_owner or ctx.author.guild_permissions.administrator):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Only the **Server Owner**, **Extra Owners**, or **Administrators** can configure security logs.",
                    severity="critical",
                ),
            )
            return

        await self.bot.db.update_config(ctx.guild.id, log_channel_id=channel.id)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Forensic Log Channel Bound",
                subtitle="TELEMETRY STREAM ONLINE",
                body=f"All MYRO security alerts and forensic incident containers will now stream to {channel.mention}.",
                severity="secure",
                fields=[
                    ("Channel", f"{channel.mention} (`{channel.id}`)"),
                    ("Configured By", ctx.author.mention),
                ],
            ),
        )


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(LoggingCog(bot))
