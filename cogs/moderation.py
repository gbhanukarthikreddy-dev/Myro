"""
MYRO — Direct Moderation Cog (Slash + Prefix Hybrid Commands).

Fast, zero-panel moderation commands with strict role-hierarchy protection,
SQLite warning persistence, forensic logging integration, and 100% Discord
Components v2 responses:
  • ban, unban, softban, kick
  • mute (timeout), unmute (untimeout)
  • warn, warnings, clearwarns
  • purge (clear), slowmode, nick
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Optional

import discord
from discord import app_commands, ui
from discord.ext import commands

from core.emojis import Emojis
from core.ui import build_notice_view, send_ctx_v2, ts

if TYPE_CHECKING:
    from main import MyroBot

_DURATION_RE = re.compile(r"^(\d+)([smhd])$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
MAX_TIMEOUT_SECONDS = 28 * 86400  # Discord 28-day timeout cap


def _parse_duration(raw: str) -> Optional[int]:
    """Parse duration strings like `30s`, `10m`, `2h`, `7d` (or bare seconds)."""
    cleaned = raw.strip().lower()
    if cleaned.isdigit():
        return int(cleaned)
    match = _DURATION_RE.match(cleaned)
    if not match:
        return None
    return int(match.group(1)) * _UNIT_SECONDS[match.group(2)]


def _format_duration(seconds: int) -> str:
    if seconds <= 0:
        return "0s"
    parts: list[str] = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if seconds >= size:
            qty, seconds = divmod(seconds, size)
            parts.append(f"{qty}{unit}")
    return " ".join(parts)


class ModerationCog(commands.Cog):
    """Direct hybrid moderation commands (Slash + Prefix)."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot

    async def _check_hierarchy(
        self, ctx: commands.Context, target: discord.Member
    ) -> Optional[str]:
        """Return an error reason string if target cannot be moderated, else None."""
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)

        if target.id == ctx.guild.owner_id:
            return "Cannot moderate the **Server Owner**."
        if self.bot.user and target.id == self.bot.user.id:
            return "Cannot moderate **MYRO** itself."
        if target.id == ctx.author.id:
            return "You cannot run moderation actions on yourself."

        if ctx.author.id != ctx.guild.owner_id and target.top_role >= ctx.author.top_role:
            return f"Hierarchy violation: {target.mention} holds a role equal to or higher than yours."

        if ctx.guild.me and target.top_role >= ctx.guild.me.top_role:
            return f"Bot hierarchy violation: {target.mention} holds a role equal to or higher than MYRO."

        return None

    async def _log_mod(
        self,
        *,
        guild: discord.Guild,
        threat_type: str,
        target: Optional[discord.abc.User],
        target_info: str,
        action_taken: str,
        moderator: discord.abc.User,
        reason: str,
        severity: str = "warning",
    ) -> None:
        logging_cog = self.bot.get_cog("LoggingCog")
        if logging_cog is not None:
            await logging_cog.log_incident(  # type: ignore[attr-defined]
                guild=guild,
                severity=severity,
                threat_type=f"MOD::{threat_type}",
                perpetrator=target,
                target_info=target_info,
                action_taken=action_taken,
                details=f"**Moderator:** {moderator.mention} (`{moderator.id}`)\n**Reason:** {reason}",
                include_actions=False,
            )

    # ------------------------------------------------------------------
    # Ban / Unban / Softban / Kick
    # ------------------------------------------------------------------
    @commands.hybrid_command(
        name="ban",
        aliases=["b"],
        description="Ban a member or user ID from the server.",
    )
    @commands.guild_only()
    @app_commands.describe(user="Member or user ID to ban.", reason="Reason for the ban.")
    async def cmd_ban(
        self,
        ctx: commands.Context,
        user: discord.User,
        *,
        reason: str = "No reason provided",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.ban_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Ban Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        member = ctx.guild.get_member(user.id)
        if member is not None:
            err = await self._check_hierarchy(ctx, member)
            if err:
                await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
                return
        elif user.id == ctx.guild.owner_id or (self.bot.user and user.id == self.bot.user.id):
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Action Blocked", body="Cannot ban a protected account.", severity="warning"),
            )
            return

        try:
            await ctx.guild.ban(
                discord.Object(id=user.id),
                reason=f"MYRO Ban by {ctx.author} ({ctx.author.id}): {reason}",
                delete_message_seconds=0,
            )
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Ban Failed", body=f"Could not ban {user.mention}: `{exc}`", severity="error"),
            )
            return

        await self.bot.db.delete_quarantine(ctx.guild.id, user.id)
        await self._log_mod(
            guild=ctx.guild,
            threat_type="BAN",
            target=user,
            target_info=f"{user.mention} (`{user.id}`)",
            action_taken="Permanently Banned",
            moderator=ctx.author,
            reason=reason,
            severity="critical",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('BAN')} Member Banned",
                subtitle="MODERATION ACTION",
                body=f"{user.mention} (`{user.id}`) has been banned from **{ctx.guild.name}**.",
                severity="critical",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
                thumbnail_url=user.display_avatar.url,
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="unban",
        aliases=["ub"],
        description="Unban a user by their Discord User ID.",
    )
    @commands.guild_only()
    @app_commands.describe(user="User ID to unban.", reason="Reason for unbanning.")
    async def cmd_unban(
        self,
        ctx: commands.Context,
        user: discord.User,
        *,
        reason: str = "No reason provided",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.ban_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Ban Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        try:
            await ctx.guild.unban(
                discord.Object(id=user.id),
                reason=f"MYRO Unban by {ctx.author} ({ctx.author.id}): {reason}",
            )
        except discord.NotFound:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Not Banned",
                    body=f"User `{user.id}` is not currently on the ban list.",
                    severity="warning",
                ),
            )
            return
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Unban Failed", body=f"Could not unban `{user.id}`: `{exc}`", severity="error"),
            )
            return

        await self._log_mod(
            guild=ctx.guild,
            threat_type="UNBAN",
            target=user,
            target_info=f"{user.mention} (`{user.id}`)",
            action_taken="Ban Revoked",
            moderator=ctx.author,
            reason=reason,
            severity="secure",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('UNLOCK')} User Unbanned",
                subtitle="MODERATION ACTION",
                body=f"{user.mention} (`{user.id}`) has been unbanned.",
                severity="secure",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="softban",
        aliases=["sb"],
        description="Ban and immediately unban a member to purge their recent messages.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Target member to softban.", reason="Reason for softban.")
    async def cmd_softban(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "Softban message purge",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.ban_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Ban Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        err = await self._check_hierarchy(ctx, member)
        if err:
            await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
            return

        try:
            await ctx.guild.ban(
                member,
                reason=f"MYRO Softban by {ctx.author}: {reason}",
                delete_message_seconds=604800,
            )
            await ctx.guild.unban(
                discord.Object(id=member.id),
                reason=f"MYRO Softban auto-unban by {ctx.author}",
            )
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Softban Failed", body=f"Discord API error: `{exc}`", severity="error"),
            )
            return

        await self._log_mod(
            guild=ctx.guild,
            threat_type="SOFTBAN",
            target=member,
            target_info=f"{member.mention} (`{member.id}`)",
            action_taken="Softbanned (7d messages purged)",
            moderator=ctx.author,
            reason=reason,
            severity="warning",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('BAN')} Member Softbanned",
                subtitle="MODERATION ACTION",
                body=f"{member.mention} was kicked and their last **7 days** of messages were purged.",
                severity="warning",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="kick",
        aliases=["k"],
        description="Kick a member from the server.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Target member to kick.", reason="Reason for the kick.")
    async def cmd_kick(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "No reason provided",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.kick_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Kick Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        err = await self._check_hierarchy(ctx, member)
        if err:
            await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
            return

        try:
            await member.kick(reason=f"MYRO Kick by {ctx.author} ({ctx.author.id}): {reason}")
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Kick Failed", body=f"Could not kick {member.mention}: `{exc}`", severity="error"),
            )
            return

        await self._log_mod(
            guild=ctx.guild,
            threat_type="KICK",
            target=member,
            target_info=f"{member.mention} (`{member.id}`)",
            action_taken="Kicked from Server",
            moderator=ctx.author,
            reason=reason,
            severity="warning",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('ALERT')} Member Kicked",
                subtitle="MODERATION ACTION",
                body=f"{member.mention} (`{member.id}`) has been kicked from **{ctx.guild.name}**.",
                severity="warning",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=False,
        )

    # ------------------------------------------------------------------
    # Mute (Timeout) & Unmute
    # ------------------------------------------------------------------
    @commands.hybrid_command(
        name="mute",
        aliases=["timeout", "tm"],
        description="Timeout (mute) a member for a duration (e.g. 10m, 2h, 1d).",
    )
    @commands.guild_only()
    @app_commands.describe(
        member="Member to timeout.",
        duration="Duration such as 30s, 10m, 2h, 7d (max 28d).",
        reason="Reason for the timeout.",
    )
    async def cmd_mute(
        self,
        ctx: commands.Context,
        member: discord.Member,
        duration: str = "10m",
        *,
        reason: str = "No reason provided",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Moderate Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        err = await self._check_hierarchy(ctx, member)
        if err:
            await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
            return

        seconds = _parse_duration(duration)
        if seconds is None or seconds < 1 or seconds > MAX_TIMEOUT_SECONDS:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Duration",
                    body="Use formats like `30s`, `10m`, `2h`, `7d` (minimum `1s`, maximum `28d`).",
                    severity="warning",
                ),
            )
            return

        until = datetime.now(timezone.utc) + timedelta(seconds=seconds)
        try:
            await member.timeout(until, reason=f"MYRO Mute by {ctx.author}: {reason}")
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Timeout Failed", body=f"Could not mute {member.mention}: `{exc}`", severity="error"),
            )
            return

        pretty = _format_duration(seconds)
        await self._log_mod(
            guild=ctx.guild,
            threat_type="MUTE",
            target=member,
            target_info=f"{member.mention} (`{member.id}`)",
            action_taken=f"Timed out for {pretty}",
            moderator=ctx.author,
            reason=reason,
            severity="warning",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('LOCK')} Member Muted",
                subtitle=f"TIMEOUT // {pretty.upper()}",
                body=f"{member.mention} has been timed out until {ts(int(until.timestamp()), 'F')}.",
                severity="warning",
                fields=[
                    ("Duration", f"`{pretty}`"),
                    ("Reason", reason),
                    ("Moderator", ctx.author.mention),
                ],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="unmute",
        aliases=["untimeout", "utm"],
        description="Remove an active timeout (mute) from a member.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Member to unmute.", reason="Reason for removing timeout.")
    async def cmd_unmute(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "Timeout lifted",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Moderate Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        try:
            await member.timeout(None, reason=f"MYRO Unmute by {ctx.author}: {reason}")
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Unmute Failed", body=f"Could not unmute {member.mention}: `{exc}`", severity="error"),
            )
            return

        await self._log_mod(
            guild=ctx.guild,
            threat_type="UNMUTE",
            target=member,
            target_info=f"{member.mention} (`{member.id}`)",
            action_taken="Timeout Removed",
            moderator=ctx.author,
            reason=reason,
            severity="secure",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('UNLOCK')} Member Unmuted",
                subtitle="MODERATION ACTION",
                body=f"{member.mention}'s timeout has been lifted.",
                severity="secure",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
            ),
            ephemeral=False,
        )

    # ------------------------------------------------------------------
    # Warnings (Persistent SQLite)
    # ------------------------------------------------------------------
    @commands.hybrid_command(
        name="warn",
        description="Issue a persistent warning to a member.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Member to warn.", reason="Reason for the warning.")
    async def cmd_warn(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "Rule violation",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Moderate Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        err = await self._check_hierarchy(ctx, member)
        if err:
            await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
            return

        warn_id = await self.bot.db.add_warning(ctx.guild.id, member.id, ctx.author.id, reason)
        total = len(await self.bot.db.get_warnings(ctx.guild.id, member.id, limit=100))

        await self._log_mod(
            guild=ctx.guild,
            threat_type="WARN",
            target=member,
            target_info=f"{member.mention} (`{member.id}`)",
            action_taken=f"Warning #{warn_id} Issued (Total: {total})",
            moderator=ctx.author,
            reason=reason,
            severity="warning",
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('ALERT')} Warning Issued (`#{warn_id}`)",
                subtitle=f"TOTAL WARNINGS: {total}",
                body=f"{member.mention} has been formally warned.",
                severity="warning",
                fields=[("Reason", reason), ("Moderator", ctx.author.mention)],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="warnings",
        aliases=["warns"],
        description="View a member's recorded warnings.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Member whose warnings to inspect.")
    async def cmd_warnings(self, ctx: commands.Context, member: discord.Member) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Moderate Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        rows = await self.bot.db.get_warnings(ctx.guild.id, member.id, limit=15)
        if not rows:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Clean Record",
                    body=f"{member.mention} has **0** recorded warnings.",
                    severity="secure",
                    thumbnail_url=member.display_avatar.url,
                ),
                ephemeral=False,
            )
            return

        lines = [
            f"{Emojis.text('ARROW')} **`#{r['id']}`** — {r['reason']} • by <@{r['moderator_id']}> ({ts(r['created_at'], 'R')})"
            for r in rows
        ]
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"Warnings for {member.display_name} ({len(rows)})",
                subtitle=f"USER ID: {member.id}",
                body="\n".join(lines),
                severity="warning",
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="clearwarns",
        aliases=["cw", "delwarns"],
        description="Clear all recorded warnings for a member.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Member whose warning history will be wiped.")
    async def cmd_clearwarns(self, ctx: commands.Context, member: discord.Member) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.moderate_members):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Moderate Members** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        cleared = await self.bot.db.clear_warnings(ctx.guild.id, member.id)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Warnings Cleared",
                body=f"Cleared **`{cleared}`** warning(s) for {member.mention}.",
                severity="secure",
                fields=[("Operator", ctx.author.mention)],
            ),
            ephemeral=False,
        )

    # ------------------------------------------------------------------
    # Channel Utilities: Purge, Slowmode, Nickname
    # ------------------------------------------------------------------
    @commands.hybrid_command(
        name="purge",
        aliases=["clear", "prune"],
        description="Bulk delete 1-100 recent messages in this channel (optionally filtered by user).",
    )
    @commands.guild_only()
    @app_commands.describe(
        amount="Number of messages to delete (1-100).",
        member="Optional member filter — only delete messages from this user.",
    )
    async def cmd_purge(
        self,
        ctx: commands.Context,
        amount: int,
        member: Optional[discord.Member] = None,
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        if not isinstance(ctx.channel, discord.TextChannel):
            return

        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.manage_messages):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Manage Messages** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        clamped = max(1, min(100, amount))

        loading_view = ui.LayoutView(timeout=15.0)
        loading_view.add_item(
            ui.Container(
                ui.TextDisplay(
                    f"{Emojis.text('SCAN')} Purging **`{clamped}`** message(s)"
                    + (f" from {member.mention}" if member else "")
                    + "…"
                )
            )
        )

        status_msg: Optional[discord.Message] = None
        if ctx.interaction is not None:
            await send_ctx_v2(ctx, loading_view, ephemeral=True)
        else:
            try:
                await ctx.message.delete()
            except (discord.Forbidden, discord.HTTPException):
                pass
            status_msg = await ctx.channel.send(view=loading_view)

        await asyncio.sleep(3)

        def _check(m: discord.Message) -> bool:
            if status_msg is not None and m.id == status_msg.id:
                return False
            return True if member is None else m.author.id == member.id

        try:
            deleted = await ctx.channel.purge(
                limit=clamped,
                check=_check,
                before=status_msg,
            )
        except (discord.Forbidden, discord.HTTPException) as exc:
            err_view = build_notice_view(
                title="Purge Failed", body=f"Discord API error: `{exc}`", severity="error"
            )
            if status_msg is not None:
                try:
                    await status_msg.edit(view=err_view)
                except (discord.Forbidden, discord.HTTPException):
                    pass
            elif ctx.interaction is not None:
                await ctx.interaction.edit_original_response(view=err_view)
            return

        done_view = ui.LayoutView(timeout=15.0)
        done_view.add_item(
            ui.Container(
                ui.TextDisplay(
                    f"{Emojis.text('VERIFY')} Deleted **`{len(deleted)}`** message(s)"
                    + (f" from {member.mention}" if member else "")
                )
            )
        )

        if status_msg is not None:
            try:
                await status_msg.edit(view=done_view)
                await status_msg.delete(delay=5.0)
            except (discord.Forbidden, discord.NotFound, discord.HTTPException):
                pass
        elif ctx.interaction is not None:
            try:
                await ctx.interaction.edit_original_response(view=done_view)
            except (discord.Forbidden, discord.HTTPException):
                pass

    @commands.hybrid_command(
        name="slowmode",
        aliases=["sm"],
        description="Set or disable slowmode in a channel (e.g. 5s, 2m, or 0 to disable).",
    )
    @commands.guild_only()
    @app_commands.describe(
        duration="Slowmode delay (e.g. 0, 5s, 1m, 1h — max 6h).",
        channel="Target channel (defaults to current channel).",
    )
    async def cmd_slowmode(
        self,
        ctx: commands.Context,
        duration: str = "0",
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        target_ch = channel or (ctx.channel if isinstance(ctx.channel, discord.TextChannel) else None)
        if target_ch is None:
            return

        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.manage_channels):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Manage Channels** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        seconds = _parse_duration(duration)
        if seconds is None or seconds < 0 or seconds > 21600:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Slowmode Delay",
                    body="Specify `0` to disable, or a duration up to `6h` (e.g. `5s`, `30s`, `2m`).",
                    severity="warning",
                ),
            )
            return

        try:
            await target_ch.edit(
                slowmode_delay=seconds,
                reason=f"MYRO Slowmode set by {ctx.author}",
            )
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Slowmode Failed", body=f"Discord API error: `{exc}`", severity="error"),
            )
            return

        state = "DISABLED" if seconds == 0 else _format_duration(seconds)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Slowmode Updated",
                subtitle=f"#{target_ch.name.upper()}",
                body=f"Slowmode in {target_ch.mention} is now **`{state}`**.",
                severity="secure",
                fields=[("Operator", ctx.author.mention)],
            ),
            ephemeral=False,
        )

    @commands.hybrid_command(
        name="nick",
        aliases=["nickname", "setnick"],
        description="Change or reset a member's server nickname (omit nickname to reset).",
    )
    @commands.guild_only()
    @app_commands.describe(member="Target member.", nickname="New nickname (leave empty to reset).")
    async def cmd_nick(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        nickname: Optional[str] = None,
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(ctx.guild.id, ctx.guild.owner_id, ctx.author.id)
        if not (is_owner or ctx.author.guild_permissions.manage_nicknames):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Manage Nicknames** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        err = await self._check_hierarchy(ctx, member)
        if err:
            await send_ctx_v2(ctx, build_notice_view(title="Action Blocked", body=err, severity="warning"))
            return

        try:
            await member.edit(nick=nickname, reason=f"MYRO Nickname updated by {ctx.author}")
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(title="Nickname Failed", body=f"Discord API error: `{exc}`", severity="error"),
            )
            return

        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Nickname Updated",
                body=(
                    f"{member.mention}'s nickname was set to **`{nickname}`**."
                    if nickname
                    else f"{member.mention}'s nickname was reset to default."
                ),
                severity="secure",
                fields=[("Operator", ctx.author.mention)],
            ),
            ephemeral=False,
        )


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(ModerationCog(bot))
