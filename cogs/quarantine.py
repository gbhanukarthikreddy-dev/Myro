"""
MYRO — Quarantine & Lockdown Controls Cog.

Provides:
  • `/quarantine` & `/unquarantine` — strips all roles, saves them to SQLite,
    applies a restricted `MYRO-QUARANTINE` role, and restores roles on release.
  • `/lockdown` & `/unlock` — locks or unlocks a single channel or the entire
    server while snapshotting and restoring each channel's exact `@everyone`
    `send_messages` permission.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Optional

import discord
from discord import app_commands
from discord.ext import commands

from core.emojis import Emojis
from core.ui import build_notice_view, send_ctx_v2

if TYPE_CHECKING:
    from main import MyroBot

log = logging.getLogger("myro.quarantine")

QUARANTINE_ROLE_NAME = "MYRO-QUARANTINE"


class QuarantineCog(commands.Cog):
    """Containment engine: member quarantine and channel/server lockdown."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot
        self._lock_ops: dict[int, asyncio.Lock] = {}

    def _guild_lock(self, guild_id: int) -> asyncio.Lock:
        lock = self._lock_ops.get(guild_id)
        if lock is None:
            lock = asyncio.Lock()
            self._lock_ops[guild_id] = lock
        return lock

    # ------------------------------------------------------------------
    # Role Setup & Channel Overwrite Enforcement
    # ------------------------------------------------------------------
    async def ensure_quarantine_role(self, guild: discord.Guild) -> discord.Role:
        """Retrieve or create the restricted `MYRO-QUARANTINE` role."""
        cfg = await self.bot.db.get_config(guild.id)
        role: Optional[discord.Role] = None

        if cfg.quarantine_role_id:
            role = guild.get_role(cfg.quarantine_role_id)

        if role is None:
            role = discord.utils.get(guild.roles, name=QUARANTINE_ROLE_NAME)

        if role is None:
            role = await guild.create_role(
                name=QUARANTINE_ROLE_NAME,
                permissions=discord.Permissions.none(),
                colour=discord.Colour(0xFFB800),
                hoist=True,
                reason="MYRO Security: Initialize quarantine containment role",
            )
            await self._apply_quarantine_overwrites(guild, role)

        if cfg.quarantine_role_id != role.id:
            await self.bot.db.update_config(guild.id, quarantine_role_id=role.id)

        return role

    async def _apply_quarantine_overwrites(
        self, guild: discord.Guild, role: discord.Role
    ) -> None:
        """Deny messaging and voice access for the quarantine role across channels."""
        overwrite = discord.PermissionOverwrite(
            send_messages=False,
            send_messages_in_threads=False,
            create_public_threads=False,
            create_private_threads=False,
            add_reactions=False,
            connect=False,
            speak=False,
            stream=False,
        )
        for channel in guild.channels:
            if isinstance(
                channel,
                (
                    discord.TextChannel,
                    discord.VoiceChannel,
                    discord.StageChannel,
                    discord.ForumChannel,
                    discord.CategoryChannel,
                ),
            ):
                try:
                    await channel.set_permissions(
                        role,
                        overwrite=overwrite,
                        reason="MYRO Security: Enforce quarantine isolation",
                    )
                    await asyncio.sleep(0.1)
                except (discord.Forbidden, discord.HTTPException):
                    continue

    @commands.Cog.listener()
    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel) -> None:
        """Automatically isolate newly created channels from quarantined users."""
        cfg = await self.bot.db.get_config(channel.guild.id)
        if not cfg.quarantine_role_id:
            return
        role = channel.guild.get_role(cfg.quarantine_role_id)
        if role is None:
            return
        try:
            await channel.set_permissions(
                role,
                send_messages=False,
                add_reactions=False,
                connect=False,
                speak=False,
                reason="MYRO Security: Auto-apply quarantine overwrite to new channel",
            )
        except (discord.Forbidden, discord.HTTPException):
            pass

    # ------------------------------------------------------------------
    # Reusable Containment Primitives (called by commands & Anti-Nuke)
    # ------------------------------------------------------------------
    async def quarantine_member(
        self,
        *,
        guild: discord.Guild,
        member: discord.Member,
        reason: str,
        moderator_id: int,
        log_event: bool = True,
    ) -> tuple[bool, str]:
        """Strip all removable roles, save them in SQLite, and apply MYRO-QUARANTINE."""
        if member.id == guild.owner_id:
            return False, "Cannot quarantine the Server Owner."
        if self.bot.user and member.id == self.bot.user.id:
            return False, "Cannot quarantine MYRO itself."

        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return False, "MYRO lacks the `Manage Roles` permission."
        if member.top_role >= me.top_role:
            return False, f"Cannot quarantine {member.mention}: their highest role is above or equal to MYRO."

        try:
            q_role = await self.ensure_quarantine_role(guild)
        except discord.Forbidden:
            return False, "MYRO lacks permission to create or manage the `MYRO-QUARANTINE` role."
        except discord.HTTPException as exc:
            return False, f"Failed to initialize quarantine role: `{exc}`"

        if q_role >= me.top_role:
            return False, "`MYRO-QUARANTINE` role is positioned above MYRO's highest role."

        # Collect roles that can actually be removed (exclude @everyone, managed/integration roles, and q_role)
        removable_roles = [
            r for r in member.roles
            if not r.is_default() and not r.managed and r.id != q_role.id and r < me.top_role
        ]
        keep_roles = [
            r for r in member.roles
            if r.managed and not r.is_default() and r.id != q_role.id
        ]

        # Preserve original saved roles if user is already quarantined so repeated calls don't overwrite them
        existing = await self.bot.db.get_quarantine(guild.id, member.id)
        if existing is None:
            await self.bot.db.save_quarantine(
                guild_id=guild.id,
                user_id=member.id,
                role_ids=[r.id for r in removable_roles],
                reason=reason,
                moderator_id=moderator_id,
            )

        try:
            await member.edit(
                roles=[*keep_roles, q_role],
                reason=f"MYRO Quarantine: {reason}",
            )
        except discord.Forbidden:
            return False, f"Missing permissions to strip roles from {member.mention}."
        except discord.HTTPException as exc:
            return False, f"Discord API error while quarantining {member.mention}: `{exc}`"

        if log_event:
            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="warning",
                    threat_type="MEMBER_QUARANTINE",
                    perpetrator=member,
                    target_info=f"{member.mention} (`{member.id}`)",
                    action_taken=f"Stripped {len(removable_roles)} role(s) & applied {q_role.name}",
                    details=f"**Reason:** {reason}\n**Moderator:** <@{moderator_id}>",
                )

        return (
            True,
            f"{member.mention} has been isolated under **{q_role.name}**. "
            f"**{len(removable_roles)}** role(s) archived to encrypted database.",
        )

    async def unquarantine_member(
        self,
        *,
        guild: discord.Guild,
        member: discord.Member,
        reason: str,
        moderator_id: int,
        log_event: bool = True,
    ) -> tuple[bool, str]:
        """Remove MYRO-QUARANTINE and restore all saved roles from SQLite."""
        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return False, "MYRO lacks the `Manage Roles` permission."

        record = await self.bot.db.get_quarantine(guild.id, member.id)
        cfg = await self.bot.db.get_config(guild.id)
        q_role = guild.get_role(cfg.quarantine_role_id) if cfg.quarantine_role_id else None
        if q_role is None:
            q_role = discord.utils.get(guild.roles, name=QUARANTINE_ROLE_NAME)

        if record is None and (q_role is None or q_role not in member.roles):
            return False, f"{member.mention} is not currently quarantined."

        restored_roles: list[discord.Role] = []
        if record is not None:
            for role_id in record["saved_roles"]:
                role = guild.get_role(role_id)
                if role is not None and not role.managed and role < me.top_role:
                    restored_roles.append(role)

        # Keep any managed roles the member currently has, remove quarantine role
        current_keep = [
            r for r in member.roles
            if not r.is_default() and (q_role is None or r.id != q_role.id) and r.managed
        ]
        target_roles = list({r.id: r for r in [*current_keep, *restored_roles]}.values())

        try:
            await member.edit(
                roles=target_roles,
                reason=f"MYRO Unquarantine: {reason}",
            )
        except discord.Forbidden:
            return False, f"Missing permissions to restore roles for {member.mention}."
        except discord.HTTPException as exc:
            return False, f"Discord API error while releasing {member.mention}: `{exc}`"

        await self.bot.db.delete_quarantine(guild.id, member.id)

        if log_event:
            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="secure",
                    threat_type="QUARANTINE_RELEASED",
                    perpetrator=member,
                    target_info=f"{member.mention} (`{member.id}`)",
                    action_taken=f"Released & restored {len(restored_roles)} role(s)",
                    details=f"**Reason:** {reason}\n**Moderator:** <@{moderator_id}>",
                    include_actions=False,
                )

        return (
            True,
            f"{member.mention} has been released from quarantine. "
            f"**{len(restored_roles)}** archived role(s) restored.",
        )

    # ------------------------------------------------------------------
    # Channel & Server Lockdown Primitives
    # ------------------------------------------------------------------
    async def lockdown_channel(
        self,
        channel: discord.TextChannel,
        reason: str,
        moderator_id: int,
    ) -> tuple[bool, str]:
        everyone = channel.guild.default_role
        overwrite = channel.overwrites_for(everyone)
        if overwrite.send_messages is False:
            return False, f"{channel.mention} is already locked."

        await self.bot.db.save_lockdown_snapshot(
            channel.guild.id, channel.id, overwrite.send_messages
        )
        overwrite.send_messages = False
        try:
            await channel.set_permissions(
                everyone,
                overwrite=overwrite,
                reason=f"MYRO Lockdown by {moderator_id}: {reason}",
            )
        except discord.Forbidden:
            return False, f"Missing permissions to lock {channel.mention}."
        except discord.HTTPException as exc:
            return False, f"Failed to lock {channel.mention}: `{exc}`"

        return True, f"{channel.mention} is now sealed."

    async def unlock_channel(
        self,
        channel: discord.TextChannel,
        reason: str,
        moderator_id: int,
    ) -> tuple[bool, str]:
        everyone = channel.guild.default_role
        overwrite = channel.overwrites_for(everyone)
        found, prev_val = await self.bot.db.pop_lockdown_snapshot(channel.guild.id, channel.id)

        if not found and overwrite.send_messages is not False:
            return False, f"{channel.mention} is not locked."

        overwrite.send_messages = prev_val if found else None
        try:
            await channel.set_permissions(
                everyone,
                overwrite=overwrite,
                reason=f"MYRO Unlock by {moderator_id}: {reason}",
            )
        except discord.Forbidden:
            return False, f"Missing permissions to unlock {channel.mention}."
        except discord.HTTPException as exc:
            return False, f"Failed to unlock {channel.mention}: `{exc}`"

        return True, f"{channel.mention} has been unlocked and prior permissions restored."

    async def lockdown_server(
        self,
        guild: discord.Guild,
        reason: str,
        moderator_id: int,
    ) -> tuple[int, int]:
        """Lock all viewable text channels in `guild`. Returns `(locked_count, failed_count)`."""
        async with self._guild_lock(guild.id):
            everyone = guild.default_role
            locked = 0
            failed = 0
            for channel in guild.text_channels:
                overwrite = channel.overwrites_for(everyone)
                if overwrite.view_channel is False:
                    continue
                if overwrite.send_messages is False:
                    continue
                await self.bot.db.save_lockdown_snapshot(
                    guild.id, channel.id, overwrite.send_messages
                )
                overwrite.send_messages = False
                try:
                    await channel.set_permissions(
                        everyone,
                        overwrite=overwrite,
                        reason=f"MYRO Server Lockdown: {reason}",
                    )
                    locked += 1
                    await asyncio.sleep(0.15)
                except (discord.Forbidden, discord.HTTPException):
                    failed += 1

            await self.bot.db.update_config(guild.id, lockdown_active=True)

            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="warning",
                    threat_type="SERVER_LOCKDOWN",
                    perpetrator_id=moderator_id if moderator_id else None,
                    target_info=f"{locked} text channel(s)",
                    action_taken="Perimeter Lockdown Engaged",
                    details=f"**Reason:** {reason}\n**Failed channels:** `{failed}`",
                    include_actions=False,
                )
            return locked, failed

    async def unlock_server(
        self,
        guild: discord.Guild,
        reason: str,
        moderator_id: int,
    ) -> tuple[int, int]:
        """Restore all channels snapshotted during server lockdown."""
        async with self._guild_lock(guild.id):
            everyone = guild.default_role
            snapshots = await self.bot.db.pop_all_lockdown_snapshots(guild.id)
            restored = 0
            failed = 0

            for channel_id, prev_val in snapshots:
                channel = guild.get_channel(channel_id)
                if not isinstance(channel, discord.TextChannel):
                    continue
                overwrite = channel.overwrites_for(everyone)
                overwrite.send_messages = prev_val
                try:
                    await channel.set_permissions(
                        everyone,
                        overwrite=overwrite,
                        reason=f"MYRO Server Unlock: {reason}",
                    )
                    restored += 1
                    await asyncio.sleep(0.15)
                except (discord.Forbidden, discord.HTTPException):
                    failed += 1

            await self.bot.db.update_config(guild.id, lockdown_active=False)

            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="secure",
                    threat_type="SERVER_UNLOCK",
                    perpetrator_id=moderator_id if moderator_id else None,
                    target_info=f"{restored} text channel(s)",
                    action_taken="Perimeter Lockdown Lifted",
                    details=f"**Reason:** {reason}\n**Failed channels:** `{failed}`",
                    include_actions=False,
                )
            return restored, failed

    # ------------------------------------------------------------------
    # Hybrid Commands (Slash + Prefix)
    # ------------------------------------------------------------------
    @commands.hybrid_command(
        name="quarantine",
        aliases=["q"],
        description="Strip all roles from a member, archive them, and apply MYRO-QUARANTINE.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Target member to isolate.", reason="Reason for quarantine.")
    async def cmd_quarantine(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "Manual security isolation",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
        if not (is_owner or ctx.author.guild_permissions.manage_roles):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Manage Roles** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        if not is_owner and member.top_role >= ctx.author.top_role:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Hierarchy Violation",
                    body="You cannot quarantine a member with an equal or higher role.",
                    severity="warning",
                ),
            )
            return

        await ctx.defer(ephemeral=False)
        ok, msg = await self.quarantine_member(
            guild=ctx.guild,
            member=member,
            reason=reason,
            moderator_id=ctx.author.id,
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Containment Protocol Executed" if ok else "Containment Failed",
                subtitle="QUARANTINE SUBSYSTEM",
                body=msg,
                severity="warning" if ok else "error",
                fields=[
                    ("Target", f"{member.mention} (`{member.id}`)"),
                    ("Reason", reason),
                    ("Operator", ctx.author.mention),
                ],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=not ok,
        )

    @commands.hybrid_command(
        name="unquarantine",
        aliases=["uq"],
        description="Release a quarantined member and restore their archived roles.",
    )
    @commands.guild_only()
    @app_commands.describe(member="Quarantined member to release.", reason="Reason for release.")
    async def cmd_unquarantine(
        self,
        ctx: commands.Context,
        member: discord.Member,
        *,
        reason: str = "Cleared by security operator",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
        if not (is_owner or ctx.author.guild_permissions.manage_roles):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Requires **Manage Roles** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        await ctx.defer(ephemeral=False)
        ok, msg = await self.unquarantine_member(
            guild=ctx.guild,
            member=member,
            reason=reason,
            moderator_id=ctx.author.id,
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Containment Lifted" if ok else "Release Failed",
                subtitle="QUARANTINE SUBSYSTEM",
                body=msg,
                severity="secure" if ok else "error",
                fields=[
                    ("Target", f"{member.mention} (`{member.id}`)"),
                    ("Reason", reason),
                    ("Operator", ctx.author.mention),
                ],
                thumbnail_url=member.display_avatar.url,
            ),
            ephemeral=not ok,
        )

    @commands.hybrid_command(
        name="lockdown",
        aliases=["lock"],
        description="Lock a specific channel or the entire server (omit channel for full server lockdown).",
    )
    @commands.guild_only()
    @app_commands.describe(
        channel="Optional channel to lock. Leave empty to lock the entire server.",
        reason="Reason for lockdown.",
    )
    async def cmd_lockdown(
        self,
        ctx: commands.Context,
        channel: Optional[discord.TextChannel] = None,
        *,
        reason: str = "Security perimeter lockdown",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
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

        await ctx.defer(ephemeral=False)
        if channel is not None:
            ok, msg = await self.lockdown_channel(channel, reason, ctx.author.id)
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('LOCK')} Channel Lockdown Engaged" if ok else "Lockdown Skipped",
                    subtitle="PERIMETER CONTROL",
                    body=msg,
                    severity="warning" if ok else "info",
                    fields=[("Reason", reason), ("Operator", ctx.author.mention)],
                ),
                ephemeral=not ok,
            )
        else:
            locked, failed = await self.lockdown_server(
                ctx.guild, reason, ctx.author.id
            )
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('LOCK')} SERVER-WIDE LOCKDOWN ENGAGED",
                    subtitle="EMERGENCY PERIMETER SEAL ACTIVE",
                    body=(
                        f"MYRO has sealed **{locked}** text channel(s) across **{ctx.guild.name}**.\n"
                        f"Run `/unlock` or `!unlock` to restore every channel's exact prior permissions."
                    ),
                    severity="critical",
                    fields=[
                        ("Channels Sealed", f"`{locked}`"),
                        ("Failed", f"`{failed}`"),
                        ("Reason", reason),
                        ("Operator", ctx.author.mention),
                    ],
                ),
                ephemeral=False,
            )

    @commands.hybrid_command(
        name="unlock",
        aliases=["ul"],
        description="Unlock a specific channel or lift server-wide lockdown (omit channel for full server).",
    )
    @commands.guild_only()
    @app_commands.describe(
        channel="Optional channel to unlock. Leave empty to lift full server lockdown.",
        reason="Reason for unlocking.",
    )
    async def cmd_unlock(
        self,
        ctx: commands.Context,
        channel: Optional[discord.TextChannel] = None,
        *,
        reason: str = "Perimeter threat cleared",
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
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

        await ctx.defer(ephemeral=False)
        if channel is not None:
            ok, msg = await self.unlock_channel(channel, reason, ctx.author.id)
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('UNLOCK')} Channel Unlocked" if ok else "Unlock Skipped",
                    subtitle="PERIMETER CONTROL",
                    body=msg,
                    severity="secure" if ok else "info",
                    fields=[("Reason", reason), ("Operator", ctx.author.mention)],
                ),
                ephemeral=not ok,
            )
        else:
            restored, failed = await self.unlock_server(
                ctx.guild, reason, ctx.author.id
            )
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('UNLOCK')} SERVER-WIDE LOCKDOWN LIFTED",
                    subtitle="PERIMETER RESTORED",
                    body=f"MYRO restored permissions on **{restored}** channel(s).",
                    severity="secure",
                    fields=[
                        ("Channels Restored", f"`{restored}`"),
                        ("Failed", f"`{failed}`"),
                        ("Reason", reason),
                        ("Operator", ctx.author.mention),
                    ],
                ),
                ephemeral=False,
            )


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(QuarantineCog(bot))
