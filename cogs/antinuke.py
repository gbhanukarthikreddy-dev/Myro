"""
MYRO — Anti-Nuke Engine, Auto-Mod Threat Shield & Trust Hierarchy Cog.

Real-time audit log inspection with low-latency sliding-window detection:
  • Mass bans, mass kicks
  • Mass channel create / delete / update (with auto-cleanup & restoration)
  • Mass role create / delete / update (with auto-cleanup & restoration)
  • Unauthorized webhook creation / spam (auto-deletes rogue webhooks)
  • Unverified bot additions (auto-removes rogue bots & punishes adder)
  • Server & Vanity URL tampering (auto-reverts name/vanity best-effort)
  • Auto-Mod & Threat Shield: anti-spam, anti-mass-mention, anti-invite,
    anti-phishing link filter, and dangerous permission-escalation guard
  • Strict Trust Hierarchy: `/extraowner` (Server Owner only) and
    `/whitelist` (Server Owner + Extra Owners only)
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Callable, Coroutine, Optional, Union

import discord
from discord import app_commands
from discord.ext import commands

from core.emojis import Emojis
from core.ui import build_notice_view, send_ctx_v2

if TYPE_CHECKING:
    from main import MyroBot

log = logging.getLogger("myro.antinuke")

# Invite & phishing detection patterns
_INVITE_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:discord\.gg|discord(?:app)?\.com/invite)/([a-zA-Z0-9\-]+)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://([^\s/]+)", re.IGNORECASE)
_PHISHING_HOST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"dis[ck0o]r[dtl1][^.\s]*\.(?:com|net|org|ru|xyz|gift|click|top|site)", re.I),
    re.compile(r"d[i1l]scord-(?:nitro|gift|app|airdrop|promo)", re.I),
    re.compile(r"ste[a4]m(?:commun[i1l]ty|powered|gift)[^.\s]*\.(?:ru|xyz|tk|ml|ga|cf|top|click)", re.I),
    re.compile(r"(?:free-?nitro|nitro-?gift|discord-?drop|airdrop-?nitro)", re.I),
)
_SAFE_DISCORD_HOSTS = {
    "discord.com",
    "www.discord.com",
    "discordapp.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "status.discord.com",
    "support.discord.com",
    "discord.gg",
    "discord.new",
    "discord.gift",
}

DANGEROUS_PERMISSIONS = (
    "administrator",
    "manage_guild",
    "manage_roles",
    "manage_channels",
    "ban_members",
    "kick_members",
    "manage_webhooks",
)


def _has_dangerous_perms(perms: discord.Permissions) -> list[str]:
    return [name for name in DANGEROUS_PERMISSIONS if getattr(perms, name, False)]


class AntiNukeCog(commands.Cog):
    """Real-time Anti-Nuke, Auto-Mod Threat Shield, and Trust Hierarchy."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot
        # (guild_id, actor_id, event_key) -> deque[float]
        self._event_windows: dict[tuple[int, int, str], deque[float]] = defaultdict(deque)
        # (guild_id, actor_id) -> asyncio.Lock to serialize concurrent punishments
        self._actor_locks: dict[tuple[int, int], asyncio.Lock] = {}
        # (guild_id, actor_id) -> timestamp of last punishment (avoid duplicate loops)
        self._punish_cooldown: dict[tuple[int, int], float] = {}
        # (guild_id, user_id) -> deque[float] for automod anti-spam
        self._spam_windows: dict[tuple[int, int], deque[float]] = defaultdict(deque)

    def _actor_lock(self, guild_id: int, actor_id: int) -> asyncio.Lock:
        key = (guild_id, actor_id)
        lock = self._actor_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._actor_locks[key] = lock
        return lock

    # ------------------------------------------------------------------
    # Audit Log & Trust Helpers
    # ------------------------------------------------------------------
    async def _find_audit_actor(
        self,
        guild: discord.Guild,
        action: discord.AuditLogAction,
        *,
        target_id: Optional[int] = None,
        max_age: float = 8.0,
    ) -> Optional[discord.abc.User]:
        """Inspect guild audit logs with minimal latency to identify the actor."""
        me = guild.me
        if me is None or not me.guild_permissions.view_audit_log:
            return None

        now = datetime.now(timezone.utc)
        try:
            async for entry in guild.audit_logs(limit=6, action=action):
                age = (now - entry.created_at).total_seconds()
                if age > max_age:
                    break
                if target_id is not None and entry.target is not None:
                    entry_tid = getattr(entry.target, "id", None)
                    if entry_tid is not None and entry_tid != target_id:
                        continue
                return entry.user
        except (discord.Forbidden, discord.HTTPException):
            return None
        return None

    async def _is_actor_exempt(
        self, guild: discord.Guild, actor: discord.abc.User, module: str = "antinuke"
    ) -> bool:
        """Return True if actor is MYRO itself, Server Owner, Extra Owner, or whitelisted."""
        if self.bot.user and actor.id == self.bot.user.id:
            return True
        if guild.owner_id is not None and actor.id == guild.owner_id:
            return True
        member = guild.get_member(actor.id)
        role_ids = [r.id for r in member.roles] if member else []
        return await self.bot.db.is_whitelisted(
            guild.id, guild.owner_id, actor.id, role_ids, module=module
        )

    # ------------------------------------------------------------------
    # Sliding-Window Breach Evaluation & Automated Punishment
    # ------------------------------------------------------------------
    async def _evaluate_breach(
        self,
        *,
        guild: discord.Guild,
        actor: discord.abc.User,
        event_key: str,
        threat_label: str,
        target_info: str,
        cleanup_coro: Optional[Callable[[], Coroutine[object, object, Optional[str]]]] = None,
    ) -> None:
        """Track event velocity and execute instant punishment if threshold is breached."""
        cfg = await self.bot.db.get_config(guild.id)
        if not cfg.antinuke_enabled:
            return

        if await self._is_actor_exempt(guild, actor, module="antinuke"):
            return

        rule = cfg.antinuke_thresholds.get(event_key, {"limit": 3, "window": 10})
        limit = max(1, int(rule.get("limit", 3)))
        window = max(1, int(rule.get("window", 10)))

        now = time.monotonic()
        dq = self._event_windows[(guild.id, actor.id, event_key)]
        dq.append(now)
        while dq and (now - dq[0]) > window:
            dq.popleft()

        if len(dq) < limit:
            return

        # Threshold breached! Serialize punishment per actor
        async with self._actor_lock(guild.id, actor.id):
            last_punished = self._punish_cooldown.get((guild.id, actor.id), 0.0)
            cleanup_note = ""
            if cleanup_coro is not None:
                try:
                    res = await cleanup_coro()
                    if res:
                        cleanup_note = f"\n**Auto-Remediation:** {res}"
                except Exception as exc:
                    log.debug("Auto-remediation error in guild %s: %s", guild.id, exc)

            if (now - last_punished) < 12.0:
                return
            self._punish_cooldown[(guild.id, actor.id)] = now
            dq.clear()

            action_taken = await self._execute_punishment(
                guild=guild,
                actor=actor,
                mode=cfg.antinuke_punishment,
                reason=f"MYRO Anti-Nuke: {threat_label} ({limit} events / {window}s)",
            )

            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="critical",
                    threat_type=f"ANTINUKE::{threat_label}",
                    perpetrator=actor,
                    target_info=target_info,
                    action_taken=action_taken,
                    details=(
                        f"**Rule Triggered:** `{event_key}` exceeded `{limit}` actions in `{window}s`\n"
                        f"**Configured Mode:** `{cfg.antinuke_punishment.upper()}`"
                        f"{cleanup_note}"
                    ),
                )

    async def _execute_punishment(
        self,
        *,
        guild: discord.Guild,
        actor: discord.abc.User,
        mode: str,
        reason: str,
    ) -> str:
        """Apply configured Anti-Nuke punishment: quarantine, kick, or ban."""
        member = guild.get_member(actor.id)
        mode = mode.lower()

        if mode == "ban":
            try:
                await guild.ban(
                    discord.Object(id=actor.id),
                    reason=reason,
                    delete_message_seconds=0,
                )
                return "Perpetrator Banned"
            except (discord.Forbidden, discord.HTTPException) as exc:
                return f"Ban Failed ({exc}) — Check Bot Hierarchy"

        if mode == "kick":
            if member is None:
                return "Kick Skipped (Perpetrator already left)"
            try:
                await member.kick(reason=reason)
                return "Perpetrator Kicked"
            except (discord.Forbidden, discord.HTTPException) as exc:
                return f"Kick Failed ({exc}) — Check Bot Hierarchy"

        # Default: Strip Roles + Quarantine
        quarantine_cog = self.bot.get_cog("QuarantineCog")
        if member is not None and quarantine_cog is not None:
            ok, msg = await quarantine_cog.quarantine_member(  # type: ignore[attr-defined]
                guild=guild,
                member=member,
                reason=reason,
                moderator_id=self.bot.user.id if self.bot.user else 0,
                log_event=False,
            )
            if ok:
                return "Roles Stripped + Quarantined"
            return f"Quarantine Failed ({msg})"

        # Fallback if member already left or cog missing: try banning if severe
        try:
            await guild.ban(discord.Object(id=actor.id), reason=reason, delete_message_seconds=0)
            return "Fallback Ban Executed"
        except (discord.Forbidden, discord.HTTPException) as exc:
            return f"Punishment Failed ({exc})"

    # ------------------------------------------------------------------
    # Anti-Nuke Event Listeners
    # ------------------------------------------------------------------
    @commands.Cog.listener()
    async def on_member_ban(self, guild: discord.Guild, user: discord.User) -> None:
        actor = await self._find_audit_actor(guild, discord.AuditLogAction.ban, target_id=user.id)
        if actor is None:
            return
        await self._evaluate_breach(
            guild=guild,
            actor=actor,
            event_key="ban",
            threat_label="MASS_BAN",
            target_info=f"{user} (`{user.id}`)",
        )

    @commands.Cog.listener()
    async def on_member_remove(self, member: discord.Member) -> None:
        actor = await self._find_audit_actor(
            member.guild, discord.AuditLogAction.kick, target_id=member.id, max_age=5.0
        )
        if actor is None:
            return
        await self._evaluate_breach(
            guild=member.guild,
            actor=actor,
            event_key="kick",
            threat_label="MASS_KICK",
            target_info=f"{member} (`{member.id}`)",
        )

    @commands.Cog.listener()
    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel) -> None:
        actor = await self._find_audit_actor(
            channel.guild, discord.AuditLogAction.channel_create, target_id=channel.id
        )
        if actor is None:
            return

        async def _cleanup() -> Optional[str]:
            try:
                await channel.delete(reason="MYRO Anti-Nuke: Cleanup unauthorized channel")
                return f"Deleted rogue channel `#{channel.name}`"
            except (discord.Forbidden, discord.HTTPException):
                return None

        await self._evaluate_breach(
            guild=channel.guild,
            actor=actor,
            event_key="channel_create",
            threat_label="MASS_CHANNEL_CREATE",
            target_info=f"`#{channel.name}` (`{channel.id}`)",
            cleanup_coro=_cleanup,
        )

    @commands.Cog.listener()
    async def on_guild_channel_delete(self, channel: discord.abc.GuildChannel) -> None:
        actor = await self._find_audit_actor(
            channel.guild, discord.AuditLogAction.channel_delete, target_id=channel.id
        )
        if actor is None:
            return

        async def _restore() -> Optional[str]:
            try:
                if isinstance(channel, discord.TextChannel):
                    await channel.guild.create_text_channel(
                        name=channel.name,
                        category=channel.category,
                        topic=channel.topic,
                        overwrites=channel.overwrites,
                        nsfw=channel.nsfw,
                        slowmode_delay=channel.slowmode_delay,
                        reason="MYRO Anti-Nuke: Auto-restore deleted channel",
                    )
                    return f"Restored text channel `#{channel.name}`"
                if isinstance(channel, discord.VoiceChannel):
                    await channel.guild.create_voice_channel(
                        name=channel.name,
                        category=channel.category,
                        overwrites=channel.overwrites,
                        user_limit=channel.user_limit,
                        reason="MYRO Anti-Nuke: Auto-restore deleted voice channel",
                    )
                    return f"Restored voice channel `{channel.name}`"
                if isinstance(channel, discord.CategoryChannel):
                    await channel.guild.create_category(
                        name=channel.name,
                        overwrites=channel.overwrites,
                        reason="MYRO Anti-Nuke: Auto-restore deleted category",
                    )
                    return f"Restored category `{channel.name}`"
            except (discord.Forbidden, discord.HTTPException):
                return None
            return None

        await self._evaluate_breach(
            guild=channel.guild,
            actor=actor,
            event_key="channel_delete",
            threat_label="MASS_CHANNEL_DELETE",
            target_info=f"`#{channel.name}` (`{channel.id}`)",
            cleanup_coro=_restore,
        )

    @commands.Cog.listener()
    async def on_guild_channel_update(
        self, before: discord.abc.GuildChannel, after: discord.abc.GuildChannel
    ) -> None:
        if before.name == after.name and before.overwrites == after.overwrites:
            return
        actor = await self._find_audit_actor(
            after.guild, discord.AuditLogAction.channel_update, target_id=after.id
        )
        if actor is None:
            return
        await self._evaluate_breach(
            guild=after.guild,
            actor=actor,
            event_key="channel_update",
            threat_label="MASS_CHANNEL_UPDATE",
            target_info=f"`#{after.name}` (`{after.id}`)",
        )

    @commands.Cog.listener()
    async def on_guild_role_create(self, role: discord.Role) -> None:
        actor = await self._find_audit_actor(
            role.guild, discord.AuditLogAction.role_create, target_id=role.id
        )
        if actor is None:
            return

        async def _cleanup() -> Optional[str]:
            try:
                await role.delete(reason="MYRO Anti-Nuke: Cleanup unauthorized role")
                return f"Deleted rogue role `@{role.name}`"
            except (discord.Forbidden, discord.HTTPException):
                return None

        await self._evaluate_breach(
            guild=role.guild,
            actor=actor,
            event_key="role_create",
            threat_label="MASS_ROLE_CREATE",
            target_info=f"`@{role.name}` (`{role.id}`)",
            cleanup_coro=_cleanup,
        )

    @commands.Cog.listener()
    async def on_guild_role_delete(self, role: discord.Role) -> None:
        actor = await self._find_audit_actor(
            role.guild, discord.AuditLogAction.role_delete, target_id=role.id
        )
        if actor is None:
            return

        async def _restore() -> Optional[str]:
            try:
                await role.guild.create_role(
                    name=role.name,
                    permissions=role.permissions,
                    colour=role.colour,
                    hoist=role.hoist,
                    mentionable=role.mentionable,
                    reason="MYRO Anti-Nuke: Auto-restore deleted role",
                )
                return f"Restored role `@{role.name}`"
            except (discord.Forbidden, discord.HTTPException):
                return None

        await self._evaluate_breach(
            guild=role.guild,
            actor=actor,
            event_key="role_delete",
            threat_label="MASS_ROLE_DELETE",
            target_info=f"`@{role.name}` (`{role.id}`)",
            cleanup_coro=_restore,
        )

    @commands.Cog.listener()
    async def on_guild_role_update(self, before: discord.Role, after: discord.Role) -> None:
        if before.permissions == after.permissions and before.name == after.name:
            return

        actor = await self._find_audit_actor(
            after.guild, discord.AuditLogAction.role_update, target_id=after.id
        )
        if actor is None:
            return

        # 1. Dangerous Permission-Escalation Guard (Auto-Mod Threat Shield)
        cfg = await self.bot.db.get_config(after.guild.id)
        if cfg.automod_enabled and cfg.automod_perm_guard:
            before_danger = set(_has_dangerous_perms(before.permissions))
            after_danger = set(_has_dangerous_perms(after.permissions))
            escalated = sorted(after_danger - before_danger)
            if escalated and not await self._is_actor_exempt(after.guild, actor, module="antinuke"):
                reverted = False
                try:
                    await after.edit(
                        permissions=before.permissions,
                        reason="MYRO Threat Shield: Reverted unauthorized permission escalation",
                    )
                    reverted = True
                except (discord.Forbidden, discord.HTTPException):
                    pass

                action = await self._execute_punishment(
                    guild=after.guild,
                    actor=actor,
                    mode=cfg.antinuke_punishment,
                    reason=f"MYRO Threat Shield: Permission escalation on @{after.name} ({', '.join(escalated)})",
                )
                logging_cog = self.bot.get_cog("LoggingCog")
                if logging_cog is not None:
                    await logging_cog.log_incident(  # type: ignore[attr-defined]
                        guild=after.guild,
                        severity="critical",
                        threat_type="PERM_ESCALATION_GUARD",
                        perpetrator=actor,
                        target_info=f"Role `@{after.name}` (`{after.id}`)",
                        action_taken=f"{action} | Reverted: `{reverted}`",
                        details=f"**Escalated Permissions:** `{', '.join(escalated)}`",
                    )
                return

        # 2. Mass Role Update Anti-Nuke check
        await self._evaluate_breach(
            guild=after.guild,
            actor=actor,
            event_key="role_update",
            threat_label="MASS_ROLE_UPDATE",
            target_info=f"`@{after.name}` (`{after.id}`)",
        )

    @commands.Cog.listener()
    async def on_member_update(self, before: discord.Member, after: discord.Member) -> None:
        """Guard against unauthorized assignment of roles containing dangerous permissions."""
        if before.roles == after.roles:
            return

        cfg = await self.bot.db.get_config(after.guild.id)
        if not (cfg.automod_enabled and cfg.automod_perm_guard):
            return

        added_roles = [r for r in after.roles if r not in before.roles]
        dangerous_added = [r for r in added_roles if _has_dangerous_perms(r.permissions)]
        if not dangerous_added:
            return

        actor = await self._find_audit_actor(
            after.guild, discord.AuditLogAction.member_role_update, target_id=after.id
        )
        if actor is None or await self._is_actor_exempt(after.guild, actor, module="antinuke"):
            return

        # Revert the unauthorized dangerous role grant
        reverted = False
        try:
            await after.remove_roles(
                *dangerous_added,
                reason="MYRO Threat Shield: Reverted unauthorized dangerous role assignment",
            )
            reverted = True
        except (discord.Forbidden, discord.HTTPException):
            pass

        action = await self._execute_punishment(
            guild=after.guild,
            actor=actor,
            mode=cfg.antinuke_punishment,
            reason=f"MYRO Threat Shield: Unauthorized dangerous role grant to {after}",
        )
        logging_cog = self.bot.get_cog("LoggingCog")
        if logging_cog is not None:
            role_list = ", ".join(f"`@{r.name}`" for r in dangerous_added)
            await logging_cog.log_incident(  # type: ignore[attr-defined]
                guild=after.guild,
                severity="critical",
                threat_type="DANGEROUS_ROLE_GRANT",
                perpetrator=actor,
                target_info=f"{after.mention} (`{after.id}`)",
                action_taken=f"{action} | Reverted: `{reverted}`",
                details=f"**Blocked Roles:** {role_list}",
            )

    @commands.Cog.listener()
    async def on_webhooks_update(self, channel: discord.abc.GuildChannel) -> None:
        guild = channel.guild
        cfg = await self.bot.db.get_config(guild.id)
        if not cfg.antinuke_enabled:
            return

        actor = await self._find_audit_actor(guild, discord.AuditLogAction.webhook_create)
        if actor is None:
            return
        if await self._is_actor_exempt(guild, actor, module="antinuke"):
            return

        async def _cleanup_webhooks() -> Optional[str]:
            deleted = 0
            if isinstance(channel, (discord.TextChannel, discord.ForumChannel)):
                try:
                    webhooks = await channel.webhooks()
                    for wh in webhooks:
                        if wh.user and wh.user.id == actor.id:
                            await wh.delete(reason="MYRO Anti-Nuke: Unauthorized webhook purge")
                            deleted += 1
                except (discord.Forbidden, discord.HTTPException):
                    pass
            return f"Purged `{deleted}` unauthorized webhook(s) in `#{channel.name}`" if deleted else None

        await self._evaluate_breach(
            guild=guild,
            actor=actor,
            event_key="webhook_create",
            threat_label="UNAUTHORIZED_WEBHOOK",
            target_info=f"`#{channel.name}` (`{channel.id}`)",
            cleanup_coro=_cleanup_webhooks,
        )

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        """Detect unauthorized / unverified bot additions."""
        if not member.bot:
            return

        guild = member.guild
        cfg = await self.bot.db.get_config(guild.id)
        if not cfg.antinuke_enabled:
            return

        actor = await self._find_audit_actor(
            guild, discord.AuditLogAction.bot_add, target_id=member.id, max_age=15.0
        )
        if actor is not None and await self._is_actor_exempt(guild, actor, module="antinuke"):
            return

        is_verified_bot = bool(member.public_flags.verified_bot)
        if is_verified_bot and actor is None:
            return

        async def _remove_bot() -> Optional[str]:
            try:
                await member.ban(
                    reason="MYRO Anti-Nuke: Unverified / unauthorized bot addition",
                    delete_message_seconds=0,
                )
                return f"Banned rogue bot `{member}` (`{member.id}`)"
            except (discord.Forbidden, discord.HTTPException):
                try:
                    await member.kick(reason="MYRO Anti-Nuke: Unauthorized bot addition")
                    return f"Kicked rogue bot `{member}` (`{member.id}`)"
                except (discord.Forbidden, discord.HTTPException):
                    return None

        if actor is not None:
            await self._evaluate_breach(
                guild=guild,
                actor=actor,
                event_key="bot_add",
                threat_label="UNVERIFIED_BOT_ADD" if not is_verified_bot else "UNAUTHORIZED_BOT_ADD",
                target_info=f"Bot {member.mention} (`{member.id}` • Verified: `{is_verified_bot}`)",
                cleanup_coro=_remove_bot,
            )
        elif not is_verified_bot:
            note = await _remove_bot()
            logging_cog = self.bot.get_cog("LoggingCog")
            if logging_cog is not None:
                await logging_cog.log_incident(  # type: ignore[attr-defined]
                    guild=guild,
                    severity="critical",
                    threat_type="UNVERIFIED_BOT_ADD",
                    perpetrator=member,
                    target_info=f"Bot `{member}` (`{member.id}`)",
                    action_taken=note or "Removal Attempted",
                    details="Unverified bot joined without a whitelisted adder.",
                )

    @commands.Cog.listener()
    async def on_guild_update(self, before: discord.Guild, after: discord.Guild) -> None:
        """Detect server name / vanity URL tampering."""
        name_changed = before.name != after.name
        vanity_changed = before.vanity_url_code != after.vanity_url_code
        if not (name_changed or vanity_changed):
            return

        actor = await self._find_audit_actor(after, discord.AuditLogAction.guild_update)
        if actor is None:
            return

        changes: list[str] = []
        if name_changed:
            changes.append(f"Name: `{before.name}` → `{after.name}`")
        if vanity_changed:
            changes.append(f"Vanity: `{before.vanity_url_code}` → `{after.vanity_url_code}`")

        async def _revert_guild() -> Optional[str]:
            reverted_parts: list[str] = []
            try:
                if name_changed:
                    await after.edit(
                        name=before.name,
                        reason="MYRO Anti-Nuke: Restore tampered server name",
                    )
                    reverted_parts.append(f"name → `{before.name}`")
            except (discord.Forbidden, discord.HTTPException):
                pass
            return f"Reverted {', '.join(reverted_parts)}" if reverted_parts else None

        await self._evaluate_breach(
            guild=after,
            actor=actor,
            event_key="guild_update",
            threat_label="VANITY_OR_GUILD_TAMPER" if vanity_changed else "GUILD_TAMPER",
            target_info=" | ".join(changes),
            cleanup_coro=_revert_guild,
        )

    # ------------------------------------------------------------------
    # Auto-Mod & Threat Shield (Message Inspection)
    # ------------------------------------------------------------------
    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        if message.guild is None or message.author.bot:
            return
        if not isinstance(message.author, discord.Member):
            return

        cfg = await self.bot.db.get_config(message.guild.id)
        if not cfg.automod_enabled:
            return

        if await self._is_actor_exempt(message.guild, message.author, module="automod"):
            return

        # 1. Anti-Phishing Link Filter
        if cfg.automod_anti_phishing and message.content:
            for match in _URL_RE.finditer(message.content):
                host = match.group(1).lower().split(":")[0]
                if host in _SAFE_DISCORD_HOSTS:
                    continue
                if any(pat.search(message.content) for pat in _PHISHING_HOST_PATTERNS):
                    await self._handle_automod_violation(
                        message=message,
                        threat_type="AUTOMOD::PHISHING_LINK",
                        reason=f"Suspicious/phishing domain detected (`{host}`)",
                        timeout_seconds=600,
                        severity="critical",
                    )
                    return

        # 2. Anti-Invite Filter
        if cfg.automod_anti_invite and message.content:
            inv_match = _INVITE_RE.search(message.content)
            if inv_match:
                code = inv_match.group(1)
                if message.guild.vanity_url_code and code.lower() == message.guild.vanity_url_code.lower():
                    pass
                else:
                    await self._handle_automod_violation(
                        message=message,
                        threat_type="AUTOMOD::DISCORD_INVITE",
                        reason=f"Unauthorized Discord invite link (`{code}`)",
                        timeout_seconds=120,
                        severity="warning",
                    )
                    return

        # 3. Anti-Mass-Mention
        if cfg.automod_anti_mention:
            mention_count = len(set(m.id for m in message.mentions)) + len(
                set(r.id for r in message.role_mentions)
            )
            if message.mention_everyone:
                mention_count += cfg.automod_mention_limit
            if mention_count >= cfg.automod_mention_limit:
                await self._handle_automod_violation(
                    message=message,
                    threat_type="AUTOMOD::MASS_MENTION",
                    reason=f"Exceeded mention threshold (`{mention_count}` >= `{cfg.automod_mention_limit}`)",
                    timeout_seconds=180,
                    severity="warning",
                )
                return

        # 4. Anti-Spam Sliding Window
        if cfg.automod_anti_spam:
            now = time.monotonic()
            dq = self._spam_windows[(message.guild.id, message.author.id)]
            dq.append(now)
            while dq and (now - dq[0]) > cfg.automod_spam_window:
                dq.popleft()
            if len(dq) >= cfg.automod_spam_limit:
                dq.clear()
                await self._handle_automod_violation(
                    message=message,
                    threat_type="AUTOMOD::MESSAGE_SPAM",
                    reason=f"Spam velocity exceeded (`{cfg.automod_spam_limit}` msgs / `{cfg.automod_spam_window}s`)",
                    timeout_seconds=60,
                    severity="warning",
                )

    async def _handle_automod_violation(
        self,
        *,
        message: discord.Message,
        threat_type: str,
        reason: str,
        timeout_seconds: int,
        severity: str,
    ) -> None:
        assert message.guild is not None
        assert isinstance(message.author, discord.Member)

        try:
            await message.delete()
        except (discord.Forbidden, discord.NotFound, discord.HTTPException):
            pass

        timed_out = False
        try:
            until = datetime.now(timezone.utc) + timedelta(seconds=timeout_seconds)
            await message.author.timeout(until, reason=f"MYRO Auto-Mod: {reason}")
            timed_out = True
        except (discord.Forbidden, discord.HTTPException):
            pass

        try:
            notice = build_notice_view(
                title="Threat Shield Intercepted",
                subtitle=threat_type,
                body=f"{message.author.mention}, your message was neutralized.\n**Reason:** {reason}",
                severity=severity,
                timeout=15.0,
            )
            warn_msg = await message.channel.send(view=notice)
            await warn_msg.delete(delay=8.0)
        except (discord.Forbidden, discord.HTTPException):
            pass

        logging_cog = self.bot.get_cog("LoggingCog")
        if logging_cog is not None:
            excerpt = (message.content[:180] + "…") if len(message.content) > 180 else message.content
            await logging_cog.log_incident(  # type: ignore[attr-defined]
                guild=message.guild,
                severity=severity,
                threat_type=threat_type,
                perpetrator=message.author,
                target_info=f"<#{message.channel.id}>",
                action_taken=f"Message Deleted + Timeout {timeout_seconds}s" if timed_out else "Message Deleted",
                details=f"**Reason:** {reason}\n**Excerpt:** `{excerpt or '[empty]'}`",
            )

    # ------------------------------------------------------------------
    # Trust Hierarchy Hybrid Commands: /extraowner (!extraowner) & /whitelist (!whitelist)
    # ------------------------------------------------------------------
    @commands.hybrid_group(
        name="extraowner",
        aliases=["eo"],
        description="Manage designated Extra Owners (Server Owner only).",
        fallback="list",
    )
    @commands.guild_only()
    async def extraowner_group(self, ctx: commands.Context) -> None:
        assert ctx.guild is not None
        owners = await self.bot.db.get_extra_owners(ctx.guild.id)
        lines = [f"{Emojis.text('CROWN')} **Server Owner:** <@{ctx.guild.owner_id}>"]
        if owners:
            lines.extend(f"{Emojis.text('ARROW')} <@{uid}> (`{uid}`)" for uid in owners)
        else:
            lines.append("-# No Extra Owners designated yet.")

        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Trust Hierarchy — Owners",
                subtitle=f"NODE: {ctx.guild.name.upper()}",
                body="\n".join(lines),
                severity="system",
            ),
        )

    @extraowner_group.command(name="add", description="Designate a trusted Extra Owner (Server Owner only).")
    @commands.guild_only()
    @app_commands.describe(member="User to grant Extra Owner security authority.")
    async def extraowner_add(self, ctx: commands.Context, member: discord.Member) -> None:
        assert ctx.guild is not None
        if ctx.author.id != ctx.guild.owner_id:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Owner Clearance Required",
                    body="Only the **Server Owner** can designate Extra Owners.",
                    severity="critical",
                ),
            )
            return

        if member.bot:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Target",
                    body="Bots cannot be designated as Extra Owners. Use `/whitelist add` or `!whitelist add` for trusted bots.",
                    severity="warning",
                ),
            )
            return

        await self.bot.db.add_extra_owner(ctx.guild.id, member.id, ctx.author.id)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('CROWN')} Extra Owner Designated",
                subtitle="TRUST HIERARCHY UPDATED",
                body=f"{member.mention} now holds **Extra Owner** authority for MYRO security settings and whitelists.",
                severity="secure",
                fields=[("Target", f"{member.mention} (`{member.id}`)"), ("Authorized By", ctx.author.mention)],
            ),
        )

    @extraowner_group.command(name="remove", aliases=["rm", "del"], description="Revoke Extra Owner authority (Server Owner only).")
    @commands.guild_only()
    @app_commands.describe(member="User whose Extra Owner clearance will be revoked.")
    async def extraowner_remove(self, ctx: commands.Context, member: discord.Member) -> None:
        assert ctx.guild is not None
        if ctx.author.id != ctx.guild.owner_id:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Owner Clearance Required",
                    body="Only the **Server Owner** can revoke Extra Owners.",
                    severity="critical",
                ),
            )
            return

        removed = await self.bot.db.remove_extra_owner(ctx.guild.id, member.id)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Extra Owner Revoked" if removed else "Not Found",
                body=(
                    f"{member.mention} has been removed from the Extra Owner registry."
                    if removed
                    else f"{member.mention} is not a registered Extra Owner."
                ),
                severity="warning" if removed else "info",
            ),
        )

    @commands.hybrid_group(
        name="whitelist",
        aliases=["wl"],
        description="Manage MYRO security whitelists (Server Owner & Extra Owners only).",
        fallback="list",
    )
    @commands.guild_only()
    async def whitelist_group(self, ctx: commands.Context) -> None:
        assert ctx.guild is not None
        entries = await self.bot.db.get_whitelist(ctx.guild.id)
        if not entries:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('WHITELIST')} Whitelist Registry Empty",
                    body="Only the **Server Owner** and **Extra Owners** currently bypass MYRO defenses.",
                    severity="system",
                ),
            )
            return

        lines: list[str] = []
        for entry in entries[:25]:
            tid = entry["target_id"]
            ttype = entry["target_type"]
            mod = entry["module"].upper()
            mention = f"<@&{tid}>" if ttype == "role" else f"<@{tid}>"
            lines.append(f"{Emojis.text('ARROW')} {mention} • `{ttype.upper()}` • Scope: `{mod}`")

        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('WHITELIST')} Active Whitelist ({len(entries)})",
                subtitle=f"NODE: {ctx.guild.name.upper()}",
                body="\n".join(lines),
                severity="system",
            ),
        )

    @whitelist_group.command(name="add", description="Whitelist a user, bot, or role for a security module.")
    @commands.guild_only()
    @app_commands.describe(
        target="User, bot, or role to whitelist.",
        module="Security scope: global, antinuke, antiraid, or automod.",
    )
    @app_commands.choices(
        module=[
            app_commands.Choice(name="Global (All Modules)", value="global"),
            app_commands.Choice(name="Anti-Nuke", value="antinuke"),
            app_commands.Choice(name="Anti-Raid", value="antiraid"),
            app_commands.Choice(name="Auto-Mod", value="automod"),
        ]
    )
    async def whitelist_add(
        self,
        ctx: commands.Context,
        target: Union[discord.Member, discord.Role],
        module: str = "global",
    ) -> None:
        assert ctx.guild is not None
        if not await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        ):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Trust Clearance Denied",
                    body="Only the **Server Owner** and **Extra Owners** can modify the MYRO whitelist.",
                    severity="critical",
                ),
            )
            return

        module = module.lower().strip()
        if module not in ("global", "antinuke", "antiraid", "automod"):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Module Scope",
                    body="Valid scopes are: `global`, `antinuke`, `antiraid`, `automod`.",
                    severity="warning",
                ),
            )
            return

        if isinstance(target, discord.Member):
            target_id = target.id
            target_type = "bot" if target.bot else "user"
            label = f"{target.mention} (`{target_type.upper()}`)"
        else:
            target_id = target.id
            target_type = "role"
            label = f"{target.mention} (`ROLE`)"

        await self.bot.db.add_whitelist(
            guild_id=ctx.guild.id,
            target_id=target_id,
            target_type=target_type,
            module=module,
            added_by=ctx.author.id,
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('WHITELIST')} Whitelist Entry Added",
                subtitle=f"SCOPE: {module.upper()}",
                body=f"{label} is now whitelisted for **{module.upper()}**.",
                severity="secure",
                fields=[("Authorized By", ctx.author.mention)],
            ),
        )

    @whitelist_group.command(name="remove", aliases=["rm", "del"], description="Remove a user, bot, or role from the whitelist.")
    @commands.guild_only()
    @app_commands.describe(
        target="User, bot, or role to remove.",
        module="Specific module scope to remove (leave empty to remove from all scopes).",
    )
    @app_commands.choices(
        module=[
            app_commands.Choice(name="Global", value="global"),
            app_commands.Choice(name="Anti-Nuke", value="antinuke"),
            app_commands.Choice(name="Anti-Raid", value="antiraid"),
            app_commands.Choice(name="Auto-Mod", value="automod"),
        ]
    )
    async def whitelist_remove(
        self,
        ctx: commands.Context,
        target: Union[discord.Member, discord.Role],
        module: Optional[str] = None,
    ) -> None:
        assert ctx.guild is not None
        if not await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        ):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Trust Clearance Denied",
                    body="Only the **Server Owner** and **Extra Owners** can modify the MYRO whitelist.",
                    severity="critical",
                ),
            )
            return

        if module is not None:
            module = module.lower().strip()
            if module not in ("global", "antinuke", "antiraid", "automod"):
                await send_ctx_v2(
                    ctx,
                    build_notice_view(
                        title="Invalid Module Scope",
                        body="Valid scopes are: `global`, `antinuke`, `antiraid`, `automod`.",
                        severity="warning",
                    ),
                )
                return

        count = await self.bot.db.remove_whitelist(ctx.guild.id, target.id, module=module)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Whitelist Entry Removed" if count else "No Matching Entry",
                body=(
                    f"Removed `{count}` whitelist entry/entries for {target.mention}."
                    if count
                    else f"{target.mention} had no matching whitelist entry."
                ),
                severity="warning" if count else "info",
            ),
        )


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(AntiNukeCog(bot))
