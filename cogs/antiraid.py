"""
MYRO — Anti-Raid & Perimeter Defense Cog.

Provides:
  • Join-velocity raid detector (auto-triggers server lockdown on join spikes)
  • Minimum account-age gate & suspicious profile heuristics
  • Persistent Components v2 Verification Gate (button + anti-bot modal or
    one-click verification mode) via `/verify setup`
"""

from __future__ import annotations

import logging
import re
import secrets
import string
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import TYPE_CHECKING

import discord
from discord import app_commands, ui
from discord.ext import commands

from core.emojis import Emojis
from core.ui import Theme, build_notice_view, divider, send_ctx_v2, send_v2, ts

if TYPE_CHECKING:
    from main import MyroBot

log = logging.getLogger("myro.antiraid")

_SUSPICIOUS_NAME_RE = re.compile(
    r"(?:discord\.gg|nitro|free[_\-\s]?gift|hype[_\-\s]?squad|discord[_\-\s]?staff|^[a-z]{3,5}\d{5,}$)",
    re.IGNORECASE,
)


def _generate_challenge_code(length: int = 6) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


# ----------------------------------------------------------------------
# Interactive Verification Modal & Persistent Dynamic Button
# ----------------------------------------------------------------------
class VerificationChallengeModal(ui.Modal, title="MYRO Perimeter Verification"):
    """Anti-bot challenge modal presented when verification_mode == 'modal'."""

    def __init__(self, expected_code: str, role_id: int) -> None:
        super().__init__(timeout=180.0)
        self.expected_code = expected_code
        self.role_id = role_id
        self.code_input = ui.TextInput(
            label=f"Enter Clearance Code: {expected_code}",
            placeholder=f"Type {expected_code} exactly (case-insensitive)",
            min_length=len(expected_code),
            max_length=len(expected_code),
            required=True,
        )
        self.add_item(self.code_input)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or not isinstance(interaction.user, discord.Member):
            return

        entered = self.code_input.value.strip().upper()
        if entered != self.expected_code:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Verification Code Mismatch",
                    subtitle="PERIMETER GATE // RETRY REQUIRED",
                    body="The clearance code you entered did not match. Click **Verify Identity** to generate a new challenge.",
                    severity="warning",
                ),
            )
            return

        await _grant_verified_role(interaction, guild, interaction.user, self.role_id)


async def _grant_verified_role(
    interaction: discord.Interaction,
    guild: discord.Guild,
    member: discord.Member,
    role_id: int,
) -> None:
    role = guild.get_role(role_id)
    if role is None:
        await send_v2(
            interaction,
            build_notice_view(
                title="Verification Role Missing",
                body="The configured verified role no longer exists. Contact a server administrator.",
                severity="error",
            ),
        )
        return

    if role in member.roles:
        await send_v2(
            interaction,
            build_notice_view(
                title="Already Verified",
                subtitle="CLEARANCE ACTIVE",
                body=f"You already hold the {role.mention} clearance role.",
                severity="secure",
            ),
        )
        return

    try:
        await member.add_roles(role, reason="MYRO Perimeter Verification passed")
    except discord.Forbidden:
        await send_v2(
            interaction,
            build_notice_view(
                title="Role Assignment Blocked",
                body="MYRO lacks permission or role hierarchy to assign the verified role.",
                severity="error",
            ),
        )
        return
    except discord.HTTPException as exc:
        await send_v2(
            interaction,
            build_notice_view(
                title="Verification Error",
                body=f"Discord API error: `{exc}`",
                severity="error",
            ),
        )
        return

    await send_v2(
        interaction,
        build_notice_view(
            title=f"{Emojis.text('VERIFY')} Perimeter Clearance Granted",
            subtitle=f"NODE: {guild.name.upper()} // ACCESS UNLOCKED",
            body=f"Welcome {member.mention}. You have passed MYRO verification and received {role.mention}.",
            severity="secure",
            thumbnail_url=member.display_avatar.url,
        ),
    )


class VerifyGateButton(
    ui.DynamicItem[ui.Button],
    template=r"myro:verify:start:(?P<guild_id>\d+)",
):
    """Persistent verification trigger button embedded inside the Components v2 gate."""

    def __init__(self, guild_id: int) -> None:
        self.guild_id = guild_id
        super().__init__(
            ui.Button(
                label="Verify Identity",
                style=discord.ButtonStyle.success,
                emoji=Emojis.component("VERIFY"),
                custom_id=f"myro:verify:start:{guild_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Button,
        match: re.Match[str],
    ) -> VerifyGateButton:
        return cls(guild_id=int(match.group("guild_id")))

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or guild.id != self.guild_id or not isinstance(interaction.user, discord.Member):
            return

        bot: MyroBot = interaction.client  # type: ignore[assignment]
        cfg = await bot.db.get_config(guild.id)

        if cfg.verification_role_id is None:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Verification Not Configured",
                    body="No verified role is currently bound. Ask an administrator to run `/verify setup`.",
                    severity="warning",
                ),
            )
            return

        # Block quarantined members from bypassing isolation via verification
        q_record = await bot.db.get_quarantine(guild.id, interaction.user.id)
        if q_record is not None:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Quarantine Hold Active",
                    body="Your account is currently in **MYRO-QUARANTINE** and cannot self-verify.",
                    severity="critical",
                ),
            )
            return

        if cfg.verification_mode == "oneclick":
            await _grant_verified_role(interaction, guild, interaction.user, cfg.verification_role_id)
        else:
            code = _generate_challenge_code(6)
            await interaction.response.send_modal(
                VerificationChallengeModal(expected_code=code, role_id=cfg.verification_role_id)
            )


def build_verification_panel(guild: discord.Guild, mode: str) -> ui.LayoutView:
    """Build the persistent Components v2 Verification Gate panel."""
    view = ui.LayoutView(timeout=None)
    container = ui.Container()

    mode_desc = (
        "Interactive anti-bot clearance code challenge"
        if mode == "modal"
        else "Instant one-click perimeter authentication"
    )

    header = (
        f"## {Emojis.text('SHIELD')} MYRO PERIMETER VERIFICATION GATE\n"
        f"-# NODE: {guild.name.upper()} // ZERO-TRUST ENTRY PROTOCOL"
    )
    body = (
        "This server is protected by **MYRO** real-time perimeter defense.\n"
        "Click **Verify Identity** below to authenticate your session and unlock server channels.\n\n"
        f"{Emojis.text('ARROW')} **Protocol Mode:** `{mode.upper()}` — {mode_desc}\n"
        f"{Emojis.text('ARROW')} **Automated Threat Screening:** `ACTIVE`"
    )

    if guild.icon is not None:
        container.add_item(
            ui.Section(header, body, accessory=ui.Thumbnail(media=guild.icon.url))
        )
    else:
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        container.add_item(ui.TextDisplay(body))

    container.add_item(divider())
    container.add_item(ui.ActionRow(VerifyGateButton(guild.id)))
    container.add_item(divider())
    container.add_item(ui.TextDisplay("-# MYRO PERIMETER DEFENSE • PERSISTENT VERIFICATION GATE"))

    view.add_item(container)
    return view


# ----------------------------------------------------------------------
# Anti-Raid Cog
# ----------------------------------------------------------------------
class AntiRaidCog(commands.Cog):
    """Join-velocity raid detector, account-age gate, and verification system."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot
        # guild_id -> deque[float] of join timestamps
        self._join_windows: dict[int, deque[float]] = defaultdict(deque)
        # guild_id -> monotonic timestamp of last auto-lockdown trigger
        self._raid_cooldown: dict[int, float] = {}

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        if member.bot:
            return

        guild = member.guild
        cfg = await self.bot.db.get_config(guild.id)
        if not cfg.antiraid_enabled:
            return

        if await self.bot.db.is_whitelisted(
            guild.id, guild.owner_id, member.id, [], module="antiraid"
        ):
            return

        # 1. Join-Velocity Raid Detector
        now = time.monotonic()
        dq = self._join_windows[guild.id]
        dq.append(now)
        while dq and (now - dq[0]) > cfg.raid_join_window:
            dq.popleft()

        if len(dq) >= cfg.raid_join_limit:
            last_raid = self._raid_cooldown.get(guild.id, 0.0)
            if (now - last_raid) > 60.0 and not cfg.lockdown_active:
                self._raid_cooldown[guild.id] = now
                burst_count = len(dq)
                dq.clear()
                await self._trigger_raid_lockdown(guild, burst_count, cfg.raid_join_window)

        # 2. Minimum Account-Age Gate & Suspicious Profile Detection
        account_age_days = (datetime.now(timezone.utc) - member.created_at).days
        risk_flags: list[str] = []

        if cfg.min_account_age_days > 0 and account_age_days < cfg.min_account_age_days:
            risk_flags.append(
                f"Account age `{account_age_days}d` < minimum `{cfg.min_account_age_days}d`"
            )

        if member.avatar is None and account_age_days < 7:
            risk_flags.append("Default avatar on newly created account (<7d)")

        if _SUSPICIOUS_NAME_RE.search(member.name):
            risk_flags.append(f"Suspicious username pattern (`{member.name}`)")

        if risk_flags:
            await self._handle_suspicious_join(
                guild=guild,
                member=member,
                action=cfg.suspicious_profile_action,
                flags=risk_flags,
            )

    async def _trigger_raid_lockdown(
        self, guild: discord.Guild, join_count: int, window_seconds: int
    ) -> None:
        """Auto-engage server lockdown on join-velocity raid spike."""
        quarantine_cog = self.bot.get_cog("QuarantineCog")
        locked = 0
        if quarantine_cog is not None:
            locked, _ = await quarantine_cog.lockdown_server(  # type: ignore[attr-defined]
                guild=guild,
                reason=f"Auto-Raid Defense: {join_count} joins in {window_seconds}s",
                moderator_id=self.bot.user.id if self.bot.user else 0,
            )

        logging_cog = self.bot.get_cog("LoggingCog")
        if logging_cog is not None:
            await logging_cog.log_incident(  # type: ignore[attr-defined]
                guild=guild,
                severity="critical",
                threat_type="ANTIRAID::JOIN_VELOCITY_SPIKE",
                perpetrator=None,
                target_info=f"**{guild.name}** (`{locked}` channels sealed)",
                action_taken="Automatic Server Lockdown Engaged",
                details=(
                    f"**Detected Velocity:** `{join_count}` joins within `{window_seconds}s`\n"
                    f"**Mitigation:** Server-wide lockdown activated. Run `/unlock` once the raid subsides."
                ),
                include_actions=False,
            )

    async def _handle_suspicious_join(
        self,
        *,
        guild: discord.Guild,
        member: discord.Member,
        action: str,
        flags: list[str],
    ) -> None:
        reason = "; ".join(flags)
        action_taken = "Forensic Alert Only"

        if action == "kick":
            try:
                await member.kick(reason=f"MYRO Anti-Raid Gate: {reason}")
                action_taken = "Kicked at Perimeter Gate"
            except (discord.Forbidden, discord.HTTPException) as exc:
                action_taken = f"Kick Failed ({exc})"
        elif action == "quarantine":
            quarantine_cog = self.bot.get_cog("QuarantineCog")
            if quarantine_cog is not None:
                ok, msg = await quarantine_cog.quarantine_member(  # type: ignore[attr-defined]
                    guild=guild,
                    member=member,
                    reason=f"MYRO Anti-Raid Gate: {reason}",
                    moderator_id=self.bot.user.id if self.bot.user else 0,
                    log_event=False,
                )
                action_taken = "Auto-Quarantined" if ok else f"Quarantine Failed ({msg})"

        logging_cog = self.bot.get_cog("LoggingCog")
        if logging_cog is not None:
            await logging_cog.log_incident(  # type: ignore[attr-defined]
                guild=guild,
                severity="warning",
                threat_type="ANTIRAID::SUSPICIOUS_PROFILE",
                perpetrator=member,
                target_info=f"{member.mention} (Created {ts(int(member.created_at.timestamp()), 'R')})",
                action_taken=action_taken,
                details="\n".join(f"{Emojis.text('ARROW')} {flag}" for flag in flags),
            )

    @commands.hybrid_group(
        name="verify",
        aliases=["v"],
        description="Configure and deploy the MYRO Components v2 Verification Gate.",
    )
    @commands.guild_only()
    async def verify_group(self, ctx: commands.Context) -> None:
        if ctx.invoked_subcommand is None:
            cfg = await self.bot.db.get_config(ctx.guild.id)  # type: ignore[union-attr]
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title=f"{Emojis.text('VERIFY')} Verification Gate Usage",
                    body=(
                        f"Deploy a persistent verification gate using:\n"
                        f"`{cfg.prefix}verify setup #channel @VerifiedRole [modal|oneclick]`\n"
                        f"or `/verify setup`."
                    ),
                    severity="system",
                ),
            )

    @verify_group.command(
        name="setup",
        description="Deploy the persistent MYRO Components v2 Verification Gate to a channel.",
    )
    @commands.guild_only()
    @app_commands.describe(
        channel="Channel where the verification panel will be posted.",
        verified_role="Role granted upon successful verification.",
        mode="Challenge modal (anti-bot code) or one-click verification.",
    )
    @app_commands.choices(
        mode=[
            app_commands.Choice(name="Challenge Modal (Recommended)", value="modal"),
            app_commands.Choice(name="One-Click Verification", value="oneclick"),
        ]
    )
    async def verify_setup(
        self,
        ctx: commands.Context,
        channel: discord.TextChannel,
        verified_role: discord.Role,
        mode: str = "modal",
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
                    body="Requires **Administrator** or Owner/Extra Owner authority.",
                    severity="critical",
                ),
            )
            return

        mode = mode.lower().strip()
        if mode not in ("modal", "oneclick"):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Verification Mode",
                    body="Valid modes are `modal` or `oneclick`.",
                    severity="warning",
                ),
            )
            return

        if ctx.guild.me and verified_role >= ctx.guild.me.top_role:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Role Hierarchy Error",
                    body=f"MYRO cannot assign {verified_role.mention} because it is equal to or higher than MYRO's top role.",
                    severity="warning",
                ),
            )
            return

        await self.bot.db.update_config(
            ctx.guild.id,
            verification_channel_id=channel.id,
            verification_role_id=verified_role.id,
            verification_mode=mode,
        )

        panel = build_verification_panel(ctx.guild, mode)
        try:
            await channel.send(view=panel)
        except (discord.Forbidden, discord.HTTPException) as exc:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Deployment Failed",
                    body=f"Could not post verification panel in {channel.mention}: `{exc}`",
                    severity="error",
                ),
            )
            return

        await send_ctx_v2(
            ctx,
            build_notice_view(
                title=f"{Emojis.text('VERIFY')} Verification Gate Deployed",
                subtitle="PERIMETER PROTOCOL ONLINE",
                body=f"Persistent Components v2 verification panel deployed in {channel.mention}.",
                severity="secure",
                fields=[
                    ("Verified Role", verified_role.mention),
                    ("Mode", f"`{mode.upper()}`"),
                ],
            ),
        )


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(AntiRaidCog(bot))
