"""
MYRO — Interactive Security Command Center (Components v2 Dashboard).

`/myro panel` opens a futuristic, persistent multi-view Components v2 Container
dashboard with live in-place updates for:
  • Overview & Live Threat Telemetry
  • Anti-Nuke Engine (toggle, punishment mode, live threshold modal)
  • Anti-Raid & Perimeter Defense (toggle, raid/age tuning modal, action cycle)
  • Auto-Mod & Threat Shield (granular sub-module toggles)
  • Trust Hierarchy & Whitelist (live view + add/remove modal)
  • Forensic Incident Feed

All interactive controls are registered as persistent `DynamicItem`s so
dashboards remain fully operational across bot restarts.
"""

from __future__ import annotations

import difflib
import re
import time
from typing import TYPE_CHECKING, Optional

import discord
from discord import app_commands, ui
from discord.ext import commands

from core.database import GuildConfig
from core.emojis import Emojis
from core.ui import Theme, badge, build_notice_view, divider, send_ctx_v2, send_v2, ts

if TYPE_CHECKING:
    from main import MyroBot


async def _require_trusted_owner(interaction: discord.Interaction) -> bool:
    """Enforce strict Server Owner / Extra Owner access control for mutations."""
    guild = interaction.guild
    if guild is None:
        return False
    bot: MyroBot = interaction.client  # type: ignore[assignment]
    if await bot.db.is_trusted_owner(guild.id, guild.owner_id, interaction.user.id):
        return True
    await send_v2(
        interaction,
        build_notice_view(
            title="Clearance Denied",
            subtitle="TRUST HIERARCHY ENFORCEMENT",
            body="Only the **Server Owner** and designated **Extra Owners** can modify MYRO security modules or whitelists.",
            severity="critical",
        ),
        ephemeral=True,
    )
    return False


# ----------------------------------------------------------------------
# Interactive Configuration Modals
# ----------------------------------------------------------------------
class AntiNukeThresholdModal(ui.Modal, title="MYRO — Edit Anti-Nuke Threshold"):
    """Modal for live-updating any Anti-Nuke event rate threshold & window."""

    event_key = ui.TextInput(
        label="Event Key",
        placeholder="ban | kick | channel_delete | role_delete | webhook_create | bot_add | guild_update",
        required=True,
        max_length=32,
    )
    limit_input = ui.TextInput(
        label="Max Actions (Limit)",
        placeholder="e.g. 2",
        required=True,
        max_length=4,
    )
    window_input = ui.TextInput(
        label="Time Window (Seconds)",
        placeholder="e.g. 10",
        required=True,
        max_length=4,
    )

    def __init__(self, bot: MyroBot, guild: discord.Guild) -> None:
        super().__init__(timeout=180.0)
        self.bot = bot
        self.guild = guild

    async def on_submit(self, interaction: discord.Interaction) -> None:
        cfg = await self.bot.db.get_config(self.guild.id)
        key = self.event_key.value.strip().lower()
        if key not in cfg.antinuke_thresholds:
            valid = ", ".join(f"`{k}`" for k in cfg.antinuke_thresholds)
            await send_v2(
                interaction,
                build_notice_view(
                    title="Invalid Event Key",
                    body=f"Unknown key `{key}`.\n**Valid keys:** {valid}",
                    severity="warning",
                ),
            )
            return

        try:
            limit = max(1, min(50, int(self.limit_input.value.strip())))
            window = max(1, min(300, int(self.window_input.value.strip())))
        except ValueError:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Invalid Numeric Input",
                    body="Limit and Window must be whole numbers.",
                    severity="warning",
                ),
            )
            return

        updated = {k: dict(v) for k, v in cfg.antinuke_thresholds.items()}
        updated[key] = {"limit": limit, "window": window}
        await self.bot.db.update_config(self.guild.id, antinuke_thresholds=updated)

        new_view = await render_dashboard_view(self.bot, self.guild, page="antinuke")
        await interaction.response.edit_message(view=new_view)


class AntiRaidTuningModal(ui.Modal, title="MYRO — Tune Anti-Raid Perimeter"):
    """Modal for live-updating join-velocity and minimum account-age parameters."""

    def __init__(self, bot: MyroBot, guild: discord.Guild, cfg: GuildConfig) -> None:
        super().__init__(timeout=180.0)
        self.bot = bot
        self.guild = guild

        self.join_limit = ui.TextInput(
            label="Raid Join Spike Limit (members)",
            default=str(cfg.raid_join_limit),
            required=True,
            max_length=4,
        )
        self.join_window = ui.TextInput(
            label="Raid Detection Window (seconds)",
            default=str(cfg.raid_join_window),
            required=True,
            max_length=4,
        )
        self.min_age = ui.TextInput(
            label="Minimum Account Age (days, 0 = off)",
            default=str(cfg.min_account_age_days),
            required=True,
            max_length=4,
        )
        self.add_item(self.join_limit)
        self.add_item(self.join_window)
        self.add_item(self.min_age)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        try:
            limit = max(2, min(100, int(self.join_limit.value.strip())))
            window = max(2, min(120, int(self.join_window.value.strip())))
            min_age = max(0, min(365, int(self.min_age.value.strip())))
        except ValueError:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Invalid Numeric Input",
                    body="All perimeter parameters must be whole integers.",
                    severity="warning",
                ),
            )
            return

        await self.bot.db.update_config(
            self.guild.id,
            raid_join_limit=limit,
            raid_join_window=window,
            min_account_age_days=min_age,
        )
        new_view = await render_dashboard_view(self.bot, self.guild, page="antiraid")
        await interaction.response.edit_message(view=new_view)


class WhitelistManageModal(ui.Modal, title="MYRO — Manage Whitelist Entry"):
    """Modal to add or remove a User, Bot, or Role ID from the whitelist."""

    target_id_input = ui.TextInput(
        label="Target User, Bot, or Role ID",
        placeholder="Paste 17-20 digit Discord snowflake ID",
        required=True,
        max_length=22,
    )
    module_input = ui.TextInput(
        label="Module Scope (global | antinuke | antiraid | automod)",
        default="global",
        required=True,
        max_length=16,
    )

    def __init__(self, bot: MyroBot, guild: discord.Guild, mode: str) -> None:
        super().__init__(timeout=180.0)
        self.bot = bot
        self.guild = guild
        self.mode = mode  # 'add' | 'remove'

    async def on_submit(self, interaction: discord.Interaction) -> None:
        raw_id = self.target_id_input.value.strip()
        if not raw_id.isdigit():
            await send_v2(
                interaction,
                build_notice_view(
                    title="Invalid ID",
                    body="Please provide a valid numeric Discord User, Bot, or Role ID.",
                    severity="warning",
                ),
            )
            return

        target_id = int(raw_id)
        module = self.module_input.value.strip().lower()
        if module not in ("global", "antinuke", "antiraid", "automod"):
            await send_v2(
                interaction,
                build_notice_view(
                    title="Invalid Scope",
                    body="Scope must be one of: `global`, `antinuke`, `antiraid`, `automod`.",
                    severity="warning",
                ),
            )
            return

        if self.mode == "add":
            role = self.guild.get_role(target_id)
            member = self.guild.get_member(target_id)
            if role is not None:
                target_type = "role"
            elif member is not None and member.bot:
                target_type = "bot"
            else:
                target_type = "user"

            await self.bot.db.add_whitelist(
                guild_id=self.guild.id,
                target_id=target_id,
                target_type=target_type,
                module=module,
                added_by=interaction.user.id,
            )
        else:
            await self.bot.db.remove_whitelist(
                self.guild.id, target_id, module=None if module == "global" else module
            )

        new_view = await render_dashboard_view(self.bot, self.guild, page="whitelist")
        await interaction.response.edit_message(view=new_view)


# ----------------------------------------------------------------------
# Persistent Dynamic Controls for the Command Center
# ----------------------------------------------------------------------
class DashNavSelect(
    ui.DynamicItem[ui.Select],
    template=r"myro:dash:nav:(?P<guild_id>\d+)",
):
    """Persistent navigation selector for switching dashboard pages in-place."""

    def __init__(self, guild_id: int, current_page: str = "overview") -> None:
        self.guild_id = guild_id
        options = [
            discord.SelectOption(
                label="Command Overview",
                value="overview",
                description="Live threat posture, quarantine count & perimeter status",
                emoji=Emojis.component("SHIELD"),
                default=current_page == "overview",
            ),
            discord.SelectOption(
                label="Anti-Nuke Engine",
                value="antinuke",
                description="Thresholds, punishment mode & automated remediation",
                emoji=Emojis.component("ALERT"),
                default=current_page == "antinuke",
            ),
            discord.SelectOption(
                label="Anti-Raid & Verification",
                value="antiraid",
                description="Join velocity detector, account-age gate & verify panel",
                emoji=Emojis.component("RAID"),
                default=current_page == "antiraid",
            ),
            discord.SelectOption(
                label="Auto-Mod & Threat Shield",
                value="automod",
                description="Anti-spam, mass-mention, phishing & perm-escalation guard",
                emoji=Emojis.component("AUTOMOD"),
                default=current_page == "automod",
            ),
            discord.SelectOption(
                label="Trust & Whitelist",
                value="whitelist",
                description="Server owner, extra owners & module whitelists",
                emoji=Emojis.component("WHITELIST"),
                default=current_page == "whitelist",
            ),
            discord.SelectOption(
                label="Forensic Incidents",
                value="incidents",
                description="Recent security incidents and response telemetry",
                emoji=Emojis.component("LOGS"),
                default=current_page == "incidents",
            ),
        ]
        super().__init__(
            ui.Select(
                placeholder="Select MYRO Subsystem…",
                options=options,
                custom_id=f"myro:dash:nav:{guild_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Select,
        match: re.Match[str],
    ) -> DashNavSelect:
        return cls(guild_id=int(match.group("guild_id")))

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or guild.id != self.guild_id:
            return
        bot: MyroBot = interaction.client  # type: ignore[assignment]
        selected_page = self.item.values[0]
        new_view = await render_dashboard_view(bot, guild, page=selected_page)
        await interaction.response.edit_message(view=new_view)


class DashPunishmentSelect(
    ui.DynamicItem[ui.Select],
    template=r"myro:dash:punish:(?P<guild_id>\d+)",
):
    """Persistent selector to switch Anti-Nuke automated punishment mode."""

    def __init__(self, guild_id: int, current_mode: str = "quarantine") -> None:
        self.guild_id = guild_id
        options = [
            discord.SelectOption(
                label="Strip Roles + Quarantine",
                value="quarantine",
                description="Archive roles & isolate under MYRO-QUARANTINE",
                emoji=Emojis.component("QUARANTINE"),
                default=current_mode == "quarantine",
            ),
            discord.SelectOption(
                label="Kick Perpetrator",
                value="kick",
                description="Immediately expel offending account from server",
                emoji=Emojis.component("ALERT"),
                default=current_mode == "kick",
            ),
            discord.SelectOption(
                label="Ban Perpetrator",
                value="ban",
                description="Permanently ban offending account on breach",
                emoji=Emojis.component("BAN"),
                default=current_mode == "ban",
            ),
        ]
        super().__init__(
            ui.Select(
                placeholder="Anti-Nuke Punishment Mode…",
                options=options,
                custom_id=f"myro:dash:punish:{guild_id}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Select,
        match: re.Match[str],
    ) -> DashPunishmentSelect:
        return cls(guild_id=int(match.group("guild_id")))

    async def callback(self, interaction: discord.Interaction) -> None:
        if not await _require_trusted_owner(interaction):
            return
        assert interaction.guild is not None
        bot: MyroBot = interaction.client  # type: ignore[assignment]
        mode = self.item.values[0]
        await bot.db.update_config(interaction.guild.id, antinuke_punishment=mode)
        new_view = await render_dashboard_view(bot, interaction.guild, page="antinuke")
        await interaction.response.edit_message(view=new_view)


class DashActionButton(
    ui.DynamicItem[ui.Button],
    template=r"myro:dash:act:(?P<guild_id>\d+):(?P<page>[a-z]+):(?P<action>[a-z_]+)",
):
    """Unified persistent button handler for dashboard toggles, modals, and actions."""

    def __init__(
        self,
        guild_id: int,
        page: str,
        action: str,
        *,
        label: str,
        style: discord.ButtonStyle = discord.ButtonStyle.secondary,
        emoji_name: str = "SETTINGS",
    ) -> None:
        self.guild_id = guild_id
        self.page = page
        self.action = action
        super().__init__(
            ui.Button(
                label=label,
                style=style,
                emoji=Emojis.component(emoji_name),
                custom_id=f"myro:dash:act:{guild_id}:{page}:{action}",
            )
        )

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: ui.Button,
        match: re.Match[str],
    ) -> DashActionButton:
        return cls(
            guild_id=int(match.group("guild_id")),
            page=match.group("page"),
            action=match.group("action"),
            label=item.label or "Action",
            style=item.style,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None or guild.id != self.guild_id:
            return
        bot: MyroBot = interaction.client  # type: ignore[assignment]

        # Read-only refresh allowed for anyone who can view the panel
        if self.action == "refresh":
            new_view = await render_dashboard_view(bot, guild, page=self.page)
            await interaction.response.edit_message(view=new_view)
            return

        # All state mutations require Server Owner or Extra Owner
        if not await _require_trusted_owner(interaction):
            return

        cfg = await bot.db.get_config(guild.id)

        # Modal triggers
        if self.action == "edit_thresholds":
            await interaction.response.send_modal(AntiNukeThresholdModal(bot, guild))
            return
        if self.action == "tune_raid":
            await interaction.response.send_modal(AntiRaidTuningModal(bot, guild, cfg))
            return
        if self.action == "wl_add":
            await interaction.response.send_modal(WhitelistManageModal(bot, guild, mode="add"))
            return
        if self.action == "wl_remove":
            await interaction.response.send_modal(WhitelistManageModal(bot, guild, mode="remove"))
            return

        # Emergency lockdown toggle
        if self.action == "toggle_lockdown":
            quarantine_cog = bot.get_cog("QuarantineCog")
            if quarantine_cog is not None:
                await interaction.response.defer()
                if cfg.lockdown_active:
                    await quarantine_cog.unlock_server(  # type: ignore[attr-defined]
                        guild, "Lifted via MYRO Command Center", interaction.user.id
                    )
                else:
                    await quarantine_cog.lockdown_server(  # type: ignore[attr-defined]
                        guild, "Engaged via MYRO Command Center", interaction.user.id
                    )
                new_view = await render_dashboard_view(bot, guild, page=self.page)
                await interaction.edit_original_response(view=new_view)
                return

        # Boolean module toggles
        toggle_map: dict[str, tuple[str, bool]] = {
            "toggle_antinuke": ("antinuke_enabled", not cfg.antinuke_enabled),
            "toggle_antiraid": ("antiraid_enabled", not cfg.antiraid_enabled),
            "toggle_automod": ("automod_enabled", not cfg.automod_enabled),
            "toggle_spam": ("automod_anti_spam", not cfg.automod_anti_spam),
            "toggle_mention": ("automod_anti_mention", not cfg.automod_anti_mention),
            "toggle_invite": ("automod_anti_invite", not cfg.automod_anti_invite),
            "toggle_phishing": ("automod_anti_phishing", not cfg.automod_anti_phishing),
            "toggle_permguard": ("automod_perm_guard", not cfg.automod_perm_guard),
        }

        if self.action in toggle_map:
            col, new_val = toggle_map[self.action]
            await bot.db.update_config(guild.id, **{col: new_val})
        elif self.action == "cycle_profile_action":
            order = ["quarantine", "kick", "alert"]
            idx = (order.index(cfg.suspicious_profile_action) + 1) % len(order) if cfg.suspicious_profile_action in order else 0
            await bot.db.update_config(guild.id, suspicious_profile_action=order[idx])

        new_view = await render_dashboard_view(bot, guild, page=self.page)
        await interaction.response.edit_message(view=new_view)


# ----------------------------------------------------------------------
# Components v2 Dashboard Renderer
# ----------------------------------------------------------------------
async def render_dashboard_view(
    bot: MyroBot, guild: discord.Guild, page: str = "overview"
) -> ui.LayoutView:
    """Render the live Components v2 Container dashboard for `page`."""
    cfg = await bot.db.get_config(guild.id)
    quarantined_cnt = await bot.db.count_quarantined(guild.id)
    incidents_24h = await bot.db.count_incidents_since(guild.id, int(time.time()) - 86400)
    wl_entries = await bot.db.get_whitelist(guild.id)
    extra_owners = await bot.db.get_extra_owners(guild.id)

    # Live defense posture label
    if cfg.lockdown_active:
        posture = f"{Emojis.text('ALERT')} LOCKDOWN ACTIVE"
    elif not (cfg.antinuke_enabled and cfg.antiraid_enabled and cfg.automod_enabled):
        posture = f"{Emojis.text('QUARANTINE')} PARTIAL SHIELD"
    else:
        posture = f"{Emojis.text('ONLINE')} NOMINAL // ARMED"

    view = ui.LayoutView(timeout=None)
    container = ui.Container()

    header = (
        f"## {Emojis.text('SHIELD')} MYRO SECURITY COMMAND CENTER\n"
        f"-# NODE: {guild.name.upper()} // POSTURE: {posture} // VIEW: {page.upper()}"
    )

    # Page body + control rows
    control_rows: list[ui.ActionRow] = []

    if page == "overview":
        log_ch = f"<#{cfg.log_channel_id}>" if cfg.log_channel_id else "`Unbound (/logs setup)`"
        summary = (
            f"{badge('Anti-Nuke Engine', cfg.antinuke_enabled)}\n"
            f"{badge('Anti-Raid Perimeter', cfg.antiraid_enabled)}\n"
            f"{badge('Auto-Mod Threat Shield', cfg.automod_enabled)}"
        )
        telemetry = (
            f"### {Emojis.text('SCAN')} Live Telemetry\n"
            f"{Emojis.text('ARROW')} **Quarantined Accounts:** `{quarantined_cnt}`\n"
            f"{Emojis.text('ARROW')} **Incidents (24h):** `{incidents_24h}`\n"
            f"{Emojis.text('ARROW')} **Whitelist Entries:** `{len(wl_entries)}` • **Extra Owners:** `{len(extra_owners)}`\n"
            f"{Emojis.text('ARROW')} **Anti-Nuke Punishment:** `{cfg.antinuke_punishment.upper()}`\n"
            f"{Emojis.text('ARROW')} **Forensic Log Channel:** {log_ch}"
        )
        if guild.icon is not None:
            container.add_item(
                ui.Section(header, summary, accessory=ui.Thumbnail(media=guild.icon.url))
            )
        else:
            container.add_item(ui.TextDisplay(header))
            container.add_item(divider())
            container.add_item(ui.TextDisplay(summary))
        container.add_item(divider())
        container.add_item(ui.TextDisplay(telemetry))

        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "overview",
                    "toggle_lockdown",
                    label="Lift Lockdown" if cfg.lockdown_active else "Engage Lockdown",
                    style=discord.ButtonStyle.success if cfg.lockdown_active else discord.ButtonStyle.danger,
                    emoji_name="UNLOCK" if cfg.lockdown_active else "LOCK",
                ),
                DashActionButton(
                    guild.id,
                    "overview",
                    "refresh",
                    label="Refresh Telemetry",
                    style=discord.ButtonStyle.secondary,
                    emoji_name="REFRESH",
                ),
            )
        )

    elif page == "antinuke":
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        threshold_lines = [
            f"{Emojis.text('ARROW')} `{k}`: **{v['limit']}** actions / **{v['window']}s**"
            for k, v in cfg.antinuke_thresholds.items()
        ]
        container.add_item(
            ui.TextDisplay(
                f"{badge('Anti-Nuke Engine', cfg.antinuke_enabled)}\n"
                f"{Emojis.text('ARROW')} **Punishment Mode:** `{cfg.antinuke_punishment.upper()}`\n\n"
                f"### {Emojis.text('SETTINGS')} Active Rate Thresholds\n" + "\n".join(threshold_lines)
            )
        )
        control_rows.append(
            ui.ActionRow(DashPunishmentSelect(guild.id, current_mode=cfg.antinuke_punishment))
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "antinuke",
                    "toggle_antinuke",
                    label="Disable Anti-Nuke" if cfg.antinuke_enabled else "Enable Anti-Nuke",
                    style=discord.ButtonStyle.danger if cfg.antinuke_enabled else discord.ButtonStyle.success,
                    emoji_name="TOGGLE_OFF" if cfg.antinuke_enabled else "TOGGLE_ON",
                ),
                DashActionButton(
                    guild.id,
                    "antinuke",
                    "edit_thresholds",
                    label="Edit Thresholds",
                    style=discord.ButtonStyle.primary,
                    emoji_name="SETTINGS",
                ),
                DashActionButton(
                    guild.id,
                    "antinuke",
                    "refresh",
                    label="Refresh",
                    style=discord.ButtonStyle.secondary,
                    emoji_name="REFRESH",
                ),
            )
        )

    elif page == "antiraid":
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        v_role = f"<@&{cfg.verification_role_id}>" if cfg.verification_role_id else "`Not Configured (/verify setup)`"
        v_chan = f"<#{cfg.verification_channel_id}>" if cfg.verification_channel_id else "`None`"
        container.add_item(
            ui.TextDisplay(
                f"{badge('Anti-Raid Perimeter', cfg.antiraid_enabled)}\n\n"
                f"### {Emojis.text('RAID')} Perimeter Parameters\n"
                f"{Emojis.text('ARROW')} **Join-Velocity Trigger:** `{cfg.raid_join_limit}` joins / `{cfg.raid_join_window}s` → Auto-Lockdown\n"
                f"{Emojis.text('ARROW')} **Minimum Account Age:** `{cfg.min_account_age_days}` day(s)\n"
                f"{Emojis.text('ARROW')} **Suspicious Profile Action:** `{cfg.suspicious_profile_action.upper()}`\n"
                f"{Emojis.text('ARROW')} **Verification Gate:** {v_chan} → {v_role} (`{cfg.verification_mode.upper()}`)"
            )
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "antiraid",
                    "toggle_antiraid",
                    label="Disable Anti-Raid" if cfg.antiraid_enabled else "Enable Anti-Raid",
                    style=discord.ButtonStyle.danger if cfg.antiraid_enabled else discord.ButtonStyle.success,
                    emoji_name="TOGGLE_OFF" if cfg.antiraid_enabled else "TOGGLE_ON",
                ),
                DashActionButton(
                    guild.id,
                    "antiraid",
                    "tune_raid",
                    label="Tune Parameters",
                    style=discord.ButtonStyle.primary,
                    emoji_name="SETTINGS",
                ),
                DashActionButton(
                    guild.id,
                    "antiraid",
                    "cycle_profile_action",
                    label=f"Action: {cfg.suspicious_profile_action.upper()}",
                    style=discord.ButtonStyle.secondary,
                    emoji_name="QUARANTINE",
                ),
            )
        )

    elif page == "automod":
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        container.add_item(
            ui.TextDisplay(
                f"{badge('Master Threat Shield', cfg.automod_enabled)}\n\n"
                f"### {Emojis.text('AUTOMOD')} Sub-Module Matrix\n"
                f"{badge(f'Anti-Spam ({cfg.automod_spam_limit} msgs/{cfg.automod_spam_window}s)', cfg.automod_anti_spam)}\n"
                f"{badge(f'Anti-Mass-Mention (>={cfg.automod_mention_limit})', cfg.automod_anti_mention)}\n"
                f"{badge('Anti-Invite Filter', cfg.automod_anti_invite)}\n"
                f"{badge('Anti-Phishing Link Filter', cfg.automod_anti_phishing)}\n"
                f"{badge('Permission-Escalation Guard', cfg.automod_perm_guard)}"
            )
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_automod",
                    label="Master: ON" if cfg.automod_enabled else "Master: OFF",
                    style=discord.ButtonStyle.success if cfg.automod_enabled else discord.ButtonStyle.danger,
                    emoji_name="TOGGLE_ON" if cfg.automod_enabled else "TOGGLE_OFF",
                ),
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_spam",
                    label="Anti-Spam",
                    style=discord.ButtonStyle.primary if cfg.automod_anti_spam else discord.ButtonStyle.secondary,
                    emoji_name="AUTOMOD",
                ),
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_mention",
                    label="Anti-Mention",
                    style=discord.ButtonStyle.primary if cfg.automod_anti_mention else discord.ButtonStyle.secondary,
                    emoji_name="AUTOMOD",
                ),
            )
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_invite",
                    label="Anti-Invite",
                    style=discord.ButtonStyle.primary if cfg.automod_anti_invite else discord.ButtonStyle.secondary,
                    emoji_name="SHIELD",
                ),
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_phishing",
                    label="Anti-Phishing",
                    style=discord.ButtonStyle.primary if cfg.automod_anti_phishing else discord.ButtonStyle.secondary,
                    emoji_name="ALERT",
                ),
                DashActionButton(
                    guild.id,
                    "automod",
                    "toggle_permguard",
                    label="Perm Guard",
                    style=discord.ButtonStyle.primary if cfg.automod_perm_guard else discord.ButtonStyle.secondary,
                    emoji_name="LOCK",
                ),
            )
        )

    elif page == "whitelist":
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        owner_lines = [f"{Emojis.text('CROWN')} **Server Owner:** <@{guild.owner_id}>"]
        if extra_owners:
            owner_lines.append(
                f"{Emojis.text('ARROW')} **Extra Owners:** " + ", ".join(f"<@{u}>" for u in extra_owners)
            )
        else:
            owner_lines.append("-# No Extra Owners designated (`/extraowner add`).")

        if wl_entries:
            wl_lines = [
                f"{Emojis.text('ARROW')} {('<@&' + str(e['target_id']) + '>') if e['target_type'] == 'role' else ('<@' + str(e['target_id']) + '>')} "
                f"• `{e['target_type'].upper()}` • `{e['module'].upper()}`"
                for e in wl_entries[:12]
            ]
            wl_block = "\n".join(wl_lines)
        else:
            wl_block = "-# No custom whitelist entries. Only Owners bypass MYRO."

        container.add_item(
            ui.TextDisplay(
                "### Trust Hierarchy\n" + "\n".join(owner_lines) + "\n\n"
                f"### {Emojis.text('WHITELIST')} Whitelist Entries ({len(wl_entries)})\n" + wl_block
            )
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "whitelist",
                    "wl_add",
                    label="Add Whitelist",
                    style=discord.ButtonStyle.success,
                    emoji_name="WHITELIST",
                ),
                DashActionButton(
                    guild.id,
                    "whitelist",
                    "wl_remove",
                    label="Remove Whitelist",
                    style=discord.ButtonStyle.danger,
                    emoji_name="BAN",
                ),
                DashActionButton(
                    guild.id,
                    "whitelist",
                    "refresh",
                    label="Refresh",
                    style=discord.ButtonStyle.secondary,
                    emoji_name="REFRESH",
                ),
            )
        )

    else:  # incidents
        container.add_item(ui.TextDisplay(header))
        container.add_item(divider())
        recent = await bot.db.get_recent_incidents(guild.id, limit=8)
        if recent:
            inc_lines = [
                f"{Emojis.text('ARROW')} **`#{r['id']:04d}`** [{r['severity'].upper()}] `{r['threat_type']}` — "
                f"{('<@' + str(r['perpetrator_id']) + '>') if r['perpetrator_id'] else '`System`'} → **{r['action_taken']}** ({ts(r['created_at'], 'R')})"
                for r in recent
            ]
            body_text = "\n".join(inc_lines)
        else:
            body_text = f"{Emojis.text('ONLINE')} No forensic incidents recorded on this node."

        container.add_item(
            ui.TextDisplay(f"### {Emojis.text('LOGS')} Latest Forensic Feed\n{body_text}")
        )
        control_rows.append(
            ui.ActionRow(
                DashActionButton(
                    guild.id,
                    "incidents",
                    "refresh",
                    label="Refresh Feed",
                    style=discord.ButtonStyle.secondary,
                    emoji_name="REFRESH",
                )
            )
        )

    # Navigation Select + Action Rows
    container.add_item(divider())
    container.add_item(ui.ActionRow(DashNavSelect(guild.id, current_page=page)))
    for row in control_rows:
        container.add_item(row)

    container.add_item(divider())
    container.add_item(
        ui.TextDisplay(
            f"-# MYRO CYBER-DEFENSE TERMINAL • LIVE SYNC {ts(style='T')} • OWNER/EXTRA-OWNER PROTECTED"
        )
    )

    view.add_item(container)
    return view


# ----------------------------------------------------------------------
# Dashboard Cog
# ----------------------------------------------------------------------
class DashboardCog(commands.Cog):
    """Interactive Components v2 Security Command Center (Slash + Prefix)."""

    def __init__(self, bot: MyroBot) -> None:
        self.bot = bot

    @commands.hybrid_group(
        name="myro",
        aliases=["panel", "sec"],
        description="MYRO Security Command Center and live telemetry.",
        fallback="panel",
    )
    @commands.guild_only()
    async def myro_group(self, ctx: commands.Context) -> None:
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
                    body="Requires **Administrator**, **Extra Owner**, or **Server Owner** clearance to launch the Command Center.",
                    severity="critical",
                ),
            )
            return

        view = await render_dashboard_view(self.bot, ctx.guild, page="overview")
        await send_ctx_v2(ctx, view, ephemeral=False)

    @myro_group.command(
        name="status",
        aliases=["s"],
        description="Display a quick telemetry readout of MYRO defense modules.",
    )
    @commands.guild_only()
    async def myro_status(self, ctx: commands.Context) -> None:
        assert ctx.guild is not None
        cfg = await self.bot.db.get_config(ctx.guild.id)
        quarantined_cnt = await self.bot.db.count_quarantined(ctx.guild.id)
        incidents_24h = await self.bot.db.count_incidents_since(
            ctx.guild.id, int(time.time()) - 86400
        )

        severity = "critical" if cfg.lockdown_active else (
            "secure" if (cfg.antinuke_enabled and cfg.antiraid_enabled and cfg.automod_enabled) else "warning"
        )
        body = (
            f"{badge('Anti-Nuke Engine', cfg.antinuke_enabled)}\n"
            f"{badge('Anti-Raid Perimeter', cfg.antiraid_enabled)}\n"
            f"{badge('Auto-Mod Threat Shield', cfg.automod_enabled)}\n"
            f"{badge('Emergency Lockdown', cfg.lockdown_active)}"
        )
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="MYRO Defense Telemetry",
                subtitle=f"NODE: {ctx.guild.name.upper()} // PREFIX: {cfg.prefix} // LATENCY: {round(self.bot.latency * 1000)}ms",
                body=body,
                severity=severity,
                fields=[
                    ("Quarantined", f"`{quarantined_cnt}`"),
                    ("Incidents (24h)", f"`{incidents_24h}`"),
                    ("Punishment Mode", f"`{cfg.antinuke_punishment.upper()}`"),
                ],
                thumbnail_url=ctx.guild.icon.url if ctx.guild.icon else None,
            ),
            ephemeral=True,
        )

    @commands.hybrid_command(
        name="prefix",
        description="View or change MYRO's command prefix for this server.",
    )
    @commands.guild_only()
    @app_commands.describe(new_prefix="New prefix (1-5 characters). Leave empty to view current prefix.")
    async def cmd_prefix(
        self, ctx: commands.Context, new_prefix: Optional[str] = None
    ) -> None:
        assert ctx.guild is not None
        assert isinstance(ctx.author, discord.Member)
        cfg = await self.bot.db.get_config(ctx.guild.id)

        if new_prefix is None:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="MYRO Command Prefix",
                    subtitle=f"NODE: {ctx.guild.name.upper()}",
                    body=(
                        f"Current prefix: `{cfg.prefix}` (plus `@MYRO` mention and `/` slash commands).\n"
                        f"Example: `{cfg.prefix}myro`, `{cfg.prefix}lockdown`, `{cfg.prefix}quarantine @user`"
                    ),
                    severity="system",
                ),
            )
            return

        is_owner = await self.bot.db.is_trusted_owner(
            ctx.guild.id, ctx.guild.owner_id, ctx.author.id
        )
        if not (is_owner or ctx.author.guild_permissions.administrator):
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Access Denied",
                    body="Only the **Server Owner**, **Extra Owners**, or **Administrators** can change the server prefix.",
                    severity="critical",
                ),
            )
            return

        cleaned = new_prefix.strip()
        if not (1 <= len(cleaned) <= 5) or " " in cleaned:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Invalid Prefix",
                    body="Prefix must be **1 to 5 characters** with no spaces.",
                    severity="warning",
                ),
            )
            return

        await self.bot.db.update_config(ctx.guild.id, prefix=cleaned)
        await send_ctx_v2(
            ctx,
            build_notice_view(
                title="Prefix Updated",
                subtitle=f"NODE: {ctx.guild.name.upper()}",
                body=f"MYRO prefix is now `{cleaned}` (e.g. `{cleaned}myro`, `{cleaned}lockdown`).",
                severity="secure",
                fields=[("Updated By", ctx.author.mention)],
            ),
        )

    @commands.hybrid_command(
        name="ping",
        aliases=["latency"],
        description="Check MYRO's live WebSocket and Discord API latency.",
    )
    async def cmd_ping(self, ctx: commands.Context) -> None:
        ws_ms = round(self.bot.latency * 1000)
        start = time.perf_counter()

        loading = ui.LayoutView(timeout=30.0)
        loading.add_item(
            ui.Container(ui.TextDisplay(f"{Emojis.text('SCAN')} Pinging MYRO kernel…"))
        )

        if ctx.interaction is not None:
            await ctx.interaction.response.send_message(view=loading)
            api_ms = round((time.perf_counter() - start) * 1000)
            result = ui.LayoutView(timeout=30.0)
            result.add_item(
                ui.Container(
                    ui.TextDisplay(
                        f"{Emojis.text('ONLINE')} **MYRO Latency** • "
                        f"Gateway: **`{ws_ms}ms`** • API: **`{api_ms}ms`**"
                    )
                )
            )
            await ctx.interaction.edit_original_response(view=result)
        else:
            msg = await ctx.reply(view=loading, mention_author=False)
            api_ms = round((time.perf_counter() - start) * 1000)
            result = ui.LayoutView(timeout=30.0)
            result.add_item(
                ui.Container(
                    ui.TextDisplay(
                        f"{Emojis.text('ONLINE')} **MYRO Latency** • "
                        f"Gateway: **`{ws_ms}ms`** • API: **`{api_ms}ms`**"
                    )
                )
            )
            await msg.edit(view=result)

    @commands.hybrid_command(
        name="help",
        aliases=["h", "commands"],
        description="Display the MYRO command manual or search specific command/module help.",
    )
    @commands.guild_only()
    @app_commands.describe(query="Optional command, alias, or topic to search (e.g. quarantine, wl, antinuke).")
    async def cmd_help(self, ctx: commands.Context, *, query: Optional[str] = None) -> None:
        assert ctx.guild is not None
        cfg = await self.bot.db.get_config(ctx.guild.id)
        p = cfg.prefix

        # Structured command & module reference for exact lookup + keyword search
        help_entries: list[dict[str, object]] = [
            {
                "name": "ban",
                "aliases": ["b"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Ban Members",
                "summary": "Permanently ban a member or user ID (hackban) from the server.",
                "usage": f"`{p}ban <@user|id> [reason]` • `/ban <user> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}ban @Raider Mass spam`", f"`{p}b 123456789012345678 Compromised account`"],
                "keywords": ["ban", "hackban", "punish", "mod", "moderation"],
            },
            {
                "name": "unban",
                "aliases": ["ub"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Ban Members",
                "summary": "Revoke a ban by Discord User ID.",
                "usage": f"`{p}unban <user_id> [reason]` • `/unban <user> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}unban 123456789012345678 Appeal accepted`"],
                "keywords": ["unban", "pardon", "mod", "moderation"],
            },
            {
                "name": "softban",
                "aliases": ["sb"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Ban Members",
                "summary": "Ban and immediately unban a member to kick them and purge their last 7 days of messages.",
                "usage": f"`{p}softban <@member> [reason]` • `/softban <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}softban @Spammer Clean spam`"],
                "keywords": ["softban", "purge", "kick", "ban", "mod", "moderation"],
            },
            {
                "name": "kick",
                "aliases": ["k"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Kick Members",
                "summary": "Kick a member from the server.",
                "usage": f"`{p}kick <@member> [reason]` • `/kick <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}kick @User Disruptive behavior`"],
                "keywords": ["kick", "remove", "mod", "moderation"],
            },
            {
                "name": "mute",
                "aliases": ["timeout", "tm"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Moderate Members",
                "summary": "Timeout (mute) a member using human-readable durations (`30s`, `10m`, `2h`, `7d`, max `28d`).",
                "usage": f"`{p}mute <@member> [duration] [reason]` • `/mute <member> [duration] [reason]`",
                "subcommands": [],
                "examples": [f"`{p}mute @User 15m Spamming chat`", f"`{p}timeout @User 2h`"],
                "keywords": ["mute", "timeout", "silence", "mod", "moderation"],
            },
            {
                "name": "unmute",
                "aliases": ["untimeout", "utm"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Moderate Members",
                "summary": "Lift an active timeout (mute) from a member.",
                "usage": f"`{p}unmute <@member> [reason]` • `/unmute <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}unmute @User`"],
                "keywords": ["unmute", "untimeout", "mod", "moderation"],
            },
            {
                "name": "warn",
                "aliases": [],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Moderate Members",
                "summary": "Issue a persistent warning stored in SQLite and logged to forensic logs.",
                "usage": f"`{p}warn <@member> [reason]` • `/warn <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}warn @User Disrespectful language`"],
                "keywords": ["warn", "strike", "infraction", "mod", "moderation"],
            },
            {
                "name": "warnings",
                "aliases": ["warns"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Moderate Members",
                "summary": "Inspect all recorded warnings for a member.",
                "usage": f"`{p}warnings <@member>` • `/warnings <member>`",
                "subcommands": [],
                "examples": [f"`{p}warnings @User`", f"`{p}warns @User`"],
                "keywords": ["warnings", "warns", "infractions", "history", "mod", "moderation"],
            },
            {
                "name": "clearwarns",
                "aliases": ["cw", "delwarns"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Moderate Members",
                "summary": "Wipe all recorded warnings for a member.",
                "usage": f"`{p}clearwarns <@member>` • `/clearwarns <member>`",
                "subcommands": [],
                "examples": [f"`{p}clearwarns @User`", f"`{p}cw @User`"],
                "keywords": ["clearwarns", "delwarns", "reset", "mod", "moderation"],
            },
            {
                "name": "purge",
                "aliases": ["clear", "prune"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Manage Messages",
                "summary": "Bulk delete 1–100 recent messages in the current channel (optionally filtered by a specific member).",
                "usage": f"`{p}purge <amount> [@member]` • `/purge <amount> [member]`",
                "subcommands": [],
                "examples": [f"`{p}purge 25`", f"`{p}clear 50 @Spammer`"],
                "keywords": ["purge", "clear", "prune", "delete", "messages", "mod", "moderation"],
            },
            {
                "name": "slowmode",
                "aliases": ["sm"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Manage Channels",
                "summary": "Set channel slowmode (`5s`, `30s`, `2m`, max `6h`) or `0` to disable.",
                "usage": f"`{p}slowmode <duration> [#channel]` • `/slowmode <duration> [channel]`",
                "subcommands": [],
                "examples": [f"`{p}slowmode 5s`", f"`{p}sm 0 #general`"],
                "keywords": ["slowmode", "cooldown", "rate", "mod", "moderation"],
            },
            {
                "name": "nick",
                "aliases": ["nickname", "setnick"],
                "category": "Moderation",
                "clearance": "Server Owner / Extra Owner / Manage Nicknames",
                "summary": "Change or reset a member's server nickname (omit nickname to reset).",
                "usage": f"`{p}nick <@member> [new_nickname]` • `/nick <member> [nickname]`",
                "subcommands": [],
                "examples": [f"`{p}nick @User Agent01`", f"`{p}nick @User`"],
                "keywords": ["nick", "nickname", "rename", "mod", "moderation"],
            },
            {
                "name": "myro",
                "aliases": ["panel", "sec", "myro panel", "dashboard"],
                "category": "Command Center",
                "clearance": "Server Owner / Extra Owner / Administrator",
                "summary": "Open the live persistent Components v2 Security Command Center.",
                "usage": f"`{p}myro` • `/myro panel`",
                "subcommands": [
                    f"`{p}myro` / `{p}myro panel` — Launch the interactive dashboard",
                    f"`{p}myro status` (`{p}myro s`) — Quick defense telemetry readout",
                ],
                "examples": [f"`{p}myro`", f"`{p}panel`", f"`{p}myro status`"],
                "keywords": ["dashboard", "panel", "antinuke", "antiraid", "automod", "ban", "kick", "punishment", "thresholds", "settings"],
            },
            {
                "name": "myro status",
                "aliases": ["myro s", "status"],
                "category": "Command Center",
                "clearance": "Everyone",
                "summary": "Display a quick telemetry readout of active MYRO defense modules, latency, and 24h incidents.",
                "usage": f"`{p}myro status` • `/myro status`",
                "subcommands": [],
                "examples": [f"`{p}myro status`", f"`{p}myro s`"],
                "keywords": ["status", "ping", "telemetry", "health"],
            },
            {
                "name": "ping",
                "aliases": ["latency"],
                "category": "Command Center",
                "clearance": "Everyone",
                "summary": "Check MYRO's live Discord WebSocket gateway latency and API round-trip ping.",
                "usage": f"`{p}ping` • `/ping`",
                "subcommands": [],
                "examples": [f"`{p}ping`"],
                "keywords": ["ping", "latency", "ms", "speed", "online"],
            },
            {
                "name": "prefix",
                "aliases": [],
                "category": "Command Center",
                "clearance": "Server Owner / Extra Owner / Administrator",
                "summary": "View or change MYRO's command prefix for this server (1-5 characters, no spaces).",
                "usage": f"`{p}prefix [new_prefix]` • `/prefix [new_prefix]`",
                "subcommands": [],
                "examples": [f"`{p}prefix`", f"`{p}prefix .`", f"`{p}prefix !`"],
                "keywords": ["prefix", "config", "settings"],
            },
            {
                "name": "quarantine",
                "aliases": ["q"],
                "category": "Quarantine & Lockdown",
                "clearance": "Server Owner / Extra Owner / Manage Roles",
                "summary": "Strip all removable roles from a member, archive them to SQLite, and isolate them under `MYRO-QUARANTINE`.",
                "usage": f"`{p}quarantine <@member> [reason]` • `/quarantine <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}quarantine @User Suspicious activity`", f"`{p}q @User`"],
                "keywords": ["quarantine", "isolate", "mute", "strip", "roles", "punish"],
            },
            {
                "name": "unquarantine",
                "aliases": ["uq"],
                "category": "Quarantine & Lockdown",
                "clearance": "Server Owner / Extra Owner / Manage Roles",
                "summary": "Release a quarantined member from `MYRO-QUARANTINE` and restore all archived roles.",
                "usage": f"`{p}unquarantine <@member> [reason]` • `/unquarantine <member> [reason]`",
                "subcommands": [],
                "examples": [f"`{p}unquarantine @User Cleared`", f"`{p}uq @User`"],
                "keywords": ["unquarantine", "release", "restore", "unmute"],
            },
            {
                "name": "lockdown",
                "aliases": ["lock"],
                "category": "Quarantine & Lockdown",
                "clearance": "Server Owner / Extra Owner / Manage Channels",
                "summary": "Lock a specific text channel or the entire server (omit channel for full server lockdown) while snapshotting exact `@everyone` permissions.",
                "usage": f"`{p}lockdown [#channel] [reason]` • `/lockdown [channel] [reason]`",
                "subcommands": [],
                "examples": [f"`{p}lockdown`", f"`{p}lock #general Raid in progress`"],
                "keywords": ["lockdown", "lock", "seal", "raid", "emergency"],
            },
            {
                "name": "unlock",
                "aliases": ["ul"],
                "category": "Quarantine & Lockdown",
                "clearance": "Server Owner / Extra Owner / Manage Channels",
                "summary": "Unlock a specific channel or lift server-wide lockdown, restoring each channel's exact prior permissions.",
                "usage": f"`{p}unlock [#channel] [reason]` • `/unlock [channel] [reason]`",
                "subcommands": [],
                "examples": [f"`{p}unlock`", f"`{p}ul #general Threat cleared`"],
                "keywords": ["unlock", "unseal", "restore", "lockdown"],
            },
            {
                "name": "whitelist",
                "aliases": ["wl"],
                "category": "Trust Hierarchy & Whitelist",
                "clearance": "Server Owner & Extra Owners ONLY",
                "summary": "Manage global or per-module whitelists (`global`, `antinuke`, `antiraid`, `automod`) for trusted users, bots, and roles.",
                "usage": f"`{p}whitelist <add|remove|list> ...` • `/whitelist <add|remove|list>`",
                "subcommands": [
                    f"`{p}whitelist list` (`{p}wl`) — View all whitelist entries",
                    f"`{p}whitelist add <@user|@role> [scope]` — Add to whitelist",
                    f"`{p}whitelist remove <@user|@role> [scope]` (`rm`, `del`) — Remove from whitelist",
                ],
                "examples": [
                    f"`{p}wl add @Admin global`",
                    f"`{p}wl add @ModRole automod`",
                    f"`{p}wl remove @Admin`",
                ],
                "keywords": ["whitelist", "trust", "bypass", "exempt", "bot", "role", "admin"],
            },
            {
                "name": "extraowner",
                "aliases": ["eo"],
                "category": "Trust Hierarchy & Whitelist",
                "clearance": "Server Owner ONLY",
                "summary": "Designate or revoke trusted Extra Owners who can configure Anti-Nuke settings and manage whitelists.",
                "usage": f"`{p}extraowner <add|remove|list> [@member]` • `/extraowner <add|remove|list>`",
                "subcommands": [
                    f"`{p}extraowner list` (`{p}eo`) — List Server Owner & Extra Owners",
                    f"`{p}extraowner add <@member>` — Grant Extra Owner clearance",
                    f"`{p}extraowner remove <@member>` (`rm`, `del`) — Revoke Extra Owner clearance",
                ],
                "examples": [f"`{p}eo add @CoOwner`", f"`{p}eo remove @CoOwner`", f"`{p}eo`"],
                "keywords": ["extraowner", "owner", "trust", "hierarchy"],
            },
            {
                "name": "verify",
                "aliases": ["v", "verify setup"],
                "category": "Anti-Raid & Verification",
                "clearance": "Server Owner / Extra Owner / Administrator",
                "summary": "Deploy a persistent Components v2 Verification Gate panel with anti-bot challenge modal or one-click verification.",
                "usage": f"`{p}verify setup <#channel> <@verified_role> [modal|oneclick]` • `/verify setup`",
                "subcommands": [
                    f"`{p}verify setup <#channel> <@role> [modal|oneclick]` — Deploy persistent verification panel",
                ],
                "examples": [
                    f"`{p}verify setup #verify @Verified modal`",
                    f"`{p}v setup #verify @Member oneclick`",
                ],
                "keywords": ["verify", "verification", "captcha", "gate", "antiraid", "raid"],
            },
            {
                "name": "logs",
                "aliases": ["log", "logs setup", "logs recent"],
                "category": "Forensic Logs",
                "clearance": "Admin/Owner (`setup`) • Moderate Members/Owner (`recent`)",
                "summary": "Bind the forensic incident log channel or inspect recent security incidents (incident cards include `Ban Perpetrator` & `Release Quarantine` quick-action buttons).",
                "usage": f"`{p}logs setup <#channel>` • `{p}logs [limit]`",
                "subcommands": [
                    f"`{p}logs setup <#channel>` — Bind forensic incident report channel",
                    f"`{p}logs [1-10]` — View the most recent forensic incidents",
                ],
                "examples": [f"`{p}logs setup #security-logs`", f"`{p}logs 5`"],
                "keywords": ["logs", "forensic", "incidents", "audit", "ban", "report"],
            },
        ]

        # If a specific search query was provided, render targeted help
        if query:
            q_clean = query.strip().lower().lstrip(p).lstrip("/")

            # 1. Exact match on name or alias
            exact = None
            for entry in help_entries:
                names = [str(entry["name"]).lower(), *[a.lower() for a in entry["aliases"]]]  # type: ignore[union-attr]
                if q_clean in names:
                    exact = entry
                    break

            if exact is not None:
                aliases_list: list[str] = exact["aliases"]  # type: ignore[assignment]
                alias_str = ", ".join(f"`{p}{a}`" for a in aliases_list) if aliases_list else "`None`"
                sub_list: list[str] = exact["subcommands"]  # type: ignore[assignment]
                ex_list: list[str] = exact["examples"]  # type: ignore[assignment]

                view = ui.LayoutView(timeout=180.0)
                container = ui.Container()
                container.add_item(
                    ui.TextDisplay(
                        f"## {Emojis.text('SCAN')} COMMAND HELP — `{exact['name']}`\n"
                        f"-# CATEGORY: {str(exact['category']).upper()} // CLEARANCE: {exact['clearance']}"
                    )
                )
                container.add_item(divider())
                container.add_item(
                    ui.TextDisplay(
                        f"{exact['summary']}\n\n"
                        f"{Emojis.text('ARROW')} **Usage:** {exact['usage']}\n"
                        f"{Emojis.text('ARROW')} **Aliases:** {alias_str}"
                    )
                )
                if sub_list:
                    container.add_item(divider())
                    container.add_item(
                        ui.TextDisplay(
                            f"### {Emojis.text('SETTINGS')} Subcommands\n" + "\n".join(f"{Emojis.text('ARROW')} {s}" for s in sub_list)
                        )
                    )
                if ex_list:
                    container.add_item(divider())
                    container.add_item(
                        ui.TextDisplay(
                            f"### {Emojis.text('LOGS')} Examples\n" + "\n".join(f"{Emojis.text('ARROW')} {ex}" for ex in ex_list)
                        )
                    )
                container.add_item(divider())
                container.add_item(
                    ui.TextDisplay(f"-# MYRO HELP INDEX • TYPE `{p}help` FOR ALL COMMANDS")
                )
                view.add_item(container)
                await send_ctx_v2(ctx, view, ephemeral=False)
                return

            # 2. Substring / keyword / category search
            matches: list[dict[str, object]] = []
            for entry in help_entries:
                haystack = " ".join(
                    [
                        str(entry["name"]),
                        str(entry["category"]),
                        str(entry["summary"]),
                        *entry["aliases"],  # type: ignore[arg-type]
                        *entry["keywords"],  # type: ignore[arg-type]
                    ]
                ).lower()
                if q_clean in haystack:
                    matches.append(entry)

            # 3. Fuzzy typo fallback on command names & aliases
            if not matches:
                all_tokens = {
                    str(e["name"]).lower(): e for e in help_entries
                }
                for e in help_entries:
                    for al in e["aliases"]:  # type: ignore[attr-defined]
                        all_tokens[str(al).lower()] = e
                close = difflib.get_close_matches(q_clean, list(all_tokens.keys()), n=4, cutoff=0.55)
                seen_names: set[str] = set()
                for tok in close:
                    ent = all_tokens[tok]
                    nm = str(ent["name"])
                    if nm not in seen_names:
                        seen_names.add(nm)
                        matches.append(ent)

            if matches:
                lines = [
                    f"{Emojis.text('ARROW')} **`{p}{m['name']}`** — {m['summary']}\n  -# Usage: {m['usage']}"
                    for m in matches[:6]
                ]
                await send_ctx_v2(
                    ctx,
                    build_notice_view(
                        title=f"Search Results for `{query.strip()}`",
                        subtitle=f"{len(matches)} MATCHING COMMAND(S) FOUND",
                        body="\n\n".join(lines),
                        severity="system",
                        footer=f"Run `{p}help <command>` for full syntax & examples",
                    ),
                    ephemeral=False,
                )
                return

            # 4. No match found
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Command Not Found",
                    subtitle=f"QUERY: {query.strip()}",
                    body=(
                        f"No MYRO command or module matched **`{query.strip()}`**.\n"
                        f"Run `{p}help` to view the full command manual."
                    ),
                    severity="warning",
                ),
                ephemeral=False,
            )
            return

        # Full Command Manual (no query)
        view = ui.LayoutView(timeout=180.0)
        container = ui.Container()

        header = (
            f"## {Emojis.text('SHIELD')} MYRO COMMAND MANUAL\n"
            f"-# PREFIX: `{p}` // MENTION: @{self.bot.user.name if self.bot.user else 'MYRO'} // SLASH: `/`"
        )
        if ctx.guild.icon is not None:
            container.add_item(
                ui.Section(
                    header,
                    f"All commands work as **both** prefix commands and `/` slash commands.\nUse `{p}help <command>` to search or inspect detailed usage.",
                    accessory=ui.Thumbnail(media=ctx.guild.icon.url),
                )
            )
        else:
            container.add_item(ui.TextDisplay(header))

        container.add_item(divider())
        container.add_item(
            ui.TextDisplay(
                f"### {Emojis.text('BAN')} Direct Moderation\n"
                f"{Emojis.text('ARROW')} `{p}ban` (`{p}b`) • `{p}unban` (`{p}ub`) • `{p}softban` (`{p}sb`) • `{p}kick` (`{p}k`)\n"
                f"{Emojis.text('ARROW')} `{p}mute` (`{p}timeout`) • `{p}unmute` (`{p}untimeout`)\n"
                f"{Emojis.text('ARROW')} `{p}warn` • `{p}warnings` (`{p}warns`) • `{p}clearwarns` (`{p}cw`)\n"
                f"{Emojis.text('ARROW')} `{p}purge` (`{p}clear`) • `{p}slowmode` (`{p}sm`) • `{p}nick`\n\n"
                f"### {Emojis.text('SETTINGS')} Command Center\n"
                f"{Emojis.text('ARROW')} `{p}myro` (`{p}panel`) — Open live Components v2 Security Dashboard\n"
                f"{Emojis.text('ARROW')} `{p}myro status` — Quick defense telemetry readout\n"
                f"{Emojis.text('ARROW')} `{p}ping` — Live Gateway & API latency\n"
                f"{Emojis.text('ARROW')} `{p}prefix [new]` — View or change the server prefix\n\n"
                f"### {Emojis.text('QUARANTINE')} Quarantine & Lockdown\n"
                f"{Emojis.text('ARROW')} `{p}quarantine @user [reason]` (`{p}q`) — Strip/archive roles & isolate\n"
                f"{Emojis.text('ARROW')} `{p}unquarantine @user [reason]` (`{p}uq`) — Release & restore roles\n"
                f"{Emojis.text('ARROW')} `{p}lockdown [#ch] [reason]` (`{p}lock`) — Seal channel or full server\n"
                f"{Emojis.text('ARROW')} `{p}unlock [#ch] [reason]` (`{p}ul`) — Unlock channel or full server\n\n"
                f"### {Emojis.text('WHITELIST')} Trust Hierarchy & Whitelist\n"
                f"{Emojis.text('ARROW')} `{p}extraowner add/remove/list` (`{p}eo`) — Manage Extra Owners (Owner only)\n"
                f"{Emojis.text('ARROW')} `{p}whitelist add/remove/list` (`{p}wl`) — Whitelist users, bots, or roles\n\n"
                f"### {Emojis.text('RAID')} Anti-Raid & Forensic Logs\n"
                f"{Emojis.text('ARROW')} `{p}verify setup #ch @role [modal|oneclick]` (`{p}v`) — Deploy Verification Gate\n"
                f"{Emojis.text('ARROW')} `{p}logs setup #ch` • `{p}logs [limit]` (`{p}log`) — Forensic log channel & feed"
            )
        )
        container.add_item(divider())
        container.add_item(
            ui.TextDisplay(f"-# MYRO CYBER-DEFENSE TERMINAL • `{p}help <command>` FOR SPECIFIC HELP • {ts(style='T')}")
        )
        view.add_item(container)
        await send_ctx_v2(ctx, view, ephemeral=False)

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        """Respond with a quick Components v2 telemetry card when MYRO is directly mentioned."""
        if message.author.bot or message.guild is None or self.bot.user is None:
            return
        stripped = message.content.strip()
        if stripped not in (f"<@{self.bot.user.id}>", f"<@!{self.bot.user.id}>"):
            return

        cfg = await self.bot.db.get_config(message.guild.id)
        p = cfg.prefix
        view = build_notice_view(
            title="MYRO Online & Armed",
            subtitle=f"NODE: {message.guild.name.upper()} // PREFIX: {p}",
            body=(
                f"My prefix in this server is `{p}` (slash commands `/` also work).\n\n"
                f"{Emojis.text('ARROW')} Launch Command Center: `{p}myro` or `/myro panel`\n"
                f"{Emojis.text('ARROW')} View All Commands: `{p}help` or `/help`\n"
                f"{Emojis.text('ARROW')} Change Prefix: `{p}prefix <new>`"
            ),
            severity="secure" if not cfg.lockdown_active else "critical",
            thumbnail_url=self.bot.user.display_avatar.url,
        )
        try:
            await message.reply(view=view, mention_author=False)
        except (discord.Forbidden, discord.HTTPException):
            pass


async def setup(bot: MyroBot) -> None:
    await bot.add_cog(DashboardCog(bot))
