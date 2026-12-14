"""
MYRO — Production-Grade Discord Cyber-Defense Bot (discord.py v2.6+ / Components v2).

Entrypoint responsible for:
  • Gateway Intents & structured logging setup
  • Async SQLite database lifecycle
  • Persistent DynamicItem registration (survives restarts)
  • Security cog loading & slash command tree syncing
  • Components v2 global application command error handling
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys

import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv

from cogs.antiraid import VerifyGateButton
from cogs.dashboard import DashActionButton, DashNavSelect, DashPunishmentSelect
from cogs.logging import IncidentAckButton, IncidentBanButton, IncidentReleaseButton
from core.database import Database
from core.ui import build_notice_view, send_ctx_v2, send_v2

EXTENSIONS: tuple[str, ...] = (
    "cogs.logging",
    "cogs.quarantine",
    "cogs.moderation",
    "cogs.antinuke",
    "cogs.antiraid",
    "cogs.dashboard",
)


def _configure_logging() -> None:
    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(name)-18s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


async def _resolve_prefix(bot: MyroBot, message: discord.Message) -> list[str]:
    """Resolve the per-guild prefix (default from env or `!`) plus bot mention."""
    default_prefix = os.getenv("DEFAULT_PREFIX", "!").strip() or "!"
    prefix = default_prefix
    if message.guild is not None and bot.db.conn is not None:
        cfg = await bot.db.get_config(message.guild.id)
        prefix = cfg.prefix or default_prefix
    return commands.when_mentioned_or(prefix)(bot, message)


class MyroBot(commands.Bot):
    """MYRO Cyber-Defense Bot Client."""

    def __init__(self, db_path: str = "data/myro.db") -> None:
        intents = discord.Intents.default()
        intents.guilds = True
        intents.members = True          # Required for anti-raid, quarantine, bot-add, role-guard
        intents.moderation = True       # Required for real-time ban/audit-log correlation
        intents.webhooks = True         # Required for unauthorized webhook detection
        intents.guild_messages = True   # Required for Auto-Mod threat shield
        intents.message_content = True  # Required for prefix commands & Auto-Mod inspection

        super().__init__(
            command_prefix=_resolve_prefix,
            intents=intents,
            help_command=None,
            case_insensitive=True,
            allowed_mentions=discord.AllowedMentions(
                everyone=False, roles=False, users=True, replied_user=False
            ),
        )
        self.db = Database(db_path=db_path)

    async def setup_hook(self) -> None:
        log = logging.getLogger("myro.boot")

        # 1. Initialize async SQLite persistence
        await self.db.connect()
        log.info("SQLite database connected at %s", self.db.db_path)

        # 2. Register persistent DynamicItems (Components v2 buttons & selects)
        self.add_dynamic_items(
            IncidentBanButton,
            IncidentReleaseButton,
            IncidentAckButton,
            VerifyGateButton,
            DashNavSelect,
            DashPunishmentSelect,
            DashActionButton,
        )
        log.info("Registered persistent Components v2 DynamicItems")

        # 3. Load security cogs
        for ext in EXTENSIONS:
            await self.load_extension(ext)
            log.info("Loaded extension: %s", ext)

        # 4. Bind Components v2 global app_command error handler
        self.tree.on_error = self._on_app_command_error

        # 5. Sync slash command tree in the background so rate limits never block startup
        if os.getenv("SYNC_ON_STARTUP", "true").strip().lower() not in ("0", "false", "no"):
            self.loop.create_task(self._sync_commands_background())

    async def _sync_commands_background(self) -> None:
        """Sync slash commands without blocking Discord Gateway connection."""
        log = logging.getLogger("myro.boot")
        await self.wait_until_ready()
        try:
            dev_guild_raw = os.getenv("DEV_GUILD_ID", "").strip()
            if dev_guild_raw.isdigit():
                guild_obj = discord.Object(id=int(dev_guild_raw))
                self.tree.copy_global_to(guild=guild_obj)
                synced = await self.tree.sync(guild=guild_obj)
                log.info("Synced %d slash commands to DEV_GUILD_ID=%s", len(synced), dev_guild_raw)
            else:
                synced = await self.tree.sync()
                log.info("Globally synced %d slash commands", len(synced))
        except discord.HTTPException as exc:
            log.warning("Slash command sync skipped/rate-limited: %s", exc)
        except Exception as exc:
            log.exception("Unexpected error during slash command sync", exc_info=exc)

    async def on_ready(self) -> None:
        log = logging.getLogger("myro.boot")
        assert self.user is not None
        log.info(
            "MYRO ONLINE — Logged in as %s (%s) | Protecting %d guild(s)",
            self.user,
            self.user.id,
            len(self.guilds),
        )
        await self.change_presence(
            status=discord.Status.online,
            activity=discord.Activity(
                type=discord.ActivityType.watching,
                name="Perimeter Defense | /myro panel",
            ),
        )

    async def _on_app_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        log = logging.getLogger("myro.commands")
        if isinstance(error, app_commands.CommandOnCooldown):
            body = f"Command cooling down. Retry in `{error.retry_after:.1f}s`."
            severity = "warning"
        elif isinstance(error, app_commands.MissingPermissions):
            missing = ", ".join(f"`{p}`" for p in error.missing_permissions)
            body = f"Missing required Discord permissions: {missing}"
            severity = "critical"
        elif isinstance(error, app_commands.BotMissingPermissions):
            missing = ", ".join(f"`{p}`" for p in error.missing_permissions)
            body = f"MYRO lacks required Discord permissions: {missing}"
            severity = "error"
        else:
            log.exception("Unhandled slash command error", exc_info=error)
            body = f"An unexpected kernel error occurred:\n`{type(error).__name__}: {error}`"
            severity = "error"

        try:
            await send_v2(
                interaction,
                build_notice_view(
                    title="Command Execution Fault",
                    subtitle="MYRO KERNEL EXCEPTION HANDLER",
                    body=body,
                    severity=severity,
                ),
                ephemeral=True,
            )
        except discord.HTTPException:
            pass

    async def on_command_error(
        self, ctx: commands.Context, error: commands.CommandError
    ) -> None:
        """Components v2 error handler for prefix / hybrid commands."""
        if isinstance(error, commands.CommandNotFound):
            return

        log = logging.getLogger("myro.commands")
        if isinstance(error, commands.MissingRequiredArgument):
            body = f"Missing required argument: `{error.param.name}`.\nCheck command usage and try again."
            severity = "warning"
        elif isinstance(error, commands.BadArgument):
            body = f"Invalid argument provided: `{error}`"
            severity = "warning"
        elif isinstance(error, commands.CommandOnCooldown):
            body = f"Command cooling down. Retry in `{error.retry_after:.1f}s`."
            severity = "warning"
        elif isinstance(error, commands.NoPrivateMessage):
            body = "MYRO security commands can only be executed inside a server."
            severity = "warning"
        elif isinstance(error, commands.MissingPermissions):
            missing = ", ".join(f"`{p}`" for p in error.missing_permissions)
            body = f"Missing required Discord permissions: {missing}"
            severity = "critical"
        elif isinstance(error, commands.BotMissingPermissions):
            missing = ", ".join(f"`{p}`" for p in error.missing_permissions)
            body = f"MYRO lacks required Discord permissions: {missing}"
            severity = "error"
        else:
            log.exception("Unhandled prefix command error", exc_info=error)
            body = f"An unexpected kernel error occurred:\n`{type(error).__name__}: {error}`"
            severity = "error"

        try:
            await send_ctx_v2(
                ctx,
                build_notice_view(
                    title="Command Execution Fault",
                    subtitle="MYRO KERNEL EXCEPTION HANDLER",
                    body=body,
                    severity=severity,
                ),
                ephemeral=True,
            )
        except discord.HTTPException:
            pass

    async def close(self) -> None:
        await self.db.close()
        await super().close()


async def main() -> None:
    load_dotenv()
    _configure_logging()

    token = os.getenv("DISCORD_TOKEN", "").strip()
    if not token:
        logging.getLogger("myro.boot").critical(
            "DISCORD_TOKEN is not set. Copy .env.example to .env and provide your bot token."
        )
        sys.exit(1)

    db_path = os.getenv("MYRO_DB_PATH", "data/myro.db").strip() or "data/myro.db"
    bot = MyroBot(db_path=db_path)

    async with bot:
        await bot.start(token)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
