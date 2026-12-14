# MYRO — Cyber-Defense Discord Security Bot

**MYRO** is a production-grade Discord security bot built with **Python 3.11+**, **discord.py v2.6+**, **aiosqlite**, and **100% Discord Components v2** (`LayoutView`, `Container`, `Section`, `TextDisplay`, `Separator`, `Thumbnail`, `ActionRow`, and persistent `DynamicItem` controls) — zero legacy embeds anywhere.

---

## Project Structure

```text
.
├── main.py                # Bot entrypoint, Gateway Intents, DynamicItem registration, cog loader
├── requirements.txt       # Python dependencies (discord.py>=2.6.0, aiosqlite, python-dotenv)
├── .env.example           # Environment template
├── core/
│   ├── emojis.py          # Centralized custom emoji registry (1-place ID swap)
│   ├── ui.py              # Components v2 cyber-defense Container builders & themes
│   └── database.py        # Async SQLite persistence (config, trust, whitelist, quarantine, logs)
└── cogs/
    ├── antinuke.py        # Anti-Nuke Engine, Auto-Mod Threat Shield, /whitelist, /extraowner
    ├── antiraid.py        # Join-velocity raid detector, account-age gate, /verify setup
    ├── quarantine.py      # /quarantine, /unquarantine, /lockdown, /unlock
    ├── dashboard.py       # /myro panel & /myro status (live multi-view Components v2 terminal)
    └── logging.py         # Forensic Components v2 incident reports with quick-action buttons
```

---

## Setup Instructions

### 1. Create the Bot & Enable Required Gateway Intents
1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application named **MYRO**.
2. Go to **Bot** → enable these **Privileged Gateway Intents**:
   - **SERVER MEMBERS INTENT** (required for Anti-Raid, Quarantine, Bot-Add detection, and Role-Escalation Guard)
   - **MESSAGE CONTENT INTENT** (required for Auto-Mod anti-invite & anti-phishing inspection)
3. Under **OAuth2 → URL Generator**, select scopes `bot` and `applications.commands`, and grant **Administrator** (or at minimum: `View Audit Log`, `Manage Roles`, `Manage Channels`, `Manage Guild`, `Manage Webhooks`, `Kick Members`, `Ban Members`, `Moderate Members`, `Manage Messages`, `Send Messages`).

### 2. Bot Role Hierarchy Placement (Critical!)
After inviting MYRO to your server:
1. Open **Server Settings → Roles**.
2. Drag MYRO's managed role **to the very top of the role list** (immediately below the Server Owner).
3. Why: Discord only allows MYRO to strip roles, quarantine, kick, or ban rogue admins whose highest role sits **below** MYRO's role.

### 3. Install Dependencies & Configure Environment
```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```
Edit `.env` and paste your `DISCORD_TOKEN` (optionally set `DEV_GUILD_ID` for instant slash-command registration while testing).

### 4. Plug In Your Custom Emoji IDs
Open `core/emojis.py` and replace the `000000000000000000` placeholder snowflakes with your uploaded Discord Application/Server emoji IDs:
```python
SHIELD: str = "<:myro_shield:123456789012345678>"
ALERT: str = "<:myro_alert:123456789012345678>"
# ...
```
> **Boot-Safe Fallback:** While any emoji still has `000000000000000000`, `Emojis.text()` and `Emojis.component()` automatically fall back to clean Unicode glyphs so Buttons and Select Menus never fail Discord API validation. As soon as you paste a real snowflake ID, your custom emoji renders automatically everywhere.

### 5. Launch MYRO
```bash
python main.py
```

---

## Quick-Start Commands (Slash & Prefix)

All commands are **hybrid** — they work as `/` slash commands, with the server prefix (default `!`, customizable via `!prefix <new>`), or by mentioning `@MYRO`.

| Slash / Prefix Command | Prefix Aliases | Access | Description |
| :--- | :--- | :--- | :--- |
| `/myro panel` • `!myro` | `!panel`, `!sec` | Owner / Extra Owner / Admin | Launch the live persistent Components v2 Security Command Center |
| `/myro status` • `!myro status` | `!myro s` | All | Quick telemetry status readout |
| `/prefix [new]` • `!prefix [new]` | — | Owner / Extra Owner / Admin | View or change MYRO's per-server command prefix |
| `/logs setup <channel>` • `!logs setup #ch` | `!log setup` | Owner / Extra Owner / Admin | Bind the forensic incident report channel |
| `/logs recent [limit]` • `!logs [limit]` | `!log` | Staff / Owners | View recent forensic incidents |
| `/verify setup <ch> <role> [mode]` • `!verify setup` | `!v setup` | Owner / Extra Owner / Admin | Deploy the persistent Components v2 Verification Gate |
| `/quarantine <member> [reason]` • `!quarantine @user` | `!q` | Manage Roles / Owners | Strip & archive roles, isolate under `MYRO-QUARANTINE` |
| `/unquarantine <member> [reason]` • `!unquarantine @user` | `!uq` | Manage Roles / Owners | Release member & restore archived roles |
| `/lockdown [channel] [reason]` • `!lockdown` | `!lock` | Manage Channels / Owners | Seal a channel or the entire server (omit channel) |
| `/unlock [channel] [reason]` • `!unlock` | `!ul` | Manage Channels / Owners | Restore exact prior permissions for a channel or the server |
| `/extraowner add/remove/list` • `!extraowner` | `!eo` | **Server Owner Only** | Designate trusted Extra Owners |
| `/whitelist add/remove/list` • `!whitelist` | `!wl` | **Owner & Extra Owners Only** | Manage global or per-module whitelists for users, roles, and bots |
