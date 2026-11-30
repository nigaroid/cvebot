# cvebot

A small Telegram bot, written in Go with no third-party dependencies, that posts one **new CVE every day**.

Every day at `SEND_AT`, it asks the [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) for the CVEs published in the last 24 hours. It picks the one with the highest CVSS score that it hasn't sent before, and posts it to every subscribed chat:

```
🟣 CVE-2026-12345
Severity: CRITICAL (9.8)
Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Weakness: CWE-78
Published: 2026-11-30 14:15 UTC

<description>

References:
• https://...
```

## Setup

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token.
2. `cp .env.example .env` and set `TELEGRAM_BOT_TOKEN`.
3. Run it:

   ```sh
   go run .
   ```

4. Send `/start` to your bot in Telegram. To post to a channel, add the bot as an admin and set `TELEGRAM_CHAT_ID=@yourchannel`.

## Commands

| Command  | What it does                                  |
|----------|-----------------------------------------------|
| `/start` | Subscribe this chat to the daily CVE          |
| `/stop`  | Unsubscribe                                   |
| `/cve`   | Show the top CVE of the last 24 h right now   |
| `/help`  | Help                                          |

## Configuration

| Variable             | Default           | Notes                                                        |
|----------------------|-------------------|--------------------------------------------------------------|
| `TELEGRAM_BOT_TOKEN` | —                 | Required                                                     |
| `TELEGRAM_CHAT_ID`   | —                 | Optional chat/channel that always receives the daily CVE     |
| `NVD_API_KEY`        | —                 | Optional, for higher NVD rate limits                         |
| `SEND_AT`            | `09:00`           | Daily send time (HH:MM)                                      |
| `TIMEZONE`           | `UTC`             | IANA name, e.g. `Europe/Berlin`                              |
| `LOOKBACK`           | `24h`             | How far back counts as "new"                                 |
| `STATE_FILE`         | `data/state.json` | Subscribers and already-sent CVE IDs                         |

## Flags

- `-dry-run` prints the CVE that would be sent today. It doesn't need a token.
- `-once` sends today's CVE and exits. Use it with cron or a scheduled CI job instead of running the bot all the time. This mode doesn't handle `/start`, so set `TELEGRAM_CHAT_ID`.

## Docker

```sh
docker build -t cvebot .
docker run -d --env-file .env -v cvebot-data:/app/data cvebot
```
