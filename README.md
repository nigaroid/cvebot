# cvebot

A Telegram bot, written in Go with no third-party dependencies, that posts **new CVEs as soon as they're published**. You can also run it in daily mode, where it posts one CVE a day.

It polls the [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) every few minutes and sends each newly published CVE to every subscribed chat. Each chat can set its own severity filter.

```
🆕 New CVE

🟣 CVE-2026-12345
Severity: CRITICAL (9.8)
Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Weakness: CWE-78
Published: 2026-11-30 14:15 UTC

<description>

References:
• https://...
```

## Connect it to your Telegram bot

You don't need to write any Telegram code. This program **is** the bot's backend: it logs in with your bot's token and answers its messages.

1. Get the token of your existing bot. In Telegram, open [@BotFather](https://t.me/BotFather), send `/mybots`, pick your bot, then tap **API Token**. If you don't have a bot yet, send `/newbot` instead.
2. Configure it:

   ```sh
   cp .env.example .env
   # set TELEGRAM_BOT_TOKEN=<token> in .env
   ```

3. Run it (Go 1.22+):

   ```sh
   go run .
   ```

   On start, it checks the token, prints `@yourbot running`, and fills in the bot's `/` command menu.
4. Open your bot in Telegram and send `/start`. New CVEs will arrive as the NVD publishes them.

The first run starts watching from that moment, so you won't get a flood of old CVEs. Use `/cve` to see one right away.

> Only one program can read a bot's messages at a time. If something else is already running on the same token (another script, or a webhook), stop it first. Otherwise Telegram returns a `409 Conflict` error. To remove a webhook, open `https://api.telegram.org/bot<token>/deleteWebhook` in your browser.

### Post to a channel or group

- **Channel:** add the bot as an admin with "Post messages" permission. Then set `TELEGRAM_CHAT_ID=@yourchannel`, or send `/start` in the channel.
- **Group:** add the bot to the group and send `/start@yourbot` there.

## Commands

| Command          | What it does                                                        |
|------------------|---------------------------------------------------------------------|
| `/start`         | Subscribe this chat                                                 |
| `/stop`          | Unsubscribe                                                         |
| `/severity high` | Only get CVEs at or above a level: `critical`, `high`, `medium`, `low`, `all`, or a score like `8.5` |
| `/cve`           | Show the top CVE of the last 24 hours                               |
| `/status`        | Show this chat's subscription, filter and mode                     |
| `/help`          | Help                                                                |

**Volume:** the NVD publishes a few hundred CVEs on a typical day. `/severity high` cuts that to the ones that matter. CVEs that don't have a CVSS score yet are only sent to chats set to `all`.

## Configuration

| Variable             | Default           | Notes                                                       |
|----------------------|-------------------|-------------------------------------------------------------|
| `TELEGRAM_BOT_TOKEN` | —                 | Required                                                    |
| `TELEGRAM_CHAT_ID`   | —                 | Optional chat/channel that always receives CVEs             |
| `MODE`               | `realtime`        | `realtime` or `daily`                                       |
| `POLL_INTERVAL`      | `5m`              | realtime: how often to check the NVD (min `1m`)             |
| `MIN_SEVERITY`       | `all`             | Default filter for chats that haven't set one with `/severity`, and for `TELEGRAM_CHAT_ID` |
| `NVD_API_KEY`        | —                 | Optional, for higher NVD rate limits                        |
| `SEND_AT`            | `09:00`           | daily: send time (HH:MM)                                    |
| `TIMEZONE`           | `UTC`             | daily: IANA name, e.g. `Europe/Berlin`                      |
| `LOOKBACK`           | `24h`             | daily: what counts as new. realtime: the most it catches up after downtime |
| `STATE_FILE`         | `data/state.json` | Subscribers, filters and the CVE IDs already sent           |

## How real-time mode works

- Every `POLL_INTERVAL`, it asks the NVD for the CVEs published since the last check, plus a 30-minute overlap in case some records show up in the API late.
- New CVEs go out oldest first. Their IDs are saved, so a CVE is never posted twice, even after a restart.
- If the bot was offline, it catches up on the CVEs it missed, up to `LOOKBACK`.
- It follows Telegram's rate limits: 1 message per second per private chat, 20 per minute per group or channel, and it retries when Telegram returns 429.
- It automatically unsubscribes chats that blocked the bot or removed it.

## Flags

- `-dry-run` prints what would be sent right now. It doesn't need a token.
- `-once` runs one cycle and exits: one poll in realtime mode, or today's CVE in daily mode. Use it with cron or a scheduled CI job. This mode doesn't handle `/start`, so set `TELEGRAM_CHAT_ID`.

## Running on GitHub Actions (no server needed)

[`.github/workflows/bot.yml`](.github/workflows/bot.yml) runs `go run . -once` every 30 minutes. Each run takes about a minute, so it fits in the free Actions minutes of a private repo. Don't run the bot non-stop on Actions: that uses about 43,000 minutes a month, and GitHub stops starting jobs once the included minutes run out. It saves `data/state.json` (subscribers, filters and sent IDs) to the Actions cache between runs, so nothing gets posted twice.

1. In the repo, open **Settings → Secrets and variables → Actions**. Add the secret `BOT_TOKEN` (it already exists if the old workflow worked). Optionally add the variables `TELEGRAM_CHAT_ID` and `MIN_SEVERITY`.
2. Open the **Actions** tab and enable workflows if GitHub asks. Then open **CVE Bot → Run workflow** to test it.

Some limits of GitHub Actions to know about:
- Scheduled runs can start late, sometimes by 10 minutes or more when GitHub is busy.
- Commands like `/start` get their reply on the next run, not instantly.
- In public repos, GitHub turns off scheduled workflows after 60 days with no commits. To turn it back on, open the Actions tab and click **Enable workflow**.
- If a run fails, open it and look at the red step. *"Unauthorized"* means the token secret is missing or wrong. *"409 Conflict"* means the same bot is also running somewhere else, or has a webhook set.

## Running it all the time

The bot has to keep running to post CVEs as they're published. Use any always-on machine or VPS, or Docker:

```sh
docker build -t cvebot .
docker run -d --restart unless-stopped --env-file .env -v cvebot-data:/app/data cvebot
```

## Tests

```sh
go test ./...
```
