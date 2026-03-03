"""Webhook notification support for JSIntel.

Sends alerts to Slack, Discord, or Telegram when critical findings are detected.
Configure via environment variables:
    JSINTEL_SLACK_WEBHOOK=https://hooks.slack.com/services/...
    JSINTEL_DISCORD_WEBHOOK=https://discord.com/api/webhooks/...
    JSINTEL_TELEGRAM_BOT_TOKEN=...
    JSINTEL_TELEGRAM_CHAT_ID=...
"""

from __future__ import annotations

import os
import json
import logging
from typing import Optional

logger = logging.getLogger(__name__)


def _get_env(key: str) -> Optional[str]:
    """Get environment variable (returns None if not set or empty)."""
    val = os.environ.get(key, "").strip()
    return val if val else None


async def send_scan_alert(
    scan_id: str,
    total_findings: int,
    critical_count: int,
    high_count: int,
    scan_urls: int,
) -> None:
    """Send alert notifications after a scan completes.

    Only sends if:
    1. At least one webhook is configured via env vars
    2. There are critical or high findings
    """
    if critical_count == 0 and high_count == 0:
        return

    message = (
        f"🔍 **JSIntel Scan Complete**\n"
        f"• Scan ID: `{scan_id}`\n"
        f"• URLs Scanned: {scan_urls}\n"
        f"• Total Findings: {total_findings}\n"
        f"• 🔴 Critical: {critical_count}\n"
        f"• 🟠 High: {high_count}\n"
    )

    # Slack
    slack_url = _get_env("JSINTEL_SLACK_WEBHOOK")
    if slack_url:
        await _send_slack(slack_url, message)

    # Discord
    discord_url = _get_env("JSINTEL_DISCORD_WEBHOOK")
    if discord_url:
        await _send_discord(discord_url, message)

    # Telegram
    tg_token = _get_env("JSINTEL_TELEGRAM_BOT_TOKEN")
    tg_chat = _get_env("JSINTEL_TELEGRAM_CHAT_ID")
    if tg_token and tg_chat:
        await _send_telegram(tg_token, tg_chat, message)


async def _send_slack(webhook_url: str, message: str) -> None:
    """Send alert to Slack webhook."""
    try:
        import httpx
        payload = {
            "text": message.replace("**", "*"),  # Slack uses single asterisks
            "unfurl_links": False,
        }
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                webhook_url,
                json=payload,
                timeout=10,
            )
            if resp.status_code != 200:
                logger.warning(f"Slack webhook failed: {resp.status_code}")
    except ImportError:
        logger.debug("httpx not installed — skipping Slack notification")
    except Exception as e:
        logger.warning(f"Slack notification failed: {e}")


async def _send_discord(webhook_url: str, message: str) -> None:
    """Send alert to Discord webhook."""
    try:
        import httpx
        payload = {
            "content": message,
            "username": "JSIntel",
        }
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                webhook_url,
                json=payload,
                timeout=10,
            )
            if resp.status_code not in (200, 204):
                logger.warning(f"Discord webhook failed: {resp.status_code}")
    except ImportError:
        logger.debug("httpx not installed — skipping Discord notification")
    except Exception as e:
        logger.warning(f"Discord notification failed: {e}")


async def _send_telegram(bot_token: str, chat_id: str, message: str) -> None:
    """Send alert to Telegram bot."""
    try:
        import httpx
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": message.replace("**", "*"),  # Telegram uses single asterisks for bold
            "parse_mode": "Markdown",
        }
        async with httpx.AsyncClient() as client:
            resp = await client.post(url, json=payload, timeout=10)
            if resp.status_code != 200:
                logger.warning(f"Telegram notification failed: {resp.status_code}")
    except ImportError:
        logger.debug("httpx not installed — skipping Telegram notification")
    except Exception as e:
        logger.warning(f"Telegram notification failed: {e}")
