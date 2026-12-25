from email.message import EmailMessage
import html
import logging
import smtplib
import ssl
from urllib.parse import urlencode

from .config import Settings


logger = logging.getLogger("sentinelforge.email")


class EmailDeliveryError(RuntimeError):
    pass


def _action_url(settings: Settings, path: str, token: str) -> str:
    base = (settings.email_action_base_url or settings.frontend_origin).rstrip("/")
    return f"{base}/{path.lstrip('/')}?{urlencode({'token': token})}"


def _message(subject: str, recipient: str, text_body: str, html_body: str, settings: Settings) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.email_from or ""
    message["To"] = recipient
    if settings.email_reply_to:
        message["Reply-To"] = settings.email_reply_to
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")
    return message


def _send_smtp(message: EmailMessage, settings: Settings) -> None:
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.email_timeout_seconds) as client:
            client.ehlo()
            if settings.smtp_use_tls:
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password or "")
            client.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise EmailDeliveryError(type(error).__name__) from error


def _send_ses(message: EmailMessage, settings: Settings) -> None:
    try:
        import boto3
        client = boto3.client("ses", region_name=settings.ses_region)
        client.send_raw_email(RawMessage={"Data": message.as_bytes()})
    except Exception as error:
        raise EmailDeliveryError(type(error).__name__) from error


def send_email(recipient: str, subject: str, text_body: str, html_body: str, settings: Settings) -> None:
    provider = settings.email_provider.strip().lower()
    if provider == "smtp":
        _send_smtp(_message(subject, recipient, text_body, html_body, settings), settings)
    elif provider == "ses":
        _send_ses(_message(subject, recipient, text_body, html_body, settings), settings)
    elif settings.app_env.strip().lower() in {"development", "test"}:
        logger.info("email_suppressed", extra={"provider": provider, "subject": subject})
    else:
        raise EmailDeliveryError("email provider is not configured")


def send_verification_email(recipient: str, token: str, settings: Settings) -> None:
    url = _action_url(settings, "verify-email", token)
    safe_url = html.escape(url, quote=True)
    send_email(recipient, "Verify your SentinelForge account", f"Verify your SentinelForge account: {url}\nThis link expires soon.", f"<p>Verify your SentinelForge account.</p><p><a href=\"{safe_url}\">Verify email address</a></p><p>This link expires soon.</p>", settings)


def send_password_reset_email(recipient: str, token: str, settings: Settings) -> None:
    url = _action_url(settings, "reset-password", token)
    safe_url = html.escape(url, quote=True)
    send_email(recipient, "Reset your SentinelForge password", f"Reset your SentinelForge password: {url}\nIf you did not request this, ignore this message.", f"<p>A password reset was requested for your SentinelForge account.</p><p><a href=\"{safe_url}\">Reset password</a></p><p>If you did not request this, ignore this message.</p>", settings)
