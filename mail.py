import http.client
import json
import os
import smtplib
import ssl
from collections.abc import Sequence
from email.message import EmailMessage

from dotenv import load_dotenv


class EmailSender:
    """Send email through an SMTP server configured in environment variables."""

    def __init__(
        self,
        *,
        server: str | None = None,
        login: str | None = None,
        password: str | None = None,
        from_address: str | None = None,
        port: int | None = None,
        timeout: float = 30.0,
    ) -> None:
        load_dotenv()
        self.server = server or os.getenv("SMTP_SERVER")
        self.login = login or os.getenv("SMTP_LOGIN")
        self.password = password or os.getenv("SMTP_PASS")
        self.from_address = from_address or os.getenv("MAIL_FROM")

        configured_port = port or os.getenv("SMTP_PORT")
        try:
            self.port = int(configured_port) if configured_port else 0
        except ValueError as error:
            raise RuntimeError("SMTP_PORT geçerli bir sayı olmalıdır.") from error

        if not self.server:
            raise RuntimeError("SMTP_SERVER .env içinde tanımlanmalıdır.")
        if not self.login:
            raise RuntimeError("SMTP_LOGIN .env içinde tanımlanmalıdır.")
        if not self.password:
            raise RuntimeError("SMTP_PASS .env içinde tanımlanmalıdır.")
        if not self.from_address:
            raise RuntimeError("MAIL_FROM .env içinde tanımlanmalıdır.")
        if not 1 <= self.port <= 65535:
            raise RuntimeError("SMTP_PORT 1 ile 65535 arasında olmalıdır.")
        if timeout <= 0:
            raise ValueError("SMTP timeout sıfırdan büyük olmalıdır.")

        self.timeout = timeout

    def send(
        self,
        *,
        recipients: str | Sequence[str],
        subject: str,
        body: str,
        html: bool = False,
        sender: str | None = None,
    ) -> None:
        """Send a plain-text or HTML email to one or more recipients."""
        recipient_list = [recipients] if isinstance(recipients, str) else list(recipients)
        recipient_list = [recipient.strip() for recipient in recipient_list if recipient.strip()]
        if not recipient_list:
            raise ValueError("En az bir alıcı belirtilmelidir.")
        if not subject.strip():
            raise ValueError("Mail konusu boş bırakılamaz.")
        if not body:
            raise ValueError("Mail içeriği boş bırakılamaz.")

        message = EmailMessage()
        message["From"] = sender or self.from_address
        message["To"] = ", ".join(recipient_list)
        message["Subject"] = subject.strip()
        message.set_content(body, subtype="html" if html else "plain")

        context = ssl.create_default_context()
        try:
            if self.port == 465:
                with smtplib.SMTP_SSL(
                    self.server,
                    self.port,
                    timeout=self.timeout,
                    context=context,
                ) as smtp:
                    smtp.login(self.login, self.password)
                    refused = smtp.send_message(message)
                    if refused:
                        raise smtplib.SMTPRecipientsRefused(refused)
                return

            with smtplib.SMTP(self.server, self.port, timeout=self.timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
                smtp.login(self.login, self.password)
                refused = smtp.send_message(message)
                if refused:
                    raise smtplib.SMTPRecipientsRefused(refused)
        except TimeoutError as error:
            raise RuntimeError(
                f"SMTP sunucusuna bağlanırken zaman aşımı: {self.server}:{self.port}. "
                "SMTP_PORT değerini ve Render ağ erişimini kontrol edin."
            ) from error


class BrevoEmailSender:
    def __init__(self) -> None:
        self._api_key = os.getenv("BREVO_API_KEY")
        self._from_address = os.getenv("MAIL_FROM")
        if not self._api_key or not self._from_address:
            raise RuntimeError("Brevo için BREVO_API_KEY ve MAIL_FROM tanımlanmalıdır.")

    def send(
        self,
        *,
        recipients: str | Sequence[str],
        subject: str,
        body: str,
        html: bool = False,
        sender: str | None = None,
        idempotency_key: str | None = None,
        track_delivery: bool = False,
    ) -> str | None:
        addresses = [recipients] if isinstance(recipients, str) else recipients
        addresses = [address.strip() for address in addresses if address.strip()]
        if not addresses or not subject.strip() or not body:
            raise ValueError("Alıcı, konu ve içerik zorunludur.")

        payload = {
            "sender": {"email": sender or self._from_address},
            "to": [{"email": address} for address in addresses],
            "subject": subject.strip(),
            "htmlContent" if html else "textContent": body,
        }
        if idempotency_key:
            payload["headers"] = {"idempotencyKey": idempotency_key}
        encoded = json.dumps(payload).encode("utf-8")
        connection = http.client.HTTPSConnection("api.brevo.com", timeout=10)
        try:
            connection.request("POST", "/v3/smtp/email", body=encoded, headers={
                "api-key": self._api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
            with connection.getresponse() as response:
                if response.status == 429:
                    raise RuntimeError("E-posta sağlayıcısı istek sınırına ulaştı.")
                if response.status != 201:
                    raise RuntimeError("E-posta sağlayıcısı gönderimi kabul etmedi.")
                if track_delivery:
                    data = json.loads(response.read(4096))
                    message_id = data.get("messageId") if isinstance(data, dict) else None
                    if not isinstance(message_id, str) or not message_id.strip():
                        raise RuntimeError("E-posta kabul edildi. Takip kimliği alınamadı; yeniden göndermeden logu kontrol edin.")
                    return message_id
                return None
        except (OSError, http.client.HTTPException, ValueError):
            # Sağlayıcı yanıtını, API anahtarını veya e-posta içeriğini günlüğe taşıma.
            raise RuntimeError("E-posta sağlayıcısına ulaşılamadı.") from None
        finally:
            connection.close()


def get_email_sender() -> EmailSender | BrevoEmailSender:
    provider = os.getenv("EMAIL_PROVIDER", "smtp").strip().lower()
    if provider == "smtp":
        return EmailSender()
    if provider == "brevo":
        return BrevoEmailSender()
    raise RuntimeError("EMAIL_PROVIDER smtp veya brevo olmalıdır.")
