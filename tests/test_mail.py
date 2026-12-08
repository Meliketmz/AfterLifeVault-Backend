import json
import os
import unittest
from unittest.mock import patch

from mail import BrevoEmailSender, get_email_sender


class BrevoMailTests(unittest.TestCase):
    @patch.dict(os.environ, {"EMAIL_PROVIDER": "brevo", "BREVO_API_KEY": "synthetic-key",
                             "MAIL_FROM": "sender@example.invalid"}, clear=True)
    @patch("mail.http.client.HTTPSConnection")
    def test_sends_using_https_with_provider_contract(self, https):
        connection = https.return_value
        connection.getresponse.return_value.__enter__.return_value.status = 201
        get_email_sender().send(
            recipients="receiver@example.invalid", subject="Test", body="Synthetic code",
        )
        https.assert_called_once_with("api.brevo.com", timeout=10)
        args, kwargs = connection.request.call_args
        self.assertEqual(args, ("POST", "/v3/smtp/email"))
        self.assertEqual(kwargs["headers"]["api-key"], "synthetic-key")
        self.assertEqual(json.loads(kwargs["body"]), {
            "sender": {"email": "sender@example.invalid"},
            "to": [{"email": "receiver@example.invalid"}],
            "subject": "Test",
            "textContent": "Synthetic code",
        })
        connection.close.assert_called_once()

    @patch.dict(os.environ, {"BREVO_API_KEY": "synthetic-key",
                             "MAIL_FROM": "sender@example.invalid"}, clear=True)
    @patch("mail.http.client.HTTPSConnection")
    def test_rejects_redirects_and_does_not_expose_provider_payload(self, https):
        response = https.return_value.getresponse.return_value.__enter__.return_value
        response.status = 307
        with self.assertRaisesRegex(RuntimeError, "^E-posta sağlayıcısı gönderimi kabul etmedi\\.$"):
            BrevoEmailSender().send(
                recipients="receiver@example.invalid", subject="Test", body="Synthetic code",
            )
        response.read.assert_not_called()
        https.return_value.request.assert_called_once()

    @patch.dict(os.environ, {"BREVO_API_KEY": "synthetic-key",
                             "MAIL_FROM": "sender@example.invalid"}, clear=True)
    @patch("mail.http.client.HTTPSConnection")
    def test_tracks_message_id_and_keeps_stable_provider_idempotency_key(self, https):
        connection = https.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 201
        response.read.return_value = b'{"messageId": "<synthetic-id>"}'
        sender = BrevoEmailSender()
        self.assertEqual(sender.send(
            recipients="receiver@example.invalid", subject="Test", body="Synthetic body",
            idempotency_key="synthetic-idempotency", track_delivery=True,
        ), "<synthetic-id>")
        self.assertEqual(json.loads(connection.request.call_args.kwargs["body"])["headers"],
                         {"idempotencyKey": "synthetic-idempotency"})
        response.status = 429
        with self.assertRaisesRegex(RuntimeError, "istek sınırına"):
            sender.send(recipients="receiver@example.invalid", subject="Test", body="Synthetic body")
        self.assertEqual(response.read.call_count, 1)

    @patch.dict(os.environ, {}, clear=True)
    @patch("mail.EmailSender")
    def test_keeps_existing_smtp_as_default(self, smtp):
        self.assertIs(get_email_sender(), smtp.return_value)
