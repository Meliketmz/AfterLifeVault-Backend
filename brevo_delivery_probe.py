import argparse
import re
from uuid import uuid4

from mail import BrevoEmailSender


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--send-approved-test", action="store_true")
    if not parser.parse_args().send_approved_test:
        parser.error("Gönderim için açık test onayı gereklidir.")
    recipient = input("Onaylanan test posta kutusu: ").strip()
    if not re.fullmatch(r"[^@,;\s<>]+@[^@,;\s<>]+\.[^@,;\s<>]+", recipient):
        parser.error("Tek bir posta kutusu gerekli.")
    if input("Yalnızca bu adrese tek mesajı onaylamak için GONDER yazın: ") != "GONDER":
        return 1
    tag = uuid4().hex[:12]
    print(f"Brevo işlem günlüğü arama etiketi: ALV-{tag}")
    try:
        BrevoEmailSender().send(
            recipients=recipient, subject=f"AfterLife Vault teslimat testi ALV-{tag}",
            body="Bu, onaylanmış bir teknik teslimat testidir. Hesap veya emanet verisi içermez.",
            idempotency_key=str(uuid4()), track_delivery=True,
        )
    except Exception:
        print("Kabul doğrulanamadı. Tekrar göndermeden önce Brevo işlem günlüğünü kontrol edin.")
        return 1
    print("Brevo kabulü ve Message ID doğrulandı. Teslimat durumu ve gelen kutusu ayrıca kontrol edilmeli.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
