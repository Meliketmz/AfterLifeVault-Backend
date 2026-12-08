import logging
import os
import re
import sys

from psycopg.conninfo import conninfo_to_dict


def guarded_connection():
    config = conninfo_to_dict(os.environ["SCHEDULER_DATABASE_URL"])
    host = config.get("host", "")
    if (
        set(config) - {"host", "dbname", "user", "password", "port", "sslmode", "sslrootcert", "channel_binding"}
        or not re.fullmatch(r"ep-[a-z0-9-]+\.(?:[a-z0-9-]+\.)*neon\.tech", host)
        or host.split(".")[0].endswith("-pooler")
        or host != os.environ["SCHEDULER_EXPECTED_HOST"]
        or config.get("dbname") != os.environ["SCHEDULER_EXPECTED_DATABASE"]
        or config.get("user") != os.environ["SCHEDULER_EXPECTED_ROLE"]
        or config.get("user") == "neondb_owner"
        or not config.get("password")
        or config.get("port", "5432") != "5432"
        or config.get("sslmode") != "verify-full"
        or config.get("channel_binding") != "require"
    ):
        raise ValueError("Zamanlayıcı veritabanı hedefi doğrulanamadı.")


def run():
    guarded_connection()
    for name in tuple(os.environ):
        if name.startswith("PG"):
            os.environ.pop(name)
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["DATABASE_URL_POOLED"] = os.environ["SCHEDULER_DATABASE_URL"]
    os.environ["EMAIL_PROVIDER"] = "brevo"

    from mail import BrevoEmailSender
    from email_verification import _verification_secret
    BrevoEmailSender()
    _verification_secret()
    from activity_control import database, run_due_checks

    row = database.fetch_one(
        """SELECT current_database() AS db, current_user AS role,
               to_regclass('public.activity_settings') IS NOT NULL
               AND to_regclass('public.activity_event') IS NOT NULL
               AND to_regclass('public.activity_approval') IS NOT NULL
               AND to_regclass('public.recipient_release_envelope') IS NOT NULL
               AND to_regclass('public.vault_file_chunk') IS NOT NULL AS schema_ready"""
    )
    if not (
        row["db"] == os.environ["SCHEDULER_EXPECTED_DATABASE"]
        and row["role"] == os.environ["SCHEDULER_EXPECTED_ROLE"]
        and row["schema_ready"]
    ):
        raise ValueError("Hedef veya şema kapısı geçilemedi.")
    return run_due_checks()


def main():
    logging.disable(logging.CRITICAL)
    try:
        if run():
            print("Bildirim gönderilemedi. Tamamlanmamış kayıtlar yeniden denenecek.", file=sys.stderr)
            return 1
    except Exception:
        print("Zamanlayıcı başarısız. Bağlantı hedefini, yetkileri, şemayı ve sağlayıcıyı kontrol edin.", file=sys.stderr)
        return 1
    print("Aktiflik kontrol turu tamamlandı.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
