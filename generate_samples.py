
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path


# Always use the project directory, regardless of where Python is run.
BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"


def build_email(filename, headers, text_body, html_body):
    """Create and save a synthetic .eml email sample."""

    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    output_path = SAMPLES_DIR / filename

    message = EmailMessage(policy=SMTP)

    # Add email headers
    for header, value in headers.items():
        message[header] = value

    # Add plain-text and HTML alternatives
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")

    # Save as an RFC-compatible email file
    output_path.write_bytes(message.as_bytes())

    print(f"[CREATED] {output_path.relative_to(BASE_DIR)}")


def generate_samples():

    # --------------------------------------------------
    # SAMPLE 1: Fake bank + Reply-To mismatch
    # --------------------------------------------------

    build_email(
        "phishing1.eml",
        {
            "From": "Secure Bank <alerts@secure-bank-verify.example>",
            "To": "victim@example.com",
            "Reply-To": "helpdesk@free-mail-collector.example",
            "Subject": "URGENT: Your account will be suspended",
            "Date": "Tue, 08 Dec 2026 03:12:45 +0000",
            "Message-ID": "<abc123@unknown-host.example>",
            "Received": (
                "from unknown-host.example (203.0.113.45) "
                "by mx.example.com; Tue, 08 Dec 2026 03:12:40 +0000"
            ),
            "Authentication-Results": (
                "mx.example.com; "
                "spf=fail smtp.mailfrom=secure-bank-verify.example; "
                "dkim=none; dmarc=fail"
            ),
        },
        (
            "Your account is suspended. Verify immediately: "
            "http://secure-bank-verify.example/login"
        ),
        """<!DOCTYPE html>
<html>
<body>
    <p>Dear Customer, unusual activity detected.</p>
    <p>Your account will be <b>suspended</b> in 24 hours.</p>

    <p>
        <a href="http://secure-bank-verify.example/login">
            https://www.securebank.example/login
        </a>
    </p>

    <p>
        Or use this quick link:
        <a href="http://bit.ly/3xYzAbC">Click here</a>
    </p>
</body>
</html>""",
    )

    # --------------------------------------------------
    # SAMPLE 2: IP-based URL + Urgency
    # --------------------------------------------------

    build_email(
        "phishing2.eml",
        {
            "From": "IT Support <support@company-helpdesk.example>",
            "To": "employee@example.com",
            "Subject": "Password expires today - action required",
            "Date": "Tue, 08 Dec 2026 04:30:10 +0000",
            "Message-ID": "<xyz789@mail-relay.example>",
            "Received": (
                "from mail-relay.example (198.51.100.23) "
                "by mx.example.com; Tue, 08 Dec 2026 04:30:05 +0000"
            ),
            "Authentication-Results": (
                "mx.example.com; "
                "spf=softfail; dkim=fail; dmarc=none"
            ),
        },
        (
            "Your password expires today. Update here: "
            "http://192.0.2.77/reset"
        ),
        """<!DOCTYPE html>
<html>
<body>
    <p>Your password expires <b>today</b>.</p>
    <p>Update immediately to avoid losing access.</p>
    <p>
        <a href="http://192.0.2.77/reset">Reset Password</a>
    </p>
</body>
</html>""",
    )

    # --------------------------------------------------
    # SAMPLE 3: Legitimate email
    # --------------------------------------------------

    build_email(
        "legit.eml",
        {
            "From": "Newsletter <news@trusted-company.example>",
            "To": "user@example.com",
            "Subject": "Your monthly update",
            "Date": "Tue, 08 Dec 2026 09:00:00 +0000",
            "Message-ID": "<n001@trusted-company.example>",
            "Received": (
                "from mail.trusted-company.example (192.0.2.10) "
                "by mx.example.com; Tue, 08 Dec 2026 09:00:00 +0000"
            ),
            "Authentication-Results": (
                "mx.example.com; "
                "spf=pass smtp.mailfrom=trusted-company.example; "
                "dkim=pass; dmarc=pass"
            ),
        },
        "Here is your monthly update: "
        "https://trusted-company.example/news",
        """<!DOCTYPE html>
<html>
<body>
    <p>Here is your monthly update.</p>
    <p>
        <a href="https://trusted-company.example/news">
            Read more
        </a>
    </p>
</body>
</html>""",
    )

    print("\n" + "=" * 45)
    print("SAMPLE EMAIL GENERATION COMPLETED")
    print("=" * 45)
    print("\nAll samples are synthetic test data.")
    print("Use them only for authorized testing.")


if __name__ == "__main__":
    generate_samples()
