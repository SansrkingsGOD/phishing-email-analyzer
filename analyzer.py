
import argparse
import html
import ipaddress
import os
import re
import sys

from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse


# ============================================================
# CONFIGURATION
# ============================================================

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
}

SUSPICIOUS_WORDS = [
    "secure",
    "verify",
    "login",
    "account",
    "update",
    "bank",
    "support",
    "helpdesk",
]


# ============================================================
# EMAIL PARSING
# ============================================================

def load_email(path):
    """Load and parse an .eml file."""

    with open(path, "rb") as file:
        return BytesParser(
            policy=policy.default
        ).parse(file)


def get_domain(header_value):
    """Extract domain from an email address."""

    address = parseaddr(
        str(header_value or "")
    )[1]

    if "@" not in address:
        return ""

    return address.rsplit("@", 1)[1].lower().rstrip(".")


def get_authentication_results(msg):
    """Collect Authentication-Results headers."""

    headers = msg.get_all(
        "Authentication-Results",
        []
    )

    return " ".join(
        str(value).lower()
        for value in headers
    )


# ============================================================
# HEADER ANALYSIS
# ============================================================

def check_headers(msg):
    """Analyze SPF, DKIM, DMARC and Reply-To mismatch."""

    findings = []
    auth = get_authentication_results(msg)

    for mechanism in ("spf", "dkim", "dmarc"):

        pattern = (
            rf"\b{mechanism}\s*=\s*([a-zA-Z]+)"
        )

        match = re.search(pattern, auth)

        result = (
            match.group(1).lower()
            if match
            else "missing"
        )

        if result in ("fail", "softfail"):
            findings.append((
                "HIGH",
                20,
                f"Reported {mechanism.upper()} result: {result}"
            ))

        elif result in ("none", "missing"):
            findings.append((
                "MEDIUM",
                10,
                f"Reported {mechanism.upper()} result: {result}"
            ))

        elif result == "pass":
            pass

        else:
            findings.append((
                "LOW",
                5,
                f"{mechanism.upper()} returned: {result}"
            ))

    from_domain = get_domain(
        msg.get("From")
    )

    reply_domain = get_domain(
        msg.get("Reply-To")
    )

    if (
        reply_domain
        and from_domain
        and reply_domain != from_domain
    ):
        findings.append((
            "HIGH",
            20,
            f"Reply-To domain ({reply_domain}) differs "
            f"from From domain ({from_domain})"
        ))

    return findings


# ============================================================
# HTML LINK EXTRACTION
# ============================================================

class LinkParser(HTMLParser):
    """Extract hyperlinks and visible text from HTML."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):

        if tag.lower() == "a":
            attributes = dict(attrs)

            self.current_href = attributes.get("href")
            self.current_text = []

    def handle_data(self, data):

        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):

        if (
            tag.lower() == "a"
            and self.current_href is not None
        ):
            visible_text = " ".join(
                "".join(self.current_text).split()
            )

            self.links.append((
                self.current_href.strip(),
                visible_text
            ))

            self.current_href = None
            self.current_text = []


def extract_links(msg):
    """Extract links from HTML email body."""

    body = msg.get_body(
        preferencelist=("html",)
    )

    if body is None:
        return []

    try:
        content = body.get_content()

    except (KeyError, TypeError, ValueError):
        return []

    parser = LinkParser()

    try:
        parser.feed(content)
        parser.close()

    except Exception:
        return []

    return parser.links


# ============================================================
# URL ANALYSIS
# ============================================================

def is_ip_address(host):
    """Check whether a hostname is an IP address."""

    try:
        ipaddress.ip_address(host)
        return True

    except ValueError:
        return False


def check_urls(msg):
    """Detect suspicious URLs in email HTML content."""

    findings = []
    seen = set()

    for href, visible_text in extract_links(msg):

        if not href or href in seen:
            continue

        seen.add(href)

        try:
            parsed = urlparse(href.strip())
            host = (parsed.hostname or "").lower().rstrip(".")

        except ValueError:
            continue

        if not host:
            continue

        if parsed.scheme.lower() not in ("http", "https"):
            continue

        # IP-based URL
        if is_ip_address(host):
            findings.append((
                "HIGH",
                20,
                f"IP-based URL: {href}"
            ))

        # URL shortener
        if host in SHORTENERS:
            findings.append((
                "MEDIUM",
                10,
                f"Shortened URL hides destination: {href}"
            ))

        # Visible link differs from actual destination
        displayed_url = visible_text.strip()

        if displayed_url.lower().startswith(
            ("http://", "https://", "www.")
        ):

            if displayed_url.lower().startswith("www."):
                displayed_url = "http://" + displayed_url

            try:
                displayed_host = (
                    urlparse(displayed_url).hostname or ""
                ).lower().rstrip(".")

            except ValueError:
                displayed_host = ""

            if (
                displayed_host
                and displayed_host != host
            ):
                findings.append((
                    "HIGH",
                    25,
                    f"Link text shows '{displayed_host}' "
                    f"but goes to '{host}'"
                ))

        # HTTP instead of HTTPS
        if parsed.scheme.lower() == "http":
            findings.append((
                "LOW",
                5,
                f"No HTTPS: {href}"
            ))

        # Suspicious domain keywords
        suspicious_words = [
            word
            for word in SUSPICIOUS_WORDS
            if word in host
        ]

        if "-" in host and suspicious_words:
            findings.append((
                "MEDIUM",
                10,
                f"Suspicious domain pattern '{host}' "
                f"(keywords: {', '.join(suspicious_words)})"
            ))

    return findings


# ============================================================
# RISK SCORING
# ============================================================

def calculate_risk(header_findings, url_findings):
    """Calculate combined risk score, capped at 100."""

    total_points = sum(
        points
        for _, points, _ in (
            header_findings + url_findings
        )
    )

    return min(total_points, 100)


def get_risk_level(score):

    if score >= 70:
        return "CRITICAL"

    elif score >= 40:
        return "HIGH"

    elif score >= 20:
        return "MEDIUM"

    return "LOW"


# ============================================================
# TERMINAL OUTPUT
# ============================================================

def print_email_details(msg):

    print("\n========== EMAIL DETAILS ==========")

    print(f"From:    {msg.get('From', 'Unknown')}")
    print(f"To:      {msg.get('To', 'Unknown')}")
    print(f"Subject: {msg.get('Subject', 'No subject')}")
    print(f"Date:    {msg.get('Date', 'Unknown')}")

    received_headers = msg.get_all(
        "Received",
        []
    )

    for received in received_headers:

        match = re.search(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            str(received)
        )

        if match:
            print(
                "IP mentioned in Received header: "
                f"{match.group()}"
            )
            break


def print_findings(title, findings):

    print(f"\n========== {title} ==========")

    if not findings:
        print("No suspicious indicators found.")
        return

    for severity, points, description in findings:

        print(
            f"[{severity}] {description} "
            f"(+{points} points)"
        )


def print_summary(score):

    level = get_risk_level(score)

    print("\n========== FINAL RISK SUMMARY ==========")
    print(f"Risk Score: {score}/100")
    print(f"Risk Level: {level}")

    if level == "CRITICAL":
        print(
            "Warning: Multiple strong phishing "
            "indicators detected."
        )

    elif level == "HIGH":
        print(
            "Warning: Several suspicious "
            "indicators detected."
        )

    elif level == "MEDIUM":
        print(
            "Caution: Some suspicious "
            "indicators detected."
        )

    else:
        print(
            "No major phishing indicators detected."
        )


# ============================================================
# HTML REPORT GENERATION
# ============================================================

def save_html_report(
    path,
    msg,
    header_findings,
    url_findings,
    score
):
    """Generate a detailed HTML analysis report."""

    os.makedirs(
        "reports",
        exist_ok=True
    )

    level = get_risk_level(score)

    colors = {
        "CRITICAL": "#f85149",
        "HIGH": "#d29922",
        "MEDIUM": "#e3b341",
        "LOW": "#3fb950",
    }

    color = colors[level]

    def make_rows(findings):

        if not findings:
            return (
                "<tr><td colspan='3'>"
                "Nothing suspicious found"
                "</td></tr>"
            )

        output = []

        for severity, points, description in findings:

            output.append(
                "<tr>"
                f"<td>{html.escape(severity)}</td>"
                f"<td>{html.escape(description)}</td>"
                f"<td>+{points}</td>"
                "</tr>"
            )

        return "".join(output)

    header_rows = make_rows(header_findings)
    url_rows = make_rows(url_findings)

    sender = html.escape(
        str(msg.get("From", "Unknown"))
    )

    recipient = html.escape(
        str(msg.get("To", "Unknown"))
    )

    subject = html.escape(
        str(msg.get("Subject", "No subject"))
    )

    date = html.escape(
        str(msg.get("Date", "Unknown"))
    )

    filename = html.escape(
        os.path.basename(path)
    )

    generated = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Phishing Email Analysis Report</title>

<style>
* {{
    box-sizing: border-box;
}}

body {{
    background: #0d1117;
    color: #e6edf3;
    font-family: Arial, sans-serif;
    margin: 40px;
}}

h1 {{
    color: #58a6ff;
}}

h2 {{
    color: #8b949e;
    margin-top: 32px;
}}

.meta {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 20px;
}}

.score {{
    display: inline-block;
    background: #161b22;
    border: 2px solid {color};
    border-radius: 8px;
    padding: 20px;
    margin-top: 10px;
}}

.score b {{
    font-size: 42px;
    color: {color};
}}

table {{
    border-collapse: collapse;
    width: 100%;
    background: #161b22;
}}

th, td {{
    padding: 12px;
    border: 1px solid #30363d;
    text-align: left;
    overflow-wrap: anywhere;
}}

th {{
    background: #21262d;
}}

footer {{
    margin-top: 40px;
    color: #8b949e;
    font-size: 13px;
}}

@media (max-width: 700px) {{
    body {{
        margin: 16px;
    }}
}}
</style>
</head>

<body>

<h1>Phishing Email Analysis Report</h1>

<p>
    <b>File:</b> {filename}<br>
    <b>Generated:</b> {generated}
</p>

<div class="score">
    <b>{score}/100</b>
    <br>
    {level}
</div>

<h2>Email Details</h2>

<div class="meta">
    <p><b>From:</b> {sender}</p>
    <p><b>To:</b> {recipient}</p>
    <p><b>Subject:</b> {subject}</p>
    <p><b>Date:</b> {date}</p>
</div>

<h2>Header Analysis</h2>

<table>
<tr>
    <th>Severity</th>
    <th>Finding</th>
    <th>Points</th>
</tr>
{header_rows}
</table>

<h2>URL Analysis</h2>

<table>
<tr>
    <th>Severity</th>
    <th>Finding</th>
    <th>Points</th>
</tr>
{url_rows}
</table>

<footer>
    Generated by Phishing Email Analyzer.
    Rule-based analysis is an indicator, not a guarantee
    that an email is safe or malicious.
</footer>

</body>
</html>
"""

    name = os.path.splitext(
        os.path.basename(path)
    )[0]

    output_path = os.path.join(
        "reports",
        f"{name}_report.html"
    )

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(page)

    print(f"\nHTML report saved: {output_path}")


# ============================================================
# MAIN CLI
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Phishing Email Analyzer - "
            "Analyze email headers and URLs "
            "for phishing indicators."
        )
    )

    parser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Path to the .eml email file"
    )

    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip HTML report generation"
    )

    args = parser.parse_args()

    email_path = args.input

    # Load email
    try:
        msg = load_email(email_path)

    except FileNotFoundError:
        print(f"Error: File not found: {email_path}")
        return 1

    except (OSError, ValueError) as error:
        print(f"Error reading email: {error}")
        return 1

    # Run analysis
    header_findings = check_headers(msg)
    url_findings = check_urls(msg)

    # Display email information
    print_email_details(msg)

    # Display findings
    print_findings(
        "HEADER ANALYSIS",
        header_findings
    )

    print_findings(
        "URL ANALYSIS",
        url_findings
    )

    # Calculate risk score
    risk_score = calculate_risk(
        header_findings,
        url_findings
    )

    print_summary(risk_score)

    # Save HTML report
    if not args.no_report:

        save_html_report(
            email_path,
            msg,
            header_findings,
            url_findings,
            risk_score
        )

    print("\nAnalysis completed successfully.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
