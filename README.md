# Phishing Email Analyzer

A lightweight Python-based tool that analyzes `.eml` files to identify common phishing indicators in email headers and URLs. It combines detected findings into a risk score and generates an HTML report for easy analysis.

Built as a hands-on cybersecurity project to explore email security, phishing detection, and defensive security techniques.

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" alt="Python">   \<img src="[https://img.shields.io/badge/Domain-Cybersecurity-2E8B57?style=for-the-badge](https://img.shields.io/badge/Domain-Cybersecurity-2E8B57?style=for-the-badge)" alt="Cybersecurity">   \<img src="[https://img.shields.io/badge/Focus-Email%20Security-DC3545?style=for-the-badge](https://img.shields.io/badge/Focus-Email%20Security-DC3545?style=for-the-badge)" alt="Email Security">   \<img src="[https://img.shields.io/badge/License-MIT-blue?style=for-the-badge](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)" alt="MIT License"> \</p>

---

## Overview

Phishing is a common cyberattack technique in which attackers use deceptive emails and malicious links to trick people into revealing sensitive information.

This project examines email files and checks for suspicious characteristics such as failed authentication results, sender mismatches, misleading hyperlinks, shortened URLs, and IP-based links.

The analyzer assigns points to detected indicators, calculates an overall risk score, and presents the results through the terminal and an HTML report.

## Key Features

### 1. Email Header Analysis

- Checks reported SPF authentication results.
- Checks reported DKIM authentication results.
- Checks reported DMARC authentication results.
- Identifies mismatches between `Reply-To` and `From` domains.
- Extracts IP addresses mentioned in email headers.

### 2. URL Analysis

- Detects IP-based URLs.
- Identifies shortened URLs.
- Checks for mismatches between displayed link text and actual destinations.
- Flags suspicious domain patterns.
- Identifies URLs that do not use HTTPS.

### 3. Risk Assessment

- Combines findings from email headers and URLs.
- Assigns points based on detected indicators.
- Calculates a risk score from 0 to 100.
- Classifies the result into four risk levels.

### 4. HTML Reporting

- Generates a structured HTML analysis report.
- Displays email details and detected findings.
- Shows severity levels and individual scoring.
- Provides a visual summary of the final risk score.

## How It Works

The analyzer follows a simple workflow:

```text
       Input Email (.eml)
               |
               v
       Email Header Analysis
               |
               v
          URL Analysis
               |
               v
        Detect Indicators
               |
               v
        Calculate Risk Score
               |
               v
       Classify Risk Level
               |
          +----+----+
          |         |
          v         v
      Terminal   HTML Report
       Output     Generation
```

## Risk Scoring

Each detected indicator contributes points to the overall score. The combined score is capped at 100.

| Risk Level |  Score |
| ---------- | -----: |
| LOW        |   0–19 |
| MEDIUM     |  20–39 |
| HIGH       |  40–69 |
| CRITICAL   | 70–100 |

The final risk level is determined by the combined score from header and URL findings.

*Note: A low score does not guarantee that an email is safe. The score reflects only the indicators currently implemented in this project.*

## Getting Started

### Requirements

- Python 3.x
- Git

No external Python packages are required.

### Installation

Clone the repository:

```bash
git clone https://github.com/SansrkingsGOD/phishing-email-analyzer.git
```

Navigate to the project directory:

```bash
cd phishing-email-analyzer
```

### Generate Sample Emails

Run the sample generator:

```bash
python generate_samples.py
```

This creates three synthetic email files inside the `samples/` directory.

## Usage

### Analyze a phishing email

```bash
python analyzer.py --input samples/phishing1.eml
```

### Analyze another phishing sample

```bash
python analyzer.py --input samples/phishing2.eml
```

### Analyze a legitimate sample

```bash
python analyzer.py --input samples/legit.eml
```

### Skip HTML report generation

```bash
python analyzer.py --input samples/legit.eml --no-report
```

### View available options

```bash
python analyzer.py --help
```

### Command-Line Options

| Option          | Description                                   |
| --------------- | --------------------------------------------- |
| `--input`, `-i` | Path to the `.eml` file to analyze. Required. |
| `--no-report`   | Skips HTML report generation.                 |
| `--help`, `-h`  | Displays the help message.                    |

## Sample Results

The project includes three synthetic email samples to demonstrate different analysis scenarios.

| Sample          | Risk Score | Risk Level |
| --------------- | ---------: | ---------- |
| `phishing1.eml` |    100/100 | CRITICAL   |
| `phishing2.eml` |     75/100 | CRITICAL   |
| `legit.eml`     |      0/100 | LOW        |

These results demonstrate how different combinations of suspicious indicators affect the final risk score.

## Project Screenshots

### Terminal Analysis

The analyzer displays email details, detected indicators, and the final risk score directly in the terminal.



### HTML Analysis Report

Each analysis can also generate an HTML report with a structured breakdown of the findings and risk score.



## Project Structure

```text
phishing-email-analyzer/
│
├── analyzer.py
├── generate_samples.py
│
├── samples/
│   ├── phishing1.eml
│   ├── phishing2.eml
│   └── legit.eml
│
├── reports/
│   ├── phishing1_report.html
│   ├── phishing2_report.html
│   └── legit_report.html
│
├── screenshot.png
├── report.png
├── README.md
├── LICENSE
└── .gitignore
```

## Limitations

This project is intended for educational purposes and basic email analysis.

- Uses rule-based detection and predefined scoring weights.
- Reads reported SPF, DKIM, and DMARC results from email headers; it does not independently verify these authentication mechanisms.
- Does not follow URL redirects.
- Does not query external domain reputation or threat intelligence services.
- Does not guarantee that an email is safe simply because no suspicious indicators are detected.
- Detection accuracy depends on the indicators and rules implemented in the analyzer.

The included sample emails are synthetic and use reserved example domains and documentation IP addresses.

This tool is not a replacement for a production email security gateway.

## Future Improvements

Potential improvements for future versions include:

- Email attachment analysis using file extensions and file hashes.
- Domain reputation and domain-age checks.
- Improved homograph and typosquatting detection.
- Batch analysis of multiple email files.
- Integration with external threat intelligence services.
- More detailed analysis and reporting.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

\<p align="center">
&#x20; \<b>Built with Python | Cybersecurity | Email Security\</b>
&#x20; \<br>
&#x20; A practical step towards understanding phishing detection and defensive security.
\</p>
