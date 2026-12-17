# Cloud Monitoring Engineer – Home Assignment

This repository has my solution to both parts of the assignment:

| Part | What it is | Where |
|---|---|---|
| **1. Email phishing detector** | A Python tool that scans an email and gives it a phishing risk score, with a command line, a simple window (UI), a scan history and a Gmail add-on | [`assignment 1/`](assignment%201/) |
| **2. Deployment on AWS** | The same detector as a website on 2 EC2 servers behind a load balancer, with RDS, CloudWatch monitoring and an ElastiCache bonus – all built with Terraform | [`assignment 2/`](assignment%202/) – full write-up in [`GUIDE.md`](assignment%202/GUIDE.md) |

My main goal in both parts was to keep things **simple and easy to explain**, and in Part 2 to use
AWS's built-in features (health checks, auto scaling, CloudWatch, Secrets Manager) instead of writing
my own code for them.

```
home test/
├── README.md                        ← this file
├── assignment 1/
│   ├── email_phishing_detector.py   ← the detector (all the checks, scoring, history, server for Gmail)
│   ├── ui.py                        ← a small window: upload an email, see the result and the history
│   ├── sample_phishing.txt          ← test email that should be flagged
│   ├── sample_safe.txt              ← test email that should be safe
│   └── gmail_addon/                 ← Gmail add-on (Apps Script) that sends the open email to the detector
└── assignment 2/
    ├── GUIDE.md                     ← architecture, design decisions, monitoring, how to run, test results
    ├── web_app.py                   ← the website (Flask) – reuses analyze() from Part 1, unchanged
    ├── requirements.txt
    ├── terraform/                   ← main.tf (all the infrastructure) and user_data.sh (server start-up)
    └── screenshots/                 ← proof of everything running on AWS
```

---

## Part 1 – Email phishing detector

### What it checks

The detector reads an email (a `.txt` / `.eml` file with headers, or just plain text) and runs five checks.
Each finding adds points to a risk score:

| Check | What it looks for | Points |
|---|---|---|
| **Suspicious links** | a link to an IP address instead of a domain | +25 |
| | a domain that uses a brand name but isn't the brand (`paypal-secure-login.xyz`), or imitates it with look-alike letters (`paypa1.com`) | +25 |
| | an uncommon domain ending (`.xyz`, `.top`, `.ru`, …) | +10 |
| | a link shortener that hides the real address (`bit.ly`, …) | +10 |
| **Spoofed sender** | the sender's domain imitates a brand (`security@paypa1.com`) | +35 |
| | the display name says a brand, but the address is from another domain | +25 |
| | replies go to a different domain than the sender (`Reply-To`) | +15 |
| **Suspicious wording** | pressure and phishing phrases ("urgent", "verify your account", "within 24 hours", …) | +10 each, max 30 |
| **Attachments** | program files (`.exe`, `.js`, `.bat`, …) | +35 |
| | Office files with macros (`.docm`, `.xlsm`, …) | +25 |
| | compressed archives (`.zip`, `.rar`, `.7z`) | +10 |
| | a double extension that pretends to be a document (`Invoice.pdf.exe`) | +20 |

**Risk score** = the sum of the points, capped at 100:
- **50 or more** → LIKELY PHISHING
- **25–49** → SUSPICIOUS
- **under 25** → LIKELY SAFE

Every scan is also saved to a **history** (`history.json`), so past results can be listed later.

### How to run it

Only Python 3 is needed – the detector uses the standard library, nothing to install.

```bash
cd "assignment 1"
python3 email_phishing_detector.py sample_phishing.txt   # scan an email file
python3 email_phishing_detector.py sample_safe.txt
python3 email_phishing_detector.py --history             # show past scans
python3 email_phishing_detector.py --server              # start a small server for the Gmail add-on (port 8000)
python3 ui.py                                            # open the window (needs tkinter)
```

Results on the two sample emails:
- `sample_phishing.txt` → **100/100, LIKELY PHISHING**, with 8 indicators: a link to an IP address, a fake PayPal domain
  with an uncommon ending, a look-alike sender (`paypa1.com`), a Reply-To on another domain, 9 pressure phrases
  and an `Invoice_2026.pdf.exe` attachment.
- `sample_safe.txt` → **0/100, LIKELY SAFE**, no indicators.

On macOS with Homebrew Python, the window needs tkinter: `brew install python-tk`.

### Gmail add-on (bonus)

`gmail_addon/` is a Gmail add-on written in Google Apps Script (Gmail add-ons can only be written in Apps Script).
When an email is opened in Gmail, it sends the raw email to my Python detector and shows the verdict, the
score and the indicators in Gmail's side panel. All the detection logic stays in Python – the add-on only
passes the email along.

To use it, set `SERVER_URL` in `Code.gs` (and in `appsscript.json`) to the **HTTPS** address of a running
detector: either `email_phishing_detector.py --server` or the Part 2 website's `/api/scan` endpoint.
Google requires HTTPS for add-ons; my Part 2 load balancer uses plain HTTP to keep the demo simple, so
adding HTTPS (an ACM certificate and a domain) is the step that would connect the two.

---

## Part 2 – Deployment and monitoring on AWS

The full write-up is in **[`assignment 2/GUIDE.md`](assignment%202/GUIDE.md)**: architecture, design decisions
(availability, permissions, security, reliability, cost), how to run it, how each monitoring question is
answered, the failure test and the ElastiCache bonus.

In short:
- **2 EC2 servers in 2 Availability Zones**, managed by an **Auto Scaling Group**, behind an **Application Load Balancer**
- every scan is stored in **RDS PostgreSQL**; the password is created and kept by AWS in **Secrets Manager**
- **CloudWatch**: a dashboard, application logs from both servers, and 3 alarms that email me through **SNS**
- bonus: **ElastiCache (Redis)**, a cache shared by both servers
- everything is created and deleted with **Terraform**

Screenshots of everything running are in [`assignment 2/screenshots/`](assignment%202/screenshots/) –
the list is at the end of the guide. All resources were removed with `terraform destroy` after the tests.

---

## Security notes

- **No credentials or secrets in this repository.** My AWS access key lives only in `~/.aws` on my Mac.
  The database password was created by AWS and never left Secrets Manager.
- `.gitignore` keeps out the Terraform state (`*.tfstate`), my variables file (`terraform.tfvars`, which has
  my email), Terraform's downloaded plugins and the local scan history files.
- The screenshots show AWS resource names and IDs. They are not secrets, and all of those resources have
  been deleted.
