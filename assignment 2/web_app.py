"""
web_app.py - the phishing detector from Part 1 as a website (Part 2). Runs on both EC2 servers.

    /          the page: upload or paste an email, see the result and the last scans
    /health    the load balancer calls this to check that the server is alive
    /api/scan  for the Gmail add-on: send the raw email, get the result as JSON

On AWS:   scans are saved in RDS (PostgreSQL), and results are cached in ElastiCache (if turned on).
On a Mac: no AWS settings -> it saves to a local file (history.db) and uses no cache.
    python3 -m venv .venv && .venv/bin/pip install flask
    .venv/bin/python web_app.py        ->  open http://localhost:8000
"""

import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime

from flask import Flask, jsonify, render_template_string, request

# On the Mac, the detector is in the "assignment 1" folder. On AWS it is next to this file.
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assignment 1"))
from email_phishing_detector import analyze  # noqa: E402  (the Part 1 code, unchanged)

# Settings. On AWS, the start-up script (user_data.sh) fills these in.
DB_HOST = os.environ.get("DB_HOST")                 # empty = use a local file
DB_SECRET_ARN = os.environ.get("DB_SECRET_ARN")     # where AWS keeps the DB password
CACHE_HOST = os.environ.get("CACHE_HOST")           # empty = no cache
SERVER_NAME = os.environ.get("INSTANCE_ID", "my computer")

app = Flask(__name__)


# ---------------- Database (RDS) ----------------

def connect():
    """Open a connection to the database."""
    if not DB_HOST:
        return sqlite3.connect("history.db")

    import boto3
    import psycopg2
    # Ask AWS Secrets Manager for the username and password - they are never written in the code.
    secrets = boto3.client("secretsmanager", region_name=os.environ.get("AWS_REGION"))
    secret = secrets.get_secret_value(SecretId=DB_SECRET_ARN)
    login = json.loads(secret["SecretString"])
    return psycopg2.connect(host=DB_HOST, dbname="phishing", user=login["username"],
                            password=login["password"], connect_timeout=3)


def run_sql(sql, values=()):
    """Run one SQL command and return the rows."""
    if DB_HOST:
        sql = sql.replace("?", "%s")  # PostgreSQL writes placeholders as %s
    conn = connect()
    try:
        cursor = conn.cursor()
        cursor.execute(sql, values)
        rows = cursor.fetchall() if cursor.description else []
        conn.commit()
        return rows
    finally:
        conn.close()


def save_scan(name, result):
    """Store one scan in the database (the table is created the first time)."""
    run_sql("CREATE TABLE IF NOT EXISTS scans "
            "(time TEXT, email TEXT, score INTEGER, verdict TEXT, server TEXT)")
    run_sql("INSERT INTO scans VALUES (?, ?, ?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), name,
             result["score"], result["verdict"], SERVER_NAME))


def load_scans():
    """Read the last 10 scans from the database."""
    try:
        return run_sql("SELECT * FROM scans ORDER BY time DESC LIMIT 10")
    except Exception as error:
        print("ERROR could not read history:", error, flush=True)
        return []


# ---------------- Cache (ElastiCache) - the bonus ----------------
# The same email always gets the same result, so we remember results for 1 hour.

cache = None
if CACHE_HOST:
    import redis
    cache = redis.Redis(host=CACHE_HOST, port=6379, socket_timeout=1)


def analyze_with_cache(text):
    """Return (result, came_from_cache)."""
    if cache is None:
        return analyze(text), False

    key = "scan:" + hashlib.sha256(text.encode()).hexdigest()  # a short fingerprint of the email
    try:
        saved = cache.get(key)
        if saved:
            return json.loads(saved), True
    except Exception as error:  # cache down -> just scan normally
        print("ERROR cache:", error, flush=True)

    result = analyze(text)
    try:
        cache.set(key, json.dumps(result), ex=3600)
    except Exception as error:
        print("ERROR cache:", error, flush=True)
    return result, False


# ---------------- Scan = analyze + save + log ----------------

def scan(text, name):
    result, cached = analyze_with_cache(text)
    try:
        save_scan(name, result)
    except Exception as error:
        # If the database is down, the user still gets the result. We only log the error.
        print("ERROR could not save to database:", error, flush=True)
    print(f"SCAN email={name!r} score={result['score']} verdict={result['verdict']} "
          f"cached={cached}", flush=True)
    return result, cached


# ---------------- Web pages ----------------

PAGE = """
<!DOCTYPE html>
<html><head><title>Phishing Detector</title>
<style> body { font-family: Arial; max-width: 750px; margin: 30px auto; }
        textarea { width: 100%; height: 140px; }
        td, th { border-bottom: 1px solid #ccc; padding: 4px; text-align: left; } </style>
</head><body>
  <h1>Email Phishing Detector</h1>

  <form method="post" enctype="multipart/form-data">
    <p>Upload an email file: <input type="file" name="file"></p>
    <p>...or paste the email:</p>
    <textarea name="text"></textarea>
    <p><button>Scan email</button></p>
  </form>

  {% if result %}
    <h2>{{ result.verdict }} - risk score {{ result.score }}/100</h2>
    <p>From: {{ result['from'] }}<br>Subject: {{ result.subject }}
       {% if cached %}<br><i>(answer came from the cache)</i>{% endif %}</p>
    <ul>{% for i in result.indicators %}<li>{{ i }}</li>{% endfor %}</ul>
  {% endif %}

  <h2>Last 10 scans (from the database)</h2>
  <table>
    <tr><th>Time</th><th>Email</th><th>Score</th><th>Verdict</th><th>Server</th></tr>
    {% for row in history %}<tr>{% for cell in row %}<td>{{ cell }}</td>{% endfor %}</tr>{% endfor %}
  </table>

  <p><small>This page came from server: {{ server }}</small></p>
</body></html>
"""


@app.route("/", methods=["GET", "POST"])
def home():
    result, cached = None, False
    if request.method == "POST":
        file = request.files.get("file")
        if file and file.filename:
            result, cached = scan(file.read().decode("utf-8", errors="replace"), file.filename)
        elif request.form.get("text", "").strip():
            result, cached = scan(request.form["text"], "(pasted text)")
    return render_template_string(PAGE, result=result, cached=cached,
                                  history=load_scans(), server=SERVER_NAME)


@app.route("/health")
def health():
    return "ok"


@app.route("/api/scan", methods=["POST"])
def api_scan():
    result, _ = scan(request.get_data(as_text=True), "(gmail)")
    return jsonify(result)


if __name__ == "__main__":
    app.run(port=8000)
