# Part 2 – Phishing Detector on AWS

In this part I took the phishing detector I built in Part 1 and deployed it as a web application
on AWS. It runs on two EC2 servers behind an Application Load Balancer, stores every scan in
Amazon RDS, and is fully monitored with CloudWatch. All of the infrastructure is created with
Terraform.

My main goal was to keep the design simple and to use AWS's built-in (mostly free) features
wherever possible, instead of writing my own code for things like health checks, restarts,
monitoring or secrets.

---

## Architecture

```
                  Internet
                     │  port 80
                     ▼
        Application Load Balancer ──────► access logs (S3)
          health check /health every 15s
            │                   │  port 8000
            ▼                   ▼
      EC2 server (zone a)   EC2 server (zone b)      ← Auto Scaling Group, always 2
            │                   │
            ├───────┬───────────┘
            ▼       ▼
   RDS PostgreSQL   ElastiCache Redis (bonus, optional)
   (scan history)   (cached results)

   CloudWatch: metrics · logs · dashboard · 3 alarms ──► SNS ──► my email
```

- **Region:** Stockholm (`eu-north-1`) – the region of my AWS project, close to Israel, and it supports
  every service I needed.
- **Frontend + backend:** one small Flask app (`web_app.py`). The page lets you upload or paste an
  email and shows the verdict, the indicators and the last 10 scans.
- **The detection logic is my Part 1 code, unchanged** – the website just imports `analyze()`.

---

## Files

| File | What it does |
|---|---|
| `../assignment 1/email_phishing_detector.py` | my detector from Part 1 (reused as-is) |
| `web_app.py` | the website: upload/paste page, `/health` for the load balancer, `/api/scan` for the Gmail add-on. Saves scans to RDS, uses the cache if it exists |
| `requirements.txt` | Python libraries the servers install (Flask, gunicorn, PostgreSQL driver, boto3, redis) |
| `terraform/main.tf` | all the infrastructure, in 10 sections |
| `terraform/user_data.sh` | the start-up script every new server runs: download the code, install, start the app, start the CloudWatch agent |

---

## My design decisions

### Using AWS features instead of writing code

| What I needed | What I used | Why |
|---|---|---|
| Always have 2 servers, replace broken ones | **Auto Scaling Group** (min = max = 2, two zones) | AWS replaces a failed server automatically – no scripts |
| Split traffic and avoid broken servers | **Application Load Balancer** + health checks on `/health` | a server that fails 2 checks in a row stops getting traffic |
| Store the scan history | **RDS PostgreSQL** (`db.t3.micro`) | managed database: encrypted, daily automatic backups |
| Database password | **RDS-managed password in Secrets Manager** | AWS creates it; it is never in my code, on the servers' disk or in Git |
| Server permissions | **IAM role** | no access keys on the servers at all |
| Firewalls | **Security groups** | each layer only accepts traffic from the layer in front of it |
| Logging into a server | **Session Manager** | no SSH port open, no SSH keys to manage |
| CPU, requests, errors, health | **CloudWatch metrics** | collected automatically from EC2, ALB and RDS |
| Memory use and app logs | **CloudWatch agent** | installed by the start-up script |
| One place to look | **CloudWatch dashboard** | one screen answers all the monitoring questions |
| Being told when something breaks | **CloudWatch alarms → SNS email** | I don't have to watch the dashboard |
| Record of every request | **ALB access logs → S3** | useful for troubleshooting |
| Deploying new code | **ASG instance refresh** (rolling) | servers are replaced one at a time – no downtime |
| Speed (bonus) | **ElastiCache Redis** | repeated emails are answered from the cache |

### Availability
- Two servers in **two different Availability Zones** – if one data center has a problem, the other keeps working.
- The load balancer checks `/health` every 15 seconds and only sends traffic to healthy servers.
- The Auto Scaling Group notices an unhealthy server, terminates it and starts a new one.
- New code is rolled out one server at a time, so the site stays up during updates.

### Permissions (least privilege)
- The servers' IAM role can only: read files from **my** code bucket, read **one** secret (the DB
  password), send logs/metrics to CloudWatch, and use Session Manager.
- I use a separate IAM user for Terraform on my Mac, not the root account.

### Security
- Only the load balancer is reachable from the internet.
- Servers accept traffic only from the load balancer; the database and cache accept traffic only from the servers.
- The database is **not public** and its storage is **encrypted**.
- No SSH port is open.
- No secrets in Git: `*.tfstate`, `*.tfvars`, `.terraform/` and local history files are in `.gitignore`.
  My AWS keys live only in `~/.aws` on my Mac.

### Reliability
- `systemd` runs the app with `Restart=always` – if it crashes, it restarts by itself.
- If the database or the cache is unavailable, the user **still gets the scan result**; the error is logged.
- RDS takes an automatic daily backup.
- Alarms email me when a server is unhealthy, CPU is high or requests fail.

### Cost
- Small instance types only (`t3.micro`, `db.t3.micro`, `cache.t3.micro`).
- No NAT gateway, no Multi-AZ database, no WAF – they are expensive and not needed for a demo.
- ElastiCache is off by default (`enable_cache = false`).
- I run `terraform destroy` after every session. A demo costs a few dollars of the $100 credit.

---

## How to run it

### 1. On my Mac (no AWS)
```bash
cd "assignment 2"
python3 -m venv .venv
.venv/bin/pip install flask
.venv/bin/python web_app.py
```
Open http://localhost:8000. Locally the app saves to a file (`history.db`) instead of RDS and uses no cache.

### 2. AWS setup (once)
1. AWS account on the Free plan, project region **eu-north-1**.
2. Recommended: a small monthly budget alert (Billing → Budgets), so AWS emails me if costs go up.
3. IAM user `terraform-admin` with an access key for the CLI.
4. On the Mac:
   ```bash
   brew install terraform awscli
   aws configure                  # keys, region eu-north-1, output json
   aws sts get-caller-identity    # must show user/terraform-admin
   ```
5. Create `terraform/terraform.tfvars` (not uploaded to Git):
   ```
   alert_email  = "my email"
   enable_cache = false
   ```

### 3. The day before the demo – create the database
RDS takes about 10 minutes, so I create it in advance:
```bash
cd "assignment 2/terraform"
terraform init
terraform apply -target=aws_db_instance.history
```

### 4. Demo – deploy everything
```bash
terraform plan     # what will be created
terraform apply    # about 3–5 minutes
```
Terraform prints:
- `website_url` – the load balancer address
- `dashboard` – link to the CloudWatch dashboard
- `logs` – where the application logs are

I confirm the SNS email subscription, wait about 3 minutes for the servers to install the app, then
open the website and scan the two sample emails. Refreshing the page shows the line
*"This page came from server: i-…"* switching between the two servers – that is the load balancer at work.
The history table is read from RDS, so scans from both servers appear together.

---

## Monitoring

Everything is on the **`phishing-detector` CloudWatch dashboard**:

| Question | Where I look |
|---|---|
| Are the EC2 instances healthy? | Dashboard widget 1 (healthy / unhealthy hosts). Also EC2 → Target groups → `phishing-servers` → Targets, and EC2 → Instances → Status checks |
| How much CPU / resources are they using? | Widget 2 (CPU and memory). Also EC2 → instance → Monitoring tab |
| How many requests reach the load balancer? | Widget 3 (`RequestCount`). Also EC2 → Load balancers → Monitoring |
| Are requests succeeding or failing? | Widget 4 (2XX vs 4XX / 5XX) and the `phishing-5xx-errors` alarm |
| Where are the application logs? | Widget 5, or CloudWatch → Log groups → `/phishing-detector/app` (one stream per server). Every request is also in the ALB access-log bucket in S3 |
| Performance | Widget 6: response time and database CPU |

Alarms (CloudWatch → Alarms), all sent to my email:
- `phishing-unhealthy-server` – a server failed its health checks
- `phishing-high-cpu` – average CPU above 80% for 10 minutes
- `phishing-5xx-errors` – more than 5 failed requests in a minute

---

## Troubleshooting and testing availability

**Killing a server on purpose – what I did and what happened:**
1. EC2 → Instances → I terminated one server, `i-0c1cb676ad7612cf7` in eu-north-1a (screenshot 14).
2. **The website kept working.** I scanned an email during the failure; it was answered and saved to RDS
   by the other server, `i-0f17d7e78f1f3c896` (screenshot 15).
3. **In the same second**, the Auto Scaling Group recorded *"an instance was taken out of service… terminated"*
   and *"launched in response to an unhealthy instance needing to be replaced"* – the new server
   `i-0b31d5df575a23a01` was started in the **same zone** that lost one (screenshot 16).
4. The load balancer **drained** the old server (it lets open requests finish before removing it).
5. **About 90 seconds later** both targets were healthy again, with the new instance ID (screenshot 17).
   No data was lost – the history lives in RDS, so the servers themselves hold nothing important.

The `phishing-unhealthy-server` alarm did **not** fire during this test, and that is the expected result:
the surviving server was healthy the whole time, and the terminated one was removed cleanly before it
could fail health checks for 2 minutes in a row. The alarm is for a server that is still running but broken
(for example, the app crashed and keeps failing `/health`).

**Looking inside a server** (EC2 → instance → Connect → Session Manager):
```bash
sudo systemctl status phishing            # is the app running?
sudo tail -f /app/app.log                 # live app logs
sudo cat /var/log/cloud-init-output.log   # did the start-up script succeed?
```

**Where to look when something is wrong:**

| Symptom | Where I check |
|---|---|
| Website doesn't load | Target group → are any targets healthy? |
| Targets unhealthy | Session Manager → `cloud-init-output.log`, then `systemctl status phishing` |
| Scans work but history is empty | CloudWatch logs → search for `ERROR` (database problem) |
| Slow responses | Dashboard → response time, CPU, database CPU |

---

## Bonus: performance and ElastiCache

To turn on the cache I set `enable_cache = true` in `terraform.tfvars` and run `terraform apply`.
The servers are replaced one at a time with the cache address. When the same email is scanned twice,
the second answer comes from Redis – the page says *"answer came from the cache"* and the log line
shows `cached=True`. Results are cached for one hour, keyed by a SHA-256 fingerprint of the email.

**My test (screenshot 19):** I scanned `sample_phishing.txt`; it was analyzed by server `i-0841e367cbde18706`.
16 seconds later I scanned it again, and it reached the **other** server, `i-053b9b6055746c0e0` – which
answered from the cache. That shows the cache is **shared** by both servers, which is the reason to use
ElastiCache instead of keeping results in each server's memory. The cached scan was still saved to RDS,
so the history stays complete.

Other performance points:
- The load balancer spreads the load over two servers.
- gunicorn runs 2 worker processes on each server.
- The dashboard shows response time and database CPU, so I can see which part is slow.
- To handle more traffic I would raise `max_size` and add a target-tracking scaling policy on CPU.

---

## Cleaning up

```bash
terraform destroy
```
Then I check in the console (region eu-north-1) that nothing is left: EC2 instances, Auto Scaling
Groups, load balancers, RDS, ElastiCache and the `phishing-…` S3 buckets. I check Billing the next day.

**Result:** `Destroy complete! Resources: 29 destroyed.` (screenshot 20). Afterwards I checked with the
AWS CLI that nothing was left: no instances, disks, Elastic IPs, Auto Scaling Group, load balancer,
database, cache, buckets, secret, alarms, dashboard, log group, SNS topic or IAM role.

---

## What I would add for production

- HTTPS on the load balancer with a free ACM certificate (and a domain name)
- RDS Multi-AZ, so the database also survives a zone failure
- Servers in private subnets with a NAT gateway
- AWS WAF in front of the load balancer
- Automatic scaling on CPU instead of a fixed 2 servers
- A CI/CD pipeline that runs tests and `terraform apply` on every change

---

## Screenshots

All taken on December 17, 2026, in `eu-north-1`. Times in the AWS console and in the website's history
are in UTC.

| # | Screenshot | What it shows |
|---|---|---|
| 01 | [instance refresh](screenshots/01-instance-refresh.png) | a rolling code update (instance refresh) that finished **Successful** |
| 02 | [website – phishing](screenshots/02-website-phishing.png) | `sample_phishing.txt` scanned on AWS: 100/100, LIKELY PHISHING, 8 indicators |
| 02b | [website – two servers](screenshots/02b-website-two-servers.png) | the history table has scans from **both** servers, read from RDS |
| 03 | [website – safe](screenshots/03-website-safe.png) | `sample_safe.txt`: 0/100, LIKELY SAFE |
| 04 | [EC2 instances](screenshots/04-ec2-instances.png) | 2 servers running in 2 zones (1a and 1b), 3/3 status checks passed |
| 05 | [target group](screenshots/05-target-group.png) | both servers **healthy** behind the load balancer |
| 06 | [load balancer](screenshots/06-load-balancer.png) | the ALB: internet-facing, 2 zones, listener on port 80 → target group |
| 07 | [RDS](screenshots/07-rds.png) | the PostgreSQL database, password kept in Secrets Manager |
| 08 | [CloudWatch dashboard](screenshots/08-cloudwatch-dashboard.png) | the dashboard: health, CPU/memory, requests, 2XX/4XX/5XX, response time, logs |
| 09 | [EC2 monitoring](screenshots/09-ec2-monitoring.png) | one server's CPU, network and CPU credits |
| 10 | [load balancer monitoring](screenshots/10-lb-monitoring.png) | requests, response time and **zero 5XX errors** |
| 11 | [log group](screenshots/11-log-group.png) | `/phishing-detector/app`, one log stream per server, kept 1 week |
| 12 | [log stream](screenshots/12-log-stream.png) | the `SCAN …` log lines of one server, filtered by the word `SCAN` |
| 13 | [SNS subscription](screenshots/13-sns-confirmed.png) | alarm emails confirmed (address hidden) |
| 14 | [before the failure](screenshots/14-ec2-before-failure.png) | choosing one server to terminate |
| 15 | [site up during the failure](screenshots/15-site-up-during-failure.png) | a scan saved while one server was down |
| 16 | [ASG replaced the server](screenshots/16-asg-replaced.png) | the Auto Scaling Group's activity: terminate + launch, with the reason |
| 17 | [back to healthy](screenshots/17-back-to-healthy.png) | 2 healthy targets again, with the new instance ID |
| 18 | [ElastiCache](screenshots/18-elasticache.png) | the Redis cache `phishing-cache`, Available |
| 19 | [cache hit](screenshots/19-cache-hit.png) | the second scan of the same email answered from the cache, by the other server |
| 20 | [terraform destroy](screenshots/20-terraform-destroy.png) | everything removed: 29 resources destroyed |
