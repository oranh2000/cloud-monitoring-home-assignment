#!/bin/bash
# Start-up script: runs once when each new server starts. Terraform fills in the $${...} values.
# If something goes wrong, its output is in /var/log/cloud-init-output.log on the server.
set -ex
# App code version: ${code_version} (when the code changes, this line changes, so AWS replaces the servers)

# 1. Install pip and the CloudWatch agent (sends logs and memory use to CloudWatch)
dnf install -y python3-pip amazon-cloudwatch-agent

# 2. Download the app from S3 and install its Python libraries
mkdir -p /app
aws s3 cp s3://${bucket}/ /app/ --recursive
python3 -m venv /app/venv
/app/venv/bin/pip install -r /app/requirements.txt

# 3. Settings for the app: where the database and cache are, and this server's name
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
INSTANCE_ID=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id)
cat > /app/settings.env <<SETTINGS
DB_HOST=${db_host}
DB_SECRET_ARN=${db_secret_arn}
CACHE_HOST=${cache_host}
AWS_REGION=${region}
INSTANCE_ID=$INSTANCE_ID
SETTINGS

# 4. Run the app as a service: starts on boot, restarts by itself if it crashes
cat > /etc/systemd/system/phishing.service <<'SERVICE'
[Service]
WorkingDirectory=/app
EnvironmentFile=/app/settings.env
ExecStart=/app/venv/bin/gunicorn --workers 2 --bind 0.0.0.0:8000 --access-logfile - web_app:app
Restart=always
StandardOutput=append:/app/app.log
StandardError=append:/app/app.log

[Install]
WantedBy=multi-user.target
SERVICE
systemctl enable --now phishing

# 5. CloudWatch agent: send /app/app.log to CloudWatch Logs, and memory use to CloudWatch Metrics
cat > /app/cloudwatch.json <<'AGENT'
{
  "logs": { "logs_collected": { "files": { "collect_list": [
    { "file_path": "/app/app.log", "log_group_name": "${log_group}", "log_stream_name": "{instance_id}" }
  ] } } },
  "metrics": {
    "append_dimensions": { "AutoScalingGroupName": "$${aws:AutoScalingGroupName}" },
    "aggregation_dimensions": [["AutoScalingGroupName"]],
    "metrics_collected": { "mem": { "measurement": ["mem_used_percent"] } }
  }
}
AGENT
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c file:/app/cloudwatch.json
