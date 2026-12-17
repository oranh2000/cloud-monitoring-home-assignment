# Phishing detector on AWS - built from AWS's own (mostly free) features.
#
#   Internet -> Load Balancer -> Auto Scaling Group (2 servers, 2 zones) -> RDS database
#                                                    \-> ElastiCache (bonus, optional)
#   CloudWatch: metrics, logs, a dashboard and alarms that send an email.
#
# Sections:  1. Setup   2. Firewalls   3. Permissions   4. Database   5. Cache (bonus)
#            6. App code   7. Servers   8. Load balancer   9. Monitoring   10. Outputs

# ===================== 1. Setup =====================

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "region" {
  default = "eu-north-1" # Stockholm - the region of this AWS project
}

variable "alert_email" {
  description = "Email that gets the alarms (put it in terraform.tfvars, which is not uploaded to Git)"
  default     = ""
}

variable "enable_cache" {
  description = "Bonus: create ElastiCache (costs ~$0.02/hour)"
  default     = false
}

provider "aws" {
  region = var.region
}

# Use the network (VPC) that every AWS account already has.
data "aws_vpc" "default" {
  default = true
}

# Two subnets in two different zones (data centers): if one zone fails, the other still works.
data "aws_subnets" "two_zones" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "availability-zone"
    values = ["${var.region}a", "${var.region}b"]
  }
}

# The latest Amazon Linux operating system.
data "aws_ssm_parameter" "amazon_linux" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# ===================== 2. Firewalls (security groups) =====================
# Each part only accepts traffic from the part in front of it.

resource "aws_security_group" "load_balancer" {
  name = "phishing-load-balancer"
  ingress { # anyone on the internet can open the website (port 80)
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "servers" {
  name = "phishing-servers"
  ingress { # only the load balancer can reach the app (port 8000)
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [aws_security_group.load_balancer.id]
  }
  egress { # servers can go out: install packages, talk to AWS, the database and the cache
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "database" {
  name = "phishing-database"
  ingress { # only the servers can reach the database (port 5432)
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.servers.id]
  }
}

resource "aws_security_group" "cache" {
  name = "phishing-cache"
  ingress { # only the servers can reach the cache (port 6379)
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.servers.id]
  }
}

# ===================== 3. Permissions (IAM role for the servers) =====================
# The servers get only what they need. No passwords or access keys are stored on them.

resource "aws_iam_role" "servers" {
  name = "phishing-servers"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "servers" {
  name = "phishing-app"
  role = aws_iam_role.servers.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { # download the app code from our bucket
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.code.arn}/*"
      },
      { # list the bucket (needed by "aws s3 cp --recursive")
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.code.arn
      },
      { # read the database password - only this one secret
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_db_instance.history.master_user_secret[0].secret_arn
      }
    ]
  })
}

# Two ready-made AWS policies:
# - Session Manager: open a terminal on a server from the AWS console - no SSH keys needed.
# - CloudWatch agent: send logs and memory metrics to CloudWatch.
resource "aws_iam_role_policy_attachment" "session_manager" {
  role       = aws_iam_role.servers.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "cloudwatch" {
  role       = aws_iam_role.servers.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
}

resource "aws_iam_instance_profile" "servers" {
  name = "phishing-servers"
  role = aws_iam_role.servers.name
}

# ===================== 4. Database (RDS) =====================
# Takes ~10 minutes to create, so create it the day before the demo:
#   terraform apply -target=aws_db_instance.history

resource "aws_db_instance" "history" {
  identifier             = "phishing-db"
  engine                 = "postgres"
  instance_class         = "db.t3.micro" # free tier size
  allocated_storage      = 20
  db_name                = "phishing"
  username               = "phishing_admin"
  vpc_security_group_ids = [aws_security_group.database.id]

  manage_master_user_password = true  # AWS creates the password and keeps it in Secrets Manager
  publicly_accessible         = false # not reachable from the internet
  storage_encrypted           = true
  backup_retention_period     = 1    # AWS takes an automatic backup every day
  skip_final_snapshot         = true # so "terraform destroy" is quick (demo only)
}

# ===================== 5. Cache (ElastiCache) - bonus, only if enable_cache = true =====================

resource "aws_elasticache_cluster" "cache" {
  count              = var.enable_cache ? 1 : 0
  cluster_id         = "phishing-cache"
  engine             = "redis"
  node_type          = "cache.t3.micro"
  num_cache_nodes    = 1
  security_group_ids = [aws_security_group.cache.id]
}

# ===================== 6. App code (a private S3 bucket) =====================
# The servers download the code from here when they start.

locals {
  app_files = {
    "email_phishing_detector.py" = "${path.module}/../../assignment 1/email_phishing_detector.py"
    "web_app.py"                 = "${path.module}/../web_app.py"
    "requirements.txt"           = "${path.module}/../requirements.txt"
  }
}

resource "aws_s3_bucket" "code" {
  bucket_prefix = "phishing-code-"
  force_destroy = true
}

resource "aws_s3_object" "code" {
  for_each = local.app_files
  bucket   = aws_s3_bucket.code.id
  key      = each.key
  source   = each.value
  etag     = filemd5(each.value)
}

# ===================== 7. Servers (Launch Template + Auto Scaling Group) =====================

# The "recipe" for one server.
resource "aws_launch_template" "server" {
  name_prefix            = "phishing-server-"
  image_id               = data.aws_ssm_parameter.amazon_linux.value
  instance_type          = "t3.micro" # free tier size
  vpc_security_group_ids = [aws_security_group.servers.id]
  iam_instance_profile {
    name = aws_iam_instance_profile.servers.name
  }

  # The start-up script: installs and starts the app.
  user_data = base64encode(templatefile("${path.module}/user_data.sh", {
    bucket        = aws_s3_bucket.code.id
    region        = var.region
    db_host       = aws_db_instance.history.address
    db_secret_arn = aws_db_instance.history.master_user_secret[0].secret_arn
    cache_host    = var.enable_cache ? aws_elasticache_cluster.cache[0].cache_nodes[0].address : ""
    log_group     = aws_cloudwatch_log_group.app.name
    code_version  = join(",", [for f in aws_s3_object.code : f.etag]) # new code -> new recipe
  }))

  tag_specifications {
    resource_type = "instance"
    tags          = { Name = "phishing-server" }
  }
}

# AWS keeps exactly 2 servers running, one per zone. If one breaks, AWS replaces it by itself.
resource "aws_autoscaling_group" "servers" {
  name                      = "phishing-servers"
  min_size                  = 2
  max_size                  = 2
  desired_capacity          = 2
  vpc_zone_identifier       = data.aws_subnets.two_zones.ids
  target_group_arns         = [aws_lb_target_group.servers.arn] # register with the load balancer
  health_check_type         = "ELB"                             # "unhealthy" = the load balancer says so
  health_check_grace_period = 300                               # give a new server 5 min to start

  launch_template {
    id      = aws_launch_template.server.id
    version = aws_launch_template.server.latest_version
  }

  # When the recipe changes (new code), replace the servers one at a time - no downtime.
  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 50
    }
  }
}

# ===================== 8. Load balancer (ALB) =====================

resource "aws_lb" "web" {
  name               = "phishing-load-balancer"
  load_balancer_type = "application"
  subnets            = data.aws_subnets.two_zones.ids
  security_groups    = [aws_security_group.load_balancer.id]

  access_logs { # AWS writes a line for every request into S3
    bucket  = aws_s3_bucket.alb_logs.id
    enabled = true
  }
  depends_on = [aws_s3_bucket_policy.alb_logs]
}

# The group of servers the load balancer sends traffic to.
resource "aws_lb_target_group" "servers" {
  name     = "phishing-servers"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = data.aws_vpc.default.id

  # Every 15 seconds: call /health on each server. 2 failures = unhealthy = no traffic.
  health_check {
    path                = "/health"
    interval            = 15
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

# Requests arriving on port 80 go to the group of servers.
resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.servers.arn
  }
}

# A bucket for the load balancer's access logs, and permission for AWS to write into it.
resource "aws_s3_bucket" "alb_logs" {
  bucket_prefix = "phishing-alb-logs-"
  force_destroy = true
}

data "aws_elb_service_account" "main" {}

resource "aws_s3_bucket_policy" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = data.aws_elb_service_account.main.arn }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.alb_logs.arn}/*"
    }]
  })
}

# ===================== 9. Monitoring (CloudWatch) =====================

# App logs from both servers (one "stream" per server).
resource "aws_cloudwatch_log_group" "app" {
  name              = "/phishing-detector/app"
  retention_in_days = 7
}

# Alarms send an email through SNS. AWS first emails you a link to confirm.
resource "aws_sns_topic" "alerts" {
  name = "phishing-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  lb = aws_lb.web.arn_suffix
  tg = aws_lb_target_group.servers.arn_suffix
}

# Alarm 1: a server is unhealthy.
resource "aws_cloudwatch_metric_alarm" "unhealthy" {
  alarm_name          = "phishing-unhealthy-server"
  namespace           = "AWS/ApplicationELB"
  metric_name         = "UnHealthyHostCount"
  dimensions          = { LoadBalancer = local.lb, TargetGroup = local.tg }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 2
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}

# Alarm 2: the servers are working too hard.
resource "aws_cloudwatch_metric_alarm" "cpu" {
  alarm_name          = "phishing-high-cpu"
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  dimensions          = { AutoScalingGroupName = aws_autoscaling_group.servers.name }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  threshold           = 80
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# Alarm 3: requests are failing (the app answers with 5XX errors).
resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "phishing-5xx-errors"
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_Target_5XX_Count"
  dimensions          = { LoadBalancer = local.lb }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching" # no requests = no errors = fine
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# One screen that answers all the monitoring questions.
resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "phishing-detector"
  dashboard_body = jsonencode({
    widgets = [
      { type = "metric", x = 0, y = 0, width = 12, height = 6, properties = {
        title = "1. Are the servers healthy?", region = var.region, stat = "Maximum", period = 60
        metrics = [["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", local.tg, "LoadBalancer", local.lb],
        [".", "UnHealthyHostCount", ".", ".", ".", "."]]
      } },
      { type = "metric", x = 12, y = 0, width = 12, height = 6, properties = {
        title = "2. CPU and memory of the servers (%)", region = var.region, stat = "Average", period = 60
        metrics = [["AWS/EC2", "CPUUtilization", "AutoScalingGroupName", aws_autoscaling_group.servers.name],
        ["CWAgent", "mem_used_percent", "AutoScalingGroupName", aws_autoscaling_group.servers.name]]
      } },
      { type = "metric", x = 0, y = 6, width = 12, height = 6, properties = {
        title   = "3. Requests reaching the load balancer", region = var.region, stat = "Sum", period = 60
        metrics = [["AWS/ApplicationELB", "RequestCount", "LoadBalancer", local.lb]]
      } },
      { type = "metric", x = 12, y = 6, width = 12, height = 6, properties = {
        title = "4. Succeeding (2XX) or failing (4XX/5XX)?", region = var.region, stat = "Sum", period = 60
        metrics = [["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count", "LoadBalancer", local.lb],
          [".", "HTTPCode_Target_4XX_Count", ".", "."],
          [".", "HTTPCode_Target_5XX_Count", ".", "."],
        [".", "HTTPCode_ELB_5XX_Count", ".", "."]]
      } },
      { type = "metric", x = 0, y = 12, width = 12, height = 6, properties = {
        title = "Response time (seconds) and database CPU", region = var.region, stat = "Average", period = 60
        metrics = [["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.lb],
        ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", aws_db_instance.history.identifier, { yAxis = "right" }]]
      } },
      { type = "log", x = 12, y = 12, width = 12, height = 6, properties = {
        title = "5. Application logs (last scans and errors)", region = var.region
        query = "SOURCE '${aws_cloudwatch_log_group.app.name}' | fields @timestamp, @logStream, @message | filter @message like /SCAN|ERROR/ | sort @timestamp desc | limit 20"
        view  = "table"
      } },
    ]
  })
}

# ===================== 10. Results printed at the end =====================

output "website_url" {
  value = "http://${aws_lb.web.dns_name}"
}

output "dashboard" {
  value = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/phishing-detector"
}

output "logs" {
  value = "CloudWatch > Log groups > ${aws_cloudwatch_log_group.app.name}"
}
