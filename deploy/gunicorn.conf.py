"""gunicorn settings for Linux/cloud hosting:  gunicorn -c deploy/gunicorn.conf.py wsgi:app"""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"   # behind the platform's HTTPS load balancer
workers = int(os.environ.get("WEB_CONCURRENCY", 2))
threads = int(os.environ.get("THREADS", 4))
timeout = 60
graceful_timeout = 30
limit_request_line = 8190
accesslog = "-"
errorlog = "-"
forwarded_allow_ips = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1")
