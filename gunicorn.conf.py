# gunicorn 配置：gunicorn -c gunicorn.conf.py chyweb_site:app
import os
bind = "0.0.0.0:%s" % os.environ.get("PORT", "5001")
workers = 2
threads = 4
timeout = 30
accesslog = "/tmp/chyweb_access.log"
errorlog = "/tmp/chyweb_error.log"
loglevel = "info"
proc_name = "chyweb"
