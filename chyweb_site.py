# -*- coding: utf-8 -*-
"""CHY国际航空集团 · 官网（单文件版）

后端、模板、样式全部内嵌本文件。运行：python3 chyweb_site.py
默认 http://127.0.0.1:5001 ；首次运行自动建库 chy.db，管理员 admin / admin123。
资料文件放同目录 files/。
"""
from __future__ import annotations

import os, random, sqlite3, string, time, hashlib, secrets
from datetime import datetime
from functools import wraps
from flask import (Flask, g, redirect, request, session, url_for, flash,
                   jsonify, Response, send_from_directory, render_template_string)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('CHY_DB', os.path.join(BASE_DIR, 'chy.db'))
FILES_DIR = os.path.join(BASE_DIR, 'files')
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')
app = Flask(__name__)
app.secret_key = os.environ.get('CHY_SECRET', 'chy-group-2026-secret-key')
# 用 gunicorn 部署：gunicorn -w 2 -b 0.0.0.0:5001 chyweb_site:app
# 生产可设置 CHY_SECRET / CHY_DB 环境变量


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
        g.db.execute('PRAGMA journal_mode=WAL')
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,        -- 登录名 = 呼号（CHY 开头）
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT '成员',              -- 董事长 / 副董事长 / 管理员 / 成员
    position TEXT DEFAULT '机长',          -- 机长 / 副驾驶 / 学员 / 管制 / 导航员
    company_id INTEGER,
    callsign TEXT,
    created_at TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS companies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    hub TEXT,
    description TEXT
);
CREATE TABLE IF NOT EXISTS email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL, code TEXT NOT NULL,
    purpose TEXT DEFAULT 'register',
    expires_at INTEGER NOT NULL, used INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS flights (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, company_id INTEGER,
    route TEXT NOT NULL, aircraft TEXT,
    duration_min INTEGER NOT NULL, flight_date TEXT NOT NULL,
    remark TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,                    -- announcement / update
    title TEXT NOT NULL, body TEXT NOT NULL,
    author_id INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS post_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS post_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    UNIQUE(post_id, user_id)
);
CREATE TABLE IF NOT EXISTS liveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, title TEXT,
    image TEXT, description TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS livery_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    livery_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    UNIQUE(livery_id, user_id)
);
CREATE TABLE IF NOT EXISTS livery_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    livery_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL, route TEXT NOT NULL,
    category TEXT DEFAULT '国内航线',      -- 国内航线 / 国际航线
    description TEXT, created_by INTEGER,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(task_id, user_id)
);
CREATE TABLE IF NOT EXISTS helps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, content TEXT NOT NULL,
    status TEXT DEFAULT '待处理', created_at TEXT NOT NULL
);
"""


def now_str():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def hash_password(pw):
    salt = secrets.token_hex(8)
    return salt + '$' + hashlib.sha256((salt + pw).encode()).hexdigest()


def verify_password(pw, stored):
    try:
        salt, h = stored.split('$', 1)
    except ValueError:
        return False
    return hashlib.sha256((salt + pw).encode()).hexdigest() == h


def gen_code():
    return ''.join(random.choices(string.digits, k=6))


def current_user():
    uid = session.get('uid')
    if not uid:
        return None
    return get_db().execute(
        'SELECT u.*, c.name AS company_name FROM users u'
        ' LEFT JOIN companies c ON c.id=u.company_id WHERE u.id=?', (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*a, **k):
        if not current_user():
            flash('请先登录', 'warn')
            return redirect(url_for('login', next=request.path))
        return view(*a, **k)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*a, **k):
        u = current_user()
        if not u or not (u['is_admin'] or u['role'] in ('董事长', '副董事长')):
            flash('需要管理员权限', 'warn')
            return redirect(url_for('home'))
        return view(*a, **k)
    return wrapped


@app.context_processor
def inject_user():
    return {'user': current_user()}


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    if db.execute('SELECT COUNT(*) c FROM companies').fetchone()['c'] == 0:
        db.execute("INSERT INTO companies(code,name,hub,description) VALUES('CHY','CHY国际航空集团','ZHHH','主基地武汉天河 / 副基地成都双流 / 厦门高崎 / 成都天府')")
    if not db.execute("SELECT 1 FROM users WHERE username='CHY9921'").fetchone():
        db.execute(
            "INSERT INTO users(username,email,password_hash,role,position,company_id,callsign,created_at,is_admin)"
            " VALUES('CHY9921','chy9921@chy.example',?,?,?,1,'CHY9921',?,1)",
            (hash_password('CHY9921'), '董事长', '机长', now_str()))
    if db.execute('SELECT COUNT(*) c FROM tasks').fetchone()['c'] == 0:
        seed_tasks = [
            ('大兴-青岛 大兴快线', 'ZBAD-ZSQD', '国内航线', '北京大兴 → 青岛胶东，约 1 小时 20 分'),
            ('大兴-深圳 南北干线', 'ZBAD-ZGSZ', '国内航线', '北京大兴 → 深圳宝安，约 3 小时'),
            ('大兴-洛杉矶 LAX 跨洋', 'ZBAD-KLAX', '国际航线', '北京大兴 → 美国洛杉矶，约 11 小时'),
            ('大兴-东京 成田', 'ZBAD-RJAA', '国际航线', '北京大兴 → 日本东京，约 3.5 小时'),
        ]
        db.executemany('INSERT INTO tasks(title,route,category,description,created_by,created_at) VALUES(?,?,?,?,1,?)',
                       [(t[0], t[1], t[2], t[3], now_str()) for t in seed_tasks])
    db.commit()
    db.close()


# ==========================================================================
# 站点数据（航司信息）
# ==========================================================================
FLEET = {
    '空客系': ['A320 全部飞机', 'A330 全部飞机', 'A350-1000'],
    '波音系': ['B737-800', 'B777', 'B787-10', 'B787-9'],
}
BASES = [('主基地', '武汉天河机场（ZHHH）'),
         ('副基地', '成都双流机场（ZUUU）') ,
         ('基地', '厦门高崎机场（ZSAM）') ,
         ('基地', '成都天府机场（ZUTF）')]
HOT_DOMESTIC = ['北京大兴', '郑州新郑', '青岛胶东', '宁波栎社', '杭州萧山', '深圳宝安', '广州白云']
HOT_INTL = ['美国洛杉矶', '美国纽约', '美国旧金山', '日本东京', '日本羽田', '悉尼']
CHY_CHARTS = ["RJTT", "VHHH-GATE", "VHHH", "ZBAA", "ZBAD", "ZBDS", "ZBDT", "ZBDY", "ZBER", "ZBHH", "ZBLA", "ZBOW", "ZBSJ", "ZBTJ", "ZBYC", "ZBYN", "ZGCC", "ZGGG", "ZGHA", "ZGKL", "ZGNN", "ZGOW", "ZGSZ", "ZGZJ", "ZHEC", "ZHES", "ZHHH", "ZHYC", "ZJHK", "ZJQH", "ZJSY", "ZLDH", "ZLIC", "ZLLL", "ZLXN", "ZLXY", "ZPJH", "ZPLJ", "ZPMS", "ZPPP", "ZSAM", "ZSCG", "ZSCN", "ZSFZ", "ZSHC", "ZSJN", "ZSLG", "ZSLY", "ZSNB", "ZSNJ", "ZSNT", "ZSOF", "ZSPD", "ZSQD", "ZSQZ", "ZSSH", "ZSSS", "ZSTX", "ZSWH", "ZSWX", "ZSWZ", "ZSXZ", "ZSYA", "ZSYN", "ZSYT", "ZSZS", "ZUCK", "ZUGY", "ZUTF", "ZUXC", "ZWSH", "ZWWW", "ZYCC", "ZYDL", "ZYHB", "ZYTX"]


# ==========================================================================
# 页面模板
# ==========================================================================
BASE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} · CHY国际航空集团</title>
<style>{{ css }}</style>
</head>
<body>
<header class="topbar">
  <div class="wrap">
    <a class="brand" href="/">
      <img class="brandlogo" src="/logo.png" alt="CHY 国际航空集团">
      <span class="brandtext">CHY国际航空集团<small>CHY International Airlines Group</small></span>
    </a>
    <a class="ctybadge" href="https://www.ccflysim.cn" target="_blank" rel="noopener" title="垂天云集团（CTY）旗下公司">
      CTY 旗下公司
    </a>
    <a class="hqlink" href="https://www.ccflysim.cn" target="_blank" rel="noopener" title="垂天云总部官网">
      <span class="hqdot"></span>垂天云总部 · www.ccflysim.cn
    </a>
    <button class="ham" onclick="document.getElementById('menu').classList.toggle('open')" aria-label="菜单">
      <span></span><span></span><span></span>
    </button>
    <nav class="menu" id="menu">
      <a href="/">主页</a>
      <a href="/members">成员</a>
      <a href="/fleet">机队规模</a>
      <a href="/bases">航司基地</a>
      <a href="/announcements">公告</a>
      <a href="/updates">游戏更新通知</a>
      <a href="/liveries">涂装展览</a>
      <a href="/routes">热门航线</a>
      <a href="/charts">航图查看</a>
      <a href="/tasks">执飞航线任务</a>
      <a href="/help">帮助中心</a>
      <a href="/about">关于</a>
      <a href="/flights">飞行记录</a>
      <a href="/ranking">时间排名</a>
      <a href="/docs">资料文件</a>
      <a href="https://www.ccflysim.cn" target="_blank" rel="noopener">🌐 垂天云总部官网</a>
      {% if user %}
      <a href="/profile">我的</a>
      <a class="menubtn" href="/logout">退出（{{ user.username }}）</a>
      {% else %}
      <a class="menubtn" href="/login">登录</a>
      <a class="menubtn ghost" href="/register">注册</a>
      {% endif %}
    </nav>
  </div>
</header>
{% with msgs = get_flashed_messages(with_categories=true) %}
{% if msgs %}<div class="flashwrap"><div class="wrap">
{% for cat, m in msgs %}<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}
</div></div>{% endif %}
{% endwith %}
<main class="wrap {{ mainclass }}">
{{ content|safe }}
</main>
<footer class="footer"><div class="wrap">
  <div>CHY国际航空集团 · CHY International Airlines Group</div>
  <div class="ctyfoot">本公司为 <b>CTY 垂天云集团</b> 旗下公司</div>
  <div class="hqfoot">垂天云总部官网：<a href="https://www.ccflysim.cn" target="_blank" rel="noopener">www.ccflysim.cn</a></div>
  <div class="muted">虚拟航司 · 免责声明：本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益。</div>
</div></footer>
</body>
</html>"""

CSS = """
:root{
 --blue:#0071e3;--blue-hover:#0077ed;--green:#30d158;--orange:#ff9f0a;--red:#ff3b30;
 --gray:#86868b;--text:#1d1d1f;--text-2:#6e6e73;--bg:#f5f5f7;
 --glass:#ffffff70;--glass-strong:#fff9;--glass-border:#ffffff8c;
 --shadow:0 8px 32px #00000014;--radius:20px;--radius-sm:12px;
 --topbar-bg:#fbfbfd85;--surface:#0000000b;--border:#00000017;
 --input-border:#0000001a;--topbar-h:56px;
 --lg-rim:#ffffffd9;--lg-rim-2:#ffffff4d;--lg-seam:#0000001a;
 --lg-card-edge:linear-gradient(160deg,#fffc,#ffffff40 38%,#ffffff4d 62%,#ffffffa6);
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased;
 font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Helvetica Neue","Microsoft YaHei",sans-serif;
 font-size:15px;line-height:1.55;display:flex;flex-direction:column;min-height:100vh}
a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:0 20px;width:100%}
.wrap.narrow{max-width:420px}
main{flex:1}

/* 顶栏（玻璃拟态） */
.topbar{position:sticky;top:0;z-index:95;background:var(--topbar-bg);
 -webkit-backdrop-filter:blur(24px) saturate(180%);backdrop-filter:blur(24px) saturate(180%);
 border-bottom:1px solid var(--lg-seam);box-shadow:inset 0 1px 0 var(--lg-rim),0 10px 30px #00000014}
.topbar .wrap{display:flex;align-items:center;justify-content:space-between;min-height:var(--topbar-h);gap:14px}
.brand{display:flex;align-items:center;gap:10px;color:var(--text);text-decoration:none;white-space:nowrap}
.brandtext{font-weight:700;font-size:15px;line-height:1.2;letter-spacing:-.3px}
.brandtext small{display:block;font-weight:400;font-size:10.5px;color:var(--text-2)}
.ctybadge{display:inline-flex;align-items:center;color:#fff;font-size:12px;font-weight:700;
 text-decoration:none;padding:5px 11px;border-radius:980px;white-space:nowrap;
 background:linear-gradient(135deg,#1b4e8c,#2a7ad1);box-shadow:0 4px 14px #1b4e8c55;letter-spacing:.5px}
.ctybadge:hover{text-decoration:none;filter:brightness(1.08)}
.ctyfoot{margin-top:4px;font-size:12.5px;color:var(--text-2)}
.ctyfoot b{color:var(--blue)}
.hqlink{display:inline-flex;align-items:center;gap:6px;color:#fff;font-size:12.5px;font-weight:600;
 text-decoration:none;padding:6px 12px;border-radius:980px;
 background:linear-gradient(135deg,#ff9f0a,#ff6b00);box-shadow:0 4px 14px #ff6b0055;white-space:nowrap}
.hqlink:hover{text-decoration:none;filter:brightness(1.06)}
.hqdot{width:7px;height:7px;border-radius:50%;background:#fff;display:inline-block;animation:pulse 1.6s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
.hqfoot{margin-top:4px;font-size:12.5px;color:var(--text-2)}
.hqfoot a{color:var(--orange);font-weight:600}
.ham{background:var(--glass-strong);border:1px solid var(--border);border-radius:12px;width:42px;height:38px;
 display:flex;flex-direction:column;justify-content:center;gap:5px;padding:0 10px;cursor:pointer;
 -webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);box-shadow:var(--shadow)}
.ham span{display:block;height:2px;background:var(--text);border-radius:2px}
.menu{position:absolute;right:20px;top:calc(var(--topbar-h) + 4px);width:230px;background:var(--nav-panel-bg,#fbfbfd);
 border:1px solid var(--border);border-radius:16px;box-shadow:0 18px 48px #00000026;padding:8px;
 display:none;flex-direction:column;gap:2px}
.menu.open{display:flex}
.menu a{color:var(--text);padding:9px 12px;border-radius:10px;font-size:14px}
.menu a:hover{background:var(--surface);text-decoration:none}
.menu .menubtn{background:var(--blue);color:#fff;text-align:center;margin-top:4px}
.menu .menubtn.ghost{background:var(--surface);color:var(--text)}

/* 按钮 */
.btn{display:inline-block;border:0;background:var(--blue);color:#fff;padding:10px 18px;border-radius:980px;
 font-size:14px;cursor:pointer;font-family:inherit;transition:background .18s,transform .18s}
.btn:hover{background:var(--blue-hover);transform:translateY(-1px);text-decoration:none}
.btn.ghost{background:var(--glass-strong);border:1px solid var(--border);color:var(--text)}
.btn.ghost:hover{background:#fff}
.btn.big{padding:12px 26px;font-size:15px}
.btn.small{padding:6px 12px;font-size:12.5px}
.btn.danger{background:#b3261e}.btn.gold{background:#b8860b}
.btn.full{width:100%;margin-top:8px}

/* 提示 */
.flashwrap{padding:10px 0 0}
.flash{padding:10px 14px;border-radius:12px;margin-bottom:6px;font-size:14px;border:1px solid;
 background:var(--glass-strong);-webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px)}
.flash.ok{color:#0e7a3d;border-color:#b9e2cb}
.flash.warn{color:#a56200;border-color:#f0d3a3}

/* 首页 hero（参考站风格） */
.hero{padding:56px 24px 40px;text-align:center}
.hero-logo{height:110px;width:auto;background:#fff;border-radius:16px;padding:10px 16px;
 box-shadow:var(--shadow);margin-bottom:16px}
.hero h1{font-size:44px;font-weight:700;letter-spacing:-1px;line-height:1.15}
.hero-sub{color:var(--text-2);max-width:560px;margin:12px auto 26px;font-size:16px}
.hero-actions{display:flex;flex-wrap:wrap;justify-content:center;gap:12px}

/* 卡片：玻璃拟态 */
.card{background:linear-gradient(var(--glass),var(--glass)) padding-box,var(--lg-card-edge) border-box;
 -webkit-backdrop-filter:blur(24px) saturate(180%);backdrop-filter:blur(24px) saturate(180%);
 border-radius:var(--radius);box-shadow:var(--shadow),inset 0 1px 0 var(--lg-rim-2);
 border:1px solid #0000;padding:24px;margin-bottom:16px;transition:transform .18s,box-shadow .18s}
.card:hover{transform:translateY(-2px);box-shadow:0 14px 44px #0000001f}
.card h3{margin:0 0 10px;font-size:17px;font-weight:600;letter-spacing:-.2px}
.card p{margin:0 0 8px;font-size:14px;line-height:1.8;color:var(--text-2)}
.card p b{color:var(--text)}
.pagetitle{font-size:28px;font-weight:700;letter-spacing:-.6px;margin:36px 0 6px;text-align:center}
.pagesub{text-align:center;color:var(--text-2);font-size:14px;margin-bottom:24px}

/* 数据 */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:18px}
.stat{text-align:center;margin:0;padding:22px 10px}
.stat .num{font-size:32px;font-weight:700;color:var(--blue);letter-spacing:-.5px}
.stat .lbl{font-size:12.5px;color:var(--text-2);margin-top:2px}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}

/* 表格 */
.tbl{width:100%;border-collapse:collapse;font-size:14px}
.tbl th{text-align:left;color:var(--text-2);font-weight:600;font-size:12.5px;border-bottom:1px solid var(--border);padding:8px 6px}
.tbl td{padding:10px 6px;border-bottom:1px solid var(--border)}
.tbl tr:last-child td{border-bottom:0}

/* 徽章 / 标签 */
.code{background:var(--surface);color:var(--text);padding:2px 8px;border-radius:6px;font-size:12.5px;font-weight:600}
.role{background:#0071e31f;color:var(--blue);border:1px solid #0071e32e;border-radius:980px;padding:2px 9px;font-size:11.5px;font-weight:500}
.tag{display:inline-block;padding:1px 9px;border-radius:980px;font-size:11.5px;margin-left:4px;font-weight:500}
.tag.admin{background:#fff0d9;color:#a56200}
.tag.chair{background:#fde3e7;color:#c8102e}
.tag.vice{background:#e8f0ff;color:#1b5fb0}
.tag.me{background:#e8f6ee;color:#0e7a3d}
.muted{color:var(--gray)}.empty{color:var(--gray)}

/* 表单 */
.form label{display:block;font-size:13px;color:var(--text-2);margin-bottom:14px}
.form input,.form select,.form textarea,.auth input,.auth select{width:100%;margin-top:6px;padding:10px 12px;
 border:1px solid var(--input-border);border-radius:12px;font-size:14px;font-family:inherit;color:var(--text);
 background:#fff;transition:border-color .18s,box-shadow .18s}
.form input:focus,.form select:focus,.form textarea:focus,.auth input:focus{outline:none;
 border-color:var(--blue);box-shadow:0 0 0 3px #0071e326}
.auth-card{background:#fff;border-radius:20px;box-shadow:0 14px 44px #0000001f;padding:34px 30px;margin-top:36px}
.auth h2{margin:0 0 4px;font-size:22px;font-weight:700;letter-spacing:-.4px}
.auth label{display:block;font-size:13px;color:var(--text-2);margin-bottom:14px}
.inline{display:flex;gap:8px;align-items:stretch}.inline input{flex:1}
.inline .btn{white-space:nowrap;margin-top:6px;padding:0 14px}
.codehint{font-size:12.5px;color:var(--orange);margin:-6px 0 10px;min-height:18px}.codehint.ok{color:var(--green)}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.row3{display:grid;grid-template-columns:2fr 1.2fr 1fr;gap:14px}

/* 公告 / 帖子 */
.post{background:#fff;border:1px solid var(--border);border-radius:16px;padding:20px 22px;margin-bottom:14px;
 box-shadow:0 4px 18px #0000000d}
.post h3{margin:0 0 6px;font-size:16px;font-weight:600}
.postmeta{font-size:12.5px;color:var(--text-2);margin-bottom:10px}
.actions{display:flex;gap:10px;align-items:center;margin-top:12px;flex-wrap:wrap}
.actions form{display:inline}
.like{background:#fff;border:1px solid var(--border);border-radius:980px;padding:5px 14px;cursor:pointer;
 font-size:13px;color:var(--text-2);transition:all .18s}
.like:hover{border-color:var(--blue);color:var(--blue)}
.like.on{background:#0071e31f;border-color:#0071e32e;color:var(--blue)}
.comments{margin-top:12px;border-top:1px solid var(--border);padding-top:10px}
.cmt{font-size:13.5px;padding:5px 0;line-height:1.6}.cmt b{color:var(--text)}
.cmt time{color:var(--gray);font-size:11.5px;margin-left:6px}

/* 涂装 */
.livery img{width:100%;height:190px;object-fit:cover;border-radius:14px;border:1px solid var(--border)}
.livery h3{font-size:15px;margin:10px 0 2px}

/* 任务 / 成员行 */
.task{background:#fff;border:1px solid var(--border);border-radius:16px;padding:16px 20px;margin-bottom:12px;
 box-shadow:0 4px 18px #0000000d}
.task h3{margin:0 0 4px;font-size:15.5px;font-weight:600}
.task .claims{font-size:13px;color:var(--text-2);margin-top:8px}
.task .claims span{color:var(--blue);font-weight:600}

/* 航线 chips */
.chips{display:flex;flex-wrap:wrap;gap:10px}
.chip{background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:980px;
 padding:6px 14px;font-size:13px}
.chip:hover{background:var(--blue);color:#fff;border-color:var(--blue)}

/* 个人 */
.profile{display:flex;align-items:center;gap:18px}
.avatar{width:60px;height:60px;border-radius:50%;background:var(--blue);color:#fff;display:flex;
 align-items:center;justify-content:center;font-size:24px;font-weight:700}

/* 首页免责声明 */
.disclaimer{background:#fff8e6;border:1px solid #f0d3a3;color:#7a5200;border-radius:16px;
 padding:14px 18px;margin:0 auto 24px;font-size:14px;max-width:760px}
.disclaimer b{color:#a56200}

/* 帮助/关于 */
.timeline{list-style:none}
.timeline li{padding:6px 0 6px 16px;border-left:2px solid var(--border);position:relative;font-size:13.5px;color:var(--text-2)}
.timeline li::before{content:'';position:absolute;left:-5px;top:12px;width:8px;height:8px;border-radius:50%;background:var(--blue)}
.steps{margin:0;padding-left:20px;font-size:13.5px;color:var(--text-2)}
.steps li{padding:4px 0}

/* 页脚 */
.chart-list{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.chart-chip{background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:980px;
 padding:6px 14px;font-size:13px;cursor:pointer}
.chart-chip:hover{background:var(--blue);color:#fff;border-color:var(--blue)}
.chart-chip.active{background:var(--blue);color:#fff;border-color:var(--blue)}
.chart-viewer{margin-top:16px}
.chart-viewer img{max-width:100%;height:auto;border-radius:12px;border:1px solid var(--border);display:block}
.chart-viewer .row{display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap}
.chart-viewer .spacer{flex:1}
.ctyline{text-align:center;margin:0 0 14px;font-size:13px;color:var(--text-2)}
.ctyline b{color:var(--blue)}
.footer{border-top:1px solid var(--border);margin-top:48px;padding:22px 0;color:var(--text-2);font-size:12.5px}
.footer .wrap{text-align:center}
.footer .muted{font-size:12px;margin-top:4px;color:var(--gray)}

@media (max-width:880px){
 .topbar .wrap{flex-wrap:wrap;padding:6px 14px;gap:8px}
 .ctybadge{order:3;font-size:11px;padding:4px 9px}
 .hqlink{order:3;font-size:11.5px;padding:4px 10px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .two-col,.grid3{grid-template-columns:1fr}
 .row2,.row3{grid-template-columns:1fr}
 .hero h1{font-size:30px}
 .hero{padding:36px 16px 28px}
 .menu{right:10px}
 .pagetitle{font-size:24px}
}
"""


def render(content, title='首页', mainclass=''):
    import re
    db = get_db()
    u = current_user()
    html = BASE.replace('{{ title }}', title).replace('{{ css }}', CSS)
    html = html.replace('{{ mainclass }}', mainclass)
    html = html.replace('{{ content|safe }}', content)
    return render_template_string(html)


def frag(tpl, **ctx):
    """渲染页面片段（把 user 等注入）"""
    from flask import render_template_string as rts
    return rts(tpl, user=current_user(), **ctx)


def is_manager(u):
    return bool(u and (u['is_admin'] or u['role'] in ('董事长', '副董事长')))


def is_admin_user(u):
    """公告发布权限：仅管理员"""
    return bool(u and u['is_admin'])


# ==========================================================================
# 首页（免责声明）
# ==========================================================================
@app.route('/')
def home():
    db = get_db()
    n_user = db.execute('SELECT COUNT(*) c FROM users WHERE username NOT IN ("admin")').fetchone()['c']
    n_task = db.execute('SELECT COUNT(*) c FROM tasks').fetchone()['c']
    n_post = db.execute('SELECT COUNT(*) c FROM posts').fetchone()['c']
    n_liv = db.execute('SELECT COUNT(*) c FROM liveries').fetchone()['c']
    body = frag('''<section class="hero">
<img class="hero-logo" src="/logo.png" alt="CHY国际航空集团">
<h1>CHY国际航空集团</h1>
<p class="ctyline">本公司为 <b>CTY 垂天云集团</b> 旗下公司</p>
<p class="hero-sub">武汉天河主基地 · 成都双流副基地 · 厦门高崎 / 成都天府基地 · 空客/波音全系机队 · RFS 连飞</p>
<div class="hero-actions"><a class="btn big" href="/register">加入我们</a> <a class="btn big ghost" href="/routes">热门航线</a></div>
</section>
<div class="disclaimer"><b>免责声明：</b>本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益，仅用于模拟飞行交流。</div>
<section class="stats">
<div class="card stat"><div class="num">{{ n_user }}</div><div class="lbl">成员</div></div>
<div class="card stat"><div class="num">{{ n_task }}</div><div class="lbl">执飞任务</div></div>
<div class="card stat"><div class="num">{{ n_post }}</div><div class="lbl">公告与更新</div></div>
<div class="card stat"><div class="num">{{ n_liv }}</div><div class="lbl">涂装作品</div></div>
</section>
<div class="two-col">
<div class="card"><h3>机队规模</h3>
<p><b>空客系：</b>A320 全部飞机 · A330 全部飞机 · A350-1000</p>
<p><b>波音系：</b>B737-800 · B777 · B787-10 · B787-9</p></div>
<div class="card"><h3>航司基地</h3>
<p>主基地：武汉天河机场（ZHHH）</p><p>副基地：成都双流机场（ZUUU）</p><p>基地：厦门高崎机场（ZSAM）· 成都天府机场（ZUTF）</p></div>
</div>''', n_user=n_user, n_task=n_task, n_post=n_post, n_liv=n_liv)
    return render(body, '首页')


# ==========================================================================
# 注册 / 登录
# ==========================================================================
@app.route('/register', methods=['GET', 'POST'])
def register():
    db = get_db()
    if request.method == 'POST':
        username = request.form.get('username', '').strip().upper()
        email = request.form.get('email', '').strip().lower()
        pw = request.form.get('password', '')
        position = '成员'  # 职位不可自选，注册后由管理员在成员页指定
        if not username or not pw:
            flash('呼号和密码不能为空', 'warn')
        elif not username.startswith('CHY'):
            flash('呼号必须以 CHY 开头（如 CHY123），否则注册失败', 'warn')
        elif len(username) < 5:
            flash('呼号格式：CHY + 至少 2 位（如 CHY123）', 'warn')
        elif len(pw) < 6:
            flash('密码至少 6 位', 'warn')
        elif db.execute('SELECT 1 FROM users WHERE username=?', (username,)).fetchone():
            flash('该呼号已注册（每个呼号只能注册一次）', 'warn')
        elif email and db.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
            flash('邮箱已被注册', 'warn')
        else:
            db.execute(
                'INSERT INTO users(username,email,password_hash,role,position,company_id,callsign,created_at,is_admin)'
                ' VALUES(?,?,?,?,?,1,?,?,0)',
                (username, email or (username.lower() + '@chy.local'),
                 hash_password(pw), '成员', position, username, now_str()))
            db.commit()
            flash('注册成功，已加入成员名单', 'ok')
            return redirect(url_for('login'))
    body = frag('''<div class="auth-card">
<h2>注册（加入成员）</h2>
<p class="muted">只支持 CHY 开头的呼号，每个呼号仅可注册一次；注册后默认「成员」，职位需考核通过后由管理员授予</p>
<form method="post">
<label>呼号（登录名）<input name="username" required placeholder="CHY123" maxlength="10"></label>
<label>邮箱（可选）<input type="email" name="email" placeholder="name@example.com"></label>
<label>密码<input type="password" name="password" required minlength="6"></label>
<button class="btn full" type="submit">注册</button>
</form>
<p class="muted center">已有账号？<a href="/login">去登录</a></p>
</div>''')
    return render(body, '注册', 'narrow')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        name = request.form.get('username', '').strip()
        pw = request.form.get('password', '')
        db = get_db()
        u = db.execute('SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=?',
                       (name, name.lower())).fetchone()
        if u and verify_password(pw, u['password_hash']):
            session['uid'] = u['id']
            flash('欢迎回来，%s' % u['username'], 'ok')
            return redirect(request.args.get('next') or url_for('home'))
        flash('用户名或密码错误', 'warn')
    body = frag('''<div class="auth-card"><h2>登录</h2>
<p class="muted">欢迎回到 CHY国际航空集团</p>
<form method="post">
<label>呼号 / 邮箱<input name="username" required placeholder="CHY123"></label>
<label>密码<input type="password" name="password" required></label>
<button class="btn full" type="submit">登录</button></form>
<p class="muted center">还没有账号？<a href="/register">立即注册</a> ｜ <a href="/forgot">忘记密码</a></p></div>''')
    return render(body, '登录', 'narrow')


@app.route('/logout')
def logout():
    session.clear()
    flash('已退出登录', 'ok')
    return redirect(url_for('home'))


# ==========================================================================
# 成员
# ==========================================================================
@app.route('/members')
def members_page():
    db = get_db()
    u = current_user()
    rows = db.execute(
        'SELECT u.*, c.name AS company_name FROM users u'
        ' LEFT JOIN companies c ON c.id=u.company_id'
        ' ORDER BY (u.role="董事长") DESC, (u.role="副董事长") DESC, u.id').fetchall()
    mgr = is_manager(u)
    items = []
    for r in rows:
        is_self = u and r['id'] == u['id']
        role = r['role']
        tags = ''
        if role == '董事长':
            tags += '<span class="tag chair">董事长</span>'
        elif role == '副董事长':
            tags += '<span class="tag vice">副董事长</span>'
        elif is_self:
            tags += '<span class="tag me">我</span>'
        if r['is_admin']:
            tags += '<span class="tag admin">管理员</span>'
        actions = ''
        if mgr and not is_self:
            opts = ''
            if r['role'] != '副董事长' and u['role'] == '董事长':
                opts += ('<form method="post" action="/members/%d/role">'
                         '<input type="hidden" name="role" value="副董事长">'
                         '<button class="btn small" type="submit">定副董事长</button></form>' % r['id'])
            if r['role'] in ('副董事长',) and u['role'] == '董事长':
                opts += ('<form method="post" action="/members/%d/role">'
                         '<input type="hidden" name="role" value="成员">'
                         '<button class="btn small ghost" type="submit">撤副董事长</button></form>' % r['id'])
            if r['is_admin']:
                opts += ('<form method="post" action="/members/%d/admin">'
                         '<input type="hidden" name="set" value="0">'
                         '<button class="btn small ghost" type="submit">取消管理员</button></form>' % r['id'])
            else:
                opts += ('<form method="post" action="/members/%d/admin" style="display:inline">'
                         '<input type="hidden" name="set" value="1">'
                         '<button class="btn small gold" type="submit">加管理员</button></form>' % r['id'])
            opts += ('<form method="post" action="/members/%d/kick" style="display:inline" '
                     'onsubmit="return confirm(\'确定踢出 %s 吗？\')">'
                     '<button class="btn small danger" type="submit">踢出成员</button></form>'
                     % (r['id'], r['username']))
            # 管理层可设置职位（考核通过后授予，注册时不可自选）
            pos_opts = ''.join('<option%s>%s</option>' % (
                ' selected' if p == r['position'] else '', p)
                for p in ('成员', '学员', '副驾驶', '机长', '管制', '导航员'))
            opts += ('<form method="post" action="/members/%d/position" style="display:inline">'
                     '<select name="position" style="width:auto;padding:4px 8px;font-size:12.5px;border-radius:8px;border:1px solid var(--border)">%s</select>'
                     '<button class="btn small" type="submit">设职位</button></form>'
                     % (r['id'], pos_opts))
            actions = opts
        items.append('''<div class="task" style="display:flex;justify-content:space-between;gap:10px;align-items:center">
<div><b>%s</b>%s<br><span class="muted">%s ｜ %s</span></div>
<div class="actions">%s</div></div>''' % (r['username'], tags, r['position'], r['company_name'] or '—', actions))
    body = frag('''<h2 class="pagetitle">成员</h2>
<p class="muted">全体成员按职位排列，董事长居首位。共 {{ n }} 人。</p>{{ items|safe }}
{% if not user %}<p class="muted">登录后可查看管理操作</p>{% endif %}''',
                n=len(rows), items=''.join(items))
    return render(body, '成员')


@app.route('/members/<int:uid>/admin', methods=['POST'])
@admin_required
def member_admin(uid):
    setv = request.form.get('set') == '1'
    db = get_db()
    db.execute('UPDATE users SET is_admin=? WHERE id=?', (1 if setv else 0, uid))
    db.commit()
    flash('已更新管理员身份', 'ok')
    return redirect(url_for('members_page'))


@app.route('/members/<int:uid>/role', methods=['POST'])
@login_required
def member_role(uid):
    u = current_user()
    if u['role'] != '董事长':
        flash('只有董事长可以设置副董事长', 'warn')
        return redirect(url_for('members_page'))
    role = request.form.get('role', '成员')
    role = role if role in ('成员', '副董事长') else '成员'
    get_db().execute('UPDATE users SET role=? WHERE id=?', (role, uid))
    get_db().commit()
    flash('已更新职位', 'ok')
    return redirect(url_for('members_page'))


@app.route('/members/<int:uid>/position', methods=['POST'])
@admin_required
def member_position(uid):
    pos = request.form.get('position', '成员')
    allowed = ('成员', '学员', '副驾驶', '机长', '管制', '导航员')
    if pos not in allowed:
        pos = '成员'
    get_db().execute('UPDATE users SET position=? WHERE id=?', (pos, uid))
    get_db().commit()
    flash('已更新成员职位（考核通过后授予）', 'ok')
    return redirect(url_for('members_page'))


@app.route('/members/<int:uid>/kick', methods=['POST'])
@admin_required
def member_kick(uid):
    u = current_user()
    if uid == u['id']:
        flash('不能踢出自己', 'warn')
        return redirect(url_for('members_page'))
    target = get_db().execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if target and target['role'] == '董事长':
        flash('不能踢出董事长', 'warn')
        return redirect(url_for('members_page'))
    get_db().execute('DELETE FROM users WHERE id=?', (uid,))
    get_db().commit()
    flash('已踢出成员', 'ok')
    return redirect(url_for('members_page'))


# ==========================================================================
# 机队规模 / 航司基地 / 热门航线
# ==========================================================================
@app.route('/fleet')
def fleet_page():
    html = ['<h2 class="pagetitle">机队规模</h2>']
    for k, v in FLEET.items():
        html.append('<div class="card"><h3>%s</h3><div class="chips">%s</div></div>' %
                    (k, ''.join('<span class="chip">%s</span>' % x for x in v)))
    return render(''.join(html), '机队规模')


@app.route('/bases')
def bases_page():
    html = ['<h2 class="pagetitle">航司基地</h2><div class="two-col">']
    for k, v in BASES:
        html.append('<div class="card"><h3>%s</h3><p>%s</p></div>' % (k, v))
    html.append('</div>')
    return render(''.join(html), '航司基地')


@app.route('/routes')
def routes_page():
    html = ['<h2 class="pagetitle">热门航线</h2>',
            '<div class="card"><h3>国内航线</h3><div class="chips">%s</div></div>' %
            ''.join('<span class="chip">%s</span>' % x for x in HOT_DOMESTIC),
            '<div class="card"><h3>国际航线</h3><div class="chips">%s</div></div>' %
            ''.join('<span class="chip">%s</span>' % x for x in HOT_INTL)]
    return render(''.join(html), '热门航线')


# ==========================================================================
# 公告 / 游戏更新通知（评论 + 点赞）
# ==========================================================================
def _post_list(kind):
    db = get_db()
    u = current_user()
    rows = db.execute(
        'SELECT p.*, u.username FROM posts p LEFT JOIN users u ON u.id=p.author_id'
        ' WHERE p.kind=? ORDER BY p.id DESC', (kind,)).fetchall()
    out = []
    for p in rows:
        likes = db.execute('SELECT COUNT(*) c FROM post_likes WHERE post_id=?', (p['id'],)).fetchone()['c']
        mine = 0
        if u:
            mine = db.execute('SELECT 1 FROM post_likes WHERE post_id=? AND user_id=?',
                              (p['id'], u['id'])).fetchone() is not None
        cmts = db.execute('SELECT c.*, u.username FROM post_comments c LEFT JOIN users u ON u.id=c.user_id'
                          ' WHERE c.post_id=? ORDER BY c.id', (p['id'],)).fetchall()
        chtml = ''.join('<div class="cmt"><b>%s</b>：%s<time>%s</time></div>' %
                        (c['username'], c['content'], c['created_at']) for c in cmts)
        like_btn = ''
        if u:
            like_btn = ('<form method="post" action="/posts/%d/like">'
                        '<button class="like %s" type="submit">👍 %d</button></form>'
                        % (p['id'], 'on' if mine else '', likes))
        else:
            like_btn = '<span class="like">👍 %d</span>' % likes
        form = ''
        if u:
            form = ('<form method="post" action="/posts/%d/comment" style="margin-top:8px">'
                    '<input name="content" placeholder="写评论…" required>'
                    '<button class="btn small" type="submit">评论</button></form>' % p['id'])
        out.append('''
<div class="post"><h3>%s</h3>
<div class="postmeta">%s · 发布者 %s · %s</div>
<div>%s</div>
<div class="actions">%s</div>
<div class="comments">%s%s</div></div>''' % (
            p['title'], '公告' if kind == 'announcement' else '游戏更新通知',
            p['username'] or '管理员', p['created_at'], p['body'].replace('\n', '<br>'),
            like_btn, chtml or '<div class="muted">暂无评论</div>', form))
    return ''.join(out) or '<p class="empty">暂无内容</p>'


@app.route('/announcements')
def announcements_page():
    html = '<h2 class="pagetitle">公告</h2>'
    if is_admin_user(current_user()):
        html += ('<form class="card form" method="post" action="/admin/post/announcement"><h3>发布公告</h3>'
                 '<label>标题<input name="title" required></label>'
                 '<label>内容<textarea name="body" rows="3" required></textarea></label>'
                 '<button class="btn" type="submit">发布</button></form>')
    html += _post_list('announcement')
    return render(html, '公告')


@app.route('/updates')
def updates_page():
    html = '<h2 class="pagetitle">游戏更新通知</h2>'
    if is_admin_user(current_user()):
        html += ('<form class="card form" method="post" action="/admin/post/update"><h3>发布游戏更新通知</h3>'
                 '<label>标题<input name="title" required></label>'
                 '<label>内容<textarea name="body" rows="3" required></textarea></label>'
                 '<button class="btn" type="submit">发布</button></form>')
    html += _post_list('update')
    return render(html, '游戏更新通知')


@app.route('/admin/post/<kind>', methods=['POST'])
def admin_post(kind):
    if kind not in ('announcement', 'update'):
        return redirect(url_for('home'))
    u = current_user()
    if kind == 'announcement':
        if not is_admin_user(u):
            flash('只有管理员可以发布公告', 'warn')
            return redirect(url_for('announcements_page'))
    else:
        if not is_admin_user(u):
            flash('只有管理员可以发布游戏更新通知', 'warn')
            return redirect(url_for('updates_page'))
    title = request.form.get('title', '').strip()
    body = request.form.get('body', '').strip()
    if not title or not body:
        flash('标题和内容不能为空', 'warn')
    else:
        db = get_db()
        db.execute('INSERT INTO posts(kind,title,body,author_id,created_at) VALUES(?,?,?,?,?)',
                   (kind, title, body, current_user()['id'], now_str()))
        db.commit()
        flash('已发布', 'ok')
    return redirect(url_for('announcements_page' if kind == 'announcement' else 'updates_page'))


@app.route('/posts/<int:pid>/like', methods=['POST'])
@login_required
def post_like(pid):
    db = get_db()
    u = current_user()
    ex = db.execute('SELECT 1 FROM post_likes WHERE post_id=? AND user_id=?', (pid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM post_likes WHERE post_id=? AND user_id=?', (pid, u['id']))
    else:
        db.execute('INSERT INTO post_likes(post_id,user_id) VALUES(?,?)', (pid, u['id']))
    db.commit()
    kind = db.execute('SELECT kind FROM posts WHERE id=?', (pid,)).fetchone()
    return redirect(url_for('announcements_page' if kind and kind['kind'] == 'announcement' else 'updates_page'))


@app.route('/posts/<int:pid>/comment', methods=['POST'])
@login_required
def post_comment(pid):
    content = request.form.get('content', '').strip()
    if content:
        db = get_db()
        db.execute('INSERT INTO post_comments(post_id,user_id,content,created_at) VALUES(?,?,?,?)',
                   (pid, current_user()['id'], content[:500], now_str()))
        db.commit()
    kind = db.execute('SELECT kind FROM posts WHERE id=?', (pid,)).fetchone()
    return redirect(url_for('announcements_page' if kind and kind['kind'] == 'announcement' else 'updates_page'))


# ==========================================================================
# 涂装展览
# ==========================================================================
@app.route('/liveries', methods=['GET', 'POST'])
def liveries_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        if not u:
            flash('请先登录', 'warn')
            return redirect(url_for('login'))
        f = request.files.get('image')
        title = request.form.get('title', '').strip()
        desc = request.form.get('description', '').strip()
        if not f or not f.filename:
            flash('请选择涂装照片', 'warn')
            return redirect(url_for('liveries_page'))
        ext = os.path.splitext(f.filename)[1].lower()
        if ext not in ('.png', '.jpg', '.jpeg', '.webp'):
            flash('只支持 png/jpg/jpeg/webp 图片', 'warn')
            return redirect(url_for('liveries_page'))
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        name = '%d_%d%s' % (u['id'], int(time.time()), ext)
        f.save(os.path.join(UPLOAD_DIR, name))
        db.execute('INSERT INTO liveries(user_id,title,image,description,created_at) VALUES(?,?,?,?,?)',
                   (u['id'], title or '涂装作品', name, desc, now_str()))
        db.commit()
        flash('涂装已发布', 'ok')
        return redirect(url_for('liveries_page'))
    rows = db.execute('SELECT l.*, u.username FROM liveries l LEFT JOIN users u ON u.id=l.user_id'
                      ' ORDER BY l.id DESC').fetchall()
    cards = []
    for l in rows:
        likes = db.execute('SELECT COUNT(*) c FROM livery_likes WHERE livery_id=?', (l['id'],)).fetchone()['c']
        mine = u and db.execute('SELECT 1 FROM livery_likes WHERE livery_id=? AND user_id=?',
                                (l['id'], u['id'])).fetchone() is not None
        cmts = db.execute('SELECT c.*, u.username FROM livery_comments c LEFT JOIN users u ON u.id=c.user_id'
                          ' WHERE c.livery_id=? ORDER BY c.id', (l['id'],)).fetchall()
        chtml = ''.join('<div class="cmt"><b>%s</b>：%s<time>%s</time></div>' %
                        (c['username'], c['content'], c['created_at']) for c in cmts)
        actions = ''
        if u:
            actions = ('<form method="post" action="/liveries/%d/like">'
                       '<button class="like %s" type="submit">👍 %d</button></form>'
                       % (l['id'], 'on' if mine else '', likes))
        else:
            actions = '<span class="like">👍 %d</span>' % likes
        form = ''
        if u:
            form = ('<form method="post" action="/liveries/%d/comment" style="margin-top:8px">'
                    '<input name="content" placeholder="评论…" required>'
                    '<button class="btn small" type="submit">评论</button></form>' % l['id'])
        cards.append('''<div class="card livery"><img src="/uploads/%s">
<h3>%s</h3><div class="postmeta">作者 %s · %s</div><div>%s</div>
<div class="actions">%s</div><div class="comments">%s%s</div></div>''' % (
            l['image'], l['title'], l['username'] or '—', l['created_at'], l['description'] or '',
            actions, chtml or '<div class="muted">暂无评论</div>', form))
    upload = ''
    if u:
        upload = ('<form class="card form" method="post" enctype="multipart/form-data">'
                  '<h3>上传我的涂装</h3><label>照片<input type="file" name="image" accept="image/*" required></label>'
                  '<label>标题<input name="title" placeholder="如 大兴涂装 A320"></label>'
                  '<label>说明<input name="description"></label>'
                  '<button class="btn" type="submit">发布</button></form>')
    html = '<h2 class="pagetitle">涂装展览</h2>%s<div class="grid3">%s</div>' % (
        upload, ''.join(cards) or '<p class="empty">暂无涂装作品</p>')
    return render(html, '涂装展览')


@app.route('/liveries/<int:lid>/like', methods=['POST'])
@login_required
def livery_like(lid):
    db = get_db()
    u = current_user()
    ex = db.execute('SELECT 1 FROM livery_likes WHERE livery_id=? AND user_id=?', (lid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM livery_likes WHERE livery_id=? AND user_id=?', (lid, u['id']))
    else:
        db.execute('INSERT INTO livery_likes(livery_id,user_id) VALUES(?,?)', (lid, u['id']))
    db.commit()
    return redirect(url_for('liveries_page'))


@app.route('/liveries/<int:lid>/comment', methods=['POST'])
@login_required
def livery_comment(lid):
    content = request.form.get('content', '').strip()
    if content:
        db = get_db()
        db.execute('INSERT INTO livery_comments(livery_id,user_id,content,created_at) VALUES(?,?,?,?)',
                   (lid, current_user()['id'], content[:500], now_str()))
        db.commit()
    return redirect(url_for('liveries_page'))


@app.route('/uploads/<path:filename>')
def uploads_get(filename):
    return send_from_directory(UPLOAD_DIR, filename)


# ==========================================================================
# 执飞航线任务
# ==========================================================================
@app.route('/charts')
def charts_page():
    import json as _json
    charts_json = _json.dumps(CHY_CHARTS)
    head = (
        '<h2 class="pagetitle">航图查看</h2>'
        '<p class="muted" style="text-align:center">共 %d 张中国主要机场航图 · 数据来源 sim.voidfly.cn</p>' % len(CHY_CHARTS) +
        '<div class="card">'
        '<input id="chartSearch" placeholder="搜索机场 ICAO，如 ZBAA" '
        'style="width:100%;padding:10px 12px;border:1px solid var(--input-border);border-radius:12px;font-size:14px">'
        '<div class="chart-list" id="chartList"></div>'
        '<div class="chart-viewer" id="chartViewer" style="display:none"></div>'
        '</div>'
        '<script>'
    )
    js = """
const CHARTS = """ + charts_json + """;
const $ = id => document.getElementById(id);
let current = "";
function drawList(){
  const q = ($("chartSearch").value||"").trim().toUpperCase();
  const list = CHARTS.filter(c => !q || c.includes(q));
  const box = $("chartList");
  if(current && !list.includes(current)) current="";
  if(!list.length){ box.innerHTML = '<span class="muted">没有匹配的航图</span>'; return; }
  box.innerHTML = list.map(c => `<button class="chart-chip${current===c?" active":""}" data-code="${c}">${c}</button>`).join("");
  box.querySelectorAll(".chart-chip").forEach(b => b.onclick = () => { current = b.dataset.code; drawList(); drawViewer(); });
}
function drawViewer(){
  const v = $("chartViewer");
  if(!current){ v.style.display="none"; return; }
  const code = current; const src = "https://sim.voidfly.cn/hangtu/"+code+".jpg";
  v.style.display="block";
  v.innerHTML = `<div class="row"><strong>${code} 机场航图</strong><span class="spacer"></span>
    <a class="btn small" href="${src}" target="_blank" rel="noopener">新窗口打开原图</a></div>
    <div id="chartLoading" class="muted" style="padding:10px 0">航图加载中，图片较大请稍候…</div>
    <img id="chartImage" src="${src}" alt="${code} 航图" loading="lazy" style="display:none">
    <div id="chartError" class="muted" style="display:none;padding:20px;text-align:center">
    图片加载失败：请稍后重试，或点击「新窗口打开原图」。</div>`;
  const img = $("chartImage");
  const loading = $("chartLoading");
  if(img){
    img.onload = () => { img.style.display="block"; if(loading) loading.style.display="none"; };
    img.onerror = () => { img.style.display="none"; if(loading) loading.style.display="none"; $("chartError").style.display="block"; };
  }
}
$("chartSearch").oninput = drawList;
drawList(); drawViewer();
</script>
"""
    return render(head + js, '航图查看')


@app.route('/tasks', methods=['GET', 'POST'])
def tasks_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST' and not is_admin_user(u):
        flash('只有管理员可以发布飞行任务', 'warn')
        return redirect(url_for('tasks_page'))
    if request.method == 'POST' and is_admin_user(u):
        title = request.form.get('title', '').strip()
        route = request.form.get('route', '').strip().upper()
        category = request.form.get('category', '国内航线')
        desc = request.form.get('description', '').strip()
        if title and route:
            db.execute('INSERT INTO tasks(title,route,category,description,created_by,created_at)'
                       ' VALUES(?,?,?,?,?,?)', (title, route, category, desc, u['id'], now_str()))
            db.commit()
            flash('任务已发布', 'ok')
        else:
            flash('标题和航线不能为空', 'warn')
        return redirect(url_for('tasks_page'))
    rows = db.execute('SELECT * FROM tasks ORDER BY id DESC').fetchall()
    html = '<h2 class="pagetitle">执飞航线任务</h2>'
    if is_admin_user(u):
        html += ('<form class="card form" method="post"><h3>发布飞行任务</h3>'
                 '<label>任务标题<input name="title" required placeholder="大兴-青岛 大兴快线"></label>'
                 '<div class="row2"><label>航线<input name="route" required placeholder="ZBAD-ZSQD"></label>'
                 '<label>类别<select name="category"><option>国内航线</option><option>国际航线</option></select></label></div>'
                 '<label>说明<input name="description"></label>'
                 '<button class="btn" type="submit">发布任务</button></form>')
    for t in rows:
        claims = db.execute('SELECT c.*, u.username, u.callsign FROM task_claims c'
                            ' LEFT JOIN users u ON u.id=c.user_id WHERE c.task_id=? ORDER BY c.id',
                            (t['id'],)).fetchall()
        names = '、'.join('<span>%s</span>' % (c['callsign'] or c['username']) for c in claims)
        done = u and any(c['user_id'] == u['id'] for c in claims)
        btn = ''
        if u and not done:
            btn = ('<form method="post" action="/tasks/%d/claim"><button class="btn small" type="submit">确认航线</button></form>' % t['id'])
        elif u and done:
            btn = '<span class="tag me">已确认</span>'
        html += ('''<div class="task"><h3>%s <span class="tag %s">%s</span></h3>
<div class="muted">%s ｜ %s</div><div>%s</div>'''
                 % (t['title'], 'vice' if t['category'] == '国际航线' else 'admin',
                    t['category'], t['route'], t['created_at'], t['description'] or ''))
        html += '<div class="claims">已确认成员：%s</div><div class="actions">%s</div></div>' % (
            names or '暂无', btn)
    if not rows:
        html += '<p class="empty">暂无任务</p>'
    return render(html, '执飞航线任务')


@app.route('/tasks/<int:tid>/claim', methods=['POST'])
@login_required
def task_claim(tid):
    db = get_db()
    u = current_user()
    if not db.execute('SELECT 1 FROM tasks WHERE id=?', (tid,)).fetchone():
        flash('任务不存在', 'warn')
    else:
        try:
            db.execute('INSERT INTO task_claims(task_id,user_id,created_at) VALUES(?,?,?)',
                       (tid, u['id'], now_str()))
            db.commit()
            flash('已确认航线', 'ok')
        except sqlite3.IntegrityError:
            flash('你已经确认过了', 'warn')
    return redirect(url_for('tasks_page'))


# ==========================================================================
# 帮助中心
# ==========================================================================
@app.route('/help', methods=['GET', 'POST'])
def help_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        if not u:
            flash('请先登录再提交反馈', 'warn')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            db.execute('INSERT INTO helps(user_id,content,created_at) VALUES(?,?,?)',
                       (u['id'], content[:1000], now_str()))
            db.commit()
            flash('反馈已提交，感谢你的帮助', 'ok')
        return redirect(url_for('help_page'))
    rows = db.execute('SELECT h.*, u.username FROM helps h LEFT JOIN users u ON u.id=h.user_id'
                      ' ORDER BY h.id DESC').fetchall()
    form = ''
    if u:
        form = ('<form class="card form" method="post"><h3>反馈官网问题</h3>'
                '<label>问题描述<textarea name="content" rows="3" required></textarea></label>'
                '<button class="btn" type="submit">提交</button></form>')
    else:
        form = '<div class="card muted">登录后可以提交问题反馈</div>'
    lst = ''.join('<div class="task"><b>%s</b>：%s<div class="muted">%s</div></div>' %
                  (r['username'], r['content'], r['created_at']) for r in rows) or '<p class="empty">暂无反馈</p>'
    html = ('<h2 class="pagetitle">帮助中心</h2>' + form +
            '<div class="card"><h3>使用说明</h3><ul class="steps">'
            '<li>注册需使用 CHY 开头的呼号，每个呼号只能注册一次</li>'
            '<li>成员页面可查看全体成员与职位，管理员/董事长可管理</li>'
            '<li>公告与游戏更新通知支持评论和点赞</li>'
            '<li>涂装展览可上传自己的涂装照片并互动</li>'
            '<li>执飞航线任务可选择国内/国际航线并确认</li></ul></div>'
            '<div class="card"><h3>已提交的问题反馈</h3>' + lst + '</div>')
    return render(html, '帮助中心')


# ==========================================================================
# 关于 / 飞行记录 / 排名 / 资料 / 我的
# ==========================================================================
@app.route('/about')
def about_page():
    html = '''<h2 class="pagetitle">关于 CHY国际航空集团</h2>
<div class="card"><h3>集团简介</h3><p>CHY国际航空集团（CHY International Airlines Group）是 <b>CTY 垂天云集团</b> 旗下公司，面向 RFS（Real Flight Simulator）的虚拟航司与连飞组织，主基地武汉天河机场（ZHHH），副基地成都双流机场（ZUUU），另有厦门高崎（ZSAM）、成都天府（ZUTF）基地。</p>
<p class="muted">本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益。</p></div>
<div class="two-col"><div class="card"><h3>联系我们</h3><ul class="kv">
<li><span>QQ群</span><b>468838846</b></li><li><span>QQ群</span><b>721101069</b></li>
<li><span>技术对接</span><b>CHY9921</b></li></ul></div>
<div class="card"><h3>加入步骤</h3><ol class="steps">
<li>用 CHY 开头的呼号注册，设置密码即可</li><li>查看公告和游戏更新通知</li>
<li>在「执飞航线任务」确认航线</li><li>在「飞行记录」提交飞行</li></ol></div></div>'''
    return render(html, '关于')


@app.route('/flights', methods=['GET', 'POST'])
@login_required
def flights_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        route = request.form.get('route', '').strip().upper()
        aircraft = request.form.get('aircraft', '').strip()
        try:
            mins = int(request.form.get('duration_min', '0'))
        except ValueError:
            mins = 0
        fdate = request.form.get('flight_date', '').strip() or datetime.now().strftime('%Y-%m-%d')
        remark = request.form.get('remark', '').strip()
        if not route or mins <= 0:
            flash('请填写航线和正确的飞行分钟数', 'warn')
        else:
            db.execute('INSERT INTO flights(user_id,company_id,route,aircraft,duration_min,flight_date,remark,created_at)'
                       ' VALUES(?,?,?,?,?,?,?,?)',
                       (u['id'], u['company_id'], route, aircraft, mins, fdate, remark, now_str()))
            db.commit()
            flash('飞行记录已保存', 'ok')
            return redirect(url_for('flights_page'))
    rows = db.execute('SELECT * FROM flights WHERE user_id=? ORDER BY flight_date DESC, id DESC',
                      (u['id'],)).fetchall()
    total = sum(r['duration_min'] for r in rows)
    trs = ''.join('<tr><td>%s</td><td><span class="code">%s</span></td><td>%s</td><td>%d</td><td>%s</td></tr>'
                  % (r['flight_date'], r['route'], r['aircraft'] or '—', r['duration_min'], r['remark'] or '')
                  for r in rows) or '<tr><td colspan="5" class="muted">还没有飞行记录</td></tr>'
    html = '''<h2 class="pagetitle">我的飞行记录</h2>
<div class="two-col"><form class="card form" method="post"><h3>提交飞行记录</h3>
<div class="row2"><label>航线<input name="route" required placeholder="ZUGY-ZSSS"></label>
<label>机型<input name="aircraft" placeholder="A320"></label></div>
<div class="row2"><label>飞行分钟<input type="number" name="duration_min" min="1" required></label>
<label>日期<input type="date" name="flight_date"></label></div>
<label>备注<input name="remark"></label><button class="btn" type="submit">保存记录</button></form>
<div class="card"><h3>统计</h3><div class="num" style="font-size:30px;font-weight:800;color:var(--accent)">%d</div>
<div class="muted">累计飞行分钟（%d 条记录）</div><a class="more" href="/ranking">查看排名 →</a></div></div>
<div class="card"><h3>历史记录</h3><table class="tbl"><thead><tr><th>日期</th><th>航线</th><th>机型</th><th>分钟</th><th>备注</th></tr></thead>
<tbody>%s</tbody></table></div>''' % (total, len(rows), trs)
    return render(html, '飞行记录')


@app.route('/ranking')
def ranking_page():
    rows = get_db().execute("""
        SELECT u.username, u.callsign, u.role, COALESCE(SUM(f.duration_min),0) minutes, COUNT(f.id) flights
        FROM users u LEFT JOIN flights f ON f.user_id=u.id
        GROUP BY u.id HAVING flights>0 ORDER BY minutes DESC LIMIT 50""").fetchall()
    trs = ''.join('<tr><td><b>%d</b></td><td><b>%s</b> <small class="muted">%s</small></td><td>%s</td><td>%d</td><td><b>%d</b></td></tr>'
                  % (i, r['username'], r['callsign'] or '', r['role'], r['flights'], r['minutes'])
                  for i, r in enumerate(rows, 1)) or '<tr><td colspan="5" class="muted">暂无数据</td></tr>'
    html = ('<h2 class="pagetitle">飞行时间排行榜</h2><div class="card"><table class="tbl">'
            '<thead><tr><th>名次</th><th>成员</th><th>职位</th><th>飞行次数</th><th>飞行分钟</th></tr></thead>'
            '<tbody>%s</tbody></table></div>') % trs
    return render(html, '时间排名')


@app.route('/forgot', methods=['GET', 'POST'])
def forgot_password():
    """忘记密码：用「呼号 + 注册时留的邮箱后四位」验证身份，重置密码。

    注册时邮箱是可选项；没填邮箱的账号用暗号「chyip」验证（默认提示）。
    为了安全，重置面板还要求填写一个新的密码（至少 6 位）。
    """
    db = get_db()
    if request.method == 'POST':
        username = request.form.get('username', '').strip().upper()
        code = request.form.get('code', '').strip().lower()
        newpw = request.form.get('new_password', '')
        newpw2 = request.form.get('new_password2', '')
        u = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if not u:
            flash('该呼号不存在', 'warn')
        elif not code:
            flash('请输入验证信息', 'warn')
        elif len(newpw) < 6:
            flash('新密码至少 6 位', 'warn')
        elif newpw != newpw2:
            flash('两次输入的新密码不一致', 'warn')
        else:
            email = (u['email'] or '')
            ok = False
            if email.endswith('@chy.local'):
                ok = (code == 'chyip')
            else:
                ok = (code == email[-4:].lower()) or (code == email.lower())
            if not ok:
                flash('验证信息不正确', 'warn')
            else:
                db.execute('UPDATE users SET password_hash=? WHERE id=?',
                           (hash_password(newpw), u['id']))
                db.commit()
                flash('密码已重置，请用新密码登录', 'ok')
                return redirect(url_for('login'))
    body = frag('''<div class="auth-card">
<h2>忘记密码</h2>
<p class="muted">输入呼号验证身份后即可重置密码。验证方式：注册邮箱的后 4 位（未填邮箱的账号填 <b>chyip</b>）</p>
<form method="post">
<label>呼号<input name="username" required placeholder="CHY123"></label>
<label>验证信息（邮箱后 4 位 / chyip）<input name="code" required placeholder="如 @qq.com 的 qq.com 后四位"></label>
<label>新密码<input type="password" name="new_password" required minlength="6"></label>
<label>确认新密码<input type="password" name="new_password2" required minlength="6"></label>
<button class="btn full" type="submit">重置密码</button>
</form>
<p class="muted center"><a href="/login">返回登录</a></p>
</div>''')
    return render(body, '忘记密码', 'narrow')


@app.route('/profile')
@login_required
def profile_page():
    u = current_user()
    rows = get_db().execute('SELECT * FROM flights WHERE user_id=? ORDER BY flight_date DESC',
                            (u['id'],)).fetchall()
    total = sum(r['duration_min'] for r in rows)
    html = ('<h2 class="pagetitle">个人中心</h2>'
            '<div class="card profile"><div class="avatar">%s</div><div><h3>%s <span class="role">%s</span></h3>'
            '<p class="muted">%s · 呼号 %s · %s</p><p>累计飞行 <b>%d</b> 分钟，共 <b>%d</b> 条记录</p></div></div>'
            '<div class="card"><h3>修改密码</h3>'
            '<form class="form" method="post" action="/change_password">'
            '<label>当前密码<input type="password" name="old_password" required></label>'
            '<label>新密码<input type="password" name="new_password" required minlength="6"></label>'
            '<label>确认新密码<input type="password" name="new_password2" required minlength="6"></label>'
            '<button class="btn" type="submit">修改密码</button></form></div>'
            % (u['username'][:1], u['username'], u['position'], u['company_name'] or '—',
               u['callsign'] or '—', u['email'], total, len(rows)))
    return render(html, '我的')


@app.route('/change_password', methods=['POST'])
@login_required
def change_password():
    u = current_user()
    old = request.form.get('old_password', '')
    new = request.form.get('new_password', '')
    new2 = request.form.get('new_password2', '')
    if not verify_password(old, u['password_hash']):
        flash('当前密码不正确', 'warn')
    elif len(new) < 6:
        flash('新密码至少 6 位', 'warn')
    elif new != new2:
        flash('两次输入的新密码不一致', 'warn')
    elif new == old:
        flash('新密码不能与当前密码相同', 'warn')
    else:
        db = get_db()
        db.execute('UPDATE users SET password_hash=? WHERE id=?',
                   (hash_password(new), u['id']))
        db.commit()
        flash('密码已修改，请重新登录', 'ok')
        session.clear()
        return redirect(url_for('login'))
    return redirect(url_for('profile_page'))


@app.route('/docs')
def docs_page():
    files = [
        ('行为准则（中文）', '垂海云飞友集团行为准则.pdf', 'PDF'),
        ('Code of Conduct (EN)', 'CHY_Group_Rules_of_Conduct_EN.pdf', 'PDF'),
        ('航司管理规则', 'RFS_垂海云飞友集团_航司管理规则.pdf', 'PDF'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p class="muted">%s</p>'
                    '<a class="btn" href="/files/%s" download>下载 %s</a></div>' % (t, f, f, ext)
                    for t, f, ext in files)
    return render('<h2 class="pagetitle">资料文件</h2><p class="muted">以下文件由集团发布，点击下载。</p>'
                  '<div class="grid3">%s</div>' % cards, '资料文件')


@app.route('/files/<path:filename>')
def files_download(filename):
    return send_from_directory(FILES_DIR, filename, as_attachment=True)


@app.route('/logo.png')
def logo_route():
    return send_from_directory(BASE_DIR, 'logo.png')


@app.route('/static/style.css')
def css_route():
    return Response(CSS, mimetype='text/css')


with app.app_context():
    init_db()


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5001'))
    host = os.environ.get('HOST', '0.0.0.0')
    app.run(host=host, port=port, debug=False)
