# -*- coding: utf-8 -*-
"""CHYFLY · 官网（单文件版）

后端、模板、样式全部内嵌本文件。运行：python3 chyweb_site.py
默认 http://127.0.0.1:5001 ；首次运行自动建库 chy.db，管理员 admin / admin123。
资料文件放同目录 files/。
"""
from __future__ import annotations

import os, random, sqlite3, string, time, hashlib, secrets, re, threading
from datetime import datetime, timedelta
from html import escape as esc_html
import math
import json
from functools import wraps
from flask import (Flask, g, redirect, request, session, url_for, flash,
                   jsonify, Response, send_file, send_from_directory, render_template_string)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('CHY_DB', os.path.join(BASE_DIR, 'chy.db'))
FILES_DIR = os.path.join(BASE_DIR, 'files')
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')
app = Flask(__name__)
app.secret_key = os.environ.get('CHY_SECRET', 'chy-group-2026-secret-key')
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024
SESSION_VERSION = 2
SITE_URL = os.environ.get('CHY_SITE_URL', 'https://chygroup.pythonanywhere.com').rstrip('/')
BRAND_NAME = 'CHYFLY'
# 用 gunicorn 部署：gunicorn -w 2 -b 0.0.0.0:5001 chyweb_site:app
# 生产可设置 CHY_SECRET / CHY_DB 环境变量


# ---------------- 安全与限流（防脚本登录 / 防 DDoS） ----------------
_RL_LOCK = threading.Lock()
_RL_BUCKETS = {}
_LOGIN_FAIL = {}


def _client_ip():
    try:
        xff = request.headers.get('X-Forwarded-For', '')
        ip = xff.split(',')[0].strip() if xff else request.remote_addr
        return ip or 'unknown'
    except Exception:
        return 'unknown'


def _rate_allow(key, limit, window):
    now = time.time()
    with _RL_LOCK:
        lst = _RL_BUCKETS.get(key)
        if lst is None:
            lst = []
            _RL_BUCKETS[key] = lst
        cut = now - window
        i = 0
        while i < len(lst) and lst[i] < cut:
            i += 1
        if i:
            del lst[:i]
        if len(lst) >= limit:
            return False
        lst.append(now)
        if len(_RL_BUCKETS) > 4000:
            for k in [k for k, v in list(_RL_BUCKETS.items()) if not v][:1000]:
                _RL_BUCKETS.pop(k, None)
        return True


def _login_blocked(ip):
    now = time.time()
    with _RL_LOCK:
        st = _LOGIN_FAIL.get(ip)
        if not st:
            return 0
        if st.get('until', 0) > now:
            return int(st['until'] - now)
        return 0


def _login_fail(ip):
    now = time.time()
    with _RL_LOCK:
        st = _LOGIN_FAIL.setdefault(ip, {'times': [], 'until': 0})
        st['times'] = [t for t in st['times'] if now - t < 600]
        st['times'].append(now)
        if len(st['times']) >= 5:
            st['until'] = now + 600
            st['times'] = []


def _login_ok(ip):
    with _RL_LOCK:
        _LOGIN_FAIL.pop(ip, None)


def _blocked_response(msg):
    body = ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<title>访问受限 · CHYFLY</title>'
            '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
            '<body style="font-family:-apple-system,PingFang SC,sans-serif;padding:40px;background:#f5f5f7;color:#1d1d1f">'
            '<h2>访问受限</h2><p>%s</p><p style="color:#86868b">如为正常访问，请稍等片刻再试。</p>'
            '<a href="/">回首页</a></body></html>' % msg)
    return Response(body, status=429, mimetype='text/html; charset=utf-8',
                    headers={'Retry-After': '60'})


@app.before_request
def _rate_guard():
    try:
        if len(request.full_path or '') > 2000:
            return Response('URI Too Long', status=414, mimetype='text/plain')
        ip = _client_ip()
        if not _rate_allow('GLOBAL:min', 3000, 60):
            return _blocked_response('全站访问量过大，请稍后再试')
        if not _rate_allow('IP:' + ip + ':min', 180, 60):
            return _blocked_response('访问过于频繁，请稍后再试')
        if request.method == 'POST':
            rules = (
                ('/login', 12, 300), ('/register', 8, 600), ('/forgot', 8, 600), ('/email/code', 20, 600),
                ('/liveries', 20, 300), ('/forum', 30, 300), ('/events', 30, 300),
                ('/posts', 40, 300), ('/comment', 60, 300), ('/messages', 40, 300),
                ('/admin/import_members', 10, 300), ('/admin/bulk_points', 20, 300),
            )
            for pref, lim, win in rules:
                if request.path.startswith(pref):
                    if not _rate_allow('EP:' + ip + ':' + pref, lim, win):
                        return _blocked_response('操作过于频繁，请稍后再试')
                    break
        if len(request.headers.get('User-Agent', '')) > 300:
            return Response('Bad Request', status=400, mimetype='text/plain')
    except Exception:
        pass


@app.after_request
def _security_headers(resp):
    try:
        resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
        resp.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
        resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        resp.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    except Exception:
        pass
    return resp


@app.errorhandler(413)
def payload_too_large(e):
    return Response('文件过大（最大 8MB）', status=413, mimetype='text/plain; charset=utf-8')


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
    username TEXT UNIQUE NOT NULL,        -- 登录名（CID / 用户名 / 邮箱均可登录）
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    verify_hash TEXT,                      -- 登录验证信息（密保，哈希保存）
    role TEXT DEFAULT '成员',              -- 董事长 / 副董事长 / 管理员 / 成员
    position TEXT DEFAULT '机长',          -- 机长 / 副驾驶 / 学员 / 管制 / 导航员
    company_id INTEGER,
    callsign TEXT,
    created_at TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0,
    points INTEGER DEFAULT 0,
    nickname TEXT, bio TEXT, city TEXT, fav_aircraft TEXT,
    monthly_goal INTEGER DEFAULT 0, last_seen TEXT,
    title TEXT, branch_id INTEGER, avatar TEXT, locked INTEGER DEFAULT 0,
    signature TEXT, invite_code TEXT, invited_by INTEGER,
    wishlist TEXT, cover_color TEXT, privacy_flights INTEGER DEFAULT 0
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
CREATE TABLE IF NOT EXISTS mail_settings (
    id INTEGER PRIMARY KEY CHECK (id=1),
    provider TEXT DEFAULT 'brevo',
    api_key TEXT,
    sender_email TEXT,
    sender_name TEXT,
    ej_service TEXT,
    ej_template TEXT,
    ej_public TEXT,
    ej_private TEXT,
    enabled INTEGER DEFAULT 0,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS badge_unlocks (
    user_id INTEGER NOT NULL,
    code TEXT NOT NULL,
    unlocked_at TEXT,
    email_sent INTEGER DEFAULT 0,
    rewarded INTEGER DEFAULT 0,
    PRIMARY KEY (user_id, code)
);
CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS staff_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    position TEXT NOT NULL,
    reason TEXT,
    status TEXT DEFAULT '待审核',
    slot1 TEXT,
    slot2 TEXT,
    chosen_time TEXT,
    token TEXT UNIQUE,
    created_at TEXT NOT NULL,
    invited_at TEXT,
    chosen_at TEXT,
    reviewed_at TEXT,
    reviewed_by INTEGER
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
    author_id INTEGER NOT NULL, created_at TEXT NOT NULL,
    pinned INTEGER DEFAULT 0, views INTEGER DEFAULT 0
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
    image TEXT, description TEXT, created_at TEXT NOT NULL, aircraft TEXT, views INTEGER DEFAULT 0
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
    status TEXT DEFAULT '待处理', created_at TEXT NOT NULL,
    reply TEXT
);CREATE TABLE IF NOT EXISTS checkins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    day TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(user_id, day)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL, event_time TEXT NOT NULL, route TEXT,
    description TEXT, created_by INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_signups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(event_id, user_id)
);
CREATE TABLE IF NOT EXISTS forum_threads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
    created_at TEXT NOT NULL, views INTEGER DEFAULT 0, tag TEXT, pinned INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS forum_replies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL, to_id INTEGER NOT NULL,
    content TEXT NOT NULL, is_read INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS points_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, delta INTEGER NOT NULL,
    reason TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, position TEXT NOT NULL, reason TEXT,
    status TEXT DEFAULT '待审核', created_at TEXT NOT NULL, reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS forum_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(thread_id, user_id)
);
CREATE TABLE IF NOT EXISTS livery_favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    livery_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(livery_id, user_id)
);
CREATE TABLE IF NOT EXISTS quiz_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, score INTEGER NOT NULL,
    total INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, text TEXT NOT NULL, link TEXT,
    is_read INTEGER DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS daily_rewards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, day TEXT NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(user_id, day)
);
CREATE TABLE IF NOT EXISTS site_notices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL, active INTEGER DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS partners (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, kind TEXT, description TEXT, link TEXT, qq_group TEXT, qq_link TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS branches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, code TEXT, base TEXT, leader TEXT, description TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inquiries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER, name TEXT, contact TEXT, content TEXT, status TEXT DEFAULT '待处理', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS follows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    follower_id INTEGER NOT NULL, followee_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(follower_id, followee_id)
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, ref_id INTEGER, reporter_id INTEGER, reason TEXT,
    status TEXT DEFAULT '待处理', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER, action TEXT, target TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS forum_favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(thread_id, user_id)
);
CREATE TABLE IF NOT EXISTS lottery (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, day TEXT NOT NULL, points INTEGER,
    created_at TEXT NOT NULL, UNIQUE(user_id, day)
);
CREATE TABLE IF NOT EXISTS exam_passes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, score INTEGER, total INTEGER,
    created_at TEXT NOT NULL, UNIQUE(user_id)
);
CREATE TABLE IF NOT EXISTS atc_exam_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL, score INTEGER NOT NULL, total INTEGER NOT NULL,
    passed INTEGER DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS atc_members (
    user_id INTEGER PRIMARY KEY,
    atc_cid TEXT,
    atc_rank TEXT DEFAULT '管制员',
    platform TEXT DEFAULT '默认平台',
    rating TEXT DEFAULT '无',
    atc_minutes INTEGER DEFAULT 0,
    instructor TEXT,
    seat_del TEXT DEFAULT '无',
    seat_gnd TEXT DEFAULT '无',
    seat_twr TEXT DEFAULT '无',
    seat_ptwr TEXT DEFAULT '无',
    seat_app TEXT DEFAULT '无',
    seat_ctr TEXT DEFAULT '无',
    seat_fss TEXT DEFAULT '无',
    allow_event TEXT DEFAULT '关闭',
    allow_online TEXT DEFAULT '关闭',
    current_seat TEXT DEFAULT '无',
    fsd_last_login TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS level_exam_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    level TEXT NOT NULL,
    score INTEGER NOT NULL,
    passed INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS docs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT, filename TEXT, uploaded_by INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS profile_wall (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL, author_id INTEGER NOT NULL,
    content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS polls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    question TEXT NOT NULL, options TEXT NOT NULL,
    created_by INTEGER, created_at TEXT NOT NULL, closed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS poll_votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    poll_id INTEGER NOT NULL, user_id INTEGER NOT NULL, choice INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(poll_id, user_id)
);
CREATE TABLE IF NOT EXISTS event_photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL, user_id INTEGER, image TEXT, caption TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS member_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL, liker_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(target_id, liker_id)
);
CREATE TABLE IF NOT EXISTS comment_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL, ref_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(kind, ref_id, user_id)
);
CREATE TABLE IF NOT EXISTS post_favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, created_at TEXT NOT NULL, UNIQUE(post_id, user_id)
);
CREATE TABLE IF NOT EXISTS event_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL, user_id INTEGER NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS livery_ratings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    livery_id INTEGER NOT NULL, user_id INTEGER NOT NULL, stars INTEGER NOT NULL,
    created_at TEXT NOT NULL, UNIQUE(livery_id, user_id)
);
CREATE TABLE IF NOT EXISTS profile_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL, viewer_id INTEGER NOT NULL, created_at TEXT NOT NULL, UNIQUE(target_id, viewer_id)
);
CREATE TABLE IF NOT EXISTS site_visits (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aircraft_cache (
    reg TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dispatch_airports (
    icao TEXT PRIMARY KEY,
    name TEXT,
    lat REAL,
    lon REAL,
    rwy TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS spotter_photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    airline TEXT,
    aircraft TEXT,
    registration TEXT,
    livery TEXT,
    shot_date TEXT,
    photographer TEXT,
    location TEXT,
    image TEXT NOT NULL,
    status TEXT DEFAULT '待审核',
    review_note TEXT,
    reviewed_by INTEGER,
    reviewed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dispatch_releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    release_no TEXT UNIQUE NOT NULL,
    token TEXT UNIQUE NOT NULL,
    flight_no TEXT,
    flight_date TEXT,
    std TEXT,
    sta TEXT,
    dep TEXT,
    des TEXT,
    ac_type TEXT,
    reg TEXT,
    fl TEXT,
    altn TEXT,
    route TEXT,
    sid TEXT,
    star TEXT,
    apch TEXT,
    dist_nm INTEGER,
    eet_min INTEGER,
    fuel_taxi INTEGER,
    fuel_trip INTEGER,
    fuel_cont INTEGER,
    fuel_altn INTEGER,
    fuel_res INTEGER,
    fuel_ramp INTEGER,
    tow_kg INTEGER,
    pax INTEGER,
    cargo INTEGER,
    captain TEXT,
    captain_sig TEXT,
    source TEXT,
    profile_json TEXT,
    created_at TEXT NOT NULL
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
    uid = session.get('uid') if session.get('sv') == SESSION_VERSION else None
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
    u = current_user()
    unread = 0
    if u:
        try:
            unread = get_db().execute('SELECT COUNT(*) c FROM messages WHERE to_id=? AND is_read=0',
                                      (u['id'],)).fetchone()['c']
        except Exception:
            unread = 0
    notif_unread = 0
    site_notice = ''
    if u:
        try:
            notif_unread = get_db().execute('SELECT COUNT(*) c FROM notifications WHERE user_id=? AND is_read=0',
                                            (u['id'],)).fetchone()['c']
        except Exception:
            notif_unread = 0
    try:
        row = get_db().execute('SELECT content FROM site_notices WHERE active=1 ORDER BY id DESC LIMIT 1').fetchone()
        if row:
            site_notice = row['content']
    except Exception:
        site_notice = ''
    return {'user': u, 'unread': unread, 'notif_unread': notif_unread, 'site_notice': site_notice, 'visit_count': get_visit_count()}


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    # 旧库迁移：users 增加 points 列
    cols = [r['name'] for r in db.execute('PRAGMA table_info(users)').fetchall()]
    if 'points' not in cols:
        db.execute('ALTER TABLE users ADD COLUMN points INTEGER DEFAULT 0')
    for col, decl in (('nickname', 'TEXT'), ('bio', 'TEXT'), ('city', 'TEXT'), ('fav_aircraft', 'TEXT'),
                      ('monthly_goal', 'INTEGER DEFAULT 0'), ('last_seen', 'TEXT'), ('title', 'TEXT'),
                      ('branch_id', 'INTEGER'), ('avatar', 'TEXT'), ('locked', 'INTEGER DEFAULT 0'),
                      ('signature', 'TEXT'), ('invite_code', 'TEXT'), ('invited_by', 'INTEGER'),
                      ('wishlist', 'TEXT'), ('cover_color', 'TEXT'), ('privacy_flights', 'INTEGER DEFAULT 0'),
                      ('verify_hash', 'TEXT'), ('cid', 'TEXT'), ('qq', 'TEXT')):
        if col not in cols:
            db.execute('ALTER TABLE users ADD COLUMN %s %s' % (col, decl))
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_cid ON users(cid) WHERE cid IS NOT NULL AND cid<>''")
    pcols = [r['name'] for r in db.execute('PRAGMA table_info(posts)').fetchall()]
    for col, decl in (('pinned', 'INTEGER DEFAULT 0'), ('views', 'INTEGER DEFAULT 0')):
        if col not in pcols:
            db.execute('ALTER TABLE posts ADD COLUMN %s %s' % (col, decl))
    fcols = [r['name'] for r in db.execute('PRAGMA table_info(forum_threads)').fetchall()]
    if 'views' not in fcols:
        db.execute('ALTER TABLE forum_threads ADD COLUMN views INTEGER DEFAULT 0')
    for col, decl in (('tag', 'TEXT'), ('pinned', 'INTEGER DEFAULT 0')):
        if col not in fcols:
            db.execute('ALTER TABLE forum_threads ADD COLUMN %s %s' % (col, decl))
    lvcols = [r['name'] for r in db.execute('PRAGMA table_info(liveries)').fetchall()]
    if 'aircraft' not in lvcols:
        db.execute('ALTER TABLE liveries ADD COLUMN aircraft TEXT')
    if 'views' not in lvcols:
        db.execute('ALTER TABLE liveries ADD COLUMN views INTEGER DEFAULT 0')
    plcols = [r['name'] for r in db.execute('PRAGMA table_info(polls)').fetchall()]
    if 'closed' not in plcols:
        db.execute('ALTER TABLE polls ADD COLUMN closed INTEGER DEFAULT 0')
    hcols = [r['name'] for r in db.execute('PRAGMA table_info(helps)').fetchall()]
    if 'reply' not in hcols:
        db.execute('ALTER TABLE helps ADD COLUMN reply TEXT')
    mcols = [r['name'] for r in db.execute('PRAGMA table_info(mail_settings)').fetchall()]
    for col in ('ej_service', 'ej_template', 'ej_public', 'ej_private'):
        if col not in mcols:
            db.execute('ALTER TABLE mail_settings ADD COLUMN %s TEXT' % col)
    pcols2 = [r['name'] for r in db.execute('PRAGMA table_info(partners)').fetchall()]
    for col in ('qq_group', 'qq_link'):
        if col not in pcols2:
            db.execute('ALTER TABLE partners ADD COLUMN %s TEXT' % col)
    if db.execute('SELECT COUNT(*) c FROM companies').fetchone()['c'] == 0:
        db.execute("INSERT INTO companies(code,name,hub,description) VALUES('CHY','CHYFLY','ZHHH','主基地武汉天河 / 副基地成都双流 / 厦门高崎 / 成都天府')")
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

CHY_AIRPORTS = [{'name': '北京首都国际机场', 'icao': 'ZBAA', 'iata': 'PEK', 'level': '4F', 'region': '华北', 'province': '北京', 'lat': 40.077349, 'lon': 116.596702, 'elevation': 116, 'city': 'Beijing'}, {'name': '北京大兴国际机场', 'icao': 'ZBAD', 'iata': 'PKX', 'level': '4F', 'region': '华北', 'province': '北京', 'lat': 39.501289, 'lon': 116.413967, 'elevation': 98, 'city': 'Beijing'}, {'name': '上海浦东国际机场', 'icao': 'ZSPD', 'iata': 'PVG', 'level': '4F', 'region': '华东', 'province': '上海', 'lat': 31.1434, 'lon': 121.805, 'elevation': 13, 'city': 'Shanghai (Pudong)'}, {'name': '广州白云国际机场', 'icao': 'ZGGG', 'iata': 'CAN', 'level': '4F', 'region': '中南', 'province': '广东', 'lat': 23.392401, 'lon': 113.299004, 'elevation': 50, 'city': 'Guangzhou (Huadu)'}, {'name': '深圳宝安国际机场', 'icao': 'ZGSZ', 'iata': 'SZX', 'level': '4F', 'region': '中南', 'province': '广东', 'lat': 22.639474, 'lon': 113.803262, 'elevation': 13, 'city': 'Shenzhen'}, {'name': '成都双流国际机场', 'icao': 'ZUUU', 'iata': 'CTU', 'level': '4F', 'region': '西南', 'province': '四川', 'lat': 30.558257, 'lon': 103.945966, 'elevation': 1625, 'city': 'Chengdu (Shuangliu)'}, {'name': '成都天府国际机场', 'icao': 'ZUTF', 'iata': 'TFU', 'level': '4F', 'region': '西南', 'province': '四川', 'lat': 30.31252, 'lon': 104.441284, 'elevation': 1440, 'city': 'Chengdu (Jianyang)'}, {'name': '重庆江北国际机场', 'icao': 'ZUCK', 'iata': 'CKG', 'level': '4F', 'region': '西南', 'province': '重庆', 'lat': 29.712254, 'lon': 106.651895, 'elevation': 1365, 'city': 'Chongqing'}, {'name': '昆明长水国际机场', 'icao': 'ZPPP', 'iata': 'KMG', 'level': '4F', 'region': '西南', 'province': '云南', 'lat': 25.110313, 'lon': 102.936743, 'elevation': 6903, 'city': 'Kunming'}, {'name': '西安咸阳国际机场', 'icao': 'ZLXY', 'iata': 'XIY', 'level': '4F', 'region': '西北', 'province': '陕西', 'lat': 34.442207, 'lon': 108.762385, 'elevation': 1572, 'city': "Xi'an"}, {'name': '杭州萧山国际机场', 'icao': 'ZSHC', 'iata': 'HGH', 'level': '4F', 'region': '华东', 'province': '浙江', 'lat': 30.23609, 'lon': 120.428865, 'elevation': 23, 'city': 'Hangzhou'}, {'name': '南京禄口国际机场', 'icao': 'ZSNJ', 'iata': 'NKG', 'level': '4F', 'region': '华东', 'province': '江苏', 'lat': 31.735032, 'lon': 118.865949, 'elevation': 49, 'city': 'Nanjing'}, {'name': '郑州新郑国际机场', 'icao': 'ZHCC', 'iata': 'CGO', 'level': '4F', 'region': '中南', 'province': '河南', 'lat': 34.526497, 'lon': 113.849165, 'elevation': 495, 'city': 'Zhengzhou'}, {'name': '武汉天河国际机场', 'icao': 'ZHHH', 'iata': 'WUH', 'level': '4F', 'region': '中南', 'province': '湖北', 'lat': 30.774798, 'lon': 114.213723, 'elevation': 113, 'city': 'Wuhan (Huangpi)'}, {'name': '青岛胶东国际机场', 'icao': 'ZSQD', 'iata': 'TAO', 'level': '4F', 'region': '华东', 'province': '山东', 'lat': 36.361953, 'lon': 120.088171, 'elevation': 30, 'city': 'Qingdao (Jiaozhou)'}, {'name': '南宁吴圩国际机场', 'icao': 'ZGNN', 'iata': 'NNG', 'level': '4F', 'region': '中南', 'province': '广西', 'lat': 22.598071, 'lon': 108.181922, 'elevation': 421, 'city': 'Nanning (Jiangnan)'}, {'name': '香港国际机场', 'icao': 'VHHH', 'iata': 'HKG', 'level': '4F', 'region': '港澳台', 'province': '香港', 'lat': 22.31184, 'lon': 113.914862, 'elevation': 28, 'city': 'Hong Kong'}, {'name': '桃园国际机场', 'icao': 'RCTP', 'iata': 'TPE', 'level': '4F', 'region': '港澳台', 'province': '台湾', 'lat': 25.0777, 'lon': 121.233002, 'elevation': 106, 'city': 'Taoyuan'}, {'name': '天津滨海国际机场', 'icao': 'ZBTJ', 'iata': 'TSN', 'level': '4E', 'region': '华北', 'province': '天津', 'lat': 39.124401092499994, 'lon': 117.346000671, 'elevation': 10, 'city': 'Tianjin'}, {'name': '石家庄正定国际机场', 'icao': 'ZBSJ', 'iata': 'SJW', 'level': '4E', 'region': '华北', 'province': '河北', 'lat': 38.280701, 'lon': 114.696999, 'elevation': 233, 'city': 'Shijiazhuang'}, {'name': '太原武宿国际机场', 'icao': 'ZBYN', 'iata': 'TYN', 'level': '4E', 'region': '华北', 'province': '山西', 'lat': 37.746899, 'lon': 112.627998, 'elevation': 2575, 'city': 'Taiyuan'}, {'name': '呼和浩特白塔国际机场', 'icao': 'ZBHH', 'iata': 'HET', 'level': '4E', 'region': '华北', 'province': '内蒙古', 'lat': 40.849658, 'lon': 111.824598, 'elevation': 3556, 'city': 'Hohhot'}, {'name': '鄂尔多斯伊金霍洛国际机场', 'icao': 'ZBDS', 'iata': 'DSN', 'level': '4E', 'region': '华北', 'province': '内蒙古', 'lat': 39.493514, 'lon': 109.8599, 'elevation': 4557, 'city': 'Ordos'}, {'name': '运城关公国际机场', 'icao': 'ZBYC', 'iata': 'YCU', 'level': '4E', 'region': '华北', 'province': '山西', 'lat': 35.117823, 'lon': 111.034023, 'elevation': 1242, 'city': 'Yuncheng (Yanhu)'}, {'name': '沈阳桃仙国际机场', 'icao': 'ZYTX', 'iata': 'SHE', 'level': '4E', 'region': '东北', 'province': '辽宁', 'lat': 41.6398, 'lon': 123.483668, 'elevation': 198, 'city': 'Shenyang'}, {'name': '大连周水子国际机场', 'icao': 'ZYTL', 'iata': 'DLC', 'level': '4E', 'region': '东北', 'province': '辽宁', 'lat': 38.965719, 'lon': 121.538477, 'elevation': 107, 'city': 'Dalian (Ganjingzi)'}, {'name': '长春龙嘉国际机场', 'icao': 'ZYCC', 'iata': 'CGQ', 'level': '4E', 'region': '东北', 'province': '吉林', 'lat': 43.996201, 'lon': 125.684998, 'elevation': 706, 'city': 'Changchun'}, {'name': '哈尔滨太平国际机场', 'icao': 'ZYHB', 'iata': 'HRB', 'level': '4E', 'region': '东北', 'province': '黑龙江', 'lat': 45.623402, 'lon': 126.25, 'elevation': 457, 'city': 'Harbin'}, {'name': '上海虹桥国际机场', 'icao': 'ZSSS', 'iata': 'SHA', 'level': '4E', 'region': '华东', 'province': '上海', 'lat': 31.198104, 'lon': 121.33426, 'elevation': 10, 'city': 'Shanghai (Minhang)'}, {'name': '无锡硕放国际机场', 'icao': 'ZSWX', 'iata': 'WUX', 'level': '4E', 'region': '华东', 'province': '江苏', 'lat': 31.496952, 'lon': 120.43038, 'elevation': 24, 'city': 'Wuxi'}, {'name': '常州奔牛国际机场', 'icao': 'ZSCG', 'iata': 'CZX', 'level': '4E', 'region': '华东', 'province': '江苏', 'lat': 31.920485, 'lon': 119.77546, 'elevation': 33, 'city': 'Changzhou'}, {'name': '南通兴东国际机场', 'icao': 'ZSNT', 'iata': 'NTG', 'level': '4E', 'region': '华东', 'province': '江苏', 'lat': 32.073566, 'lon': 120.980076, 'elevation': 16, 'city': 'Nantong (Tongzhou)'}, {'name': '扬州泰州国际机场', 'icao': 'ZSYA', 'iata': 'YTY', 'level': '4E', 'region': '华东', 'province': '江苏', 'lat': 32.5634, 'lon': 119.7198, 'elevation': 7, 'city': 'Yangzhou'}, {'name': '宁波栎社国际机场', 'icao': 'ZSNB', 'iata': 'NGB', 'level': '4E', 'region': '华东', 'province': '浙江', 'lat': 29.82670021057129, 'lon': 121.46199798583984, 'elevation': 13, 'city': 'Ningbo'}, {'name': '温州龙湾国际机场', 'icao': 'ZSWZ', 'iata': 'WNZ', 'level': '4E', 'region': '华东', 'province': '浙江', 'lat': 27.910572, 'lon': 120.853465, 'elevation': 13, 'city': 'Wenzhou (Longwan)'}, {'name': '合肥新桥国际机场', 'icao': 'ZSOF', 'iata': 'HFE', 'level': '4E', 'region': '华东', 'province': '安徽', 'lat': 31.98779, 'lon': 116.9769, 'elevation': 207, 'city': 'Hefei'}, {'name': '芜湖宣州机场', 'icao': 'ZSWA', 'iata': 'WXA', 'level': '4E', 'region': '华东', 'province': '安徽', 'lat': 31.1045, 'lon': 118.66687, 'elevation': 80, 'city': 'Wuhu'}, {'name': '福州长乐国际机场', 'icao': 'ZSFZ', 'iata': 'FOC', 'level': '4E', 'region': '华东', 'province': '福建', 'lat': 25.929254, 'lon': 119.672524, 'elevation': 46, 'city': 'Fuzhou (Changle)'}, {'name': '厦门高崎国际机场', 'icao': 'ZSAM', 'iata': 'XMN', 'level': '4E', 'region': '华东', 'province': '福建', 'lat': 24.543889, 'lon': 118.127454, 'elevation': 59, 'city': 'Xiamen'}, {'name': '南昌昌北国际机场', 'icao': 'ZSCN', 'iata': 'KHN', 'level': '4E', 'region': '华东', 'province': '江西', 'lat': 28.864815, 'lon': 115.90271, 'elevation': 143, 'city': 'Nanchang'}, {'name': '济南遥墙国际机场', 'icao': 'ZSJN', 'iata': 'TNA', 'level': '4E', 'region': '华东', 'province': '山东', 'lat': 36.857201, 'lon': 117.216003, 'elevation': 76, 'city': 'Jinan (Licheng)'}, {'name': '烟台蓬莱国际机场', 'icao': 'ZSYT', 'iata': 'YNT', 'level': '4E', 'region': '华东', 'province': '山东', 'lat': 37.659724, 'lon': 120.978124, 'elevation': 154, 'city': 'Yantai'}, {'name': '长沙黄花国际机场', 'icao': 'ZGHA', 'iata': 'CSX', 'level': '4E', 'region': '中南', 'province': '湖南', 'lat': 28.189199, 'lon': 113.220001, 'elevation': 217, 'city': 'Changsha (Changsha)'}, {'name': '珠海金湾国际机场', 'icao': 'ZGZH', 'iata': 'ZUH', 'level': '4E', 'region': '中南', 'province': '广东', 'lat': 24.2075, 'lon': 109.390999, 'elevation': 295, 'city': 'Liuzhou (Liujiang)'}, {'name': '揭阳潮汕国际机场', 'icao': 'ZGOW', 'iata': 'SWA', 'level': '4E', 'region': '中南', 'province': '广东', 'lat': 23.552, 'lon': 116.5033, 'elevation': 0, 'city': 'Jieyang (Rongcheng)'}, {'name': '汕头潮南国际机场', 'icao': 'ZGST', 'iata': 'SWA', 'level': '4E', 'region': '中南', 'province': '广东', 'lat': None, 'lon': None, 'elevation': None, 'city': ''}, {'name': '桂林两江国际机场', 'icao': 'ZGKL', 'iata': 'KWL', 'level': '4E', 'region': '中南', 'province': '广西', 'lat': 25.219828, 'lon': 110.039553, 'elevation': 570, 'city': 'Guilin (Lingui)'}, {'name': '海口美兰国际机场', 'icao': 'ZJHK', 'iata': 'HAK', 'level': '4E', 'region': '中南', 'province': '海南', 'lat': 19.9349, 'lon': 110.459, 'elevation': 75, 'city': 'Haikou (Meilan)'}, {'name': '三亚凤凰国际机场', 'icao': 'ZJSY', 'iata': 'SYX', 'level': '4E', 'region': '中南', 'province': '海南', 'lat': 18.3029, 'lon': 109.412003, 'elevation': 92, 'city': 'Sanya (Tianya)'}, {'name': '贵阳龙洞堡国际机场', 'icao': 'ZUGY', 'iata': 'KWE', 'level': '4E', 'region': '西南', 'province': '贵州', 'lat': 26.541805, 'lon': 106.80402, 'elevation': 3736, 'city': 'Guiyang (Nanming)'}, {'name': '拉萨贡嘎国际机场', 'icao': 'ZULS', 'iata': 'LXA', 'level': '4E', 'region': '西南', 'province': '西藏', 'lat': 29.298001, 'lon': 90.911951, 'elevation': 11713, 'city': 'Shannan (Gonggar)'}, {'name': '兰州中川国际机场', 'icao': 'ZLLL', 'iata': 'LHW', 'level': '4E', 'region': '西北', 'province': '甘肃', 'lat': 36.515202, 'lon': 103.620003, 'elevation': 6388, 'city': 'Lanzhou (Yongdeng)'}, {'name': '乌鲁木齐地窝堡国际机场', 'icao': 'ZWUU', 'iata': 'URC', 'level': '4E', 'region': '西北', 'province': '新疆', 'lat': None, 'lon': None, 'elevation': None, 'city': ''}, {'name': '鄂州花湖国际机场', 'icao': 'ZHEC', 'iata': 'EHU', 'level': '4E', 'region': '中南', 'province': '湖北', 'lat': 30.341178, 'lon': 115.03926, 'elevation': 86, 'city': 'Ezhou'}, {'name': '澳门国际机场', 'icao': 'VMMC', 'iata': 'MFM', 'level': '4E', 'region': '港澳台', 'province': '澳门', 'lat': 22.149599, 'lon': 113.592003, 'elevation': 20, 'city': 'Nossa Senhora do Carmo'}, {'name': '台北松山机场', 'icao': 'RCSS', 'iata': 'TSA', 'level': '4E', 'region': '港澳台', 'province': '台湾', 'lat': 25.067244, 'lon': 121.552822, 'elevation': 18, 'city': 'Taipei (Songshan)'}, {'name': '高雄国际机场', 'icao': 'RCKH', 'iata': 'KHH', 'level': '4E', 'region': '港澳台', 'province': '台湾', 'lat': 22.577101, 'lon': 120.349998, 'elevation': 31, 'city': 'Kaohsiung (Xiaogang)'}, {'name': '绵阳南郊机场', 'icao': 'ZUMY', 'iata': 'MIG', 'level': '4D', 'region': '西南', 'province': '四川', 'lat': 31.428101, 'lon': 104.740997, 'elevation': 7874, 'city': 'Mianyang (Fucheng)'}, {'name': '宜宾五粮液国际机场', 'icao': 'ZUYB', 'iata': 'YBP', 'level': '4D', 'region': '西南', 'province': '四川', 'lat': 28.858431, 'lon': 104.526157, 'elevation': 1378, 'city': 'Yibin (Cuiping)'}, {'name': '九寨黄龙机场', 'icao': 'ZUJZ', 'iata': 'JZH', 'level': '4D', 'region': '西南', 'province': '四川', 'lat': 32.853333, 'lon': 103.682222, 'elevation': 11327, 'city': 'Ngawa (Songpan)'}, {'name': '西昌青山国际机场', 'icao': 'ZUXC', 'iata': 'XIC', 'level': '4D', 'region': '西南', 'province': '四川', 'lat': 27.9891, 'lon': 102.183998, 'elevation': 5112, 'city': 'Liangshan (Xichang)'}, {'name': '丽江三义国际机场', 'icao': 'ZPLJ', 'iata': 'LJG', 'level': '4D', 'region': '西南', 'province': '云南', 'lat': 26.677483, 'lon': 100.244944, 'elevation': 7359, 'city': 'Lijiang'}, {'name': '西双版纳嘎洒国际机场', 'icao': 'ZPJH', 'iata': 'JHG', 'level': '4D', 'region': '西南', 'province': '云南', 'lat': 21.974648, 'lon': 100.762224, 'elevation': 1815, 'city': 'Jinghong (Gasa)'}, {'name': '大理凤仪国际机场', 'icao': 'ZPDL', 'iata': 'DLU', 'level': '4D', 'region': '西南', 'province': '云南', 'lat': 25.649401, 'lon': 100.319, 'elevation': 7050, 'city': 'Dali (Xiaguan)'}, {'name': '迪庆香格里拉机场', 'icao': 'ZPDQ', 'iata': 'DIG', 'level': '4D', 'region': '西南', 'province': '云南', 'lat': 27.7936, 'lon': 99.6772, 'elevation': 10761, 'city': 'Diqing (Shangri-La)'}, {'name': '张家界荷花国际机场', 'icao': 'ZGDY', 'iata': 'DYG', 'level': '4D', 'region': '中南', 'province': '湖南', 'lat': 29.104749, 'lon': 110.442786, 'elevation': 8530, 'city': 'Zhangjiajie (Yongding)'}, {'name': '湛江吴川国际机场', 'icao': 'ZGZJ', 'iata': 'ZHA', 'level': '4D', 'region': '中南', 'province': '广东', 'lat': 21.481667, 'lon': 110.590278, 'elevation': 0, 'city': 'Zhanjiang'}, {'name': '泉州晋江国际机场', 'icao': 'ZSQZ', 'iata': 'JJN', 'level': '4D', 'region': '华东', 'province': '福建', 'lat': 24.795855, 'lon': 118.588599, 'elevation': 39, 'city': 'Quanzhou'}, {'name': '黄山屯溪国际机场', 'icao': 'ZSTX', 'iata': 'TXN', 'level': '4D', 'region': '华东', 'province': '安徽', 'lat': 29.733299, 'lon': 118.255997, 'elevation': 0, 'city': 'Huangshan'}, {'name': '赣州黄金国际机场', 'icao': 'ZSGZ', 'iata': 'KOW', 'level': '4D', 'region': '华东', 'province': '江西', 'lat': 25.853333, 'lon': 114.778889, 'elevation': 387, 'city': 'Ganzhou'}, {'name': '威海大水泊国际机场', 'icao': 'ZSWH', 'iata': 'WEH', 'level': '4D', 'region': '华东', 'province': '山东', 'lat': 37.187099, 'lon': 122.228996, 'elevation': 145, 'city': 'Weihai'}, {'name': '临沂启阳国际机场', 'icao': 'ZSLY', 'iata': 'LYI', 'level': '4D', 'region': '华东', 'province': '山东', 'lat': 35.052918, 'lon': 118.411828, 'elevation': 177, 'city': 'Linyi (Hedong)'}, {'name': '延吉朝阳川国际机场', 'icao': 'ZYYJ', 'iata': 'YNJ', 'level': '4D', 'region': '东北', 'province': '吉林', 'lat': 42.8828010559, 'lon': 129.451004028, 'elevation': 624, 'city': 'Yanji'}, {'name': '牡丹江海浪国际机场', 'icao': 'ZYMD', 'iata': 'MDG', 'level': '4D', 'region': '东北', 'province': '黑龙江', 'lat': 44.525172, 'lon': 129.568634, 'elevation': 883, 'city': 'Mudanjiang'}, {'name': '白山长白山机场', 'icao': 'ZYBS', 'iata': 'NBS', 'level': '4D', 'region': '东北', 'province': '吉林', 'lat': 42.066944, 'lon': 127.602222, 'elevation': 2874, 'city': 'Baishan'}, {'name': '台中清泉岗机场', 'icao': 'RCMQ', 'iata': 'RMQ', 'level': '4D', 'region': '港澳台', 'province': '台湾', 'lat': 24.2647, 'lon': 120.621002, 'elevation': 663, 'city': 'Taichung (Qingshui)'}]
CHY_AIRPORTS.append({'name':'大阪关西国际机场','icao':'RJBB','iata':'KIX','level':'4F','region':'东北亚','province':'大阪府','lat':34.434722,'lon':135.244444,'elevation':17,'city':'Osaka'})

CHY_AIRCRAFT = [{'mfr': '中国商飞 COMAC', 'name': 'C909（ARJ21）', 'cap': '两舱78座 / 全经济90-97座', 'range': '标准2225km，增程3700km', 'desc': '我国首款自主适航支线客机，尾部双发布局，短距起降能力极强，适配高原、高寒、支线机场。', 'routes': '国内支线、高原短途、省区通勤航线'}, {'mfr': '中国商飞 COMAC', 'name': 'C919', 'cap': '混合158座 / 全经济169-192座', 'range': '标准4075km，最大5555km', 'desc': '国产自主知识产权干线客机，对标空客A320neo、波音737MAX，搭载LEAP-1C发动机。', 'routes': '国内干线、东亚/东南亚中短途国际航线'}, {'mfr': '中国商飞 COMAC', 'name': 'C929（在研）', 'cap': '三舱标准280座', 'range': '12000km', 'desc': '国产首款洲际宽体客机，对标空客A350、波音787，预计2030年前后首飞交付。', 'routes': '洲际超长跨洋航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A220-100 / A220-300', 'cap': '100-150座', 'range': '6200-6350km', 'desc': '空客收购庞巴迪后推出的小型干线机，2+3布局无中间座，舒适度接近宽体。', 'routes': '短途支线、中短程国际航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A319ceo / A319neo', 'cap': '124-156座', 'range': '6950km', 'desc': '短机身高灵活性机型，国内大量用于高原进藏航线。', 'routes': '高原进藏航线、短途国际航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A320ceo / A320neo', 'cap': '150-180座', 'range': '6400km', 'desc': '世界首款电传操纵民用客机，国内干线主力机型，燃油效率高。', 'routes': '国内干线、中短途国际航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A321ceo / A321neo', 'cap': '180-240座', 'range': '7400km（XLR 8700km）', 'desc': 'A320最长机身，A321XLR是全球唯一可跨大西洋的单通道客机。', 'routes': '高流量干线、跨大西洋航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A330-200 / A330-900neo', 'cap': '260-300座', 'range': '12500-13300km', 'desc': '经典双通道宽体客机，A330neo换装罗罗Trent 7000发动机，运营经济性优秀。', 'routes': '中长途国际航线、洲际航线'}, {'mfr': '空中客车 AIRBUS', 'name': 'A350-900 / A350-1000', 'cap': '300-369座', 'range': '15000-16100km', 'desc': '空客新一代宽体旗舰，大量碳纤维复合材料，超长航程与高舒适度。', 'routes': '洲际超长航线'}, {'mfr': '波音 BOEING', 'name': 'B737-700 / B737-800', 'cap': '126-189座', 'range': '5400-5765km', 'desc': '波音737NG系列，全球最畅销窄体客机之一，国内干线大量运营。', 'routes': '国内干线、中短途国际航线'}, {'mfr': '波音 BOEING', 'name': 'B737 MAX 8 / MAX 9', 'cap': '178-193座', 'range': '6570-6570km', 'desc': '737最新改型，换装CFM LEAP-1B发动机，燃油消耗降低约14%。', 'routes': '国内干线、中短程国际航线'}, {'mfr': '波音 BOEING', 'name': 'B787-8 / B787-9 / B787-10', 'cap': '242-336座', 'range': '11900-14100km', 'desc': '梦想客机系列，大量复合材料与电传操纵，客舱湿度与舷窗体验出色。', 'routes': '中远程国际、洲际航线'}, {'mfr': '波音 BOEING', 'name': 'B777-300ER / B777-9', 'cap': '350-426座', 'range': '13650-15700km', 'desc': '双发宽体远程主力，GE90发动机推力强劲；B777-9为最新一代。', 'routes': '洲际超长航线、高密度干线'}, {'mfr': '巴航工业 EMBRAER', 'name': 'E190 / E195-E2', 'cap': '100-146座', 'range': '4500-4800km', 'desc': '巴西航空工业E-Jet系列支线客机，经济性好，适合中小城市航线。', 'routes': '支线航线、二三线城市通勤'}, {'mfr': '庞巴迪 / 三菱', 'name': 'CRJ900', 'cap': '76-90座', 'range': '2956km', 'desc': '经典支线喷气客机，后置双发，运营成本低。', 'routes': '短途支线航线'}]
CHY_KNOWLEDGE = [{'id': 'kb_ebf74abf1bfa1aff8b', 'title': '大风来袭，这份提示单请收好！', 'source': '天津应急', 'category': '自然灾害', 'tags': ['大风'], 'summary': '图文简介： 大风来袭，如何安全居家？如何谨慎出行？如何识别风险？', 'publishDate': '2025-04-10', 'link': 'https://cloud.kepuchina.cn/newSearch/imgText?id=7309757383160881152', 'intro': '图文简介： 大风来袭，如何安全居家？如何谨慎出行？如何识别风险？', 'sections': [{'heading': '正文', 'paragraphs': ['图文简介： 大风来袭，如何安全居家？如何谨慎出行？如何识别风险？', '![1744286941478.png](/uploads/1795957258962_05ac2766.png)', '来源: 天津应急']}], 'imageUrl': '/uploads/1795958295434_e59596ab.png', 'notice': '测试', 'bannerUrl': '/uploads/1797568515752_2690a61d.jpg', 'bannerLink': '', 'bannerText': '仓颉 Three.cj 项目与您相约北京', 'createdAt': 1795957286294, 'updatedAt': 1797568523130}, {'id': 'kb_f5bee0755eae0bd556', 'title': '发洪水时如何自救', 'source': '中华人民共和国应急管理部', 'category': '自然灾害', 'tags': ['洪水'], 'summary': '发洪水时如何自救', 'publishDate': '2019-04-01 11:14', 'link': 'https://www.mem.gov.cn/kp/zrzh/201904/t20190401_366129.shtml', 'intro': '', 'sections': [{'heading': '正文', 'paragraphs': ['遭遇水灾该如何逃生是我们要了解的常识知识。天灾人祸都是无法预料的，只有生活中注意健康意识，增加自我保护能力才能阻止一切的发生。洪水是可怕的自然灾害之一，当发生洪水的时候一定不要过于紧张，寻找身边一切可能自求的工具。那么发洪水时如何自救呢？今天了解一下这一自然灾害安全小知识。', '发洪水时如何自救', '1、受到洪水威胁，如果时间充裕，应按照预定路线，有组织地向山坡、高地等处转移；在措手不及，已经受到洪水包围的情况下，要尽可能利用船只、木排、门板、木床等，做水上转移。', '2、洪水来得太快，已经来不及转移时，要立即爬上屋顶、楼房高屋、大树、高墙，做暂时避险，等待援救，不要单身游水转移。', '3、在山区，如果连降大雨，用容易暴发山洪。遇到这种情况，应该注意避免渡河，以防止被山洪冲走，还要注意防止山体滑坡、滚石、泥石流的伤害。', '4、发现高压线铁塔倾倒、电线低垂或断折；要远离避险，不可触摸或接近，防止触电。', '5、洪水过后，要服用预防流行病的药物，做好卫生防疫工作，避免发生传染病。']}], 'imageUrl': '', 'notice': '', 'bannerUrl': '', 'bannerLink': '', 'bannerText': '', 'createdAt': 1795439665945, 'updatedAt': 1795439665945}]


# ==========================================================================
# 页面模板
# ==========================================================================

LK_INTRO = "范例航线：上海浦东国际机场（ZSPD）— 北京首都国际机场（ZBAA）。航路里程 643 海里，浦东机场 17L 起飞，首都机场 36R 落地。C = Controller（管制员），P = Pilot（飞行员）。"
LK_SECTIONS = [{"title": "1、申请停机位", "items": [{"t": "dlg", "spk": "P", "zh": "浦东地面，晚上好，东方 123，机型波音 767，申请停机位。", "en": "Pudong GND, Good evening,CES123,Boeing767,request stand."}, {"t": "dlg", "spk": "C", "zh": "东方 123，浦东地面，停机位廊桥 205。", "en": "CES123, GND, Stand/spot/bay/gate/parking bay 205."}, {"t": "note", "text": "站调席位发放停机位时，须使用中文，严禁使用“ GATE xxxx ”\"PARKINGxxxx\"等英文。机组收到机位、航线后，直接联系放行。"}, {"t": "dlg", "spk": "P", "zh": "停机位廊桥 205 号，东方 123。", "en": "Bay 205,CES123."}]}, {"title": "2、申请放行", "items": [{"t": "dlg", "spk": "P", "zh": "浦东放行，晚上好，东方 123，停机位廊桥 205 号，机型波音 767，通波ALFA 已抄收，申请放行至北京。", "en": "Pudong DEL , Good evening,CES123, stand 205,boeing767,I have information A, request IFR clearance to Beijing."}, {"t": "note", "text": "联系放行时，首先你需要告诉管制你在哪儿（机位），你的机型，你是否抄收机场情报通波（包含起飞使用跑道，起始上升高度，标准离场程序，离场频率及气象信息；抄收机场 ATIS 情报通波，以及你要到哪儿去（目的地）。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，浦东放行，许可放行至北京，按计划航路飞行，预计使用跑道17L，起始高度 900 米，修正海压 1012，PIKAS11 号离场，离场频率 126.65,应答机 5001。", "en": "CES123, DEL, cleared to Beijing via flight planned route, expect runway17L,initial climb900m on QNH1012, PIKAS11 departure, departure frequency 126.65,squawk 5001."}, {"t": "note", "text": "放行许可里必须包含许可放行至某个目的地和使用计划航路，使用跑道，起始高度，离场程序，离场频率以及应答机编码。"}, {"t": "dlg", "spk": "P", "zh": "许可放行至北京，按计划航路飞行，预计使用跑道 17L，起始高度 900 米，修正海压 1012，PIKAS11 号离场，离场频率 126.65，应答机 5001，东方 123。", "en": "cleared to Beijing via flight planned route, expect runway 17L,initial climb 900m on QNH1012,PIKAS11 departure, departure frequency 126.65,squawk 5001,CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，复诵正确，地面准备好叫。", "en": "CES123,readback is correct, call when ready (for GND)."}, {"t": "dlg", "spk": "P", "zh": "东方 123，地面准备好了。", "en": "CES123,ready for GND."}, {"t": "dlg", "spk": "C", "zh": "东方 123，联系地面 121.8，再见。", "en": "CES123,contact GND on 121.8,goodday."}, {"t": "dlg", "spk": "P", "zh": "联系地面 121.8，再见，东方 123。", "en": "Contact GND on 121.8, Good day, CES123."}]}, {"title": "3、申请推出开车及滑行", "items": [{"t": "dlg", "spk": "P", "zh": "浦东地面，晚上好，东方 123，停机位廊桥 205，地面已准备好，请求推出开车。", "en": "Pudong GND, good evening, CES123, parking Bay 205, ready for GND, request pushback and startup."}, {"t": "note", "text": "机组在联系地面时，须告知管制员你在哪儿（机位），向地面管制席位告知你地面已经准备好了，最后说你的请求（推出开车）。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，浦东地面，可以推出开车，机头朝北。", "en": "CES123,GND,pushback and startup approved, face to north."}, {"t": "note", "text": "机头朝向只有四个方向，即东、南、西、北。东北靠东，就说机头朝东；东北靠北，就说机头朝北，东南、西北、西南方法相同。"}, {"t": "dlg", "spk": "P", "zh": "可以推开，机头朝北，东方 123。", "en": "pushback and startup approved, face to north,CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，推出开车完毕，请求滑出。", "en": "CES123,pushback and startup completed, request taxi (out)."}, {"t": "dlg", "spk": "C", "zh": "东方 123，延滑行道 BRAVO3、ALFA、ALFA12，跑道 17L。", "en": "CES123,Taxi via B3,A,A12 to runway 17L."}, {"t": "note", "text": "注意不要再使用“XX 跑道外等待”，直接给出滑行道和跑道号就可以了。"}, {"t": "dlg", "spk": "P", "zh": "延滑行道 BRAVO3、ALFA、ALFA12，跑道 17L，东方 123。", "en": "Taxi via B3,A,A12 to runway 17L,CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，联系塔台 118.6，再见。", "en": "CES123,contact TWR on 118.6, good day."}]}, {"title": "4、进入跑道起飞", "items": [{"t": "dlg", "spk": "P", "zh": "浦东塔台，晚上好，东方 123，17 左外等待（17 左等待点）。", "en": "Pudong TWR, good evening, CES123, holding short of runway 17L/approach holding point A12."}, {"t": "dlg", "spk": "C", "zh": "东方 123，浦东塔台，五边有落地飞机（五边有交通），跑道 17L 外继续等待。", "en": "CES123, TWR, landing traffic on final, hold short of runway 17L."}, {"t": "dlg", "spk": "P", "zh": "继续等待，东方 123。", "en": "holding short,CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，进跑道 17 左。", "en": "CES123, line up runway 17L."}, {"t": "dlg", "spk": "P", "zh": "进跑道 17 左，东方 123。", "en": "Line up runway 17L, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，尾流间隔，起飞稍等。", "en": "CES123, takeoff standby due to wake turbulence separation."}, {"t": "note", "text": "机组知道前机刚起飞，就不要再向塔台管制席位申请起飞了，如果你发现自己在跑道上等待时间超过 3 分钟，可以询问塔台管制：“东方 123，地面检查好了，可以起飞了吗？”"}, {"t": "dlg", "spk": "P", "zh": "收到，东方 123。", "en": "Roger, standby, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，地面风 050，03 米每秒，跑道 17 左，可以起飞。", "en": "CES123, wind 050 at 3,runway 17L, cleared for takeoff."}, {"t": "note", "text": "发放起飞许可的用语顺序应该为：地面风向风速、跑道号、起飞许可。如修正海平面气压值有变化，在地面风向风速后面加上修正海平面气压值。如果五边和起飞交通流量比较大的时候，可以在起飞许可后面加上：离地后脱波（联系进近XXX.XX），由于机场 ATIS 情报通波中，有离场频率，所以括号里的内容可以省略。"}, {"t": "dlg", "spk": "P", "zh": "可以起飞，东方 123。", "en": "Cleared for takeoff, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，离地了。", "en": "CES123, airborne now."}, {"t": "dlg", "spk": "C", "zh": "东方 123，联系进近 125.4，再见。", "en": "CES123, contact approach 125.4, good day."}, {"t": "dlg", "spk": "P", "zh": "联系上海进近 125.4，再见，东方 123。", "en": "Contact shanghai approach 125.4, good day, CES123."}, {"t": "sub", "text": "补充：（短跑道起飞）"}, {"t": "dlg", "spk": "C", "zh": "东方 123，证实 P6 进跑道起飞有没有问题。", "en": "CES123, confirm you can line up runway 17L by P6 and make an intersection takeoff."}, {"t": "dlg", "spk": "P", "zh": "P6 进跑道起飞可以，东方 123。", "en": "affirmative, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，P6 等待点等待，跑道 17L 起飞可用长度 3200 米。", "en": "CES123, Hold short of runway 17L at P6, 3200m is available for takeoff."}, {"t": "dlg", "spk": "P", "zh": "P6 等待点等待，抄收了，东方 123。", "en": "holding short at P6, roger, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，进跑道 17L，跑道起飞可用长度 3200 米。", "en": "CES123, line up runway 17L, 3200m is available for takeoff."}, {"t": "dlg", "spk": "P", "zh": "进跑道 17L，东方 123。", "en": "Line up runway 17L, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，地面风 050，03 米每秒，跑道 17 左，可以起飞。", "en": "CES123, wind 050 at 3, runway 17L, cleared for takeoff."}, {"t": "dlg", "spk": "P", "zh": "可以起飞，东方 123。", "en": "cleared for takeoff, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，离地了。", "en": "CES123, airborne now."}, {"t": "dlg", "spk": "C", "zh": "东方 123，联系进近 125.4，再见。", "en": "CES123, contact approach 125.4, good day."}, {"t": "dlg", "spk": "P", "zh": "联系上海进近 125.4，再见，东方 123。", "en": "Contact shanghai approach 125.4, good day, CES123."}]}, {"title": "5、离场部分", "items": [{"t": "dlg", "spk": "P", "zh": "上海进近，晚上好，东方 123，跑道 17L，起飞了，正在上升至 600 米。", "en": "Shanghai approach, good evening, CES123, runway 17L, airborne, climbing to 600m."}, {"t": "note", "text": "联系进近（离港）时，你须告知管制现在的高度情况，多跑道运行的机场，航空器起飞应报告起飞跑道编号。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，上海，雷达识别了，PIKAS11 号离场，继续上升至修正海压 2400米保持，修正海压 1012。", "en": "CES123, Shanghai, radar identified, PIKAS11 departure, further climb and maintain 2400m on QNH1012."}, {"t": "note", "text": "管制员应注意虽然标准离场程序在 ATIS 和放行许可信息里都包含到了，但是对于这样重要的信息，需要管制员再次重复告知一遍。与机组首次联系时，叫上升修压高度，后面必须加上当前机场的修压值，其后的修压高度在修压值无变化的情况下，全部省略。"}, {"t": "dlg", "spk": "P", "zh": "PIKAS11，上升至 2400 米，修正海压 1012，东方 123。", "en": "PIKAS11, climb to 2400m on QNH 1012, CES123."}, {"t": "note", "text": "管制员未叫机组高度保持报告的情况，无特殊情况，机组一律不报告高度保持。除非自己觉得保持一个高度太久或者觉得自己应该上高或下高的情况，可以询问管制员：“东方 123，高度修压 2400 保持了，证实是否继续上升（下降）高度”"}, {"t": "dlg", "spk": "C", "zh": "东方 123，上升标压 3600 米保持。", "en": "CES123, Climb and maintain 3600m on standard."}, {"t": "note", "text": "首次叫上升至标准大气压高度时，一定要在高度值前加上“标压”或者“标准气压”。"}, {"t": "dlg", "spk": "P", "zh": "上 3600，东方 123。", "en": "Climb to 3600m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，继续上升 6000 米保持", "en": "CES123, further climb and maintain 6000m."}, {"t": "dlg", "spk": "P", "zh": "上 6000，东方 123。", "en": "Climb to 6000m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，联系上海 125.95，再见了。", "en": "CES123, contact Shanghai on 125.95, good day."}, {"t": "dlg", "spk": "P", "zh": "联系 125.95，再见了，东方 123。", "en": "contact 125.95, good day, CES123."}, {"t": "sub", "text": "直飞程序"}, {"t": "note", "text": "请各位机组一定要认真看进离场航图，把每个地位点、导航台的名称和位置以及限制高度等信息搞清楚，才能实现直飞程序。不要总是叫直飞时，都需要管制员给出具体航向，航向是有误差的，这种误差根据管制员的航向给定技术的高低不同，如果管制员叫直飞的话，你可以自己调整飞向指定地点。"}, {"t": "dlg", "spk": "P", "zh": "上海进近，晚上好，东方 123，跑道 17L 起飞了吗，高度正在上升至 600米，听您指挥了。", "en": "Shanghai approach, good evening, CES123, airborne from 17L, climbing to 600m, with you."}, {"t": "dlg", "spk": "C", "zh": "东方 123，上海，雷达识别了，右转直飞九亭，继续上升至修压 2400 保持，修正海压 1012。", "en": "CES123, Shanghai, radar identified, turn right direct to JTN, further climb and maintain 2400m on QNH1012."}, {"t": "dlg", "spk": "P", "zh": "右转飞九亭，上 2400，修压 1012，东方 123。", "en": "Turn right direct to JTN, further climb and maintain 2400m on QNH1012，CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，右转直飞 PIKAS，上 3600 标压保持。", "en": "CES123, turn right proceed direct to PIKAS, Climb and maintain 3600m on standard."}, {"t": "dlg", "spk": "P", "zh": "飞 PIKAS，上 3600，东方 123。", "en": "Direct to PIKAS, climb to 3600m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，上至 6000 米保持报告。", "en": "CES123, Climb to 6000m, report when reaching."}, {"t": "dlg", "spk": "P", "zh": "上 6000 保持报，东方 123。", "en": "Climbing to 6000m, report reaching, CES123."}]}, {"title": "6、区调部分", "items": [{"t": "dlg", "spk": "P", "zh": "上海区调，晚上好，东方 123，高度 6000 米，应答机 5001，听你指挥了。", "en": "Shanghai CTR, good evening, CES123, Maintain 6000m, squawk 5001, with you."}, {"t": "note", "text": "联系区调，你需要告知现在保持的高度或者是现在正在上升即将保持的高度，以及应答机编码（二次雷达识别码）。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，上海，雷达看到了。", "en": "CES123, Shanghai, radar identified."}, {"t": "note", "text": "[雷达识别了]和[雷达看到了]可以通用。"}, {"t": "dlg", "spk": "P", "zh": "东方 123。", "en": "CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，上标压 7800 米。", "en": "CES123, Climb to 7800m on standard."}, {"t": "dlg", "spk": "P", "zh": "7800，东方 123。", "en": "7800m,CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，上 10400 米，自主领航。", "en": "CES123, climb to 10400m, follow own navigation."}, {"t": "dlg", "spk": "P", "zh": "上 10400 米，自主领航，东方 123。", "en": "Climb to 10400m, follow own navigation, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持 104，联系上海 132.75，再见。", "en": "CES123, maintain 10400m, contact Shanghai 132.75,good day."}, {"t": "dlg", "spk": "P", "zh": "联系区调 132.75，再见了，东方 123。", "en": "Contact CTR on 132.75, good day, CES123."}, {"t": "dlg", "spk": "P", "zh": "区调，东方 123，高度 104，应答机 5001，听你指挥了。", "en": "CTR, CES123, maintaining 10400m, squawk 5001, with you."}, {"t": "note", "text": "凡是米制高度上万的，一般省略为万千百，10400 米读作妖洞四。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，上海，报告当前位置。", "en": "CES123, Shanghai, verify your present position."}, {"t": "dlg", "spk": "P", "zh": "过 P43，10 海里，东方 123。", "en": "10nm over P43, CES123."}, {"t": "note", "text": "当管制员无法确定机组当前位置的时候，会要求机组证实当前位置，这时机组应该选择自己最靠近的定位点或导航台并报告过（距）此点位点或导航台距离（单位为海里或公里）。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，雷达识别了。", "en": "CES123, Radar identified."}, {"t": "dlg", "spk": "P", "zh": "收到，东方 123。", "en": "Roger, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，证实表速。", "en": "CES123, confirm speed."}, {"t": "note", "text": "一律取消[报告表速]的说法，不代表这种说法是错误的，因为通过实践[报告表速]容易引起机组误听为[大表速]，所以一律使用[证实表速]。"}, {"t": "dlg", "spk": "P", "zh": "表速 300，东方 123。", "en": "300 knots, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，航路间隔，调速 280。", "en": "CES123, reduce speed to 280 knots due to enroute separation."}, {"t": "dlg", "spk": "P", "zh": "调速 280，东方 123。", "en": "reduce speed to 280 knots, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，UDINO 联系济南 125.7，再见。", "en": "CES123, contact Jinan on 125.7 when reaching UDINO, good day."}, {"t": "dlg", "spk": "P", "zh": "125.7，谢谢指挥，再见了，东方 123。", "en": "125.7, thankyou for your control, good day, CES123."}, {"t": "dlg", "spk": "P", "zh": "济南，东方 123，高度 104，应答机 5001，过 UDINO。", "en": "Jinan, CES123, maintaining 10400m, squawk 5001, over UDINO."}, {"t": "dlg", "spk": "C", "zh": "东方 123，济南，雷达看到了，航路间隔，下降至 9800 米，尽快下。", "en": "CES123, Jinan, radar contact, expedite descend to 9800m due to enroute separation."}, {"t": "dlg", "spk": "P", "zh": "下 9800，东方 123。", "en": "descend to 9800m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，向右偏置 3 海里。", "en": "CES123, right track of route, 3 miles offset."}, {"t": "dlg", "spk": "P", "zh": "向右偏置 3 海里，东方 123。", "en": "Right track of route,3 miles offset, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，调速 310，超越高高度前机 B737 报告。", "en": "CES123, speed 310 knots, overtake the B737 ahead, high altitude."}, {"t": "note", "text": "有时纵向间隔调配比较困难时，管制员会指示后机超越前机，以下内容是超越程序。"}, {"t": "dlg", "spk": "P", "zh": "调速 310，超越前机，收到，东方 123。", "en": "310 knots, overtake the traffic ahead, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，已超越前机。", "en": "CES123, overtaken and passed the B737."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持高度，自主领航。", "en": "CES123, maintain present level, follow own navigation."}, {"t": "dlg", "spk": "P", "zh": "保持高度，自主领航，东方 123。", "en": "Maintaining present level, follow your own navigation, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持 9800，联系北京 134.05，再见。", "en": "CES123, maintain 9800m, contact Beijing 134.05, good day."}, {"t": "dlg", "spk": "P", "zh": "134.05，再见，东方 123。", "en": "134.05, good day, CES123."}, {"t": "dlg", "spk": "P", "zh": "北京区调，晚上好，东方 123，高度 9800，应答机 5001，听你的了。", "en": "Beijing CTR, good evening, CES123, 9800m, squawk 5001, with you."}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京，雷达识别了。", "en": "CES123, Beijing, radar contact."}, {"t": "dlg", "spk": "P", "zh": "东方 123。", "en": "CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，启用偏置，左转飞大王庄。", "en": "CES123, turn left offset, proceed direct to VYK."}, {"t": "dlg", "spk": "P", "zh": "左转飞大王庄，东方 123。", "en": "Direct to VYK, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京。", "en": "CES123, Beijing."}, {"t": "dlg", "spk": "P", "zh": "区调，东方 123，请讲。", "en": "CTR, CES123, go ahead."}, {"t": "dlg", "spk": "C", "zh": "东方 123，前方 10 海里，空客 320 低高度，预计 1 分钟相遇。", "en": "CES123, traffic A320 from 10nm, low level, opposite direction, expect converging in 1 minute."}, {"t": "note", "text": "在我们大型活动过程中，会遇到相对或者交叉的飞行，管制员应该在两架航空器相遇前至少 1 分钟告知机组相遇情况，内容应包括：距离、对方高度（高高度、低高度）及预计相遇时间。"}, {"t": "dlg", "spk": "P", "zh": "TCAS 上看到了，东方 123。", "en": "traffic in sight on my TCAS, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，目视相遇过去了报告。", "en": "CES123, report when traffic passed clear in sight."}, {"t": "dlg", "spk": "P", "zh": "收到，东方 123。", "en": "Roger, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，目视相遇飞机过去了，无影响，请求继续上升高度。", "en": "CES123, traffic passed in sight,，request continue climbing."}, {"t": "note", "text": "机组再目视或通过 TCAS 上看到相遇飞机过去了，应向管制员报告。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，可以上升至 104。", "en": "CES123, climb to 10400m."}, {"t": "dlg", "spk": "P", "zh": "上 104，东方 123。", "en": "Climb to 10400m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持 104，有相对。", "en": "CES123, maintain 10400m, traffic from opposite direction."}, {"t": "dlg", "spk": "P", "zh": "保持 104，东方 123。", "en": "Maintaining 10400m, CES123"}, {"t": "dlg", "spk": "C", "zh": "东方 123，下标压 7800 米。", "en": "CES123, descend to 7800m on standard."}, {"t": "dlg", "spk": "P", "zh": "下 7800，东方 123。", "en": "Descend to 7800m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，继续下 6000 米保持报告。", "en": "CES123, further descend and maintain 6000m, report when maintaining."}, {"t": "dlg", "spk": "P", "zh": "6000 保持报，东方 123。", "en": "Report when maintaining 6000m."}, {"t": "dlg", "spk": "P", "zh": "东方 123，保持 6000 了。", "en": "CES123, maintaining 6000m."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持 6000，联系北京区调 128.1，再见了。", "en": "CES123, maintain 6000m, contact Beijing 128.1, good day."}, {"t": "dlg", "spk": "P", "zh": "128.1,再见，东方 123。", "en": "128.1，good day, CES123."}, {"t": "dlg", "spk": "P", "zh": "北京区调，晚上好，东方 123，高度 6000，应答机 5001。", "en": "Beijing CTR, good evening, CES123, 6000m, squawk 5001."}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京，雷达看到了，继续下降至标准气压 4200 米保持。", "en": "CES123, Beijing, radar contact, continue descend and maintain 4200m on standard."}, {"t": "dlg", "spk": "P", "zh": "下四两，东方 123。", "en": "Descend to 4200m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，证实下降率。", "en": "CES123, confirm descending rate."}, {"t": "dlg", "spk": "P", "zh": "下降率 1500，东方 123。", "en": "1500(feet per minute), CES123."}, {"t": "note", "text": "一般民用 C、D、E 类航空器在执行航班任务的时候一般下降率保持在 1500-2000 之间，大下降率保持在 2100-3000，在飞行过程中，下降率不应过小，更不应过大。除非管制员要求小下降率或大下降率，正确情况下降率应保持在 1500-2000。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，下降率不小于 1800，尽快下 4200。", "en": "CES123, not less than 1800feet per minute, expedite descend to 4200m."}, {"t": "dlg", "spk": "P", "zh": "不小于 1800，收到，东方 123。", "en": "not less than 1800feet per minute, roger, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持 4200，联系北京进近 120.6，再见了。", "en": "CES123, maintain 4200m, contact Beijing approach 120.6, good day."}, {"t": "dlg", "spk": "P", "zh": "联系北京 120.6，谢谢指挥，再见，东方 123。", "en": "Contact Beijing 120.6, thank you for your control, good day, CES123."}]}, {"title": "7、进近部分", "items": [{"t": "dlg", "spk": "P", "zh": "北京进近，晚上好，东方 123，高度 4200，收到通波 HOTEL，听您指挥了。", "en": "Beijing approach, good evening, CES123, maintaining 4200m, I have information H, with you."}, {"t": "note", "text": "联系进近（进港）时，与联系进近（离港）的方法一样，高度、证实通波。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京，雷达已识别，大王庄 01 号进场，跑道 36R，下标压 3600保持。", "en": "CES123, Beijing, radar contact, VYK01 arrival, runway 36R, descend and maintain 3600m on standard."}, {"t": "dlg", "spk": "P", "zh": "大王庄 01，跑道 36R，下 3600，东方 123。", "en": "VYK01 arrival, runway 36R, descend to 3600m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，继续下修压两四洞洞保持，修压 1008。", "en": "CES123, continue descend and maintain 2400m on QNH1008."}, {"t": "note", "text": "在高度的读法上，3600 以下的高度应读为：3600-三千六（百米）、3300-三千三、3000-三千（米）、2700-两拐或者两拐洞洞、2400-两四或者两四洞洞或者两千四、2100-两妖或者两妖洞洞、1800-妖八或者妖八洞洞、1500-妖五或者妖五洞洞、1200-妖两或者妖两洞洞、900-九百、600-六百。"}, {"t": "dlg", "spk": "P", "zh": "下修压两四，修压 1008，东方 123。", "en": "Continue descend to 2400m on QNH1008, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持两四，联系五边 119。", "en": "CES123, maintain 2400m, contact final on 119."}, {"t": "dlg", "spk": "P", "zh": "五边 119，再见，东方 123。", "en": "Final 119, good day, CES123."}, {"t": "dlg", "spk": "P", "zh": "北京五边，东方 123，高度修压两四，听你指挥了。", "en": "Beijing final, CES123, maintaining 2400m, with you."}, {"t": "note", "text": "五边席位是北京进近管制区内一个特别设置的席位，它的管制范围是以机场为圆心半径 30 海里的范围，高度 2400 米或 2700 以下。大家做了解就可以了。"}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京五边，下 1800 保持，修压 1008。", "en": "CES123, Beijing final, descend and maintain 1800m on QNH1008."}, {"t": "dlg", "spk": "P", "zh": "下妖八，修压 1008，东方 123。", "en": "Descend to 1800m on QNH1008, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，左转 290，雷达引导间隔。", "en": "CES123, turn left heading 290, radar vector for spacing."}, {"t": "dlg", "spk": "P", "zh": "左转 290，东方 123。", "en": "Turn left heading 290, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，调速 200。", "en": "CES123, reduce speed to 200 knots."}, {"t": "dlg", "spk": "P", "zh": "调速两洞洞，东方 123。", "en": "speed 200 knots, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，下 1200 保持。", "en": "CES123, descend and maintain 1200m."}, {"t": "dlg", "spk": "P", "zh": "干扰了，证实下妖两，东方 123。（请重复一遍）", "en": "radio interference, confirm 1200m, CES123. (Say again please)"}, {"t": "note", "text": "如果由于无线电干扰未听清管制员的指令，可以证实，但请不要使用[没听清，请复述一遍]，只有管制员要求机组复诵指令的，机组是没权力让管制员复诵的，如果完全没听清，就使用[干扰了，请重复一遍]。."}, {"t": "dlg", "spk": "C", "zh": "东方 123，正确，下妖两洞洞保持。", "en": "CES123, affirm, descend and maintain 1200m."}, {"t": "dlg", "spk": "P", "zh": "收到，下 1200，东方 123。", "en": "Roger, descend to 1200m, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，调速 180 保持到接地点 10 海里。", "en": "CES123, reduce speed to 180 knots and maintain speed onto 10nm from touchdown."}, {"t": "dlg", "spk": "P", "zh": "调速 180 保持到 10 海里，东方 123。", "en": "Roger, maintain 180 knots onto 10nm from touchdown, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，一点钟方位，距离 10 公里，高度 900 下降，切五边的是降落 01号跑道的。", "en": "CES123, traffic at 1 o'clock, 10km, 900m descending, approaching for runway 01."}, {"t": "dlg", "spk": "P", "zh": "目视了，东方 123。", "en": "Traffic in sight, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，与他保持目视间隔，雷达显示短时冲突。", "en": "CES123，maintain visual separation, radar traffic."}, {"t": "dlg", "spk": "P", "zh": "收到，东方 123。", "en": "Roger, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，航向 340，可以建立 36R 航向道。", "en": "CES123, fly heading 340, cleared to intersect runway 36R localizer."}, {"t": "dlg", "spk": "P", "zh": "航向 340，建立 36R 航向道，东方 123。", "en": "Fly heading 340, cleared to intersect runway 36R localizer, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，跑道 36R 航向道建立。", "en": "CES123, runway 36R localizer established."}, {"t": "dlg", "spk": "C", "zh": "东方 123，收到。", "en": "CES123，roger."}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持幺两，建立下滑道，可以盲降进近 36R。", "en": "CES123, maintain 1200m onto glide path, cleared ILS runway 36R approach."}, {"t": "dlg", "spk": "P", "zh": "保持幺两，建立下滑道，可以盲降进近 36R，东方 123。", "en": "maintain 1200m onto glide path, cleared ILS runway 36R approach， CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，可以正常调速，联系塔台 124.3，再见。", "en": "CES123, cancel speed restriction, contact TWR on 124.3, good day."}, {"t": "dlg", "spk": "P", "zh": "联系塔台 1243，再见，CES123。", "en": "Contact TWR on 1243, good day, CES123."}, {"t": "sub", "text": "一般情况"}, {"t": "dlg", "spk": "C", "zh": "东方 123，保持航向 340，盲降进近 36R，航道报。", "en": "CES123, maintain heading 340, cleared ILS runway 36R approach, report localizer."}, {"t": "note", "text": "叫[建立盲降，航道报告]的用语还可以为：[可以建立 36R 航道报] 、[建立 36R盲降，航道报]。"}, {"t": "dlg", "spk": "P", "zh": "航向 340，可以建立 36R 盲降，航道报，东方 123。", "en": "heading 340, cleared ILS runway 36R approach, report localizer, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，36R 航道建立。", "en": "CES123, 36R localizer."}, {"t": "dlg", "spk": "C", "zh": "东方 123，继续进近，雷达服务终止，联系塔台 118.5，再见了。", "en": "CES123, continue approach, radar service terminated, contact tower 118.5, good day."}, {"t": "note", "text": "进近管制员的服务终止，并不是航空器建立盲降航向道就完结了，一点要向机组说明继续进近，此时雷达服务终止了，叫联系塔台。"}, {"t": "dlg", "spk": "P", "zh": "118.5，谢谢您的指挥，再见，东方 123。", "en": "118.5, good day, CES123."}]}, {"title": "8、塔台部分", "items": [{"t": "dlg", "spk": "P", "zh": "北京塔台，晚上好，东方 123，36R 航道建立。", "en": "Beijing TWR, good evening, CES123, runway 36R localizer established."}, {"t": "dlg", "spk": "C", "zh": "东方 123，北京塔台，继续进近，跑道 36R，修正海压 1008。", "en": "CES123, Beijing TWR, continue approach, runway 36R, QNH1008."}, {"t": "note", "text": "塔台管制叫继续进近时，其后必须给出当前“修正海平面气压值”与“跑道编号”；给落地许可时，如修正海平面气压值无变化，无须再给出。有时由于五边交通繁忙，塔台管制员可以叫机组调最小表速或者大表速进近。"}, {"t": "dlg", "spk": "P", "zh": "继续进近，跑道 36R，修压 1008，东方 123。", "en": "Continue approach, runway 36R, QNH1008, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，五边，波音 737，高度 500 米下降，距离 12 公里，落地 36R，注意保持目视间隔。", "en": "CES123, traffic on final, Boeing 737,500m descending, 12km ahead approaching for 36R, maintain visual separation."}, {"t": "dlg", "spk": "P", "zh": "目视了，东方 123。", "en": "Traffic in sight, CES123."}, {"t": "dlg", "spk": "C", "zh": "东方 123，地面风 330，06 米，跑道 36R，可以落地。", "en": "CES123, wind 330 at 6, runway 36R, cleared to land."}, {"t": "note", "text": "注意叫落地的用语顺序：地面风向风速、跑道编号、落地许可。如修正海平面气压值有变化，在地面风向风速后面加上修正海平面气压值。"}, {"t": "dlg", "spk": "P", "zh": "跑道 36R，可以落地，东方 123。", "en": "Runway 36R, cleared to land, CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，36R 落地了。", "en": "CES123, landed runway 36R."}, {"t": "dlg", "spk": "C", "zh": "东方 123，前方 BRAVO 道口尽快脱离，联系地面 124.25。", "en": "CES123, expedite vacate runway by B, contact GND 124.25."}, {"t": "note", "text": "航空器脱离，管制员应观察判断航空器在跑道上滑跑减速到一定程度再给出具体脱离道口。可以使用[尽快脱离]或者是[任意道口脱离]。"}, {"t": "dlg", "spk": "P", "zh": "BRAVO 脱离，联系 124.25，再见了，东方 123。", "en": "Vacate by B, contact GND 124.25, good day, CES123."}]}, {"title": "9、地面部分", "items": [{"t": "dlg", "spk": "P", "zh": "北京地面，东方 123，BRAVO 道口脱离了。", "en": "Beijing GND, CES123, vacated runway 36R by B."}, {"t": "dlg", "spk": "C", "zh": "东方 123，滑行道 ALFA、ALFA9、LIMA，停机位廊桥 203。", "en": "CES123, GND, taxi via A, A9, L to parking bay 203."}, {"t": "note", "text": "目的地机场地面流量不大的时候，可以使用用语[两个任意][任意滑行道，任意停机位]，停机到位报告。"}, {"t": "dlg", "spk": "P", "zh": "ALFA、ALFA9、LIMA 至廊桥 203，东方 123。", "en": "Taxi via A, A9, L to parking bay 203 , CES123."}, {"t": "dlg", "spk": "P", "zh": "东方 123，停机到位了。", "en": "CES123, PARKING IN POSITION."}, {"t": "dlg", "spk": "C", "zh": "东方 123，欢迎来到北京，地面温度 19 摄氏度，自主脱波关车，再见了。", "en": "CES123, welcome to Beijing, surface temperature 19 degrees centigrade, shut down the transmitter and power off, good day."}, {"t": "note", "text": "欢迎词应该包含地面温度，告知机组现在当地的地面温度也是一种对机组的欢迎和尊敬。"}, {"t": "dlg", "spk": "P", "zh": "谢谢您的指挥，再见了，东方 123。", "en": "Thank you for your control, good day, CES123."}]}]
LK_LETTERS = [{"letter": "A", "name": "ALPHA", "ipa": "[ˈælfə]"}, {"letter": "B", "name": "BRAVO", "ipa": "[ˌbrɑ:ˈvəʊ]"}, {"letter": "C", "name": "CHARLIE", "ipa": "[ˈtʃɑ:li]"}, {"letter": "D", "name": "DELTA", "ipa": "[ˈdeltə]"}, {"letter": "E", "name": "ECHO", "ipa": "[ˈekəʊ]"}, {"letter": "F", "name": "FOXTROT", "ipa": "[ˈfɒkstrɒt]"}, {"letter": "G", "name": "GOLF", "ipa": "[gɒlf]"}, {"letter": "H", "name": "HOTEL", "ipa": "[həʊˈtel]"}, {"letter": "I", "name": "INDIA", "ipa": "['ɪndɪə]"}, {"letter": "J", "name": "JULIET", "ipa": "[ˈdʒu:ljət, -liət]"}, {"letter": "K", "name": "KILO", "ipa": "[ˈki:ləʊ]"}, {"letter": "L", "name": "LIMA", "ipa": "['li:mə]"}, {"letter": "M", "name": "MIKE", "ipa": "[maɪk]"}, {"letter": "N", "name": "NOVEMBER", "ipa": "[nəʊˈvembə(r)]"}, {"letter": "O", "name": "OSCAR", "ipa": "[ˈɒskə(r)]"}, {"letter": "P", "name": "PAPA", "ipa": "[pəˈpɑ:]"}, {"letter": "Q", "name": "QUEBEC", "ipa": "[kwɪ'bek]"}, {"letter": "R", "name": "ROMEO", "ipa": "[ˈrəumiəu]"}, {"letter": "S", "name": "SIERRA", "ipa": "[siˈerə]"}, {"letter": "T", "name": "TANGO", "ipa": "[ˈtæŋgəʊ]"}, {"letter": "U", "name": "UNIFORM", "ipa": "[ˈju:nɪfɔ:m]"}, {"letter": "V", "name": "VICTOR", "ipa": "[ˈvɪktə(r)]"}, {"letter": "W", "name": "WHISKEY", "ipa": "['wɪskɪ]"}, {"letter": "X", "name": "X-RAY", "ipa": "[ˈeksrei]"}, {"letter": "Y", "name": "YANKEE", "ipa": "[ˈjæŋki]"}, {"letter": "Z", "name": "ZULU", "ipa": "[ˈzu:lu:]"}]

BASE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} · CHYFLY</title>
<script>try{var t=localStorage.getItem('chy_theme'); if(t==='dark'||(t!=='light'&&window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches)) document.documentElement.setAttribute('data-theme','dark');}catch(e){}</script>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/png" href="/icon.png">
<link rel="apple-touch-icon" href="/icon.png">
<style>{{ css }}</style>
</head>
<body class="{{ bodyclass }}">
<div id="chyProgress"></div>
<header class="topbar">
  <div class="wrap">
    <a class="brand" href="/">
      <img class="brandlogo" src="/icon.png" alt="CHYFLY">
      <span class="brandtext">CHYFLY</span>
    </a>
    <span class="utcclock" id="utcClock"></span>
    <button class="ham" onclick="document.getElementById('menu').classList.toggle('open')" aria-label="菜单">
      <span></span><span></span><span></span>
    </button>
    <nav class="menu" id="menu">
      <button class="menuclose" type="button" onclick="document.getElementById('menu').classList.remove('open')" aria-label="收起菜单">▲ 收起</button>
      <a class="menu-brand" href="/"><img src="/icon.png" alt=""><span>CHYFLY</span></a>
      <a href="/">主页</a>
      <a href="/members">成员</a>
      <a href="/fleet">机队规模</a>
      <a href="/bases">航司基地</a>
      <a href="/announcements">公告</a>
      <a href="/updates">游戏更新通知</a>
      <a href="/liveries">涂装展览</a>
      <a href="/routes">热门航线</a>
      <a href="/aircraft-reg">机身档案</a>
      <a href="/spotter">拍机墙</a>
      <a href="/dispatch">签派系统</a>
      <a href="/charts">航图查看</a>
      <a href="/events">连飞活动</a>
      <a href="/forum">讨论区</a>
      <a href="/flights">飞行记录</a>
      <a href="/tools">更多功能</a>
      {% if user and (user['is_admin'] or user['role'] in ('董事长', '副董事长')) %}<a href="/admin">管理后台</a>{% endif %}
      <a href="#" onclick="chyToggleTheme();return false"><span id="themeLabel">切换深色模式</span></a>
      {% if user %}
      <a href="/messages">私信{% if unread %} <span class="tag me">{{ unread }}</span>{% endif %}</a>
      <a href="/notifications">通知{% if notif_unread %} <span class="tag admin">{{ notif_unread }}</span>{% endif %}</a>
      <a href="/profile">我的</a>
      <a class="menubtn" href="/logout">退出（{{ user.username }}）</a>
      {% else %}
      <a class="menubtn" href="/login">登录</a>
      <a class="menubtn ghost" href="/register">注册</a>
      {% endif %}
    </nav>
  </div>
</header>
{% if site_notice %}<div class="sitenotice">{{ site_notice }}</div>{% endif %}
{% with msgs = get_flashed_messages(with_categories=true) %}
{% if msgs %}<div class="flashwrap"><div class="wrap">
{% for cat, m in msgs %}<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}
</div></div>{% endif %}
{% endwith %}
<main class="wrap {{ mainclass }}">
{{ content|safe }}
</main>
<footer class="footer"><div class="wrap">
  <div>CHYFLY · CHYFLY Virtual Airline</div>
  <div class="ctyfoot">本公司为 <b>CTY 垂天云集团</b> 旗下公司</div>
  <div class="hqfoot">垂天云总部官网：<a href="https://www.ccflysim.cn" target="_blank" rel="noopener">www.ccflysim.cn</a></div>
  <div class="muted">虚拟航司 · 免责声明：本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益。</div>
  <div class="muted" style="margin-top:4px">访问量 {{ visit_count }} · <a href="#" onclick="chyCopyLink();return false">复制本页链接</a> · <a href="#" onclick="chyCycleAccent();return false">切换主题色</a> · <a href="#" onclick="chyShortcuts();return false">快捷键</a><br><a href="/features">功能帮助</a> · <a href="/terms">用户政策</a> · <a href="/privacy">免责声明与隐私说明</a> · <a href="/cookies">Cookie 政策</a> · <a href="/status">服务状态</a> · <a href="/official">官方平台（CAAC / eAIP）</a> · <a href="/glossary">航空词典</a> · <a href="/stats">数据统计</a> · <a href="/partners">合作伙伴</a> · <a href="/branches">分公司</a> · <a href="/cooperation">合作咨询</a> · <a href="/sitemap">站点地图</a></div>
</div></footer>
<script>
(function(){
  document.addEventListener('click', function(e){
    var m=document.getElementById('menu');
    if(!m || !m.classList.contains('open')) return;
    if(m.contains(e.target)) return;
    var h=e.target.closest ? e.target.closest('.ham') : null;
    if(h) return;
    m.classList.remove('open');
  });
})();
</script>
<script>
function chyToggleTheme(){
  var cur=document.documentElement.getAttribute('data-theme')==='dark';
  if(cur){ document.documentElement.removeAttribute('data-theme'); try{localStorage.setItem('chy_theme','light');}catch(e){} }
  else{ document.documentElement.setAttribute('data-theme','dark'); try{localStorage.setItem('chy_theme','dark');}catch(e){} }
  var l=document.getElementById('themeLabel'); if(l) l.textContent=(cur?'切换深色模式':'切换浅色模式');
}
(function(){ var l=document.getElementById('themeLabel'); if(l) l.textContent=(document.documentElement.getAttribute('data-theme')==='dark'?'切换浅色模式':'切换深色模式'); })();
</script>
<div id="chyLightbox" onclick="this.style.display='none'" style="display:none;position:fixed;inset:0;background:#000000cc;z-index:999;align-items:center;justify-content:center;padding:20px">
<img id="chyLightboxImg" style="max-width:100%;max-height:100%;border-radius:12px">
</div>
<script>
document.addEventListener('click', function(e){
  if(e.target && e.target.classList && e.target.classList.contains('zoomable')){
    var lb=document.getElementById('chyLightbox'); if(!lb) return;
    document.getElementById('chyLightboxImg').src=e.target.src; lb.style.display='flex';
  }
});
</script>
<nav class="mobnav">
  <a href="/">🏠 首页</a>
  <a href="/members">👥 成员</a>
  <a href="/announcements">📢 公告</a>
  <a href="/charts">🗺 航图</a>
  <a href="/profile">👤 我的</a>
</nav>
<div id="toTop" onclick="window.scrollTo({top:0,behavior:'smooth'})" aria-label="返回顶部">↑</div>
<script>
window.addEventListener('scroll', function(){
  var t=document.getElementById('toTop');
  if(t) t.style.display = window.scrollY > 400 ? 'flex' : 'none';
});
</script>
<script>
function tickUtc(){var d=new Date();function p(n){return n<10?'0'+n:''+n;}var e=document.getElementById('utcClock');if(e)e.textContent='UTC '+p(d.getUTCHours())+':'+p(d.getUTCMinutes())+':'+p(d.getUTCSeconds());}
tickUtc();setInterval(tickUtc,1000);
</script>
<script>
var CHY_ACCENTS=['#0071e3','#e0355b','#2e8b57','#b8860b','#7b3fa0'];
function chyApplyAccent(c){ try{ document.documentElement.style.setProperty('--blue',c); document.documentElement.style.setProperty('--blue-hover',c); }catch(e){} }
(function(){ try{ var a=localStorage.getItem('chy_accent'); if(a) chyApplyAccent(a); }catch(e){} })();
function chyCycleAccent(){
  var cur=getComputedStyle(document.documentElement).getPropertyValue('--blue').trim().toLowerCase();
  var i=0; for(var k=0;k<CHY_ACCENTS.length;k++){ if(CHY_ACCENTS[k]===cur){ i=(k+1)%CHY_ACCENTS.length; break; } }
  var c=CHY_ACCENTS[i]; chyApplyAccent(c);
  try{ localStorage.setItem('chy_accent',c); }catch(e){}
}
function chyCopyLink(){
  var u=location.href;
  if(navigator.clipboard){ navigator.clipboard.writeText(u).then(function(){alert('本页链接已复制');},function(){prompt('复制链接',u);}); }
  else prompt('复制链接',u);
}
function chyCopyText(t){
  var u=String(t||'');
  if(navigator.clipboard){ navigator.clipboard.writeText(u).then(function(){alert('已复制');},function(){prompt('复制',u);}); }
  else prompt('复制',u);
}
function chyQuote(b){
  var t=document.querySelector('textarea[name="content"]');
  if(t){ t.value='> '+b.getAttribute('data-quote')+'\\n'; t.focus(); }
}
function chyShortcuts(){
  alert('快捷键：\\n/ 或 ? 显示本提示\\ng 然后 h 主页、m 成员、f 讨论区、c 航图、p 个人中心、a 公告');
}
document.addEventListener('keydown', function(e){
  var tag=(e.target&&e.target.tagName||'').toLowerCase();
  if(tag==='input'||tag==='textarea'||tag==='select'||e.ctrlKey||e.metaKey||e.altKey) return;
  if(e.key==='?'){ chyShortcuts(); return; }
  if(e.key==='g'){ window._chyG=true; setTimeout(function(){window._chyG=false;},1200); return; }
  if(window._chyG){
    window._chyG=false;
    var map={h:'/',m:'/members',f:'/forum',c:'/charts',p:'/profile',a:'/announcements'};
    if(map[e.key]) window.location.href=map[e.key];
  }
});
(function(){
  function upd(){ var p=document.getElementById('chyProgress'); if(!p) return;
    var h=document.documentElement.scrollHeight-window.innerHeight;
    var x=h>0? Math.min(100, window.scrollY/h*100):0; p.style.width=x+'%'; }
  window.addEventListener('scroll', upd); upd();
})();
</script>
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
.brandlogo{height:32px;width:auto;border-radius:8px;display:block}
[data-theme="dark"] .brandlogo{background:#fff;padding:2px}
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
 display:none;flex-direction:column;gap:2px;max-height:calc(100vh - var(--topbar-h) - 24px);overflow-y:auto}
.menu.open{display:flex}
.menu a{color:var(--text);padding:9px 12px;border-radius:10px;font-size:14px}
.menu a:hover{background:var(--surface);text-decoration:none}
.menu .menubtn{background:var(--blue);color:#fff;text-align:center;margin-top:4px}
.menu .menubtn.ghost{background:var(--surface);color:var(--text)}
.menuclose{display:flex;align-items:center;justify-content:center;gap:6px;background:var(--surface);border:1px solid var(--border);
 color:var(--text-2);border-radius:10px;padding:8px 12px;font-size:13px;font-family:inherit;cursor:pointer;margin-bottom:2px}
.menuclose:hover{color:var(--text);background:#fff}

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
.rowhead{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}
.spacer{flex:1}
.searchrow{display:flex;gap:8px;flex-wrap:wrap}
.searchinput{flex:1;min-width:200px;padding:10px 12px;border:1px solid var(--input-border);border-radius:12px;
 font-size:14px;font-family:inherit;color:var(--text);background:#fff}
.searchinput:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px #0071e326}
.apitem{background:#fff;border:1px solid var(--border);border-radius:14px;padding:14px 16px;cursor:pointer;
 box-shadow:0 4px 18px #0000000d;transition:transform .18s,box-shadow .18s}
.apitem:hover{transform:translateY(-2px);box-shadow:0 10px 30px #0000001a}
.apico{font-weight:700;font-size:16px;color:var(--blue);letter-spacing:.3px}
.apname{font-weight:600;margin:4px 0 2px;font-size:14px}
.apmeta{font-size:12px;color:var(--text-2)}
.kvgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.kv{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:10px 12px;font-size:13px}
.kv span{display:block;color:var(--text-2);font-size:11.5px;margin-bottom:2px}
.kv b{font-size:14px;word-break:break-all}
.rawbox{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 14px;
 font-size:13px;line-height:1.75;word-break:break-all;white-space:pre-wrap;margin:4px 0 14px;color:var(--text)}
.card h4{font-size:14px;margin:14px 0 6px;color:var(--text)}
.accard{background:#fff;border:1px solid var(--border);border-radius:16px;padding:18px 20px;
 box-shadow:0 4px 18px #0000000d;transition:transform .18s,box-shadow .18s}
.accard:hover{transform:translateY(-2px);box-shadow:0 12px 32px #0000001a}
.accard h3{margin:0 0 2px;font-size:16px;font-weight:600}
.accard .amfr{font-size:12px;color:var(--text-2);margin-bottom:8px}
.accard .spec{font-size:13px;color:var(--text-2);line-height:1.8;margin-bottom:6px}
.accard .spec b{color:var(--text)}
.accard p{font-size:13px;line-height:1.75;color:var(--text-2);margin:0}
.libcard{background:#fff;border:1px solid var(--border);border-radius:16px;padding:18px 20px;cursor:pointer;
 box-shadow:0 4px 18px #0000000d;transition:transform .18s}
.libcard:hover{transform:translateY(-2px)}
.libcard h4{margin:8px 0 6px;font-size:15.5px}
.libcard p{font-size:13px;color:var(--text-2);line-height:1.7;margin:0 0 8px}
.libtags{display:flex;gap:6px;flex-wrap:wrap}
.libtag{background:#0071e31a;color:var(--blue);border-radius:980px;font-size:11.5px;padding:2px 9px}
.clmsg{font-size:12.5px;color:var(--green)}
.toolgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.toolcard{display:block;background:#fff;border:1px solid var(--border);border-radius:16px;padding:16px 18px;
 box-shadow:0 4px 18px #0000000d;color:var(--text);text-decoration:none;transition:transform .18s,box-shadow .18s}
.toolcard:hover{transform:translateY(-2px);box-shadow:0 12px 32px #0000001a;text-decoration:none}
.toolcard b{display:block;font-size:15.5px;margin-bottom:3px;color:var(--text)}
.toolcard span{font-size:12.5px;color:var(--text-2);line-height:1.6}
.badgegrid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.badgeitem{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:10px 12px;font-size:13px;opacity:.55}
.badgeitem.earned{opacity:1;border-color:#0071e355;background:#0071e312}
.badgeitem b{display:block;font-size:13.5px;margin-bottom:2px}
.badgeitem .bdesc{color:var(--text-2);font-size:11.5px}
.badgeitem .bprog{color:var(--blue);font-size:11.5px;margin-top:3px}
.prog{height:8px;background:var(--surface);border-radius:980px;overflow:hidden;margin:6px 0}
.prog i{display:block;height:100%;background:var(--blue);border-radius:980px}
.bigclock{font-size:30px;font-weight:700;letter-spacing:-.5px;font-variant-numeric:tabular-nums}
.clockgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}
.calgrid{display:grid;grid-template-columns:repeat(10,1fr);gap:6px}
.cal{font-size:10.5px;text-align:center;padding:6px 0;border-radius:8px;background:var(--surface);color:var(--text-2);border:1px solid var(--border)}
.cal.on{background:var(--blue);color:#fff;border-color:var(--blue)}
.bp{background:linear-gradient(135deg,#0b3d91,#1565c0);color:#fff;border-radius:20px;padding:22px;box-shadow:0 12px 36px #0b3d9155;max-width:540px;margin:16px auto}
.bp .bphead{display:flex;align-items:center;justify-content:space-between;border-bottom:1px dashed #ffffff66;padding-bottom:10px;margin-bottom:14px;font-size:13px;letter-spacing:.5px}
.bp .bproutes{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:10px 0 16px}
.bp .bpc{font-size:30px;font-weight:800;letter-spacing:1px}
.bp .bpsub{font-size:11px;opacity:.85}
.bp .bprow{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;font-size:12px}
.bp .bprow b{display:block;font-size:14px;margin-top:2px}
.rawtext{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 14px;font-size:12.5px;line-height:1.7;white-space:pre-wrap;word-break:break-all}
.chip.on{background:var(--blue);color:#fff;border-color:var(--blue)}
.barchart{display:flex;align-items:flex-end;gap:10px;height:180px;padding:10px 4px 0}
.barcol{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%}
.bar{width:70%;max-width:44px;background:linear-gradient(180deg,#0a84ff,#64b5ff);border-radius:8px 8px 0 0;min-height:2px}
.barnum{font-size:11px;color:var(--text-2);margin-bottom:2px}
.barlbl{font-size:11px;color:var(--text-2);margin-top:6px}
[data-theme="dark"]{
 --blue:#0a84ff;--blue-hover:#3b9dff;--text:#f5f5f7;--text-2:#a1a1a6;--gray:#98989d;--bg:#101114;
 --glass:#ffffff0d;--glass-strong:#ffffff14;--glass-border:#ffffff1f;--shadow:0 8px 32px #00000066;
 --topbar-bg:#1c1c1ee6;--surface:#ffffff12;--border:#ffffff1f;--input-border:#ffffff2b;
 --lg-rim:#ffffff26;--lg-rim-2:#ffffff14;--lg-seam:#ffffff14;
 --lg-card-edge:linear-gradient(160deg,#ffffff2e,#ffffff0d 38%,#ffffff14 62%,#ffffff22);
}
[data-theme="dark"] .post,[data-theme="dark"] .task,[data-theme="dark"] .auth-card,[data-theme="dark"] .apitem,
[data-theme="dark"] .accard,[data-theme="dark"] .libcard,[data-theme="dark"] .toolcard,[data-theme="dark"] .like,
[data-theme="dark"] .menu,[data-theme="dark"] .menuclose,[data-theme="dark"] .searchinput,[data-theme="dark"] .chart-chip,
[data-theme="dark"] .chip,[data-theme="dark"] .form input,[data-theme="dark"] .form select,[data-theme="dark"] .form textarea,
[data-theme="dark"] .auth input,[data-theme="dark"] .auth select{background:#1c1c1e;color:var(--text);border-color:#ffffff22}
[data-theme="dark"] .menu a:hover,[data-theme="dark"] .btn.ghost,[data-theme="dark"] .btn.ghost:hover{background:#ffffff12}
[data-theme="dark"] .disclaimer{background:#3a2f14;border-color:#6b5523;color:#f3d69a}
[data-theme="dark"] .disclaimer b{color:#ffd98a}
[data-theme="dark"] .like.on{background:#0a84ff2e;border-color:#0a84ff66;color:#8ec5ff}
[data-theme="dark"] .chart-chip.active,[data-theme="dark"] .chip:hover{background:var(--blue);color:#fff}
[data-theme="dark"] .hero-logo{background:#fff}
.zoomable{cursor:zoom-in}
details.faq{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:10px 14px;margin-bottom:10px}
details.faq summary{cursor:pointer;font-weight:600}
details.faq p{margin:8px 0 0;color:var(--text-2);font-size:14px;line-height:1.7}
.seatwrap{overflow-x:auto;padding:6px 0}
.seatrow{display:flex;align-items:center;gap:4px;margin:3px 0;justify-content:center;min-width:max-content}
.seat{width:26px;height:26px;border-radius:6px;border:1px solid var(--border);background:var(--surface);font-size:10px;display:flex;align-items:center;justify-content:center;color:var(--text-2);cursor:pointer;user-select:none}
.seat.biz{background:#e8f0ff;border-color:#5b8def;color:#1b4e8c}
.seat.exit{background:#fff3d6;border-color:#e6b800;color:#7a5200}
.seat.sel{background:var(--blue);border-color:var(--blue);color:#fff}
.seat.aisle{width:16px;border:0;background:transparent;cursor:default}
.quizq{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 14px;margin-bottom:10px}
.quizq p{font-weight:600;margin-bottom:8px}
.quizopt{display:block;padding:4px 0;cursor:pointer;font-size:14px}
.atc-sec{font-size:17px;color:var(--blue);margin:24px 0 10px;padding-left:10px;border-left:4px solid var(--blue)}
.atcq p{font-weight:600;margin-bottom:8px}
.atc-svg{margin:8px 0 4px;max-width:620px}
.atc-svg svg{display:block;width:100%;height:auto;border-radius:8px}
.atc-sa textarea{width:100%;margin-top:6px;min-height:76px;padding:10px;border:1px solid var(--border);border-radius:10px;font-size:14px;line-height:1.55;background:var(--surface);color:var(--text)}
.atc-score{font-size:46px;font-weight:800;color:var(--blue);text-align:center;line-height:1.2}
.atc-score span{font-size:20px;font-weight:600;color:var(--text-2)}
.atc-verdict{text-align:center;font-size:18px;font-weight:700;margin:6px 0}
.atc-result{text-align:center}
.atc-wrongbody{font-size:13.5px;line-height:1.7;color:var(--text-2)}
.atc-wrongbody p{margin:4px 0}
.atc-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:0 0 14px}
.atc-cards .card{margin:0}
.atc-card-label{font-size:12px;color:var(--text-2);letter-spacing:.02em}
.atc-card-value{font-size:24px;font-weight:800;margin-top:4px;line-height:1.2}
.atc-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.atc-search{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.atc-search input{flex:1;min-width:150px;padding:8px 10px;border:1px solid var(--border);border-radius:10px;background:var(--surface);color:var(--text);font-size:13px}
.atcchip{display:inline-block;padding:2px 7px;margin:2px 3px 2px 0;border-radius:999px;border:1px solid var(--border);font-size:11.5px;white-space:nowrap}
.atcchip.ok,.atcchip.on{background:rgba(48,209,88,.12);color:#1e7a3c;border-color:rgba(48,209,88,.35)}
.atcchip.obs{background:rgba(255,159,10,.12);color:#8a5d00;border-color:rgba(255,159,10,.35)}
.atcchip.no,.atcchip.off{background:rgba(127,127,127,.08);color:var(--text-2)}
.atc-tbl th,.atc-tbl td{white-space:nowrap;vertical-align:top}
.atc-tbl td:nth-child(8){white-space:normal}
.atc-perm-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:10px 0 12px}
[data-theme="dark"] .atcchip.ok,[data-theme="dark"] .atcchip.on{color:#7fe3a3}
[data-theme="dark"] .atcchip.obs{color:#ffd27a}
.lv-hero{margin:8px 0 18px}
.lv-eyebrow{font-size:12px;letter-spacing:.18em;color:var(--text-2);font-weight:600}
.lv-main-title{font-size:30px;font-weight:800;line-height:1.25;margin:10px 0 8px}
.lv-current{font-size:13px;color:var(--text-2);margin:14px 0 0}
.lv-card{border:1px solid var(--border);border-radius:20px;padding:18px 18px 16px;margin:14px 0;background:var(--surface)}
.lv-head{display:flex;gap:14px;align-items:flex-start}
.lv-badge{flex:0 0 46px;width:46px;height:46px;border-radius:16px;background:rgba(0,113,227,.1);color:var(--blue);display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:800}
.lv-card-title{font-size:20px;font-weight:800}
.lv-en{font-size:11.5px;letter-spacing:.12em;color:var(--text-2);margin-top:3px}
.lv-desc{font-size:13.5px;color:var(--text-2);margin:12px 0 8px;line-height:1.6}
.lv-stats{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}
.lv-stats span{font-size:12px;color:var(--text-2);background:rgba(127,127,127,.08);border-radius:9px;padding:5px 9px}
.lv-hours{font-size:12.5px;color:var(--text-2);margin:7px 0}
.lv-status{font-size:12.5px;margin:4px 0 10px;color:var(--text)}
.lv-actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.lv-locked{opacity:.68}
.lv-lock{font-size:12.5px;color:var(--text-2)}
.lkline{display:flex;gap:10px;padding:8px 0;border-bottom:1px solid var(--border)}
.lkline:last-child{border-bottom:0}
.lkbody{flex:1;min-width:0}
.lkspk{flex:0 0 24px;width:24px;height:24px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:11.5px;font-weight:700;color:#fff}
.lkspk.p{background:#0071e3}
.lkspk.c{background:#b8860b}
.lkzh{font-size:14px;line-height:1.65}
.lken{font-size:12.5px;color:var(--text-2);line-height:1.65;margin-top:2px}
.lknote{background:var(--surface);border-left:3px solid var(--orange);border-radius:8px;padding:8px 12px;font-size:12.5px;color:var(--text-2);line-height:1.7;margin:6px 0 10px}
.lksub{font-size:14.5px;margin:14px 0 4px;color:var(--text)}
.tag.title{background:#efe3ff;color:#6b3fa0}
.sitenotice{background:#fff3d6;border-bottom:1px solid #f0d3a3;color:#7a5200;text-align:center;padding:8px 14px;font-size:13.5px}
[data-theme="dark"] .sitenotice{background:#3a2f14;border-color:#6b5523;color:#f3d69a}
[data-theme="dark"] .tag.title{background:#3a2c52;color:#d9c2ff}
.mobnav{display:none}
#toTop{display:none;position:fixed;right:16px;bottom:24px;width:42px;height:42px;border-radius:50%;background:var(--blue);color:#fff;align-items:center;justify-content:center;font-size:20px;cursor:pointer;z-index:90;box-shadow:0 6px 20px #00000033;user-select:none}
.evcal{display:grid;grid-template-columns:repeat(7,1fr);gap:4px;margin-top:10px}
.evday{text-align:center;font-size:12px;padding:7px 0;border-radius:8px;color:var(--text-2);background:var(--surface);border:1px solid transparent}
.evday.head{background:transparent;color:var(--gray);font-size:11px;border:0}
.evday.has{background:var(--blue);color:#fff;cursor:pointer;font-weight:600}
.evday.empty{visibility:hidden}
.cert{background:linear-gradient(135deg,#fffdf5,#fff7e0);border:6px double #b8860b;border-radius:16px;padding:26px 22px;text-align:center;color:#3b2f1a;max-width:640px;margin:16px auto}
.cert h2{font-size:24px;letter-spacing:2px;margin:6px 0 2px;color:#6b4a12}
.cert .csmall{font-size:12px;color:#7a6a4a;letter-spacing:1px}
.cert .cname{font-size:30px;font-weight:800;color:#1b4e8c;margin:14px 0 6px;letter-spacing:2px}
.cert .cmeta{font-size:13.5px;line-height:1.9;color:#4a3b22}
.cert .cseal{margin-top:14px;font-size:12px;color:#7a6a4a}
@media (max-width:880px){
 .mobnav{display:flex;position:fixed;left:0;right:0;bottom:0;background:var(--topbar-bg);
  -webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px);border-top:1px solid var(--border);
  z-index:96;justify-content:space-around;padding:6px 0 8px}
 .mobnav a{font-size:11.5px;color:var(--text-2);text-decoration:none;display:flex;flex-direction:column;align-items:center;gap:2px}
 body{padding-bottom:56px}
 #toTop{bottom:72px}
}
@media print{
 .topbar,.footer,.mobnav,#toTop,.sitenotice,.ham,.menu,.menuclose,.no-print{display:none!important}
 body{padding-bottom:0}
}
.avatarimg{width:60px;height:60px;border-radius:50%;object-fit:cover;border:1px solid var(--border)}
.utcclock{font-size:12px;color:var(--text-2);font-variant-numeric:tabular-nums;white-space:nowrap}
@media (max-width:1100px){.utcclock{display:none}}
#chyProgress{position:fixed;top:0;left:0;height:3px;width:0;background:var(--blue);z-index:200;transition:width .1s linear}
.footer{border-top:1px solid var(--border);margin-top:48px;padding:22px 0;color:var(--text-2);font-size:12.5px}
.footer .wrap{text-align:center}
.footer .muted{font-size:12px;margin-top:4px;color:var(--gray)}

@media (max-width:880px){
 .topbar .wrap{flex-wrap:wrap;padding:6px 14px;gap:8px}
 .ctybadge{order:3;font-size:11px;padding:4px 9px}
 .hqlink{order:3;font-size:11.5px;padding:4px 10px}
 .stats{grid-template-columns:repeat(2,1fr)}
 .two-col,.grid3,.kvgrid,.toolgrid,.clockgrid,.badgegrid{grid-template-columns:1fr}
 .row2,.row3{grid-template-columns:1fr}
 .hero h1{font-size:30px}
 .hero{padding:36px 16px 28px}
 .menu{right:10px}
 .pagetitle{font-size:24px}
}
"""

CSS += """
/* 机身档案 / 拍机墙 / 签派系统 */
.reg-hero{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.reg-result{margin-top:14px}
.reg-photo{width:100%;max-width:560px;border-radius:16px;border:1px solid var(--border);object-fit:cover}
.reg-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-top:12px}
.reg-fact{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:10px 12px}
.reg-fact span{display:block;font-size:11.5px;color:var(--text-2)}
.reg-fact b{display:block;font-size:14px;margin-top:3px;word-break:break-word}
.reg-examples{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.spot-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:12px}
.spot-card{border:1px solid var(--border);border-radius:16px;overflow:hidden;background:var(--surface);display:flex;flex-direction:column}
.spot-card img{width:100%;aspect-ratio:4/3;object-fit:cover;display:block;background:#1113}
.spot-body{padding:10px 11px 11px}
.spot-body h4{margin:0 0 4px;font-size:14px}
.spot-meta{font-size:11.5px;color:var(--text-2);line-height:1.55}
.spot-badge{display:inline-block;font-size:11px;padding:2px 7px;border-radius:999px;background:var(--surface);border:1px solid var(--border);margin-right:4px}
.spot-badge.ok{color:#1e7a3c;background:rgba(48,209,88,.12);border-color:rgba(48,209,88,.35)}
.spot-badge.wait{color:#8a5d00;background:rgba(255,159,10,.12);border-color:rgba(255,159,10,.35)}
.spot-badge.no{color:#a12727;background:rgba(255,59,48,.12);border-color:rgba(255,59,48,.32)}
.spot-form .row2 label{margin-bottom:8px}
.spot-detail{max-width:820px;margin:0 auto}
.spot-detail img{width:100%;border-radius:16px;border:1px solid var(--border)}
.spot-review{border:1px solid var(--border);border-radius:14px;padding:12px;margin:12px 0;background:var(--surface)}
.spot-review img{width:100%;max-width:360px;border-radius:12px}
.dispatch-grid{display:grid;grid-template-columns:1.2fr .8fr;gap:14px;align-items:start}
@media(max-width:800px){.dispatch-grid{grid-template-columns:1fr}}
.dispatch-form label{margin-bottom:8px}
.dispatch-form .row2,.dispatch-form .row3{gap:8px}
.dispatch-preview .kv{display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px solid var(--border);font-size:12.5px}
.dispatch-preview .kv b{text-align:right}
.dr-sheet{background:#fff;color:#15233d;border-radius:18px;padding:24px;max-width:900px;margin:0 auto;box-shadow:0 8px 30px #0002}
.dr-top{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;border-bottom:2px solid #15233d;padding-bottom:12px}
.dr-brand{font-size:22px;font-weight:800;letter-spacing:1px}
.dr-sub{font-size:11px;color:#59667a;margin-top:3px}
.dr-no{text-align:right;font-family:monospace;font-size:12px;color:#59667a}
.dr-title{font-size:13px;letter-spacing:.18em;font-weight:700;margin:16px 0}
.dr-route{display:flex;justify-content:space-between;align-items:center;gap:12px;background:#f0f4fa;border-radius:12px;padding:12px 16px;margin:8px 0 14px}
.dr-code{font-size:28px;font-weight:800;letter-spacing:1px}
.dr-arrow{font-size:20px;color:#7a8698}
.dr-cols{display:grid;grid-template-columns:1fr 1fr;gap:20px}
@media(max-width:650px){.dr-cols{grid-template-columns:1fr}}
.dr-block h4{font-size:11px;letter-spacing:.12em;color:#68758a;margin:0 0 5px;text-transform:uppercase}
.dr-block table{width:100%;border-collapse:collapse;font-size:12px}
.dr-block td{padding:3px 0;vertical-align:top}
.dr-block td:first-child{color:#68758a;width:42%}
.dr-block td:last-child{text-align:right;font-weight:600}
.dr-qr{text-align:center}
.dr-qr img{width:128px;height:128px;border:1px solid #ccd6e5;border-radius:8px;background:#fff}
.dr-sig{margin-top:18px;border-top:1px solid #ccd6e5;padding-top:10px;display:flex;justify-content:space-between;gap:16px}
.dr-sig img{max-height:64px;max-width:220px}
.dr-sig small{color:#68758a;font-size:11px}
.dr-foot{margin-top:16px;color:#68758a;font-size:10.5px;line-height:1.5}
@media print{
 body{background:#fff!important}
 .topbar,.footer,.mobnav,#chyProgress,#toTop,.sitenotice,.flashwrap,.no-print{display:none!important}
 .wrap{max-width:none!important;width:100%!important;padding:0!important;margin:0!important}
 .dr-sheet{box-shadow:none;border-radius:0;padding:10mm;max-width:none}
 .dr-sheet *{ -webkit-print-color-adjust:exact; print-color-adjust:exact }
}
"""

CSS += """
.topbar .wrap{max-width:none;padding:0 20px}
.utcclock{margin-left:14px;margin-right:auto}
/* 首页：CHYFLY 玻璃拟态极简版 */
.home-page{max-width:920px;margin:0 auto;padding:0 0 36px}
.home-hero{padding:64px 20px 30px;text-align:center}
.home-hero h1{font-size:44px;font-weight:700;letter-spacing:-1.2px;line-height:1.15;margin:0}
.home-sub{color:var(--text-2);font-size:16px;margin:12px auto 28px;max-width:520px}
.home-actions{display:flex;justify-content:center;align-items:center;gap:12px;flex-wrap:wrap}
.home-qq{background:#12b7f5}
.home-qq:hover{background:#0da8e4}
.home-feature{position:relative;display:flex;align-items:center;gap:18px;margin-top:6px;padding:18px 22px;overflow:hidden;border-radius:24px;border:1px solid var(--glass-border);background:linear-gradient(145deg,var(--glass-strong),var(--glass));color:inherit;text-decoration:none;backdrop-filter:blur(26px) saturate(180%);-webkit-backdrop-filter:blur(26px) saturate(180%);box-shadow:0 18px 48px #1e5aa01c,inset 0 1px 0 #ffffffe6;transition:transform .22s ease,border-color .22s ease,box-shadow .22s ease}
.home-feature:hover{transform:translateY(-3px);border-color:#5cb4ff73;box-shadow:0 24px 58px #1e64aa2b,inset 0 1px 0 #fffffff2;text-decoration:none}
.home-feature-glow{position:absolute;right:12%;top:-90%;width:280px;height:240px;border-radius:50%;background:radial-gradient(circle,#5eb8ff38,transparent 68%);filter:blur(12px);pointer-events:none}
.home-feature-mark{position:relative;flex:none;width:68px;height:68px;border-radius:50%;background:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 8px 24px #0b6ed22e}
.home-feature-mark img{width:46px;height:46px;object-fit:contain;display:block}
.home-feature-copy{position:relative;display:flex;flex-direction:column;gap:3px;flex:1;min-width:0}
.home-feature-copy b{font-size:16px;font-weight:700;color:var(--text);letter-spacing:.01em}
.home-feature-copy small{font-size:12px;color:var(--text-2);line-height:1.5}
.home-feature-cta{position:relative;flex:none;display:inline-flex;align-items:center;padding:7px 12px;border-radius:999px;background:#ffffff57;border:1px solid var(--glass-border);color:var(--text-2);font-size:11.5px;font-weight:600}
.home-feature:hover .home-feature-cta{background:var(--blue);color:#fff;border-color:var(--blue)}
.home-events{margin-top:44px}
.home-section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;font-size:15px;font-weight:700}
.home-section-head a{font-size:12px;font-weight:500;color:var(--text-2)}
.home-event{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:14px 0;border-bottom:1px solid var(--border);color:inherit;text-decoration:none}
.home-event:hover{text-decoration:none}
.home-event:hover .home-event-main b{color:var(--blue)}
.home-event-main{display:flex;flex-direction:column;gap:3px;min-width:0}
.home-event-main b{font-size:15px;font-weight:600}
.home-event-main small{font-size:12px;color:var(--text-2);letter-spacing:.2px}
.home-event .tag{flex:none}
.home-empty{padding:24px 0;color:var(--text-2);font-size:13px}
html[data-theme="dark"] .home-feature{box-shadow:0 18px 48px #00000052,inset 0 1px 0 #ffffff1f}
html[data-theme="dark"] .home-feature:hover{box-shadow:0 24px 58px #00000066,inset 0 1px 0 #ffffff29}
@media(max-width:620px){
 .home-hero{padding:44px 16px 24px}
 .home-hero h1{font-size:34px}
 .home-sub{font-size:14px;margin-bottom:22px}
 .home-feature{padding:14px 16px;gap:12px;border-radius:20px}
 .home-feature-mark{width:52px;height:52px}
 .home-feature-mark img{width:36px;height:36px}
 .home-feature-cta{display:none}
 .home-events{margin-top:34px}
}
"""

CSS += """
/* 登录后的 AppShell 侧边栏（桌面端） */
.menu-brand{display:none}
@media (min-width:901px){
  body.has-sidebar .topbar{margin-left:224px;width:calc(100% - 224px);backdrop-filter:none!important;-webkit-backdrop-filter:none!important;background:#fbfbfd!important}
  body.has-sidebar .topbar .brand{display:none!important}
  body.has-sidebar .menu-brand{display:flex!important;align-items:center;gap:9px;padding:8px 10px 14px;margin-bottom:8px;border-bottom:1px solid var(--border);font-weight:700;font-size:15px;color:var(--text)}
  body.has-sidebar .menu-brand img{width:28px;height:28px;border-radius:8px;display:block}
  body.has-sidebar .topbar .ham{display:none!important}
  body.has-sidebar .topbar .menu{display:flex!important;position:fixed;left:0;top:0;right:auto;bottom:0;width:224px;max-height:none;border-radius:0;border:0;border-right:1px solid var(--border);background:var(--nav-panel-bg,#fbfbfd);box-shadow:none;padding:12px 10px;gap:2px;z-index:94;overflow-y:auto}
  body.has-sidebar .topbar .menuclose{display:none}
  body.has-sidebar .flashwrap,body.has-sidebar .sitenotice{margin-left:224px;width:calc(100% - 224px)}
  body.has-sidebar main.wrap{margin-left:224px;width:calc(100% - 224px);max-width:calc(100% - 224px)}
  body.has-sidebar .footer{margin-left:224px;width:calc(100% - 224px);max-width:none}
}
"""


def render(content, title='首页', mainclass='', bodyclass=''):
    import re
    db = get_db()
    u = current_user()
    if u and not bodyclass and request.path not in ('/', '/login', '/register', '/forgot', '/about', '/terms', '/privacy', '/cookies', '/status'):
        bodyclass = 'has-sidebar'
    html = BASE.replace('{{ title }}', title).replace('{{ css }}', CSS)
    html = html.replace('{{ mainclass }}', mainclass)
    html = html.replace('{{ bodyclass }}', bodyclass)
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


def online_tag(row):
    try:
        ls = row['last_seen']
    except Exception:
        ls = None
    if not ls:
        return ''
    try:
        dt = datetime.strptime(ls, '%Y-%m-%d %H:%M:%S')
    except Exception:
        return ''
    if (datetime.now() - dt).total_seconds() < 300:
        return ' <span class="tag me">在线</span>'
    return ' <span class="muted" style="font-size:11px">最近活跃 %s</span>' % ls[5:16]


@app.before_request
@app.before_request
def _count_visit():
    try:
        if not session.get('_vis'):
            session['_vis'] = 1
            db = get_db()
            db.execute('INSERT INTO site_visits(created_at) VALUES(?)', (now_str(),))
            db.commit()
    except Exception:
        pass


def _track_last_seen():
    uid = session.get('uid')
    if not uid:
        return
    ts = time.time()
    if ts - session.get('_seen', 0) < 60:
        return
    session['_seen'] = ts
    try:
        db = get_db()
        db.execute('UPDATE users SET last_seen=? WHERE id=?', (now_str(), uid))
        db.commit()
    except Exception:
        pass


def notify(uid, text, link=''):
    if not uid:
        return
    try:
        db = get_db()
        db.execute('INSERT INTO notifications(user_id,text,link,is_read,created_at) VALUES(?,?,?,0,?)',
                   (uid, (text or '')[:200], (link or '')[:200], now_str()))
    except Exception:
        pass


def haversine_km(a, b):
    lat1, lon1 = math.radians(a['lat']), math.radians(a['lon'])
    lat2, lon2 = math.radians(b['lat']), math.radians(b['lon'])
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def render_post_comments(p, cmts, u):
    parts = []
    on_detail = request.path == '/posts/%d' % p['id']
    for c in cmts:
        btn = ''
        if u and (is_manager(u) or u['id'] == c['user_id']):
            if on_detail:
                btn = ('<form method="post" action="/posts/%d/comment/%d/delete" style="display:inline"><input type="hidden" name="next" value="detail">'
                       '<button class="btn small ghost" type="submit" title="删除评论">✕</button></form>' % (p['id'], c['id']))
            else:
                btn = ('<form method="post" action="/posts/%d/comment/%d/delete" style="display:inline">'
                       '<button class="btn small ghost" type="submit" title="删除评论">✕</button></form>' % (p['id'], c['id']))
        parts.append('<div class="cmt"><b>%s</b>：%s<time>%s</time> %s%s</div>'
                     % (esc_html(c['username'] or '—'), esc_html(c['content']), c['created_at'],
                        comment_like_btn('post', c['id'], u, request.path), btn))
    return ''.join(parts)


def render_livery_comments(l, cmts, u):
    parts = []
    for c in cmts:
        btn = ''
        if u and (is_manager(u) or u['id'] == c['user_id']):
            btn = ('<form method="post" action="/liveries/%d/comment/%d/delete" style="display:inline">'
                   '<button class="btn small ghost" type="submit" title="删除评论">✕</button></form>' % (l['id'], c['id']))
        parts.append('<div class="cmt"><b>%s</b>：%s<time>%s</time> %s%s</div>'
                     % (esc_html(c['username'] or '—'), esc_html(c['content']), c['created_at'],
                        comment_like_btn('livery', c['id'], u, request.path), btn))
    return ''.join(parts)


def md_basic(text):
    t = esc_html(text or '')
    t = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', t)
    t = re.sub(r'(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)', r'<i>\1</i>', t)
    t = re.sub(r'`([^`]+?)`', r'<code>\1</code>', t)
    t = re.sub(r'\[([^\]]+?)\]\((https?://[^\s)]+)\)', r'<a href="\2" target="_blank" rel="noopener">\1</a>', t)
    return t.replace('\n', '<br>')


def admin_log(action, target=''):
    try:
        u = current_user()
        db = get_db()
        db.execute('INSERT INTO admin_logs(admin_id,action,target,created_at) VALUES(?,?,?,?)',
                   (u['id'] if u else None, (action or '')[:200], str(target)[:200], now_str()))
        db.commit()
    except Exception:
        pass


def avatar_html(row, size=60):
    av = row['avatar'] if 'avatar' in row.keys() else None
    if av:
        src = av if av.startswith('http://') or av.startswith('https://') else ('/uploads/' + av)
        return '<img class="avatarimg" style="width:%dpx;height:%dpx" src="%s" alt="">' % (size, size, esc_html(src))
    name = (row['nickname'] or row['username']) if 'nickname' in row.keys() else (row['username'] or '')
    return '<div class="avatar">%s</div>' % esc_html(name[:1])


def new_invite_code(db):
    for _ in range(20):
        code = 'CHY' + ''.join(random.choice(string.ascii_uppercase + string.digits) for _ in range(5))
        if not db.execute('SELECT 1 FROM users WHERE invite_code=?', (code,)).fetchone():
            return code
    return 'CHY' + secrets.token_hex(3).upper()


def _new_cid(db):
    used = set(r['cid'] for r in db.execute("SELECT cid FROM users WHERE cid IS NOT NULL AND cid<>''").fetchall())
    if len(used) >= 10000:
        return ''
    for _ in range(200):
        c = '%04d' % random.randint(0, 9999)
        if c not in used:
            return c
    for i in range(10000):
        c = '%04d' % i
        if c not in used:
            return c
    return ''


def _ensure_user_cids():
    db = get_db()
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_cid ON users(cid) WHERE cid IS NOT NULL AND cid<>''")
    for r in db.execute("SELECT id FROM users WHERE cid IS NULL OR cid=''").fetchall():
        c = _new_cid(db)
        if c:
            db.execute('UPDATE users SET cid=? WHERE id=?', (c, r['id']))
    db.commit()


def ensure_invite_code(u):
    if u['invite_code']:
        return u['invite_code']
    db = get_db()
    code = new_invite_code(db)
    db.execute('UPDATE users SET invite_code=? WHERE id=?', (code, u['id']))
    db.commit()
    return code


def comment_like_btn(kind, cid, u, path):
    db = get_db()
    n = db.execute('SELECT COUNT(*) c FROM comment_likes WHERE kind=? AND ref_id=?', (kind, cid)).fetchone()['c']
    if not u:
        return '<span class="like">👍 %d</span>' % n
    liked = db.execute('SELECT 1 FROM comment_likes WHERE kind=? AND ref_id=? AND user_id=?',
                       (kind, cid, u['id'])).fetchone() is not None
    return ('<form method="post" action="/comment/%s/%d/like" style="display:inline">'
            '<input type="hidden" name="next" value="%s">'
            '<button class="like%s" type="submit">👍 %d</button></form>'
            % (kind, cid, esc_html(path), ' on' if liked else '', n))


def mention_notify(text, actor, link):
    try:
        names = set(re.findall(r'@([A-Za-z0-9_]{3,20})', text or ''))
        if not names:
            return
        db = get_db()
        for nm in names:
            t = db.execute('SELECT id, username FROM users WHERE username=? COLLATE NOCASE', (nm,)).fetchone()
            if t and actor and t['id'] != actor['id']:
                notify(t['id'], '%s 在内容中提到了你' % actor['username'], link)
    except Exception:
        pass


def get_visit_count():
    try:
        return get_db().execute('SELECT COUNT(*) c FROM site_visits').fetchone()['c']
    except Exception:
        return 0


# ---------- 积分 / 等级 / 徽章 ----------
FLEET_BURN = {
    'A320 全部飞机': 2500, 'A330 全部飞机': 5500, 'A350-1000': 6500,
    'B737-800': 2600, 'B777': 7500, 'B787-10': 5800, 'B787-9': 5400,
}
DAILY_TIPS = [
    '起飞前记得完成驾驶舱准备检查，并确认进近简报。',
    '滑行时保持目视外部，速度一般不超过 30 节。',
    '越过抬轮速度 Vr 后温和带杆，避免过度抬轮。',
    '巡航中每 15 分钟检查一次燃油与航向，保持情景意识。',
    '侧风落地：上风方向压杆、下风方向蹬舵，保持跑道中心线。',
    '复飞永远是安全的选择，不要犹豫。',
    '着陆前 1000 英尺建立稳定进近：速度、姿态、航道、下降率都在范围内。',
    '雷雨绕飞时留出至少 20 海里（约 37 公里）的安全距离。',
    '下降计划可用 3:1 规则快速估算：每下降 1000 英尺需要约 3 海里。',
    '高海拔机场空气稀薄，注意密度高度对起飞性能的影响。',
    '油量是安全的底线：滑行油、航段油、备用油都要提前算好。',
    '飞行记录及时填写，方便统计自己的飞行时间与升级。',
]
LEVELS = [(0, '学员'), (50, '副驾驶'), (200, '机长'), (500, '资深机长'), (1000, '教员')]


def level_info(points):
    """返回 (当前等级, 当前等级起点, 下一等级所需, 下一等级名, 进度百分比)"""
    pts = int(points or 0)
    cur = 0
    lvl = LEVELS[0][1]
    for need, name in LEVELS:
        if pts >= need:
            cur, lvl = need, name
    nxt = nxt_name = None
    for need, name in LEVELS:
        if pts < need:
            nxt, nxt_name = need, name
            break
    pct = 100 if nxt is None else max(0, min(100, int((pts - cur) * 100 / (nxt - cur))))
    return lvl, cur, nxt, nxt_name, pct


def add_points(uid, n, reason='积分变动'):
    db = get_db()
    db.execute('UPDATE users SET points=COALESCE(points,0)+? WHERE id=?', (n, uid))
    db.execute('INSERT INTO points_log(user_id,delta,reason,created_at) VALUES(?,?,?,?)',
               (uid, n, reason, now_str()))


def user_badges(uid):
    db = get_db()
    n_fl = db.execute('SELECT COUNT(*) c FROM flights WHERE user_id=?', (uid,)).fetchone()['c']
    t_min = db.execute('SELECT COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=?', (uid,)).fetchone()['s']
    n_claim = db.execute('SELECT COUNT(*) c FROM task_claims WHERE user_id=?', (uid,)).fetchone()['c']
    n_liv = db.execute('SELECT COUNT(*) c FROM liveries WHERE user_id=?', (uid,)).fetchone()['c']
    n_ck = db.execute('SELECT COUNT(*) c FROM checkins WHERE user_id=?', (uid,)).fetchone()['c']
    n_forum = (db.execute('SELECT COUNT(*) c FROM forum_threads WHERE user_id=?', (uid,)).fetchone()['c'] +
               db.execute('SELECT COUNT(*) c FROM forum_replies WHERE user_id=?', (uid,)).fetchone()['c'])
    n_ev = db.execute('SELECT COUNT(*) c FROM event_signups WHERE user_id=?', (uid,)).fetchone()['c']
    n_disp = db.execute('SELECT COUNT(*) c FROM dispatch_releases WHERE user_id=?', (uid,)).fetchone()['c']
    urow = db.execute('SELECT points FROM users WHERE id=?', (uid,)).fetchone()
    pts = int((urow['points'] if urow else 0) or 0)
    defs = [
        ('first_flight', '首飞', '完成第一条飞行记录', n_fl >= 1, n_fl, 1),
        ('ten_flights', '十次飞行', '累计 10 条飞行记录', n_fl >= 10, n_fl, 10),
        ('long_haul', '长途机长', '累计飞行 600 分钟', t_min >= 600, t_min, 600),
        ('task_pioneer', '任务先锋', '确认 1 条执飞航线任务', n_claim >= 1, n_claim, 1),
        ('task_master', '连飞达人', '确认 5 条执飞航线任务', n_claim >= 5, n_claim, 5),
        ('livery_artist', '涂装设计师', '发布 1 件涂装作品', n_liv >= 1, n_liv, 1),
        ('checkin_7', '全勤打卡', '累计签到 7 天', n_ck >= 7, n_ck, 7),
        ('forum_star', '论坛新星', '发布 3 条讨论或回复', n_forum >= 3, n_forum, 3),
        ('event_goer', '活动参与者', '报名 1 场连飞活动', n_ev >= 1, n_ev, 1),
        ('first_dispatch', '初次放行', '签发第一份签派单', n_disp >= 1, n_disp, 1),
        ('points_200', '积分达人', '累计获得 200 积分', pts >= 200, pts, 200),
    ]
    return [dict(code=c, name=n, desc=d, earned=e, cur=cur, target=t) for c, n, d, e, cur, t in defs]


def _app_meta_get(key, default=''):
    try:
        row = get_db().execute('SELECT value FROM app_meta WHERE key=?', (key,)).fetchone()
        return row['value'] if row else default
    except Exception:
        return default


def _badge_unlock_sync(uid):
    """记录已解锁徽章；首次放行奖励 1000 积分，解锁后发 CHYFLY 邮件。"""
    db = get_db()
    u = db.execute('SELECT email FROM users WHERE id=?', (uid,)).fetchone()
    if not u:
        return
    for b in user_badges(uid):
        if not b['earned']:
            continue
        row = db.execute('SELECT email_sent,rewarded FROM badge_unlocks WHERE user_id=? AND code=?',
                         (uid, b['code'])).fetchone()
        if not row:
            db.execute('INSERT OR IGNORE INTO badge_unlocks(user_id,code,unlocked_at,email_sent,rewarded) VALUES(?,?,?,0,0)',
                       (uid, b['code'], now_str()))
            row = db.execute('SELECT email_sent,rewarded FROM badge_unlocks WHERE user_id=? AND code=?',
                             (uid, b['code'])).fetchone()
            if b['code'] == 'first_dispatch' and row and not row['rewarded']:
                add_points(uid, 1000, '成就奖励：初次放行')
                db.execute('UPDATE badge_unlocks SET rewarded=1 WHERE user_id=? AND code=?',
                           (uid, 'first_dispatch'))
                db.commit()
                row = db.execute('SELECT email_sent,rewarded FROM badge_unlocks WHERE user_id=? AND code=?',
                                 (uid, b['code'])).fetchone()
        if not row or row['email_sent']:
            continue
        if not _mail_ready():
            continue
        if not _user_email_address(uid):
            db.execute('UPDATE badge_unlocks SET email_sent=1 WHERE user_id=? AND code=?', (uid, b['code']))
            db.commit()
            continue
        body = ('<p style="margin:0 0 12px;font-size:15px;line-height:1.6">恭喜达成成就「<b>%s</b>」——%s。</p>'
                % (esc_html(b['name']), esc_html(b['desc'])))
        if b['code'] == 'first_dispatch':
            body += '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">奖励 <b>1000 积分</b>已存入你的账户。</p>'
        url = SITE_URL + ('/dispatch' if b['code'] == 'first_dispatch' else '/badges')
        ok, msg = _send_email_to_user(uid, '成就解锁：' + b['name'], '成就解锁：' + b['name'],
                                      body, url, '查看详情')
        if ok:
            db.execute('UPDATE badge_unlocks SET email_sent=1 WHERE user_id=? AND code=?', (uid, b['code']))
            db.commit()
    db.commit()


@app.before_request
def _badge_email_tick():
    try:
        if request.endpoint == 'static':
            return
        uid = session.get('uid')
        if not uid:
            return
        now = int(time.time())
        if now - int(session.get('badge_sync_ts') or 0) < 60:
            return
        session['badge_sync_ts'] = now
        _badge_unlock_sync(uid)
    except Exception:
        pass


def _backfill_badge_unlocks():
    db = get_db()
    if db.execute("SELECT 1 FROM app_meta WHERE key='badge_unlocks_v1'").fetchone():
        return
    for u in db.execute('SELECT id FROM users').fetchall():
        for b in user_badges(u['id']):
            if b['earned'] and b['code'] != 'first_dispatch':
                db.execute('INSERT OR IGNORE INTO badge_unlocks(user_id,code,unlocked_at,email_sent,rewarded) VALUES(?,?,?,1,0)',
                           (u['id'], b['code'], now_str()))
    db.execute("INSERT OR REPLACE INTO app_meta(key,value) VALUES('badge_unlocks_v1','1')")
    db.commit()


# ==========================================================================
# 首页（免责声明）
# ==========================================================================
@app.route('/')
def home():
    db = get_db()
    now = datetime.now().strftime('%Y-%m-%dT%H:%M')
    events = db.execute(
        "SELECT e.id, e.title, e.route, e.event_time, "
        "(SELECT COUNT(*) FROM event_signups s WHERE s.event_id=e.id) AS c "
        "FROM events e WHERE e.event_time>=? ORDER BY e.event_time LIMIT 5",
        (now,)).fetchall()
    event_html = []
    for e in events:
        route = (e['route'] or '—')
        etime = (e['event_time'] or '').replace('T', ' ')[:16]
        event_html.append(
            '<a class="home-event" href="/events/%d">'
            '<span class="home-event-main"><b>%s</b><small>%s · %s</small></span>'
            '<span class="tag">%d 人报名</span></a>'
            % (e['id'], esc_html(e['title']), esc_html(route), esc_html(etime), int(e['c'] or 0)))
    if not event_html:
        event_html = ['<div class="home-empty">近期暂无活动，<a href="/events">去发布或查看全部活动</a></div>']
    body = frag('''<div class="home-page">
<section class="home-hero">
  <h1>CHYFLY</h1>
  <p class="home-sub">从第一次连飞开始，和 CHYFLY 一起飞</p>
  <div class="home-actions">
    {% if user %}
    <a class="btn big" href="/profile">进入工作台</a>
    <a class="btn big ghost" href="/features">功能中心</a>
    {% else %}
    <a class="btn big" href="/register">立即注册</a>
    <a class="btn big ghost" href="/login">立即登录</a>
    {% endif %}
    <a class="btn big home-qq" href="/cooperation">加入QQ群</a>
  </div>
</section>

<a class="home-feature" href="/features">
  <span class="home-feature-glow"></span>
  <span class="home-feature-mark"><img src="/icon.png" alt=""></span>
  <span class="home-feature-copy">
    <b>CHYFLY 功能中心</b>
    <small>飞行计划、签派、天气、考核、社区与 312 项功能</small>
  </span>
  <span class="home-feature-cta">进入功能中心 →</span>
</a>

<section class="home-events">
  <div class="home-section-head"><span>近期活动</span><a href="/events">全部活动 →</a></div>
  {{ event_html|safe }}
</section>
</div>''', event_html=''.join(event_html))
    return render(body, '首页')


# ==========================================================================
# 注册 / 登录
# ==========================================================================

# ==========================================================================
# 邮件发信 / 邮箱验证码（Brevo HTTPS API，不依赖 SMTP）
# ==========================================================================
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
_USERNAME_RE = re.compile(r'^[A-Za-z0-9_\u4e00-\u9fff]{2,16}$')


def _username_ok(name):
    name = (name or '').strip()
    return bool(_USERNAME_RE.fullmatch(name)) and not re.fullmatch(r'\d{4}', name)


def _password_ok(pw):
    pw = pw or ''
    return 8 <= len(pw) <= 64 and bool(re.search(r'[A-Za-z]', pw)) and bool(re.search(r'\d', pw))


def _mail_settings():
    try:
        return get_db().execute('SELECT * FROM mail_settings WHERE id=1').fetchone()
    except Exception:
        return None


def _mail_ready():
    s = _mail_settings()
    if not s or not s['enabled']:
        return False
    if (s['provider'] or 'brevo').strip().lower() == 'emailjs':
        return bool((s['ej_service'] or '').strip() and (s['ej_template'] or '').strip()
                    and (s['ej_public'] or '').strip() and (s['ej_private'] or '').strip())
    return bool((s['api_key'] or '').strip() and (s['sender_email'] or '').strip())


def _email_html(title, body_html, action_url='', action_label='查看详情', plain_footer=True):
    """CHYFLY 卡片式邮件外壳（内联样式，适配 Gmail / 手机邮箱）。"""
    action = ''
    if action_url:
        action = ('<div style="margin:22px 0 4px"><a href="%s" style="display:inline-block;background:#111;color:#fff;'
                  'text-decoration:none;padding:11px 20px;border-radius:10px;font-size:14px;font-weight:700">%s</a></div>'
                  % (esc_html(action_url), esc_html(action_label or '查看详情')))
    footer = ('<p style="margin:0">请登录 <a href="%s/" style="color:#0071e3;text-decoration:none">%s 官网</a> 查看详情。'
              '若对结果有疑问，可通过 <a href="%s/help" style="color:#0071e3;text-decoration:none">帮助中心</a> 联系管理员。</p>'
              % (SITE_URL, BRAND_NAME, SITE_URL)) if plain_footer else ''
    html = (
        '<div style="margin:0;padding:28px 12px;background:#f5f5f7;'
        'font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',\'PingFang SC\',\'Microsoft YaHei\',sans-serif;'
        'color:#1d1d1f">'
        '<div style="max-width:560px;margin:0 auto">'
        '<div style="font-size:26px;line-height:1.2;font-weight:800;letter-spacing:.5px;color:#111;padding:0 4px 16px">%s</div>'
        '<div style="background:#fff;border:1px solid #e9e9ee;border-radius:18px;padding:26px 24px">'
        '<h2 style="margin:0 0 18px;font-size:20px;line-height:1.4;color:#111;font-weight:800">%s</h2>'
        + body_html + action +
        '<div style="border-top:1px solid #ececf0;margin-top:24px;padding-top:16px;font-size:12px;line-height:1.7;color:#8a8a94">%s</div>'
        '</div>'
        '<div style="text-align:center;font-size:11px;line-height:1.7;color:#9a9aa3;padding:18px 10px 0">'
        '© 2026 CHYFLY - All rights reserved<br>此邮件由系统自动发送，请勿直接回复</div>'
        '</div></div>') % (BRAND_NAME, esc_html(title), footer)
    return html


def _user_email_address(uid):
    try:
        row = get_db().execute('SELECT email FROM users WHERE id=?', (uid,)).fetchone()
    except Exception:
        return ''
    em = (row['email'] if row else '') or ''
    em = em.strip().lower()
    if not em or not _EMAIL_RE.match(em) or em.endswith('@chy.example') or em.endswith('@chy.local'):
        return ''
    return em


def _send_email_to_user(uid, subject, title, body_html, action_url='', action_label='查看详情', plain=''):
    if not _mail_ready():
        return False, '邮件服务尚未配置'
    em = _user_email_address(uid)
    if not em:
        return False, '用户未绑定可用邮箱'
    if not (subject or '').startswith(BRAND_NAME):
        subject = BRAND_NAME + ' · ' + (subject or '通知')
    text = plain or (title + '\n\n' + re.sub(r'<[^>]+>', '', body_html or '') + '\n\n' + SITE_URL)
    return _mail_send(em, subject, text, _email_html(title, body_html, action_url, action_label))


def _send_application_result(uid, kind, position, approved, path='/apply'):
    state = '已通过' if approved else '未通过'
    title = '%s%s' % (kind, state)
    if approved:
        body = ('<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你好：</p>'
                '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你申请的「<b>%s</b>」%s，欢迎加入 CHYFLY。</p>'
                % (esc_html(kind), state))
    else:
        body = ('<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你好：</p>'
                '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你申请的「<b>%s</b>」%s，感谢你的参与，请继续努力。</p>'
                % (esc_html(kind), state))
    return _send_email_to_user(uid, 'CHYFLY · ' + title, title, body,
                               SITE_URL + path, '查看申请')


def _mail_send(to_email, subject, text, html=''):
    import urllib.request, urllib.error
    s = _mail_settings()
    if not _mail_ready() or not s:
        return False, '邮件服务尚未配置'
    to_email = (to_email or '').strip().lower()
    if not _EMAIL_RE.match(to_email):
        return False, '收件邮箱格式不正确'
    import json as _json
    provider = (s['provider'] or 'brevo').strip().lower()
    if provider == 'emailjs':
        payload = {
            'service_id': (s['ej_service'] or '').strip(),
            'template_id': (s['ej_template'] or '').strip(),
            'user_id': (s['ej_public'] or '').strip(),
            'accessToken': (s['ej_private'] or '').strip(),
            'template_params': {
                'to_email': to_email, 'subject': subject, 'message': text,
                'from_name': (s['sender_name'] or BRAND_NAME).strip(),
                'html': html or _email_html('CHYFLY 通知', '<p>' + esc_html(text).replace('\n', '<br>') + '</p>'),
            },
        }
        req = urllib.request.Request(
            'https://api.emailjs.com/api/v1.0/email/send',
            data=_json.dumps(payload, ensure_ascii=False).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'Accept': 'application/json',
                     'User-Agent': 'CHYVirtualAirline/1.0'},
            method='POST')
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                resp.read()
            return True, '已发送'
        except urllib.error.HTTPError as e:
            msg = ''
            try:
                msg = e.read().decode('utf-8', 'replace')[:300]
            except Exception:
                pass
            return False, msg or ('EmailJS HTTP %s' % e.code)
        except Exception:
            return False, '无法连接 EmailJS 发信服务，请稍后重试'
    payload = {
        'sender': {'name': (s['sender_name'] or BRAND_NAME).strip(), 'email': (s['sender_email'] or '').strip().lower()},
        'to': [{'email': to_email}],
        'subject': subject,
        'textContent': text,
        'htmlContent': html or _email_html('CHYFLY 通知', '<p>' + esc_html(text).replace('\n', '<br>') + '</p>'),
    }
    req = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email',
        data=_json.dumps(payload, ensure_ascii=False).encode('utf-8'),
        headers={'api-key': (s['api_key'] or '').strip(), 'Content-Type': 'application/json', 'Accept': 'application/json',
                 'User-Agent': 'CHYVirtualAirline/1.0'},
        method='POST')
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            resp.read()
        return True, '已发送'
    except urllib.error.HTTPError as e:
        msg = ''
        try:
            j = _json.loads(e.read().decode('utf-8', 'replace'))
            msg = j.get('message') or j.get('error') or ''
        except Exception:
            pass
        return False, msg or ('Brevo HTTP %s' % e.code)
    except Exception:
        return False, '无法连接 Brevo 发信服务，请稍后重试'


def _email_code_issue(email, purpose):
    db = get_db()
    now = time.time()
    email = (email or '').strip().lower()
    if not _mail_ready():
        raise ValueError('邮件服务尚未配置，请联系管理员')
    last = db.execute("SELECT expires_at FROM email_codes WHERE email=? AND purpose=? AND used=0 ORDER BY id DESC LIMIT 1",
                      (email, purpose)).fetchone()
    if last and last['expires_at'] > now + 540:
        raise ValueError('发送过于频繁，请 60 秒后再试')
    db.execute('UPDATE email_codes SET used=1 WHERE email=? AND purpose=? AND used=0', (email, purpose))
    code = '%06d' % random.randint(0, 999999)
    db.execute('INSERT INTO email_codes(email,code,purpose,expires_at,used) VALUES(?,?,?,?,0)',
               (email, code, purpose, int(now + 600)))
    db.commit()
    labels = {'register': '注册', 'reset': '找回密码', 'email': '修改邮箱'}
    label = labels.get(purpose, '身份')
    subject = 'CHYFLY · %s验证码' % label
    text = ('你的 CHYFLY %s验证码是：%s\n\n'
            '验证码 10 分钟内有效，请勿转发给他人。\n如果这不是你本人的操作，请忽略本邮件。\n\nCHYFLY') % (label, code)
    body_html = ('<p style="margin:0 0 14px;font-size:15px;line-height:1.6">你正在进行%s操作。</p>'
                 '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你的验证码如下，10 分钟内有效：</p>'
                 '<div style="font-size:32px;font-weight:800;letter-spacing:6px;background:#f5f5f7;border-radius:12px;padding:16px 18px;display:inline-block;margin:4px 0 14px;color:#111">%s</div>'
                 '<p style="margin:0;font-size:13px;color:#6e6e73;line-height:1.7">若非本人操作，请忽略此邮件。请勿将验证码转发给他人。</p>'
                 % (esc_html(label), esc_html(code)))
    html = _email_html('%s验证码' % label, body_html, plain_footer=False)
    ok, msg = _mail_send(email, subject, text, html)
    if not ok:
        db.execute('UPDATE email_codes SET used=1 WHERE email=? AND purpose=? AND used=0', (email, purpose))
        db.commit()
        raise ValueError('邮件发送失败：%s' % msg)
    return code


def _email_code_check(email, purpose, code):
    db = get_db()
    code = (code or '').strip()
    email = (email or '').strip().lower()
    if not code:
        return False
    row = db.execute("SELECT id,code FROM email_codes WHERE email=? AND purpose=? AND used=0 AND expires_at>? ORDER BY id DESC LIMIT 1",
                     (email, purpose, int(time.time()))).fetchone()
    if not row:
        return False
    try:
        good = secrets.compare_digest(str(row['code']), code)
    except Exception:
        good = False
    if good:
        db.execute('UPDATE email_codes SET used=1 WHERE id=?', (row['id'],))
        db.commit()
        return True
    return False


@app.route('/email/code', methods=['POST'])
def email_code_send():
    if not _mail_ready():
        return jsonify(ok=False, message='邮件服务尚未配置，请联系管理员'), 400
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not data:
        data = request.form
    purpose = (data.get('purpose') or '').strip()
    email = (data.get('email') or '').strip().lower()[:80]
    account = (data.get('account') or '').strip()[:80]
    if purpose not in ('register', 'reset', 'email'):
        return jsonify(ok=False, message='验证码用途无效'), 400
    if purpose == 'register':
        if not _EMAIL_RE.match(email):
            return jsonify(ok=False, message='请输入正确的邮箱地址'), 400
        if get_db().execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
            return jsonify(ok=False, message='该邮箱已被注册'), 400
        try:
            _email_code_issue(email, 'register')
        except ValueError as e:
            return jsonify(ok=False, message=str(e)), 400
        return jsonify(ok=True, message='注册验证码已发送，请查收邮箱')
    if purpose == 'reset':
        if not account:
            return jsonify(ok=False, message='请输入 CID、用户名或注册邮箱'), 400
        u = get_db().execute('SELECT * FROM users WHERE cid=? OR username=? COLLATE NOCASE OR email=?', (account, account, account.lower())).fetchone()
        if not u:
            return jsonify(ok=True, message='如果该账号存在且已绑定邮箱，验证码已发送')
        em = (u['email'] or '').strip().lower()
        if not _EMAIL_RE.match(em) or em.endswith('@chy.local') or em.endswith('@chy.example'):
            return jsonify(ok=True, message='如果该账号存在且已绑定邮箱，验证码已发送')
        try:
            _email_code_issue(em, 'reset')
        except ValueError as e:
            return jsonify(ok=False, message=str(e)), 400
        return jsonify(ok=True, message='如果该账号存在且已绑定邮箱，验证码已发送')
    # purpose == email (change/bind)
    u = current_user()
    if not u:
        return jsonify(ok=False, message='请先登录'), 401
    if not _EMAIL_RE.match(email):
        return jsonify(ok=False, message='请输入正确的新邮箱地址'), 400
    if email == (u['email'] or '').strip().lower():
        return jsonify(ok=False, message='新邮箱与当前邮箱相同'), 400
    if get_db().execute('SELECT 1 FROM users WHERE email=? AND id<>?', (email, u['id'])).fetchone():
        return jsonify(ok=False, message='该邮箱已被使用'), 400
    try:
        _email_code_issue(email, 'email')
    except ValueError as e:
        return jsonify(ok=False, message=str(e)), 400
    return jsonify(ok=True, message='验证码已发送到新邮箱，请查收')


@app.route('/admin/mail', methods=['GET', 'POST'])
@admin_required
def admin_mail_page():
    db = get_db()
    if request.method == 'POST':
        existing = _mail_settings()
        provider = (request.form.get('provider') or 'brevo').strip().lower()
        if provider not in ('brevo', 'emailjs'):
            provider = 'brevo'
        api_key = (request.form.get('api_key') or '').strip()
        if not api_key and existing and not request.form.get('clear_key'):
            api_key = existing['api_key'] or ''
        ej_private = (request.form.get('ej_private') or '').strip()
        if not ej_private and existing and not request.form.get('clear_ej'):
            ej_private = existing['ej_private'] or ''
        ej_service = (request.form.get('ej_service') or '').strip()[:40]
        if not ej_service and existing:
            ej_service = existing['ej_service'] or ''
        ej_template = (request.form.get('ej_template') or '').strip()[:40]
        if not ej_template and existing:
            ej_template = existing['ej_template'] or ''
        ej_public = (request.form.get('ej_public') or '').strip()[:80]
        if not ej_public and existing:
            ej_public = existing['ej_public'] or ''
        sender_email = (request.form.get('sender_email') or '').strip().lower()[:80]
        sender_name = (request.form.get('sender_name') or '').strip()[:60] or 'CHYFLY'
        enabled = 1 if request.form.get('enabled') else 0
        bad = (provider == 'brevo' and sender_email and not _EMAIL_RE.match(sender_email))
        if bad:
            flash('发件邮箱格式不正确', 'warn')
        else:
            if provider == 'emailjs':
                if enabled and not (ej_service and ej_template and ej_public and ej_private):
                    enabled = 0
                    flash('已保存，但 EmailJS 的 Service ID / Template ID / Public Key / Private Key 未填全，暂未启用', 'warn')
                else:
                    flash('邮件设置已保存', 'ok')
            else:
                if enabled and (not api_key or not sender_email):
                    enabled = 0
                    flash('已保存，但缺少 API Key 或发件邮箱，暂未启用', 'warn')
                else:
                    flash('邮件设置已保存', 'ok')
            db.execute('INSERT OR REPLACE INTO mail_settings(id,provider,api_key,sender_email,sender_name,ej_service,ej_template,ej_public,ej_private,enabled,updated_at) VALUES(1,?,?,?,?,?,?,?,?,?,?)',
                       (provider, api_key, sender_email, sender_name, ej_service, ej_template, ej_public, ej_private, enabled, now_str()))
            db.commit()
    s = _mail_settings()
    configured = _mail_ready()
    provider_now = (s['provider'] if s and s['provider'] else 'brevo').lower()
    enabled_checked = ' checked' if (s and s['enabled']) else ''
    brevo_sel = ' selected' if provider_now != 'emailjs' else ''
    ej_sel = ' selected' if provider_now == 'emailjs' else ''
    api_state = '已保存' if (s and (s['api_key'] or '').strip()) else '未保存'
    ej_state = '已保存' if (s and (s['ej_private'] or '').strip()) else '未保存'
    parts = ['<h2 class="pagetitle">邮件设置</h2>',
             '<p class="pagesub">用 Brevo 或 EmailJS 的 HTTPS API 发信（不依赖 SMTP）；用于注册、忘记密码、修改邮箱的验证码。</p>',
             '<div class="card"><h3>当前状态</h3><p>邮件验证码：%s ｜ 发信方式：%s</p>'
             '<p class="muted" style="font-size:12px">Brevo 需要手机验证；没有手机号可改用 EmailJS（只需邮箱注册 + Gmail 授权）。</p></div>'
             % ('<b style="color:#1e7a3c">已启用</b>' if configured else '<b style="color:#8a5d00">未启用 / 未配置完整</b>',
                'EmailJS' if provider_now == 'emailjs' else 'Brevo')]
    parts.append('<div class="card"><h3>发信配置</h3><form method="post" class="form">')
    parts.append('<label>发信方式<select name="provider" id="mailProvider">'
                 '<option value="brevo"%s>Brevo API（需要手机号验证）</option>'
                 '<option value="emailjs"%s>EmailJS（邮箱注册 + Gmail 授权，不需要手机号）</option>'
                 '</select></label>' % (brevo_sel, ej_sel))
    parts.append('<label>发件人名称<input name="sender_name" value="%s" maxlength="60"></label>' %
                 esc_html(s['sender_name'] if s and s['sender_name'] else BRAND_NAME))
    parts.append('<div id="brevoFields" style="margin-top:8px">'
                 '<h3>Brevo API</h3>'
                 '<p class="muted" style="font-size:12px">Brevo → SMTP &amp; API → API Keys 创建 key；Senders 中验证发件邮箱。'
                 '已有的 API Key：%s。</p>'
                 '<label>Brevo API Key<input type="password" name="api_key" autocomplete="off" placeholder="留空 = 保持已保存的 Key"></label>'
                 '<label>发件邮箱<input type="email" name="sender_email" value="%s" placeholder="yourname@gmail.com"></label>'
                 '<label><input type="checkbox" name="clear_key" value="1"> 清除已保存的 Brevo API Key</label></div>'
                 % (esc_html(api_state), esc_html(s['sender_email'] if s and s['sender_email'] else '')))
    parts.append('<div id="emailjsFields" style="margin-top:8px">'
                 '<h3>EmailJS</h3>'
                 '<p class="muted" style="font-size:12px">EmailJS 注册只需邮箱；使用 Gmail 授权，不走 SMTP。已有 Private Key：%s。</p>'
                 '<p class="muted" style="font-size:12px">步骤：EmailJS 注册 → Email Services → Add New Service → Gmail → Connect；'
                 'Email Templates → 新建模板，To Email 填 <code>&#123;&#123;to_email&#125;&#125;</code>，'
                 'Subject 填 <code>&#123;&#123;subject&#125;&#125;</code>，Content 填 <code>&#123;&#123;message&#125;&#125;</code>；'
                 'Account → General → API Keys 复制 Public Key / Private Key；'
                 'Account → Security 勾选 <b>Allow EmailJS API for non-browser applications</b>。</p>'
                 '<div class="row2"><label>Service ID<input name="ej_service" value="%s" maxlength="40" placeholder="service_xxxxxxx"></label>'
                 '<label>Template ID<input name="ej_template" value="%s" maxlength="40" placeholder="template_xxxxxxx"></label></div>'
                 '<div class="row2"><label>Public Key<input name="ej_public" value="%s" maxlength="80" placeholder="Public Key"></label>'
                 '<label>Private Key<input type="password" name="ej_private" autocomplete="off" placeholder="留空 = 保持已保存的 Private Key"></label></div>'
                 '<label><input type="checkbox" name="clear_ej" value="1"> 清除已保存的 EmailJS Private Key</label></div>'
                 % (esc_html(ej_state), esc_html(s['ej_service'] if s and s['ej_service'] else ''),
                    esc_html(s['ej_template'] if s and s['ej_template'] else ''),
                    esc_html(s['ej_public'] if s and s['ej_public'] else '')))
    parts.append('<label><input type="checkbox" name="enabled" value="1"%s> 启用邮件验证码</label>' % enabled_checked)
    parts.append('<button class="btn" type="submit">保存邮件设置</button></form></div>')
    parts.append('<div class="card"><h3>测试发信</h3><form method="post" action="/admin/mail/test" class="form">'
                 '<label>测试收件邮箱<input type="email" name="to" required placeholder="yourname@gmail.com"></label>'
                 '<button class="btn" type="submit">发送测试邮件</button></form></div>')
    parts.append('<script>(function(){var p=document.getElementById("mailProvider");'
                 'if(!p)return;function t(){var b=document.getElementById("brevoFields"),e=document.getElementById("emailjsFields");'
                 'if(b)b.style.display=(p.value==="brevo")?"":"none";if(e)e.style.display=(p.value==="emailjs")?"":"none";}'
                 'p.addEventListener("change",t);t();})();</script>')
    parts.append('<p><a class="btn ghost" href="/admin">← 返回管理后台</a></p>')
    return render(''.join(parts), '邮件设置')


@app.route('/admin/mail/test', methods=['POST'])
@admin_required
def admin_mail_test():
    to = (request.form.get('to') or '').strip().lower()
    if not _mail_ready():
        flash('请先保存并启用邮件发信配置', 'warn')
    else:
        ok, msg = _mail_send(to, 'CHYFLY · 发信测试',
                             '这是一封来自 CHYFLY 官网的测试邮件。\n如果你收到这封邮件，说明邮件发信配置成功。')
        flash(('测试邮件已发送，请查收' if ok else ('测试发送失败：' + msg)), 'ok' if ok else 'warn')
    return redirect(url_for('admin_mail_page'))


@app.route('/cid/random', methods=['GET', 'POST'])
def cid_random():
    n = int(session.get('cid_rand_n') or 0)
    if n >= 15:
        return jsonify({'ok': False, 'message': '本次会话随机 CID 次数已用完，请手动填写 4 位数字'}), 429
    if not _rate_allow('CID:' + _client_ip(), 30, 600):
        return jsonify({'ok': False, 'message': '操作过于频繁，请稍后再试'}), 429
    db = get_db()
    c = _new_cid(db)
    if not c:
        return jsonify({'ok': False, 'message': 'CID 已用完，请联系管理员'}), 503
    session['cid_rand_n'] = n + 1
    return jsonify({'ok': True, 'cid': c})


AUTH_STYLE = """<style>
body.auth-page{background:#f5f6fa!important;color:#1d1d1f!important}
body.auth-page .topbar{position:static!important;background:#fff!important;border-bottom:1px solid #ececf0!important;box-shadow:none!important;backdrop-filter:none!important}
body.auth-page .topbar .ctybadge,body.auth-page .topbar .hqlink,body.auth-page .topbar .ham,body.auth-page .topbar .menu{display:none!important}
body.auth-page .brandtext{color:#111!important}
body.auth-page .brandtext small{color:#8a8a94!important}
body.auth-page .utcclock{color:#6e6e73!important}
body.auth-page .footer,body.auth-page .sitenotice,body.auth-page .mobnav{display:none!important}
body.auth-page main.wrap{max-width:none!important;width:100%!important;padding:0!important;margin:0!important}
.regsplit{display:grid;grid-template-columns:minmax(0,1.06fr) minmax(0,.94fr);min-height:calc(100vh - 56px);background:#fbfbfd}
.reg-visual{position:relative;overflow:hidden;display:flex;flex-direction:column;justify-content:space-between;padding:38px 46px;color:#fff;background:#0b2b4a url('/reg_bg.jpg') center 45%/cover no-repeat}
.reg-visual:before{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(5,25,45,.15) 0%,rgba(5,25,45,.18) 40%,rgba(5,25,45,.78) 100%)}
.reg-visual > *{position:relative;z-index:1}
.rv-brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;letter-spacing:.5px}
.rv-brand img{width:34px;height:34px;border-radius:50%;background:#fff;padding:3px;object-fit:contain}
.rv-content h1{font-size:42px;line-height:1.2;font-weight:800;letter-spacing:-.5px;margin:0 0 12px;color:#fff}
.rv-content p{font-size:14px;color:#ffffffd9;margin:0;letter-spacing:.5px}
.rv-src{font-size:11px;color:#ffffffa8}
.rv-src a{color:#ffffffd9;text-decoration:underline}
.reg-panel{background:#fbfbfd;display:flex;align-items:center;justify-content:center;padding:32px 22px}
.reg-box{width:100%;max-width:392px}
.reg-mark{width:46px;height:46px;border-radius:50%;display:block;margin:0 auto 12px;object-fit:contain}
.reg-box h2{font-size:28px;line-height:1.2;text-align:center;font-weight:800;color:#111;margin:0 0 8px}
.reg-sub{text-align:center;color:#6e6e73;font-size:13px;margin:0 0 24px}
.rg-field{margin-bottom:13px}
.rg-field label{display:block;font-size:12.5px;font-weight:600;color:#1d1d1f;margin-bottom:5px}
.rg-field label .req{color:#ff3b30}
.rg-field label .opt{font-weight:400;color:#8e8e93;font-size:11px}
.rg-field input[type=text],.rg-field input[type=email],.rg-field input[type=password],.rg-field input[type=number]{width:100%;height:46px;border:1px solid #d2d2d7;border-radius:10px;padding:0 13px;font-size:14px;background:#fff;color:#111;outline:none;font-family:inherit}
.rg-field input:focus{border-color:#0071e3;box-shadow:0 0 0 3px rgba(0,113,227,.10)}
.rg-inline{display:flex;align-items:center;gap:8px}
.rg-inline input{flex:1;min-width:0}
.rg-btn{height:46px;padding:0 15px;border:1px solid #d2d2d7;border-radius:10px;background:#f5f5f7;color:#1d1d1f;font-size:13px;font-weight:600;white-space:nowrap;cursor:pointer;font-family:inherit}
.rg-btn:hover{background:#ececf0}
.rg-btn:disabled{opacity:.55;cursor:default}
.rg-help{font-size:11px;line-height:1.5;color:#8e8e93;margin:5px 0 0}
.rg-check{display:flex;align-items:flex-start;gap:8px;font-size:12px;line-height:1.5;color:#6e6e73;margin:12px 0 16px}
.rg-check input{margin-top:2px;accent-color:#0071e3}
.rg-check a{color:#0071e3}
.reg-submit{width:100%;height:48px;border:0;border-radius:999px;background:#0071e3;color:#fff;font-size:15px;font-weight:700;cursor:pointer;font-family:inherit;box-shadow:0 6px 18px rgba(0,113,227,.25)}
.reg-submit:hover{background:#0066cc}
.reg-links{text-align:center;font-size:12px;color:#6e6e73;margin-top:16px;line-height:1.8}
.reg-links a{color:#0071e3}
@media (max-width:900px){.regsplit{grid-template-columns:1fr;min-height:auto}.reg-visual{min-height:230px;padding:24px 22px}.rv-content h1{font-size:30px}.reg-panel{padding:26px 16px}.reg-box{max-width:420px}}
html[data-theme="dark"] body.auth-page{background:#f5f6fa!important;color:#1d1d1f!important}
html[data-theme="dark"] body.auth-page .topbar{background:#fff!important}
html[data-theme="dark"] body.auth-page .brandtext{color:#111!important}
</style>"""


@app.route('/register', methods=['GET', 'POST'])
def register():
    db = get_db()

    def reg_page(invite=''):
        mr = _mail_ready()
        style = AUTH_STYLE
        left = ('<div class="reg-visual">'
                '<div class="rv-brand"><img src="/icon.png" alt=""><span>CHYFLY</span></div>'
                '<div class="rv-content"><h1>加入 CHYFLY，<br>开始你的连飞旅程</h1>'
                '<p>训练 · 考核 · 连飞 · 一起飞</p></div>'
                '<div class="rv-src">图片：<a href="https://unsplash.com" target="_blank" rel="noopener">Unsplash</a></div>'
                '</div>')
        parts = []
        parts.append('<div class="reg-panel"><div class="reg-box">')
        parts.append('<img class="reg-mark" src="/icon.png" alt="CHYFLY">')
        parts.append('<h2>创建 CHYFLY 账号</h2><p class="reg-sub">加入 CHYFLY，开启你的连飞之旅</p>')
        parts.append('<form method="post" autocomplete="off">')
        parts.append('<input type="hidden" name="invite" value="%s">' % esc_html(invite))
        parts.append('<div class="rg-field"><label for="regCid">CID <span class="req">*</span></label>'
                     '<div class="rg-inline"><input type="text" id="regCid" name="cid" required inputmode="numeric" maxlength="4" pattern="[0-9]{4}" placeholder="4 位数字" autocomplete="off">'
                     '<button class="rg-btn" type="button" id="regCidRand">随机</button></div>'
                     '<p class="rg-help" id="regCidMsg">4 位数字，注册后不可修改；随机 CID 每会话限 15 次。</p></div>')
        parts.append('<div class="rg-field"><label for="regUsername">用户名 <span class="req">*</span></label>'
                     '<input type="text" id="regUsername" name="username" required maxlength="16" pattern="[A-Za-z0-9_\\u4e00-\\u9fff]{2,16}" placeholder="2–16 位，中英文/数字/下划线" autocomplete="username">'
                     '<p class="rg-help">注册后可用 CID、用户名或邮箱登录；用户名需 2–16 位，不能是纯 4 位数字。</p></div>')
        parts.append('<div class="rg-field"><label for="regEmail">邮箱 <span class="req">*</span></label>'
                     '<div class="rg-inline"><input type="email" id="regEmail" name="email" required placeholder="用于接收验证码" autocomplete="email">')
        if mr:
            parts.append('<button class="rg-btn" type="button" id="regSendCode">发送验证码</button></div>')
            parts.append('<p class="rg-help" id="regCodeMsg">点击发送验证码，10 分钟内有效。</p></div>')
            parts.append('<div class="rg-field"><label for="regCode">邮箱验证码 <span class="req">*</span></label>'
                         '<input type="text" id="regCode" name="email_code" required inputmode="numeric" maxlength="6" placeholder="输入验证码" autocomplete="one-time-code"></div>')
        else:
            parts.append('</div><p class="rg-help">邮件验证码尚未配置，暂时使用验证信息。</p></div>')
        parts.append('<div class="rg-field"><label for="regQQ">QQ 号 <span class="opt">选填，填写后自动绑定 QQ 头像</span></label>'
                     '<input type="text" id="regQQ" name="qq" inputmode="numeric" maxlength="12" placeholder="用于展示头像，可不填" autocomplete="off"></div>')
        parts.append('<div class="rg-field"><label for="regPw">密码 <span class="req">*</span></label>'
                     '<input type="password" id="regPw" name="password" required minlength="8" maxlength="64" placeholder="8–64 位，含字母和数字" autocomplete="new-password"></div>')
        parts.append('<div class="rg-field"><label for="regPw2">确认密码 <span class="req">*</span></label>'
                     '<input type="password" id="regPw2" name="password2" required minlength="8" maxlength="64" placeholder="再次输入密码" autocomplete="new-password"></div>')
        if not mr:
            parts.append('<div class="rg-field"><label for="regVcode">验证信息 <span class="req">*</span></label>'
                         '<input type="password" id="regVcode" name="vcode" required minlength="4" maxlength="20" placeholder="4–20 位，不要包含空格"></div>')
            parts.append('<div class="rg-field"><label for="regVcode2">确认验证信息 <span class="req">*</span></label>'
                         '<input type="password" id="regVcode2" name="vcode2" required minlength="4" maxlength="20" placeholder="再次输入验证信息"></div>')
        parts.append('<label class="rg-check"><input type="checkbox" name="agree" value="1" required> '
                     '<span>我已阅读并同意 <a href="/terms">《用户政策》</a> 与 <a href="/privacy">《隐私政策》</a></span></label>')
        parts.append('<button class="reg-submit" type="submit">注册</button></form>')
        parts.append('<p class="reg-links">已有账号？<a href="/login">直接登录</a> · <a href="/">返回首页</a></p>')
        parts.append('</div></div>')
        js = """<script>
(function(){
  var cid=document.getElementById('regCid'), rb=document.getElementById('regCidRand'), cm=document.getElementById('regCidMsg');
  if(rb) rb.addEventListener('click', function(){
    rb.disabled=true;
    fetch('/cid/random').then(function(r){return r.json();}).then(function(j){
      if(j.ok){ cid.value=j.cid; cm.textContent='已生成 CID '+j.cid+'，注册后不可修改。'; }
      else { cm.textContent=j.message||'生成失败'; }
      rb.disabled=false;
    }).catch(function(){ cm.textContent='生成失败，请手动填写'; rb.disabled=false; });
  });
})();
(function(){
  var b=document.getElementById('regSendCode');
  if(!b) return;
  var em=document.getElementById('regEmail'), st=document.getElementById('regCodeMsg');
  b.addEventListener('click', function(){
    var v=(em.value||'').trim();
    if(!v){ st.textContent='请先填写邮箱'; return; }
    b.disabled=true; st.textContent='正在发送…';
    fetch('/email/code',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({purpose:'register',email:v})})
      .then(function(r){return r.json();})
      .then(function(j){ st.textContent=j.message||''; if(j.ok){ setTimeout(function(){b.disabled=false;b.textContent='重新发送';},60000); } else { b.disabled=false; } })
      .catch(function(e){ st.textContent='发送失败：'+e.message; b.disabled=false; });
  });
})();
</script>"""
        return '<div class="regsplit">' + left + ''.join(parts) + '</div>' + style + js

    def reg_render(invite=''):
        return render(reg_page(invite), '注册', 'auth-main', 'auth-page')

    if request.method == 'POST':
        invite = (request.form.get('invite') or '').strip().upper()
        if 'Mozilla/' not in request.headers.get('User-Agent', ''):
            flash('检测到自动化请求，请使用浏览器访问', 'warn')
            return reg_render(invite), 403
        host = request.host
        origin = request.headers.get('Origin', '')
        referer = request.headers.get('Referer', '')
        sfs = request.headers.get('Sec-Fetch-Site', '')
        if not ((origin and host in origin) or (referer and host in referer) or sfs == 'same-origin'):
            flash('请通过本站注册页面提交注册信息', 'warn')
            return reg_render(invite), 403
        username = (request.form.get('username') or '').strip()
        email = (request.form.get('email') or '').strip().lower()
        pw = request.form.get('password', '')
        pw2 = request.form.get('password2', '')
        cid = (request.form.get('cid') or '').strip()
        qq = (request.form.get('qq') or '').strip()
        agree = request.form.get('agree')
        vcode = (request.form.get('vcode') or '').strip().lower()
        vcode2 = (request.form.get('vcode2') or '').strip().lower()
        email_code = (request.form.get('email_code') or '').strip()
        mr = _mail_ready()
        position = '成员'
        if not username or not pw:
            flash('用户名和密码不能为空', 'warn')
        elif not _username_ok(username):
            flash('用户名需为 2–16 位，只能包含中英文、数字、下划线，且不能是纯 4 位数字', 'warn')
        elif not _password_ok(pw):
            flash('密码需为 8–64 位，且同时包含字母和数字', 'warn')
        elif pw != pw2:
            flash('两次输入的密码不一致', 'warn')
        elif not re.fullmatch(r'[0-9]{4}', cid):
            flash('CID 必须是 4 位数字', 'warn')
        elif db.execute('SELECT 1 FROM users WHERE cid=?', (cid,)).fetchone():
            flash('该 CID 已被使用，请换一个', 'warn')
        elif not email or not _EMAIL_RE.match(email):
            flash('请填写正确的邮箱地址', 'warn')
        elif qq and not re.fullmatch(r'[0-9]{5,12}', qq):
            flash('QQ 号需为 5–12 位数字，或留空', 'warn')
        elif not agree:
            flash('请先阅读并同意《用户政策》和《隐私政策》', 'warn')
        elif db.execute('SELECT 1 FROM users WHERE username=? COLLATE NOCASE', (username,)).fetchone():
            flash('该用户名已被注册', 'warn')
        elif db.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
            flash('邮箱已被注册', 'warn')
        elif mr and not email_code:
            flash('请输入邮箱验证码', 'warn')
        elif (not mr) and (not vcode or len(vcode) < 4 or len(vcode) > 20 or any(ch.isspace() for ch in vcode)):
            flash('请输入 4–20 位验证信息，且不要包含空格', 'warn')
        elif (not mr) and vcode != vcode2:
            flash('两次输入的验证信息不一致', 'warn')
        elif mr and not _email_code_check(email, 'register', email_code):
            flash('邮箱验证码不正确或已过期', 'warn')
        else:
            avatar = ('https://q1.qlogo.cn/g?b=qq&nk=%s&s=640' % qq) if qq else None
            cur = db.execute(
                'INSERT INTO users(username,email,password_hash,verify_hash,role,position,company_id,callsign,created_at,is_admin,cid,qq,avatar)'
                ' VALUES(?,?,?,?,?,?,1,?,?,0,?,?,?)',
                (username, email, hash_password(pw), (None if mr else hash_password(vcode)), '成员', position, username, now_str(), cid, qq, avatar))
            new_id = cur.lastrowid
            code = new_invite_code(db)
            db.execute('UPDATE users SET invite_code=? WHERE id=?', (code, new_id))
            invite = invite.strip().upper()
            if invite:
                inviter = db.execute('SELECT id,username FROM users WHERE invite_code=?', (invite,)).fetchone()
                if inviter and inviter['id'] != new_id:
                    db.execute('UPDATE users SET invited_by=? WHERE id=?', (inviter['id'], new_id))
                    add_points(inviter['id'], 20, '邀请成员：' + username)
                    add_points(new_id, 10, '接受邀请注册')
                    notify(inviter['id'], '%s 通过你的邀请码注册了，你获得 20 积分' % username, '/invite')
            db.commit()
            flash('注册成功，你的 CID 是 %s；请用 CID、用户名或邮箱登录。忘记密码可使用邮箱验证码。' % cid, 'ok')
            return redirect(url_for('login'))
        return reg_render(invite)
    return reg_render(request.args.get('invite', ''))


@app.route('/login', methods=['GET', 'POST'])
def login():
    ip = _client_ip()

    def new_lchal():
        a = random.randint(2, 9)
        b = random.randint(1, 9)
        session['login_cap'] = str(a + b)
        session['login_chal'] = str(random.randint(10000, 99999))
        return ('%d + %d' % (a, b), session['login_chal'])

    def login_page(cap_q, chal):
        note = ('登录需要密码 + 人机验证；同一 IP 多次失败会临时限制登录。注册和忘记密码使用邮箱验证码，登录不需要验证码。'
                if _mail_ready() else
                '登录需要密码 + 人机验证；同一 IP 多次失败会临时限制登录。邮件验证码尚未配置，注册和忘记密码暂时使用验证信息。')
        left = ('<div class="reg-visual">'
                '<div class="rv-brand"><img src="/icon.png" alt=""><span>CHYFLY</span></div>'
                '<div class="rv-content"><h1>让每一次起飞，<br>都更接近真实</h1>'
                '<p>训练 · 考核 · 连飞 · 一起飞</p></div>'
                '<div class="rv-src">图片：<a href="https://unsplash.com" target="_blank" rel="noopener">Unsplash</a></div>'
                '</div>')
        parts = []
        parts.append('<div class="regsplit">' + left + '<div class="reg-panel"><div class="reg-box">')
        parts.append('<img class="reg-mark" src="/icon.png" alt="CHYFLY">')
        parts.append('<h2>登录 CHYFLY</h2><p class="reg-sub">使用 CID、用户名或邮箱登录</p>')
        parts.append('<form method="post" autocomplete="off">')
        parts.append('<div class="rg-field"><label for="loginName">CID / 用户名 / 邮箱</label>'
                     '<input type="text" id="loginName" name="username" required placeholder="CID、用户名或邮箱" autocomplete="username"></div>')
        parts.append('<div class="rg-field"><label for="loginPw">密码</label>'
                     '<input type="password" id="loginPw" name="password" required placeholder="请输入密码" autocomplete="current-password"></div>')
        parts.append('<div class="rg-field"><label for="loginCap">人机验证：%s = ?</label>'
                     '<input type="text" id="loginCap" name="cap" required inputmode="numeric" placeholder="请输入答案"></div>' % esc_html(cap_q))
        parts.append('<input type="hidden" name="jsk" id="loginJsk">')
        parts.append('<button class="reg-submit" type="submit">登录</button></form>')
        parts.append('<p class="reg-links"><a href="/forgot">忘记密码？</a> · 还没有账号？<a href="/register">立即注册</a><br><a href="/" style="color:#6e6e73">← 返回首页</a></p>')
        parts.append('<p class="rg-help" style="text-align:center;margin-top:10px">' + note + '</p>')
        parts.append('</div></div>')
        parts.append('<script>document.getElementById("loginJsk").value=String(Number("%s")*7+13);</script>' % chal)
        return AUTH_STYLE + ''.join(parts)

    blocked = _login_blocked(ip)
    if blocked:
        flash('登录尝试过于频繁，请约 %d 分钟后再试' % ((blocked + 59) // 60), 'warn')
        return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page'), 429
    if request.method == 'GET':
        cu = current_user()
        if cu:
            return render('<div class="auth-card"><h2>已登录</h2>'
                          '<p class="muted">你当前已登录为 <b>%s</b>，无需重新登录。</p>'
                          '<p class="muted">如需重新验证登录，请先退出登录。</p>'
                          '<form method="get" action="/logout"><button class="btn full" type="submit">退出登录</button></form>'
                          '<p class="muted center"><a href="/">回首页</a></p></div>' % esc_html(cu['username']), '登录', 'narrow')
    if request.method == 'POST':
        ua = request.headers.get('User-Agent', '')
        if 'Mozilla/' not in ua:
            _login_fail(ip)
            flash('检测到自动化登录，请使用浏览器访问', 'warn')
            return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page'), 403
        host = request.host
        origin = request.headers.get('Origin', '')
        referer = request.headers.get('Referer', '')
        sfs = request.headers.get('Sec-Fetch-Site', '')
        if not ((origin and host in origin) or (referer and host in referer) or sfs == 'same-origin'):
            flash('请通过本站登录页面提交登录信息', 'warn')
            return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page'), 403
        cap = session.pop('login_cap', None)
        chal = session.pop('login_chal', None)
        try:
            jsok = (chal is not None and request.form.get('jsk', '').strip() == str(int(chal) * 7 + 13))
        except Exception:
            jsok = False
        if not cap or request.form.get('cap', '').strip() != cap or not jsok:
            _login_fail(ip)
            flash('人机验证未通过，请重新输入验证码', 'warn')
            return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page'), 400
        name = request.form.get('username', '').strip()
        pw = request.form.get('password', '')
        db = get_db()
        u = db.execute('SELECT * FROM users WHERE cid=? OR username=? COLLATE NOCASE OR email=?',
                       (name, name, name.lower())).fetchone()
        if u and u['locked']:
            flash('该账号已被封禁，请联系管理员', 'warn')
        elif u and verify_password(pw, u['password_hash']):
            _login_ok(ip)
            session['sv'] = SESSION_VERSION
            session['uid'] = u['id']
            db.execute('INSERT INTO login_logs(user_id,created_at) VALUES(?,?)', (u['id'], now_str()))
            db.commit()
            flash('欢迎回来，%s' % u['username'], 'ok')
            return redirect(request.args.get('next') or url_for('home'))
        else:
            _login_fail(ip)
            flash('用户名或密码错误', 'warn')
        return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page')
    return render(login_page(*new_lchal()), '登录', 'auth-main', 'auth-page')


@app.route('/logout')
def logout():
    session.clear()
    flash('已退出登录', 'ok')
    return redirect(url_for('home'))


@app.route('/security', methods=['GET', 'POST'])
@login_required
def security_page():
    if _mail_ready():
        return redirect(url_for('profile_edit') + '#email')
    db = get_db()
    u = current_user()
    has = bool(u['verify_hash'])
    nxt = (request.form.get('next') if request.method == 'POST' else request.args.get('next')) or ''
    if request.method == 'POST':
        curpw = request.form.get('current_password', '')
        new = (request.form.get('new_vcode') or '').strip().lower()
        new2 = (request.form.get('new_vcode2') or '').strip().lower()
        if not verify_password(curpw, u['password_hash']):
            flash('当前密码不正确', 'warn')
        elif not new or len(new) < 4 or len(new) > 20 or any(ch.isspace() for ch in new):
            flash('验证信息需为 4–20 个字符，不能包含空格', 'warn')
        elif new != new2:
            flash('两次输入的验证信息不一致', 'warn')
        else:
            db.execute('UPDATE users SET verify_hash=? WHERE id=?', (hash_password(new), u['id']))
            db.commit()
            flash('验证信息已保存，请牢记；忘记密码时会用到', 'ok')
            if nxt.startswith('/') and not nxt.startswith('//'):
                return redirect(nxt)
            return redirect(url_for('profile_page'))
    cur = ''
    if has:
        cur = '<p class="muted">当前账号已设置验证信息。忘记验证信息请联系管理员重置。</p>'
    else:
        cur = '<p class="muted">当前账号还没有设置验证信息。请设置，之后忘记密码时会用到。</p>'
    body = ('<div class="auth-card"><h2>验证信息</h2>' + cur +
            '<p class="muted">验证信息用于忘记密码时验证身份，请设置 4–20 位、不含空格的密保内容并牢记。</p>'
            '<form method="post">'
            '<input type="hidden" name="next" value="%s">'
            '<label>当前密码<input type="password" name="current_password" required></label>'
            '<label>新验证信息<input type="password" name="new_vcode" required minlength="4" maxlength="20" placeholder="4–20 位，不含空格"></label>'
            '<label>确认新验证信息<input type="password" name="new_vcode2" required minlength="4" maxlength="20"></label>'
            '<button class="btn full" type="submit">保存验证信息</button></form>'
            '<p class="muted center"><a href="/profile">个人中心</a> ｜ <a href="/logout">退出登录</a></p></div>'
            % esc_html(nxt))
    return render(body, '验证信息', 'narrow')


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
    bmap = dict((b['id'], b['name']) for b in db.execute('SELECT id,name FROM branches').fetchall())
    lvmap = dict((r['id'], level_info(int(r['points'] or 0))[0]) for r in rows)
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
        if r['title']:
            tags += ' <span class="tag title">%s</span>' % esc_html(r['title'])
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
        pts = int(r['points'] or 0)
        qattr = ' '.join([r['username'], r['role'], r['position'], level_info(pts)[0], r['company_name'] or ''])
        online = online_tag(r)
        brname = bmap.get(r['branch_id'] or 0) or ''
        lvname = level_info(pts)[0]
        items.append('''<div class="task memrow" data-role="%s" data-branch="%s" data-level="%s" data-q="%s" style="display:flex;justify-content:space-between;gap:10px;align-items:center">
<div><b><a href="/member/%d">%s</a></b>%s%s<br><span class="muted">%s ｜ %s ｜ %s ｜ %s ｜ %d 分</span></div>
<div class="actions">%s</div></div>''' % (r['role'], brname, lvname, qattr, r['id'], r['username'], tags, online, r['position'], r['company_name'] or '—', bmap.get(r['branch_id'] or 0) or '—', lvname, pts, actions))
    body = frag('''<h2 class="pagetitle">成员</h2>
<p class="muted">全体成员按职位排列，董事长居首位。共 {{ n }} 人。</p>
<div class="card"><div class="searchrow">
<input class="searchinput" id="memSearch" placeholder="搜索呼号 / 职位 / 等级">
<select class="searchinput" id="memRole" style="max-width:160px"><option value="">全部角色</option><option>董事长</option><option>副董事长</option><option>成员</option></select>
<select class="searchinput" id="memBranch" style="max-width:170px"><option value="">全部分公司</option>{{ branch_opts|safe }}</select>
<select class="searchinput" id="memLevel" style="max-width:150px"><option value="">全部等级</option>{{ level_opts|safe }}</select>
</div></div>
<div id="memList">{{ items|safe }}</div>
{% if not user %}<p class="muted">登录后可查看管理操作</p>{% endif %}
<script>
(function(){
  var s=document.getElementById('memSearch'), r=document.getElementById('memRole'), b=document.getElementById('memBranch'), lv=document.getElementById('memLevel');
  function f(){
    var q=(s.value||'').toLowerCase(), role=r.value, br=b.value, lvl=lv.value;
    var els=document.querySelectorAll('#memList .memrow');
    for(var i=0;i<els.length;i++){
      var el=els[i];
      var hit=!role || el.getAttribute('data-role')===role;
      if(br && el.getAttribute('data-branch')!==br) hit=false;
      if(lvl && el.getAttribute('data-level')!==lvl) hit=false;
      if(q && (el.getAttribute('data-q')||'').toLowerCase().indexOf(q)<0) hit=false;
      el.style.display=hit?'':'none';
    }
  }
  s.oninput=f; r.onchange=f; b.onchange=f; lv.onchange=f;
})();
</script>''',
                n=len(rows), items=''.join(items),
                branch_opts=''.join('<option value="%s">%s</option>' % (esc_html(x), esc_html(x)) for x in sorted(set(bmap.values()))),
                level_opts=''.join('<option value="%s">%s</option>' % (esc_html(x), esc_html(x)) for x in sorted(set(lvmap.values()))))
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


HOT_AIRPORT_MAP = [('北京大兴', 'ZBAD'), ('郑州新郑', 'ZHCC'), ('青岛胶东', 'ZSQD'), ('宁波栎社', 'ZSNB'),
                   ('杭州萧山', 'ZSHC'), ('深圳宝安', 'ZGSZ'), ('广州白云', 'ZGGG')]


@app.route('/routes')
def routes_page():
    html = ['<h2 class="pagetitle">热门航线</h2>',
            '<div class="card"><h3>国内航线</h3><div class="chips">%s</div></div>' %
            ''.join('<span class="chip">%s</span>' % x for x in HOT_DOMESTIC),
            '<div class="card"><h3>国际航线</h3><div class="chips">%s</div></div>' %
            ''.join('<span class="chip">%s</span>' % x for x in HOT_INTL)]
    amap = dict((a['icao'], a) for a in CHY_AIRPORTS)
    origin = amap.get('ZHHH')
    rows = []
    if origin and origin.get('lat') is not None:
        for name, code in HOT_AIRPORT_MAP:
            a = amap.get(code)
            if not a or a.get('lat') is None or a.get('lon') is None:
                continue
            d = haversine_km(origin, a)
            mins = d / 800 * 60 + 20
            rows.append('<tr><td>%s（%s）</td><td>%s</td><td>%d km</td><td>%d NM</td><td>约 %d 分钟</td></tr>'
                        % (esc_html(name), code, esc_html(a['name']), round(d), round(d / 1.852), round(mins)))
    html.append('<div class="card"><h3>自武汉天河出发的国内热门航线里程</h3><table class="tbl">'
                '<thead><tr><th>目的地</th><th>机场</th><th>大圆距离</th><th>海里</th><th>预计时间</th></tr></thead><tbody>'
                + (''.join(rows) or '<tr><td colspan="5" class="muted">暂无数据</td></tr>') + '</tbody></table>'
                '<p class="muted" style="font-size:12px;margin-top:8px">按 800 km/h 巡航估算，含 20 分钟起飞落地时间，仅供参考。</p></div>')
    return render(''.join(html), '热门航线')


# ==========================================================================
# 公告 / 游戏更新通知（评论 + 点赞）
# ==========================================================================
def _post_list(kind):
    db = get_db()
    u = current_user()
    q = request.args.get('q', '').strip()
    sort = request.args.get('sort', '')
    sql = 'SELECT p.*, u.username FROM posts p LEFT JOIN users u ON u.id=p.author_id WHERE p.kind=?'
    args = [kind]
    if q:
        sql += ' AND (p.title LIKE ? OR p.body LIKE ?)'
        args += ['%' + q + '%', '%' + q + '%']
    sql += ' ORDER BY p.pinned DESC, ' + ('p.views DESC, p.id DESC' if sort == 'views' else 'p.id DESC')
    rows = db.execute(sql, args).fetchall()
    out = []
    for p in rows:
        likes = db.execute('SELECT COUNT(*) c FROM post_likes WHERE post_id=?', (p['id'],)).fetchone()['c']
        mine = 0
        if u:
            mine = db.execute('SELECT 1 FROM post_likes WHERE post_id=? AND user_id=?',
                              (p['id'], u['id'])).fetchone() is not None
        cmts = db.execute('SELECT c.*, u.username FROM post_comments c LEFT JOIN users u ON u.id=c.user_id'
                          ' WHERE c.post_id=? ORDER BY c.id', (p['id'],)).fetchall()
        chtml = render_post_comments(p, cmts, u)
        like_btn = ''
        if u:
            like_btn = ('<form method="post" action="/posts/%d/like" style="display:inline">'
                        '<button class="like %s" type="submit">👍 %d</button></form>'
                        % (p['id'], 'on' if mine else '', likes))
        else:
            like_btn = '<span class="like">👍 %d</span>' % likes
        pin_btn = ''
        if is_admin_user(u):
            pin_btn = ('<form method="post" action="/posts/%d/pin" style="display:inline">'
                       '<button class="btn small ghost" type="submit">%s</button></form>'
                       % (p['id'], '取消置顶' if p['pinned'] else '置顶'))
        form = ''
        if u:
            form = ('<form method="post" action="/posts/%d/comment" style="margin-top:8px">'
                    '<input name="content" placeholder="写评论…" required>'
                    '<button class="btn small" type="submit">评论</button></form>' % p['id'])
        out.append('''
<div class="post"><h3><a href="/posts/%d">%s</a>%s</h3>
<div class="postmeta">%s · 发布者 %s · %s · 阅读 %d</div>
<div>%s</div>
<div class="actions">%s%s<a class="btn small ghost" href="/posts/%d">查看详情</a></div>
<div class="comments">%s%s</div></div>''' % (
            p['id'], p['title'], ' <span class="tag admin">置顶</span>' if p['pinned'] else '',
            '公告' if kind == 'announcement' else '游戏更新通知',
            p['username'] or '管理员', p['created_at'], p['views'] or 0, md_basic(p['body']),
            like_btn, pin_btn, p['id'], chtml or '<div class="muted">暂无评论</div>', form))
    top = ('<div class="card"><form method="get" class="rowhead" style="gap:8px">'
           '<input class="searchinput" name="q" value="%s" placeholder="搜索标题或内容">'
           '<button class="btn small" type="submit">搜索</button></form>'
           '<div class="chips" style="margin-top:8px"><a class="chip%s" href="?sort=">最新</a>'
           '<a class="chip%s" href="?sort=views">按阅读数</a></div></div>'
           % (esc_html(q), ' on' if sort != 'views' else '', ' on' if sort == 'views' else ''))
    return top + (''.join(out) or '<p class="empty">暂无内容</p>')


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
        pp = db.execute('SELECT author_id,title FROM posts WHERE id=?', (pid,)).fetchone()
        if pp and pp['author_id'] != u['id']:
            notify(pp['author_id'], '%s 赞了你的帖子《%s》' % (u['username'], pp['title']), '/posts/%d' % pid)
    db.commit()
    if request.form.get('next') == 'detail':
        return redirect(url_for('post_detail', pid=pid))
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
        pp = db.execute('SELECT author_id,title FROM posts WHERE id=?', (pid,)).fetchone()
        if pp and pp['author_id'] != current_user()['id']:
            notify(pp['author_id'], '%s 评论了你的帖子《%s》' % (current_user()['username'], pp['title']), '/posts/%d' % pid)
        db.commit()
    if request.form.get('next') == 'detail':
        return redirect(url_for('post_detail', pid=pid))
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
        lac0 = request.form.get('aircraft', '').strip()[:30]
        db.execute('INSERT INTO liveries(user_id,title,image,description,aircraft,created_at) VALUES(?,?,?,?,?,?)',
                   (u['id'], title or '涂装作品', name, desc, lac0, now_str()))
        add_points(u['id'], 10, '发布涂装')
        db.commit()
        flash('涂装已发布，获得 10 积分', 'ok')
        return redirect(url_for('liveries_page'))
    fav_only = request.args.get('fav') == '1' and u
    sort = request.args.get('sort', '')
    lq = request.args.get('q', '').strip()
    lac = request.args.get('ac', '').strip()
    lauth = request.args.get('author', '').strip()
    lwhere = ''
    largs = []
    if lq:
        lwhere += ' AND (l.title LIKE ? OR l.description LIKE ? OR u.username LIKE ?)'
        largs += ['%' + lq + '%', '%' + lq + '%', '%' + lq + '%']
    if lac:
        lwhere += ' AND l.aircraft = ?'
        largs.append(lac)
    if lauth:
        lwhere += ' AND u.username = ?'
        largs.append(lauth)
    if sort == 'fav':
        rows = db.execute('SELECT l.*, u.username, u.id AS user_id, (SELECT COUNT(*) FROM livery_favorites f WHERE f.livery_id=l.id) AS fc'
                          ' FROM liveries l LEFT JOIN users u ON u.id=l.user_id WHERE 1=1' + lwhere +
                          ' ORDER BY fc DESC, l.id DESC', largs).fetchall()
    elif sort == 'likes':
        rows = db.execute('SELECT l.*, u.username, u.id AS user_id, (SELECT COUNT(*) FROM livery_likes k WHERE k.livery_id=l.id) AS lk'
                          ' FROM liveries l LEFT JOIN users u ON u.id=l.user_id WHERE 1=1' + lwhere +
                          ' ORDER BY lk DESC, l.id DESC', largs).fetchall()
    else:
        rows = db.execute('SELECT l.*, u.username, u.id AS user_id FROM liveries l LEFT JOIN users u ON u.id=l.user_id WHERE 1=1'
                          + lwhere + ' ORDER BY l.id DESC', largs).fetchall()
    if fav_only:
        rows = [r for r in rows if db.execute('SELECT 1 FROM livery_favorites WHERE livery_id=? AND user_id=?',
                                              (r['id'], u['id'])).fetchone()]
    favchip = ('<a class="chip%s" href="/liveries?fav=1">我的收藏</a>' % (' on' if fav_only else '')) if u else ''
    acchips = ''.join('<a class="chip%s" href="/liveries?ac=%s">%s</a>' % (' on' if lac == a else '', a, a)
                      for a in ('A320', 'A330', 'A350-1000', 'B737-800', 'B777', 'B787-10', 'B787-9'))
    sortbar = ('<div class="card"><form method="get" class="rowhead" style="gap:8px">'
               '<input class="searchinput" name="q" value="%s" placeholder="搜索涂装标题 / 说明 / 作者">'
               '%s<button class="btn small" type="submit">搜索</button></form>'
               '<div class="chips" style="justify-content:center;margin-top:10px">'
               '<a class="chip%s" href="/liveries%s">最新</a>'
               '<a class="chip%s" href="/liveries?sort=likes%s">最热</a>'
               '<a class="chip%s" href="/liveries?sort=fav%s">收藏最多</a>%s</div>'
               '<div class="chips" style="justify-content:center;margin-top:8px">%s'
               '<a class="chip%s" href="/liveries%s">全部机型</a></div></div>'
               % (esc_html(lq),
                  ('<input type="hidden" name="sort" value="likes">' if sort == 'likes' else '') + ('<input type="hidden" name="ac" value="%s">' % esc_html(lac) if lac else ''),
                  ' on' if sort != 'likes' and not fav_only else '', ('?q=' + esc_html(lq) if lq else ''),
                  ' on' if sort == 'likes' and not fav_only else '', ('&q=' + esc_html(lq) if lq else ''),
                  ' on' if sort == 'fav' and not fav_only else '', ('?q=' + esc_html(lq) if lq else ''),
                  favchip, acchips, ' on' if not lac else '',
                  ('?q=' + esc_html(lq) if lq else '')))
    cards = []
    for l in rows:
        likes = db.execute('SELECT COUNT(*) c FROM livery_likes WHERE livery_id=?', (l['id'],)).fetchone()['c']
        mine = u and db.execute('SELECT 1 FROM livery_likes WHERE livery_id=? AND user_id=?',
                                (l['id'], u['id'])).fetchone() is not None
        favs = db.execute('SELECT COUNT(*) c FROM livery_favorites WHERE livery_id=?', (l['id'],)).fetchone()['c']
        myfav = u and db.execute('SELECT 1 FROM livery_favorites WHERE livery_id=? AND user_id=?',
                                 (l['id'], u['id'])).fetchone() is not None
        cmts = db.execute('SELECT c.*, u.username FROM livery_comments c LEFT JOIN users u ON u.id=c.user_id'
                          ' WHERE c.livery_id=? ORDER BY c.id', (l['id'],)).fetchall()
        chtml = render_livery_comments(l, cmts, u)
        if u:
            actions = ('<form method="post" action="/liveries/%d/like" style="display:inline">'
                       '<button class="like %s" type="submit">👍 %d</button></form>'
                       '<form method="post" action="/liveries/%d/fav" style="display:inline">'
                       '<button class="like %s" type="submit">★ %d</button></form>'
                       % (l['id'], 'on' if mine else '', likes, l['id'], 'on' if myfav else '', favs))
        else:
            actions = ('<span class="like">👍 %d</span> <span class="like">★ %d</span>'
                       % (likes, favs))
        if u and (u['id'] == l['user_id'] or is_manager(u)):
            actions += ('<a class="btn small ghost" href="/liveries/%d/edit">编辑</a>' % l['id'])
            actions += ('<form method="post" action="/liveries/%d/delete" style="display:inline" onsubmit="return confirm(\'确定删除这件涂装吗？\')">'
                        '<button class="btn small danger" type="submit">删除</button></form>' % l['id'])
        form = ''
        if u:
            form = ('<form method="post" action="/liveries/%d/comment" style="margin-top:8px">'
                    '<input name="content" placeholder="评论…" required>'
                    '<button class="btn small" type="submit">评论</button></form>' % l['id'])
        actions += (' <a class="btn small ghost" href="/liveries/%d">详情</a>' % l['id'])
        cards.append('''<div class="card livery"><img class="zoomable" loading="lazy" src="/uploads/%s">
<h3>%s %s</h3><div class="postmeta">作者 <a href="/member/%s">%s</a> · %s · 浏览 %d · <a href="/liveries?author=%s">该作者的涂装</a></div><div>%s</div>
<div class="actions">%s</div><div class="comments">%s%s</div>
<div class="muted" style="font-size:12px;margin-top:6px"><a href="/report?kind=livery&id=%d">举报</a></div></div>''' % (
            l['image'], l['title'], ('<span class="tag me">%s</span>' % esc_html(l['aircraft'])) if l['aircraft'] else '',
            l['user_id'] or 0, l['username'] or '—', l['created_at'], l['views'] or 0, esc_html(l['username'] or ''), l['description'] or '',
            actions, chtml or '<div class="muted">暂无评论</div>', form, l['id']))
    upload = ''
    if u:
        upload = ('<form class="card form" method="post" enctype="multipart/form-data">'
                  '<h3>上传我的涂装</h3><label>照片<input type="file" name="image" accept="image/*" required></label>'
                  '<label>标题<input name="title" placeholder="如 大兴涂装 A320"></label>'
                  '<label>机型<select name="aircraft"><option value="">（不限）</option>'
                  '<option>A320</option><option>A330</option><option>A350-1000</option><option>B737-800</option>'
                  '<option>B777</option><option>B787-10</option><option>B787-9</option></select></label>'
                  '<label>说明<input name="description"></label>'
                  '<button class="btn" type="submit">发布</button></form>')
    html = '<h2 class="pagetitle">涂装展览</h2>%s%s<div class="grid3">%s</div>' % (
        upload, sortbar, ''.join(cards) or '<p class="empty">暂无涂装作品</p>')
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
        lv = db.execute('SELECT user_id,title FROM liveries WHERE id=?', (lid,)).fetchone()
        if lv and lv['user_id'] != u['id']:
            notify(lv['user_id'], '%s 赞了你的涂装《%s》' % (u['username'], lv['title'] or '涂装作品'), '/liveries')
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
        lv = db.execute('SELECT user_id,title FROM liveries WHERE id=?', (lid,)).fetchone()
        if lv and lv['user_id'] != current_user()['id']:
            notify(lv['user_id'], '%s 评论了你的涂装《%s》' % (current_user()['username'], lv['title'] or '涂装作品'), '/liveries')
        db.commit()
    return redirect(url_for('liveries_page'))


@app.route('/uploads/<path:filename>')
def uploads_get(filename):
    return send_from_directory(UPLOAD_DIR, filename)


# ==========================================================================
# 执飞航线任务
# ==========================================================================

# ==========================================================================
# 飞行员工具：机场查询 / 终端服务 / ATIS & PDC 清单 / 资料库 / 机型大全
# ==========================================================================
@app.route('/airports')
def airports_page():
    import json as _json
    data = _json.dumps(CHY_AIRPORTS, ensure_ascii=False)
    charts = _json.dumps(CHY_CHARTS, ensure_ascii=False)
    head = (
        '<h2 class="pagetitle">机场快速查询</h2>'
        '<p class="pagesub">中国主要民用运输机场 · 共 ' + str(len(CHY_AIRPORTS)) + ' 个</p>'
        '<div class="card"><div class="searchrow">'
        '<input class="searchinput" id="apSearch" placeholder="输入中文名 / ICAO / IATA，如 北京、ZBAA、PEK">'
        '<select class="searchinput" id="apRegion" style="max-width:150px"></select>'
        '</div><div class="grid3" id="apList" style="margin-top:14px"></div></div>'
        '<div id="apDetail"></div>'
        '<script>'
    )
    js = r"""
const AIRPORTS = """ + data + r""";
const CHART_CODES = """ + charts + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
(function(){
  const sel=_el('apRegion');
  ['全部','华北','华东','中南','西南','西北','东北','港澳台'].forEach(function(r){
    const o=document.createElement('option'); o.textContent=r; sel.appendChild(o);
  });
  function show(a){
    if(!a) return;
    const has=CHART_CODES.indexOf(a.icao)>=0;
    let h='<div class="card"><div class="rowhead"><h3>'+esc(a.name)+'</h3><span class="code">'+esc(a.icao)+'</span>';
    if(a.iata) h+='<span class="code">'+esc(a.iata)+'</span>';
    h+='<span class="spacer"></span>';
    if(has) h+='<a class="btn small" href="/charts?code='+encodeURIComponent(a.icao)+'">查看航图</a>';
    h+='<a class="btn small ghost" href="https://www.caac.gov.cn/" target="_blank" rel="noopener">CAAC</a> <a class="btn small ghost" href="https://www.eaipchina.cn/" target="_blank" rel="noopener">eAIP</a>';
    h+='<button class="btn small ghost" id="apFav" type="button">☆ 收藏机场</button>';
    h+='<button class="btn small ghost" id="apClose" type="button">关闭</button></div>';
    h+='<div class="kvgrid" style="margin-top:12px">';
    const rows=[['机场名称',a.name],['ICAO 代码',a.icao],['IATA 代码',a.iata||'--'],['机场等级',a.level||'--'],['所属大区',a.region||'--'],['省 / 直辖市',a.province||'--'],['城市',a.city||'--'],['标高',(a.elevation!=null? a.elevation+' ft':'--')],['纬度',(a.lat!=null? Number(a.lat).toFixed(4):'--')],['经度',(a.lon!=null? Number(a.lon).toFixed(4):'--')]];
    rows.forEach(function(r){ h+='<div class="kv"><span>'+esc(r[0])+'</span><b>'+esc(r[1])+'</b></div>'; });
    h+='</div><label style="display:block;margin-top:12px;font-size:13px">机场笔记（保存在本机浏览器）<textarea id="apNote" rows="3" style="width:100%;margin-top:6px;padding:8px 10px;border:1px solid var(--input-border);border-radius:10px;font-family:inherit;font-size:13px;background:transparent;color:var(--text)"></textarea></label>';
    h+='</div>';
    const d=_el('apDetail');
    d.innerHTML=h;
    d.scrollIntoView({behavior:'smooth', block:'start'});
    const c=_el('apClose'); if(c) c.onclick=function(){ d.innerHTML=''; };
    try{ var NF=JSON.parse(localStorage.getItem('chy_ap_notes')||'{}'); _el('apNote').value=NF[a.icao]||''; }catch(e){}
    _el('apNote').oninput=function(){ try{ var NF=JSON.parse(localStorage.getItem('chy_ap_notes')||'{}'); NF[a.icao]=this.value; localStorage.setItem('chy_ap_notes',JSON.stringify(NF)); }catch(e){} };
    _el('apFav').onclick=function(){ var L=[]; try{L=JSON.parse(localStorage.getItem('chy_ap_fav')||'[]');}catch(e){}
      if(L.indexOf(a.icao)<0){L.push(a.icao); try{localStorage.setItem('chy_ap_fav',JSON.stringify(L));}catch(e){} alert('已收藏机场：'+a.icao+' '+a.name);}
      else {L=L.filter(x=>x!==a.icao); try{localStorage.setItem('chy_ap_fav',JSON.stringify(L));}catch(e){} alert('已取消收藏：'+a.icao);} };
  }
  function draw(){
    const q=(_el('apSearch').value||'').trim().toLowerCase();
    const region=sel.value;
    const list=AIRPORTS.filter(function(a){
      if(region!=='全部' && a.region!==region) return false;
      if(!q) return true;
      return [a.name,a.icao,a.iata,a.city,a.province].some(function(v){return String(v||'').toLowerCase().includes(q);});
    });
    const box=_el('apList');
    if(!list.length){ box.innerHTML='<p class="muted">没有匹配的机场</p>'; return; }
    box.innerHTML=list.map(function(a){
      const i=AIRPORTS.indexOf(a);
      return '<div class="apitem" data-i="'+i+'"><div class="apico">'+esc(a.icao)+' <span class="code">'+esc(a.iata||'—')+'</span></div><div class="apname">'+esc(a.name)+'</div><div class="apmeta">'+esc(a.region||'')+' · '+esc(a.province||'')+(a.city?' · '+esc(a.city):'')+(a.level?' · '+esc(a.level):'')+'</div></div>';
    }).join('');
    box.querySelectorAll('.apitem').forEach(function(el){ el.onclick=function(){ show(AIRPORTS[Number(el.getAttribute('data-i'))]); }; });
  }
  _el('apSearch').oninput=draw;
  sel.onchange=draw;
  draw();
})();
</script>
"""
    return render(head + js, '机场快速查询')


@app.route('/terminal')
def terminal_page():
    import json as _json
    data = _json.dumps([{'icao': a['icao'], 'name': a['name']} for a in CHY_AIRPORTS], ensure_ascii=False)
    head = (
        '<h2 class="pagetitle">终端服务</h2>'
        '<p class="pagesub">机场气象数据查询 · METAR / TAF / ATIS 通播</p>'
        '<div class="card"><div class="searchrow">'
        '<input class="searchinput" id="atisIcao" maxlength="4" placeholder="输入 ICAO 机场代码，如 ZBAA" style="text-transform:uppercase">'
        '<button class="btn" id="atisQuery" type="button" style="margin-top:0">查询气象</button>'
        '</div><p class="muted" style="font-size:12px;margin:10px 0 0">ATIS 由 METAR 合成，仅供参考。</p></div>'
        '<div id="atisResult"></div>'
        '<script>'
    )
    js = r"""
const APS = """ + data + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
async function query(){
  const code=(_el('atisIcao').value||'').trim().toUpperCase();
  const box=_el('atisResult');
  if(!/^[A-Z0-9]{4}$/.test(code)){ box.innerHTML='<div class="card"><p class="muted">请输入 4 位 ICAO 机场代码</p></div>'; return; }
  box.innerHTML='<div class="card"><p class="muted">正在查询 '+esc(code)+' 气象数据…</p></div>';
  try{
    const r=await fetch('https://gzh.voidfly.cn/api/atis?icao='+encodeURIComponent(code));
    const j=await r.json();
    if(!j || !j.success) throw new Error((j&&j.message)||'查询失败');
    const d=j.data||{};
    const ap=APS.find(function(x){return x.icao===code;});
    let h='<div class="card"><div class="rowhead"><h3>'+esc(code)+(ap?' · '+esc(ap.name):'')+'</h3><span class="spacer"></span><span class="muted" style="font-size:12px">更新：'+esc(d.updatedAt? new Date(d.updatedAt).toLocaleString():'--')+'</span></div>';
    h+='<h4>ATIS 通播（字母 '+esc(d.atisLetter||'--')+'）</h4><div class="rawbox">'+esc(d.atisText||'--')+'</div>';
    h+='<h4>METAR 实时报文</h4><div class="rawbox">'+esc(d.metarRaw||'--')+'</div>';
    h+='<h4>TAF 预报报文</h4><div class="rawbox">'+esc(d.tafRaw||'暂无 TAF 数据')+'</div>';
    if(d.pdcText) h+='<h4>PDC</h4><div class="rawbox">'+esc(d.pdcText)+'</div>';
    h+='</div>';
    box.innerHTML=h;
  }catch(e){
    box.innerHTML='<div class="card"><p class="muted">查询失败：'+esc(e.message||'请稍后重试')+'</p></div>';
  }
}
_el('atisQuery').onclick=query;
_el('atisIcao').addEventListener('keydown',function(e){ if(e.key==='Enter') query(); });
</script>
"""
    return render(head + js, '终端服务')


@app.route('/checklist')
def checklist_page():
    atis_fields = [
        ('cl_atisAirport', '机场名称 / ICAO'),
        ('cl_atisTemp', '温度'),
        ('cl_atisHumidity', '湿度'),
        ('cl_atisWind', '风速 / 风向'),
        ('cl_atisVis', '能见度'),
        ('cl_atisCloud', '云层'),
    ]
    pdc_fields = [
        ('cl_pdcAirport', '机场名称'),
        ('cl_pdcDep', '起飞机场'),
        ('cl_pdcStand', '停机位'),
        ('cl_pdcDest', '目的机场'),
        ('cl_pdcRules', '飞行规则'),
        ('cl_pdcLevel', '巡航高度层'),
        ('cl_pdcRoute', '航路'),
        ('cl_pdcSquawk', '应答机代码'),
        ('cl_pdcInstr', '放行指令'),
        ('cl_pdcWeight', '航空器重量'),
        ('cl_pdcFuel', '燃油量'),
        ('cl_pdcPax', '乘客数量'),
    ]

    def field(fid, label):
        return ('<label>' + label + '<input class="clf" id="' + fid + '"></label>')

    html = (
        '<h2 class="pagetitle">ATIS &amp; PDC 清单</h2>'
        '<p class="pagesub">航班准备清单工具 · 本地保存</p>'
        '<div class="card"><div class="rowhead"><h3>ATIS 清单</h3><span class="spacer"></span>'
        '<button class="btn small" id="clLoadAtis" type="button">从终端获取 ATIS</button></div>'
        '<div class="form"><div class="row2">' + ''.join(field(*f) for f in atis_fields) + '</div>'
        '<label>跑道状况<textarea class="clf" id="cl_atisRunway" rows="2" placeholder="如 18L 干跑道 / 18R 湿跑道"></textarea></label>'
        '</div></div>'
        '<div class="card"><div class="rowhead"><h3>PDC 放行清单</h3></div>'
        '<div class="form"><div class="row2">' + ''.join(field(*f) for f in pdc_fields) + '</div></div></div>'
        '<div class="card"><div class="rowhead">'
        '<button class="btn" id="clSave" type="button">保存清单</button>'
        '<button class="btn ghost" id="clClear" type="button">清空清单</button>'
        '<span class="clmsg" id="clMsg"></span>'
        '</div><p class="muted" style="font-size:12px;margin:10px 0 0">清单保存在本机浏览器，不会上传。</p></div>'
        '<script>'
    )
    js = r"""
(function(){
  const KEY='chy_checklist_v1';
  function _el(id){return document.getElementById(id);}
  function msg(t){_el('clMsg').textContent=t;}
  function collect(){const d={};document.querySelectorAll('.clf').forEach(function(el){d[el.id]=el.value;});return d;}
  function load(){try{const d=JSON.parse(localStorage.getItem(KEY)||'{}');Object.keys(d).forEach(function(k){const el=_el(k); if(el) el.value=d[k]||'';});}catch(e){}}
  _el('clSave').onclick=function(){localStorage.setItem(KEY,JSON.stringify(collect()));msg('已保存');};
  _el('clClear').onclick=function(){if(confirm('确定清空清单？')){localStorage.removeItem(KEY);document.querySelectorAll('.clf').forEach(function(el){el.value='';});msg('已清空');}};
  _el('clLoadAtis').onclick=async function(){
    const code=(_el('cl_atisAirport').value||'').trim().toUpperCase();
    if(!/^[A-Z0-9]{4}$/.test(code)){msg('请先在「机场名称 / ICAO」里填 4 位 ICAO 代码');return;}
    msg('正在获取…');
    try{
      const r=await fetch('https://gzh.voidfly.cn/api/atis?icao='+encodeURIComponent(code));
      const j=await r.json();
      if(!j||!j.success) throw new Error('fail');
      const d=j.data||{};
      _el('cl_atisCloud').value=d.metarRaw||d.atisText||'';
      msg('已获取 '+code+' 实时报文');
    }catch(e){ msg('获取失败，请稍后重试'); }
  };
  load();
})();
</script>
"""
    return render(html + js, 'ATIS & PDC 清单')


@app.route('/library')
def library_page():
    import json as _json
    kb = _json.dumps(CHY_KNOWLEDGE, ensure_ascii=False)
    html = (
        '<h2 class="pagetitle">资料库</h2>'
        '<p class="pagesub">飞行手册、航图与规章制度</p>'
        '<div class="card"><div class="searchrow">'
        '<input class="searchinput" id="libSearch" placeholder="搜索资料标题、分类或标签">'
        '</div></div>'
        '<div id="libList"></div>'
        '<script>'
    )
    js = r"""
const FALLBACK_KB = """ + kb + r""";
let ARTICLES = FALLBACK_KB;
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function drawList(){
  const q=(_el('libSearch').value||'').trim().toLowerCase();
  const list=ARTICLES.filter(function(a){
    if(!q) return true;
    return [a.title,a.category,a.summary,a.intro,(a.tags||[]).join(' ')].some(function(v){return String(v||'').toLowerCase().includes(q);});
  });
  const box=_el('libList');
  if(!list.length){ box.innerHTML='<div class="card"><p class="muted">'+(ARTICLES.length?'没有找到匹配的资料':'暂无资料内容')+'</p></div>'; return; }
  box.innerHTML='<div class="grid3">'+list.map(function(a){
    return '<div class="libcard" data-id="'+esc(a.id)+'"><div class="libtags">'+
      (a.category?'<span class="libtag">'+esc(a.category)+'</span>':'')+
      (a.publishDate?'<span class="libtag">'+esc(a.publishDate)+'</span>':'')+
      '</div><h4>'+esc(a.title)+'</h4><p>'+esc(a.summary||a.intro||'')+'</p><div class="libtags">'+
      (a.tags||[]).slice(0,4).map(function(t){return '<span class="libtag">'+esc(t)+'</span>';}).join('')+
      '</div></div>';
  }).join('')+'</div>';
  box.querySelectorAll('.libcard').forEach(function(c){
    c.onclick=function(){ openDetail(ARTICLES.find(function(x){return x.id===c.getAttribute('data-id');})); };
  });
}
function openDetail(a){
  if(!a) return;
  let h='<div class="card"><div class="rowhead"><button class="btn small ghost" id="libBack" type="button">← 返回列表</button><span class="spacer"></span>';
  if(a.publishDate) h+='<span class="muted" style="font-size:12px">'+esc(a.publishDate)+'</span>';
  h+='</div><h3 style="margin-top:12px">'+esc(a.title)+'</h3>';
  h+='<div class="libtags" style="margin:8px 0">'+
    (a.category?'<span class="libtag">'+esc(a.category)+'</span>':'')+
    (a.source?'<span class="libtag">'+esc(a.source)+'</span>':'')+
    (a.tags||[]).map(function(t){return '<span class="libtag">'+esc(t)+'</span>';}).join('')+'</div>';
  if(a.summary) h+='<p style="line-height:1.8">'+esc(a.summary)+'</p>';
  if(a.intro && a.intro!==a.summary) h+='<p style="line-height:1.8">'+esc(a.intro)+'</p>';
  (a.sections||[]).forEach(function(sec){
    if(typeof sec==='string'){ h+='<p style="line-height:1.8">'+esc(sec)+'</p>'; return; }
    const title=sec.heading||sec.title||'';
    if(title) h+='<h4>'+esc(title)+'</h4>';
    (sec.paragraphs||[]).forEach(function(p){
      if(typeof p!=='string'){ h+='<p style="line-height:1.8">'+esc(JSON.stringify(p))+'</p>'; return; }
      if(/^!\[.*\]\(.*\)$/.test(p.trim())) return;
      h+='<p style="line-height:1.8">'+esc(p)+'</p>';
    });
  });
  if(a.link) h+='<div style="margin-top:12px"><a class="btn small" href="'+esc(a.link)+'" target="_blank" rel="noopener">打开原文链接</a></div>';
  h+='</div>';
  const box=_el('libList');
  box.innerHTML=h;
  const back=_el('libBack'); if(back) back.onclick=drawList;
  box.scrollIntoView({behavior:'smooth', block:'start'});
}
_el('libSearch').oninput=drawList;
drawList();
(async function(){
  try{
    const r=await fetch('https://gzh.voidfly.cn/api/knowledge');
    const j=await r.json();
    if(j && j.code===0 && j.data && Array.isArray(j.data.articles) && j.data.articles.length){
      ARTICLES=j.data.articles; drawList();
    }
  }catch(e){}
})();
</script>
"""
    return render(html + js, '资料库')


@app.route('/aircraft')
def aircraft_page():
    from html import escape as _esc
    cards = []
    for a in CHY_AIRCRAFT:
        q = _esc((a.get('name', '') + ' ' + a.get('mfr', '') + ' ' + a.get('routes', '') + ' ' + a.get('cap', '')).lower())
        cards.append(
            '<div class="accard acitem" data-q="' + q + '"><h3>' + _esc(a.get('name', '')) + '</h3>'
            '<div class="amfr">' + _esc(a.get('mfr', '')) + '</div>'
            '<div class="spec"><span>载客：<b>' + _esc(a.get('cap', '')) + '</b></span><br>'
            '<span>航程：<b>' + _esc(a.get('range', '')) + '</b></span><br>'
            '<span>典型航线：<b>' + _esc(a.get('routes', '')) + '</b></span></div>'
            '<p>' + _esc(a.get('desc', '')) + '</p></div>'
        )
    html = (
        '<h2 class="pagetitle">机型大全</h2>'
        '<p class="pagesub">常见民航客机参数速查 · 共 ' + str(len(CHY_AIRCRAFT)) + ' 款</p>'
        '<div class="card" style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center">'
        '<span>想查某一架真实机体？输入注册号看航司、机型、Mode-S、运营历史与同机实拍。</span>'
        '<a class="btn small" href="/aircraft-reg">去查机身档案 →</a></div>'
        '<div class="card"><input class="searchinput" id="acSearch" placeholder="搜索机型 / 制造商 / 典型航线"></div>'
        '<div class="grid3" id="acGrid">' + ''.join(cards) + '</div>'
        '<script>(function(){var s=document.getElementById("acSearch");s.oninput=function(){'
        'var q=(s.value||"").toLowerCase();var els=document.querySelectorAll("#acGrid .acitem");'
        'for(var i=0;i<els.length;i++){var t=els[i].getAttribute("data-q")||"";els[i].style.display=(!q||t.indexOf(q)>=0)?"":"none";}};})();</script>'
    )
    return render(html, '机型大全')


@app.route('/charts')
def charts_page():
    import json as _json
    charts_json = _json.dumps(CHY_CHARTS)
    head = (
        '<h2 class="pagetitle">航图查看</h2>'
        '<p class="muted" style="text-align:center">共 %d 张中国主要机场航图</p>' % len(CHY_CHARTS) +
        '<div class="card">'
        '<input id="chartSearch" placeholder="搜索机场 ICAO，如 ZBAA" '
        'style="width:100%;padding:10px 12px;border:1px solid var(--input-border);border-radius:12px;font-size:14px">'
        '<div class="chart-list" id="chartList"></div>'
        '<div class="chips" id="chartHistory" style="margin-top:8px"></div>'
        '<div class="chips" id="chartFav" style="margin-top:8px"></div>'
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
  try { var H = JSON.parse(localStorage.getItem('chy_chart_hist') || '[]'); H = H.filter(c => c !== code); H.unshift(code); H = H.slice(0, 8); localStorage.setItem('chy_chart_hist', JSON.stringify(H)); } catch(e) {}
  v.style.display="block";
      v.innerHTML = `<div class="row"><strong>${code} 机场航图</strong><span class="spacer"></span>
    <button class="btn small ghost" id="chartFavBtn" type="button">☆ 收藏</button>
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
  const fb=$("chartFavBtn"); if(fb) fb.onclick=function(){
    var F=[]; try{F=JSON.parse(localStorage.getItem("chy_chart_fav")||"[]");}catch(e){}
    if(F.indexOf(code)<0){F.unshift(code); try{localStorage.setItem("chy_chart_fav",JSON.stringify(F.slice(0,12)));}catch(e){} alert("已收藏航图："+code);}
    else {F=F.filter(x=>x!==code); try{localStorage.setItem("chy_chart_fav",JSON.stringify(F));}catch(e){} alert("已取消收藏："+code);}
    renderFavChart();
  };
}
function renderFavChart(){
  try{
    var F=JSON.parse(localStorage.getItem("chy_chart_fav")||"[]"), el=$("chartFav");
    if(!el) return;
    el.innerHTML=F.length?'<span class="muted" style="font-size:12px">收藏航图：</span>'+F.map(c=>'<button class="chart-chip" data-f="'+c+'">'+c+'</button>').join(''):'<span class="muted" style="font-size:12px">还没有收藏航图，点击航图右上角收藏</span>';
    el.querySelectorAll("[data-f]").forEach(b=>{b.onclick=()=>{current=b.getAttribute("data-f"); drawList(); drawViewer();};});
  }catch(e){}
}
function renderHist(){
  try {
    var H = JSON.parse(localStorage.getItem('chy_chart_hist') || '[]');
    var el = $("chartHistory"); if(!el) return;
    el.innerHTML = H.length ? '<span class="muted" style="font-size:12px">最近查看：</span>' + H.map(c => '<button class="chart-chip" data-h="'+c+'">'+c+'</button>').join('') : '';
    el.querySelectorAll('[data-h]').forEach(b => { b.onclick = () => { current = b.getAttribute('data-h'); drawList(); drawViewer(); }; });
  } catch(e) {}
}
$("chartSearch").oninput = drawList;
const preset = new URLSearchParams(location.search).get("code");
if(preset && CHARTS.indexOf(preset) >= 0){ current = preset; }
renderHist(); renderFavChart(); drawList(); drawViewer();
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
        adm_btns = ''
        if is_admin_user(u):
            adm_btns = (' <a class="btn small ghost" href="/tasks/%d/edit">编辑</a>'
                        ' <form method="post" action="/tasks/%d/delete" style="display:inline" onsubmit="return confirm(\'删除这个任务？\')"><button class="btn small danger" type="submit">删除</button></form>' % (t['id'], t['id']))
        html += '<div class="claims">已确认成员：%s</div><div class="actions">%s%s</div></div>' % (
            names or '暂无', btn, adm_btns)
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
            add_points(u['id'], 15, '确认航线任务')
            db.commit()
            flash('已确认航线，获得 15 积分', 'ok')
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
    mgr = is_manager(u)
    if mgr:
        rows = db.execute('SELECT h.*, u.username FROM helps h LEFT JOIN users u ON u.id=h.user_id'
                          ' ORDER BY h.id DESC').fetchall()
    elif u:
        rows = db.execute('SELECT h.*, u.username FROM helps h LEFT JOIN users u ON u.id=h.user_id'
                          ' WHERE h.user_id=? ORDER BY h.id DESC', (u['id'],)).fetchall()
    else:
        rows = []
    form = ''
    if u:
        form = ('<form class="card form" method="post"><h3>反馈官网问题</h3>'
                '<label>问题描述<textarea name="content" rows="3" required></textarea></label>'
                '<button class="btn" type="submit">提交</button></form>')
    else:
        form = '<div class="card muted">登录后可以提交问题反馈</div>'
    items = []
    for r in rows:
        rep = ('<div class="muted" style="margin-top:4px">管理员回复：%s</div>' % esc_html(r['reply'])) if r['reply'] else ''
        items.append('<div class="task"><b>%s</b>：%s<div class="muted">%s ｜ 状态：%s</div>%s</div>'
                     % (esc_html(r['username'] or '我'), esc_html(r['content']), r['created_at'],
                        esc_html(r['status'] or '待处理'), rep))
    title = '全部反馈' if mgr else '我的反馈'
    lst = ''.join(items) or '<p class="empty">暂无反馈</p>'
    html = ('<h2 class="pagetitle">帮助中心</h2>' + form +
            '<div class="card"><h3>使用说明</h3><ul class="steps">'
            '<li>注册需设置 2–16 位用户名、4 位 CID、邮箱和密码，并完成邮箱验证码；用户名和邮箱各只能注册一次</li>'
            '<li>成员页面可查看全体成员与职位，管理员/董事长可管理</li>'
            '<li>公告与游戏更新通知支持评论和点赞</li>'
            '<li>涂装展览可上传自己的涂装照片并互动</li>'
            '<li>执飞航线任务可选择国内/国际航线并确认</li></ul></div>'
            '<div class="card"><h3>' + title + '</h3>' + lst + '</div>')
    return render(html, '帮助中心')


# ==========================================================================
# 关于 / 飞行记录 / 排名 / 资料 / 我的
# ==========================================================================
@app.route('/about')
def about_page():
    html = '''<h2 class="pagetitle">关于 CHYFLY</h2>
<div class="card"><h3>集团简介</h3><p>CHYFLY 是 <b>CTY 垂天云集团</b> 旗下公司，面向 RFS（Real Flight Simulator）的虚拟航司与连飞组织，主基地武汉天河机场（ZHHH），副基地成都双流机场（ZUUU），另有厦门高崎（ZSAM）、成都天府（ZUTF）基地。</p>
<p class="muted">本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益。</p><p class="muted">本站目前共有 <b>312</b> 项功能 · <a href="/features">查看功能帮助</a></p></div>
<div class="two-col"><div class="card"><h3>联系我们</h3><ul class="kv">
<li><span>QQ群</span><b>468838846</b></li><li><span>QQ群</span><b>721101069</b></li>
<li><span>技术对接</span><b>CHY9921</b></li></ul></div>
<div class="card"><h3>加入步骤</h3><ol class="steps">
<li>设置用户名、4 位 CID 和密码，完成邮箱验证后即可注册</li><li>查看公告和游戏更新通知</li>
<li>在「执飞航线任务」确认航线</li><li>在「飞行记录」提交飞行</li></ol></div></div>'''
    return render(html, '关于')


# -*- coding: utf-8 -*-
# 考核中心：C 级基础理论 / B 级应急程序，各 20 题，每题 5 分，80 分及格。
LEVEL_C_QUESTIONS = [
    {"q": "签派放行许可中通常不包含以下哪一项？",
     "opts": ["目的地机场与计划航路", "起飞跑道与起始高度", "离场程序与应答机编码", "旅客名单"],
     "ans": "旅客名单",
     "why": "放行许可主要包含许可目的地、航路、跑道、起始高度、离场程序、频率和应答机等，旅客名单不属于放行许可内容。"},
    {"q": "飞行计划中设置备降场的主要目的是：",
     "opts": ["提高巡航速度", "目的地无法着陆时改飞备降场", "增加载客量", "替代起飞跑道"],
     "ans": "目的地无法着陆时改飞备降场",
     "why": "备降场用于目的地天气、机场或航空器状态不适合着陆时改航备降。"},
    {"q": "下列哪项通常不属于飞行计划燃油的组成？",
     "opts": ["滑行油", "航程油", "备降油", "旅客行李重量"],
     "ans": "旅客行李重量",
     "why": "飞行计划燃油通常包括滑行、航程、备降、等待/最后储备等；旅客行李重量属于载重平衡，不是燃油。"},
    {"q": "签派放行前，机组和签派员通常需要共同确认：",
     "opts": ["目的地与备降场天气、NOTAM、燃油和载重平衡", "只为目的地加油即可", "只看过去航班记录", "无需确认 NOTAM"],
     "ans": "目的地与备降场天气、NOTAM、燃油和载重平衡",
     "why": "放行前必须综合评估天气、NOTAM、燃油、载重平衡、机场和航路可用性等。"},
    {"q": "按平台运行规则，联飞时进入活动空域前应：",
     "opts": ["按活动规则联系 ATC、保持守听并遵守指令", "随意穿越，无需通报", "关闭应答机以免干扰", "只使用私聊，不联系 ATC"],
     "ans": "按活动规则联系 ATC、保持守听并遵守指令",
     "why": "联飞活动应遵守活动公告和 ATC 指令，保持无线电守听，确保空域秩序。"},
    {"q": "平台要求提交飞行记录时，正确做法是：",
     "opts": ["按实际飞行如实填写", "为刷积分多填时间", "只填航线不填时间", "复制别人的记录"],
     "ans": "按实际飞行如实填写",
     "why": "飞行记录是积分和晋升的依据，必须真实；虚假填报会被处理。"},
    {"q": "平台内遇到其他成员恶意干扰联飞时，应：",
     "opts": ["以同样方式回击", "保留证据并向管理员或管理层报告", "公开辱骂对方", "直接退出平台不再反馈"],
     "ans": "保留证据并向管理员或管理层报告",
     "why": "遇到干扰应保留截图/记录并向管理员报告，由管理层处理，避免自行报复。"},
    {"q": "陆空通话中，飞行员对关键指令进行复诵（readback）的主要目的是：",
     "opts": ["让通话时间更长", "确认指令被正确理解并复述", "表示自己已收到但不会执行", "替代 ATC 的指令"],
     "ans": "确认指令被正确理解并复述",
     "why": "复诵是防止误解关键指令的重要环节，尤其是高度、航向、速度、跑道许可等。"},
    {"q": "飞行员回复“Unable”表示：",
     "opts": ["无法执行该指令", "已经执行完毕", "可以执行", "正在等待"],
     "ans": "无法执行该指令",
     "why": "Unable 表示不能执行，应说明原因或给出可行替代。"},
    {"q": "通话中的“Say again”表示：",
     "opts": ["请再说一遍", "请稍等", "请确认", "请关闭电台"],
     "ans": "请再说一遍",
     "why": "Say again 用于请求对方重复刚才的内容。"},
    {"q": "航空通话中数字“3”的标准读法是：",
     "opts": ["three", "tree", "tri", "san"],
     "ans": "tree",
     "why": "为避免误听，ICAO 航空通话数字 3 读作 tree。"},
    {"q": "字母“Q”的 ICAO 标准读法是：",
     "opts": ["Queen", "Quebec", "Quick", "Quiet"],
     "ans": "Quebec",
     "why": "ICAO 字母表 Q 对应 Quebec。"},
    {"q": "METAR 中“Q1013”表示：",
     "opts": ["QNH 为 1013 hPa", "QFE 为 1013 hPa", "能见度为 1013 m", "云底高为 1013 ft"],
     "ans": "QNH 为 1013 hPa",
     "why": "Q 后接数值表示 QNH，单位为百帕。"},
    {"q": "“CAVOK”表示：",
     "opts": ["能见度 ≥10 km、无低于 1500 m/5000 ft 的云、无重要天气", "能见度 10 km 且有大雨", "云底高 1500 ft 且有雾", "机场关闭"],
     "ans": "能见度 ≥10 km、无低于 1500 m/5000 ft 的云、无重要天气",
     "why": "CAVOK 表示能见度、云和重要天气均达到规定标准。"},
    {"q": "RVR 是指：",
     "opts": ["沿跑道方向的跑道视程", "气象能见度", "云的垂直高度", "跑道长度"],
     "ans": "沿跑道方向的跑道视程",
     "why": "RVR（Runway Visual Range）是飞行员沿跑道方向能看到的距离。"},
    {"q": "METAR 中“VRB02MPS”表示：",
     "opts": ["风向不定，风速 2 m/s", "风向 020°，风速 2 m/s", "风向 200°，风速 2 m/s", "静风，风速 2 m/s"],
     "ans": "风向不定，风速 2 m/s",
     "why": "VRB 表示风向不定，02MPS 表示 2 米/秒。"},
    {"q": "TAF 中的“TEMPO”表示：",
     "opts": ["短时间内天气会出现波动", "天气逐渐变化", "天气持续稳定", "机场关闭"],
     "ans": "短时间内天气会出现波动",
     "why": "TEMPO 表示短时波动，通常持续不超过一小时。"},
    {"q": "SID 和 STAR 分别表示：",
     "opts": ["标准仪表离场程序和标准仪表进场程序", "标准进近程序和等待程序", "雷达引导和目视盘旋", "机场图和航行资料汇编"],
     "ans": "标准仪表离场程序和标准仪表进场程序",
     "why": "SID = Standard Instrument Departure，STAR = Standard Instrument Arrival。"},
    {"q": "飞行高度层（FL）通常以什么为基准？",
     "opts": ["标准气压 1013.25 hPa，每 100 ft 一层", "QNH，每 100 m 一层", "QFE，每 100 ft 一层", "机场标高，每 100 ft 一层"],
     "ans": "标准气压 1013.25 hPa，每 100 ft 一层",
     "why": "FL 使用标准气压基准，以 100 ft 为增量。"},
    {"q": "标准等待航线通常是：",
     "opts": ["右转，14,000 ft 及以下出航 1 分钟", "左转，出航 2 分钟", "右转，出航 2 分钟", "左转，出航 1 分钟"],
     "ans": "右转，14,000 ft 及以下出航 1 分钟",
     "why": "标准等待为右转；14,000 ft 及以下出航 1 分钟，以上 1.5 分钟。"},
]

LEVEL_B_QUESTIONS = [
    {"q": "起飞后一台发动机失效，飞行员首先应：",
     "opts": ["立即掉头返航", "先做完整检查单", "保持控制、建立安全飞行状态并按记忆项目处置", "立即放开驾驶杆"],
     "ans": "保持控制、建立安全飞行状态并按记忆项目处置",
     "why": "优先控制航空器、建立安全飞行状态，再按记忆项目和检查单处置。"},
    {"q": "单发失效后使用方向舵配平的主要作用是：",
     "opts": ["抵消不对称推力造成的偏航", "增加发动机推力", "减小燃油消耗", "替代自动驾驶"],
     "ans": "抵消不对称推力造成的偏航",
     "why": "单发推力不对称会产生偏航，方向舵配平可减轻飞行员持续蹬舵的负担。"},
    {"q": "座舱失压时，机组首先应：",
     "opts": ["立即放下起落架", "戴上氧气面罩并建立机组内部通话", "关闭所有仪表", "先向旅客广播"],
     "ans": "戴上氧气面罩并建立机组内部通话",
     "why": "失压时先保证机组氧气和通讯，再执行紧急下降程序。"},
    {"q": "客舱失压后，典型的紧急下降目标是：",
     "opts": ["保持当前高度", "下降到 10,000 ft 或最低安全高度（按程序）", "上升到 30,000 ft", "下降到海平面"],
     "ans": "下降到 10,000 ft 或最低安全高度（按程序）",
     "why": "紧急下降通常以约 10,000 ft 或最低安全高度为目标，以恢复可呼吸空气。"},
    {"q": "发动机火警时，应：",
     "opts": ["继续执行原计划航路", "执行火警记忆项目并按检查单处置", "先联系签派再处置", "立即放油"],
     "ans": "执行火警记忆项目并按检查单处置",
     "why": "火警属于紧急情况，应先按火警记忆项目和检查单处置，必要时返航/备降。"},
    {"q": "驾驶舱或客舱出现烟雾/火警时，机组应：",
     "opts": ["按烟雾/火警检查单处置并尽快下降或备降", "关闭所有灯光后继续巡航", "打开窗户通风", "等待落地后再处理"],
     "ans": "按烟雾/火警检查单处置并尽快下降或备降",
     "why": "烟雾/火警可能迅速恶化，应按检查单处置并尽快落地或备降。"},
    {"q": "风切变改出程序的关键动作是：",
     "opts": ["加满推力，保持或建立爬升姿态，按程序不改构型", "减小推力并下俯", "立即放起落架", "关掉自动驾驶即可"],
     "ans": "加满推力，保持或建立爬升姿态，按程序不改构型",
     "why": "风切变改出应尽早加满推力、建立并保持俯仰姿态，除非程序要求，不改变构型。"},
    {"q": "进近中收到“预测风切变”警告，应：",
     "opts": ["继续进近争取落地", "立即复飞并避让风切变区域", "加速穿越", "关闭警告后继续"],
     "ans": "立即复飞并避让风切变区域",
     "why": "预测风切变警告提示进近路径存在风险，应复飞并避开。"},
    {"q": "收到复飞指令或决定复飞后，应：",
     "opts": ["立即执行复飞程序、建立爬升并向 ATC 报告", "继续进近", "保持当前高度", "等待 ATC 进一步说明"],
     "ans": "立即执行复飞程序、建立爬升并向 ATC 报告",
     "why": "复飞应果断执行，建立正爬升和净空后及时报告。"},
    {"q": "非正常检查单的正确使用原则是：",
     "opts": ["按顺序逐项执行，不跳项", "只看最后一步", "凭记忆随意处置", "先关闭所有系统"],
     "ans": "按顺序逐项执行，不跳项",
     "why": "非正常检查单需按顺序执行，先记忆项目后检查单，避免跳项和遗漏。"},
    {"q": "“MAYDAY”表示：",
     "opts": ["遇险", "紧急但未到遇险程度", "请求放行", "等待许可"],
     "ans": "遇险",
     "why": "MAYDAY 用于遇险（distress），PAN-PAN 用于紧急（urgency）。"},
    {"q": "应答机编码 7700 表示：",
     "opts": ["紧急情况", "通信失效", "劫机", "等待许可"],
     "ans": "紧急情况",
     "why": "7700 为紧急；7600 为通信失效；7500 为劫机。"},
    {"q": "无线电通信失效时应答机编码是：",
     "opts": ["7600", "7700", "7500", "2000"],
     "ans": "7600",
     "why": "7600 表示无线电通信失效。"},
    {"q": "TCAS RA 与 ATC 指令冲突时，飞行员应：",
     "opts": ["先按 RA 操作，并尽快通知 ATC", "严格按 ATC 指令", "忽略 RA", "先询问 ATC 再操作"],
     "ans": "先按 RA 操作，并尽快通知 ATC",
     "why": "TCAS RA 优先执行，随后通知 ATC。"},
    {"q": "“最低油量（minimum fuel）”和“燃油紧急（MAYDAY FUEL）”的区别是：",
     "opts": ["最低油量表示余油不多；燃油紧急需要优先处置", "两者完全一样", "最低油量表示已无燃油", "燃油紧急无需通知 ATC"],
     "ans": "最低油量表示余油不多；燃油紧急需要优先处置",
     "why": "Minimum fuel 表示到达备降场后余油不多；Mayday fuel 表示紧急状态。"},
    {"q": "紧急下降时，机组应优先：",
     "opts": ["完成所有旅客服务", "保持飞机控制、建立应急下降并通知客舱", "先与签派讨论", "等待 ATC 许可后才下降"],
     "ans": "保持飞机控制、建立应急下降并通知客舱",
     "why": "先控制飞机和保障氧气，按程序应急下降并通知客舱准备。"},
    {"q": "达到 V1 后一台发动机失效，通常应：",
     "opts": ["中断起飞", "继续起飞并按程序处置", "立即返场落地", "关闭另一台发动机"],
     "ans": "继续起飞并按程序处置",
     "why": "V1 后如无明显不安全情况，通常应继续起飞；V1 前可中断。"},
    {"q": "紧急着陆前客舱广播“Brace, brace”表示：",
     "opts": ["做好防冲击姿势", "立即解开安全带", "准备打开舱门", "开始撤离"],
     "ans": "做好防冲击姿势",
     "why": "Brace 指令是让旅客做好防冲击姿势，为可能的迫降/紧急着陆做准备。"},
    {"q": "机组资源管理（CRM）的核心是：",
     "opts": ["有效利用机组、客舱、ATC 等资源，保证安全", "机长独自决定一切", "避免所有沟通", "只关注飞行技术"],
     "ans": "有效利用机组、客舱、ATC 等资源，保证安全",
     "why": "CRM 强调沟通、协作、情景意识和决策，发挥团队资源保证安全。"},
    {"q": "遇到多重紧急情况时，驾驶舱应遵循的优先顺序是：",
     "opts": ["先操纵飞机，再导航，最后通信", "先通信，再导航，最后操纵", "先导航，再通信，最后操纵", "先处理客舱再操纵飞机"],
     "ans": "先操纵飞机，再导航，最后通信",
     "why": "Aviate, Navigate, Communicate：先保证飞行安全，再导航，再通信。"},
]


# ---------------- 考核中心（C 级基础理论 / B 级应急程序） ----------------
LEVEL_PASS = 80
LEVEL_QUESTION_COUNT = 20
LEVEL_EXAMS = {
    'C': {'name': '基础理论考核', 'label': 'C 级', 'en': 'BASIC THEORY', 'target': '副驾驶',
          'minutes': 25, 'hours': 25, 'qs': LEVEL_C_QUESTIONS,
          'topics': '航路与签派放行流程、平台运行规则、陆空通话与航空气象基础'},
    'B': {'name': '应急程序考核', 'label': 'B 级', 'en': 'EMERGENCY PROCEDURES', 'target': '机长',
          'minutes': 30, 'hours': 80, 'qs': LEVEL_B_QUESTIONS,
          'topics': '发动机失效、失压、火警、风切变、复飞、非正常检查单与应急通话'},
}


def _level_best(db, uid, lvl):
    row = db.execute('SELECT MAX(score) AS best, COUNT(*) AS n FROM level_exam_results WHERE user_id=? AND level=?',
                     (uid, lvl)).fetchone()
    return (row['best'] if row['best'] is not None else None, int(row['n'] or 0))


def _level_hours(db, uid):
    row = db.execute('SELECT COALESCE(SUM(duration_min),0) AS s FROM flights WHERE user_id=?', (uid,)).fetchone()
    return float(row['s'] or 0) / 60.0


def _level_hours_text(h):
    s = ('%.1f' % float(h or 0)).rstrip('0').rstrip('.')
    return s or '0'


def _level_exam_promote(db, uid):
    """按 C/B 最高成绩、联飞小时和当前职位自动判定晋级；不降级。"""
    row = db.execute('SELECT position FROM users WHERE id=?', (uid,)).fetchone()
    if not row:
        return None
    pos = row['position'] or '成员'
    old = pos
    cbest, _ = _level_best(db, uid, 'C')
    bbest, _ = _level_best(db, uid, 'B')
    hours = _level_hours(db, uid)
    if cbest is not None and cbest >= LEVEL_PASS and hours >= 25 and pos in ('成员', '学员'):
        pos = '副驾驶'
    if bbest is not None and bbest >= LEVEL_PASS and hours >= 80 and pos == '副驾驶':
        pos = '机长'
    if pos != old:
        db.execute('UPDATE users SET position=? WHERE id=?', (pos, uid))
        db.commit()
        notify(uid, '考核达标：你的职位已晋升为「%s」。' % pos, '/exams')
        db.commit()
        return pos
    return None


def _level_q_html(num, q):
    parts = ['<div class="quizq atcq" id="lvq%d">' % num,
             '<p><b>%d.</b> %s</p>' % (num, esc_html(q['q'])),
             '<div class="quizopts">']
    for j, opt in enumerate(q['opts']):
        parts.append('<label class="quizopt"><input type="radio" name="q%d" value="%d"> %s</label>'
                     % (num, j, esc_html(opt)))
    parts.append('</div></div>')
    return ''.join(parts)


def _level_wrong_html(wrong):
    if not wrong:
        return '<div class="card"><h3>错题回顾</h3><p class="muted">全部正确。</p></div>'
    parts = ['<div class="card"><h3>错题回顾（%d 题）</h3>' % len(wrong)]
    for num, q, chosen in wrong:
        yours = q['opts'][chosen] if isinstance(chosen, int) and 0 <= chosen < len(q['opts']) else '未作答'
        parts.append('<details class="faq"><summary><b>第 %d 题</b></summary><div class="atc-wrongbody">'
                     '<p><b>你的答案：</b>%s</p><p><b>正确答案：</b>%s</p><p><b>解析：</b>%s</p></div></details>'
                     % (num, esc_html(yours), esc_html(q['ans']), esc_html(q.get('why', ''))))
    parts.append('</div>')
    return ''.join(parts)


@app.route('/exams')
@login_required
def exams_page():
    db = get_db()
    u = current_user()
    promoted = _level_exam_promote(db, u['id'])
    if promoted:
        u = current_user()
        flash('考核达标：你的职位已晋升为「%s」' % promoted, 'ok')
    hours = _level_hours(db, u['id'])
    cbest, catt = _level_best(db, u['id'], 'C')
    bbest, batt = _level_best(db, u['id'], 'B')
    cpass = cbest is not None and cbest >= LEVEL_PASS
    b_unlocked = cpass
    pos = u['position'] or '成员'

    parts = ['<div class="lv-hero"><div class="lv-eyebrow">EXAMS · 考核中心</div>'
             '<div class="lv-main-title">两项在线考核，决定能不能晋级</div>'
             '<p class="pagesub">C 级看基础理论，B 级看应急程序。满分 100 分、80 分及格；考核不限次数，成绩取最高分。</p>'
             '<p class="lv-current">当前职位：<b>%s</b> ｜ 联飞小时：<b>%s h</b>（按飞行记录累计） ｜ <a href="/atc">管制席位</a></p></div>'
             % (esc_html(pos), _level_hours_text(hours))]

    def card(lvl):
        meta = LEVEL_EXAMS[lvl]
        hreq = meta['hours']
        best, att = (cbest, catt) if lvl == 'C' else (bbest, batt)
        passed = best is not None and best >= LEVEL_PASS
        locked = (lvl == 'B' and not b_unlocked)
        cls = 'lv-card lv-locked' if locked else 'lv-card'
        title = esc_html(meta['name'])
        en = esc_html(meta['en'])
        desc = esc_html(meta['topics'])
        if att == 0:
            status = '尚未考核'
        else:
            status = '最高 %d 分 ｜ %s' % (best, '已通过' if passed else '未通过')
        hour_txt = ('联飞小时 <b>%s / %d h</b>' % (_level_hours_text(hours), hreq))
        if hours < hreq:
            hour_txt += '，未达标通过考核也只是记录成绩'
        else:
            hour_txt += '，已达标'
        btns = ''
        if locked:
            locktext = '暂未解锁 ｜ 先通过 C 级基础理论考核才能解锁'
            btns = '<div class="lv-actions"><span class="lv-lock">%s</span> <a class="btn ghost" href="/exams/c">先考 C 级</a></div>' % esc_html(locktext)
        else:
            btn_txt = '重新考核' if att else '开始考核'
            btns = ('<div class="lv-actions"><a class="btn" href="/exams/%s">%s</a> '
                    '<a class="btn ghost" href="#rules">考核说明</a></div>' % (lvl.lower(), btn_txt))
        return ('<div class="%s"><div class="lv-head"><span class="lv-badge">%s</span><div>'
                '<div class="lv-card-title">%s</div><div class="lv-en">%s · %s</div></div></div>'
                '<p class="lv-desc">%s</p>'
                '<div class="lv-stats"><span>20 题 · 每题 5 分</span><span>及格线 80 分</span>'
                '<span>建议 %d 分钟</span></div>'
                '<p class="lv-hours">%s</p><p class="lv-status">%s</p>%s</div>'
                % (cls, lvl, title, en, esc_html(meta['target']), desc, meta['minutes'], hour_txt,
                   esc_html(status), btns))

    parts.append(card('C'))
    parts.append(card('B'))
    parts.append('<div class="card" id="rules"><h3>考核说明</h3>'
                 '<p class="muted">每级 20 题，每题 5 分，满分 100 分；80 分及以上及格（答对 16 题）。考核不限次数，成绩取最高分。</p>'
                 '<p class="muted">C 级：累计联飞 25 小时，且通过 C 级基础理论考核；成员/学员达到条件后自动晋升为副驾驶。B 级：先通过 C 级解锁，累计联飞 80 小时，且通过 B 级应急程序考核；副驾驶达到条件后自动晋升为机长。未达到联飞小时时，通过考核只记录成绩，暂不晋级。</p>'
                 '<p class="muted">联飞小时按飞行记录累计分钟折算。未达到下一级条件时职位保持不变；管制、导航员、机长等职位不因本考核自动改职。</p></div>')
    return render(''.join(parts), '考核中心')


@app.route('/exams/<lvl>', methods=['GET', 'POST'])
@login_required
def level_exam_page(lvl):
    lvl = (lvl or '').upper()
    if lvl not in LEVEL_EXAMS:
        flash('没有这个考核', 'warn')
        return redirect(url_for('exams_page'))
    db = get_db()
    u = current_user()
    cbest, _ = _level_best(db, u['id'], 'C')
    cpass = cbest is not None and cbest >= LEVEL_PASS
    if lvl == 'B' and not cpass:
        flash('B 级应急程序考核尚未解锁，请先通过 C 级基础理论考核', 'warn')
        return redirect(url_for('exams_page'))
    meta = LEVEL_EXAMS[lvl]
    qs = meta['qs']
    if request.method == 'POST':
        correct = 0
        wrong = []
        for i, q in enumerate(qs):
            num = i + 1
            raw = request.form.get('q%d' % num)
            chosen = None
            if raw is not None:
                try:
                    chosen = int(raw)
                except (TypeError, ValueError):
                    chosen = None
            ci = q['opts'].index(q['ans'])
            if chosen == ci:
                correct += 1
            else:
                wrong.append((num, q, chosen))
        score = correct * 5
        passed = score >= LEVEL_PASS
        db.execute('INSERT INTO level_exam_results(user_id,level,score,passed,created_at) VALUES(?,?,?,?,?)',
                   (u['id'], lvl, score, 1 if passed else 0, now_str()))
        db.commit()
        oldpos = u['position'] or '成员'
        promoted = _level_exam_promote(db, u['id'])
        u2 = current_user()
        finalpos = u2['position'] or '成员'
        best, att = _level_best(db, u['id'], lvl)
        hours = _level_hours(db, u['id'])
        bestc, _ = _level_best(db, u['id'], 'C')
        b_unlocked = bestc is not None and bestc >= LEVEL_PASS

        res = ['<h2 class="pagetitle">%s考核成绩</h2>' % esc_html(meta['label']),
               '<div class="card atc-result">',
               '<div class="atc-score">%d<span> / 100</span></div>' % score,
               '<p class="atc-verdict">%s</p>' % ('通过（80 分及以上）' if passed else '未通过（及格线 80 分）'),
               '<p class="muted">答对 %d / 20 题 ｜ 最高 %d 分 ｜ 本次是第 %d 次考核 ｜ 联飞小时 %s / %d h</p>'
               % (correct, best, att, _level_hours_text(hours), meta['hours'])]
        if promoted:
            res.append('<div class="card atc-interview"><h3>已达到晋级条件</h3>'
                       '<p>你的职位已晋升为 <b>%s</b>。</p></div>' % esc_html(finalpos))
        elif passed:
            if lvl == 'C' and finalpos in ('成员', '学员') and hours < 25:
                res.append('<div class="card atc-interview"><h3>成绩已通过，等待联飞小时</h3>'
                           '<p>C 级基础理论考核已通过，但当前联飞小时 <b>%s / 25 h</b>。达到 25 小时后会自动晋升为副驾驶。</p></div>'
                           % _level_hours_text(hours))
            elif lvl == 'B' and finalpos == '副驾驶' and hours < 80:
                res.append('<div class="card atc-interview"><h3>成绩已通过，等待联飞小时</h3>'
                           '<p>B 级应急程序考核已通过，但当前联飞小时 <b>%s / 80 h</b>。达到 80 小时后会自动晋升为机长。</p></div>'
                           % _level_hours_text(hours))
            elif finalpos in ('机长', '管制', '导航员', '副驾驶'):
                res.append('<div class="card atc-interview"><h3>成绩已通过</h3>'
                           '<p>当前职位为「%s」，本次不自动调整职位。</p></div>' % esc_html(finalpos))
            else:
                res.append('<div class="card atc-interview"><h3>成绩已通过</h3>'
                           '<p>当前职位为「%s」，暂不自动调整职位。</p></div>' % esc_html(finalpos))
        else:
            res.append('<div class="card"><p class="muted">本次未通过，成绩已记录；可以重新考核，成绩取最高分。</p></div>')
        res.append('<p><a class="btn" href="/exams/%s">重新考核</a> <a class="btn ghost" href="/exams">返回考核中心</a></p></div>'
                   % lvl.lower())
        if lvl == 'C' and passed:
            res.append('<div class="card"><p class="muted">C 级已通过，B 级应急程序考核已解锁。</p>'
                       '<p><a class="btn" href="/exams/b">去考 B 级</a></p></div>')
        res.append(_level_wrong_html(wrong))
        return render(''.join(res), '%s考核成绩' % meta['label'])

    best, att = _level_best(db, u['id'], lvl)
    html = ['<h2 class="pagetitle">%s考核</h2>' % esc_html(meta['label']),
            '<p class="pagesub">20 题 × 5 分 ｜ 80 分及格（答对 16 题） ｜ 建议 %d 分钟 ｜ 历史最高 %s 分 ｜ <a href="/exams">返回考核中心</a></p>'
            % (meta['minutes'], (('%d' % best) if best is not None else '—')),
            '<div class="card"><p class="muted">%s</p><p class="muted">本题库共 20 题；未作答按错误计。交卷后显示成绩，可重新考核，成绩取最高分。</p></div>'
            % esc_html(meta['topics']),
            '<form method="post" id="lvForm">']
    for i, q in enumerate(qs):
        html.append(_level_q_html(i + 1, q))
    html.append('<div class="card" style="text-align:center"><button class="btn" type="submit">交卷</button> '
                '<a class="btn ghost" href="/exams">返回</a></div></form>')
    return render(''.join(html), '%s考核' % meta['label'])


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
            add_points(u['id'], 5 + (mins // 30) * 2, '提交飞行记录')
            db.commit()
            new_level_pos = _level_exam_promote(db, u['id'])
            flash('飞行记录已保存，获得 %d 积分' % (5 + (mins // 30) * 2), 'ok')
            if new_level_pos:
                flash('考核达标，职位已晋升为「%s」' % new_level_pos, 'ok')
            return redirect(url_for('flights_page'))
    q = request.args.get('q', '').strip()
    if q:
        rows = db.execute('SELECT * FROM flights WHERE user_id=? AND (route LIKE ? OR aircraft LIKE ? OR remark LIKE ? OR flight_date LIKE ?)'
                          ' ORDER BY flight_date DESC, id DESC',
                          (u['id'], '%' + q + '%', '%' + q + '%', '%' + q + '%', '%' + q + '%')).fetchall()
    else:
        rows = db.execute('SELECT * FROM flights WHERE user_id=? ORDER BY flight_date DESC, id DESC',
                          (u['id'],)).fetchall()
    total = sum(r['duration_min'] for r in rows)
    trs = ''.join('<tr><td>%s</td><td><span class="code">%s</span></td><td>%s</td><td>%d</td><td>%s</td>'
                  '<td class="no-print"><a class="btn small ghost" href="/flights/%d/edit">编辑</a> '
                  '<form method="post" action="/flights/%d/delete" style="display:inline" onsubmit="return confirm(\'删除这条飞行记录？积分会相应扣回\')">'
                  '<button class="btn small ghost" type="submit">删除</button></form></td></tr>'
                  % (r['flight_date'], r['route'], r['aircraft'] or '—', r['duration_min'], r['remark'] or '', r['id'], r['id'])
                  for r in rows) or '<tr><td colspan="6" class="muted">还没有飞行记录</td></tr>'
    html = '''<h2 class="pagetitle">我的飞行记录</h2>
<div class="two-col"><form class="card form no-print" method="post"><h3>提交飞行记录</h3>
<div class="row2"><label>航线<input name="route" required placeholder="ZUGY-ZSSS"></label>
<label>机型<input name="aircraft" placeholder="A320"></label></div>
<div class="row2"><label>飞行分钟<input type="number" name="duration_min" min="1" required></label>
<label>日期<input type="date" name="flight_date"></label></div>
<label>备注<input name="remark"></label><button class="btn" type="submit">保存记录</button></form>
<div class="card"><h3>统计</h3><div class="num" style="font-size:30px;font-weight:800;color:var(--accent)">%d</div>
<div class="muted">累计飞行分钟（%d 条记录）</div><a class="more" href="/ranking">查看排名 →</a> <button class="btn small ghost no-print" type="button" onclick="window.print()">打印</button></div></div>
<div class="card"><h3>历史记录</h3><form method="get" class="rowhead no-print" style="gap:8px;margin-bottom:10px"><input class="searchinput" name="q" value="%s" placeholder="搜索航线 / 机型 / 备注 / 日期"><button class="btn small" type="submit">筛选</button></form><table class="tbl"><thead><tr><th>日期</th><th>航线</th><th>机型</th><th>分钟</th><th>备注</th><th>操作</th></tr></thead>
<tbody>%s</tbody></table></div>''' % (total, len(rows), esc_html(q), trs)
    return render(html, '飞行记录')


@app.route('/ranking')
def ranking_page():
    db = get_db()
    tab = request.args.get('tab', 'time')
    tabs = [('time', '飞行时间'), ('points', '积分'), ('flights', '飞行次数'),
            ('checkin', '签到天数'), ('tasks', '任务确认'), ('liveries', '涂装热榜'), ('follows', '人气榜')]
    tabbar = '<div class="chips" style="justify-content:center;margin-bottom:14px">' + ''.join(
        '<a class="chip%s" href="/ranking?tab=%s">%s</a>' % (' on' if t == tab else '', t, label)
        for t, label in tabs) + '</div>'
    if tab == 'points':
        rows = db.execute("SELECT username, role, COALESCE(points,0) v FROM users ORDER BY v DESC, id LIMIT 50").fetchall()
        head = ['名次', '成员', '角色', '积分']
        body = ''.join('<tr><td><b>%d</b></td><td><b>%s</b></td><td>%s</td><td><b>%d</b></td></tr>'
                       % (i, r['username'], r['role'], r['v']) for i, r in enumerate(rows, 1))
        colspan = 4
    elif tab == 'flights':
        rows = db.execute("SELECT u.username, u.role, COUNT(f.id) v, COALESCE(SUM(f.duration_min),0) w"
                          " FROM users u LEFT JOIN flights f ON f.user_id=u.id GROUP BY u.id"
                          " HAVING v>0 ORDER BY v DESC, w DESC LIMIT 50").fetchall()
        head = ['名次', '成员', '角色', '飞行次数', '飞行分钟']
        body = ''.join('<tr><td><b>%d</b></td><td><b>%s</b></td><td>%s</td><td><b>%d</b></td><td>%d</td></tr>'
                       % (i, r['username'], r['role'], r['v'], r['w']) for i, r in enumerate(rows, 1))
        colspan = 5
    elif tab == 'checkin':
        rows = db.execute("SELECT u.username, u.role, COUNT(c.id) v FROM users u JOIN checkins c ON c.user_id=u.id"
                          " GROUP BY u.id ORDER BY v DESC, u.id LIMIT 50").fetchall()
        head = ['名次', '成员', '角色', '签到天数']
        body = ''.join('<tr><td><b>%d</b></td><td><b>%s</b></td><td>%s</td><td><b>%d</b></td></tr>'
                       % (i, r['username'], r['role'], r['v']) for i, r in enumerate(rows, 1))
        colspan = 4
    elif tab == 'tasks':
        rows = db.execute("SELECT u.username, u.role, COUNT(t.id) v FROM users u JOIN task_claims t ON t.user_id=u.id"
                          " GROUP BY u.id ORDER BY v DESC, u.id LIMIT 50").fetchall()
        head = ['名次', '成员', '角色', '任务确认数']
        body = ''.join('<tr><td><b>%d</b></td><td><b>%s</b></td><td>%s</td><td><b>%d</b></td></tr>'
                       % (i, r['username'], r['role'], r['v']) for i, r in enumerate(rows, 1))
        colspan = 4
    elif tab == 'liveries':
        rows = db.execute("SELECT l.id, l.title, u.username, (SELECT COUNT(*) FROM livery_likes k WHERE k.livery_id=l.id) AS lk"
                          " FROM liveries l LEFT JOIN users u ON u.id=l.user_id ORDER BY lk DESC, l.id DESC LIMIT 20").fetchall()
        head = ['名次', '涂装', '作者', '点赞']
        body = ''.join('<tr><td><b>%d</b></td><td><a href="/liveries"><b>%s</b></a></td><td>%s</td><td><b>%d</b></td></tr>'
                       % (i, esc_html(r['title'] or '涂装作品'), esc_html(r['username'] or '—'), r['lk'])
                       for i, r in enumerate(rows, 1))
        colspan = 4
    elif tab == 'follows':
        rows = db.execute("SELECT u.id, u.username, u.role, (SELECT COUNT(*) FROM follows f WHERE f.followee_id=u.id) AS v,"
                          " (SELECT COUNT(*) FROM member_likes m WHERE m.target_id=u.id) AS likes FROM users u"
                          " ORDER BY v DESC, likes DESC, u.id LIMIT 50").fetchall()
        head = ['名次', '成员', '角色', '粉丝', '获赞']
        body = ''.join('<tr><td><b>%d</b></td><td><a href="/member/%d"><b>%s</b></a></td><td>%s</td><td><b>%d</b></td><td>%d</td></tr>'
                       % (i, r['id'], esc_html(r['username']), esc_html(r['role']), r['v'], r['likes'])
                       for i, r in enumerate(rows, 1))
        colspan = 5
    else:
        rows = db.execute("SELECT u.username, u.callsign, u.role, COALESCE(SUM(f.duration_min),0) minutes,"
                          " COUNT(f.id) flights FROM users u LEFT JOIN flights f ON f.user_id=u.id"
                          " GROUP BY u.id HAVING flights>0 ORDER BY minutes DESC LIMIT 50").fetchall()
        head = ['名次', '成员', '职位', '飞行次数', '飞行分钟']
        body = ''.join('<tr><td><b>%d</b></td><td><b>%s</b> <small class="muted">%s</small></td><td>%s</td><td>%d</td><td><b>%d</b></td></tr>'
                       % (i, r['username'], r['callsign'] or '', r['role'], r['flights'], r['minutes'])
                       for i, r in enumerate(rows, 1))
        colspan = 5
    if not body:
        body = '<tr><td colspan="%d" class="muted">暂无数据</td></tr>' % colspan
    ths = ''.join('<th>%s</th>' % h for h in head)
    html = ('<h2 class="pagetitle">排行榜</h2>' + tabbar + '<div class="card"><table class="tbl">'
            '<thead><tr>' + ths + '</tr></thead><tbody>' + body + '</tbody></table></div>')
    return render(html, '排行榜')


@app.route('/forgot', methods=['GET', 'POST'])
def forgot_password():
    """忘记密码：邮件服务启用后用邮箱验证码；未启用时保留验证信息兜底。"""
    def new_fchal():
        a = random.randint(2, 9)
        b = random.randint(1, 9)
        session['forgot_cap'] = str(a + b)
        session['forgot_chal'] = str(random.randint(10000, 99999))
        return ('%d + %d' % (a, b), session['forgot_chal'])

    def fp_page(cap_q, chal):
        mr = _mail_ready()
        parts = ['<div class="auth-card"><h2>忘记密码</h2>']
        if mr:
            parts.append('<p class="muted">用注册邮箱收取验证码，输入验证码和新密码即可重置。验证码 10 分钟内有效。</p>')
            parts.append('<form method="post" autocomplete="off">')
            parts.append('<label>CID / 用户名 / 注册邮箱<input name="username" required placeholder="CID、用户名或邮箱"></label>')
            parts.append('<label>邮箱验证码<input name="email_code" required inputmode="numeric" maxlength="6" placeholder="6 位数字"></label>')
            parts.append('<p class="muted" id="forgotCodeMsg" style="font-size:12px">点击下面按钮发送验证码。</p>')
            parts.append('<button class="btn small" type="button" id="forgotSendCode" style="margin-bottom:8px">发送验证码</button>')
            parts.append('<label>新密码<input type="password" name="new_password" required minlength="8" maxlength="64" placeholder="8–64 位，含字母和数字"></label>')
            parts.append('<label>确认新密码<input type="password" name="new_password2" required minlength="8" maxlength="64"></label>')
            parts.append('<label>人机验证：%s = ?<input name="cap" required inputmode="numeric" placeholder="请输入答案"></label>' % esc_html(cap_q))
            parts.append('<input type="hidden" name="jsk" id="forgotJsk">')
            parts.append('<button class="btn full" type="submit">重置密码</button></form>')
            parts.append('<script>document.getElementById("forgotJsk").value=String(Number("%s")*7+13);</script>' % chal)
            parts.append(r'''<script>
(function(){
  var b=document.getElementById('forgotSendCode');
  if(!b) return;
  b.addEventListener('click', function(){
    var ac=(document.querySelector('input[name="username"]').value||'').trim();
    var st=document.getElementById('forgotCodeMsg');
    if(!ac){ st.textContent='请先填写 CID、用户名或注册邮箱'; return; }
    b.disabled=true; st.textContent='正在发送…';
    fetch('/email/code',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({purpose:'reset',account:ac})})
      .then(function(r){return r.json();})
      .then(function(j){ st.textContent=j.message||''; if(j.ok){ setTimeout(function(){b.disabled=false;b.textContent='重新发送';},60000); } else { b.disabled=false; } })
      .catch(function(e){ st.textContent='发送失败：'+e.message; b.disabled=false; });
  });
})();
</script>''')
        else:
            parts.append('<p class="muted">邮件验证码尚未配置，暂时仍用注册验证信息重置。忘记验证信息请联系管理员。</p>')
            parts.append('<form method="post" autocomplete="off">')
            parts.append('<label>CID / 用户名 / 注册邮箱<input name="username" required placeholder="CID、用户名或邮箱"></label>')
            parts.append('<label>验证信息<input type="password" name="vcode" required placeholder="注册时设置的验证信息"></label>')
            parts.append('<label>新密码<input type="password" name="new_password" required minlength="8" maxlength="64" placeholder="8–64 位，含字母和数字"></label>')
            parts.append('<label>确认新密码<input type="password" name="new_password2" required minlength="8" maxlength="64"></label>')
            parts.append('<label>人机验证：%s = ?<input name="cap" required inputmode="numeric" placeholder="请输入答案"></label>' % esc_html(cap_q))
            parts.append('<input type="hidden" name="jsk" id="forgotJsk">')
            parts.append('<button class="btn full" type="submit">重置密码</button></form>')
            parts.append('<script>document.getElementById("forgotJsk").value=String(Number("%s")*7+13);</script>' % chal)
        parts.append('<p class="muted center"><a href="/login">返回登录</a></p></div>')
        return render(''.join(parts), '忘记密码', 'narrow')

    if request.method == 'POST':
        cap = session.pop('forgot_cap', None)
        chal = session.pop('forgot_chal', None)
        try:
            jsok = (chal is not None and request.form.get('jsk', '').strip() == str(int(chal) * 7 + 13))
        except Exception:
            jsok = False
        if not cap or request.form.get('cap', '').strip() != cap or not jsok:
            flash('人机验证未通过，请重新输入验证码', 'warn')
            return fp_page(*new_fchal())
        mr = _mail_ready()
        account = (request.form.get('username') or '').strip()
        vcode = (request.form.get('vcode') or '').strip().lower()
        email_code = (request.form.get('email_code') or '').strip()
        newpw = request.form.get('new_password', '')
        newpw2 = request.form.get('new_password2', '')
        u = get_db().execute('SELECT * FROM users WHERE cid=? OR username=? COLLATE NOCASE OR email=?',
                             (account, account, account.lower())).fetchone()
        if not u:
            flash('找不到这个 CID、用户名或邮箱', 'warn')
        elif u['locked']:
            flash('该账号已被封禁，请联系管理员', 'warn')
        elif not _password_ok(newpw):
            flash('新密码需为 8–64 位，且同时包含字母和数字', 'warn')
        elif newpw != newpw2:
            flash('两次输入的新密码不一致', 'warn')
        elif mr and not _EMAIL_RE.match((u['email'] or '').strip().lower()):
            flash('该账号没有绑定可用邮箱，请联系管理员重置密码', 'warn')
        elif mr and not email_code:
            flash('请输入邮箱验证码', 'warn')
        elif (not mr) and not (u['verify_hash'] or ''):
            flash('该账号还没有设置验证信息，无法通过本功能重置；请联系管理员重置密码或验证信息', 'warn')
        elif (not mr) and not vcode:
            flash('请输入验证信息', 'warn')
        elif (not mr) and not verify_password(vcode, u['verify_hash']):
            flash('验证信息不正确', 'warn')
        elif mr and not _email_code_check(u['email'], 'reset', email_code):
            flash('邮箱验证码不正确或已过期', 'warn')
        else:
            get_db().execute('UPDATE users SET password_hash=? WHERE id=?',
                             (hash_password(newpw), u['id']))
            get_db().commit()
            flash('密码已重置，请用新密码登录', 'ok')
            return redirect(url_for('login'))
        return fp_page(*new_fchal())
    return fp_page(*new_fchal())


@app.route('/profile')
@login_required
def profile_page():
    u = current_user()
    db = get_db()
    rows = db.execute('SELECT * FROM flights WHERE user_id=? ORDER BY flight_date DESC',
                      (u['id'],)).fetchall()
    total = sum(r['duration_min'] for r in rows)
    pts = int(u['points'] or 0)
    lvl, lo, nxt, nxt_name, pct = level_info(pts)
    badges = user_badges(u['id'])
    earned_n = sum(1 for b in badges if b['earned'])
    badge_html = ''.join(
        '<div class="badgeitem%s"><b>%s</b><div class="bdesc">%s</div>%s</div>'
        % (' earned' if b['earned'] else '', b['name'], b['desc'],
           '' if b['earned'] else '<div class="bprog">进度 %d/%d</div>' % (min(b['cur'], b['target']), b['target']))
        for b in badges)
    nxt_txt = ('下一等级：<b>%s</b>（还需 %d 分）' % (nxt_name, nxt - pts)) if nxt is not None else '已达最高等级'
    # 近 6 个月飞行分钟柱状图
    today = datetime.now()
    months = []
    for i in range(5, -1, -1):
        y, m = today.year, today.month - i
        while m <= 0:
            m += 12
            y -= 1
        months.append('%04d-%02d' % (y, m))
    stats = dict((mm, 0) for mm in months)
    for r in db.execute("SELECT substr(flight_date,1,7) ym, COALESCE(SUM(duration_min),0) s FROM flights"
                        " WHERE user_id=? GROUP BY ym", (u['id'],)).fetchall():
        if r['ym'] in stats:
            stats[r['ym']] = r['s']
    mx = max(stats.values()) if stats else 0
    barcols = []
    for mm in months:
        v = stats[mm]
        h = 0 if mx == 0 else int(v * 100 / mx)
        if v and h < 3:
            h = 3
        barcols.append('<div class="barcol"><div class="barnum">%d</div><div class="bar" style="height:%d%%"></div><div class="barlbl">%s</div></div>' % (v, h, mm[5:]))
    chart_html = '<div class="barchart">' + ''.join(barcols) + '</div>'
    acstats = db.execute('SELECT aircraft, COUNT(*) c, COALESCE(SUM(duration_min),0) s FROM flights'
                         ' WHERE user_id=? GROUP BY aircraft ORDER BY s DESC LIMIT 10', (u['id'],)).fetchall()
    acrows = ''.join('<tr><td>%s</td><td>%d</td><td>%d</td></tr>'
                     % (esc_html(a['aircraft'] or '—'), a['c'], a['s']) for a in acstats)
    ac_html = ('<div class="card"><h3>按机型统计</h3><table class="tbl"><thead><tr><th>机型</th><th>次数</th><th>分钟</th></tr></thead><tbody>'
               + (acrows or '<tr><td colspan="3" class="muted">暂无数据</td></tr>') + '</tbody></table></div>')
    visited = {}
    for rr in rows:
        for tok in re.split(r'[-/\\s>]+', (rr['route'] or '').upper()):
            if re.fullmatch(r'[A-Z]{4}', tok):
                visited[tok] = visited.get(tok, 0) + 1
    fpitems = sorted(visited.items(), key=lambda kv: -kv[1])
    fp_html = ('<div class="card"><h3>飞行足迹</h3><div class="chips">'
               + ''.join('<span class="chip">%s ×%d</span>' % (esc_html(k), v) for k, v in fpitems[:24])
               + '</div><p class="muted" style="font-size:12px;margin-top:6px">已飞过 %d 个机场</p></div>') if fpitems else '<div class="card"><h3>飞行足迹</h3><p class="muted">还没有飞行足迹</p></div>'
    logins = db.execute('SELECT created_at FROM login_logs WHERE user_id=? ORDER BY id DESC LIMIT 8', (u['id'],)).fetchall()
    login_html = ('<div class="card"><h3>最近登录</h3><table class="tbl"><thead><tr><th>时间</th></tr></thead><tbody>'
                  + ''.join('<tr><td>%s</td></tr>' % l['created_at'][:19] for l in logins)
                  + '</tbody></table></div>') if logins else '<div class="card"><h3>最近登录</h3><p class="muted">暂无登录记录</p></div>'
    nick = u['nickname'] or u['username']
    title_html = (' <span class="tag title">%s</span>' % esc_html(u['title'])) if u['title'] else ''
    avhtml = avatar_html(u)
    cover_style = (' style="border-top:4px solid %s"' % esc_html(u['cover_color'])) if u['cover_color'] else ''
    bio_line = ('<p>%s</p>' % esc_html(u['bio'])) if u['bio'] else ''
    try:
        days_joined = (datetime.now() - datetime.strptime((u['created_at'] or '')[:10], '%Y-%m-%d')).days
    except Exception:
        days_joined = 0
    likes_got = db.execute('SELECT (SELECT COUNT(*) FROM post_likes pl JOIN posts p ON p.id=pl.post_id WHERE p.author_id=?)'
                           ' + (SELECT COUNT(*) FROM livery_likes ll JOIN liveries l ON l.id=ll.livery_id WHERE l.user_id=?)'
                           ' + (SELECT COUNT(*) FROM forum_likes fl JOIN forum_threads t ON t.id=fl.thread_id WHERE t.user_id=?)'
                           ' + (SELECT COUNT(*) FROM member_likes ml WHERE ml.target_id=?)',
                           (u['id'], u['id'], u['id'], u['id'])).fetchone()[0]
    my_comments = db.execute('SELECT (SELECT COUNT(*) FROM post_comments WHERE user_id=?) + (SELECT COUNT(*) FROM livery_comments WHERE user_id=?)',
                             (u['id'], u['id'])).fetchone()[0]
    share_txt = 'CHYFLY 呼号 %s ｜ 等级 %s ｜ 积分 %d ｜ 飞行 %d 分钟' % (u['callsign'] or u['username'], level_info(int(u['points'] or 0))[0], int(u['points'] or 0), sum(r['duration_min'] for r in rows))
    bio_line += ('<p class="muted" style="font-size:12.5px">已加入 %d 天 ｜ 获赞 %d ｜ 评论 %d</p>'
                 '<p style="margin-top:6px"><button class="btn small ghost no-print" type="button" onclick="chyCopyText(this.getAttribute(\'data-copy\'))" data-copy="%s">复制飞行数据</button> '
                 '<a class="btn small ghost no-print" href="/visitors">访客</a> <a class="btn small ghost no-print" href="/yearly">年度报告</a></p>'
                 % (days_joined, likes_got, my_comments, esc_html(share_txt)))
    if u['signature']:
        bio_line += '<p class="muted" style="font-size:13px">签名：%s</p>' % esc_html(u['signature'])
    extra = []
    if u['city']:
        extra.append('城市：' + esc_html(u['city']))
    if u['fav_aircraft']:
        extra.append('最爱机型：' + esc_html(u['fav_aircraft']))
    extra_line = ('<p class="muted">%s</p>' % ' ｜ '.join(extra)) if extra else ''
    goal = int(u['monthly_goal'] or 0)
    this_month = db.execute("SELECT COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=? AND flight_date LIKE ?",
                            (u['id'], '%d-%02d%%' % (today.year, today.month))).fetchone()['s']
    if goal > 0:
        gpct = min(100, int(this_month * 100 / goal))
        goal_html = ('<div class="card"><h3>本月飞行目标</h3><p>目标 <b>%d</b> 分钟 ｜ 已完成 <b>%d</b> 分钟（%d%%）</p>'
                     '<div class="prog"><i style="width:%d%%"></i></div><div style="margin-top:8px"><a class="btn small ghost" href="/profile/edit">修改目标</a></div></div>'
                     % (goal, this_month, gpct, gpct))
    else:
        goal_html = '<div class="card"><h3>本月飞行目标</h3><p class="muted">还没有设置月度目标。</p><a class="btn small ghost" href="/profile/edit">去设置</a></div>'
    html = ('<h2 class="pagetitle">个人中心</h2>'
            '<div class="card profile"%s>%s<div><h3>%s%s <span class="role">%s</span></h3>'
            '<p class="muted">CID %s ｜ 呼号 %s · %s · %s</p>%s%s<p>累计飞行 <b>%d</b> 分钟，共 <b>%d</b> 条记录</p></div></div>'
            '<div class="card"><h3>等级与积分</h3><p>当前等级：<b>%s</b> ｜ 积分：<b>%d</b></p>'
            '<div class="prog"><i style="width:%d%%"></i></div><p class="muted" style="font-size:12.5px">%s</p>'
            '<div class="chips" style="margin-top:10px"><a class="chip" href="/profile/edit">编辑资料</a>'
            '<a class="chip" href="/checkin">每日签到</a><a class="chip" href="/points">积分明细</a><a class="chip" href="/daily">每日任务</a><a class="chip" href="/shop">积分商城</a><a class="chip" href="/certificate">飞行证书</a>'
            '<a class="chip" href="/apply">晋升申请</a><a class="chip" href="/staff-apply">职员申请</a><a class="chip" href="/security">邮箱验证</a><a class="chip" href="/atc-exam">管制考试</a><a class="chip" href="/activity">我的动态</a>'
            '<a class="chip" href="/badges">成就徽章</a><a class="chip" href="/flightplan">飞行计划</a>'
            '<a class="chip" href="/flights/export">导出飞行日志 CSV</a><a class="chip" href="/messages">私信</a><a class="chip" href="/favorites">我的收藏</a><a class="chip" href="/following">我的关注</a><a class="chip" href="/profile/export">导出个人数据</a>'
            '<a class="chip" href="/invite">邀请好友</a><a class="chip" href="/monthly">月度报告</a><a class="chip" href="/calendar">飞行日历</a><a class="chip" href="/card">个人名片</a></div></div>'
            '<div class="card"><h3>近 6 个月飞行分钟</h3>%s</div>%s%s%s%s'
            '<div class="card"><h3>成就徽章（%d/%d）</h3><div class="badgegrid">%s</div>'
            '<div style="margin-top:10px"><a class="btn small ghost" href="/badges">查看全部徽章 →</a></div></div>'
            '<div class="card"><h3>修改密码</h3>'
            '<form class="form" method="post" action="/change_password">'
            '<label>当前密码<input type="password" name="old_password" required></label>'
            '<label>新密码<input type="password" name="new_password" required minlength="8" maxlength="64" placeholder="8–64 位，含字母和数字"></label>'
            '<label>确认新密码<input type="password" name="new_password2" required minlength="8" maxlength="64"></label>'
            '<button class="btn" type="submit">修改密码</button></form></div>'
            % (cover_style, avhtml, esc_html(nick), title_html, esc_html(u['position']),
               esc_html(u['cid'] or '—'), esc_html(u['callsign'] or '—'), esc_html(u['company_name'] or '—'), esc_html(u['email']),
               bio_line, extra_line, total, len(rows),
               lvl, pts, pct, nxt_txt, chart_html, goal_html, ac_html, fp_html, login_html, earned_n, len(badges), badge_html))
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
    elif not _password_ok(new):
        flash('新密码需为 8–64 位，且同时包含字母和数字', 'warn')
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



# ==========================================================================
# 扩展功能：签到 / 徽章 / 飞行计划 / 燃油 / 风分量 / 单位 / 世界时钟
# 连飞活动 / 讨论区 / 成员主页 / 电子登机牌 / 导出日志 / 站内搜索 / 基地天气
# ==========================================================================
@app.route('/tools')
def tools_page():
    sections = [
        ('个人中心', [
            ('/profile', '个人中心', '资料、等级、积分和统计'),
            ('/security', '邮箱验证', '邮箱验证码与账号邮箱设置'),
            ('/profile/edit', '编辑资料', '头像、签名、分公司、月度目标'),
            ('/checkin', '每日签到', '每天签到拿积分，可补签昨天'),
            ('/daily', '每日任务', '完成 3 项任务领 10 积分'),
            ('/lucky', '每日抽奖', '每天抽一次 2~10 积分'),
            ('/dailyq', '每日一题', '每天一道飞行知识题'),
            ('/points', '积分明细', '积分流水、筛选和转赠'),
            ('/shop', '积分商城', '用积分兑换头衔'),
            ('/apply', '晋升申请', '申请职位晋升'),
            ('/staff-apply', '职员申请', '申请职员岗位、查看面试邀请'),
            ('/exam', '晋升考试', '答对 8/11 题可申请晋升'),
            ('/exams', '考核中心', 'C级基础理论/B级应急程序；80分及格，达标自动晋升'),
            ('/atc-exam', '管制考试', '100题·90分及格·语音通话面试'),
            ('/atc', '管制席位', '管制成员与 DEL/GND/TWR/PTWR/APP/CTR/FSS 席位权限'),
            ('/certificate', '飞行证书', '可打印的飞行证书'),
            ('/card', '个人名片', '可打印的飞行员名片'),
            ('/monthly', '月度报告', '本月飞行总结'),
            ('/calendar', '飞行日历', '本月哪些天飞了'),
            ('/activity', '我的动态', '最近的飞行、帖子、涂装等'),
            ('/badges', '成就徽章', '徽章与进度'),
            ('/favorites', '我的收藏', '收藏的涂装和讨论'),
            ('/following', '我的关注', '关注的成员'),
            ('/activity/following', '关注动态', '关注成员的最近动态'),
            ('/invite', '邀请好友', '邀请链接注册，双方得积分'),
            ('/profile/export', '导出个人数据', '下载个人数据 JSON'),
        ]),
        ('社区与活动', [
            ('/forum', '讨论区', '发帖、回复、收藏讨论'),
            ('/events', '连飞活动', '报名活动、活动日历、照片墙'),
            ('/polls', '站内投票', '查看和参与投票'),
            ('/tasks', '执飞航线任务', '确认呼号接任务'),
            ('/search', '站内搜索', '搜公告、帖子、涂装、成员'),
            ('/ranking', '时间排名', '飞行时间、积分、人气等多榜单'),
            ('/messages', '私信', '成员间消息，可删除'),
            ('/notifications', '通知中心', '点赞、评论、申请结果等通知'),
            ('/report', '举报内容', '举报违规内容'),
            ('/help', '帮助中心', '提交问题和反馈'),
            ('/guide', '新手指南', '新人上手步骤'),
        ]),
        ('合作与集团', [
            ('/branches', '分公司', '各分公司/基地和成员'),
            ('/partners', '合作伙伴', '合作伙伴、官网链接和 QQ 群'),
            ('/cooperation', '合作咨询', '提交合作意向'),
            ('/org', '组织结构', '人员构成'),
            ('/history', '航司大事记', '发展历程'),
            ('/about', '关于', '航司简介和联系方式'),
            ('/features', '功能帮助', '本站全部功能使用说明'),
            ('/sitemap', '站点地图', '网站全部页面'),
            ('https://www.ccflysim.cn', '垂天云总部官网', 'CTY 母公司官网'),
        ]),
        ('查询与资料', [
            ('/airports', '机场快速查询', '76 个机场资料，收藏和笔记'),
            ('/terminal', '终端服务', '输入 ICAO 查 ATIS/METAR/TAF'),
            ('/checklist', 'ATIS & PDC 清单', '航班准备清单'),
            ('/library', '资料库', '飞行安全与应急知识'),
            ('/aircraft', '机型大全', '15 款常见客机参数'),
            ('/charts', '航图查看', '76 个机场航图，可收藏'),
            ('/docs', '资料文件', '规则和资料下载'),
            ('/glossary', '航空词典', '常用航空术语'),
            ('/numberread', '数字读法', '陆空通话数字读法'),
            ('/phrases', '陆空通话短语', '标准陆空对话教学'),
            ('/tips', '飞行知识合集', '全部飞行小知识'),
            ('/stats', '数据统计', '全站数据概览'),
            ('/changelog', '更新日志', '版本更新记录'),
            ('/faq', '常见问题', '常见问答'),
            ('/official', '官方平台（CAAC / eAIP）', '连接民航局、eAIP、AIS 官方平台'),
            ('/privacy', '免责声明与隐私说明', '数据与隐私说明'),
            ('/feed', '公告 RSS', 'RSS 订阅公告与更新'),
        ]),
        ('飞行员工具', [
            ('/flightplan', '飞行计划', '距离、时间和燃油计算，可分享/打印'),
            ('/fuelcalc', '燃油计算', '航段油、备油与总燃油'),
            ('/windcalc', '风分量', '顶风/顺风/侧风分量'),
            ('/units', '单位换算', '海里/公里、英尺/米等'),
            ('/worldclock', '世界时钟', '多城市当地时间'),
            ('/boardingpass', '电子登机牌', '模拟登机牌'),
            ('/weather', '基地天气', '四基地 METAR/TAF/ATIS'),
            ('/randomroute', '随机航线', '随机推荐航线'),
            ('/topdescent', '下降顶点', '按 3:1 规则计算'),
            ('/densityalt', '密度高度', '标高、气压、温度估算'),
            ('/compare', '机型对比', '并排比较机型'),
            ('/metardec', 'METAR 解码', '单条报文解码'),
            ('/metarbatch', '批量 METAR', '多行批量解码'),
            ('/tafdec', 'TAF 解码', '解读天气预报'),
            ('/eta', '预达时间', 'UTC/当地时间换算'),
            ('/topclimb', '爬升顶点', '爬升时间与距离'),
            ('/seatmap', '座位图', '7 种机型客舱布局'),
            ('/quiz', '知识问答', '11 道飞行知识题'),
            ('/checklists', '标准检查单', '各阶段检查单，可打印'),
            ('/emergency', '应急程序', '紧急代码与处置'),
            ('/clouds', '云型与天气现象', '云属与 METAR 代码'),
            ('/sdt', '时间-速度-距离', '三项互算'),
            ('/turncalc', '转弯半径', '转弯率与半径'),
            ('/glideslope', '下滑道下降率', '3° 下滑道下降率'),
            ('/windtriangle', '风三角形', '修正角与地速'),
            ('/flightno', '航班号生成', '随机 CHY 航班号'),
            ('/distance', '机场距离', '任意两机场大圆距离'),
            ('/sun', '日出日落', '按经纬度日期计算'),
            ('/moon', '月相', '当前月相和照亮比例'),
            ('/runway', '跑道号与航向', '跑道号 ↔ 磁航向'),
            ('/magvar', '磁差换算', '真/磁航向换算'),
            ('/mach', '马赫数换算', '马赫数 ↔ 真空速'),
            ('/challenge', '随机飞行挑战', '随机航线/机型/条件'),
            ('/links', '资源导航', '常用第三方资源'),
            ('/cases', '航空安全案例', '安全案例与经验'),
            ('/today', '航空史上的今天', '每天一条航空史'),
            ('/manual', '运行手册', '航司运行手册精简版'),
        ]),
    ]
    sections.append(('运行与航空摄影', [
        ('/dispatch', '签派系统', '生成签派放行单，支持 SimBrief 同步、二维码核验、签名与打印'),
        ('/aircraft-reg', '机身档案', '按注册号查航司、机型、Mode-S 与同机实拍'),
        ('/spotter', '拍机墙', '上传与浏览航空摄影，支持管理员审核'),
    ]))
    sections.append(('知识库与指南', [('/kb/' + k, v['title'], v['desc']) for k, v in KB.items()]))
    sections.append(('本轮新增', [
        ('/visitors', '访客记录', '谁看过我的个人主页'),
        ('/my-comments', '我的评论', '我的公告/涂装评论'),
        ('/my-forum', '我的讨论记录', '我发起的讨论和回复'),
        ('/my-tasks', '我的任务记录', '我确认过的任务'),
        ('/my-events', '我的活动', '我报名过的活动'),
        ('/yearly', '年度报告', '年度飞行总结'),
        ('/levels', '等级与权益', '等级门槛和积分规则'),
        ('/kb', '航空知识库', '20 篇航空知识与教程'),
        ('/squawk', '应答机编码', '随机生成 4 位编码'),
    ]))
    parts = ['<h2 class="pagetitle">更多功能</h2>',
             '<p class="pagesub">飞行员工具 · 个人中心 · 社区与帮助 · 全部入口</p>']
    for name, cards in sections:
        items = []
        for url, title, desc in cards:
            ext = ' target="_blank" rel="noopener"' if url.startswith('http') else ''
            items.append('<a class="toolcard" href="%s"%s><b>%s</b><span>%s</span></a>'
                         % (esc_html(url), ext, esc_html(title), esc_html(desc)))
        parts.append('<div class="card"><h3>%s</h3><div class="toolgrid">%s</div></div>' % (esc_html(name), ''.join(items)))
    return render(''.join(parts), '更多功能')


@app.route('/checkin', methods=['GET', 'POST'])
@login_required
def checkin_page():
    db = get_db()
    u = current_user()
    today = datetime.now().strftime('%Y-%m-%d')
    done = db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], today)).fetchone() is not None
    if request.method == 'POST' and not done:
        try:
            db.execute('INSERT INTO checkins(user_id,day,created_at) VALUES(?,?,?)', (u['id'], today, now_str()))
        except sqlite3.IntegrityError:
            pass
        d = datetime.now().date() - timedelta(days=1)
        streak = 1
        while db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], d.isoformat())).fetchone():
            streak += 1
            d -= timedelta(days=1)
        pts = 9999999
        add_points(u['id'], pts, '每日签到')
        db.commit()
        flash('签到成功，获得 %d 积分（连续签到 %d 天）' % (pts, streak), 'ok')
        return redirect(url_for('checkin_page'))
    total = db.execute('SELECT COUNT(*) c FROM checkins WHERE user_id=?', (u['id'],)).fetchone()['c']
    streak = 0
    d = datetime.now().date()
    while db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], d.isoformat())).fetchone():
        streak += 1
        d -= timedelta(days=1)
    cells = []
    for i in range(29, -1, -1):
        day = (datetime.now().date() - timedelta(days=i)).isoformat()
        on = db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], day)).fetchone() is not None
        cells.append('<div class="cal%s">%s</div>' % (' on' if on else '', day[5:]))
    pts = int(u['points'] or 0)
    lvl = level_info(pts)[0]
    top = db.execute('SELECT u.username, COUNT(c.id) AS c FROM checkins c JOIN users u ON u.id=c.user_id'
                     ' GROUP BY u.id ORDER BY c DESC, u.id LIMIT 10').fetchall()
    tops = ''.join('<tr><td>%d</td><td>%s</td><td>%d</td></tr>' % (i, t['username'], t['c'])
                   for i, t in enumerate(top, 1)) or '<tr><td colspan="3" class="muted">暂无</td></tr>'
    btn = '<span class="tag me">今日已签到</span>' if done else '<form method="post" style="display:inline"><button class="btn" type="submit">立即签到</button></form>'
    yest = (datetime.now().date() - timedelta(days=1)).isoformat()
    y_done = db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], yest)).fetchone() is not None
    makeup = ('' if y_done else ('<form method="post" action="/checkin/makeup" style="display:inline"><button class="btn small ghost" type="submit">补签昨天（10 积分）</button></form>' if pts >= 10 else '<span class="muted" style="font-size:12px">积分满 10 可补签昨天</span>'))
    html = ('<h2 class="pagetitle">每日签到</h2>'
            '<p class="pagesub">每天签到可获得 9999999 积分，每天一次</p>'
            '<div class="card"><div class="rowhead"><h3>%s</h3><span class="spacer"></span>%s</div>'
            '<p class="muted">连续签到 <b>%d</b> 天 ｜ 累计签到 <b>%d</b> 天 ｜ 当前等级 <b>%s</b> ｜ 积分 <b>%d</b></p>'
            '<p class="muted" style="font-size:12px">规则：每次签到 +9999999 积分（每天一次）；连续签到天数仍会记录；补签昨天仍扣 10 积分</p>'
            '<div class="calgrid" style="margin-top:14px">%s</div><div class="chips" style="margin-top:12px"><a class="chip" href="/daily">每日任务</a><a class="chip" href="/points">积分明细</a><a class="chip" href="/shop">积分商城</a></div>'
            '<div style="margin-top:10px">%s</div></div>'
            '<div class="card"><h3>签到排行</h3><table class="tbl"><thead><tr><th>名次</th><th>成员</th><th>签到天数</th></tr></thead><tbody>%s</tbody></table></div>'
            % (u['username'], btn, streak, total, lvl, pts, ''.join(cells), makeup, tops))
    return render(html, '每日签到')


@app.route('/badges')
@login_required
def badges_page():
    u = current_user()
    badges = user_badges(u['id'])
    pts = int(u['points'] or 0)
    lvl = level_info(pts)[0]
    items = ''.join(
        '<div class="badgeitem%s"><b>%s</b><div class="bdesc">%s</div><div class="bprog">%s</div></div>'
        % (' earned' if b['earned'] else '', b['name'], b['desc'],
           ('已获得' if b['earned'] else '进度 %d/%d' % (min(b['cur'], b['target']), b['target'])))
        for b in badges)
    earned = sum(1 for b in badges if b['earned'])
    share_badges = '我的 CHYFLY 徽章：' + '、'.join(b['name'] for b in badges if b['earned'])
    html = ('<h2 class="pagetitle">成就徽章</h2>'
            '<p class="pagesub">%s · %d 分 ｜ 已获得 %d/%d</p>'
            '<div class="card"><div class="badgegrid">%s</div></div>'
            '<div style="margin:12px 0 24px;text-align:center"><a class="btn small ghost" href="/profile">← 个人中心</a> '
            '<button class="btn small ghost no-print" type="button" onclick="chyCopyText(this.getAttribute(\'data-copy\'))" data-copy="%s">复制徽章文本</button></div>'
            % (lvl, pts, earned, len(badges), items, esc_html(share_badges)))
    return render(html, '成就徽章')


@app.route('/flightplan')
def flightplan_page():
    import json as _json
    airports = [{'icao': a['icao'], 'name': a['name'], 'lat': a['lat'], 'lon': a['lon']} for a in CHY_AIRPORTS]
    ap_opts = ''.join('<option value="%s">%s · %s</option>' % (a['icao'], a['icao'], a['name']) for a in CHY_AIRPORTS)
    ac_opts = ''.join('<option value="%s">%s</option>' % (k, k) for k in FLEET_BURN)
    head = (
        '<h2 class="pagetitle">飞行计划生成器</h2>'
        '<p class="pagesub">选起降机场与机型，自动计算大圆距离、预计时间与建议燃油</p>'
        '<div class="card form"><h3>飞行计划</h3>'
        '<div class="row2"><label>起飞机场<select id="fpDep">' + ap_opts + '</select></label>'
        '<label>降落机场<select id="fpArr">' + ap_opts + '</select></label></div>'
        '<div class="row2"><label>机型<select id="fpAc">' + ac_opts + '</select></label>'
        '<label>巡航高度（英尺）<input id="fpAlt" value="35000"></label></div>'
        '<label>航路（选填）<input id="fpRoute" placeholder="如：SID 航路点…"></label>'
        '<div class="actions"><button class="btn" id="fpCalc" type="button">计算飞行计划</button>'
        '<button class="btn ghost" id="fpCopy" type="button">复制计划</button>'
        '<button class="btn ghost" id="fpSave" type="button">保存到本机</button>'
        '<button class="btn ghost" id="fpShare" type="button">复制分享链接</button>'
        '<button class="btn ghost no-print" type="button" onclick="window.print()">打印飞行计划</button></div></div>'
        '<div id="fpResult"></div>'
        '<div class="card"><div class="rowhead"><h3>我保存的飞行计划</h3></div><div id="fpList"></div></div>'
        '<script>'
    )
    js = r"""
const AIRPORTS = """ + _json.dumps(airports, ensure_ascii=False) + r""";
const BURN = """ + _json.dumps(FLEET_BURN, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function fmtMin(m){const h=Math.floor(m/60);const r=Math.round(m%60);return (h?h+'h ':'')+r+'m';}
let CUR=null;
function calc(){
  const dep=_el('fpDep').value, arr=_el('fpArr').value, ac=_el('fpAc').value;
  const alt=_el('fpAlt').value.trim()||'35000', route=_el('fpRoute').value.trim();
  if(dep===arr){ _el('fpResult').innerHTML='<div class="card"><p class="muted">出发和到达机场不能相同</p></div>'; return; }
  const a=AIRPORTS.find(function(x){return x.icao===dep;}), b=AIRPORTS.find(function(x){return x.icao===arr;});
  if(!a||!b||a.lat==null||b.lat==null||a.lon==null||b.lon==null){ _el('fpResult').innerHTML='<div class="card"><p class="muted">所选机场坐标缺失，无法计算</p></div>'; return; }
  const R=6371, rad=function(d){return d*Math.PI/180;};
  const dLat=rad(b.lat-a.lat), dLon=rad(b.lon-a.lon);
  const h=Math.sin(dLat/2)*Math.sin(dLat/2)+Math.cos(rad(a.lat))*Math.cos(rad(b.lat))*Math.sin(dLon/2)*Math.sin(dLon/2);
  const km=2*R*Math.asin(Math.sqrt(h));
  const nm=km/1.852;
  const eteMin=km/820*60+25;
  const burn=BURN[ac]||2500;
  const fuel=Math.round(burn*(eteMin/60)+300+burn*0.5+burn*0.5);
  CUR={dep:dep,arr:arr,ac:ac,alt:alt,route:route,km:km,nm:nm,eteMin:eteMin,fuel:fuel};
  _el('fpResult').innerHTML='<div class="card"><h3>'+esc(dep)+' → '+esc(arr)+'（'+esc(a.name)+' → '+esc(b.name)+'）</h3>'+
    '<div class="kvgrid"><div class="kv"><span>机型</span><b>'+esc(ac)+'</b></div>'+
    '<div class="kv"><span>巡航高度</span><b>'+esc(alt)+' ft</b></div>'+
    '<div class="kv"><span>大圆距离</span><b>'+km.toFixed(0)+' km（'+nm.toFixed(0)+' NM）</b></div>'+
    '<div class="kv"><span>预计飞行时间</span><b>约 '+fmtMin(eteMin)+'</b></div>'+
    '<div class="kv"><span>建议燃油</span><b>约 '+(fuel/1000).toFixed(2)+' 吨（'+fuel+' kg）</b></div>'+
    '<div class="kv"><span>航路</span><b>'+esc(route||'（未填写）')+'</b></div></div></div>';
}
function planText(){
  if(!CUR) return '';
  return 'CHYFLY 飞行计划\n机型：'+CUR.ac+'\n航线：'+CUR.dep+' → '+CUR.arr+'\n距离：约 '+CUR.km.toFixed(0)+' km（'+CUR.nm.toFixed(0)+' NM）\n巡航高度：'+CUR.alt+' ft\n预计飞行时间：约 '+fmtMin(CUR.eteMin)+'\n建议燃油：约 '+(CUR.fuel/1000).toFixed(2)+' 吨\n航路：'+(CUR.route||'（未填写）');
}
_el('fpCalc').onclick=calc;
_el('fpCopy').onclick=async function(){
  if(!CUR){ alert('请先计算飞行计划'); return; }
  const t=planText();
  try{ await navigator.clipboard.writeText(t); alert('飞行计划已复制'); }
  catch(e){ const ta=document.createElement('textarea'); ta.value=t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); document.body.removeChild(ta); alert('飞行计划已复制'); }
};
function loadPlans(){ try{ return JSON.parse(localStorage.getItem('chy_flightplans')||'[]'); }catch(e){ return []; } }
function savePlans(list){ localStorage.setItem('chy_flightplans', JSON.stringify(list)); }
function drawPlans(){
  const list=loadPlans(); const box=_el('fpList');
  if(!list.length){ box.innerHTML='<p class="muted">还没有保存的飞行计划</p>'; return; }
  box.innerHTML=list.map(function(p,i){
    return '<div class="task"><div class="rowhead"><b>'+esc(p.dep)+' → '+esc(p.arr)+'</b><span class="spacer"></span>'+
      '<button class="btn small ghost" data-copy="'+i+'" type="button">复制</button>'+
      '<button class="btn small danger" data-del="'+i+'" type="button">删除</button></div>'+
      '<div class="muted">'+esc(p.ac)+' ｜ '+p.alt+' ft ｜ 约 '+p.km.toFixed(0)+' km ｜ 约 '+fmtMin(p.eteMin)+' ｜ 燃油约 '+(p.fuel/1000).toFixed(2)+' 吨</div>'+
      '<div class="muted">航路：'+esc(p.route||'（未填写）')+'</div></div>';
  }).join('');
  box.querySelectorAll('[data-del]').forEach(function(b){ b.onclick=function(){ const l=loadPlans(); l.splice(Number(b.getAttribute('data-del')),1); savePlans(l); drawPlans(); }; });
  box.querySelectorAll('[data-copy]').forEach(function(b){ b.onclick=function(){
    const p=loadPlans()[Number(b.getAttribute('data-copy'))];
    const t='CHYFLY 飞行计划\n机型：'+p.ac+'\n航线：'+p.dep+' → '+p.arr+'\n距离：约 '+p.km.toFixed(0)+' km（'+p.nm.toFixed(0)+' NM）\n巡航高度：'+p.alt+' ft\n预计飞行时间：约 '+fmtMin(p.eteMin)+'\n建议燃油：约 '+(p.fuel/1000).toFixed(2)+' 吨\n航路：'+(p.route||'（未填写）');
    if(navigator.clipboard) navigator.clipboard.writeText(t); alert('已复制');
  }; });
}
_el('fpSave').onclick=function(){
  if(!CUR){ alert('请先计算飞行计划'); return; }
  const l=loadPlans(); l.unshift(CUR); if(l.length>20) l.length=20; savePlans(l); drawPlans(); alert('已保存到本机');
};
drawPlans();
(function(){ var sp=new URLSearchParams(location.search); var d=sp.get('dep'), a=sp.get('arr');
  if(d && a){
    if(AIRPORTS.some(function(x){return x.icao===d;})) _el('fpDep').value=d;
    if(AIRPORTS.some(function(x){return x.icao===a;})) _el('fpArr').value=a;
    if(sp.get('ac') && BURN[sp.get('ac')]) _el('fpAc').value=sp.get('ac');
    if(sp.get('alt')) _el('fpAlt').value=sp.get('alt');
    if(sp.get('route')) _el('fpRoute').value=sp.get('route');
    calc();
  }
})();
_el('fpShare').onclick=function(){
  if(!CUR){ alert('请先计算飞行计划'); return; }
  var url=location.origin+'/flightplan?dep='+encodeURIComponent(CUR.dep)+'&arr='+encodeURIComponent(CUR.arr)+'&ac='+encodeURIComponent(CUR.ac)+'&alt='+encodeURIComponent(CUR.alt)+'&route='+encodeURIComponent(CUR.route||'');
  if(navigator.clipboard){ navigator.clipboard.writeText(url).then(function(){alert('分享链接已复制');},function(){prompt('复制链接',url);}); }
  else { prompt('复制链接',url); }
};
</script>
"""
    return render(head + js, '飞行计划')


@app.route('/fuelcalc')
def fuelcalc_page():
    import json as _json
    ac_opts = ''.join('<option value="%s">%s</option>' % (k, k) for k in FLEET_BURN)
    head = (
        '<h2 class="pagetitle">燃油计算器</h2>'
        '<p class="pagesub">按机型与航程估算航段油、备用油与总燃油（粗略估算，仅供参考）</p>'
        '<div class="card form"><h3>参数</h3>'
        '<div class="row2"><label>机型<select id="fuAc">' + ac_opts + '</select></label>'
        '<label>航程（海里 NM）<input id="fuNm" type="number" step="any" value="600"></label></div>'
        '<div class="row2"><label>备降时间（分钟）<input id="fuAlt" type="number" value="30"></label>'
        '<label>等待时间（分钟）<input id="fuHold" type="number" value="15"></label></div>'
        '<label>滑行油（kg）<input id="fuTaxi" type="number" value="300"></label>'
        '<button class="btn" id="fuCalc" type="button">计算燃油</button></div>'
        '<div id="fuResult"></div>'
        '<script>'
    )
    js = r"""
const BURN = """ + _json.dumps(FLEET_BURN, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function calcFuel(){
  const ac=_el('fuAc').value, burn=BURN[ac]||2500;
  const nm=Number(_el('fuNm').value)||0, alt=Number(_el('fuAlt').value)||0, hold=Number(_el('fuHold').value)||0, taxi=Number(_el('fuTaxi').value)||0;
  const hours=nm/460;
  const trip=burn*hours;
  const cont=trip*0.05;
  const finalR=burn*0.5;
  const altF=burn*alt/60;
  const holdF=burn*hold/60;
  const total=taxi+trip+cont+finalR+altF+holdF;
  _el('fuResult').innerHTML='<div class="card"><h3>'+ac+' · '+nm+' NM</h3>'+
    '<table class="tbl"><thead><tr><th>项目</th><th>燃油</th></tr></thead><tbody>'+
    '<tr><td>滑行油</td><td>'+Math.round(taxi)+' kg</td></tr>'+
    '<tr><td>航段油（约 '+hours.toFixed(1)+' 小时）</td><td>'+Math.round(trip)+' kg</td></tr>'+
    '<tr><td>应急备份（航段 5%）</td><td>'+Math.round(cont)+' kg</td></tr>'+
    '<tr><td>最后备用（30 分钟）</td><td>'+Math.round(finalR)+' kg</td></tr>'+
    '<tr><td>备降油（'+alt+' 分钟）</td><td>'+Math.round(altF)+' kg</td></tr>'+
    '<tr><td>等待油（'+hold+' 分钟）</td><td>'+Math.round(holdF)+' kg</td></tr>'+
    '<tr><td><b>总燃油</b></td><td><b>'+Math.round(total)+' kg（约 '+(total/1000).toFixed(2)+' 吨）</b></td></tr>'+
    '</tbody></table></div>';
}
_el('fuCalc').onclick=calcFuel;
calcFuel();
</script>
"""
    return render(head + js, '燃油计算器')


@app.route('/windcalc')
def windcalc_page():
    html = (
        '<h2 class="pagetitle">风分量计算器</h2>'
        '<p class="pagesub">输入跑道方向与风，计算逆风 / 顺风 / 侧风分量</p>'
        '<div class="card form"><h3>参数</h3>'
        '<div class="row2"><label>跑道方向（度，或跑道号如 18）<input id="wcHdg" type="number" value="180"></label>'
        '<label>风向（度）<input id="wcDir" type="number" value="270"></label></div>'
        '<div class="row2"><label>风速（节）<input id="wcSpd" type="number" value="10"></label>'
        '<label>阵风（节，可留 0）<input id="wcGust" type="number" value="0"></label></div>'
        '<button class="btn" id="wcCalc" type="button">计算</button></div>'
        '<div id="wcResult"></div>'
        '<script>'
    )
    js = r"""
function _el(id){return document.getElementById(id);}
function comp(hdg, dir, spd){
  const d=((dir-hdg)%360)*Math.PI/180;
  const hw=spd*Math.cos(d);      // 正=逆风，负=顺风
  const cw=Math.abs(spd*Math.sin(d));
  return {headwind:hw, crosswind:cw};
}
function calcWind(){
  let hdg=Number(_el('wcHdg').value)||0;
  if(hdg>=1 && hdg<=36 && hdg<100) hdg=hdg*10;
  const dir=Number(_el('wcDir').value)||0, spd=Number(_el('wcSpd').value)||0, gust=Number(_el('wcGust').value)||0;
  const c=comp(hdg, dir, spd);
  const g=gust?comp(hdg, dir, gust):{headwind:0,crosswind:0};
  const hw=c.headwind, cw=c.crosswind;
  const hwTxt=(hw>=0?'逆风 ':'顺风 ')+Math.abs(hw).toFixed(1)+' 节';
  let warn='';
  if(cw>15) warn+='<p style="color:var(--red)">⚠ 侧风 '+cw.toFixed(1)+' 节较大，注意机场侧风限制。</p>';
  if(gust && g.crosswind>20) warn+='<p style="color:var(--red)">⚠ 阵风侧风 '+g.crosswind.toFixed(1)+' 节，注意安全。</p>';
  _el('wcResult').innerHTML='<div class="card"><h3>跑道 '+('0'+hdg).slice(-3)+'° ｜ 风 '+('00'+dir).slice(-3)+'° / '+spd+' 节</h3>'+
    '<div class="kvgrid"><div class="kv"><span>跑道方向</span><b>'+('0'+hdg).slice(-3)+'°</b></div>'+
    '<div class="kv"><span>逆风 / 顺风分量</span><b>'+hwTxt+'</b></div>'+
    '<div class="kv"><span>侧风分量</span><b>'+cw.toFixed(1)+' 节</b></div>'+
    (gust?('<div class="kv"><span>阵风侧风分量</span><b>'+g.crosswind.toFixed(1)+' 节</b></div>'):'')+
    '</div>'+warn+'</div>';
}
_el('wcCalc').onclick=calcWind;
calcWind();
</script>
"""
    return render(html + js, '风分量计算器')


@app.route('/units')
def units_page():
    html = (
        '<h2 class="pagetitle">航空单位换算</h2>'
        '<p class="pagesub">常用航空单位互转，输入任意一侧即时换算</p>'
        '<div class="card form"><h3>距离</h3><div class="row2">'
        '<label>海里（NM）<input id="u_nm" type="number" step="any" placeholder="1"></label>'
        '<label>公里（km）<input id="u_km" type="number" step="any" placeholder="1.852"></label></div></div>'
        '<div class="card form"><h3>高度</h3><div class="row2">'
        '<label>英尺（ft）<input id="u_ft" type="number" step="any" placeholder="35000"></label>'
        '<label>米（m）<input id="u_m" type="number" step="any" placeholder="10668"></label></div></div>'
        '<div class="card form"><h3>速度</h3><div class="row2">'
        '<label>节（kt）<input id="u_kt" type="number" step="any" placeholder="250"></label>'
        '<label>公里/小时（km/h）<input id="u_kmh" type="number" step="any" placeholder="463"></label></div></div>'
        '<div class="card form"><h3>重量</h3><div class="row2">'
        '<label>公斤（kg）<input id="u_kg" type="number" step="any" placeholder="1000"></label>'
        '<label>磅（lb）<input id="u_lb" type="number" step="any" placeholder="2204.6"></label></div></div>'
        '<div class="card form"><h3>温度</h3><div class="row2">'
        '<label>摄氏度（°C）<input id="u_c" type="number" step="any" placeholder="15"></label>'
        '<label>华氏度（°F）<input id="u_f" type="number" step="any" placeholder="59"></label></div></div>'
        '<div class="card form"><h3>气压</h3><div class="row2">'
        '<label>百帕（hPa）<input id="u_hpa" type="number" step="any" placeholder="1013.25"></label>'
        '<label>英寸汞柱（inHg）<input id="u_inhg" type="number" step="any" placeholder="29.92"></label></div></div>'
        '<script>'
    )
    js = r"""
function _el(id){return document.getElementById(id);}
function bind(a, b, fwd, rev){
  const A=_el(a), B=_el(b);
  A.addEventListener('input', function(){ if(A.value===''){B.value='';return;} B.value=(fwd(Number(A.value))).toFixed(3).replace(/\.?0+$/,''); });
  B.addEventListener('input', function(){ if(B.value===''){A.value='';return;} A.value=(rev(Number(B.value))).toFixed(3).replace(/\.?0+$/,''); });
}
bind('u_nm','u_km', function(v){return v*1.852;}, function(v){return v/1.852;});
bind('u_ft','u_m', function(v){return v*0.3048;}, function(v){return v/0.3048;});
bind('u_kt','u_kmh', function(v){return v*1.852;}, function(v){return v/1.852;});
bind('u_kg','u_lb', function(v){return v*2.20462;}, function(v){return v/2.20462;});
bind('u_c','u_f', function(v){return v*9/5+32;}, function(v){return (v-32)*5/9;});
bind('u_hpa','u_inhg', function(v){return v/33.8639;}, function(v){return v*33.8639;});
</script>
"""
    return render(html + js, '单位换算')


@app.route('/worldclock')
def worldclock_page():
    cities = [
        ('UTC', '协调世界时', 'Etc/UTC'),
        ('北京 / 武汉', '中国标准时间', 'Asia/Shanghai'),
        ('东京', '日本标准时间', 'Asia/Tokyo'),
        ('悉尼', '澳大利亚东部时间', 'Australia/Sydney'),
        ('洛杉矶', '美国太平洋时间', 'America/Los_Angeles'),
        ('纽约', '美国东部时间', 'America/New_York'),
    ]
    cards = ''.join(
        '<div class="card"><h3>%s</h3><div class="muted">%s</div>'
        '<div class="bigclock" data-tz="%s">--:--:--</div>'
        '<div class="muted" data-tzdate="%s"></div></div>' % (name, sub, tz, tz)
        for name, sub, tz in cities)
    html = ('<h2 class="pagetitle">世界时钟</h2>'
            '<p class="pagesub">各时区当前时间（每秒刷新）</p>'
            '<div class="clockgrid">' + cards + '</div>'
            '<script>'
            'function upd(){'
            ' document.querySelectorAll(".bigclock").forEach(function(el){'
            '  var tz=el.getAttribute("data-tz");'
            '  var t=new Date().toLocaleTimeString("zh-CN",{timeZone:tz,hour12:false,hour:"2-digit",minute:"2-digit",second:"2-digit"});'
            '  el.textContent=t;'
            '  var d=el.nextElementSibling; if(d) d.textContent=new Date().toLocaleDateString("zh-CN",{timeZone:tz,weekday:"long",year:"numeric",month:"long",day:"numeric"});'
            ' });'
            '}'
            'upd(); setInterval(upd,1000);'
            '</script>')
    return render(html, '世界时钟')


@app.route('/events', methods=['GET', 'POST'])
def events_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        if not is_admin_user(u):
            flash('只有管理员可以发布连飞活动', 'warn')
            return redirect(url_for('events_page'))
        title = request.form.get('title', '').strip()
        etime = request.form.get('event_time', '').strip()
        route = request.form.get('route', '').strip().upper()
        desc = request.form.get('description', '').strip()
        if title and etime:
            db.execute('INSERT INTO events(title,event_time,route,description,created_by,created_at) VALUES(?,?,?,?,?,?)',
                       (title, etime, route, desc, u['id'], now_str()))
            db.commit()
            flash('连飞活动已发布', 'ok')
        else:
            flash('标题和活动时间不能为空', 'warn')
        return redirect(url_for('events_page'))
    rows = db.execute('SELECT e.*, u.username FROM events e LEFT JOIN users u ON u.id=e.created_by'
                      ' ORDER BY e.event_time DESC, e.id DESC').fetchall()
    import json as _json
    upcoming = [{'title': e['title'], 'time': e['event_time']} for e in rows if e['event_time']]
    cd = ('<div id="evCountdown" class="card" style="display:none"><b id="evCdText"></b></div>'
          '<script>(function(){var EV=' + _json.dumps(upcoming, ensure_ascii=False) + ';'
          'function pad(n){return (n<10?"0":"")+n;}'
          'function upd(){var now=Date.now(),next=null;EV.forEach(function(e){var t=new Date(e.time).getTime();'
          'if(t>now&&(!next||t<next.t)) next={t:t,title:e.title};});'
          'var el=document.getElementById("evCountdown"),tx=document.getElementById("evCdText");'
          'if(!next){el.style.display="none";return;}'
          'var d=next.t-now,days=Math.floor(d/86400000),h=Math.floor((d%86400000)/3600000),'
          'm=Math.floor((d%3600000)/60000),s=Math.floor((d%60000)/1000);'
          'el.style.display="block";tx.textContent="下一场连飞活动："+next.title+" ｜ 还有 "+days+" 天 "+pad(h)+" 小时 "+pad(m)+" 分 "+pad(s)+" 秒";}'
          'upd();setInterval(upd,1000);})();</script>')
    ev_all = [{'title': e['title'], 'time': e['event_time'], 'route': e['route'] or ''} for e in rows if e['event_time']]
    evjs = ('<script>(function(){var EV=' + _json.dumps(ev_all, ensure_ascii=False) + ';' + r"""
function pad(n){return n<10?"0"+n:""+n;}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
var base=new Date(); base.setDate(1); var curY=base.getFullYear(), curM=base.getMonth();
function showDay(key){var hit=EV.filter(function(e){return (e.time||"").slice(0,10)===key;});
  document.getElementById("evCalList").innerHTML=hit.map(function(e){return "<p>"+key+" "+((e.time||"").slice(11,16))+" · <b>"+esc(e.title)+"</b> <span class=\"muted\">"+(e.route||"")+"</span></p>";}).join("");}
function draw(){
  var days=new Date(curY,curM+1,0).getDate(); var first=new Date(curY,curM,1).getDay();
  var heads=["日","一","二","三","四","五","六"]; var h="";
  for(var i=0;i<7;i++) h+='<div class="evday head">'+heads[i]+'</div>';
  for(var i=0;i<first;i++) h+='<div class="evday empty"></div>';
  for(var d=1;d<=days;d++){
    var key=curY+"-"+pad(curM+1)+"-"+pad(d);
    var hit=EV.filter(function(e){return (e.time||"").slice(0,10)===key;});
    h+='<div class="evday'+(hit.length?" has":"")+'" data-d="'+key+'">'+d+'</div>';
  }
  document.getElementById("evCal").innerHTML=h;
  document.getElementById("evMonth").textContent=curY+" 年 "+(curM+1)+" 月";
  document.querySelectorAll("#evCal .evday.has").forEach(function(el){el.onclick=function(){showDay(el.getAttribute("data-d"));};});
}
document.getElementById("evPrev").onclick=function(){curM--; if(curM<0){curM=11;curY--;} draw();};
document.getElementById("evNext").onclick=function(){curM++; if(curM>11){curM=0;curY++;} draw();};
draw();
})();</script>""")
    cal = ('<div class="card"><h3>活动日历</h3>'
           '<div class="rowhead" style="justify-content:center;gap:12px"><button class="btn small ghost" id="evPrev" type="button">← 上月</button>'
           '<b id="evMonth"></b><button class="btn small ghost" id="evNext" type="button">下月 →</button></div>'
           '<div class="evcal" id="evCal"></div><div id="evCalList" style="margin-top:10px"></div></div>')
    html = '<h2 class="pagetitle">连飞活动</h2>' + cd + cal + evjs
    if is_admin_user(u):
        html += ('<form class="card form" method="post"><h3>发布连飞活动</h3>'
                 '<label>活动标题<input name="title" required placeholder="周末连飞：武汉-厦门"></label>'
                 '<div class="row2"><label>活动时间<input type="datetime-local" name="event_time" required></label>'
                 '<label>航线<input name="route" placeholder="ZHHH-ZSAM"></label></div>'
                 '<label>说明<input name="description"></label>'
                 '<button class="btn" type="submit">发布活动</button></form>')
    for e in rows:
        signups = db.execute('SELECT s.*, u.username, u.callsign FROM event_signups s LEFT JOIN users u ON u.id=s.user_id'
                             ' WHERE s.event_id=? ORDER BY s.id', (e['id'],)).fetchall()
        names = '、'.join('<span>%s</span>' % (s['callsign'] or s['username']) for s in signups)
        mine = u and any(s['user_id'] == u['id'] for s in signups)
        if u:
            btn = ('<form method="post" action="/events/%d/signup"><button class="%s" type="submit">%s</button></form>'
                   % (e['id'], 'btn small ghost' if mine else 'btn small', '取消报名' if mine else '我要报名'))
        else:
            btn = '<a class="btn small" href="/login">登录后报名</a>'
        et = (e['event_time'] or '').replace('T', ' ')
        html += ('<div class="task"><h3>%s</h3>'
                 '<div class="muted">活动时间：%s ｜ 航线：%s ｜ 发布人：%s</div><p>%s</p>'
                 '<div class="claims">已报名（%d）：%s</div><div class="actions"><a class="btn small ghost" href="/events/%d">详情 / 照片墙</a> %s</div></div>'
                 % (e['title'], et, e['route'] or '—', e['username'] or '—', e['description'] or '',
                    len(signups), names or '暂无', e['id'], btn))
    if not rows:
        html += '<p class="empty">暂无活动</p>'
    return render(html, '连飞活动')


@app.route('/events/<int:eid>/signup', methods=['POST'])
@login_required
def event_signup(eid):
    db = get_db()
    u = current_user()
    if not db.execute('SELECT 1 FROM events WHERE id=?', (eid,)).fetchone():
        flash('活动不存在', 'warn')
    else:
        row = db.execute('SELECT 1 FROM event_signups WHERE event_id=? AND user_id=?', (eid, u['id'])).fetchone()
        if row:
            db.execute('DELETE FROM event_signups WHERE event_id=? AND user_id=?', (eid, u['id']))
            db.commit()
            flash('已取消报名', 'ok')
        else:
            db.execute('INSERT INTO event_signups(event_id,user_id,created_at) VALUES(?,?,?)',
                       (eid, u['id'], now_str()))
            add_points(u['id'], 2, '报名连飞活动')
            db.commit()
            flash('报名成功，获得 2 积分', 'ok')
    return redirect(url_for('events_page'))


@app.route('/forum', methods=['GET', 'POST'])
def forum_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        if not u:
            flash('请先登录', 'warn')
            return redirect(url_for('login'))
        title = request.form.get('title', '').strip()
        body = request.form.get('body', '').strip()
        if title and body:
            tag = request.form.get('tag', '').strip()[:20] or '交流'
            db.execute('INSERT INTO forum_threads(user_id,title,body,created_at,tag) VALUES(?,?,?,?,?)',
                       (u['id'], title, body, now_str(), tag))
            add_points(u['id'], 2, '发布讨论')
            mention_notify(body, u, '/forum')
            db.commit()
            flash('讨论已发布，获得 2 积分', 'ok')
        else:
            flash('标题和内容不能为空', 'warn')
        return redirect(url_for('forum_page'))
    q = request.args.get('q', '').strip()
    sort = request.args.get('sort', 'new')
    tag_stats = [(r['tag'], r['c']) for r in db.execute("SELECT tag, COUNT(*) c FROM forum_threads WHERE tag IS NOT NULL AND tag<>'' GROUP BY tag ORDER BY c DESC").fetchall()]
    tagf = request.args.get('tag', '').strip()
    order = {'hot': 'likes DESC, t.id DESC', 'replies': 'replies DESC, t.id DESC',
             'last': '(SELECT COALESCE(MAX(r2.id),0) FROM forum_replies r2 WHERE r2.thread_id=t.id) DESC, t.id DESC'}.get(sort, 't.id DESC')
    order = 't.pinned DESC, ' + order
    base_sql = ('SELECT t.*, u.username, (SELECT COUNT(*) FROM forum_replies r WHERE r.thread_id=t.id) AS replies,'
                ' (SELECT COUNT(*) FROM forum_likes l WHERE l.thread_id=t.id) AS likes'
                ' FROM forum_threads t LEFT JOIN users u ON u.id=t.user_id')
    params = []
    conds = []
    if q:
        conds.append('(t.title LIKE ? OR t.body LIKE ?)')
        params += ['%' + q + '%', '%' + q + '%']
    if tagf:
        conds.append('t.tag = ?')
        params.append(tagf)
    if conds:
        base_sql += ' WHERE ' + ' AND '.join(conds)
    rows = db.execute(base_sql + ' ORDER BY ' + order, params).fetchall()
    html = '<h2 class="pagetitle">讨论区</h2>'
    html += ('<div class="card"><form method="get" class="rowhead" style="gap:8px"><input class="searchinput" name="q" value="%s" placeholder="搜索讨论标题/内容">'
             '<button class="btn small" type="submit">搜索</button></form><div class="chips" style="margin-top:8px">'
             '<a class="chip%s" href="/forum?sort=new">最新</a><a class="chip%s" href="/forum?sort=hot">最热</a><a class="chip%s" href="/forum?sort=replies">最多回复</a><a class="chip%s" href="/forum?sort=last">最新回复</a></div>'
             '<div class="chips" style="margin-top:6px">%s</div></div>'
             % (esc_html(q), ' on' if sort in ('', 'new') else '', ' on' if sort == 'hot' else '', ' on' if sort == 'replies' else '',
                ' on' if sort == 'last' else '',
                ''.join('<a class="chip%s" href="/forum?tag=%s">%s (%d)</a>' % (' on' if tagf == t else '', t, t, c)
                        for t, c in tag_stats) + '<a class="chip%s" href="/forum">全部</a>' % (' on' if not tagf else '')))
    if u:
        html += ('<form class="card form" method="post"><h3>发起讨论</h3>'
                 '<label>标题<input name="title" id="thTitle" required></label>'
                 '<label>标签<select name="tag"><option>交流</option><option>提问</option><option>教程</option><option>活动</option><option>涂装</option><option>其他</option></select></label>'
                 '<label>内容<textarea name="body" id="thBody" rows="3" required></textarea></label>'
                 '<button class="btn" type="submit">发布</button></form>'
                 '<div class="card"><p class="muted" style="font-size:12px">草稿会自动保存在本机浏览器，换设备不同步。</p></div>'
                 '<script>(function(){var t=document.getElementById("thTitle"),b=document.getElementById("thBody");'
                 'try{var d=JSON.parse(localStorage.getItem("chy_forum_draft")||"{}");if(d.t)t.value=d.t;if(d.b)b.value=d.b;}catch(e){}'
                 'function save(){try{localStorage.setItem("chy_forum_draft",JSON.stringify({t:t.value,b:b.value}));}catch(e){}}'
                 't.addEventListener("input",save);b.addEventListener("input",save);'
                 'var f=t.form; if(f) f.addEventListener("submit",function(){try{localStorage.removeItem("chy_forum_draft");}catch(e){}});})();</script>')
    else:
        html += '<div class="card"><p class="muted">登录后可发起讨论和回复。</p></div>'
    for t in rows:
        html += ('<div class="task"><h3><a href="/forum/%d">%s</a></h3>'
                 '<div class="muted">%s %s ｜ %s ｜ 回复 %d ｜ 点赞 %d ｜ 浏览 %d</div><p>%s</p></div>'
                 % (t['id'], t['title'], t['username'] or '—',
                    ('<span class="tag me">%s</span>' % esc_html(t['tag'])) if t['tag'] else '',
                    t['created_at'], t['replies'], t['likes'], t['views'] or 0, (t['body'] or '')[:120]))
    if not rows:
        html += '<p class="empty">还没有讨论</p>'
    return render(html, '讨论区')


@app.route('/forum/<int:tid>', methods=['GET', 'POST'])
def forum_thread(tid):
    db = get_db()
    u = current_user()
    t = db.execute('SELECT t.*, u.username FROM forum_threads t LEFT JOIN users u ON u.id=t.user_id WHERE t.id=?',
                   (tid,)).fetchone()
    if not t:
        flash('帖子不存在', 'warn')
        return redirect(url_for('forum_page'))
    if request.method == 'POST':
        if not u:
            flash('请先登录', 'warn')
            return redirect(url_for('login'))
        content = request.form.get('content', '').strip()
        if content:
            db.execute('INSERT INTO forum_replies(thread_id,user_id,content,created_at) VALUES(?,?,?,?)',
                       (tid, u['id'], content, now_str()))
            add_points(u['id'], 1, '回复讨论')
            if t and t['user_id'] != u['id']:
                notify(t['user_id'], '%s 回复了你的讨论《%s》' % (u['username'], t['title']), '/forum/%d' % tid)
            mention_notify(content, u, '/forum/%d' % tid)
            db.commit()
            flash('回复成功，获得 1 积分', 'ok')
        return redirect(url_for('forum_thread', tid=tid))
    db.execute('UPDATE forum_threads SET views=COALESCE(views,0)+1 WHERE id=?', (tid,))
    db.commit()
    t = db.execute('SELECT t.*, u.username FROM forum_threads t LEFT JOIN users u ON u.id=t.user_id WHERE t.id=?',
                   (tid,)).fetchone()
    likes = db.execute('SELECT COUNT(*) c FROM forum_likes WHERE thread_id=?', (tid,)).fetchone()['c']
    mine_like = u and db.execute('SELECT 1 FROM forum_likes WHERE thread_id=? AND user_id=?',
                                 (tid, u['id'])).fetchone() is not None
    replies = db.execute('SELECT r.*, u.username FROM forum_replies r LEFT JOIN users u ON u.id=r.user_id'
                         ' WHERE r.thread_id=? ORDER BY r.id', (tid,)).fetchall()
    rparts = []
    for i, r in enumerate(replies, 1):
        qbtn = ('<button class="btn small ghost no-print" type="button" onclick="chyQuote(this)" data-quote="%s">引用</button>'
                % esc_html((r['username'] or '') + '：' + (r['content'] or '')[:100]))
        dbtn = ''
        if u and (u['id'] == r['user_id'] or is_manager(u)):
            dbtn = ('<form method="post" action="/forum/%d/reply/%d/delete" style="display:inline"><button class="btn small ghost" type="submit">删除</button></form>' % (tid, r['id']))
        rparts.append('<div class="post"><div class="postmeta"><b>%s</b> · %s · #%d</div><div>%s</div><div class="actions">%s %s %s</div></div>'
                      % (r['username'] or '—', r['created_at'], i, md_basic(r['content']),
                         comment_like_btn('reply', r['id'], u, request.path), qbtn, dbtn))
    rh = ''.join(rparts) or '<p class="muted">暂无回复</p>'
    if u:
        like_btn = ('<form method="post" action="/forum/%d/like" style="display:inline">'
                    '<button class="like %s" type="submit">👍 %d</button></form>'
                    % (tid, 'on' if mine_like else '', likes))
        form = ('<form class="card form" method="post"><h3>回复</h3><textarea name="content" rows="3" required></textarea>'
                '<button class="btn" type="submit">发表回复</button></form>')
    else:
        like_btn = '<span class="like">👍 %d</span>' % likes
        form = '<div class="card"><p class="muted"><a href="/login">登录</a>后回复</p></div>'
    fav_btn = ''
    if u:
        isfav = db.execute('SELECT 1 FROM forum_favorites WHERE thread_id=? AND user_id=?', (tid, u['id'])).fetchone() is not None
        fav_btn = ('<form method="post" action="/forum/%d/fav" style="display:inline">'
                   '<button class="like %s" type="submit">★ %s</button></form>'
                   % (tid, 'on' if isfav else '', '已收藏' if isfav else '收藏'))
    del_btn = ''
    edit_btn = ''
    if u and (u['id'] == t['user_id'] or is_manager(u)):
        edit_btn = '<a class="btn small ghost" href="/forum/%d/edit">编辑</a>' % tid
        del_btn = ('<form method="post" action="/forum/%d/delete" style="display:inline" onsubmit="return confirm(\'确定删除这篇讨论吗？\')">'
                   '<button class="btn small danger" type="submit">删除</button></form>' % tid)
    pin_btn = ''
    if is_admin_user(u):
        pin_btn = ('<form method="post" action="/forum/%d/pin" style="display:inline">'
                   '<button class="btn small ghost" type="submit">%s</button></form>' % (tid, '取消置顶' if t['pinned'] else '置顶'))
    html = ('<h2 class="pagetitle">%s</h2><div class="card"><div class="postmeta">%s%s%s · %s · 浏览 %d</div><div>%s</div>'
            '<div class="actions">%s%s%s%s%s</div></div>'
            '<h3 style="margin:16px 0 8px">回复</h3>%s%s'
            '<div style="margin-top:12px"><a class="btn small ghost" href="/forum">← 返回讨论区</a> <a class="btn small ghost" href="/report?kind=thread&id=%d">举报</a></div>'
            % (t['title'], ('<span class="tag admin">置顶</span> ' if t['pinned'] else ''), esc_html(t['username'] or '—'),
               (' <span class="tag me">%s</span>' % esc_html(t['tag'])) if t['tag'] else '', t['created_at'], t['views'] or 0,
               md_basic(t['body']), like_btn, fav_btn, edit_btn, del_btn, pin_btn, rh, form, tid))
    return render(html, '讨论')


@app.route('/member/<int:uid>')
def member_page(uid):
    db = get_db()
    r = db.execute('SELECT u.*, c.name AS company_name FROM users u'
                   ' LEFT JOIN companies c ON c.id=u.company_id WHERE u.id=?', (uid,)).fetchone()
    if not r:
        flash('成员不存在', 'warn')
        return redirect(url_for('members_page'))
    n_fl = db.execute('SELECT COUNT(*) c FROM flights WHERE user_id=?', (uid,)).fetchone()['c']
    t_min = db.execute('SELECT COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=?', (uid,)).fetchone()['s']
    n_claim = db.execute('SELECT COUNT(*) c FROM task_claims WHERE user_id=?', (uid,)).fetchone()['c']
    n_liv = db.execute('SELECT COUNT(*) c FROM liveries WHERE user_id=?', (uid,)).fetchone()['c']
    n_ck = db.execute('SELECT COUNT(*) c FROM checkins WHERE user_id=?', (uid,)).fetchone()['c']
    pts = int(r['points'] or 0)
    lvl = level_info(pts)[0]
    badges = [b for b in user_badges(uid) if b['earned']]
    tags = ''
    if r['role'] == '董事长':
        tags += '<span class="tag chair">董事长</span>'
    elif r['role'] == '副董事长':
        tags += '<span class="tag vice">副董事长</span>'
    if r['is_admin']:
        tags += '<span class="tag admin">管理员</span>'
    if r['title']:
        tags += ' <span class="tag title">%s</span>' % esc_html(r['title'])
    badge_html = ''.join('<div class="badgeitem earned"><b>%s</b><div class="bdesc">%s</div></div>'
                         % (b['name'], b['desc']) for b in badges) or '<p class="muted">暂未获得徽章</p>'
    flights = db.execute('SELECT flight_date,route,aircraft,duration_min FROM flights WHERE user_id=?'
                         ' ORDER BY flight_date DESC, id DESC LIMIT 8', (uid,)).fetchall()
    trs = ''.join('<tr><td>%s</td><td><span class="code">%s</span></td><td>%s</td><td>%d</td></tr>'
                  % (f['flight_date'], f['route'], f['aircraft'] or '—', f['duration_min'])
                  for f in flights) or '<tr><td colspan="4" class="muted">暂无飞行记录</td></tr>'
    nick = r['nickname'] or r['username']
    bio = ('<p>%s</p>' % esc_html(r['bio'])) if r['bio'] else ''
    extra = []
    if r['city']:
        extra.append('城市：' + esc_html(r['city']))
    if r['fav_aircraft']:
        extra.append('最爱机型：' + esc_html(r['fav_aircraft']))
    extra_line = ('<p class="muted">%s</p>' % ' ｜ '.join(extra)) if extra else ''
    br = db.execute('SELECT name FROM branches WHERE id=?', (r['branch_id'] or 0,)).fetchone()
    n_fol = db.execute('SELECT COUNT(*) c FROM follows WHERE followee_id=?', (uid,)).fetchone()['c']
    n_fing = db.execute('SELECT COUNT(*) c FROM follows WHERE follower_id=?', (uid,)).fetchone()['c']
    extra2 = '<p class="muted">分公司：%s ｜ 粉丝 %d ｜ 关注 %d</p>' % (esc_html(br['name']) if br else '—', n_fol, n_fing)
    try:
        mdays = (datetime.now() - datetime.strptime((r['created_at'] or '')[:10], '%Y-%m-%d')).days
    except Exception:
        mdays = 0
    extra2 += '<p class="muted" style="font-size:12.5px">已加入 %d 天 ｜ 访客 %d</p>' % (mdays, db.execute('SELECT COUNT(*) c FROM profile_views WHERE target_id=?', (uid,)).fetchone()['c'])
    if r['wishlist']:
        extra2 += '<p class="muted" style="font-size:12.5px">梦想机型：%s</p>' % esc_html(r['wishlist'])
    if r['signature']:
        extra2 += '<p class="muted" style="font-size:13px">签名：%s</p>' % esc_html(r['signature'])
    u = current_user()
    if u and u['id'] != uid:
        if db.execute('SELECT 1 FROM profile_views WHERE target_id=? AND viewer_id=?', (uid, u['id'])).fetchone():
            db.execute('UPDATE profile_views SET created_at=? WHERE target_id=? AND viewer_id=?', (now_str(), uid, u['id']))
        else:
            db.execute('INSERT INTO profile_views(target_id,viewer_id,created_at) VALUES(?,?,?)', (uid, u['id'], now_str()))
        db.commit()
    if r['privacy_flights'] and not (u and (u['id'] == uid or is_manager(u))):
        trs = '<tr><td colspan="4" class="muted">该成员已隐藏飞行记录</td></tr>'
    n_mlikes = db.execute('SELECT COUNT(*) c FROM member_likes WHERE target_id=?', (uid,)).fetchone()['c']
    msg_btn = ''
    if u and u['id'] != r['id']:
        is_fol = db.execute('SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?', (u['id'], uid)).fetchone() is not None
        mliked = db.execute('SELECT 1 FROM member_likes WHERE target_id=? AND liker_id=?', (uid, u['id'])).fetchone() is not None
        msg_btn = ('<a class="btn small" href="/messages?to=%s">发私信</a> '
                   '<form method="post" action="/follow/%d" style="display:inline"><button class="btn small%s" type="submit">%s</button></form> '
                   '<form method="post" action="/member/%d/like" style="display:inline"><button class="btn small%s" type="submit">👍 赞 %d</button></form>'
                   % (r['username'], uid, ' ghost' if is_fol else '', '已关注' if is_fol else '关注', uid, ' ghost' if mliked else '', n_mlikes))
    else:
        msg_btn = '<span class="like">👍 赞 %d</span>' % n_mlikes
    walls = db.execute('SELECT w.*, uu.username FROM profile_wall w LEFT JOIN users uu ON uu.id=w.author_id'
                       ' WHERE w.target_id=? ORDER BY w.id DESC LIMIT 50', (uid,)).fetchall()
    witems = []
    for w in walls:
        wdel = ''
        if u and (is_manager(u) or u['id'] == w['author_id'] or u['id'] == uid):
            wdel = ('<form method="post" action="/member/%d/wall/%d/delete" style="display:inline">'
                    '<button class="btn small ghost" type="submit" title="删除留言">✕</button></form>' % (uid, w['id']))
        witems.append('<div class="cmt"><b>%s</b>：%s<time>%s</time> %s</div>'
                      % (esc_html(w['username'] or '—'), esc_html(w['content']), w['created_at'], wdel))
    wall_form = ('<form method="post" action="/member/%d/wall" style="margin-top:8px">'
                 '<textarea name="content" rows="2" maxlength="300" required placeholder="给 %s 留言…" style="width:100%%;padding:8px 10px;border:1px solid var(--input-border);border-radius:10px;font-family:inherit;font-size:13px;background:transparent;color:var(--text)"></textarea>'
                 '<button class="btn small" type="submit">留言</button></form>' % (uid, esc_html(nick))) if u else '<p class="muted">登录后可留言</p>'
    wall_html = (''.join(witems) or '<p class="muted">还没有留言</p>') + wall_form
    llast = db.execute('SELECT created_at FROM login_logs WHERE user_id=? ORDER BY id DESC LIMIT 1', (uid,)).fetchone()
    lcount = db.execute('SELECT COUNT(*) c FROM login_logs WHERE user_id=?', (uid,)).fetchone()['c']
    admin_html = ''
    if is_manager(u) and u['id'] != r['id']:
        admin_html = ('<div class="card"><h3>管理操作</h3>'
                      '<p class="muted" style="font-size:12px">最近登录：%s ｜ 累计登录 %d 次</p>'
                      % ((llast['created_at'][:19] if llast else '暂无记录'), lcount) +
                      '<form method="post" action="/members/%d/points" class="row2">'
                      '<label>调整积分<input type="number" name="delta" required placeholder="正数加分，负数扣分"></label>'
                      '<label>原因<input name="reason" maxlength="60" placeholder="如 表彰 / 违规"></label>'
                      '<button class="btn small" type="submit">调整积分</button></form>'
                      '<div class="chips" style="margin-top:10px">'
                      '<form method="post" action="/members/%d/reset_password" style="display:inline"><button class="btn small ghost" type="submit">重置密码</button></form> '
                      '<form method="post" action="/members/%d/reset_verify" style="display:inline" onsubmit="return confirm(\'重置该成员的验证信息？重置后对方登录后需到个人中心重新设置\')"><button class="btn small ghost" type="submit">重置验证信息</button></form> '
                      '<form method="post" action="/members/%d/lock" style="display:inline"><button class="btn small %s" type="submit">%s</button></form>'
                      '</div></div>'
                      % (uid, uid, uid, uid, 'ghost' if r['locked'] else 'danger', '解封账号' if r['locked'] else '封禁账号'))
    html = ('<h2 class="pagetitle">成员主页</h2>'
            '<div class="card profile"%s>%s<div><h3>%s %s</h3>'
            '<p class="muted">呼号 %s ｜ 职位 %s ｜ %s ｜ 加入于 %s</p>%s%s%s'
            '<p>等级：<b>%s</b> ｜ 积分：<b>%d</b> ｜ 飞行 <b>%d</b> 次 ｜ 累计 <b>%d</b> 分钟</p>'
            '<p class="muted">执飞任务 %d ｜ 涂装作品 %d ｜ 签到 %d 天</p>'
            '<div style="margin-top:8px">%s</div></div></div>'
            '<div class="card"><h3>成就徽章（%d）</h3><div class="badgegrid">%s</div></div>'
            '<div class="card"><h3>最近飞行记录</h3><table class="tbl"><thead><tr><th>日期</th><th>航线</th><th>机型</th><th>分钟</th></tr></thead><tbody>%s</tbody></table></div>'
            '<div class="card"><h3>留言板</h3>%s</div>'
            '%s<div style="margin:12px 0 24px;text-align:center"><a class="btn small ghost" href="/members">← 返回成员列表</a></div>'
            % ((' style="border-top:4px solid %s"' % esc_html(r['cover_color'])) if r['cover_color'] else '', avatar_html(r), esc_html(nick), tags + online_tag(r), esc_html(r['callsign'] or '—'),
               esc_html(r['position']), esc_html(r['company_name'] or '—'), (r['created_at'] or '')[:10] + online_tag(r),
               bio, extra_line, extra2, lvl, pts, n_fl, t_min, n_claim, n_liv, n_ck, msg_btn,
               len(badges), badge_html, trs, wall_html, admin_html))
    return render(html, '成员主页')


@app.route('/boardingpass')
def boardingpass_page():
    import json as _json
    airports = [{'icao': a['icao'], 'name': a['name']} for a in CHY_AIRPORTS]
    ap_opts = ''.join('<option value="%s">%s · %s</option>' % (a['icao'], a['icao'], a['name']) for a in CHY_AIRPORTS)
    u = current_user()
    name = u['username'] if u else ''
    head = (
        '<h2 class="pagetitle">电子登机牌</h2>'
        '<p class="pagesub">填写航班信息，生成可打印 / 截图的登机牌</p>'
        '<div class="card form"><h3>航班信息</h3>'
        '<div class="row2"><label>航班号<input id="bpFlight" value="CHY1001"></label>'
        '<label>乘客 / 呼号<input id="bpName" value="' + name + '"></label></div>'
        '<div class="row2"><label>出发机场<select id="bpDep">' + ap_opts + '</select></label>'
        '<label>到达机场<select id="bpArr">' + ap_opts + '</select></label></div>'
        '<div class="row2"><label>日期<input id="bpDate" type="date"></label>'
        '<label>座位<input id="bpSeat" value="12A"></label></div>'
        '<div class="row2"><label>登机口<input id="bpGate" value="A12"></label>'
        '<label>序号<input id="bpSeq" value="001"></label></div>'
        '<button class="btn" id="bpMake" type="button">生成登机牌</button></div>'
        '<div id="bpOut"></div>'
        '<div id="bpActions" style="display:none;margin:12px 0 24px;text-align:center">'
        '<button class="btn" id="bpPrint" type="button">打印 / 保存 PDF</button></div>'
        '<script>'
    )
    js = r"""
const AIRPORTS = """ + _json.dumps(airports, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function makeBP(){
  const f=_el('bpFlight').value.trim()||'CHY0000';
  const nm=_el('bpName').value.trim()||'CHYFLY 乘客';
  const dep=_el('bpDep').value, arr=_el('bpArr').value;
  const date=_el('bpDate').value||new Date().toISOString().slice(0,10);
  const seat=_el('bpSeat').value.trim()||'12A';
  const gate=_el('bpGate').value.trim()||'A01';
  const seq=_el('bpSeq').value.trim()||'001';
  const a=AIRPORTS.find(function(x){return x.icao===dep;}), b=AIRPORTS.find(function(x){return x.icao===arr;});
  _el('bpOut').innerHTML='<div class="bp">'+
    '<div class="bphead"><span>CHYFLY</span><span>电子登机牌 · BOARDING PASS</span></div>'+
    '<div class="bproutes"><div><div class="bpc">'+esc(dep)+'</div><div class="bpsub">'+esc(a?a.name:'')+'</div></div>'+
    '<div style="font-size:22px">✈</div>'+
    '<div style="text-align:right"><div class="bpc">'+esc(arr)+'</div><div class="bpsub">'+esc(b?b.name:'')+'</div></div></div>'+
    '<div class="bprow"><div>航班<b>'+esc(f)+'</b></div><div>乘客<b>'+esc(nm)+'</b></div><div>日期<b>'+esc(date)+'</b></div><div>座位<b>'+esc(seat)+'</b></div></div>'+
    '<div class="bprow" style="margin-top:10px"><div>登机口<b>'+esc(gate)+'</b></div><div>序号<b>'+esc(seq)+'</b></div><div>舱位<b>经济舱</b></div><div>状态<b>已值机</b></div></div>'+
    '</div>';
  _el('bpActions').style.display='block';
}
_el('bpDate').value=new Date().toISOString().slice(0,10);
_el('bpMake').onclick=makeBP;
_el('bpPrint').onclick=function(){
  const card=_el('bpOut').innerHTML;
  const w=window.open('', '_blank');
  if(!w){ alert('请允许弹出窗口'); return; }
  w.document.write('<html><head><title>电子登机牌</title><style>body{background:#fff;font-family:-apple-system,"PingFang SC",sans-serif;padding:20px}.bp{background:linear-gradient(135deg,#0b3d91,#1565c0);color:#fff;border-radius:20px;padding:22px;max-width:540px;margin:0 auto}.bphead{display:flex;justify-content:space-between;border-bottom:1px dashed #ffffff66;padding-bottom:10px;margin-bottom:14px;font-size:13px}.bproutes{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:10px 0 16px}.bpc{font-size:30px;font-weight:800;letter-spacing:1px}.bpsub{font-size:11px;opacity:.85}.bprow{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;font-size:12px}.bprow b{display:block;font-size:14px;margin-top:2px}</style></head><body><div class="bp">'+card+'</div></body></html>');
  w.document.close(); w.focus(); w.print();
};
</script>
"""
    return render(head + js, '电子登机牌')


@app.route('/flights/export')
@login_required
def flights_export():
    import csv as _csv
    import io as _io
    u = current_user()
    rows = get_db().execute('SELECT flight_date,route,aircraft,duration_min,remark FROM flights'
                            ' WHERE user_id=? ORDER BY flight_date, id', (u['id'],)).fetchall()
    out = _io.StringIO()
    w = _csv.writer(out)
    w.writerow(['日期', '航线', '机型', '飞行分钟', '备注'])
    for r in rows:
        w.writerow([r['flight_date'], r['route'], r['aircraft'] or '', r['duration_min'], r['remark'] or ''])
    data = '\ufeff' + out.getvalue()
    return Response(data, mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_flights_%s.csv' % u['username']})


@app.route('/search')
def search_page():
    db = get_db()
    q = (request.args.get('q') or '').strip()
    html = ('<h2 class="pagetitle">站内搜索</h2>'
            '<form class="card" method="get" action="/search"><div class="searchrow">'
            '<input class="searchinput" name="q" value="%s" placeholder="搜索成员、公告、任务、涂装、讨论、活动…">'
            '<button class="btn" type="submit">搜索</button></div></form>' % (q.replace('"', '&quot;')))
    if q:
        like = '%' + q + '%'
        users = db.execute('SELECT id,username,role,position,is_admin FROM users WHERE username LIKE ? OR callsign LIKE ? ORDER BY id LIMIT 30', (like, like)).fetchall()
        posts = db.execute('SELECT id,kind,title,created_at FROM posts WHERE title LIKE ? OR body LIKE ? ORDER BY id DESC LIMIT 30', (like, like)).fetchall()
        tasks = db.execute('SELECT id,title,route,description FROM tasks WHERE title LIKE ? OR route LIKE ? OR description LIKE ? ORDER BY id DESC LIMIT 30', (like, like, like)).fetchall()
        liveries = db.execute('SELECT id,title,description FROM liveries WHERE title LIKE ? OR description LIKE ? ORDER BY id DESC LIMIT 30', (like, like)).fetchall()
        threads = db.execute('SELECT id,title,body,created_at FROM forum_threads WHERE title LIKE ? OR body LIKE ? ORDER BY id DESC LIMIT 30', (like, like)).fetchall()
        events = db.execute('SELECT id,title,route,event_time FROM events WHERE title LIKE ? OR route LIKE ? OR description LIKE ? ORDER BY id DESC LIMIT 30', (like, like, like)).fetchall()
        total = len(users) + len(posts) + len(tasks) + len(liveries) + len(threads) + len(events)
        html += '<p class="muted">共找到 <b>%d</b> 条与「%s」相关的结果</p>' % (total, q)
        if users:
            html += '<div class="card"><h3>成员（%d）</h3>' % len(users)
            for x in users:
                tag = ' · 管理员' if x['is_admin'] else ''
                html += '<p><a href="/member/%d"><b>%s</b></a> <span class="muted">%s · %s%s</span></p>' % (x['id'], x['username'], x['role'], x['position'], tag)
            html += '</div>'
        if posts:
            html += '<div class="card"><h3>公告与更新（%d）</h3>' % len(posts)
            for x in posts:
                url = '/announcements' if x['kind'] == 'announcement' else '/updates'
                label = '公告' if x['kind'] == 'announcement' else '游戏更新'
                html += '<p><a href="%s"><b>%s</b></a> <span class="muted">%s · %s</span></p>' % (url, x['title'], label, x['created_at'])
            html += '</div>'
        if tasks:
            html += '<div class="card"><h3>飞行任务（%d）</h3>' % len(tasks)
            for x in tasks:
                html += '<p><a href="/tasks"><b>%s</b></a> <span class="muted">%s · %s</span></p>' % (x['title'], x['route'], x['description'] or '')
            html += '</div>'
        if liveries:
            html += '<div class="card"><h3>涂装展览（%d）</h3>' % len(liveries)
            for x in liveries:
                html += '<p><a href="/liveries"><b>%s</b></a> <span class="muted">%s</span></p>' % (x['title'], x['description'] or '')
            html += '</div>'
        if threads:
            html += '<div class="card"><h3>讨论区（%d）</h3>' % len(threads)
            for x in threads:
                html += '<p><a href="/forum/%d"><b>%s</b></a> <span class="muted">%s</span></p>' % (x['id'], x['title'], x['created_at'])
            html += '</div>'
        if events:
            html += '<div class="card"><h3>连飞活动（%d）</h3>' % len(events)
            for x in events:
                html += '<p><a href="/events"><b>%s</b></a> <span class="muted">%s · %s</span></p>' % (x['title'], (x['event_time'] or '').replace('T', ' '), x['route'] or '')
            html += '</div>'
        if total == 0:
            html += '<div class="card"><p class="muted">没有找到相关内容</p></div>'
    else:
        html += '<div class="card"><p class="muted">输入关键词搜索站内内容。</p></div>'
    return render(html, '站内搜索')


@app.route('/weather')
def weather_page():
    import json as _json
    bases = [{'icao': 'ZHHH', 'label': '主基地 · 武汉天河'},
             {'icao': 'ZUUU', 'label': '副基地 · 成都双流'},
             {'icao': 'ZSAM', 'label': '基地 · 厦门高崎'},
             {'icao': 'ZUTF', 'label': '基地 · 成都天府'}]
    head = (
        '<h2 class="pagetitle">基地天气</h2>'
        '<p class="pagesub">航司基地机场实时 METAR / TAF / ATIS 通播</p>'
        '<div class="card"><div class="rowhead"><h3>四个基地</h3><span class="spacer"></span>'
        '<button class="btn small" id="wxRefresh" type="button">刷新</button></div></div>'
        '<div id="wxList"></div>'
        '<div class="card"><h3>查询其它机场</h3><div class="rowhead" style="gap:8px">'
        '<input class="searchinput" id="wxIcao" placeholder="输入 4 位 ICAO，如 ZBAA" maxlength="4">'
        '<button class="btn small" id="wxGo" type="button">查询</button></div>'
        '<div class="chips" id="wxFav" style="margin-top:10px"></div></div><div id="wxCustom"></div>'
        '<script>'
    )
    js = r"""
const BASES = """ + _json.dumps(bases, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
async function loadWx(){
  const box=_el('wxList');
  box.innerHTML='<div class="card"><p class="muted">正在获取基地天气…</p></div>';
  const out=await Promise.all(BASES.map(async function(b){
    try{
      const r=await fetch('https://gzh.voidfly.cn/api/atis?icao='+b.icao);
      const j=await r.json();
      if(!j||!j.success) throw new Error('fail');
      return {b:b, d:j.data||{}, ok:true};
    }catch(e){ return {b:b, ok:false}; }
  }));
  box.innerHTML=out.map(function(x){
    if(!x.ok) return '<div class="card"><h3>'+x.b.icao+' · '+esc(x.b.label)+'</h3><p class="muted">天气获取失败，请稍后刷新</p></div>';
    const d=x.d;
    return '<div class="card"><div class="rowhead"><h3>'+x.b.icao+' · '+esc(x.b.label)+'</h3><span class="spacer"></span>'+
      '<span class="muted" style="font-size:12px">更新：'+esc(d.updatedAt? new Date(d.updatedAt).toLocaleString():'--')+'</span></div>'+
      '<h4>METAR</h4><div class="rawbox">'+esc(d.metarRaw||'--')+'</div>'+
      '<h4>TAF</h4><div class="rawbox">'+esc(d.tafRaw||'暂无 TAF 数据')+'</div>'+
      '<h4>ATIS（字母 '+esc(d.atisLetter||'--')+'）</h4><div class="rawbox">'+esc(d.atisText||'--')+'</div></div>';
  }).join('');
}
_el('wxRefresh').onclick=loadWx;
function getFavWx(){try{return JSON.parse(localStorage.getItem('chy_wx_fav')||'[]');}catch(e){return [];}}
function drawFavWx(){
  var el=_el('wxFav'), L=getFavWx();
  el.innerHTML=L.length?L.map(function(c){return '<span class="chip"><a href="#" data-wx="'+c+'">'+c+'</a> <a href="#" data-del="'+c+'" title="移除" style="margin-left:4px">✕</a></span>';}).join(''):'<span class="muted" style="font-size:12px">还没有收藏机场</span>';
  el.querySelectorAll('[data-wx]').forEach(function(a){a.onclick=function(e){e.preventDefault(); loadOne(a.getAttribute('data-wx'));};});
  el.querySelectorAll('[data-del]').forEach(function(a){a.onclick=function(e){e.preventDefault(); var L2=getFavWx().filter(function(x){return x!==a.getAttribute('data-del');}); localStorage.setItem('chy_wx_fav',JSON.stringify(L2)); drawFavWx();};});
}
function saveFavWx(c){var L=getFavWx(); if(L.indexOf(c)<0){L.push(c); localStorage.setItem('chy_wx_fav',JSON.stringify(L.slice(0,8)));} drawFavWx();}
async function loadOne(code){
  code=(code||'').trim().toUpperCase();
  var box=_el('wxCustom');
  if(!/^[A-Z0-9]{4}$/.test(code)){ box.innerHTML='<div class="card"><p class="muted">请输入 4 位 ICAO 机场代码</p></div>'; return; }
  box.innerHTML='<div class="card"><p class="muted">正在获取 '+code+' 天气…</p></div>';
  try{
    var r=await fetch('https://gzh.voidfly.cn/api/atis?icao='+encodeURIComponent(code));
    var j=await r.json();
    if(!j||!j.success) throw new Error('fail');
    var d=j.data||{};
    box.innerHTML='<div class="card"><div class="rowhead"><h3>'+code+' 天气</h3><span class="spacer"></span>'+
      '<button class="btn small ghost" id="wxSaveBtn" type="button">收藏此机场</button></div>'+
      '<h4>METAR</h4><div class="rawbox">'+esc(d.metarRaw||'--')+'</div>'+
      '<h4>TAF</h4><div class="rawbox">'+esc(d.tafRaw||'暂无 TAF 数据')+'</div>'+
      '<h4>ATIS</h4><div class="rawbox">'+esc(d.atisText||'--')+'</div></div>';
    _el('wxSaveBtn').onclick=function(){saveFavWx(code);};
  }catch(e){
    box.innerHTML='<div class="card"><p class="muted">获取失败，请稍后重试（仅支持国内主要机场代码）</p></div>';
  }
}
_el('wxGo').onclick=function(){loadOne(_el('wxIcao').value);};
_el('wxIcao').addEventListener('keydown',function(e){if(e.key==='Enter'){e.preventDefault(); loadOne(_el('wxIcao').value);}});
drawFavWx();
loadWx();
</script>
"""
    return render(head + js, '基地天气')



# ==========================================================================
# 第三批功能：管理后台 / 私信 / 编辑资料 / 随机航线 / 下降顶点 / 密度高度 / 机型对比
# ==========================================================================
@app.route('/admin')
@admin_required
def admin_page():
    db = get_db()
    stat_defs = [
        ('注册成员', db.execute('SELECT COUNT(*) c FROM users').fetchone()['c']),
        ('飞行记录', db.execute('SELECT COUNT(*) c FROM flights').fetchone()['c']),
        ('累计飞行分钟', db.execute('SELECT COALESCE(SUM(duration_min),0) s FROM flights').fetchone()['s']),
        ('公告与更新', db.execute('SELECT COUNT(*) c FROM posts').fetchone()['c']),
        ('飞行任务', db.execute('SELECT COUNT(*) c FROM tasks').fetchone()['c']),
        ('涂装作品', db.execute('SELECT COUNT(*) c FROM liveries').fetchone()['c']),
        ('签到记录', db.execute('SELECT COUNT(*) c FROM checkins').fetchone()['c']),
        ('讨论帖子', db.execute('SELECT COUNT(*) c FROM forum_threads').fetchone()['c']),
        ('连飞活动', db.execute('SELECT COUNT(*) c FROM events').fetchone()['c']),
        ('私信消息', db.execute('SELECT COUNT(*) c FROM messages').fetchone()['c']),
        ('待处理反馈', db.execute("SELECT COUNT(*) c FROM helps WHERE status='待处理'").fetchone()['c']),
    ]
    stats = ''.join('<div class="card stat"><div class="num">%s</div><div class="lbl">%s</div></div>' % (v, k)
                    for k, v in stat_defs)
    regs = db.execute('SELECT username, role, position, created_at FROM users ORDER BY id DESC LIMIT 10').fetchall()
    regrows = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                      % (esc_html(r['username']), esc_html(r['role']), esc_html(r['position']), (r['created_at'] or '')[:16])
                      for r in regs)
    rec = db.execute('SELECT f.route, f.duration_min, f.flight_date, u.username FROM flights f'
                     ' LEFT JOIN users u ON u.id=f.user_id ORDER BY f.id DESC LIMIT 10').fetchall()
    recrows = ''.join('<tr><td>%s</td><td><span class="code">%s</span></td><td>%d</td><td>%s</td></tr>'
                      % (esc_html(r['username'] or '—'), esc_html(r['route']), r['duration_min'], r['flight_date'])
                      for r in rec)
    helps = db.execute('SELECT h.*, u.username FROM helps h LEFT JOIN users u ON u.id=h.user_id'
                       ' ORDER BY h.id DESC LIMIT 60').fetchall()
    hitems = []
    for h in helps:
        sel = ('<option%s>待处理</option><option%s>已处理</option>'
               % (' selected' if (h['status'] or '待处理') == '待处理' else '',
                  ' selected' if h['status'] == '已处理' else ''))
        hitems.append(
            '<div class="task"><div class="muted">%s ｜ %s ｜ 状态：%s</div><div><b>%s</b>：%s</div>'
            '<form method="post" action="/admin/help/%d" style="margin-top:8px">'
            '<input name="reply" value="%s" placeholder="回复内容（可留空）" style="width:100%%;padding:6px 10px;border:1px solid var(--border);border-radius:8px;font-size:13px;font-family:inherit;background:transparent;color:var(--text)">'
            '<div class="actions"><select name="status" style="padding:4px 8px;border-radius:8px;border:1px solid var(--border)">%s</select>'
            '<button class="btn small" type="submit">更新</button></div></form></div>'
            % (h['created_at'], esc_html(h['username'] or '—'), esc_html(h['status'] or '待处理'),
               esc_html(h['username'] or '—'), esc_html(h['content']),
               h['id'], esc_html(h['reply'] or ''), sel))
    nrow = db.execute('SELECT content FROM site_notices WHERE active=1 ORDER BY id DESC LIMIT 1').fetchone()
    notice_now = nrow['content'] if nrow else ''
    reps = db.execute("SELECT r.*, u.username FROM reports r LEFT JOIN users u ON u.id=r.reporter_id WHERE r.status='待处理' ORDER BY r.id DESC LIMIT 50").fetchall()
    repitems = []
    for rp in reps:
        ref = {'post': '公告#%d', 'livery': '涂装#%d', 'thread': '讨论#%d'}.get(rp['kind'] or '', '内容#%d') % (rp['ref_id'] or 0)
        repitems.append('<div class="task"><div class="muted">%s ｜ 举报人 %s ｜ %s</div><div>%s</div>'
                        '<form method="post" action="/admin/report/%d/handled"><button class="btn small" type="submit">标记已处理</button></form></div>'
                        % (rp['created_at'], esc_html(rp['username'] or '—'), esc_html(ref), esc_html(rp['reason'] or ''), rp['id']))
    logs = db.execute('SELECT l.*, u.username FROM admin_logs l LEFT JOIN users u ON u.id=l.admin_id ORDER BY l.id DESC LIMIT 30').fetchall()
    logrows = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                      % (l['created_at'][:16], esc_html(l['username'] or '—'), esc_html(l['action']), esc_html(l['target'] or ''))
                      for l in logs) or '<tr><td colspan="4" class="muted">暂无日志</td></tr>'
    apps = db.execute("SELECT a.*, u.username FROM applications a LEFT JOIN users u ON u.id=a.user_id"
                      " WHERE a.status='待审核' ORDER BY a.id DESC LIMIT 50").fetchall()
    appitems = []
    for a in apps:
        appitems.append(
            '<div class="task"><div class="muted">%s ｜ %s ｜ 申请职位：%s</div><div><b>%s</b>：%s</div>'
            '<div class="actions"><form method="post" action="/admin/apply/%d/approve" style="display:inline"><button class="btn small" type="submit">通过</button></form>'
            '<form method="post" action="/admin/apply/%d/reject" style="display:inline"><button class="btn small danger" type="submit">拒绝</button></form></div></div>'
            % (a['created_at'], esc_html(a['username'] or '—'), esc_html(a['position']),
               esc_html(a['username'] or '—'), esc_html(a['reason'] or '（未填写理由）'), a['id'], a['id']))
    html = ('<h2 class="pagetitle">管理后台</h2><p class="pagesub">数据概览 · 反馈处理 · 快捷操作</p>'
            '<section class="stats">' + stats + '</section>'
            '<div class="card"><h3>快捷操作</h3><div class="chips">'
            '<a class="chip" href="/admin/export/members">导出成员 CSV</a>'
            '<a class="chip" href="/tasks">发布飞行任务</a>'
            '<a class="chip" href="/events">发布连飞活动</a>'
            '<a class="chip" href="/messages">私信</a>'
            '<a class="chip" href="/docs">资料文件</a>'
            '<a class="chip" href="/admin/backup">数据库备份</a>'
            '<a class="chip" href="/admin/export/events">导出活动报名 CSV</a>'
            '<a class="chip" href="/admin/export">导出中心</a>'
            '<a class="chip" href="/admin/feed">全站动态</a>'
            '<a class="chip" href="/admin/members">成员搜索</a>'
            '<a class="chip" href="/admin/mail">邮件设置</a>'
            '<a class="chip" href="/admin/staff">职员面试</a>'
            '<a class="chip" href="/admin/bulk">批量操作</a>'
            '<a class="chip" href="/admin/logs">操作日志</a>'
            '<a class="chip" href="/admin/reports">举报记录</a>'
            '</div></div>'
            + ('<form class="card form" method="post" action="/admin/notice"><h3>首页通知横幅</h3>'
            '<label>横幅内容（留空表示关闭）<input name="content" maxlength="200" value="%s"></label>'
            '<button class="btn" type="submit">保存横幅</button></form>' % esc_html(notice_now)) +
            '<div class="card"><h3>最近注册</h3><table class="tbl"><thead><tr><th>呼号</th><th>角色</th><th>职位</th><th>时间</th></tr></thead><tbody>'
            + regrows + '</tbody></table></div>'
            '<div class="card"><h3>最近飞行记录</h3><table class="tbl"><thead><tr><th>成员</th><th>航线</th><th>分钟</th><th>日期</th></tr></thead><tbody>'
            + recrows + '</tbody></table></div>'
            '<div class="card"><h3>职位晋升申请</h3>' + (''.join(appitems) or '<p class="empty">暂无待审核申请</p>') + '</div>'
            '<div class="card"><h3>问题反馈处理</h3>' + (''.join(hitems) or '<p class="empty">暂无反馈</p>') + '</div>'
            + '<div class="card"><h3>全站通知群发</h3><form method="post" action="/admin/broadcast">'
            '<textarea name="content" rows="2" required placeholder="发送给所有成员的通知内容" style="width:100%;padding:8px 10px;border:1px solid var(--input-border);border-radius:10px;font-family:inherit;font-size:13px;background:transparent;color:var(--text)"></textarea>'
            '<button class="btn" type="submit">发送通知</button></form></div>'
            + '<div class="card"><h3>举报处理（待处理 %d）</h3>' % len(reps) + (''.join(repitems) or '<p class="empty">暂无待处理举报</p>') + '</div>'
            + '<div class="card"><h3>管理员操作日志</h3><table class="tbl"><thead><tr><th>时间</th><th>管理员</th><th>操作</th><th>对象</th></tr></thead><tbody>'
            + logrows + '</tbody></table></div>'
            + '<div class="card"><h3>定向通知</h3><form method="post" action="/admin/notify">'
            '<div class="row2"><label>接收范围<select name="scope">'
            '<option value="all">全部成员</option><option value="admin">管理员</option><option value="role:董事长">董事长</option>'
            '<option value="role:副董事长">副董事长</option><option value="pos:机长">机长</option><option value="pos:副驾驶">副驾驶</option>'
            '<option value="pos:学员">学员</option></select></label>'
            '<label>内容<input name="content" required maxlength="200"></label></div>'
            '<button class="btn" type="submit">发送定向通知</button></form></div>'
            + '<div class="card"><h3>添加成员（管理员）</h3><form method="post" action="/admin/add_member" class="row2">'
            '<label>用户名<input name="username" required placeholder="2–16 位" maxlength="16"></label>'
            '<label>初始密码<input name="password" required minlength="8" value="CHY123456"></label>'
            '<label>职位<select name="position"><option>成员</option><option>学员</option><option>副驾驶</option><option>机长</option><option>管制</option><option>导航员</option></select></label>'
            '<button class="btn small" type="submit">添加成员</button></form></div>')
    return render(html, '管理后台')


@app.route('/admin/help/<int:hid>', methods=['POST'])
@admin_required
def admin_help(hid):
    status = request.form.get('status', '待处理')
    if status not in ('待处理', '已处理'):
        status = '待处理'
    reply = request.form.get('reply', '').strip()[:500]
    db = get_db()
    db.execute('UPDATE helps SET status=?, reply=? WHERE id=?', (status, reply, hid))
    if reply:
        hh = db.execute('SELECT user_id FROM helps WHERE id=?', (hid,)).fetchone()
        if hh:
            notify(hh['user_id'], '管理员回复了你的反馈：%s' % reply[:80], '/help')
    db.commit()
    admin_log('处理问题反馈 #%d' % hid, status)
    flash('反馈已更新', 'ok')
    return redirect(url_for('admin_page'))


@app.route('/admin/export/members')
@admin_required
def admin_export_members():
    import csv as _csv
    import io as _io
    rows = get_db().execute('SELECT username, role, position, callsign, points, created_at, is_admin'
                            ' FROM users ORDER BY id').fetchall()
    out = _io.StringIO()
    w = _csv.writer(out)
    w.writerow(['呼号', '角色', '职位', '等级', '积分', '管理员', '加入时间'])
    for r in rows:
        w.writerow([r['username'], r['role'], r['position'], level_info(r['points'])[0],
                    int(r['points'] or 0), '是' if r['is_admin'] else '否', r['created_at']])
    return Response('\ufeff' + out.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_members.csv'})


@app.route('/messages', methods=['GET', 'POST'])
@login_required
def messages_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        to = request.form.get('to', '').strip()
        content = request.form.get('content', '').strip()
        target = db.execute('SELECT id, username FROM users WHERE username=?', (to,)).fetchone()
        if not target:
            flash('收件人不存在', 'warn')
        elif target['id'] == u['id']:
            flash('不能给自己发消息', 'warn')
        elif not content:
            flash('消息内容不能为空', 'warn')
        else:
            db.execute('INSERT INTO messages(from_id,to_id,content,created_at) VALUES(?,?,?,?)',
                       (u['id'], target['id'], content[:1000], now_str()))
            db.commit()
            flash('消息已发送', 'ok')
        return redirect(url_for('messages_page'))
    db.execute('UPDATE messages SET is_read=1 WHERE to_id=? AND is_read=0', (u['id'],))
    db.commit()
    inbox = db.execute('SELECT m.*, u.username FROM messages m LEFT JOIN users u ON u.id=m.from_id'
                       ' WHERE m.to_id=? ORDER BY m.id DESC LIMIT 100', (u['id'],)).fetchall()
    sent = db.execute('SELECT m.*, u.username FROM messages m LEFT JOIN users u ON u.id=m.to_id'
                      ' WHERE m.from_id=? ORDER BY m.id DESC LIMIT 50', (u['id'],)).fetchall()
    users = db.execute('SELECT username FROM users ORDER BY (role="董事长") DESC, id').fetchall()
    prefill = (request.args.get('to') or '').strip()
    opts = ''.join('<option%s>%s</option>' % (' selected' if x['username'] == prefill else '', esc_html(x['username']))
                   for x in users)
    def mrow(m, who):
        return ('<div class="task"><div class="muted">%s ｜ %s</div><div>%s</div>'
                '<form method="post" action="/messages/%d/delete"><button class="btn small ghost" type="submit">删除</button></form></div>'
                % (esc_html(who), m['created_at'], esc_html(m['content']), m['id']))
    in_html = ''.join(mrow(m, '来自 ' + (m['username'] or '—')) for m in inbox) or '<p class="empty">暂无收到的消息</p>'
    sent_html = ''.join(mrow(m, '发给 ' + (m['username'] or '—')) for m in sent) or '<p class="empty">暂无发出的消息</p>'
    html = ('<h2 class="pagetitle">私信</h2>'
            '<p class="pagesub">成员之间可以互相发消息</p>'
            '<form class="card form" method="post"><h3>发消息</h3>'
            '<label>收件人<select name="to" required><option value="">选择成员</option>' + opts + '</select></label>'
            '<label>内容<textarea name="content" rows="3" required></textarea></label>'
            '<button class="btn" type="submit">发送</button></form>'
            '<div class="card"><h3>收件箱</h3>' + in_html + '</div>'
            '<div class="card"><h3>已发送</h3>' + sent_html + '</div>')
    return render(html, '私信')


@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def profile_edit():
    u = current_user()
    db = get_db()
    if request.method == 'POST':
        nick = request.form.get('nickname', '').strip()[:40]
        city = request.form.get('city', '').strip()[:40]
        bio = request.form.get('bio', '').strip()[:300]
        fav = request.form.get('fav_aircraft', '').strip()[:40]
        try:
            goal = int(request.form.get('monthly_goal', '0') or 0)
        except ValueError:
            goal = 0
        goal = max(0, min(goal, 100000))
        try:
            bid = int(request.form.get('branch', '0') or 0)
        except ValueError:
            bid = 0
        if bid and not db.execute('SELECT 1 FROM branches WHERE id=?', (bid,)).fetchone():
            bid = 0
        signature = request.form.get('signature', '').strip()[:80]
        wishlist = request.form.get('wishlist', '').strip()[:120]
        cover_color = request.form.get('cover_color', '').strip()[:20]
        if cover_color and not re.match(r'^#[0-9a-fA-F]{3,8}$', cover_color):
            cover_color = ''
        privacy_flights = 1 if request.form.get('privacy_flights') else 0
        db.execute('UPDATE users SET nickname=?, city=?, bio=?, fav_aircraft=?, monthly_goal=?, branch_id=?, signature=?, wishlist=?, cover_color=?, privacy_flights=? WHERE id=?',
                   (nick, city, bio, fav, goal, bid, signature, wishlist, cover_color, privacy_flights, u['id']))
        db.commit()
        flash('资料已保存', 'ok')
        return redirect(url_for('profile_page'))
    fav_opts = '<option value="">（不填）</option>' + ''.join(
        '<option%s>%s</option>' % (' selected' if (u['fav_aircraft'] or '') == k else '', esc_html(k))
        for k in FLEET_BURN)
    bopts = '<option value="">（不选）</option>' + ''.join(
        '<option value="%d"%s>%s</option>' % (b['id'], ' selected' if int(u['branch_id'] or 0) == b['id'] else '', esc_html(b['name']))
        for b in db.execute('SELECT id,name FROM branches ORDER BY id').fetchall())
    avhtml = avatar_html(u)
    if _mail_ready():
        email_form = (
            '<form class="card form" id="email" method="post" action="/profile/email"><h3>修改邮箱</h3>'
            '<p class="muted" style="font-size:12px">当前邮箱：%s。新邮箱会收到 6 位验证码，10 分钟内有效。</p>'
            '<label>新邮箱<input type="email" name="email" required placeholder="新的 Gmail / 邮箱"></label>'
            '<label>邮箱验证码<input name="email_code" required inputmode="numeric" maxlength="6" placeholder="6 位数字"></label>'
            '<p class="muted" id="emailCodeMsg" style="font-size:12px">点击下面按钮发送验证码。</p>'
            '<button class="btn small" type="button" id="emailSendCode" style="margin-bottom:8px">发送验证码</button>'
            '<label>当前密码<input type="password" name="password" required></label>'
            '<button class="btn" type="submit">保存邮箱</button></form>'
            % esc_html(u['email'] or '未设置'))
        email_form += r'''<script>
(function(){
  var b=document.getElementById('emailSendCode');
  if(!b) return;
  b.addEventListener('click', function(){
    var em=(document.querySelector('#email input[name="email"]').value||'').trim();
    var st=document.getElementById('emailCodeMsg');
    if(!em){ st.textContent='请先填写新邮箱'; return; }
    b.disabled=true; st.textContent='正在发送…';
    fetch('/email/code',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({purpose:'email',email:em})})
      .then(function(r){return r.json();})
      .then(function(j){ st.textContent=j.message||''; if(j.ok){ setTimeout(function(){b.disabled=false;b.textContent='重新发送';},60000); } else { b.disabled=false; } })
      .catch(function(e){ st.textContent='发送失败：'+e.message; b.disabled=false; });
  });
})();
</script>'''
    else:
        email_form = ('<form class="card form" id="email" method="post" action="/profile/email"><h3>修改邮箱</h3>'
                      '<p class="muted" style="font-size:12px">邮件验证码尚未配置，暂时仍用当前密码直接修改邮箱。</p>'
                      '<label>新邮箱<input name="email" type="email" value="%s"></label>'
                      '<label>当前密码<input type="password" name="password" required></label>'
                      '<button class="btn" type="submit">保存邮箱</button></form>' % esc_html(u['email'] or ''))
    html = ('<h2 class="pagetitle">编辑资料</h2>'

            '<form class="card form" method="post"><h3>个人资料</h3>'
            '<div class="row2"><label>昵称<input name="nickname" maxlength="40" value="%s"></label>'
            '<label>所在城市<input name="city" maxlength="40" value="%s"></label></div>'
            '<label>最爱机型<select name="fav_aircraft">%s</select></label>'
            '<label>所属分公司<select name="branch">%s</select></label>'
            '<label>个人简介<textarea name="bio" rows="4" maxlength="300">%s</textarea></label>'
            '<label>个人签名（显示在个人主页/成员主页，最多 80 字）<input name="signature" maxlength="80" value="%s"></label>'
            '<label>梦想机型 / 愿望单<input name="wishlist" maxlength="120" value="%s"></label>'
            '<label>个人主页主题色<select name="cover_color"><option value="">默认</option><option value="#0071e3"%s>蓝</option><option value="#e0355b"%s>红</option><option value="#2e8b57"%s>绿</option><option value="#b8860b"%s>金</option><option value="#7b3fa0"%s>紫</option></select></label>'
            '<label><input type="checkbox" name="privacy_flights" value="1"%s> 隐藏我的飞行记录（不公开）</label>'
            '<label>月度飞行目标（分钟，0 表示不设）<input name="monthly_goal" type="number" min="0" value="%d"></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<form class="card form" method="post" action="/profile/avatar" enctype="multipart/form-data"><h3>头像</h3>'
            '<div class="rowhead">%s<span class="muted">建议正方形图片</span></div>'
            '<label>上传新头像（png/jpg/jpeg/webp）<input type="file" name="file" accept="image/*" required></label>'
            '<button class="btn" type="submit">上传头像</button></form>'
            '%s'
            '<div class="card"><h3>快捷入口</h3><div class="chips"><a class="chip" href="/favorites">我的收藏</a>'
            '<a class="chip" href="/following">我的关注</a><a class="chip" href="/profile/export">导出个人数据</a>'
            '<a class="chip" href="/daily">每日任务</a><a class="chip" href="/shop">积分商城</a><a class="chip" href="/certificate">飞行证书</a>'
            '<a class="chip" href="/invite">邀请好友</a><a class="chip" href="/monthly">月度报告</a><a class="chip" href="/calendar">飞行日历</a><a class="chip" href="/card">个人名片</a></div></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/profile">← 返回个人中心</a></div>'
            % (esc_html(u['nickname'] or ''), esc_html(u['city'] or ''), fav_opts, bopts, esc_html(u['bio'] or ''),
               esc_html(u['signature'] or ''), esc_html(u['wishlist'] or ''),
               ' selected' if u['cover_color'] == '#0071e3' else '', ' selected' if u['cover_color'] == '#e0355b' else '',
               ' selected' if u['cover_color'] == '#2e8b57' else '', ' selected' if u['cover_color'] == '#b8860b' else '',
               ' selected' if u['cover_color'] == '#7b3fa0' else '',
               ' checked' if u['privacy_flights'] else '',
               int(u['monthly_goal'] or 0), avhtml, email_form))
    return render(html, '编辑资料')


@app.route('/randomroute')
def randomroute_page():
    import json as _json
    airports = [{'icao': a['icao'], 'name': a['name'], 'lat': a['lat'], 'lon': a['lon']}
                for a in CHY_AIRPORTS if a['lat'] is not None and a['lon'] is not None]
    head = ('<h2 class="pagetitle">随机航线推荐</h2>'
            '<p class="pagesub">不知道飞哪？随机来一条航线</p>'
            '<div id="rrBox"></div>'
            '<div style="text-align:center;margin:12px 0 24px"><button class="btn" id="rrNext" type="button">换一条</button></div>'
            '<script>')
    js = r"""
const AIRPORTS = """ + _json.dumps(airports, ensure_ascii=False) + r""";
const CHARTS = """ + _json.dumps(CHY_CHARTS, ensure_ascii=False) + r""";
const BURN = """ + _json.dumps(FLEET_BURN, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function pick(){
  var i=Math.floor(Math.random()*AIRPORTS.length), j=Math.floor(Math.random()*AIRPORTS.length);
  if(i===j) j=(j+1)%AIRPORTS.length;
  var a=AIRPORTS[i], b=AIRPORTS[j];
  var acs=Object.keys(BURN); var ac=acs[Math.floor(Math.random()*acs.length)];
  var R=6371, rad=function(d){return d*Math.PI/180;};
  var dLat=rad(b.lat-a.lat), dLon=rad(b.lon-a.lon);
  var h=Math.sin(dLat/2)*Math.sin(dLat/2)+Math.cos(rad(a.lat))*Math.cos(rad(b.lat))*Math.sin(dLon/2)*Math.sin(dLon/2);
  var km=2*R*Math.asin(Math.sqrt(h)); var nm=km/1.852; var ete=km/820*60+25;
  var fuel=Math.round(BURN[ac]*(ete/60)+300+BURN[ac]);
  var hh=Math.floor(ete/60), mm=Math.round(ete%60);
  var extra='';
  if(CHARTS.indexOf(a.icao)>=0) extra+='<a class="btn small ghost" href="/charts?code='+a.icao+'">查看 '+a.icao+' 航图</a> ';
  if(CHARTS.indexOf(b.icao)>=0) extra+='<a class="btn small ghost" href="/charts?code='+b.icao+'">查看 '+b.icao+' 航图</a>';
  _el('rrBox').innerHTML='<div class="card"><h3>'+esc(a.icao)+' → '+esc(b.icao)+'</h3>'+
    '<p class="muted">'+esc(a.name)+' → '+esc(b.name)+'</p>'+
    '<div class="kvgrid"><div class="kv"><span>推荐机型</span><b>'+esc(ac)+'</b></div>'+
    '<div class="kv"><span>大圆距离</span><b>'+km.toFixed(0)+' km（'+nm.toFixed(0)+' NM）</b></div>'+
    '<div class="kv"><span>预计飞行时间</span><b>约 '+hh+'h '+mm+'m</b></div>'+
    '<div class="kv"><span>建议燃油</span><b>约 '+(fuel/1000).toFixed(2)+' 吨</b></div></div>'+
    '<div class="actions" style="margin-top:12px">'+extra+'<a class="btn small" href="/flightplan">去生成飞行计划</a></div></div>';
}
_el('rrNext').onclick=pick;
pick();
</script>
"""
    return render(head + js, '随机航线')


@app.route('/topdescent')
def topdescent_page():
    html = (
        '<h2 class="pagetitle">下降顶点计算器</h2>'
        '<p class="pagesub">按 3:1 规则估算下降顶点、下降时间与所需下降率</p>'
        '<div class="card form"><h3>参数</h3>'
        '<div class="row2"><label>巡航高度（英尺）<input id="tdCruise" type="number" value="35000"></label>'
        '<label>目标高度（英尺）<input id="tdTarget" type="number" value="0"></label></div>'
        '<label>地速（节）<input id="tdGs" type="number" value="450"></label>'
        '<button class="btn" id="tdCalc" type="button">计算</button></div>'
        '<div id="tdResult"></div>'
        '<script>'
    )
    js = r"""
function _el(id){return document.getElementById(id);}
function calc(){
  var cruise=Number(_el('tdCruise').value)||0, target=Number(_el('tdTarget').value)||0, gs=Number(_el('tdGs').value)||0;
  var drop=cruise-target;
  if(drop<=0){ _el('tdResult').innerHTML='<div class="card"><p class="muted">巡航高度需大于目标高度</p></div>'; return; }
  var dist3=drop/1000*3;
  var timeMin=gs>0?dist3/(gs/60):0;
  var fpm=timeMin>0?drop/timeMin:0;
  _el('tdResult').innerHTML='<div class="card"><h3>下降计划</h3>'+
    '<div class="kvgrid"><div class="kv"><span>高度差</span><b>'+drop+' ft</b></div>'+
    '<div class="kv"><span>下降顶点距离</span><b>约 '+dist3.toFixed(1)+' NM（'+ (dist3*1.852).toFixed(0) +' km）</b></div>'+
    '<div class="kv"><span>下降时间</span><b>约 '+timeMin.toFixed(1)+' 分钟</b></div>'+
    '<div class="kv"><span>所需平均下降率</span><b>约 '+Math.round(fpm)+' ft/min</b></div></div>'+
    '<p class="muted" style="margin-top:10px;font-size:12.5px">3:1 规则：每下降 1000 英尺约需 3 海里，具体以管制指令与机型性能为准。</p></div>';
}
_el('tdCalc').onclick=calc; calc();
</script>
"""
    return render(html + js, '下降顶点')


@app.route('/densityalt')
def densityalt_page():
    html = (
        '<h2 class="pagetitle">密度高度计算器</h2>'
        '<p class="pagesub">根据机场标高、修正海压与气温估算气压高度和密度高度</p>'
        '<div class="card form"><h3>参数</h3>'
        '<div class="row2"><label>机场标高（英尺）<input id="daElev" type="number" value="113"></label>'
        '<label>修正海压 QNH（hPa）<input id="daQnh" type="number" step="any" value="1013.25"></label></div>'
        '<label>气温（°C）<input id="daTemp" type="number" step="any" value="20"></label>'
        '<button class="btn" id="daCalc" type="button">计算</button></div>'
        '<div id="daResult"></div>'
        '<script>'
    )
    js = r"""
function _el(id){return document.getElementById(id);}
function calc(){
  var elev=Number(_el('daElev').value)||0, qnh=Number(_el('daQnh').value)||1013.25, temp=Number(_el('daTemp').value)||0;
  var pa=elev+(1013.25-qnh)*30;
  var isa=15-2*(elev/1000);
  var da=pa+120*(temp-isa);
  var warn='';
  if(da>elev+2000) warn='<p style="color:var(--red)">⚠ 密度高度比标高高出 2000 英尺以上，起飞滑跑距离会明显增加。</p>';
  _el('daResult').innerHTML='<div class="card"><h3>结果</h3>'+
    '<div class="kvgrid"><div class="kv"><span>气压高度 PA</span><b>'+Math.round(pa)+' ft</b></div>'+
    '<div class="kv"><span>ISA 标准气温</span><b>'+isa.toFixed(1)+' °C</b></div>'+
    '<div class="kv"><span>密度高度 DA</span><b>'+Math.round(da)+' ft</b></div>'+
    '<div class="kv"><span>标高</span><b>'+elev+' ft</b></div></div>'+warn+
    '<p class="muted" style="margin-top:10px;font-size:12.5px">经验公式，仅供模拟参考。</p></div>';
}
_el('daCalc').onclick=calc; calc();
</script>
"""
    return render(html + js, '密度高度')


@app.route('/compare')
def compare_page():
    import json as _json
    ac = [{'name': a['name'], 'mfr': a['mfr'], 'cap': a['cap'], 'range': a['range'],
           'routes': a['routes'], 'desc': a['desc']} for a in CHY_AIRCRAFT]
    opts = ''.join('<option value="%d">%s</option>' % (i, esc_html(a['name'])) for i, a in enumerate(ac))
    head = ('<h2 class="pagetitle">机型对比</h2>'
            '<p class="pagesub">选择两款机型对比参数</p>'
            '<div class="card form"><div class="row2">'
            '<label>机型 A<select id="cmpA">' + opts + '</select></label>'
            '<label>机型 B<select id="cmpB">' + opts + '</select></label></div></div>'
            '<div id="cmpBox"></div>'
            '<div style="text-align:center;margin:12px 0 24px"><a class="btn small ghost" href="/aircraft">查看全部机型</a></div>'
            '<script>')
    js = r"""
const AC = """ + _json.dumps(ac, ensure_ascii=False) + r""";
function _el(id){return document.getElementById(id);}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c];});}
function draw(){
  var a=AC[Number(_el('cmpA').value)]||AC[0], b=AC[Number(_el('cmpB').value)]||AC[1]||AC[0];
  _el('cmpBox').innerHTML='<div class="card"><table class="tbl"><thead><tr><th>项目</th><th>'+esc(a.name)+'</th><th>'+esc(b.name)+'</th></tr></thead><tbody>'+
    '<tr><td>制造商</td><td>'+esc(a.mfr)+'</td><td>'+esc(b.mfr)+'</td></tr>'+
    '<tr><td>载客</td><td>'+esc(a.cap)+'</td><td>'+esc(b.cap)+'</td></tr>'+
    '<tr><td>航程</td><td>'+esc(a.range)+'</td><td>'+esc(b.range)+'</td></tr>'+
    '<tr><td>典型航线</td><td>'+esc(a.routes)+'</td><td>'+esc(b.routes)+'</td></tr>'+
    '<tr><td>简介</td><td>'+esc(a.desc)+'</td><td>'+esc(b.desc)+'</td></tr>'+
    '</tbody></table></div>';
}
_el('cmpA').value='5'; _el('cmpB').value='8';
_el('cmpA').onchange=draw; _el('cmpB').onchange=draw; draw();
</script>
"""
    return render(head + js, '机型对比')



# ==========================================================================
# 第四批功能：积分明细 / 我的动态 / 晋升申请 / METAR 解码 / ETA / 爬升顶点
# 陆空通话 / 飞行问答 / 座位图 / 更新日志 / FAQ / 公告详情置顶 / 点赞删除收藏
# ==========================================================================
@app.route('/points')
@login_required
def points_page():
    db = get_db()
    u = current_user()
    pts = int(u['points'] or 0)
    lvl, lo, nxt, nxt_name, pct = level_info(pts)
    q = request.args.get('q', '').strip()
    typ = request.args.get('type', '')
    sql = 'SELECT * FROM points_log WHERE user_id=?'
    args = [u['id']]
    if q:
        sql += ' AND reason LIKE ?'
        args.append('%' + q + '%')
    if typ == 'in':
        sql += ' AND delta > 0'
    elif typ == 'out':
        sql += ' AND delta < 0'
    logs = db.execute(sql + ' ORDER BY id DESC LIMIT 100', args).fetchall()
    rows = ''.join('<tr><td>%s</td><td style="color:%s">%+d</td><td>%s</td></tr>'
                   % (r['created_at'][:16], ('var(--green)' if r['delta'] > 0 else 'var(--red)'),
                      r['delta'], esc_html(r['reason'] or '')) for r in logs) or '<tr><td colspan="3" class="muted">暂无积分记录</td></tr>'
    rules = ('<ul class="steps">'
             '<li>每日签到 +9999999 分（每天一次）</li>'
             '<li>提交飞行记录：+5 分，每满 30 分钟再 +2 分（删除记录会扣回）</li>'
             '<li>确认执飞航线任务 +15 分</li>'
             '<li>发布涂装作品 +10 分</li>'
             '<li>发布讨论 +2 分，回复讨论 +1 分</li>'
             '<li>报名连飞活动 +2 分</li></ul>')
    head = ('<h2 class="pagetitle">积分明细</h2>'
            '<p class="pagesub">等级：%s ｜ 积分：%d</p>'
            '<div class="card"><h3>升级进度</h3><div class="prog"><i style="width:%d%%"></i></div></div>'
            % (lvl, pts, pct))
    filter_form = ('<form method="get" class="rowhead" style="gap:8px">'
                   '<input class="searchinput" name="q" value="%s" placeholder="搜索原因">'
                   '<select class="searchinput" name="type" style="max-width:130px"><option value="">全部</option>'
                   '<option value="in"%s>收入</option><option value="out"%s>支出</option></select>'
                   '<button class="btn small" type="submit">筛选</button></form>'
                   % (esc_html(q), ' selected' if typ == 'in' else '', ' selected' if typ == 'out' else ''))
    html = (head + '<div class="card"><h3>积分规则</h3>' + rules + '</div>'
            + '<div class="card"><h3>积分转赠</h3><form method="post" action="/points/transfer" class="row2">'
            '<label>接收人呼号<input name="to" required placeholder="CHY123"></label>'
            '<label>赠送积分<input name="amount" type="number" min="1" max="100" value="10" required></label>'
            '<label>备注<input name="reason" maxlength="40" placeholder="可选"></label>'
            '<button class="btn small" type="submit">转赠</button></form>'
            '<p class="muted" style="font-size:12px">每次 1~100 分，需积分足够。</p></div>'
            + '<div class="card"><h3>最近积分记录</h3>' + filter_form
            + '<table class="tbl"><thead><tr><th>时间</th><th>变动</th><th>原因</th></tr></thead><tbody>'
            + rows + '</tbody></table></div>'
            + '<div class="chips" style="justify-content:center;margin:8px 0"><a class="chip" href="/invite">邀请好友</a><a class="chip" href="/shop">积分商城</a><a class="chip" href="/lucky">每日抽奖</a></div>'
            + '<div style="margin:12px 0 24px;text-align:center"><a class="btn small ghost" href="/profile">← 个人中心</a></div>')
    return render(html, '积分明细')


@app.route('/activity')
@login_required
def activity_page():
    db = get_db()
    u = current_user()
    uid = u['id']
    flights = db.execute('SELECT flight_date,route,aircraft,duration_min FROM flights WHERE user_id=? ORDER BY id DESC LIMIT 6', (uid,)).fetchall()
    claims = db.execute('SELECT t.title,t.route,c.created_at FROM task_claims c JOIN tasks t ON t.id=c.task_id WHERE c.user_id=? ORDER BY c.id DESC LIMIT 6', (uid,)).fetchall()
    evs = db.execute('SELECT e.title,e.event_time FROM event_signups s JOIN events e ON e.id=s.event_id WHERE s.user_id=? ORDER BY s.id DESC LIMIT 6', (uid,)).fetchall()
    threads = db.execute('SELECT id,title,created_at FROM forum_threads WHERE user_id=? ORDER BY id DESC LIMIT 6', (uid,)).fetchall()
    livs = db.execute('SELECT title,created_at FROM liveries WHERE user_id=? ORDER BY id DESC LIMIT 6', (uid,)).fetchall()
    n_ck = db.execute('SELECT COUNT(*) c FROM checkins WHERE user_id=?', (uid,)).fetchone()['c']
    def block(title, rows_html, empty):
        return '<div class="card"><h3>' + title + '</h3>' + (rows_html or '<p class="muted">' + empty + '</p>') + '</div>'
    fhtml = ''.join('<p>%s <span class="code">%s</span> %s · %d 分钟</p>'
                    % (f['flight_date'], esc_html(f['route']), esc_html(f['aircraft'] or '—'), f['duration_min']) for f in flights)
    chtml = ''.join('<p>%s <span class="muted">%s · %s</span></p>'
                    % (esc_html(t['title']), esc_html(t['route']), t['created_at'][:16]) for t in claims)
    ehtml = ''.join('<p>%s <span class="muted">%s</span></p>'
                    % (esc_html(e['title']), esc_html((e['event_time'] or '').replace('T', ' '))) for e in evs)
    thtml = ''.join('<p><a href="/forum/%d">%s</a> <span class="muted">%s</span></p>'
                    % (t['id'], esc_html(t['title']), t['created_at'][:16]) for t in threads)
    lhtml = ''.join('<p>%s <span class="muted">%s</span></p>' % (esc_html(l['title']), l['created_at'][:16]) for l in livs)
    html = ('<h2 class="pagetitle">我的动态</h2><p class="pagesub">你的飞行、任务、活动和作品</p>'
            + block('最近飞行', fhtml, '还没有飞行记录') + block('已确认任务', chtml, '还没有确认任务')
            + block('报名的连飞活动', ehtml, '还没有报名活动') + block('我的讨论', thtml, '还没有发过讨论')
            + block('我的涂装', lhtml, '还没有发布涂装')
            + '<div class="card"><h3>签到</h3><p>累计签到 <b>%d</b> 天 ｜ <a href="/checkin">去签到</a></p></div>' % n_ck
            + '<div style="margin:12px 0 24px;text-align:center"><a class="btn small ghost" href="/profile">← 个人中心</a></div>')
    return render(html, '我的动态')


APPLY_POSITIONS = [('学员', 0), ('副驾驶', 50), ('机长', 200), ('导航员', 50)]
STAFF_POSITIONS = ['签派员', '乘务员', '机务', '地勤', '客服', '运行控制', '市场/宣传']


@app.route('/apply', methods=['GET', 'POST'])
@login_required
def apply_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        pos = request.form.get('position', '').strip()
        reason = request.form.get('reason', '').strip()[:300]
        pts = int(u['points'] or 0)
        need = dict(APPLY_POSITIONS).get(pos)
        if need is None:
            flash('请选择要申请的职位', 'warn')
        elif db.execute("SELECT 1 FROM applications WHERE user_id=? AND status='待审核'", (u['id'],)).fetchone():
            flash('你已有待审核的申请，请等待管理员处理', 'warn')
        elif pts < need:
            flash('该职位需要至少 %d 积分，当前 %d 积分' % (need, pts), 'warn')
        elif pos == u['position']:
            flash('你现在已经是%s了' % pos, 'warn')
        elif pos in ('副驾驶', '机长'):
            lvl = 'C' if pos == '副驾驶' else 'B'
            need_h = 25 if pos == '副驾驶' else 80
            best_lv, _ = _level_best(db, u['id'], lvl)
            hrs = _level_hours(db, u['id'])
            if best_lv is None or best_lv < LEVEL_PASS or hrs < need_h:
                flash('请先在考核中心通过 %s 级考核，并累计 %d 小时联飞小时' % (lvl, need_h), 'warn')
            else:
                db.execute('INSERT INTO applications(user_id,position,reason,status,created_at) VALUES(?,?,?,?,?)',
                           (u['id'], pos, reason, '待审核', now_str()))
                db.commit()
                flash('申请已提交，等待管理员审核', 'ok')
        elif pos != '学员' and not db.execute('SELECT 1 FROM exam_passes WHERE user_id=?', (u['id'],)).fetchone():
            flash('请先通过晋升考试（至少答对 8 / 11 题）再申请', 'warn')
        else:
            db.execute('INSERT INTO applications(user_id,position,reason,status,created_at) VALUES(?,?,?,?,?)',
                       (u['id'], pos, reason, '待审核', now_str()))
            db.commit()
            flash('申请已提交，等待管理员审核', 'ok')
        return redirect(url_for('apply_page'))
    opts = ''.join('<option value="%s">%s（需 %d 积分）</option>' % (p, p, need)
                   for p, need in APPLY_POSITIONS if p != u['position'])
    rows = db.execute('SELECT * FROM applications WHERE user_id=? ORDER BY id DESC LIMIT 20', (u['id'],)).fetchall()
    rhtml = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                    % (a['created_at'][:16], esc_html(a['position']), esc_html(a['status']), esc_html(a['reason'] or '—'))
                    for a in rows) or '<tr><td colspan="4" class="muted">还没有申请记录</td></tr>'
    exam = db.execute('SELECT score,total FROM exam_passes WHERE user_id=?', (u['id'],)).fetchone()
    exam_txt = ('已通过（%d/%d）' % (exam['score'], exam['total'])) if exam else '未通过（需 ≥8/11 题）'
    head = ('<h2 class="pagetitle">职位晋升申请</h2>'
            '<p class="pagesub">当前职位：<b>%s</b> ｜ 当前积分：<b>%d</b> ｜ 晋升考试：%s ｜ <a href="/exam">去考试</a> ｜ <a href="/exams">考核中心（C级/B级）</a> ｜ <a href="/atc-exam">管制考试</a></p>'
            % (u['position'], int(u['points'] or 0), exam_txt))
    html = (head +
            '<form class="card form" method="post"><h3>提交申请</h3>'
            '<label>申请职位<select name="position" required><option value="">选择职位</option>' + opts + '</select></label>'
            '<label>申请理由<textarea name="reason" rows="3" maxlength="300" placeholder="简单说明一下"></textarea></label>'
            '<button class="btn" type="submit">提交申请</button></form>'
            '<div class="card"><h3>我的申请记录</h3><table class="tbl"><thead><tr><th>时间</th><th>职位</th><th>状态</th><th>理由</th></tr></thead><tbody>'
            + rhtml + '</tbody></table></div>')
    return render(html, '晋升申请')


@app.route('/admin/apply/<int:aid>/<action>', methods=['POST'])
@admin_required
def admin_apply(aid, action):
    if action not in ('approve', 'reject'):
        return redirect(url_for('admin_page'))
    db = get_db()
    a = db.execute('SELECT a.*, u.username FROM applications a LEFT JOIN users u ON u.id=a.user_id WHERE a.id=?',
                   (aid,)).fetchone()
    if not a:
        flash('申请不存在', 'warn')
    elif a['status'] != '待审核':
        flash('该申请已处理', 'warn')
    elif action == 'approve':
        db.execute("UPDATE applications SET status='已通过', reviewed_at=? WHERE id=?", (now_str(), aid))
        db.execute('UPDATE users SET position=? WHERE id=?', (a['position'], a['user_id']))
        notify(a['user_id'], '你的职位晋升申请（%s）已通过' % a['position'], '/apply')
        admin_log('通过晋升申请：%s' % a['position'], a['username'] if 'username' in a.keys() else a['user_id'])
        db.commit()
        flash('已通过 %s 的 %s 申请' % (a['username'], a['position']), 'ok')
        try:
            _send_application_result(a['user_id'], '晋升申请', a['position'], True, '/apply')
        except Exception:
            pass
    else:
        db.execute("UPDATE applications SET status='已拒绝', reviewed_at=? WHERE id=?", (now_str(), aid))
        notify(a['user_id'], '你的职位晋升申请（%s）未通过' % a['position'], '/apply')
        admin_log('拒绝晋升申请：%s' % a['position'], a['user_id'])
        db.commit()
        flash('已拒绝该申请', 'ok')
        try:
            _send_application_result(a['user_id'], '晋升申请', a['position'], False, '/apply')
        except Exception:
            pass
    return redirect(url_for('admin_page'))


def _staff_admin_ids():
    db = get_db()
    return [r['id'] for r in db.execute("SELECT id FROM users WHERE is_admin=1 OR role IN ('董事长','副董事长','管理员')").fetchall()]


def _staff_send_invite(row):
    link = SITE_URL + '/staff/interview/' + (row['token'] or '')
    body = ('<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你好 %s：</p>'
            '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">我们已收到你的职员申请，想约你做一次线上面试。以下两个时间请任选一个方便的：</p>'
            '<p style="margin:0 0 12px;font-size:15px;line-height:1.8"><b>1.</b> %s<br><b>2.</b> %s</p>'
            '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">请点击下面的按钮选择面试时间；面试完成后我们才会给出审核结论，感谢你的耐心配合。</p>'
            % (esc_html(row['username'] or ''), esc_html(row['slot1'] or ''), esc_html(row['slot2'] or '')))
    return _send_email_to_user(row['user_id'], '职员申请面试邀请', '职员申请面试邀请', body,
                               link, '选择面试时间')


@app.route('/staff-apply', methods=['GET', 'POST'])
@login_required
def staff_apply_page():
    db = get_db(); u = current_user()
    if request.method == 'POST':
        pos = (request.form.get('position') or '').strip()
        reason = (request.form.get('reason') or '').strip()[:500]
        if pos not in STAFF_POSITIONS:
            flash('请选择要申请的职员岗位', 'warn')
        elif db.execute("SELECT 1 FROM staff_applications WHERE user_id=? AND status IN ('待审核','已邀请面试','已确认面试')", (u['id'],)).fetchone():
            flash('你已有进行中的职员申请，请等待管理员处理', 'warn')
        else:
            db.execute('INSERT INTO staff_applications(user_id,position,reason,status,created_at) VALUES(?,?,?,?,?)',
                       (u['id'], pos, reason, '待审核', now_str()))
            db.commit()
            for aid in _staff_admin_ids():
                notify(aid, '新的职员申请：%s 申请 %s' % (u['username'], pos), '/admin/staff')
            flash('职员申请已提交，请等待管理员安排面试', 'ok')
        return redirect(url_for('staff_apply_page'))
    email_note = ('' if _user_email_address(u['id']) else
                  '<div class="card"><p class="muted">当前账号未绑定可用邮箱，面试邀请邮件可能收不到，请先到个人中心修改邮箱。</p></div>')
    rows = db.execute('SELECT * FROM staff_applications WHERE user_id=? ORDER BY id DESC LIMIT 20', (u['id'],)).fetchall()
    items = []
    for a in rows:
        extra = ''
        if a['chosen_time']:
            extra = '<div class="muted">已选面试时间：%s</div>' % esc_html(a['chosen_time'])
        if a['token'] and a['status'] in ('已邀请面试', '已确认面试'):
            extra += '<div style="margin-top:6px"><a class="btn small" href="/staff/interview/%s">查看 / 选择面试时间</a></div>' % esc_html(a['token'])
        items.append('<div class="task"><div class="muted">%s ｜ 申请：%s ｜ 状态：%s</div><div>%s</div>%s</div>'
                     % ((a['created_at'] or '')[:16], esc_html(a['position']), esc_html(a['status']),
                        esc_html(a['reason'] or '（未填写理由）'), extra))
    opts = ''.join('<option value="%s">%s</option>' % (esc_html(x), esc_html(x)) for x in STAFF_POSITIONS)
    html = ('<h2 class="pagetitle">职员申请</h2><p class="pagesub">申请加入 CHYFLY 职员团队；管理员审核后会通过邮件约你线上面试。</p>'
            + email_note +
            '<form class="card form" method="post"><h3>提交申请</h3>'
            '<label>申请岗位<select name="position" required><option value="">选择岗位</option>' + opts + '</select></label>'
            '<label>申请理由<textarea name="reason" rows="4" maxlength="500" placeholder="简单说明你的经验、可面试时间和意向"></textarea></label>'
            '<p class="muted" style="font-size:12px">提交后管理员会安排两个面试时间，并通过邮箱发送面试邀请；请留意邮件。</p>'
            '<button class="btn" type="submit">提交职员申请</button></form>'
            '<div class="card"><h3>我的申请</h3>' + (''.join(items) or '<p class="muted">还没有职员申请</p>') + '</div>'
            '<p><a class="btn ghost" href="/profile">← 返回个人中心</a></p>')
    return render(html, '职员申请')


@app.route('/staff/interview/<token>', methods=['GET', 'POST'])
def staff_interview_page(token):
    db = get_db()
    a = db.execute('SELECT s.*, u.username FROM staff_applications s LEFT JOIN users u ON u.id=s.user_id WHERE s.token=?',
                   (token,)).fetchone()
    if not a:
        return render('<div class="card"><h2>面试邀请不存在</h2><p class="muted">请检查邮件链接，或联系管理员。</p></div>', '面试邀请')
    u = current_user()
    if u and u['id'] != a['user_id']:
        flash('该面试邀请不属于当前账号', 'warn')
        return redirect(url_for('staff_apply_page'))
    if request.method == 'POST':
        choice = (request.form.get('time') or '').strip()
        if a['status'] in ('已通过', '未通过'):
            flash('该申请已结束，不能再修改面试时间', 'warn')
        elif choice not in (a['slot1'], a['slot2']) or not choice:
            flash('请选择面试邀请中的时间', 'warn')
        else:
            db.execute("UPDATE staff_applications SET chosen_time=?, status='已确认面试', chosen_at=? WHERE id=?",
                       (choice, now_str(), a['id']))
            db.commit()
            notify(a['user_id'], '你已确认职员面试时间：%s' % choice, '/staff-apply')
            body = ('<p style="margin:0 0 12px;font-size:15px;line-height:1.6">你好：</p>'
                    '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">我们已收到你选择的面试时间：<b>%s</b>。</p>'
                    '<p style="margin:0 0 12px;font-size:15px;line-height:1.6">请在约定时间参加线上职员面试；面试完成后管理员会给出审核结论。</p>'
                    % esc_html(choice))
            try:
                _send_email_to_user(a['user_id'], '面试时间已确认', '面试时间已确认', body,
                                    SITE_URL + '/staff-apply', '查看申请')
            except Exception:
                pass
            flash('已选择面试时间：%s' % choice, 'ok')
            return redirect(url_for('staff_interview_page', token=token))
    if a['status'] in ('已通过', '未通过'):
        body = ('<div class="card"><h2>职员面试</h2><p>岗位：%s</p><p>状态：<b>%s</b></p>'
                '<p class="muted">%s</p><p><a class="btn ghost" href="/staff-apply">返回职员申请</a></p></div>'
                % (esc_html(a['position']), esc_html(a['status']),
                   '面试结果已通过，欢迎加入 CHYFLY。' if a['status'] == '已通过' else '很遗憾，本次面试未通过。'))
        return render(body, '面试邀请')
    if not a['slot1'] or not a['slot2'] or a['status'] not in ('已邀请面试', '已确认面试'):
        body = ('<div class="card"><h2>职员申请</h2><p>岗位：%s</p><p>状态：%s</p>'
                '<p class="muted">管理员还在审核你的申请；安排面试后，这里会出现可选择的时间。</p>'
                '<p><a class="btn ghost" href="/staff-apply">返回职员申请</a></p></div>'
                % (esc_html(a['position']), esc_html(a['status'])))
        return render(body, '面试邀请')
    opts = ''.join('<option value="%s"%s>%s</option>' % (esc_html(x), ' selected' if a['chosen_time'] == x else '', esc_html(x))
                   for x in (a['slot1'], a['slot2']) if x)
    chosen = ('<p class="muted">你已选择：%s，可重新选择。</p>' % esc_html(a['chosen_time'])) if a['chosen_time'] else ''
    body = ('<div class="card form"><h2>职员面试</h2><p>岗位：%s</p>%s'
            '<form method="post"><label>选择面试时间<select name="time" required><option value="">选择时间</option>%s</select></label>'
            '<button class="btn" type="submit">确认面试时间</button></form>'
            '<p><a class="btn ghost" href="/staff-apply">← 返回职员申请</a></p></div>'
            % (esc_html(a['position']), chosen, opts))
    return render(body, '面试邀请')


@app.route('/admin/staff')
@admin_required
def admin_staff_page():
    db = get_db()
    rows = db.execute('SELECT s.*, u.username, u.email FROM staff_applications s LEFT JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 100').fetchall()
    items = []
    for a in rows:
        status = a['status'] or '待审核'
        info = ('<div class="muted">%s ｜ %s ｜ %s ｜ %s</div>'
                '<div><b>%s</b>：%s</div>'
                % ((a['created_at'] or '')[:16], esc_html(a['username'] or '—'), esc_html(a['position']),
                   esc_html(status), esc_html(a['username'] or '—'), esc_html(a['reason'] or '（未填写理由）')))
        if a['chosen_time']:
            info += '<div><b>已选面试时间：</b>%s</div>' % esc_html(a['chosen_time'])
        form = ''
        if status not in ('已通过', '未通过'):
            form = ('<form method="post" action="/admin/staff/%d/invite" class="row2" style="margin-top:8px">'
                    '<label>面试时间 1<input name="slot1" value="%s" placeholder="2026-12-31 21:00"></label>'
                    '<label>面试时间 2<input name="slot2" value="%s" placeholder="2026-12-31 22:00"></label>'
                    '<button class="btn small" type="submit">发送 / 更新面试邀请</button></form>'
                    % (a['id'], esc_html(a['slot1'] or ''), esc_html(a['slot2'] or '')))
        if status in ('已邀请面试', '已确认面试'):
            form += ('<div class="actions"><form method="post" action="/admin/staff/%d/approve" style="display:inline">'
                     '<button class="btn small" type="submit">面试通过</button></form>'
                     '<form method="post" action="/admin/staff/%d/reject" style="display:inline">'
                     '<button class="btn small danger" type="submit">面试未通过</button></form></div>' % (a['id'], a['id']))
        items.append('<div class="task">' + info + form + '</div>')
    html = ('<h2 class="pagetitle">职员申请与面试</h2><p class="pagesub">审核职员申请、安排两个面试时间并发送邀请邮件；面试后给出审核结论。</p>'
            + (''.join(items) or '<div class="card"><p class="muted">暂无职员申请</p></div>')
            + '<p><a class="btn ghost" href="/admin">← 返回管理后台</a></p>')
    return render(html, '职员申请与面试')


@app.route('/admin/staff/<int:aid>/invite', methods=['POST'])
@admin_required
def admin_staff_invite(aid):
    db = get_db()
    a = db.execute('SELECT s.*, u.username, u.email FROM staff_applications s LEFT JOIN users u ON u.id=s.user_id WHERE s.id=?',
                   (aid,)).fetchone()
    slot1 = (request.form.get('slot1') or '').strip()[:60]
    slot2 = (request.form.get('slot2') or '').strip()[:60]
    if not a:
        flash('申请不存在', 'warn')
    elif a['status'] in ('已通过', '未通过'):
        flash('该申请已结束', 'warn')
    elif not slot1 or not slot2:
        flash('请填写两个面试时间', 'warn')
    elif slot1 == slot2:
        flash('两个面试时间不能相同', 'warn')
    else:
        token = a['token'] or secrets.token_urlsafe(18)
        db.execute("UPDATE staff_applications SET slot1=?,slot2=?,token=?,status='已邀请面试',invited_at=?,chosen_time=NULL,chosen_at=NULL WHERE id=?",
                   (slot1, slot2, token, now_str(), aid))
        db.commit()
        a = db.execute('SELECT s.*, u.username, u.email FROM staff_applications s LEFT JOIN users u ON u.id=s.user_id WHERE s.id=?',
                       (aid,)).fetchone()
        notify(a['user_id'], '职员申请已安排面试：%s / %s' % (slot1, slot2), '/staff-apply')
        ok, msg = _staff_send_invite(a)
        if ok:
            flash('面试邀请已发送', 'ok')
        else:
            flash('面试时间已保存，但邀请邮件未发送：%s' % msg, 'warn')
        admin_log('发送职员面试邀请', a['username'] or aid)
    return redirect(url_for('admin_staff_page'))


@app.route('/admin/staff/<int:aid>/<action>', methods=['POST'])
@admin_required
def admin_staff_result(aid, action):
    if action not in ('approve', 'reject'):
        return redirect(url_for('admin_staff_page'))
    db = get_db()
    a = db.execute('SELECT s.*, u.username, u.email FROM staff_applications s LEFT JOIN users u ON u.id=s.user_id WHERE s.id=?',
                   (aid,)).fetchone()
    if not a:
        flash('申请不存在', 'warn')
    elif a['status'] in ('已通过', '未通过'):
        flash('该申请已处理', 'warn')
    else:
        approved = action == 'approve'
        db.execute('UPDATE staff_applications SET status=?,reviewed_at=?,reviewed_by=? WHERE id=?',
                   ('已通过' if approved else '未通过', now_str(), session.get('uid'), aid))
        db.commit()
        notify(a['user_id'], '你的职员申请（%s）%s' % (a['position'], '已通过' if approved else '未通过'), '/staff-apply')
        try:
            _send_application_result(a['user_id'], '职员申请', a['position'], approved, '/staff-apply')
        except Exception:
            pass
        admin_log(('通过' if approved else '拒绝') + '职员申请：%s' % a['position'], a['username'] or aid)
        flash('已更新面试结论', 'ok')
    return redirect(url_for('admin_staff_page'))


@app.route('/posts/<int:pid>')
def post_detail(pid):
    db = get_db()
    u = current_user()
    p = db.execute('SELECT p.*, u.username FROM posts p LEFT JOIN users u ON u.id=p.author_id WHERE p.id=?',
                   (pid,)).fetchone()
    if not p:
        flash('内容不存在', 'warn')
        return redirect(url_for('home'))
    db.execute('UPDATE posts SET views=COALESCE(views,0)+1 WHERE id=?', (pid,))
    db.commit()
    p = db.execute('SELECT p.*, u.username FROM posts p LEFT JOIN users u ON u.id=p.author_id WHERE p.id=?',
                   (pid,)).fetchone()
    likes = db.execute('SELECT COUNT(*) c FROM post_likes WHERE post_id=?', (pid,)).fetchone()['c']
    mine = u and db.execute('SELECT 1 FROM post_likes WHERE post_id=? AND user_id=?',
                            (pid, u['id'])).fetchone() is not None
    cmts = db.execute('SELECT c.*, u.username FROM post_comments c LEFT JOIN users u ON u.id=c.user_id'
                      ' WHERE c.post_id=? ORDER BY c.id', (pid,)).fetchall()
    chtml = render_post_comments(p, cmts, u) or '<div class="muted">暂无评论</div>'
    if u:
        like_btn = ('<form method="post" action="/posts/%d/like" style="display:inline"><input type="hidden" name="next" value="detail">'
                    '<button class="like %s" type="submit">👍 %d</button></form>' % (pid, 'on' if mine else '', likes))
        form = ('<form method="post" action="/posts/%d/comment" style="margin-top:8px"><input type="hidden" name="next" value="detail">'
                '<input name="content" placeholder="写评论…" required><button class="btn small" type="submit">评论</button></form>' % pid)
    else:
        like_btn = '<span class="like">👍 %d</span>' % likes
        form = ''
    if u:
        isf = db.execute('SELECT 1 FROM post_favorites WHERE post_id=? AND user_id=?', (pid, u['id'])).fetchone() is not None
        like_btn += (' <form method="post" action="/posts/%d/fav" style="display:inline"><button class="like %s" type="submit">★ %s</button></form>'
                     % (pid, 'on' if isf else '', '已收藏' if isf else '收藏'))
    like_btn += ' <a class="btn small ghost" href="/posts/%d/likes">点赞名单</a>' % pid
    kind_label = '公告' if p['kind'] == 'announcement' else '游戏更新通知'
    back = '/announcements' if p['kind'] == 'announcement' else '/updates'
    html = ('<h2 class="pagetitle">%s</h2>'
            '<div class="post"><div class="postmeta">%s · 发布者 %s · %s · 阅读 %d</div>'
            '<div>%s</div><div class="actions">%s</div>'
            '<div class="comments">%s%s</div></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="%s">← 返回%s</a> <a class="btn small ghost" href="/report?kind=post&id=%d">举报</a>%s</div>'
            % (esc_html(p['title']), kind_label, esc_html(p['username'] or '管理员'), p['created_at'],
               p['views'] or 0, md_basic(p['body']), like_btn, chtml, form, back, kind_label, pid,
               (' <a class="btn small ghost" href="/posts/%d/edit">编辑</a> <form method="post" action="/posts/%d/delete" style="display:inline" onsubmit="return confirm(\'删除这条内容？\')"><button class="btn small danger" type="submit">删除</button></form>' % (pid, pid)) if (u and is_manager(u)) else ''))
    return render(html, p['title'])


@app.route('/posts/<int:pid>/pin', methods=['POST'])
def post_pin(pid):
    u = current_user()
    if not is_admin_user(u):
        flash('只有管理员可以置顶', 'warn')
        return redirect(url_for('home'))
    db = get_db()
    p = db.execute('SELECT kind, pinned FROM posts WHERE id=?', (pid,)).fetchone()
    if p:
        db.execute('UPDATE posts SET pinned=? WHERE id=?', (0 if p['pinned'] else 1, pid))
        db.commit()
        flash('已更新置顶状态', 'ok')
        return redirect(url_for('announcements_page' if p['kind'] == 'announcement' else 'updates_page'))
    return redirect(url_for('home'))


@app.route('/forum/<int:tid>/like', methods=['POST'])
@login_required
def forum_like(tid):
    db = get_db()
    u = current_user()
    if not db.execute('SELECT 1 FROM forum_threads WHERE id=?', (tid,)).fetchone():
        flash('帖子不存在', 'warn')
        return redirect(url_for('forum_page'))
    ex = db.execute('SELECT 1 FROM forum_likes WHERE thread_id=? AND user_id=?', (tid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM forum_likes WHERE thread_id=? AND user_id=?', (tid, u['id']))
    else:
        db.execute('INSERT INTO forum_likes(thread_id,user_id,created_at) VALUES(?,?,?)', (tid, u['id'], now_str()))
    db.commit()
    return redirect(url_for('forum_thread', tid=tid))


@app.route('/forum/<int:tid>/delete', methods=['POST'])
def forum_delete(tid):
    db = get_db()
    u = current_user()
    t = db.execute('SELECT * FROM forum_threads WHERE id=?', (tid,)).fetchone()
    if not t:
        flash('帖子不存在', 'warn')
        return redirect(url_for('forum_page'))
    if not u or not (u['id'] == t['user_id'] or is_manager(u)):
        flash('无权删除该帖子', 'warn')
        return redirect(url_for('forum_thread', tid=tid))
    db.execute('DELETE FROM forum_replies WHERE thread_id=?', (tid,))
    db.execute('DELETE FROM forum_likes WHERE thread_id=?', (tid,))
    db.execute('DELETE FROM forum_threads WHERE id=?', (tid,))
    db.commit()
    flash('帖子已删除', 'ok')
    return redirect(url_for('forum_page'))


@app.route('/liveries/<int:lid>/fav', methods=['POST'])
@login_required
def livery_fav(lid):
    db = get_db()
    u = current_user()
    if not db.execute('SELECT 1 FROM liveries WHERE id=?', (lid,)).fetchone():
        flash('涂装不存在', 'warn')
        return redirect(url_for('liveries_page'))
    ex = db.execute('SELECT 1 FROM livery_favorites WHERE livery_id=? AND user_id=?', (lid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM livery_favorites WHERE livery_id=? AND user_id=?', (lid, u['id']))
    else:
        db.execute('INSERT INTO livery_favorites(livery_id,user_id,created_at) VALUES(?,?,?)', (lid, u['id'], now_str()))
    db.commit()
    return redirect(url_for('liveries_page'))


@app.route('/liveries/<int:lid>/delete', methods=['POST'])
def livery_delete(lid):
    db = get_db()
    u = current_user()
    l = db.execute('SELECT * FROM liveries WHERE id=?', (lid,)).fetchone()
    if not l:
        flash('涂装不存在', 'warn')
        return redirect(url_for('liveries_page'))
    if not u or not (u['id'] == l['user_id'] or is_manager(u)):
        flash('无权删除这件涂装', 'warn')
        return redirect(url_for('liveries_page'))
    db.execute('DELETE FROM livery_likes WHERE livery_id=?', (lid,))
    db.execute('DELETE FROM livery_comments WHERE livery_id=?', (lid,))
    db.execute('DELETE FROM livery_favorites WHERE livery_id=?', (lid,))
    db.execute('DELETE FROM liveries WHERE id=?', (lid,))
    db.commit()
    try:
        fp = os.path.join(UPLOAD_DIR, l['image'] or '')
        if l['image'] and os.path.isfile(fp):
            os.remove(fp)
    except Exception:
        pass
    flash('涂装已删除', 'ok')
    return redirect(url_for('liveries_page'))


@app.route('/flights/<int:fid>/delete', methods=['POST'])
@login_required
def flight_delete(fid):
    db = get_db()
    u = current_user()
    f = db.execute('SELECT * FROM flights WHERE id=? AND user_id=?', (fid, u['id'])).fetchone()
    if not f:
        flash('记录不存在', 'warn')
    else:
        earned = 5 + (f['duration_min'] // 30) * 2
        db.execute('DELETE FROM flights WHERE id=?', (fid,))
        add_points(u['id'], -earned, '删除飞行记录')
        db.commit()
        flash('飞行记录已删除（扣回 %d 积分）' % earned, 'ok')
    return redirect(url_for('flights_page'))


@app.route('/metardec')
def metardec_page():
    html = (
        '<h2 class="pagetitle">METAR 解码器</h2>'
        '<p class="pagesub">把 METAR 报文翻译成可读的气象字段</p>'
        '<div class="card form"><h3>输入 METAR</h3>'
        '<label>METAR 报文<textarea id="mdInput" rows="2" placeholder="如 METAR ZBAA 281430Z VRB01MPS CAVOK M04/M12 Q1027 NOSIG"></textarea></label>'
        '<div class="actions"><button class="btn" id="mdDecode" type="button">解码</button>'
        '<button class="btn ghost" id="mdExample" type="button">填入示例</button></div></div>'
        '<div id="mdResult"></div>'
        '<script>'
    )
    js = r"""
var $=function(id){return document.getElementById(id);};
function _temp(x){ if(!x) return null; var neg=x.charAt(0)==='M'; var v=Number(neg?x.slice(1):x); return neg?-v:v; }
function decodeMetar(){
  var raw=($('mdInput').value||'').toUpperCase().trim();
  var box=$('mdResult');
  if(!raw){ box.innerHTML='<div class="card"><p class="muted">请输入 METAR 报文</p></div>'; return; }
  var tk=raw.split(/\s+/);
  var station='', time='', wind=null, vis='', clouds=[], temp=null, dew=null, qnh='', wx=[], remark='';
  var i,t,m;
  if(/^[A-Z]{4}$/.test(tk[0])) station=tk[0];
  for(i=0;i<tk.length;i++){
    t=tk[i];
    if(/^\d{6}Z$/.test(t)){ time=t; continue; }
    if((m=t.match(/^(\d{3}|VRB)(\d{2,3})(?:G(\d{2,3}))?(KT|MPS)$/))){
      wind={dir:m[1],spd:Number(m[2]),gust:m[3]?Number(m[3]):0,unit:m[4]==='MPS'?'m/s':'kt'}; continue;
    }
    if(t==='CAVOK'){ vis='CAVOK（能见度≥10 km，无重要天气）'; continue; }
    if(/^\d{4}$/.test(t) && !vis){ var vv=Number(t); vis=(vv===9999?'大于 10 km':vv+' m'); continue; }
    if(/^(FEW|SCT|BKN|OVC)\d{3}/.test(t)){
      m=t.match(/^(FEW|SCT|BKN|OVC)(\d{3})/); clouds.push(m[1]+' '+Number(m[2])*100+' ft'); continue;
    }
    if(t==='NSC'||t==='NCD'||t==='SKC'||t==='CLR'){ clouds.push('无重要云层'); continue; }
    if((m=t.match(/^(M?\d{2})\/(M?\d{2})$/))){ temp=_temp(m[1]); dew=_temp(m[2]); continue; }
    if((m=t.match(/^Q(\d{4})$/))){ qnh=m[1]+' hPa'; continue; }
    if((m=t.match(/^A(\d{4})$/))){ qnh=(Number(m[1])/100).toFixed(2)+' inHg'; continue; }
    if(t==='RMK'){ remark=tk.slice(i+1).join(' '); break; }
    if(/^[-+]?(TS|SH|FZ)?(DZ|RA|SN|SG|IC|PL|GR|GS|UP|BR|FG|FU|VA|DU|SA|HZ|PY|PO|SQ|FC|SS|DS)+$/.test(t)){ wx.push(t); continue; }
  }
  var dirs=['北','东北','东','东南','南','西南','西','西北'];
  var wtext='--';
  if(wind){
    var d=wind.dir==='VRB'?'不定向':(wind.dir+'° '+dirs[Math.round((Number(wind.dir)%360)/45)%8]);
    wtext=d+' '+wind.spd+' '+wind.unit+(wind.gust?('（阵风 '+wind.gust+'）'):'');
  }
  var ttext=temp===null?'--':(temp+' °C');
  var dtext=dew===null?'--':(dew+' °C');
  if(temp!==null && dew!==null) dtext+='（露点差 '+(temp-dew)+'°C）';
  var ctext=clouds.length?clouds.join('，'):'--（报文未给云层）';
  var wxtxt=wx.length?wx.join(' '):'无明显天气现象';
  box.innerHTML='<div class="card"><h3>'+station+' 解码结果</h3><div class="kvgrid">'+
    '<div class="kv"><span>机场</span><b>'+station+'</b></div>'+
    '<div class="kv"><span>观测时间（UTC）</span><b>'+time+'</b></div>'+
    '<div class="kv"><span>风</span><b>'+wtext+'</b></div>'+
    '<div class="kv"><span>能见度</span><b>'+vis+'</b></div>'+
    '<div class="kv"><span>云况</span><b>'+ctext+'</b></div>'+
    '<div class="kv"><span>温度 / 露点</span><b>'+ttext+' / '+dtext+'</b></div>'+
    '<div class="kv"><span>气压</span><b>'+qnh+'</b></div>'+
    '<div class="kv"><span>天气现象</span><b>'+wxtxt+'</b></div>'+
    '</div>'+(remark?('<p class="muted" style="margin-top:10px;font-size:12.5px">备注：'+remark+'</p>'):'')+
    '<p class="muted" style="margin-top:10px;font-size:12px">解码结果仅供参考。</p></div>';
}
$('mdDecode').onclick=decodeMetar;
$('mdExample').onclick=function(){ $('mdInput').value='METAR ZBAA 281430Z VRB01MPS CAVOK M04/M12 Q1027 NOSIG'; decodeMetar(); };
</script>
"""
    return render(html + js, 'METAR 解码')


@app.route('/eta')
def eta_page():
    zones = [('北京 / 武汉', 'Asia/Shanghai'), ('东京', 'Asia/Tokyo'), ('悉尼', 'Australia/Sydney'),
             ('洛杉矶', 'America/Los_Angeles'), ('纽约', 'America/New_York'), ('UTC', 'Etc/UTC')]
    zopts = ''.join('<option value="%s">%s</option>' % (tz, name) for name, tz in zones)
    html = (
        '<h2 class="pagetitle">预达时间 / 时区换算</h2>'
        '<p class="pagesub">起飞机场按 UTC 填写，换算到达时间和各地当地时间</p>'
        '<div class="card form"><h3>飞行预达时间</h3>'
        '<div class="row2"><label>起飞时间（UTC）<input id="etaDep" type="datetime-local"></label>'
        '<label>目的地时区<select id="etaTz">' + zopts + '</select></label></div>'
        '<div class="row2"><label>飞行时长（小时）<input id="etaH" type="number" value="2"></label>'
        '<label>飞行时长（分钟）<input id="etaM" type="number" value="30"></label></div>'
        '<button class="btn" id="etaCalc" type="button">计算</button></div>'
        '<div id="etaResult"></div>'
        '<div class="card form"><h3>UTC 时间换算</h3>'
        '<label>UTC 时间<input id="etaUtc" type="datetime-local"></label>'
        '<div id="etaZones"></div></div>'
        '<script>'
    )
    js = r"""
var $=function(id){return document.getElementById(id);};
var ZONES=[['北京 / 武汉','Asia/Shanghai'],['东京','Asia/Tokyo'],['悉尼','Australia/Sydney'],['洛杉矶','America/Los_Angeles'],['纽约','America/New_York'],['UTC','Etc/UTC']];
function fmt(ms,tz){
  return new Date(ms).toLocaleString('zh-CN',{timeZone:tz,hour12:false,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
}
function calcEta(){
  var ds=$('etaDep').value;
  if(!ds){ $('etaResult').innerHTML='<div class="card"><p class="muted">请填写起飞时间（UTC）</p></div>'; return; }
  var dep=new Date(ds+(ds.length===16?':00Z':'Z')).getTime();
  var h=Number($('etaH').value)||0, m=Number($('etaM').value)||0;
  var arr=dep+(h*60+m)*60000;
  var tz=$('etaTz').value;
  $('etaResult').innerHTML='<div class="card"><h3>到达时间</h3><div class="kvgrid">'+
    '<div class="kv"><span>起飞（UTC）</span><b>'+fmt(dep,'Etc/UTC')+'</b></div>'+
    '<div class="kv"><span>到达（UTC）</span><b>'+fmt(arr,'Etc/UTC')+'</b></div>'+
    '<div class="kv"><span>到达（目的地当地时间）</span><b>'+fmt(arr,tz)+'</b></div>'+
    '<div class="kv"><span>飞行时长</span><b>'+(h*60+m)+' 分钟</b></div></div></div>';
}
function calcZones(){
  var ds=$('etaUtc').value;
  if(!ds){ $('etaZones').innerHTML='<p class="muted">填写时间后显示各地时间</p>'; return; }
  var ms=new Date(ds+(ds.length===16?':00Z':'Z')).getTime();
  $('etaZones').innerHTML='<div class="kvgrid">'+ZONES.map(function(z){
    return '<div class="kv"><span>'+z[0]+'</span><b>'+fmt(ms,z[1])+'</b></div>';
  }).join('')+'</div>';
}
function nowUtc(){
  var d=new Date(); var s=d.getUTCFullYear()+'-'+('0'+(d.getUTCMonth()+1)).slice(-2)+'-'+('0'+d.getUTCDate()).slice(-2)+'T'+('0'+d.getUTCHours()).slice(-2)+':'+('0'+d.getUTCMinutes()).slice(-2);
  $('etaDep').value=s; $('etaUtc').value=s; calcEta(); calcZones();
}
$('etaCalc').onclick=calcEta; $('etaUtc').oninput=calcZones;
nowUtc();
</script>
"""
    return render(html + js, '预达时间')


@app.route('/topclimb')
def topclimb_page():
    html = (
        '<h2 class="pagetitle">爬升顶点计算器</h2>'
        '<p class="pagesub">估算爬升时间、水平距离与平均爬升梯度</p>'
        '<div class="card form"><h3>参数</h3>'
        '<div class="row2"><label>起始高度（英尺）<input id="tcStart" type="number" value="0"></label>'
        '<label>巡航高度（英尺）<input id="tcCruise" type="number" value="35000"></label></div>'
        '<div class="row2"><label>平均爬升率（英尺/分钟）<input id="tcRate" type="number" value="1800"></label>'
        '<label>平均地速（节）<input id="tcGs" type="number" value="300"></label></div>'
        '<button class="btn" id="tcCalc" type="button">计算</button></div>'
        '<div id="tcResult"></div>'
        '<script>'
    )
    js = r"""
var $=function(id){return document.getElementById(id);};
function calc(){
  var s=Number($('tcStart').value)||0, c=Number($('tcCruise').value)||0;
  var rate=Number($('tcRate').value)||0, gs=Number($('tcGs').value)||0;
  var delta=c-s;
  if(delta<=0){ $('tcResult').innerHTML='<div class="card"><p class="muted">巡航高度需大于起始高度</p></div>'; return; }
  if(rate<=0){ $('tcResult').innerHTML='<div class="card"><p class="muted">请填写正确的爬升率</p></div>'; return; }
  var timeMin=delta/rate;
  var dist=gs*timeMin/60;
  var grad=dist>0?delta/dist:0;
  var pct=dist>0?(delta/(dist*6076)*100):0;
  $('tcResult').innerHTML='<div class="card"><h3>爬升计划</h3><div class="kvgrid">'+
    '<div class="kv"><span>高度差</span><b>'+delta+' ft</b></div>'+
    '<div class="kv"><span>爬升时间</span><b>约 '+timeMin.toFixed(1)+' 分钟</b></div>'+
    '<div class="kv"><span>水平距离</span><b>约 '+dist.toFixed(1)+' NM（'+(dist*1.852).toFixed(0)+' km）</b></div>'+
    '<div class="kv"><span>平均爬升梯度</span><b>'+Math.round(grad)+' ft/NM（'+pct.toFixed(1)+'%）</b></div></div>'+
    '<p class="muted" style="margin-top:10px;font-size:12.5px">简化估算，实际以机型性能与管制指令为准。</p></div>';
}
$('tcCalc').onclick=calc; calc();
</script>
"""
    return render(html + js, '爬升顶点')


@app.route('/phrases')
def phrases_page():
    groups = [
        ('地面滑行', [
            ('武汉地面，CHY123，A320，请求从 04 号停机位滑行至 04L 跑道。', 'Wuhan Ground, CHY123, A320, request taxi from stand 04 to runway 04L.'),
            ('沿 A 滑行道滑行，在 B 滑行道等待。', 'Taxi via taxiway A, hold short of taxiway B.'),
            ('注意，你前方有一架飞机。', 'Caution, traffic ahead.'),
            ('跑道外等待。', 'Hold short of runway.'),
        ]),
        ('起飞', [
            ('武汉塔台，CHY123，04L 跑道，等待起飞。', 'Wuhan Tower, CHY123, runway 04L, holding for departure.'),
            ('04L 跑道，可以起飞，风向 040 风速 5 节。', 'Runway 04L, cleared for takeoff, wind 040 at 5.'),
            ('CHY123，起飞后左转航向 270，上升到 3000 米。', 'CHY123, after departure turn left heading 270, climb to 3000 meters.'),
        ]),
        ('进近', [
            ('武汉进近，CHY123，请求 04L 跑道 ILS 进近。', 'Wuhan Approach, CHY123, request ILS approach runway 04L.'),
            ('CHY123，可以截获 Localizer，航向 040。', 'CHY123, cleared to intercept the localizer, heading 040.'),
            ('保持 180 节，每 5 秒报告一次高度。', 'Maintain 180 knots, report altitude every 5 seconds.'),
        ]),
        ('着陆 / 复飞', [
            ('塔台，CHY123，建立 04L 跑道五边。', 'Tower, CHY123, established final runway 04L.'),
            ('CHY123，04L 跑道，可以落地，风向 040 风速 5 节。', 'CHY123, runway 04L, cleared to land, wind 040 at 5.'),
            ('CHY123，复飞。', 'CHY123, go around.'),
            ('复飞后加入标准等待航线，修正海压 1013。', 'After go-around join the holding pattern, QNH 1013.'),
        ]),
    ]
    html = ['<h2 class="pagetitle">陆空通话短语</h2>',
            '<p class="pagesub">标准陆空对话教学（专业版）· 中英对照</p>',
            '<div class="card"><p class="muted">' + esc_html(LK_INTRO) + '</p>',
            '<p class="muted" style="font-size:12.5px"><span class="lkspk p">P</span> 飞行员（Pilot） ｜ '
            '<span class="lkspk c">C</span> 管制员（Controller）</p>',
            '<p class="muted" style="font-size:12px">内容整理自《标准陆空对话教学（专业版）》（FSAAC / FSA4565）。</p></div>']
    toc = ''.join('<a class="chip" href="#lk%d">%s</a>' % (i + 1, esc_html(sec['title']))
                  for i, sec in enumerate(LK_SECTIONS))
    html.append('<div class="card"><div class="chips">' + toc + '</div></div>')
    for i, sec in enumerate(LK_SECTIONS):
        parts = ['<div class="card" id="lk%d"><h3>%s</h3>' % (i + 1, esc_html(sec['title']))]
        for it in sec['items']:
            if it['t'] == 'sub':
                parts.append('<h4 class="lksub">%s</h4>' % esc_html(it['text']))
            elif it['t'] == 'note':
                parts.append('<div class="lknote">📌 %s</div>' % esc_html(it['text']))
            else:
                spk = '<span class="lkspk p">P</span>' if it['spk'] == 'P' else '<span class="lkspk c">C</span>'
                parts.append('<div class="lkline">%s<div class="lkbody"><div class="lkzh">%s</div><div class="lken">%s</div></div></div>'
                             % (spk, esc_html(it.get('zh') or ''), esc_html(it.get('en') or '')))
        parts.append('</div>')
        html.append(''.join(parts))
    lrows = ''.join('<tr><td><b>%s</b></td><td>%s</td><td class="muted">%s</td></tr>'
                    % (esc_html(l['letter']), esc_html(l['name']), esc_html(l['ipa']))
                    for l in LK_LETTERS)
    html.append('<div class="card"><h3>无线电呼号英文字母读音</h3>'
                '<table class="tbl"><thead><tr><th>字母</th><th>读音</th><th>音标</th></tr></thead><tbody>'
                + lrows + '</tbody></table></div>')
    html.append('<h2 class="pagetitle" style="font-size:22px">常用短语速查</h2>')
    for title, rows in groups:
        trs = ''.join('<tr><td>%s</td><td>%s</td></tr>' % (esc_html(a), esc_html(b)) for a, b in rows)
        html.append('<div class="card"><h3>%s</h3><table class="tbl"><thead><tr><th>中文</th><th>English</th></tr></thead><tbody>%s</tbody></table></div>'
                    % (esc_html(title), trs))
    return render(''.join(html), '陆空通话')


QUIZ = [
    {'q': '起飞决断速度的缩写是？', 'opts': ['V1', 'Vr', 'V2', 'Vref'], 'a': 0, 'why': 'V1 是起飞决断速度。'},
    {'q': '飞机的高度通常用哪个单位？', 'opts': ['米', '英尺', '海里', '节'], 'a': 1, 'why': '民航高度通常用英尺（ft）。'},
    {'q': '标准大气压海平面气压约为？', 'opts': ['1000 hPa', '1013.25 hPa', '1024 hPa', '980 hPa'], 'a': 1, 'why': 'ISA 海平面气压为 1013.25 hPa。'},
    {'q': '速度单位“节”等于多少 km/h？', 'opts': ['1 km/h', '1.852 km/h', '0.5 km/h', '3.6 km/h'], 'a': 1, 'why': '1 节（kt）= 1.852 km/h。'},
    {'q': 'METAR 中的 CAVOK 表示？', 'opts': ['能见度很差', '能见度≥10 km 且无重要天气', '跑道关闭', '飞机故障'], 'a': 1, 'why': 'CAVOK 表示 Ceiling And Visibility OK。'},
    {'q': '飞行员说“Positive rate”表示？', 'opts': ['速度达到 V1', '高度在上升', '轮子已经收起', '到达巡航高度'], 'a': 1, 'why': 'Positive rate 表示垂直速度为正，高度在上升。'},
    {'q': '襟翼的主要作用是？', 'opts': ['增加升力（同时增加阻力）', '提供推力', '控制方向', '防止结冰'], 'a': 0, 'why': '襟翼用于增加升力，也增加阻力，常用于起飞和着陆。'},
    {'q': '复飞（Go-around）是什么意思？', 'opts': ['降落失败后再次拉起', '继续滑行', '更改航线', '返回登机口'], 'a': 0, 'why': '复飞是着陆不安全时中断进近再次拉起。'},
    {'q': 'METAR 中的 Q1027 表示？', 'opts': ['能见度 1027 米', '修正海压 1027 hPa', '气温 10.27℃', '风速 10 节'], 'a': 1, 'why': 'Q 后四位是修正海压（hPa）。'},
    {'q': '“Squawk 7000”表示？', 'opts': ['应答机代码设为 7000', '高度升到 7000 米', '速度 7000', '频率 7000'], 'a': 0, 'why': 'Squawk 是设置应答机代码。'},
    {'q': '侧风落地时常用的技巧是？', 'opts': ['蟹形进场 / 侧滑修正', '直接大速度落地', '完全不用修正', '放襟翼复飞'], 'a': 0, 'why': '侧风常见蟹形或侧滑修正，保持跑道中心线。'},
]


@app.route('/quiz')
def quiz_page():
    import json as _json
    db = get_db()
    u = current_user()
    top = db.execute('SELECT u.username, MAX(q.score) AS best FROM quiz_scores q JOIN users u ON u.id=q.user_id'
                     ' GROUP BY q.user_id ORDER BY best DESC, u.id LIMIT 10').fetchall()
    board = ''.join('<tr><td>%d</td><td>%s</td><td><b>%d</b></td></tr>' % (i, esc_html(t['username']), t['best'])
                    for i, t in enumerate(top, 1)) or '<tr><td colspan="3" class="muted">暂无成绩</td></tr>'
    html = ('<h2 class="pagetitle">飞行知识问答</h2>'
            '<p class="pagesub">共 ' + str(len(QUIZ)) + ' 题，看看你能拿多少分</p>'
            '<div id="quizBox"></div>'
            '<div class="actions" style="justify-content:center;margin-bottom:14px">'
            '<button class="btn" id="quizSubmit" type="button">提交答卷</button></div>'
            '<div id="quizResult"></div>'
            '<div class="card"><h3>最高分榜</h3><table class="tbl"><thead><tr><th>名次</th><th>成员</th><th>最高分</th></tr></thead><tbody>'
            + board + '</tbody></table></div>'
            '<script>')
    js = r"""
var QUIZ = """ + _json.dumps(QUIZ, ensure_ascii=False) + r""";
var LOGGED = """ + ('true' if u else 'false') + r""";
var $=function(id){return document.getElementById(id);};
function renderQuiz(){
  $('quizBox').innerHTML=QUIZ.map(function(q,i){
    return '<div class="quizq"><p>'+(i+1)+'. '+q.q+'</p>'+q.opts.map(function(o,j){
      return '<label class="quizopt"><input type="radio" name="q'+i+'" value="'+j+'"> '+o+'</label>';
    }).join('')+'</div>';
  }).join('');
}
$('quizSubmit').onclick=function(){
  var score=0;
  for(var i=0;i<QUIZ.length;i++){
    var sel=document.querySelector('input[name="q'+i+'"]:checked');
    var ok=sel && Number(sel.value)===QUIZ[i].a;
    if(ok) score++;
    var qel=document.querySelectorAll('.quizq')[i];
    qel.innerHTML+='<div style="margin-top:6px;font-size:13px;color:'+(ok?'var(--green)':'var(--red)')+'">'+(ok?'✓ 正确':'✗ 错误')+' — '+QUIZ[i].why+'</div>';
  }
  var total=QUIZ.length;
  var html='<div class="card"><h3>成绩：'+score+' / '+total+'</h3>';
  if(LOGGED){ html+='<p class="muted">成绩已提交到最高分榜。</p>'; }
  else { html+='<p class="muted">登录后可以保存成绩到最高分榜。</p>'; }
  html+='</div>';
  $('quizResult').innerHTML=html;
  if(LOGGED){
    fetch('/quiz/submit', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({score:score,total:total})});
  }
};
renderQuiz();
</script>
"""
    return render(html + js, '飞行问答')


@app.route('/quiz/submit', methods=['POST'])
@login_required
def quiz_submit():
    data = request.get_json(silent=True) or {}
    try:
        score = int(data.get('score', 0))
        total = int(data.get('total', 0))
    except (TypeError, ValueError):
        return jsonify(ok=False)
    total = max(1, min(total, 100))
    score = max(0, min(score, total))
    db = get_db()
    db.execute('INSERT INTO quiz_scores(user_id,score,total,created_at) VALUES(?,?,?,?)',
               (current_user()['id'], score, total, now_str()))
    db.commit()
    return jsonify(ok=True)


@app.route('/seatmap')
def seatmap_page():
    html = (
        '<h2 class="pagetitle">机型座位图</h2>'
        '<p class="pagesub">常见客舱布局示意（点击座位可标记）</p>'
        '<div class="card form"><label>选择机型配置<select id="smType">'
        '<option value="A320 全部飞机">A320</option><option value="A330 全部飞机">A330</option>'
        '<option value="A350-1000">A350-1000</option><option value="B737-800">B737-800</option>'
        '<option value="B777">B777</option><option value="B787-10">B787-10</option>'
        '<option value="B787-9">B787-9</option></select></label></div>'
        '<div id="smInfo" class="muted" style="text-align:center"></div>'
        '<div class="card"><div class="seatwrap" id="smBox"></div></div>'
        '<script>'
    )
    js = r"""
var CFG={
 'A320 全部飞机': {name:'A320', rows:30, layouts:[['A','B','C'],['D','E','F']], exit:[12,13], biz:0},
 'A330 全部飞机': {name:'A330', rows:40, layouts:[['A','C'],['D','E','F','G'],['H','J']], exit:[20,21], biz:0},
 'A350-1000': {name:'A350-1000', rows:40, layouts:[['A','B','C'],['D','E','F'],['G','H','J']], exit:[15,16], biz:3},
 'B737-800': {name:'B737-800', rows:32, layouts:[['A','B','C'],['D','E','F']], exit:[12,13], biz:0},
 'B777': {name:'B777', rows:40, layouts:[['A','B','C'],['D','E','F','G'],['H','J','K']], exit:[20,21], biz:3},
 'B787-10': {name:'B787-10', rows:36, layouts:[['A','B','C'],['D','E','F'],['G','H','J']], exit:[15,16], biz:3},
 'B787-9': {name:'B787-9', rows:32, layouts:[['A','B','C'],['D','E','F'],['G','H','J']], exit:[15,16], biz:3}
};
var $=function(id){return document.getElementById(id);};
function drawSeat(){
  var k=$('smType').value, c=CFG[k], html='';
  for(var r=1;r<=c.rows;r++){
    html+='<div class="seatrow"><span style="width:22px;font-size:11px;color:var(--text-2);text-align:right">'+r+'</span>';
    c.layouts.forEach(function(g,gi){
      g.forEach(function(s){
        var cls='seat'+(r<=c.biz?' biz':'')+(c.exit.indexOf(r)>=0?' exit':'');
        html+='<div class="'+cls+'" onclick="this.classList.toggle(\'sel\')">'+s+'</div>';
      });
      if(gi<c.layouts.length-1) html+='<div class="seat aisle"></div>';
    });
    html+='</div>';
  }
  $('smBox').innerHTML=html;
  $('smInfo').textContent=c.name+' · '+c.rows+' 排 · 蓝色为商务舱，黄色为紧急出口排，空白处为过道';
}
$('smType').onchange=drawSeat;
drawSeat();
</script>
"""
    return render(html + js, '座位图')


@app.route('/changelog')
def changelog_page():
    versions = [
        ('v4.8', '2026-12-31', '视觉阶段 2：登录后的桌面端改为 AppShell 左侧固定导航（侧边栏），内容区、通知和页脚自动让位；首页/登录/注册/关于/政策页保持无侧边栏；移动端继续使用抽屉菜单。原有菜单项和 312 项功能不变。'),
        ('v4.7', '2026-12-31', '视觉阶段 1：首页改为极简 Hero、功能中心入口和近期活动；登录页改为左右分栏实景布局；顶栏改为 CHYFLY 图标+文字，减少顶部装饰；新增 Cookie 政策与服务状态页。原有 312 项功能、数据和入口均保留，设计参考 CTYFLY-WEB 的玻璃拟态风格并独立实现。'),
        ('v4.6', '2026-12-31', '注册页升级为左右分栏布局：新增 4 位 CID（注册后不可修改，支持随机生成，每会话限 15 次）、用户名改为 2–16 位中英文/数字/下划线（不再强制 CHY 开头，但保留老账号兼容）、QQ 号选填并自动绑定 QQ 头像、确认密码、用户政策/隐私协议勾选；密码规则改为 8–64 位且含字母和数字。登录支持 CID/用户名/邮箱，老账号自动分配 CID。注册仍保留邮箱验证码，邀请改为通过邀请链接传入。功能数更新为 312 项。'),
        ('v4.5', '2026-12-31', 'CHYFLY 邮件系统升级：验证码邮件改为卡片式品牌版式，发件与链接使用 CHYFLY 自己的地址；新增「初次放行」成就（签发第一份签派单，奖励 1000 积分）和成就解锁邮件；晋升申请通过/未通过也会发邮件。新增职员申请与面试流程：成员提交申请，管理员安排两个面试时间并发送邀请邮件，成员通过邮件链接选择时间，面试后管理员给出通过/未通过结论并发送结果邮件。功能数更新为 311 项。'),
        ('v4.4', '2026-12-30', '邮件设置新增 EmailJS 通道：没有手机号无法注册 Brevo 时，可用邮箱注册 EmailJS 并连接 Gmail，无需 SMTP 或手机号；后台可选择 Brevo / EmailJS 并填写对应字段，继续支持测试发信。邮箱验证码用途和过渡兜底规则不变。'),
        ('v4.3', '2026-12-30', '新增邮箱验证码（Brevo HTTPS API）：注册、忘记密码、修改邮箱均可用 6 位邮箱验证码；管理后台新增「邮件设置」/admin/mail，可配置 Brevo API Key、已验证发件邮箱并测试发信。PythonAnywhere 免费账户禁止 SMTP，因此不使用 Gmail SMTP。邮件服务配置前保留原验证信息兜底，配置后自动切换；注册邮箱改为必填。登录仍然不需要验证码。功能数更新为 309 项。'),
        ('v4.2', '2026-12-30', '从外部网站迁入不重叠的航空运行功能：机身档案（按注册号查航司/机型/Mode-S/实拍，数据来自 ADS-B DB 与 Planespotters）、拍机墙（照片上传 + 管理员审核 + 我的上传）、签派系统（SimBrief 同步、自定义航司抬头、放行单编号、二维码核验、机长手写签名、打印/存为 PDF、TXT 下载、我的放行单）；首页新增 CAAC 安全飞行天数与北京时间。登录注册、考核中心、连飞活动/公告、机队/航线/关于等重叠功能未重复迁入。功能数更新为 308 项。'),
        ('v4.1', '2026-12-30', '调整验证信息流程：登录不再要求验证信息，也不需要强制设置；验证信息只用于注册和忘记密码（忘记密码仍要求呼号 + 验证信息 + 人机验证）。老账号可登录后在个人中心补设；管理员仍可在成员主页重置验证信息。'),
        ('v4.0', '2026-12-30', '登录安全升级：新增登录验证信息（密保）——注册必填 4–20 位验证信息；登录需密码 + 验证信息 + 人机验证；老账号登录后强制设置；忘记密码仅可用验证信息重置，取消邮箱后四位与默认 chyip 的不安全找回方式；管理员可在成员主页重置验证信息。功能数更新为 304 项。'),
        ('v3.9', '2026-12-30', '新增考核中心 /exams：C 级基础理论考核（副驾驶）与 B 级应急程序考核（机长），各 20 题 × 5 分、80 分及格，不限次数取最高分；C 级需 25 小时联飞小时、B 级需先通过 C 级并满 80 小时；成绩与联飞小时达标后自动晋升（成员/学员→副驾驶；副驾驶→机长）；未达标只记录成绩；晋升申请中的副驾驶/机长改为按新考核与小时判定。功能数更新为 303 项。'),
        ('v3.8', '2026-12-30', '新增管制席位权限页 /atc：展示管制成员的 CID、姓名、职级、平台、Rating、管制时长、教员、DEL/GND/TWR/PTWR/APP/CTR/FSS 席位权限（可用/见习/无）、活动/在线、FSD 最后登录和最后访问；管理层与管制教员可编辑；通过考试与语音面试、由管理员设为管制后进入名单。功能数更新为 302 项。'),
        ('v3.7', '2026-12-30', '管制考试通过后不再自动晋升：通过（90 分及以上）后，页面和通知提示联系 3107655912 进行语音通话面试；面试通过后再由管理员将职位调整为「管制」。'),
        ('v3.6', '2026-12-29', '新增管制考试：100 题（90 道单选 + 10 道航图释义简答），满分 100 分，90 分及以上及格；通过后职位自动晋升为「管制」。题库覆盖空管规则与间隔、空域与 RVSM、航空气象、航图与仪表进近、通信与应急、导航/尾流/NOTAM/机场；航图题要求解释图中标注含义、按关键词评分。'),
        ('v3.5', '2026-12-29', '新增行为准则韩文版 PDF（행동 강령 · CHYFLY Group Rules of Conduct, Korean Version），资料文件页可下载。'),
        ('v3.4', '2026-12-29', '每日签到奖励调整为每次 +9999999 积分（每天一次）；补签昨天仍扣 10 积分；相关规则说明同步更新。'),
        ('v3.3', '2026-12-29', '按用户要求取消登录会话 7 天有效期与登录/注册验证码 10 分钟时效：登录状态保持到退出登录或关闭浏览器；人机验证、同站来源校验、UA 拦截、限流与失败锁定等其余安全措施保留。'),
        ('v3.2', '2026-12-29', '安全加固：登录会话版本升级（旧会话全部失效，须重新完成人机验证登录）、登录/注册增加同站来源校验；已登录用户访问登录页会显示"已登录"提示。'),
        ('v3.1', '2026-12-29', '官网连接 CAAC 与 eAIP 官方平台（/official 页面、页脚、更多功能与机场详情入口）；安全加固：登录/注册增加算术人机验证与隐藏脚本校验，拦截非浏览器脚本登录，同 IP 多次失败临时锁定；应用层 DDoS 防护（全站与单 IP 限流、敏感接口限流、请求体/URL 长度限制、安全响应头、429/413 页面）'),
        ('v3.0', '2026-12-29', '功能扩展到 300 项：新增 20 个飞行计算器、20 篇航空知识库、社区互动增强（帖子收藏、活动留言、回复点赞、@提及、涂装评分与详情、论坛标签统计、楼层号、引用回复、排序筛选）、个人中心增强（访客记录、愿望单、我的评论/讨论/任务、年度报告、隐私开关、个人主题色、等级说明、分享文本）、管理增强（成员搜索与编辑、批量积分、导入导出、日志与举报页、活动/任务/投票管理、全站 ZIP 打包）、界面增强（主题色、快捷键、复制链接、PWA、404/500 页、访问计数、滚动进度条、懒加载、深色跟随系统）'),
        ('v2.0', '2026-12-29', '功能扩展到 200 项：功能帮助（全部功能使用说明）、标准检查单、资源导航、航空安全案例、航空史上的今天、运行手册、帖子标签/置顶/草稿、成员留言板、站内投票、活动照片墙、评论点赞、成员点赞、关注动态、分公司筛选、私信删除、个人签名、邀请注册、积分转赠、每日一题、月度报告、飞行日历、个人名片、收藏航图/机场/机场笔记、日出日落、月相、批量 METAR、TAF 解码、跑道/磁差/马赫换算、随机挑战、飞行计划打印、应急程序、云型速查、管理员导出中心/定向通知/添加成员/全站动态、公告编辑、飞行记录编辑筛选、涂装搜索、积分筛选、人气榜'),
        ('v1.5', '2026-12-29', '合作伙伴支持 QQ 群号 / QQ 加群链接，可编辑已有合作伙伴'),
        ('v1.4', '2026-12-28', '积分明细、月度飞行目标、我的动态、晋升申请、METAR 解码器、预达时间/时区换算、爬升顶点、陆空通话、飞行问答、座位图、更新日志、常见问题、公告置顶与详情、讨论区点赞/浏览/删除、涂装收藏/删除、飞行记录删除、在线状态、首页最新动态、图片灯箱'),
        ('v1.3', '2026-12-28', '深色模式、站内私信、个人资料编辑、管理后台、反馈处理、多维排行榜、近 6 个月飞行图表、随机航线、下降顶点、密度高度、机型对比、活动倒计时、成员搜索筛选、涂装排序、每日飞行小知识'),
        ('v1.2', '2026-12-28', '每日签到、积分等级、成就徽章、飞行计划生成器、燃油计算器、风分量计算器、航空单位换算、世界时钟、连飞活动、讨论区、成员个人主页、电子登机牌、飞行日志导出 CSV、站内搜索、基地天气'),
        ('v1.1', '2026-12-28', '航图查看（76 个机场）、机场快速查询、终端服务、ATIS & PDC 清单、资料库、机型大全、CTY 旗下公司标识、菜单收起按钮'),
        ('v1.0', '2026-12-27', 'CHYFLY 官网主站上线：注册登录、成员管理、机队规模、航司基地、公告、游戏更新通知、涂装展览、热门航线、执飞航线任务、帮助中心、关于、飞行记录、时间排名、资料文件、个人中心'),
    ]
    body = ''.join('<div class="card"><h3>%s <span class="muted" style="font-size:12px;font-weight:400">%s</span></h3><p>%s</p></div>'
                   % (esc_html(v), esc_html(d), esc_html(desc)) for v, d, desc in versions)
    return render('<h2 class="pagetitle">更新日志</h2><p class="pagesub">网站功能更新记录</p>' + body, '更新日志')


@app.route('/faq')
def faq_page():
    qa = [
        ('怎么注册？', '点击「注册」，设置 2–16 位用户名（中英文/数字/下划线）、4 位 CID、常用邮箱和 8–64 位含字母数字的密码，并完成邮箱验证码。用户名和邮箱各只能注册一次；注册后默认「成员」。'),
        ('为什么我注册时不能选职位？', '为了公平，注册时不能自行选择职位。进入网站后可以在「晋升申请」里提交申请，管理员审核通过后会调整你的职位。'),
        ('积分怎么获得？', '每日签到、提交飞行记录、确认航线任务、发布涂装、发讨论/回复、报名连飞活动都能获得积分，具体规则见「积分明细」页。'),
        ('飞行记录怎么导出？', '在「个人中心」点击「导出飞行日志 CSV」，或在 /flights/export 直接下载。'),
        ('为什么航图打不开？', '航图是直接加载网络上的大图，需要几秒到几十秒。请等待加载提示消失；如果还是失败，可以点「新窗口打开原图」。'),
        ('怎样改密码？', '登录后在个人中心，底部有「修改密码」；忘记密码可以在登录页点「忘记密码」，填写呼号 / 邮箱、邮箱验证码和新密码（邮件未配置时仍用验证信息）。'),
        ('邮箱验证码收不到怎么办？', '先检查垃圾邮件箱；60 秒后可重新发送。若管理员尚未配置 Brevo 或 EmailJS，注册 / 忘记密码 / 改邮箱会暂时使用验证信息。EmailJS 需在 Security 开启非浏览器 API 访问并连接 Gmail；Brevo 需先用手机验证并在 Senders 验证发件邮箱。'),
        ('怎么发公告或发布任务？', '只有管理员可以发布公告、游戏更新通知和飞行任务。申请成为管理员请联系董事长。'),
        ('注册时邮箱可以留空吗？', '不可以。现在注册必须填写真实邮箱，用于接收注册 / 忘记密码 / 修改邮箱的验证码；不再使用邮箱后四位或默认 chyip。'),
        ('为什么有些功能要登录？', '签到、飞行记录、任务确认、发帖、考试、私信等功能需要知道自己是谁，所以要求登录。'),
        ('网站收费吗？', '不收费。本航司与现实真实航司无关，不售票、不卖任何东西，仅供模拟飞行交流。'),
        ('成就解锁会发邮件吗？', '会。达成「初次放行」等成就时会发送 CHYFLY 邮件；「初次放行」还会奖励 1000 积分。若没有收到，检查站内邮箱是否真实可用。'),
        ('职员申请怎么面试？', '个人中心 → 职员申请，提交岗位和理由；管理员安排两个面试时间并发送邮件邀请，点击邮件里的链接选择时间即可。'),
        ('邮件是谁发的？', '目前通过 EmailJS 连接 Gmail 发送，发件人显示为 CHYFLY，邮件里的链接会回到 CHYFLY 官网。'),
        ('邮箱验证码怎么启用？', '管理员进入「管理后台 → 邮件设置」(/admin/mail)：有手机号可用 Brevo API；没有手机号可改用 EmailJS（邮箱注册 + Gmail 授权）。填好并启用后点测试发信；未启用时保留验证信息兜底。'),
    ]
    body = ''.join('<details class="faq"><summary>%s</summary><p>%s</p></details>' % (esc_html(q), esc_html(a)) for q, a in qa)
    return render('<h2 class="pagetitle">常见问题</h2><p class="pagesub">使用中可能遇到的问题</p>' + body, '常见问题')



# ==========================================================================
# 第六批功能：通知 / 评论删除 / 编辑 / 积分商城 / 证书 / 词典 / 统计 / 每日任务
# 数字读法 / 隐私说明 / 首页横幅 / 涂装热榜(见 ranking)
# ==========================================================================
GLOSSARY = [
    ('V1', '起飞决断速度：达到后如无紧急情况应当继续起飞。'),
    ('Vr', '抬轮速度：开始拉杆抬前轮的速度。'),
    ('V2', '起飞安全速度：单发失效时仍能爬升的最低安全速度。'),
    ('Vref', '着陆参考速度。'),
    ('MTOW', '最大起飞重量。'),
    ('MLW', '最大着陆重量。'),
    ('ZFW', '零燃油重量。'),
    ('Mach', '马赫数，飞行速度与音速之比。'),
    ('IAS', '指示空速。'),
    ('TAS', '真空速。'),
    ('GS', '地速：飞机相对地面的速度。'),
    ('QNH', '修正海压：使高度表在机场显示机场标高的气压值。'),
    ('QFE', '场面气压：使高度表在跑道面显示零的气压值。'),
    ('QNE / STD', '标准气压 1013.25 hPa（29.92 inHg），用于高空飞行。'),
    ('CAVOK', '能见度≥10 km、无重要云和重要天气现象。'),
    ('METAR', '机场例行天气报告。'),
    ('TAF', '机场天气预报。'),
    ('ATIS', '机场自动终端情报服务，含跑道、高度、气象等通播。'),
    ('SID', '标准仪表离场程序。'),
    ('STAR', '标准仪表进场程序。'),
    ('ILS', '仪表着陆系统。'),
    ('LOC', '航向道（Localizer）。'),
    ('GP', '下滑道（Glide Path / Glide Slope）。'),
    ('PAPI', '精密进近航道指示器，用灯光提示下滑道高低。'),
    ('VOR', '全向信标台。'),
    ('NDB', '无方向性信标台。'),
    ('DME', '测距仪。'),
    ('RNAV', '区域导航。'),
    ('IAF', '起始进近定位点。'),
    ('FAF', '最后进近定位点。'),
    ('MAPt', '进近复飞点。'),
    ('TCAS', '空中交通警觉与防撞系统。'),
    ('GPWS', '近地警告系统。'),
    ('RVSM', '缩小垂直间隔。'),
    ('Squawk', '应答机编码。'),
    ('Roger', '收到（已收到你的信息）。'),
    ('Wilco', '明白并将照办（Will comply）。'),
    ('Standby', '稍等 / 等待。'),
    ('Affirm', '是的 / 确认。'),
    ('Go-around', '复飞。'),
    ('Touch-and-go', '连续起落（落地后立即再次起飞）。'),
    ('Holding point', '等待点。'),
    ('Line up', '进跑道对正。'),
    ('Cleared for take-off', '可以起飞。'),
    ('Cleared to land', '可以落地。'),
    ('Backtrack', '沿跑道反向滑行。'),
    ('Wet runway', '湿跑道。'),
    ('Headwind', '逆风（顶风）。'),
    ('Tailwind', '顺风。'),
    ('Crosswind', '侧风。'),
    ('Touchdown', '接地。'),
    ('Rotate', '抬轮。'),
    ('Flare', '拉平（着陆前）。'),
]

SHOP_ITEMS = [
    ('pilot', '飞行达人', 300), ('night', '夜航专家', 400), ('event', '连飞之星', 500),
    ('livery', '涂装大师', 400), ('sky', '天空探索者', 600), ('senior', '资深机长', 800),
]


@app.route('/notifications')
@login_required
def notifications_page():
    db = get_db()
    u = current_user()
    rows = db.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 100', (u['id'],)).fetchall()
    db.execute('UPDATE notifications SET is_read=1 WHERE user_id=? AND is_read=0', (u['id'],))
    db.commit()
    items = []
    for n in rows:
        unread = not n['is_read']
        body_txt = esc_html(n['text'])
        if n['link']:
            body_txt = '<a href="%s">%s</a>' % (esc_html(n['link']), body_txt)
        items.append('<div class="task"%s><div>%s</div><div class="muted" style="font-size:12px">%s</div>'
                     '<form method="post" action="/notifications/%d/delete"><button class="btn small ghost" type="submit">删除</button></form></div>'
                     % (' style="border-color:#0071e355"' if unread else '', body_txt, n['created_at'][:16], n['id']))
    html = ('<h2 class="pagetitle">通知</h2><p class="pagesub">点赞、评论、回复、申请结果等提醒</p>'
            + (''.join(items) or '<p class="empty">暂无通知</p>'))
    return render(html, '通知')


@app.route('/posts/<int:pid>/comment/<int:cid>/delete', methods=['POST'])
@login_required
def post_comment_delete(pid, cid):
    db = get_db()
    u = current_user()
    c = db.execute('SELECT * FROM post_comments WHERE id=? AND post_id=?', (cid, pid)).fetchone()
    if c and (is_manager(u) or u['id'] == c['user_id']):
        db.execute('DELETE FROM post_comments WHERE id=?', (cid,))
        db.commit()
        flash('评论已删除', 'ok')
    else:
        flash('无权删除该评论', 'warn')
    if request.form.get('next') == 'detail':
        return redirect(url_for('post_detail', pid=pid))
    p = db.execute('SELECT kind FROM posts WHERE id=?', (pid,)).fetchone()
    return redirect(url_for('announcements_page' if p and p['kind'] == 'announcement' else 'updates_page'))


@app.route('/liveries/<int:lid>/comment/<int:cid>/delete', methods=['POST'])
@login_required
def livery_comment_delete(lid, cid):
    db = get_db()
    u = current_user()
    c = db.execute('SELECT * FROM livery_comments WHERE id=? AND livery_id=?', (cid, lid)).fetchone()
    if c and (is_manager(u) or u['id'] == c['user_id']):
        db.execute('DELETE FROM livery_comments WHERE id=?', (cid,))
        db.commit()
        flash('评论已删除', 'ok')
    else:
        flash('无权删除该评论', 'warn')
    return redirect(url_for('liveries_page'))


@app.route('/liveries/<int:lid>/edit', methods=['GET', 'POST'])
def livery_edit(lid):
    db = get_db()
    u = current_user()
    l = db.execute('SELECT * FROM liveries WHERE id=?', (lid,)).fetchone()
    if not l:
        flash('涂装不存在', 'warn')
        return redirect(url_for('liveries_page'))
    if not u or not (u['id'] == l['user_id'] or is_manager(u)):
        flash('无权编辑这件涂装', 'warn')
        return redirect(url_for('liveries_page'))
    if request.method == 'POST':
        title = request.form.get('title', '').strip()[:60] or '涂装作品'
        desc = request.form.get('description', '').strip()[:300]
        db.execute('UPDATE liveries SET title=?, description=? WHERE id=?', (title, desc, lid))
        db.commit()
        flash('涂装信息已更新', 'ok')
        return redirect(url_for('liveries_page'))
    html = ('<h2 class="pagetitle">编辑涂装</h2>'
            '<form class="card form" method="post"><h3>涂装信息</h3>'
            '<label>标题<input name="title" maxlength="60" value="%s"></label>'
            '<label>说明<textarea name="description" rows="4" maxlength="300">%s</textarea></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/liveries">← 返回涂装展览</a></div>'
            % (esc_html(l['title'] or ''), esc_html(l['description'] or '')))
    return render(html, '编辑涂装')


@app.route('/forum/<int:tid>/edit', methods=['GET', 'POST'])
def forum_edit(tid):
    db = get_db()
    u = current_user()
    t = db.execute('SELECT * FROM forum_threads WHERE id=?', (tid,)).fetchone()
    if not t:
        flash('帖子不存在', 'warn')
        return redirect(url_for('forum_page'))
    if not u or not (u['id'] == t['user_id'] or is_manager(u)):
        flash('无权编辑这篇讨论', 'warn')
        return redirect(url_for('forum_thread', tid=tid))
    if request.method == 'POST':
        title = request.form.get('title', '').strip()[:120]
        body = request.form.get('body', '').strip()[:4000]
        if title and body:
            db.execute('UPDATE forum_threads SET title=?, body=? WHERE id=?', (title, body, tid))
            db.commit()
            flash('讨论已更新', 'ok')
            return redirect(url_for('forum_thread', tid=tid))
        flash('标题和内容不能为空', 'warn')
    html = ('<h2 class="pagetitle">编辑讨论</h2>'
            '<form class="card form" method="post"><h3>修改内容</h3>'
            '<label>标题<input name="title" maxlength="120" required value="%s"></label>'
            '<label>内容<textarea name="body" rows="6" required>%s</textarea></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/forum/%d">← 返回帖子</a></div>'
            % (esc_html(t['title'] or ''), esc_html(t['body'] or ''), tid))
    return render(html, '编辑讨论')


@app.route('/shop')
@login_required
def shop_page():
    u = current_user()
    pts = int(u['points'] or 0)
    cards = []
    for code, name, cost in SHOP_ITEMS:
        owned = (u['title'] or '') == name
        if owned:
            btn = '<span class="tag title">已拥有</span>'
        elif pts < cost:
            btn = '<span class="btn small ghost" style="cursor:not-allowed">积分不足（需 %d 分）</span>' % cost
        else:
            btn = ('<form method="post" action="/shop/buy/%s" style="display:inline">'
                   '<button class="btn small" type="submit">兑换（%d 积分）</button></form>' % (code, cost))
        cards.append('<div class="card"><h3><span class="tag title">%s</span></h3>'
                     '<p class="muted">兑换价格：%d 积分</p>%s</div>' % (esc_html(name), cost, btn))
    html = ('<h2 class="pagetitle">积分商城</h2>'
            '<p class="pagesub">当前积分：<b>%d</b> ｜ 头衔会显示在成员列表、个人中心和成员主页</p>'
            '<div class="grid3">' % pts) + ''.join(cards) + '</div>'
    return render(html, '积分商城')


@app.route('/shop/buy/<code>', methods=['POST'])
@login_required
def shop_buy(code):
    u = current_user()
    db = get_db()
    item = None
    for c, name, cost in SHOP_ITEMS:
        if c == code:
            item = (name, cost)
            break
    if not item:
        flash('商品不存在', 'warn')
    else:
        name, cost = item
        pts = int(u['points'] or 0)
        if (u['title'] or '') == name:
            flash('你已经拥有这个头衔了', 'warn')
        elif pts < cost:
            flash('积分不足，需要 %d 分，当前 %d 分' % (cost, pts), 'warn')
        else:
            add_points(u['id'], -cost, '兑换称号：' + name)
            db.execute('UPDATE users SET title=? WHERE id=?', (name, u['id']))
            db.commit()
            flash('兑换成功，获得称号「%s」' % name, 'ok')
    return redirect(url_for('shop_page'))


@app.route('/certificate')
@login_required
def certificate_page():
    u = current_user()
    db = get_db()
    n_fl = db.execute('SELECT COUNT(*) c FROM flights WHERE user_id=?', (u['id'],)).fetchone()['c']
    t_min = db.execute('SELECT COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=?', (u['id'],)).fetchone()['s']
    lvl = level_info(int(u['points'] or 0))[0]
    nick = u['nickname'] or u['username']
    title = ('<div class="csmall" style="margin-top:4px">称号：%s</div>' % esc_html(u['title'])) if u['title'] else ''
    html = ('<h2 class="pagetitle">飞行证书</h2><p class="pagesub">可打印或截图保存</p>'
            '<div class="cert"><div class="csmall">CHYFLY</div>'
            '<h2>飞行证书</h2><div class="csmall">CERTIFICATE OF FLIGHT</div>'
            '<div class="cname">%s</div>%s'
            '<div class="cmeta">呼号：%s ｜ 职位：%s ｜ 等级：%s<br>累计飞行 %d 次 ｜ 飞行时间 %d 分钟<br>加入时间：%s</div>'
            '<div class="cseal">本证书仅用于模拟飞行交流 · CHYFLY</div></div>'
            '<div class="no-print" style="text-align:center;margin:12px 0 24px"><button class="btn" onclick="window.print()" type="button">打印 / 保存 PDF</button></div>'
            % (esc_html(nick), title, esc_html(u['callsign'] or u['username']), esc_html(u['position']), lvl,
               n_fl, t_min, (u['created_at'] or '')[:10]))
    return render(html, '飞行证书')


@app.route('/glossary')
def glossary_page():
    html = ['<h2 class="pagetitle">航空术语词典</h2>',
            '<p class="pagesub">常用航空缩写与术语的中文解释</p>',
            '<div class="card"><input class="searchinput" id="glSearch" placeholder="搜索术语或解释，如 ILS、复飞"></div>',
            '<div id="glList">']
    for term, desc in GLOSSARY:
        q = (term + ' ' + desc).lower().replace('"', '&quot;')
        html.append('<div class="card glitem" data-q="%s" style="padding:14px 18px"><b>%s</b><div class="muted" style="font-size:13.5px;margin-top:4px">%s</div></div>'
                    % (q, esc_html(term), esc_html(desc)))
    html.append('</div><script>(function(){var s=document.getElementById("glSearch");s.oninput=function(){'
                'var q=(s.value||"").toLowerCase();var els=document.querySelectorAll("#glList .glitem");'
                'for(var i=0;i<els.length;i++){els[i].style.display=(!q||(els[i].getAttribute("data-q")||"").indexOf(q)>=0)?"":"none";}};})();</script>')
    return render(''.join(html), '航空词典')


@app.route('/numberread')
def numberread_page():
    html = (
        '<h2 class="pagetitle">数字读法转换器</h2>'
        '<p class="pagesub">把数字转换成陆空通话读法（幺、两、拐、洞、九）</p>'
        '<div class="card form"><h3>输入数字</h3>'
        '<label>数字 / 呼号 / 频率<input id="nrInput" placeholder="如 1234、CHY123、118.65"></label>'
        '<div class="actions"><button class="btn" id="nrBtn" type="button">转换</button></div>'
        '<div class="rawbox" id="nrResult" style="margin-top:12px;min-height:46px">—</div></div>'
        '<div class="card"><h3>高度读法示例</h3><table class="tbl"><thead><tr><th>高度（米）</th><th>读法</th></tr></thead><tbody>'
        '<tr><td>3600</td><td>三千六</td></tr><tr><td>3300</td><td>三千三</td></tr><tr><td>3000</td><td>三千</td></tr>'
        '<tr><td>2700</td><td>两拐 / 两拐洞洞</td></tr><tr><td>2400</td><td>两四 / 两四洞洞 / 两千四</td></tr>'
        '<tr><td>2100</td><td>两妖 / 两妖洞洞</td></tr><tr><td>1800</td><td>妖八 / 妖八洞洞</td></tr>'
        '<tr><td>1500</td><td>妖五 / 妖五洞洞</td></tr><tr><td>1200</td><td>妖两 / 妖两洞洞</td></tr>'
        '<tr><td>900</td><td>九百</td></tr><tr><td>600</td><td>六百</td></tr></tbody></table>'
        '<p class="muted" style="font-size:12px;margin-top:8px">读法示例整理自《标准陆空对话教学（专业版）》。</p></div>'
        '<script>'
        'var MAP={"0":"洞","1":"幺","2":"两","3":"三","4":"四","5":"五","6":"六","7":"拐","8":"八","9":"九"};'
        'function conv(){var s=document.getElementById("nrInput").value||"";var out="";'
        'for(var i=0;i<s.length;i++){var c=s[i];out+=(MAP[c]!==undefined?MAP[c]:c);}'
        'document.getElementById("nrResult").textContent=out||"—";}'
        'document.getElementById("nrBtn").onclick=conv;'
        'document.getElementById("nrInput").addEventListener("input",conv);'
        '</script>'
    )
    return render(html, '数字读法')


@app.route('/cookies')
def cookies_page():
    html = ('<h2 class="pagetitle">Cookie 政策</h2>'
            '<div class="card"><h3>本站使用哪些存储</h3>'
            '<p>本站只使用必要的浏览器存储：登录/验证码所需的会话 Cookie，以及保存主题偏好的 localStorage（chy_theme）。不使用广告或跨站跟踪 Cookie。</p></div>'
            '<div class="card"><h3>第三方接口</h3>'
            '<p>天气、ATIS、QQ 头像等由浏览器直接访问第三方公开接口；访问这些接口时，第三方可能会收到你的 IP 和请求信息。</p></div>'
            '<div class="card"><h3>如何管理</h3>'
            '<p>可在浏览器设置中清除本站 Cookie 和本地存储。清除后需要重新登录，主题偏好会恢复默认。更多信息见 <a href="/privacy">免责声明与隐私说明</a>。</p></div>')
    return render(html, 'Cookie 政策')


@app.route('/status')
def status_page():
    db = get_db()
    try:
        users = db.execute('SELECT COUNT(*) c FROM users').fetchone()['c']
        events = db.execute('SELECT COUNT(*) c FROM events').fetchone()['c']
        db_ok = True
    except Exception:
        users = events = 0
        db_ok = False
    s = _mail_settings()
    provider = (s['provider'] if s and s['provider'] else '未配置').strip()
    mail_ok = _mail_ready()
    html = ('<h2 class="pagetitle">服务状态</h2><p class="pagesub">CHYFLY 站点运行状态</p>'
            '<div class="card"><h3>服务</h3><div class="kvgrid">'
            '<div class="kv"><span>网站</span><b>运行中</b></div>'
            '<div class="kv"><span>数据库</span><b>%s</b></div>'
            '<div class="kv"><span>邮件服务</span><b>%s</b></div>'
            '<div class="kv"><span>邮件通道</span><b>%s</b></div>'
            '</div></div>'
            '<div class="card"><h3>当前数据</h3><div class="kvgrid">'
            '<div class="kv"><span>注册成员</span><b>%d</b></div>'
            '<div class="kv"><span>连飞活动</span><b>%d</b></div>'
            '</div><p class="muted" style="font-size:12px;margin-top:10px">状态页只显示概要信息，不展示任何密钥、邮箱地址或配置细节。</p></div>') % (
                '正常' if db_ok else '异常', '已启用' if mail_ok else '未启用', provider[:20] if mail_ok else '—', int(users), int(events))
    return render(html, '服务状态')


@app.route('/terms')
def terms_page():
    html = ('<h2 class="pagetitle">用户政策</h2>'
            '<div class="card"><h3>账号与使用</h3>'
            '<p>注册时请如实填写信息，并妥善保管 CID、用户名和密码。CID 注册后不可修改；用户名、邮箱和 CID 各只能使用一次。</p>'
            '<p>本站为模拟飞行爱好者组织，成员在 RFS 等模拟环境中活动；所有内容不构成真实运行依据。</p></div>'
            '<div class="card"><h3>行为规范</h3>'
            '<p>请遵守群规和社区礼仪，不发布违法、攻击性、广告或侵权内容；不冒用他人身份，不干扰其他成员正常使用。</p>'
            '<p>滥用接口、批量注册、脚本攻击或破坏网站安全的行为，管理员有权限制或封禁账号。</p></div>'
            '<div class="card"><h3>内容与积分</h3>'
            '<p>成员发布的帖子、涂装、照片等由发布者负责；管理员可对违规内容进行隐藏或删除。</p>'
            '<p>积分、等级和徽章仅用于站内互动，不具有现实货币价值，也不能兑换现金。</p></div>'
            '<div class="card"><h3>更多</h3>'
            '<p>隐私与数据说明见 <a href="/privacy">免责声明与隐私说明</a>；如有疑问，可通过帮助中心或私信管理员联系。</p></div>')
    return render(html, '用户政策')


@app.route('/privacy')
def privacy_page():
    html = ('<h2 class="pagetitle">免责声明与隐私说明</h2>'
            '<div class="card"><h3>免责声明</h3>'
            '<p>本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益，仅用于模拟飞行交流。</p>'
            '<p>网站中的航图、天气、资料、教学等内容来源于公开网络或模拟飞行爱好者整理，仅供学习交流；如有权益问题请联系管理员处理。</p></div>'
            '<div class="card"><h3>我们保存哪些信息</h3>'
            '<p>注册时保存：CID、用户名、密码哈希、邮箱；QQ 号选填，填写后头像使用 QQ 头像。使用过程中会产生：飞行记录、任务确认、签到、积分、发帖/评论、涂装图片、私信和通知。</p></div>'
            '<div class="card"><h3>信息如何使用</h3>'
            '<p>这些信息只用于网站功能（登录、展示成员、记录飞行、积分排行、互动等），不会出售或共享给第三方广告商。</p>'
            '<p>密码以加盐哈希形式保存，管理员也无法查看明文。</p></div>'
            '<div class="card"><h3>第三方接口</h3>'
            '<p>天气/ATIS、部分图片、QQ 头像等由浏览器直接访问第三方公开接口获取，仅作模拟参考；访问这些接口时第三方可能会收到你的 IP 和请求信息。若不希望使用 QQ 头像，可不填写 QQ 号，并可在编辑资料中上传自己的头像。</p></div>'
            '<div class="card"><h3>内容与数据删除</h3>'
            '<p>你可以在个人中心删除自己的飞行记录、涂装、帖子等；如需删除账号或更正资料，请通过帮助中心或私信管理员联系。</p></div>')
    return render(html, '隐私说明')


@app.route('/stats')
def stats_page():
    db = get_db()
    def one(sql):
        return db.execute(sql).fetchone()[0]
    stats = [
        ('注册成员', one('SELECT COUNT(*) FROM users')),
        ('飞行记录', one('SELECT COUNT(*) FROM flights')),
        ('累计飞行分钟', one('SELECT COALESCE(SUM(duration_min),0) FROM flights')),
        ('公告与更新', one('SELECT COUNT(*) FROM posts')),
        ('飞行任务', one('SELECT COUNT(*) FROM tasks')),
        ('涂装作品', one('SELECT COUNT(*) FROM liveries')),
        ('签到记录', one('SELECT COUNT(*) FROM checkins')),
        ('讨论帖子', one('SELECT COUNT(*) FROM forum_threads')),
        ('连飞活动', one('SELECT COUNT(*) FROM events')),
        ('私信消息', one('SELECT COUNT(*) FROM messages')),
        ('飞行知识问答', one('SELECT COUNT(*) FROM quiz_scores')),
    ]
    st = ''.join('<div class="card stat"><div class="num">%s</div><div class="lbl">%s</div></div>' % (v, k) for k, v in stats)
    today = datetime.now()
    months = []
    for i in range(5, -1, -1):
        y, m = today.year, today.month - i
        while m <= 0:
            m += 12
            y -= 1
        months.append('%04d-%02d' % (y, m))
    mstats = dict((mm, 0) for mm in months)
    for r in db.execute("SELECT substr(flight_date,1,7) ym, COALESCE(SUM(duration_min),0) s FROM flights GROUP BY ym").fetchall():
        if r['ym'] in mstats:
            mstats[r['ym']] = r['s']
    mx = max(mstats.values()) if mstats else 0
    barcols = []
    for mm in months:
        v = mstats[mm]
        h = 0 if mx == 0 else int(v * 100 / mx)
        if v and h < 3:
            h = 3
        barcols.append('<div class="barcol"><div class="barnum">%d</div><div class="bar" style="height:%d%%"></div><div class="barlbl">%s</div></div>' % (v, h, mm[5:]))
    chart = '<div class="barchart">' + ''.join(barcols) + '</div>'
    routes_rows = db.execute("SELECT route, COUNT(*) c, COALESCE(SUM(duration_min),0) s FROM flights GROUP BY route ORDER BY c DESC LIMIT 10").fetchall()
    ac_rows = db.execute("SELECT COALESCE(aircraft,'—') ac, COUNT(*) c, COALESCE(SUM(duration_min),0) s FROM flights GROUP BY aircraft ORDER BY c DESC LIMIT 10").fetchall()
    def tbl(rows, first, second, third):
        if not rows:
            return '<tr><td colspan="3" class="muted">暂无数据</td></tr>'
        return ''.join('<tr><td>%s</td><td>%d</td><td>%d</td></tr>' % (esc_html(r[0] or '—'), r[1], r[2]) for r in rows)
    rt = tbl([(r['route'], r['c'], r['s']) for r in routes_rows], '航线', '次数', '分钟')
    at = tbl([(r['ac'], r['c'], r['s']) for r in ac_rows], '机型', '次数', '分钟')
    html = ('<h2 class="pagetitle">数据统计</h2><p class="pagesub">全站数据概览 · 本站现有 312 项功能</p>'
            '<section class="stats">' + st + '</section>'
            '<div class="card"><h3>近 6 个月全站飞行分钟</h3>' + chart + '</div>'
            '<div class="two-col"><div class="card"><h3>最热门航线</h3><table class="tbl"><thead><tr><th>航线</th><th>次数</th><th>分钟</th></tr></thead><tbody>' + rt + '</tbody></table></div>'
            '<div class="card"><h3>最常用机型</h3><table class="tbl"><thead><tr><th>机型</th><th>次数</th><th>分钟</th></tr></thead><tbody>' + at + '</tbody></table></div></div>')
    return render(html, '数据统计')


@app.route('/daily')
@login_required
def daily_page():
    db = get_db()
    u = current_user()
    today = datetime.now().strftime('%Y-%m-%d')
    did_ck = db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], today)).fetchone() is not None
    did_fl = db.execute("SELECT 1 FROM flights WHERE user_id=? AND substr(created_at,1,10)=?",
                        (u['id'], today)).fetchone() is not None
    did_fm = (db.execute("SELECT 1 FROM forum_threads WHERE user_id=? AND substr(created_at,1,10)=?",
                         (u['id'], today)).fetchone() is not None or
              db.execute("SELECT 1 FROM forum_replies WHERE user_id=? AND substr(created_at,1,10)=?",
                         (u['id'], today)).fetchone() is not None)
    claimed = db.execute('SELECT 1 FROM daily_rewards WHERE user_id=? AND day=?', (u['id'], today)).fetchone() is not None
    tasks = [('每日签到', did_ck, '/checkin', '去签到'),
             ('提交一条飞行记录', did_fl, '/flights', '去提交'),
             ('发布讨论或回复', did_fm, '/forum', '去发帖')]
    cards = []
    for name, ok, link, act in tasks:
        cards.append('<div class="task" style="display:flex;justify-content:space-between;align-items:center;gap:10px">'
                     '<div><b>%s</b> <span class="tag %s">%s</span></div>'
                     '<a class="btn small ghost" href="%s">%s</a></div>'
                     % (name, 'me' if ok else 'admin', '已完成' if ok else '未完成', link, act))
    done_n = sum(1 for t in tasks if t[1])
    if claimed:
        status = '<span class="tag me">今日 10 积分奖励已领取</span>'
    elif done_n == len(tasks):
        status = ('<form method="post" action="/daily/claim" style="display:inline">'
                  '<button class="btn" type="submit">领取今日奖励（10 积分）</button></form>')
    else:
        status = '<span class="muted">完成全部 3 项任务后可领取 10 积分</span>'
    html = ('<h2 class="pagetitle">每日任务</h2>'
            '<p class="pagesub">今天完成 %d / %d 项</p>' % (done_n, len(tasks))
            + ''.join(cards)
            + '<div class="card" style="text-align:center">' + status + '</div>')
    return render(html, '每日任务')


@app.route('/daily/claim', methods=['POST'])
@login_required
def daily_claim():
    db = get_db()
    u = current_user()
    today = datetime.now().strftime('%Y-%m-%d')
    did_ck = db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], today)).fetchone() is not None
    did_fl = db.execute("SELECT 1 FROM flights WHERE user_id=? AND substr(created_at,1,10)=?",
                        (u['id'], today)).fetchone() is not None
    did_fm = (db.execute("SELECT 1 FROM forum_threads WHERE user_id=? AND substr(created_at,1,10)=?",
                         (u['id'], today)).fetchone() is not None or
              db.execute("SELECT 1 FROM forum_replies WHERE user_id=? AND substr(created_at,1,10)=?",
                         (u['id'], today)).fetchone() is not None)
    if not (did_ck and did_fl and did_fm):
        flash('任务还没全部完成', 'warn')
    elif db.execute('SELECT 1 FROM daily_rewards WHERE user_id=? AND day=?', (u['id'], today)).fetchone():
        flash('今日奖励已经领取过了', 'warn')
    else:
        db.execute('INSERT INTO daily_rewards(user_id,day,created_at) VALUES(?,?,?)', (u['id'], today, now_str()))
        add_points(u['id'], 10, '完成每日任务')
        db.commit()
        flash('领取成功，获得 10 积分', 'ok')
    return redirect(url_for('daily_page'))


@app.route('/admin/notice', methods=['POST'])
@admin_required
def admin_notice():
    content = request.form.get('content', '').strip()[:200]
    db = get_db()
    db.execute('UPDATE site_notices SET active=0')
    if content:
        db.execute('INSERT INTO site_notices(content,active,created_at) VALUES(?,1,?)', (content, now_str()))
    db.commit()
    admin_log('设置首页横幅', content[:40])
    flash('首页横幅已更新' if content else '首页横幅已关闭', 'ok')
    return redirect(url_for('admin_page'))



# ==========================================================================
# 第七批功能：合作与分公司 / 社区 / 管理 / 个人 / 工具 / 内容
# ==========================================================================
@app.route('/partners', methods=['GET', 'POST'])
def partners_page():
    db = get_db()
    u = current_user()
    mgr = u and (is_manager(u) or is_admin_user(u))
    if request.method == 'POST':
        if not mgr:
            flash('只有管理员可以管理合作伙伴', 'warn')
            return redirect(url_for('partners_page'))
        name = request.form.get('name', '').strip()[:80]
        kind = request.form.get('kind', '').strip()[:40]
        desc = request.form.get('description', '').strip()[:300]
        link = request.form.get('link', '').strip()[:200]
        qq_group = request.form.get('qq_group', '').strip()[:30]
        qq_link = request.form.get('qq_link', '').strip()[:200]
        if qq_link and not re.match(r'^https?://', qq_link):
            qq_link = 'https://' + qq_link
        if link and not re.match(r'^https?://', link):
            link = 'https://' + link
        if name:
            db.execute('INSERT INTO partners(name,kind,description,link,qq_group,qq_link,created_at) VALUES(?,?,?,?,?,?,?)',
                       (name, kind, desc, link, qq_group, qq_link, now_str()))
            db.commit()
            admin_log('添加合作伙伴', name)
            flash('合作伙伴已添加', 'ok')
        else:
            flash('请填写名称', 'warn')
        return redirect(url_for('partners_page'))
    rows = db.execute('SELECT * FROM partners ORDER BY id DESC').fetchall()
    cards = []
    for p in rows:
        link = ('<a class="btn small ghost" href="%s" target="_blank" rel="noopener">访问官网</a>' % esc_html(p['link'])) if p['link'] else ''
        qq = ''
        if p['qq_group']:
            qq += ('<span class="muted" style="font-size:13px">QQ 群：<b>%s</b></span> '
                   '<button type="button" class="btn small ghost" data-qq="%s" onclick="chyCopyQQ(this)">复制群号</button>'
                   % (esc_html(p['qq_group']), esc_html(p['qq_group'])))
        if p['qq_link']:
            qq += ' <a class="btn small" href="%s" target="_blank" rel="noopener">加入 QQ 群</a>' % esc_html(p['qq_link'])
        qq_html = ('<div style="margin:8px 0;display:flex;flex-wrap:wrap;gap:6px;align-items:center">%s</div>' % qq) if qq else ''
        adm = ''
        if mgr:
            adm = ('<a class="btn small ghost" href="/partners/%d/edit">编辑</a> ' % p['id'])
            adm += ('<form method="post" action="/partners/%d/delete" style="display:inline"><button class="btn small danger" type="submit">删除</button></form>' % p['id'])
        cards.append('<div class="card"><h3>%s %s</h3><p>%s</p>%s'
                     '<div class="muted" style="font-size:12px">%s</div><div class="actions">%s%s</div></div>'
                     % (esc_html(p['name']), ('<span class="tag title">%s</span>' % esc_html(p['kind'])) if p['kind'] else '',
                        esc_html(p['description'] or ''), qq_html, (p['created_at'] or '')[:10], link, adm))
    form = ''
    if mgr:
        form = ('<form class="card form" method="post"><h3>添加合作伙伴</h3>'
                '<div class="row2"><label>名称<input name="name" required></label><label>类型<input name="kind" placeholder="如 母公司 / 模拟飞行社区 / 企业"></label></div>'
                '<label>官网链接<input name="link" placeholder="https://"></label>'
                '<div class="row2"><label>QQ 群号<input name="qq_group" maxlength="30" placeholder="如 123456789"></label>'
                '<label>QQ 加群链接<input name="qq_link" placeholder="https://qm.qq.com/...（可留空）"></label></div>'
                '<label>简介<textarea name="description" rows="2"></textarea></label>'
                '<button class="btn" type="submit">添加</button></form>')
    html = ('<h2 class="pagetitle">合作伙伴</h2><p class="pagesub">与 CHYFLY 携手同行的伙伴</p>'
            '<div class="card"><p class="muted">合作伙伴可以填写官网链接、QQ 群号和 QQ 加群链接；成员点击「复制群号」即可复制，或直接点「加入 QQ 群」。</p></div>'
            + form + '<div class="grid3">' + (''.join(cards) or '<p class="empty">暂无合作伙伴</p>') + '</div>'
            '<script>function chyCopyQQ(btn){var v=btn.getAttribute("data-qq");'
            'if(navigator.clipboard){navigator.clipboard.writeText(v).then(function(){alert("QQ群号已复制："+v);},function(){prompt("复制群号",v);});}'
            'else{prompt("复制群号",v);}}</script>')
    return render(html, '合作伙伴')


@app.route('/partners/<int:pid>/edit', methods=['GET', 'POST'])
@admin_required
def partner_edit(pid):
    db = get_db()
    p = db.execute('SELECT * FROM partners WHERE id=?', (pid,)).fetchone()
    if not p:
        flash('合作伙伴不存在', 'warn')
        return redirect(url_for('partners_page'))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()[:80]
        kind = request.form.get('kind', '').strip()[:40]
        desc = request.form.get('description', '').strip()[:300]
        link = request.form.get('link', '').strip()[:200]
        qq_group = request.form.get('qq_group', '').strip()[:30]
        qq_link = request.form.get('qq_link', '').strip()[:200]
        if link and not re.match(r'^https?://', link):
            link = 'https://' + link
        if qq_link and not re.match(r'^https?://', qq_link):
            qq_link = 'https://' + qq_link
        if name:
            db.execute('UPDATE partners SET name=?, kind=?, description=?, link=?, qq_group=?, qq_link=? WHERE id=?',
                       (name, kind, desc, link, qq_group, qq_link, pid))
            db.commit()
            admin_log('编辑合作伙伴', name)
            flash('合作伙伴已更新', 'ok')
            return redirect(url_for('partners_page'))
        flash('请填写名称', 'warn')
    html = ('<h2 class="pagetitle">编辑合作伙伴</h2>'
            '<form class="card form" method="post"><h3>合作伙伴信息</h3>'
            '<div class="row2"><label>名称<input name="name" required value="%s"></label>'
            '<label>类型<input name="kind" value="%s"></label></div>'
            '<label>官网链接<input name="link" value="%s" placeholder="https://"></label>'
            '<div class="row2"><label>QQ 群号<input name="qq_group" maxlength="30" value="%s"></label>'
            '<label>QQ 加群链接<input name="qq_link" value="%s" placeholder="https://qm.qq.com/..."></label></div>'
            '<label>简介<textarea name="description" rows="2">%s</textarea></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/partners">← 返回合作伙伴</a></div>'
            % (esc_html(p['name'] or ''), esc_html(p['kind'] or ''), esc_html(p['link'] or ''),
               esc_html(p['qq_group'] or ''), esc_html(p['qq_link'] or ''), esc_html(p['description'] or '')))
    return render(html, '编辑合作伙伴')


@app.route('/partners/<int:pid>/delete', methods=['POST'])
@admin_required
def partner_delete(pid):
    db = get_db()
    db.execute('DELETE FROM partners WHERE id=?', (pid,))
    db.commit()
    admin_log('删除合作伙伴', '#' + str(pid))
    flash('合作伙伴已删除', 'ok')
    return redirect(url_for('partners_page'))


@app.route('/branches', methods=['GET', 'POST'])
def branches_page():
    db = get_db()
    u = current_user()
    mgr = u and (is_manager(u) or is_admin_user(u))
    if request.method == 'POST':
        if not mgr:
            flash('只有管理员可以管理分公司', 'warn')
            return redirect(url_for('branches_page'))
        name = request.form.get('name', '').strip()[:80]
        code = request.form.get('code', '').strip()[:20]
        base = request.form.get('base', '').strip()[:80]
        leader = request.form.get('leader', '').strip()[:40]
        desc = request.form.get('description', '').strip()[:300]
        if name:
            db.execute('INSERT INTO branches(name,code,base,leader,description,created_at) VALUES(?,?,?,?,?,?)',
                       (name, code, base, leader, desc, now_str()))
            db.commit()
            admin_log('添加分公司', name)
            flash('分公司已添加', 'ok')
        else:
            flash('请填写分公司名称', 'warn')
        return redirect(url_for('branches_page'))
    rows = db.execute('SELECT * FROM branches ORDER BY id').fetchall()
    cards = []
    for b in rows:
        members = db.execute('SELECT id,username,callsign FROM users WHERE branch_id=? ORDER BY id', (b['id'],)).fetchall()
        names = '、'.join('<a href="/member/%d">%s</a>' % (mm['id'], esc_html(mm['username'])) for mm in members) or '暂无成员'
        adm = ''
        if mgr:
            adm = ('<form method="post" action="/branches/%d/delete" style="display:inline"><button class="btn small danger" type="submit">删除</button></form>' % b['id'])
        cards.append('<div class="card"><h3>%s %s</h3><p>%s</p>'
                     '<p class="muted">基地：%s ｜ 负责人：%s ｜ 成员 %d 人</p>'
                     '<div class="muted" style="font-size:12.5px">成员：%s</div><div class="actions">%s</div></div>'
                     % (esc_html(b['name']), ('<span class="tag vice">%s</span>' % esc_html(b['code'])) if b['code'] else '',
                        esc_html(b['description'] or ''), esc_html(b['base'] or '—'), esc_html(b['leader'] or '—'),
                        len(members), names, adm))
    form = ''
    if mgr:
        form = ('<form class="card form" method="post"><h3>添加分公司</h3>'
                '<div class="row2"><label>名称<input name="name" required></label><label>代码<input name="code" placeholder="如 ZUUU"></label></div>'
                '<div class="row2"><label>基地<input name="base" placeholder="如 成都双流机场"></label><label>负责人<input name="leader"></label></div>'
                '<label>简介<textarea name="description" rows="2"></textarea></label>'
                '<button class="btn" type="submit">添加</button></form>')
    html = ('<h2 class="pagetitle">分公司</h2><p class="pagesub">CHYFLY 各分公司与基地</p>'
            + form + '<div class="grid3">' + (''.join(cards) or '<p class="empty">暂无分公司</p>') + '</div>'
            '<div class="card"><h3>如何加入分公司？</h3><p class="muted">登录后在「编辑资料」里选择所属分公司，管理员也可以在成员主页调整。</p>'
            '<a class="btn small" href="/profile/edit">去设置</a></div>')
    return render(html, '分公司')


@app.route('/branches/<int:bid>/delete', methods=['POST'])
@admin_required
def branch_delete(bid):
    db = get_db()
    db.execute('UPDATE users SET branch_id=NULL WHERE branch_id=?', (bid,))
    db.execute('DELETE FROM branches WHERE id=?', (bid,))
    db.commit()
    admin_log('删除分公司', '#' + str(bid))
    flash('分公司已删除', 'ok')
    return redirect(url_for('branches_page'))


@app.route('/cooperation', methods=['GET', 'POST'])
def cooperation_page():
    db = get_db()
    u = current_user()
    mgr = u and (is_manager(u) or is_admin_user(u))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()[:60] or (u['username'] if u else '')
        contact = request.form.get('contact', '').strip()[:100]
        content = request.form.get('content', '').strip()[:1000]
        if name and contact and content:
            db.execute('INSERT INTO inquiries(user_id,name,contact,content,status,created_at) VALUES(?,?,?,?,?,?)',
                       (u['id'] if u else None, name, contact, content, '待处理', now_str()))
            db.commit()
            for adm in db.execute("SELECT id FROM users WHERE is_admin=1 OR role IN ('董事长','副董事长')").fetchall():
                notify(adm['id'], '新的合作咨询：%s' % name, '/cooperation')
            flash('合作咨询已提交', 'ok')
        else:
            flash('请填写完整信息', 'warn')
        return redirect(url_for('cooperation_page'))
    list_html = ''
    if mgr:
        rows = db.execute('SELECT * FROM inquiries ORDER BY id DESC LIMIT 100').fetchall()
        items = []
        for q in rows:
            btn = ''
            if (q['status'] or '待处理') == '待处理':
                btn = ('<form method="post" action="/cooperation/%d/done" style="display:inline">'
                       '<button class="btn small" type="submit">标记已处理</button></form>' % q['id'])
            items.append('<div class="task"><div class="muted">%s ｜ %s ｜ %s ｜ %s</div><div><b>%s</b>：%s</div>'
                         '<div class="actions">%s</div></div>'
                         % (q['created_at'], esc_html(q['status'] or '待处理'), esc_html(q['contact'] or ''),
                            esc_html(q['name'] or ''), esc_html(q['name'] or ''), esc_html(q['content'] or ''), btn))
        list_html = ('<div class="card"><h3>合作咨询记录（管理员）</h3>'
                     + (''.join(items) or '<p class="empty">暂无咨询</p>') + '</div>')
    html = ('<h2 class="pagetitle">合作咨询</h2><p class="pagesub">欢迎各单位与我们联系合作</p>'
            '<form class="card form" method="post"><h3>提交合作意向</h3>'
            '<label>称呼<input name="name" required value="%s" placeholder="您的称呼"></label>'
            '<label>联系方式<input name="contact" required placeholder="邮箱 / QQ / 微信"></label>'
            '<label>合作内容<textarea name="content" rows="4" required placeholder="想合作的方式、单位介绍等"></textarea></label>'
            '<button class="btn" type="submit">提交</button></form>'
            '<div class="card"><h3>联系方式</h3><p class="muted">也可以在站内私信管理员（CHY9921），或访问垂天云总部官网 www.ccflysim.cn。</p></div>'
            % (esc_html(u['username']) if u else '')) + list_html
    return render(html, '合作咨询')


@app.route('/cooperation/<int:iid>/done', methods=['POST'])
@admin_required
def cooperation_done(iid):
    db = get_db()
    db.execute("UPDATE inquiries SET status='已处理' WHERE id=?", (iid,))
    db.commit()
    admin_log('处理合作咨询 #%d' % iid)
    flash('已标记处理', 'ok')
    return redirect(url_for('cooperation_page'))


@app.route('/follow/<int:uid>', methods=['POST'])
@login_required
def follow_toggle(uid):
    db = get_db()
    u = current_user()
    if uid == u['id']:
        flash('不能关注自己', 'warn')
        return redirect(url_for('member_page', uid=uid))
    ex = db.execute('SELECT 1 FROM follows WHERE follower_id=? AND followee_id=?', (u['id'], uid)).fetchone()
    if ex:
        db.execute('DELETE FROM follows WHERE follower_id=? AND followee_id=?', (u['id'], uid))
        flash('已取消关注', 'ok')
    else:
        db.execute('INSERT INTO follows(follower_id,followee_id,created_at) VALUES(?,?,?)', (u['id'], uid, now_str()))
        notify(uid, '%s 关注了你' % u['username'], '/member/%d' % u['id'])
        flash('已关注', 'ok')
    db.commit()
    return redirect(url_for('member_page', uid=uid))


@app.route('/following')
@login_required
def following_page():
    db = get_db()
    u = current_user()
    rows = db.execute('SELECT u.id,u.username,u.position, u.callsign FROM follows f JOIN users u ON u.id=f.followee_id'
                      ' WHERE f.follower_id=? ORDER BY f.id DESC', (u['id'],)).fetchall()
    items = []
    for r in rows:
        items.append('<div class="task" style="display:flex;justify-content:space-between;align-items:center;gap:10px">'
                     '<div><b><a href="/member/%d">%s</a></b> <span class="muted">%s ｜ %s</span></div>'
                     '<form method="post" action="/follow/%d"><button class="btn small ghost" type="submit">取消关注</button></form></div>'
                     % (r['id'], esc_html(r['username']), esc_html(r['position']), esc_html(r['callsign'] or '—'), r['id']))
    html = ('<h2 class="pagetitle">我的关注</h2><p class="pagesub">共关注 %d 人</p>' % len(rows)
            + (''.join(items) or '<p class="empty">还没有关注任何人</p>')
            + '<div style="margin:12px 0"><a class="btn small ghost" href="/members">去成员列表看看 →</a></div>')
    return render(html, '我的关注')


@app.route('/report', methods=['GET', 'POST'])
def report_page():
    db = get_db()
    u = current_user()
    kind = request.args.get('kind') or request.form.get('kind') or 'post'
    if kind not in ('post', 'livery', 'thread'):
        kind = 'post'
    try:
        ref_id = int(request.args.get('id') or request.form.get('id') or 0)
    except ValueError:
        ref_id = 0
    if request.method == 'POST':
        if not u:
            flash('请先登录后再举报', 'warn')
            return redirect(url_for('login'))
        reason = request.form.get('reason', '').strip()[:300]
        if reason:
            db.execute('INSERT INTO reports(kind,ref_id,reporter_id,reason,status,created_at) VALUES(?,?,?,?,?,?)',
                       (kind, ref_id, u['id'], reason, '待处理', now_str()))
            db.commit()
            flash('举报已提交，管理员会处理', 'ok')
        else:
            flash('请填写举报原因', 'warn')
        if kind == 'livery':
            return redirect(url_for('liveries_page'))
        if kind == 'thread':
            return redirect(url_for('forum_thread', tid=ref_id))
        return redirect(url_for('post_detail', pid=ref_id))
    label = {'post': '公告/更新', 'livery': '涂装', 'thread': '讨论帖'}.get(kind, '内容')
    html = ('<h2 class="pagetitle">举报内容</h2><p class="pagesub">举报对象：%s #%d</p>'
            '<form class="card form" method="post"><input type="hidden" name="kind" value="%s">'
            '<input type="hidden" name="id" value="%d">'
            '<label>举报原因<textarea name="reason" rows="4" required placeholder="请说明违规情况"></textarea></label>'
            '<button class="btn danger" type="submit">提交举报</button></form>'
            % (esc_html(label), ref_id, kind, ref_id))
    return render(html, '举报')


@app.route('/profile/avatar', methods=['POST'])
@login_required
def profile_avatar():
    u = current_user()
    db = get_db()
    f = request.files.get('file')
    if not f or not f.filename:
        flash('请选择图片', 'warn')
        return redirect(url_for('profile_edit'))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ('.png', '.jpg', '.jpeg', '.webp'):
        flash('只支持 png/jpg/jpeg/webp 图片', 'warn')
        return redirect(url_for('profile_edit'))
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    name = 'avatar_%d_%d%s' % (u['id'], int(time.time()), ext)
    f.save(os.path.join(UPLOAD_DIR, name))
    db.execute('UPDATE users SET avatar=? WHERE id=?', (name, u['id']))
    db.commit()
    flash('头像已更新', 'ok')
    return redirect(url_for('profile_page'))


@app.route('/profile/email', methods=['POST'])
@login_required
def profile_email():
    u = current_user()
    db = get_db()
    email = request.form.get('email', '').strip().lower()[:80]
    pw = request.form.get('password', '')
    email_code = (request.form.get('email_code') or '').strip()
    mr = _mail_ready()
    if not verify_password(pw, u['password_hash']):
        flash('当前密码不正确', 'warn')
    elif mr and not email:
        flash('请输入新邮箱', 'warn')
    elif mr and not _EMAIL_RE.match(email):
        flash('邮箱格式不正确', 'warn')
    elif mr and db.execute('SELECT 1 FROM users WHERE email=? AND id<>?', (email, u['id'])).fetchone():
        flash('该邮箱已被使用', 'warn')
    elif mr and not email_code:
        flash('请输入邮箱验证码', 'warn')
    elif mr and not _email_code_check(email, 'email', email_code):
        flash('邮箱验证码不正确或已过期', 'warn')
    elif (not mr) and email and not _EMAIL_RE.match(email):
        flash('邮箱格式不正确', 'warn')
    elif (not mr) and email and db.execute('SELECT 1 FROM users WHERE email=? AND id<>?', (email, u['id'])).fetchone():
        flash('该邮箱已被使用', 'warn')
    else:
        db.execute('UPDATE users SET email=? WHERE id=?', (email, u['id']))
        db.commit()
        flash('邮箱已更新', 'ok')
    return redirect(url_for('profile_edit'))


@app.route('/profile/export')
@login_required
def profile_export():
    u = current_user()
    db = get_db()
    def rd(r):
        return {k: r[k] for k in r.keys()}
    data = {
        'exported_at': now_str(),
        'user': {'username': u['username'], 'callsign': u['callsign'], 'email': u['email'], 'role': u['role'],
                 'position': u['position'], 'points': u['points'], 'title': u['title'], 'created_at': u['created_at']},
        'flights': [rd(r) for r in db.execute('SELECT route,aircraft,duration_min,flight_date,remark FROM flights WHERE user_id=? ORDER BY id', (u['id'],)).fetchall()],
        'checkins': [r['day'] for r in db.execute('SELECT day FROM checkins WHERE user_id=? ORDER BY day', (u['id'],)).fetchall()],
        'task_claims': [rd(r) for r in db.execute('SELECT task_id,created_at FROM task_claims WHERE user_id=?', (u['id'],)).fetchall()],
        'liveries': [rd(r) for r in db.execute('SELECT title,description,created_at FROM liveries WHERE user_id=?', (u['id'],)).fetchall()],
        'forum_threads': [rd(r) for r in db.execute('SELECT title,created_at FROM forum_threads WHERE user_id=?', (u['id'],)).fetchall()],
    }
    import json as _json
    resp = Response(_json.dumps(data, ensure_ascii=False, indent=1), mimetype='application/json')
    resp.headers['Content-Disposition'] = 'attachment; filename=chy_profile_export.json'
    return resp


@app.route('/forum/<int:tid>/fav', methods=['POST'])
@login_required
def forum_fav(tid):
    db = get_db()
    u = current_user()
    ex = db.execute('SELECT 1 FROM forum_favorites WHERE thread_id=? AND user_id=?', (tid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM forum_favorites WHERE thread_id=? AND user_id=?', (tid, u['id']))
        flash('已取消收藏', 'ok')
    else:
        db.execute('INSERT INTO forum_favorites(thread_id,user_id,created_at) VALUES(?,?,?)', (tid, u['id'], now_str()))
        flash('已收藏', 'ok')
    db.commit()
    return redirect(url_for('forum_thread', tid=tid))


@app.route('/favorites')
@login_required
def favorites_page():
    db = get_db()
    u = current_user()
    livs = db.execute('SELECT l.*, uu.username FROM livery_favorites f JOIN liveries l ON l.id=f.livery_id'
                      ' LEFT JOIN users uu ON uu.id=l.user_id WHERE f.user_id=? ORDER BY f.id DESC', (u['id'],)).fetchall()
    ths = db.execute('SELECT t.*, uu.username FROM forum_favorites f JOIN forum_threads t ON t.id=f.thread_id'
                     ' LEFT JOIN users uu ON uu.id=t.user_id WHERE f.user_id=? ORDER BY f.id DESC', (u['id'],)).fetchall()
    psts = db.execute('SELECT p.* FROM post_favorites f JOIN posts p ON p.id=f.post_id WHERE f.user_id=? ORDER BY f.id DESC', (u['id'],)).fetchall()
    lcards = ''.join('<div class="card"><h3>%s</h3><p class="muted">作者 %s</p>'
                     '<a class="btn small ghost" href="/liveries">查看</a> '
                     '<form method="post" action="/liveries/%d/fav" style="display:inline"><button class="btn small ghost" type="submit">取消收藏</button></form></div>'
                     % (esc_html(l['title'] or '涂装作品'), esc_html(l['username'] or '—'), l['id']) for l in livs)
    tcards = ''.join('<div class="card"><h3><a href="/forum/%d">%s</a></h3><p class="muted">作者 %s ｜ %s</p></div>'
                     % (t['id'], esc_html(t['title']), esc_html(t['username'] or '—'), t['created_at']) for t in ths)
    pcards = ''.join('<div class="card"><h3><a href="/posts/%d">%s</a></h3><p class="muted">%s</p>'
                     '<form method="post" action="/posts/%d/fav" style="display:inline"><button class="btn small ghost" type="submit">取消收藏</button></form></div>'
                     % (p['id'], esc_html(p['title']), p['created_at'], p['id']) for p in psts)
    html = ('<h2 class="pagetitle">我的收藏</h2>'
            '<div class="card"><h3>收藏的涂装（%d）</h3><div class="grid3">%s</div></div>'
            '<div class="card"><h3>收藏的讨论（%d）</h3>%s</div>'
            '<div class="card"><h3>收藏的公告/更新（%d）</h3>%s</div>'
            % (len(livs), lcards or '<p class="muted">暂无收藏</p>', len(ths), tcards or '<p class="muted">暂无收藏</p>', len(psts), pcards or '<p class="muted">暂无收藏</p>'))
    return render(html, '我的收藏')


@app.route('/sdt')
def sdt_page():
    html = (r"""<h2 class="pagetitle">时间-速度-距离计算器</h2>
<p class="pagesub">已知任意两项，求第三项（留空一项后点击计算）</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>距离（海里 NM）<input id="sdtDist" type="number" step="any" min="0"></label>
<label>速度（节 kt）<input id="sdtSpd" type="number" step="any" min="0"></label></div>
<label>时间（分钟）<input id="sdtTime" type="number" step="any" min="0"></label>
<div class="actions"><button class="btn" id="sdtCalc" type="button">计算空缺项</button>
<button class="btn ghost" id="sdtClear" type="button">清空</button></div>
<div class="rawbox" id="sdtOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('sdtCalc').onclick=function(){
    var d=parseFloat(el('sdtDist').value), s=parseFloat(el('sdtSpd').value), t=parseFloat(el('sdtTime').value);
    var filled=[!isNaN(d),!isNaN(s),!isNaN(t)].filter(Boolean).length;
    var out=el('sdtOut');
    if(filled!==2){out.textContent='请只填写两项（另一项留空）'; return;}
    if(isNaN(t)){ t=d/s*60; el('sdtTime').value=t.toFixed(1); out.textContent='时间 = '+t.toFixed(1)+' 分钟（'+Math.floor(t/60)+' 小时 '+Math.round(t%60)+' 分）'; }
    else if(isNaN(d)){ d=s*t/60; el('sdtDist').value=d.toFixed(1); out.textContent='距离 = '+d.toFixed(1)+' 海里'; }
    else { s=d/(t/60); el('sdtSpd').value=s.toFixed(1); out.textContent='速度 = '+s.toFixed(1)+' 节'; }
  };
  el('sdtClear').onclick=function(){el('sdtDist').value='';el('sdtSpd').value='';el('sdtTime').value='';el('sdtOut').textContent='—';};
})();
</script>""")
    return render(html, '时间速度距离')


@app.route('/turncalc')
def turncalc_page():
    html = (r"""<h2 class="pagetitle">转弯半径计算器</h2>
<p class="pagesub">根据真空速和坡度计算转弯率与转弯半径</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>真空速 TAS（节）<input id="tcTas" type="number" step="any" value="150"></label>
<label>坡度（度）<input id="tcBank" type="number" step="any" value="25"></label></div>
<div class="actions"><button class="btn" id="tcCalc" type="button">计算</button></div>
<div class="rawbox" id="tcOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>参考</h3><p class="muted">标准转弯率 3°/秒 ≈ 坡度约 15°（TAS 150 节时）。大角度转弯半径更小但乘客不适，民航一般不超过 25°~30°。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('tcCalc').onclick=function(){
    var tas=parseFloat(el('tcTas').value), bank=parseFloat(el('tcBank').value)*Math.PI/180;
    var out=el('tcOut');
    if(!(tas>0)||isNaN(bank)){out.textContent='请输入正确的数值'; return;}
    var V=tas*0.514444, omega=9.81*Math.tan(bank)/V, rate=omega*180/Math.PI, rad=V/omega;
    out.textContent='转弯率 = '+rate.toFixed(2)+' °/s ｜ 转弯半径 = '+(rad/1852).toFixed(2)+' NM（'+Math.round(rad)+' 米）';
  };
})();
</script>""")
    return render(html, '转弯计算')


@app.route('/glideslope')
def glideslope_page():
    html = (r"""<h2 class="pagetitle">3° 下滑道下降率计算器</h2>
<p class="pagesub">根据地速和下滑角计算所需下降率</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>地速 GS（节）<input id="gsGs" type="number" step="any" value="120"></label>
<label>下滑角（度）<input id="gsAng" type="number" step="any" value="3"></label></div>
<div class="actions"><button class="btn" id="gsCalc" type="button">计算</button></div>
<div class="rawbox" id="gsOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>参考</h3><p class="muted">3° 下滑道：所需下降率 ≈ 地速 × 5（英尺/分钟）；常见经验值：每海里下降约 318 英尺。例：地速 120 节 ≈ 600 fpm。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('gsCalc').onclick=function(){
    var gs=parseFloat(el('gsGs').value), ang=parseFloat(el('gsAng').value)*Math.PI/180;
    var out=el('gsOut');
    if(!(gs>0)||isNaN(ang)){out.textContent='请输入正确的数值'; return;}
    var fpm=gs*6076/60*Math.tan(ang);
    out.textContent='所需下降率 = '+Math.round(fpm)+' 英尺/分钟（约每海里下降 '+Math.round(6076*Math.tan(ang))+' 英尺）';
  };
})();
</script>""")
    return render(html, '下滑道计算')


@app.route('/windtriangle')
def windtriangle_page():
    html = (r"""<h2 class="pagetitle">风三角形计算器</h2>
<p class="pagesub">根据航线、TAS 和高空风计算修正角和地速</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>航线 / 航迹（度）<input id="wtCrs" type="number" step="any" value="360"></label>
<label>真空速 TAS（节）<input id="wtTas" type="number" step="any" value="100"></label></div>
<div class="row2"><label>风向（度，来向）<input id="wtWdir" type="number" step="any" value="90"></label>
<label>风速（节）<input id="wtWspd" type="number" step="any" value="20"></label></div>
<div class="actions"><button class="btn" id="wtCalc" type="button">计算</button></div>
<div class="rawbox" id="wtOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>说明</h3><p class="muted">风向为风的来向（气象习惯）。结果给出修正角 WCA、应飞航向和地速，仅用于模拟参考；实际飞行请以飞行计算机/签派放行为准。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('wtCalc').onclick=function(){
    var crs=parseFloat(el('wtCrs').value), tas=parseFloat(el('wtTas').value);
    var wdir=parseFloat(el('wtWdir').value), wspd=parseFloat(el('wtWspd').value);
    var out=el('wtOut');
    if(!(tas>0)||isNaN(crs)||isNaN(wdir)||isNaN(wspd)){out.textContent='请输入正确的数值'; return;}
    var d=(wdir-crs)*Math.PI/180;
    var x=wspd*Math.sin(d)/tas;
    if(Math.abs(x)>=1){out.textContent='风速过大或 TAS 过小，无法计算（修正角超过 90°）'; return;}
    var wca=Math.asin(x)*180/Math.PI;
    var hdg=(crs+wca+360)%360;
    var gs=tas*Math.cos(wca*Math.PI/180)-wspd*Math.cos(d);
    out.textContent='修正角 WCA = '+wca.toFixed(1)+'° ｜ 应飞航向 = '+Math.round(hdg)+'° ｜ 地速 = '+gs.toFixed(1)+' 节';
  };
})();
</script>""")
    return render(html, '风三角计算')


@app.route('/flightno')
def flightno_page():
    html = (r"""<h2 class="pagetitle">航班号生成器</h2>
<p class="pagesub">随机生成 CHY 虚拟航班号和呼号</p>
<div class="card form"><h3>生成</h3>
<div class="rowhead"><div id="fnOut" class="rawbox" style="flex:1;font-size:22px;font-weight:800;text-align:center">CHY------</div></div>
<div class="actions" style="justify-content:center"><button class="btn" id="fnGen" type="button">换一个</button>
<button class="btn ghost" id="fnCopy" type="button">复制</button></div>
<p class="muted" style="font-size:12px">模拟航班号格式：CHY + 3~4 位数字。实际使用请遵守 RFS/机场管制要求。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  function gen(){var n=Math.floor(100+Math.random()*900); if(Math.random()<0.5) n=Math.floor(1000+Math.random()*9000); el('fnOut').textContent='CHY'+n;}
  el('fnGen').onclick=gen;
  el('fnCopy').onclick=function(){var v=el('fnOut').textContent; if(navigator.clipboard) navigator.clipboard.writeText(v).then(function(){alert('已复制：'+v);},function(){prompt('复制',v);}); else prompt('复制',v);};
  gen();
})();
</script>""")
    return render(html, '航班号生成')


@app.route('/distance')
def distance_page():
    import json as _json
    aps = [{'icao': a['icao'], 'name': a['name'], 'lat': a['lat'], 'lon': a['lon']}
           for a in CHY_AIRPORTS if a['lat'] is not None and a['lon'] is not None]
    opts = ''.join('<option value="%s">%s · %s</option>' % (esc_html(a['icao']), esc_html(a['icao']), esc_html(a['name'])) for a in aps)
    html = ('<h2 class="pagetitle">机场距离计算器</h2><p class="pagesub">任意两个机场之间的大圆距离与预计时间</p>'
            '<div class="card form"><h3>选择机场</h3>'
            '<div class="row2"><label>起飞机场<select id="dcDep">%s</select></label>'
            '<label>目的地机场<select id="dcArr">%s</select></label></div>'
            '<div class="actions"><button class="btn" id="dcCalc" type="button">计算距离</button></div>'
            '<div class="rawbox" id="dcOut" style="margin-top:12px">—</div>'
            '<p class="muted" style="font-size:12px">按大圆距离估算；预计时间按 800 km/h 巡航 + 20 分钟起降。</p></div>'
            '<script>var DCAPS=' + _json.dumps(aps, ensure_ascii=False) + r""";
function dcEl(id){return document.getElementById(id);}
function dcFind(c){for(var i=0;i<DCAPS.length;i++){if(DCAPS[i].icao===c) return DCAPS[i];} return null;}
dcEl('dcCalc').onclick=function(){
  var a=dcFind(dcEl('dcDep').value), b=dcFind(dcEl('dcArr').value), out=dcEl('dcOut');
  if(!a||!b){out.textContent='请选择机场'; return;}
  if(a.icao===b.icao){out.textContent='请选择两个不同的机场'; return;}
  var R=6371, la1=a.lat*Math.PI/180, la2=b.lat*Math.PI/180, dla=(b.lat-a.lat)*Math.PI/180, dlo=(b.lon-a.lon)*Math.PI/180;
  var h=Math.sin(dla/2)*Math.sin(dla/2)+Math.cos(la1)*Math.cos(la2)*Math.sin(dlo/2)*Math.sin(dlo/2);
  var km=2*R*Math.asin(Math.sqrt(h)), nm=km/1.852, mins=km/800*60+20;
  out.textContent=a.icao+' → '+b.icao+'：'+Math.round(km)+' km / '+Math.round(nm)+' NM，预计约 '+Math.round(mins)+' 分钟';
};
dcEl('dcDep').value='ZHHH'; dcEl('dcArr').value='ZBAA';
</script>""")
    return render(html, '机场距离')


@app.route('/tips')
def tips_page():
    items = ''.join('<div class="card"><p style="margin:0">💡 %s</p></div>' % esc_html(t) for t in DAILY_TIPS)
    html = ('<h2 class="pagetitle">飞行知识合集</h2><p class="pagesub">全部飞行小知识 · 共 %d 条</p>' % len(DAILY_TIPS)
            + '<div class="grid2">' + items + '</div>')
    return render(html, '飞行知识')


@app.route('/guide')
def guide_page():
    steps = [
        ('1. 注册与登录', '注册时设置 2–16 位用户名、4 位 CID，填写常用邮箱和 QQ 号（选填，可自动绑定 QQ 头像），完成邮箱验证码。登录可使用 CID、用户名或邮箱。登录后可以在「编辑资料」里填写昵称、简介、选择所属分公司、上传头像。'),
        ('2. 每日签到与任务', '每天在「每日签到」可领 9999999 积分；完成「每日任务」（签到 + 提交飞行记录 + 发帖/回复）再领 10 积分。'),
        ('3. 学习与考试', '在「陆空通话短语」「航空词典」「常见问题」「飞行知识问答」里学习；准备好后参加「晋升考试」，至少答对 8/11 题。'),
        ('4. 提交飞行记录', '在「飞行记录」里提交你的 RFS 航线、机型、飞行分钟数，获得积分并计入排名和个人飞行证书。'),
        ('5. 接任务与连飞', '在「执飞航线任务」确认呼号接任务；在「连飞活动」报名活动；用「飞行计划」「燃油计算」等工具做准备。'),
        ('6. 社区与展示', '在「讨论区」发帖交流、在「涂装展览」上传涂装。注意文明发言，管理员可以处理举报和违规内容。'),
        ('7. 晋升与荣誉', '在「考核中心」参加 C 级基础理论 / B 级应急程序考核，并累计联飞小时，达标后自动晋升副驾驶 / 机长；其他职位可在「晋升申请」申请。商城可以用积分兑换头衔，个人中心可以生成飞行证书。'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p class="muted">%s</p></div>' % (esc_html(a), esc_html(b)) for a, b in steps)
    html = ('<h2 class="pagetitle">新手指南</h2><p class="pagesub">加入 CHYFLY 从这里开始</p>' + cards +
            '<div class="card"><h3>快速入口</h3><div class="chips">'
            '<a class="chip" href="/register">注册</a><a class="chip" href="/checkin">每日签到</a><a class="chip" href="/phrases">陆空通话</a>'
            '<a class="chip" href="/exams">考核中心</a><a class="chip" href="/exam">晋升考试</a><a class="chip" href="/atc-exam">管制考试</a><a class="chip" href="/atc">管制席位</a><a class="chip" href="/flights">飞行记录</a><a class="chip" href="/tasks">执飞任务</a>'
            '<a class="chip" href="/forum">讨论区</a><a class="chip" href="/quiz">知识问答</a></div></div>')
    return render(html, '新手指南')


@app.route('/org')
def org_page():
    db = get_db()
    rows = db.execute('SELECT id,username,nickname,role,position,is_admin,callsign FROM users ORDER BY id').fetchall()
    sections = [('董事长', [], []), ('副董事长', [], []), ('管理员', [], []), ('机长', [], []), ('副驾驶', [], []),
                ('管制', [], []), ('导航员', [], []), ('学员', [], []), ('其他成员', [], [])]
    sec = dict((name, items) for name, items, _ in sections)
    for r in rows:
        name = r['nickname'] or r['username']
        link = '<a href="/member/%d"><b>%s</b></a> <span class="muted">%s</span>' % (r['id'], esc_html(name), esc_html(r['callsign'] or ''))
        if r['role'] == '董事长':
            sec['董事长'].append(link)
        elif r['role'] == '副董事长':
            sec['副董事长'].append(link)
        elif r['is_admin']:
            sec['管理员'].append(link)
        elif r['position'] in sec:
            sec[r['position']].append(link)
        else:
            sec['其他成员'].append(link)
    cards = ''
    for name, items, _ in sections:
        if items or name in ('董事长', '副董事长', '管理员'):
            cards += '<div class="card"><h3>%s（%d）</h3><div class="muted" style="line-height:2">%s</div></div>' % (
                name, len(items), ' ｜ '.join(items) or '暂无')
    html = ('<h2 class="pagetitle">组织结构</h2><p class="pagesub">CHYFLY 人员构成</p>'
            '<div class="card"><p class="muted">董事长与副董事长为集团管理层；管理员负责日常运营；机长、副驾驶、管制、导航员等职位通过积分与晋升申请获得。</p></div>'
            + cards + '<div style="margin:12px 0"><a class="btn small ghost" href="/members">查看全体成员 →</a></div>')
    return render(html, '组织结构')


@app.route('/history')
def history_page():
    events = [
        ('2026 年初', 'CHYFLY 成立，主基地位于武汉天河国际机场（ZHHH），副基地成都双流（ZUUU），并设厦门高崎（ZSAM）、成都天府（ZUTF）基地。'),
        ('2026 年春', '机队扩展到 A320 全系、A330、A350-1000、B737-800、B777、B787-10、B787-9，覆盖国内热门航线与洛杉矶/纽约/旧金山/东京/悉尼等国际航线。'),
        ('2026 年夏', '开通官网与成员系统，上线飞行记录、积分等级、签到、涂装展览、公告与游戏更新通知。'),
        ('2026 年秋', '加入垂天云集团（CTY）旗下，官网上线航图查看、机场查询、终端服务、ATIS/PDC 清单等飞行员工具。'),
        ('2026 年冬', '网站功能扩展到 150 项，新增分公司、合作伙伴、每日任务、积分商城、飞行证书、知识问答、晋升考试等模块。'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p class="muted">%s</p></div>' % (esc_html(a), esc_html(b)) for a, b in events)
    html = ('<h2 class="pagetitle">航司大事记</h2><p class="pagesub">CHYFLY 的发展历程</p>'
            + '<div class="grid2">' + cards + '</div>'
            '<div class="card"><p class="muted">本航司为虚拟航司，仅用于模拟飞行交流，与现实航司无关。</p></div>')
    return render(html, '大事记')


@app.route('/lucky')
@login_required
def lucky_page():
    db = get_db()
    u = current_user()
    today = datetime.now().strftime('%Y-%m-%d')
    row = db.execute('SELECT * FROM lottery WHERE user_id=? AND day=?', (u['id'], today)).fetchone()
    if row:
        status = '<span class="tag me">今日已抽：%d 积分</span>' % row['points']
    else:
        status = ('<form method="post" action="/lucky/draw"><button class="btn" type="submit">抽一次（每日一次，随机 2~10 积分）</button></form>')
    recent = db.execute('SELECT l.*, u.username FROM lottery l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 12').fetchall()
    rrows = ''.join('<tr><td>%s</td><td>%s</td><td>%d</td></tr>' % (r['created_at'][:16], esc_html(r['username']), r['points']) for r in recent) or '<tr><td colspan="3" class="muted">暂无记录</td></tr>'
    html = ('<h2 class="pagetitle">每日抽奖</h2><p class="pagesub">每天可以抽一次，随机获得 2~10 积分</p>'
            '<div class="card" style="text-align:center"><p class="muted">当前积分：<b>%d</b></p>%s</div>'
            '<div class="card"><h3>最近抽奖</h3><table class="tbl"><thead><tr><th>时间</th><th>成员</th><th>积分</th></tr></thead><tbody>%s</tbody></table></div>'
            % (int(u['points'] or 0), status, rrows))
    return render(html, '每日抽奖')


@app.route('/lucky/draw', methods=['POST'])
@login_required
def lucky_draw():
    db = get_db()
    u = current_user()
    today = datetime.now().strftime('%Y-%m-%d')
    if db.execute('SELECT 1 FROM lottery WHERE user_id=? AND day=?', (u['id'], today)).fetchone():
        flash('今天已经抽过了，明天再来吧', 'warn')
    else:
        pts = random.randint(2, 10)
        db.execute('INSERT INTO lottery(user_id,day,points,created_at) VALUES(?,?,?,?)', (u['id'], today, pts, now_str()))
        add_points(u['id'], pts, '每日抽奖')
        db.commit()
        flash('抽到了 %d 积分！' % pts, 'ok')
    return redirect(url_for('lucky_page'))


ATC_SECTIONS = [
    ('一、空管规则与间隔', 15),
    ('二、空域、高度表与 RVSM', 15),
    ('三、航空气象', 15),
    ('四、航图与仪表进近', 18),
    ('五、通信、监视与应急', 15),
    ('六、导航、尾流、NOTAM 与机场', 12),
]

ATC_MC = [
    # 一、空管规则与间隔（15）
    {"q": "雷达管制中，同一高度、同一航迹上两架航空器之间通常使用的最小雷达间隔是多少？",
     "opts": ["3 海里", "5 海里", "10 海里", "20 海里"], "ans": "5 海里",
     "why": "ICAO 标准雷达间隔通常为 5 海里；特定终端区可按规章缩小。"},
    {"q": "ATC 指令“立即左转航向 030”时，飞行员应：",
     "opts": ["完成当前检查单后再转", "立即执行，如有安全顾虑立即说明", "先询问原因再执行", "等待下一次指令"],
     "ans": "立即执行，如有安全顾虑立即说明",
     "why": "“立即”要求马上执行；不能执行或安全受威胁时必须立即说明。"},
    {"q": "飞行员收到“保持 250 节”但性能无法保持，正确做法是：",
     "opts": ["先照做，落地后再报告", "回复“无法执行”并说明可保持的速度", "不予理会", "回复“Wilco”后保持当前速度"],
     "ans": "回复“无法执行”并说明可保持的速度",
     "why": "不能执行时必须明确报告“无法执行”，并给出可执行速度，由 ATC 协调。"},
    {"q": "进近管制指令“保持 180 节至距接地点 10 海里”，含义是：",
     "opts": ["现在立即减到 180 节", "保持 180 节至距接地点 10 海里，之后按后续指令", "到 10 海里后不再限速", "保持 180 节直到接地"],
     "ans": "保持 180 节至距接地点 10 海里，之后按后续指令",
     "why": "这是速度限制到点的指令；到达指定点后按后续指令执行。"},
    {"q": "“最低雷达引导高度（MVA）”是指：",
     "opts": ["雷达引导区域内保证超障的最低高度", "航空器只能飞的最低巡航高度", "机场附近的最低等待高度", "雷达天线的最低工作高度"],
     "ans": "雷达引导区域内保证超障的最低高度",
     "why": "MVA 用于雷达引导时保证航空器与障碍物保持安全超障。"},
    {"q": "“radar identified（已雷达识别）”的含义是：",
     "opts": ["航空器已接通雷达应答机", "ATC 已通过雷达确定该航空器的位置和身份", "航空器已进入雷达管制区", "航空器已获得仪表进近许可"],
     "ans": "ATC 已通过雷达确定该航空器的位置和身份",
     "why": "已识别表示 ATC 已确定雷达目标与对应航空器的关系。"},
    {"q": "ATC 指令“hold short of runway 27L”，飞行员应：",
     "opts": ["在 27L 跑道等待位置等待，不得进入跑道", "进入 27L 跑道等待", "立即穿越 27L 跑道", "在 27L 跑道上等待起飞许可"],
     "ans": "在 27L 跑道等待位置等待，不得进入跑道",
     "why": "hold short 是跑道外等待；未获许可不得越过等待位置。"},
    {"q": "“line up and wait”表示：",
     "opts": ["可以进入跑道等待，但不得起飞", "可以起飞", "在跑道外等待", "可以穿越跑道"],
     "ans": "可以进入跑道等待，但不得起飞",
     "why": "line up and wait 只允许进跑道等待；起飞仍需起飞许可。"},
    {"q": "指令“descend at pilot's discretion to 6000 ft”表示：",
     "opts": ["必须立即下降到 6000 ft", "可自行决定开始下降的时机，但不得低于 6000 ft", "保持当前高度，等待进一步指令", "下降到 6000 ft 后立即进近"],
     "ans": "可自行决定开始下降的时机，但不得低于 6000 ft",
     "why": "pilot's discretion 允许飞行员选择下降时机，但必须遵守指定高度限制。"},
    {"q": "ATC 指令“squawk ident”，飞行员应：",
     "opts": ["按下应答机的 IDENT 按钮", "把应答机调到 0000", "关闭应答机", "把应答机调到 7500"],
     "ans": "按下应答机的 IDENT 按钮",
     "why": "IDENT 使应答机发出识别脉冲，便于 ATC 识别目标。"},
    {"q": "ATIS 信息代号（如 Information B）表示：",
     "opts": ["机场标高的编号", "飞行员首次联系 ATC 时应报告已抄收的 ATIS 代号", "起飞跑道的编号", "本场气压值"],
     "ans": "飞行员首次联系 ATC 时应报告已抄收的 ATIS 代号",
     "why": "ATIS 代号用于确认飞行员掌握当前通播信息，首次联系时应报告。"},
    {"q": "以下哪组指令必须完整复诵？",
     "opts": ["高度、航向、速度、进跑道/起飞/落地许可等", "仅高度指令", "仅起飞和落地许可", "只有 ATC 要求时才复诵"],
     "ans": "高度、航向、速度、进跑道/起飞/落地许可等",
     "why": "涉及安全的关键指令必须复诵；高度、航向、速度、跑道许可属于必须复诵内容。"},
    {"q": "收到“go around（复飞）”指令后，飞行员应：",
     "opts": ["继续进近争取落地", "立即执行复飞，建立正爬升并向 ATC 报告", "保持当前高度", "等待 ATC 进一步说明"],
     "ans": "立即执行复飞，建立正爬升并向 ATC 报告",
     "why": "复飞指令必须立即执行；建立爬升和净空后向 ATC 报告。"},
    {"q": "当 ATC 仅提供交通信息时，谁负责保持航空器之间的间隔？",
     "opts": ["飞行员自行负责间隔", "ATC 仍负责间隔", "双方都不负责", "由机场塔台负责"],
     "ans": "ATC 仍负责间隔",
     "why": "仅提供交通信息时，间隔责任仍在 ATC；若明确要求“保持目视间隔”，则由飞行员承担相应责任。"},
    {"q": "“resume own navigation”表示：",
     "opts": ["恢复按自己计划航路飞行", "立即返航", "取消仪表飞行规则", "联系下一管制单位"],
     "ans": "恢复按自己计划航路飞行",
     "why": "resume own navigation 表示恢复自主导航，仍须遵守高度和 ATC 间隔指令。"},

    # 二、空域、高度表与 RVSM（15）
    {"q": "航空器上升通过过渡高度（TA）时，应：",
     "opts": ["把气压基准由 QNH 调到标准气压", "把气压基准由标准气压调到 QNH", "关闭高度表", "保持 QNH 直到巡航"],
     "ans": "把气压基准由 QNH 调到标准气压",
     "why": "上升通过 TA 时由 QNH 转为 STD；下降通过 TL 时由 STD 转为 QNH。"},
    {"q": "航空器下降通过过渡高度层（TL）时，应：",
     "opts": ["由标准气压调到 QNH", "由 QNH 调到标准气压", "保持标准气压直到落地", "把高度表拨到 QFE"],
     "ans": "由标准气压调到 QNH",
     "why": "下降通过过渡高度层时，气压基准由 STD 改为 QNH。"},
    {"q": "QNH 是指：",
     "opts": ["修正海平面气压，落地读数为机场标高", "场压，落地读数为 0", "标准大气压 1013.25 hPa", "机场最低气压"],
     "ans": "修正海平面气压，落地读数为机场标高",
     "why": "QNH 把气压修正到海平面，使用 QNH 落地时高度表读数为机场标高。"},
    {"q": "QFE 是指：",
     "opts": ["场压，落地读数为 0", "修正海平面气压", "标准气压", "机场温度"],
     "ans": "场压，落地读数为 0",
     "why": "QFE 以机场场面气压为基准，落地时高度表读数为零。"},
    {"q": "RVSM 空域中，FL290 至 FL410 之间的垂直间隔通常是多少？",
     "opts": ["500 ft", "1000 ft", "2000 ft", "3000 ft"],
     "ans": "1000 ft",
     "why": "RVSM 将 FL290 至 FL410 的垂直间隔由 2000 ft 缩小到 1000 ft。"},
    {"q": "航空器进入 RVSM 空域运行的前提是：",
     "opts": ["航空器与机组均获批准且设备符合要求", "只要有应答机即可", "只要飞行员口头申请即可", "只在白天运行即可"],
     "ans": "航空器与机组均获批准且设备符合要求",
     "why": "RVSM 需要航空器、机组和维修方案均获得相应批准，高度表等设备满足精度要求。"},
    {"q": "飞行高度层（FL）的定义是：",
     "opts": ["以标准气压 1013.25 hPa 为基准、每 100 ft 为一层的高度", "以 QNH 为基准的高度", "以 QFE 为基准的高度", "以机场标高为基准的高度"],
     "ans": "以标准气压 1013.25 hPa 为基准、每 100 ft 为一层的高度",
     "why": "FL 使用标准气压基准，以 100 ft 为增量表示。"},
    {"q": "在低温条件下，气压高度表指示高度与真实高度的关系是：",
     "opts": ["指示高度偏高，真实高度偏低", "指示高度偏低，真实高度偏高", "两者始终相等", "只在高原机场有差异"],
     "ans": "指示高度偏高，真实高度偏低",
     "why": "低温使空气密度增大；气压高度表会高于真实高度，超障时要考虑这一误差。"},
    {"q": "以下哪项会使密度高度增大？",
     "opts": ["高温、高湿、高标高、低气压", "低温、干燥、低标高、高气压", "低温、高气压、低标高", "标准大气条件"],
     "ans": "高温、高湿、高标高、低气压",
     "why": "密度高度随气温、湿度、机场标高增加而升高，随气压降低而升高。"},
    {"q": "ICAO A 类空域的特点是：",
     "opts": ["仅允许 IFR，所有航空器提供间隔", "IFR、VFR 均可，VFR 之间只提供交通信息", "不允许 IFR", "没有任何交通服务"],
     "ans": "仅允许 IFR，所有航空器提供间隔",
     "why": "A 类空域只允许 IFR，所有航空器均接受 ATC 间隔服务。"},
    {"q": "ICAO C 类空域中，下列哪项正确？",
     "opts": ["IFR 与所有航空器之间提供间隔，VFR 之间只提供交通信息", "仅 IFR 可进入", "VFR 之间也提供间隔", "不提供 IFR 间隔"],
     "ans": "IFR 与所有航空器之间提供间隔，VFR 之间只提供交通信息",
     "why": "C 类空域 IFR 和 VFR 都可进入；IFR 与 IFR/VFR 均有间隔，VFR 之间提供交通信息。"},
    {"q": "ICAO G 类空域的主要特点是：",
     "opts": ["不提供 ATC 间隔", "仅允许 IFR", "所有航空器都必须接受间隔", "禁止 VFR"],
     "ans": "不提供 ATC 间隔",
     "why": "G 类为非管制空域，不提供 ATC 间隔服务。"},
    {"q": "应答机编码 7500、7600、7700 分别表示：",
     "opts": ["劫机、通信失效、紧急", "通信失效、劫机、紧急", "紧急、劫机、通信失效", "普通、等待、紧急"],
     "ans": "劫机、通信失效、紧急",
     "why": "7500 为非法干扰（劫机），7600 为通信失效，7700 为紧急情况。"},
    {"q": "标准气压基准（STD）通常用于：",
     "opts": ["过渡高度层以上的高空飞行", "机场地面滑行", "进近落地阶段", "等待航线以下"],
     "ans": "过渡高度层以上的高空飞行",
     "why": "高空航路使用标准气压基准，以保证各航空器高度层基准一致。"},
    {"q": "机场标高 1000 ft，QNH 恰好为 1013 hPa。若把高度表拨到 QNH，则在地面时气压高度表读数约为：",
     "opts": ["0 ft", "1000 ft", "2000 ft", "3000 ft"],
     "ans": "1000 ft",
     "why": "QNH 为 1013 hPa（接近标准气压），气压高度等于机场标高，约 1000 ft。"},

    # 三、航空气象（15）
    {"q": "METAR 报告“VRB02MPS”表示：",
     "opts": ["风向不定，风速 2 m/s", "风向 020°，风速 2 m/s", "风向 200°，风速 2 m/s", "静风，风速 2 m/s"],
     "ans": "风向不定，风速 2 m/s",
     "why": "VRB 表示风向不定，02MPS 表示 2 米/秒。"},
    {"q": "METAR 中的“CAVOK”表示：",
     "opts": ["能见度 ≥10 km、无低于 1500 m/5000 ft 的云、无重要天气", "能见度 10 km 且有大雨", "云底高 1500 ft 且无风", "只有轻微降水"],
     "ans": "能见度 ≥10 km、无低于 1500 m/5000 ft 的云、无重要天气",
     "why": "CAVOK 是 Ceiling and Visibility OK 的缩写，表示能见度、云和天气均达到规定标准。"},
    {"q": "TAF 中的“TEMPO”表示：",
     "opts": ["短时间内天气会出现波动", "天气会逐渐变化", "天气将持续稳定", "机场关闭"],
     "ans": "短时间内天气会出现波动",
     "why": "TEMPO 表示短时间内短暂波动，通常每次持续不超过一小时。"},
    {"q": "TAF 中的“BECMG”表示：",
     "opts": ["天气逐渐变化", "短时波动", "雷暴", "能见度良好"],
     "ans": "天气逐渐变化",
     "why": "BECMG 表示天气在指定时段内逐渐变为新的状态。"},
    {"q": "METAR 中“Q1024”表示：",
     "opts": ["QNH 为 1024 hPa", "QFE 为 1024 hPa", "能见度 1024 m", "露点为 10.24°C"],
     "ans": "QNH 为 1024 hPa",
     "why": "Q 表示 QNH，1024 为百帕值。"},
    {"q": "天气现象“FZRA”表示：",
     "opts": ["冻雨", "冻雾", "雷雨", "雨夹雪"],
     "ans": "冻雨",
     "why": "FZ 为 freezing，RA 为 rain，FZRA 即冻雨。"},
    {"q": "天气现象“TSRA”表示：",
     "opts": ["雷雨", "小雨", "阵雨", "冻雨"],
     "ans": "雷雨",
     "why": "TS 为 thunderstorm，RA 为 rain，TSRA 即雷雨。"},
    {"q": "天气现象“GR”表示：",
     "opts": ["冰雹", "霰", "雨夹雪", "冰晶"],
     "ans": "冰雹",
     "why": "GR 为 hail（冰雹）；GS 通常表示小冰雹/霰。"},
    {"q": "进近中遭遇低空风切变时，正确的做法是：",
     "opts": ["立即执行风切变改出程序，保持操纵并报告 ATC", "减小推力保持下滑道", "继续进近争取接地", "关闭自动驾驶并加速"],
     "ans": "立即执行风切变改出程序，保持操纵并报告 ATC",
     "why": "风切变会严重影响性能，应立即执行改出程序，建立正爬升并报告。"},
    {"q": "RVR 是指：",
     "opts": ["沿跑道方向的跑道视程", "气象能见度", "云的垂直高度", "跑道长度"],
     "ans": "沿跑道方向的跑道视程",
     "why": "RVR（Runway Visual Range）是飞行员沿跑道方向能看到的距离。"},
    {"q": "METAR 中“M04/M12”表示：",
     "opts": ["温度 -4°C，露点 -12°C", "温度 4°C，露点 12°C", "温度 -4°F，露点 -12°F", "温度 -4°C，露点 12°C"],
     "ans": "温度 -4°C，露点 -12°C",
     "why": "M 表示零下；M04 为 -4°C，M12 为 -12°C，湿度差较大。"},
    {"q": "TAF 中“BECMG 0608”表示：",
     "opts": ["在 06:00–08:00 UTC 期间逐渐变化", "在 06:00 之前天气改善", "能见度 600–800 m", "持续到 08:00 的雷暴"],
     "ans": "在 06:00–08:00 UTC 期间逐渐变化",
     "why": "BECMG 后接时间，表示在该时段内天气逐渐转变。"},
    {"q": "以下哪组条件最容易产生积冰？",
     "opts": ["0°C 至 -20°C 且有可见水汽", "10°C 以下且空气干燥", "-40°C 以下且晴朗", "高温高湿"],
     "ans": "0°C 至 -20°C 且有可见水汽",
     "why": "过冷水滴在 0°C 至约 -20°C 最易在机体表面结冰。"},
    {"q": "逆温层对天气的主要影响是：",
     "opts": ["层结稳定，易使低能见度和污染物聚集", "加剧垂直对流", "必然产生雷暴", "使风速减弱"],
     "ans": "层结稳定，易使低能见度和污染物聚集",
     "why": "逆温抑制垂直运动，容易形成雾、霾和污染物积聚。"},
    {"q": "微下击暴流（microburst）的典型特征是：",
     "opts": ["近地面强下沉气流和强外流，先顶风后顺风切变", "持续稳定的上升气流", "大范围缓慢增温", "只在夜间出现"],
     "ans": "近地面强下沉气流和强外流，先顶风后顺风切变",
     "why": "微下击暴流造成强烈下沉和近地面辐散，进近中会先遇顶风增升、再遇顺风掉高度。"},

    # 四、航图与仪表进近（18）
    {"q": "ILS 标准下滑道的典型角度是：",
     "opts": ["3°", "5°", "7°", "10°"],
     "ans": "3°",
     "why": "ILS 下滑道通常约 3°，具体以进近图公布为准。"},
    {"q": "MDA 与 DA 的主要区别是：",
     "opts": ["MDA 用于非精密进近，DA 用于精密/APV 进近", "MDA 只用于夜间", "DA 只用于等待航线", "两者完全相同"],
     "ans": "MDA 用于非精密进近，DA 用于精密/APV 进近",
     "why": "非精密进近使用最低下降高度 MDA；精密/APV 使用决断高度 DA。"},
    {"q": "航图上的“IAF”表示：",
     "opts": ["初始进近定位点", "最后进近定位点", "复飞点", "中间进近定位点"],
     "ans": "初始进近定位点",
     "why": "IAF = Initial Approach Fix，初始进近定位点。"},
    {"q": "航图上的“FAF”表示：",
     "opts": ["最后进近定位点", "初始进近定位点", "复飞点", "等待定位点"],
     "ans": "最后进近定位点",
     "why": "FAF = Final Approach Fix，最后进近定位点。"},
    {"q": "航图上的“MAPt”表示：",
     "opts": ["复飞点", "初始进近定位点", "最后进近定位点", "等待定位点"],
     "ans": "复飞点",
     "why": "MAPt = Missed Approach Point，复飞点。"},
    {"q": "“MSA”通常表示：",
     "opts": ["以某定位点为中心、25 海里扇区内的最低安全高度", "等待航线最低高度", "机场场面最低高度", "最低下降高度"],
     "ans": "以某定位点为中心、25 海里扇区内的最低安全高度",
     "why": "MSA 是扇区内保证超障的最低安全高度，通常以 25 NM 为半径。"},
    {"q": "“MHA”通常表示：",
     "opts": ["最低等待高度", "最低安全高度", "最低下降高度", "最低雷达引导高度"],
     "ans": "最低等待高度",
     "why": "MHA 是等待航线的最低等待高度。"},
    {"q": "标准等待航线通常是：",
     "opts": ["右转，14,000 ft 及以下出航边飞行 1 分钟", "左转，出航边 2 分钟", "右转，出航边 2 分钟", "左转，出航边 1 分钟"],
     "ans": "右转，14,000 ft 及以下出航边飞行 1 分钟",
     "why": "标准等待为右转；14,000 ft 及以下出航 1 分钟，以上 1.5 分钟。"},
    {"q": "非标准等待航线是指：",
     "opts": ["左转等待", "右转等待", "等待高度低于 MHA", "不使用计时"],
     "ans": "左转等待",
     "why": "非标准等待为左转，必须在航图上明确标注。"},
    {"q": "VOR 径向线“R-180”表示：",
     "opts": ["从 VOR 台向磁南方位的径向线", "航空器航向 180°", "VOR 频率 180 MHz", "距离 VOR 180 海里"],
     "ans": "从 VOR 台向磁南方位的径向线",
     "why": "Radial 是从 VOR 台向外画出的磁方位线；R-180 即磁南方位。"},
    {"q": "DME 测得的距离是：",
     "opts": ["航空器到 DME 台之间的斜距", "水平地面距离", "航路距离", "跑道长度"],
     "ans": "航空器到 DME 台之间的斜距",
     "why": "DME 提供的是询问机与应答台之间的斜距，高度越高误差越大。"},
    {"q": "DME 圆弧进近中的“DME arc”是指：",
     "opts": ["以 DME 台为圆心保持固定距离的圆弧航迹", "以机场为圆心的圆周", "等待航线的入航边", "跑道中心线延长线"],
     "ans": "以 DME 台为圆心保持固定距离的圆弧航迹",
     "why": "DME arc 通过保持与 DME 台的固定距离来飞圆弧。"},
    {"q": "SID 和 STAR 分别表示：",
     "opts": ["标准仪表离场程序和标准仪表进场程序", "标准进近图和等待程序", "雷达引导和目视盘旋", "机场图和航行资料汇编"],
     "ans": "标准仪表离场程序和标准仪表进场程序",
     "why": "SID = Standard Instrument Departure，STAR = Standard Instrument Arrival。"},
    {"q": "“RVR 550”表示：",
     "opts": ["跑道视程为 550 米", "能见度为 550 英尺", "云底高为 550 米", "跑道长度为 550 米"],
     "ans": "跑道视程为 550 米",
     "why": "RVR 是跑道视程，单位通常为米。"},
    {"q": "进近图标注“MDA 620 (200)”，括号内 200 表示：",
     "opts": ["高于接地区/入口标高的高度", "能见度 200 米", "离场高度 200 ft", "MDA 的修正值"],
     "ans": "高于接地区/入口标高的高度",
     "why": "MDA 为最低下降高度 620 ft；括号内为高于接地区或入口标高的高度。"},
    {"q": "“step-down fix（阶梯下降定位点）”的作用是：",
     "opts": ["在满足条件时允许下降到下一级高度", "飞越该点后必须复飞", "该点之后必须保持平飞", "表示最后进近定位点"],
     "ans": "在满足条件时允许下降到下一级高度",
     "why": "阶梯下降定位点允许航空器在该点下降到较低的公布高度继续进近。"},
    {"q": "等待航线的出航边计时通常从何时开始？",
     "opts": ["正切等待定位点或 VOR 台站时", "进入等待航线时", "开始转弯时", "到达等待高度时"],
     "ans": "正切等待定位点或 VOR 台站时",
     "why": "出航边计时通常从正切定位点/台站开始，到开始转弯为止。"},
    {"q": "最后进近航段通常开始于：",
     "opts": ["最后进近定位点 FAF", "初始进近定位点 IAF", "复飞点 MAPt", "中间进近定位点 IF"],
     "ans": "最后进近定位点 FAF",
     "why": "最后进近航段从 FAF 开始，至复飞点或接地。"},

    # 五、通信、监视与应急（15）
    {"q": "“MAYDAY”和“PAN-PAN”的主要区别是：",
     "opts": ["MAYDAY 表示遇险；PAN-PAN 表示紧急", "两者完全一样", "MAYDAY 用于地面，PAN-PAN 用于空中", "PAN-PAN 比 MAYDAY 更危险"],
     "ans": "MAYDAY 表示遇险；PAN-PAN 表示紧急",
     "why": "MAYDAY 用于遇险（distress），PAN-PAN 用于紧急但尚未到遇险程度。"},
    {"q": "航空紧急频率是：",
     "opts": ["121.5 MHz", "118.0 MHz", "108.1 MHz", "131.0 MHz"],
     "ans": "121.5 MHz",
     "why": "121.5 MHz 是国际航空紧急频率。"},
    {"q": "应答机编码 7600 表示：",
     "opts": ["通信失效", "劫机", "紧急情况", "等待许可"],
     "ans": "通信失效",
     "why": "7600 为无线电通信失效；7500 为劫机，7700 为紧急。"},
    {"q": "当 TCAS 发出的 RA 与 ATC 指令冲突时，飞行员应：",
     "opts": ["先按 RA 操作，并尽快通知 ATC", "严格按 ATC 指令", "忽略 RA", "先询问 ATC 再操作"],
     "ans": "先按 RA 操作，并尽快通知 ATC",
     "why": "TCAS RA 是避免碰撞的紧急指令，优先执行，然后通知 ATC。"},
    {"q": "飞行员报告“minimum fuel”和“MAYDAY FUEL”的区别是：",
     "opts": ["前者表示最低油量，后者表示燃油紧急", "两者相同", "前者表示已无燃油", "后者只用于地面"],
     "ans": "前者表示最低油量，后者表示燃油紧急",
     "why": "Minimum fuel 表示到达备降场后余油不多；Mayday fuel 表示燃油紧急，需要优先处置。"},
    {"q": "航空器遇到多重紧急情况时，飞行员应遵循的优先级是：",
     "opts": ["先操纵飞机，再导航，最后通信", "先通信，再导航，最后操纵", "先导航，再通信，最后操纵", "先关闭所有设备再处理"],
     "ans": "先操纵飞机，再导航，最后通信",
     "why": "Aviate, Navigate, Communicate：先保证飞机安全，再导航，再通信。"},
    {"q": "无线电通话中的“say again”表示：",
     "opts": ["请再说一遍", "请重复你的地址", "请说慢一点", "请确认"],
     "ans": "请再说一遍",
     "why": "Say again 是要求对方重复刚才的内容。"},
    {"q": "ADS-B Out 的含义是：",
     "opts": ["航空器向外广播位置、高度、速度等监视信息", "航空器接收雷达信号", "航空器自动发送放行许可", "航空器自动报告天气"],
     "ans": "航空器向外广播位置、高度、速度等监视信息",
     "why": "ADS-B Out 由航空器自动广播监视数据，供地面和其他航空器接收。"},
    {"q": "Mode C 应答机主要提供：",
     "opts": ["气压高度信息", "航空器型号", "飞行员姓名", "目的地机场"],
     "ans": "气压高度信息",
     "why": "Mode C 在应答中附带气压高度信息。"},
    {"q": "飞行员回复“unable”表示：",
     "opts": ["无法执行该指令", "可以执行", "正在执行", "已经完成"],
     "ans": "无法执行该指令",
     "why": "Unable 表示无法执行，应说明原因或提供可行替代。"},
    {"q": "“standby”表示：",
     "opts": ["稍等，随后联系", "请立即执行", "取消刚才的指令", "确认收到"],
     "ans": "稍等，随后联系",
     "why": "Standby 表示请等待，管制员随后会联系。"},
    {"q": "“go ahead”表示：",
     "opts": ["请讲", "请稍等", "请重复", "请确认"],
     "ans": "请讲",
     "why": "Go ahead 是允许对方开始讲话。"},
    {"q": "“radar service terminated”表示：",
     "opts": ["雷达服务终止，之后按程序或非雷达间隔飞行", "可以关闭应答机", "雷达已失效，所有航空器立即返航", "已获得进近许可"],
     "ans": "雷达服务终止，之后按程序或非雷达间隔飞行",
     "why": "该通知表示 ATC 不再提供雷达服务，后续按相应程序执行。"},
    {"q": "ELT 406 MHz 的主要用途是：",
     "opts": ["应急定位发射机，用于卫星搜救", "机场导航台", "空中交通管制雷达", "气象雷达"],
     "ans": "应急定位发射机，用于卫星搜救",
     "why": "ELT 在事故或迫降时发出遇险信号，406 MHz 用于卫星搜救。"},
    {"q": "“Roger”和“Wilco”的区别是：",
     "opts": ["Roger 表示收到；Wilco 表示收到并执行", "两者相同", "Roger 表示拒绝；Wilco 表示同意", "Roger 只用于地面，Wilco 只用于空中"],
     "ans": "Roger 表示收到；Wilco 表示收到并执行",
     "why": "Roger 仅表示收到；Wilco = will comply，表示收到并将执行。"},

    # 六、导航、尾流、NOTAM 与机场（12）
    {"q": "VOR 的工作频率范围是：",
     "opts": ["108.0–117.95 MHz", "118.0–136.975 MHz", "190–535 kHz", "329–335 MHz"],
     "ans": "108.0–117.95 MHz",
     "why": "VOR 使用 108.0–117.95 MHz，ILS 航向道占用其中部分频段。"},
    {"q": "ILS 航向道（Localizer）的工作频率范围是：",
     "opts": ["108.10–111.95 MHz", "118.0–136.975 MHz", "190–535 kHz", "962–1213 MHz"],
     "ans": "108.10–111.95 MHz",
     "why": "ILS 航向道使用 108.10–111.95 MHz，与 VOR 频段部分重叠。"},
    {"q": "NDB 的工作频率范围是：",
     "opts": ["190–535 kHz", "108.0–117.95 MHz", "118.0–136.975 MHz", "1030–1090 MHz"],
     "ans": "190–535 kHz",
     "why": "NDB 使用中低频 190–535 kHz。"},
    {"q": "ICAO 尾流类别中，A380 属于：",
     "opts": ["超重型（Super/J）", "重型（Heavy/H）", "中型（Medium/M）", "轻型（Light/L）"],
     "ans": "超重型（Super/J）",
     "why": "A380 单独列为超重型（Super/J）；B747 等属于重型。"},
    {"q": "关于尾流，下列说法正确的是：",
     "opts": ["尾流涡旋形成于重型机后下方，轻型机应避免在其后下方飞行", "尾流只存在于跑道表面", "轻型机的尾流比重型机更强", "尾流在无风时立即消失"],
     "ans": "尾流涡旋形成于重型机后下方，轻型机应避免在其后下方飞行",
     "why": "尾流由翼尖涡形成，在重型机后下方最强，轻型机受危害更大。"},
    {"q": "NOTAM 中的“U/S”表示：",
     "opts": ["不工作/不可用", "关闭", "已恢复", "等待许可"],
     "ans": "不工作/不可用",
     "why": "U/S = unserviceable，表示设备或设施不可用。"},
    {"q": "NOTAM 中的“CLSD”表示：",
     "opts": ["关闭", "不工作", "开放", "危险"],
     "ans": "关闭",
     "why": "CLSD = closed，表示关闭。"},
    {"q": "机场“hot spot（热点）”是指：",
     "opts": ["机场内需要特别注意的冲突多发区域", "机场最繁忙的候机楼", "跑道最高温度区", "消防重点区域"],
     "ans": "机场内需要特别注意的冲突多发区域",
     "why": "Hot spot 是机场场面运行中冲突或跑道侵入风险较高的区域，应在机场图上标示。"},
    {"q": "跑道等待位置标志通常由两条实线和两条虚线组成，其含义是：",
     "opts": ["越过前须获得许可，不得进入跑道", "可以自由进入跑道", "起飞位置", "跑道入口标志"],
     "ans": "越过前须获得许可，不得进入跑道",
     "why": "跑道等待位置标志用于标示跑道外等待界限，除非获许可否则不得越过。"},
    {"q": "跑道公布距离中，TORA 表示：",
     "opts": ["起飞滑跑可用距离", "起飞可用距离（含净空道）", "加速停止可用距离", "着陆可用距离"],
     "ans": "起飞滑跑可用距离",
     "why": "TORA = Take-Off Run Available，起飞滑跑可用距离。"},
    {"q": "跑道公布距离中，TODA 表示：",
     "opts": ["起飞可用距离（可含净空道）", "起飞滑跑可用距离", "加速停止可用距离", "着陆可用距离"],
     "ans": "起飞可用距离（可含净空道）",
     "why": "TODA = Take-Off Distance Available，包括起飞滑跑距离和净空道。"},
    {"q": "跑道公布距离中，LDA 表示：",
     "opts": ["着陆可用距离", "起飞滑跑可用距离", "加速停止可用距离", "跑道长度"],
     "ans": "着陆可用距离",
     "why": "LDA = Landing Distance Available，着陆可用距离。"},
]

ATC_SA = [
    {"q": "图中为某 VOR/DME 台的标注：114.3 CHY，下方标有 DME。请解释“114.3”“CHY”和“DME”分别表示什么。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="VOR DME 台标注">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<line x1="40" y1="120" x2="580" y2="120" stroke="#9aabb8" stroke-dasharray="6 6"/>
<circle cx="180" cy="95" r="34" fill="none" stroke="#00447b" stroke-width="3"/>
<circle cx="180" cy="95" r="6" fill="#00447b"/>
<path d="M150 120 L180 61 L210 120" fill="none" stroke="#0b9ed6" stroke-width="3"/>
<text x="235" y="82" font-family="sans-serif" font-size="26" font-weight="700" fill="#00447b">114.3 CHY</text>
<text x="235" y="118" font-family="sans-serif" font-size="18" fill="#1d1d1f">DME</text>
<text x="235" y="148" font-family="sans-serif" font-size="15" fill="#6e6e73">台站标注</text>
</svg>""",
     "kw": [["114.3", "频率", "FREQUENCY"], ["CHY", "识别", "代码", "呼号", "信标"], ["DME", "测距", "距离"]],
     "why": "114.3 是 VOR 的工作频率（MHz）；CHY 是该台的识别码；DME 是测距仪，提供斜距。"},
    {"q": "图中高度层标注为 FL180，气压基准标注为 QNH 1013（STD）。请解释 FL180 的含义，以及此时应使用什么气压基准。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="FL180 与 STD">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<rect x="50" y="88" width="520" height="36" fill="#dff1fb" stroke="#0b9ed6" stroke-width="2"/>
<line x1="50" y1="124" x2="570" y2="124" stroke="#00447b" stroke-width="2"/>
<text x="270" y="113" text-anchor="middle" font-family="sans-serif" font-size="24" font-weight="700" fill="#00447b">FL180</text>
<text x="50" y="58" font-family="sans-serif" font-size="18" fill="#1d1d1f">QNH 1013 / STD</text>
</svg>""",
     "kw": [["FL180", "高度层", "飞行高度层"], ["标准气压", "1013", "STD", "QNE"]],
     "why": "FL180 是以标准气压为基准的飞行高度层，即约 18,000 英尺；此时使用标准气压基准（QNH 1013/STD）。"},
    {"q": "图中进近图标注“MDA 620 (200)”。请解释 MDA 和括号内的 200 分别表示什么。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="MDA 620 (200)">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<line x1="60" y1="60" x2="560" y2="60" stroke="#9aabb8" stroke-dasharray="5 5"/>
<line x1="60" y1="132" x2="560" y2="132" stroke="#00447b" stroke-width="2"/>
<path d="M80 132 L250 75 L360 75 L540 132" fill="none" stroke="#0b9ed6" stroke-width="3"/>
<text x="390" y="58" font-family="sans-serif" font-size="22" font-weight="700" fill="#00447b">MDA 620 (200)</text>
<text x="60" y="165" font-family="sans-serif" font-size="15" fill="#6e6e73">进近图局部</text>
</svg>""",
     "kw": [["最低下降高度", "MDA"], ["200"], ["TDZ", "接地区", "入口", "场高", "离地", "高于"]],
     "why": "MDA 为最低下降高度 620 ft；括号内 200 是高于接地区/入口标高的高度。"},
    {"q": "图中标出了 IAF、FAF 和 MAPt。请分别写出这三个缩写的中文含义。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="IAF FAF MAPt">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<line x1="50" y1="100" x2="570" y2="100" stroke="#9aabb8" stroke-dasharray="6 6"/>
<circle cx="110" cy="100" r="11" fill="#0b9ed6"/><text x="80" y="72" font-family="sans-serif" font-size="18" font-weight="700" fill="#00447b">IAF</text>
<circle cx="270" cy="100" r="11" fill="#0b9ed6"/><text x="250" y="72" font-family="sans-serif" font-size="18" font-weight="700" fill="#00447b">FAF</text>
<circle cx="470" cy="100" r="11" fill="#0b9ed6"/><text x="448" y="72" font-family="sans-serif" font-size="18" font-weight="700" fill="#00447b">MAPt</text>
<path d="M110 100 L270 100 L470 100" fill="none" stroke="#00447b" stroke-width="2"/>
<text x="50" y="150" font-family="sans-serif" font-size="15" fill="#6e6e73">仪表进近航段示意</text>
</svg>""",
     "kw": [["初始进近定位点", "IAF"], ["最后进近定位点", "FAF"], ["复飞点", "MAPt"]],
     "why": "IAF = 初始进近定位点；FAF = 最后进近定位点；MAPt = 复飞点。"},
    {"q": "图中为标准等待航线，标注 1 MIN 和 MAX 230 KT。请解释出航时间 1 分钟和最大速度 230 节的含义。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="等待航线 1 MIN MAX 230 KT">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<path d="M130 80 C130 45 500 45 500 80 C500 115 130 115 130 80 Z" fill="none" stroke="#0b9ed6" stroke-width="3"/>
<path d="M260 80 L480 80" fill="none" stroke="#9aabb8" stroke-width="2"/>
<text x="300" y="135" font-family="sans-serif" font-size="22" font-weight="700" fill="#00447b">1 MIN</text>
<text x="300" y="163" font-family="sans-serif" font-size="18" fill="#00447b">MAX 230 KT</text>
<circle cx="130" cy="80" r="7" fill="#00447b"/>
</svg>""",
     "kw": [["出航", "1分钟", "1 MIN", "1MIN"], ["最大", "230", "速度"]],
     "why": "出航边飞行 1 分钟，最大指示空速为 230 节（以航图/规章公布为准）。"},
    {"q": "图中跑道数据表给出 TORA 3200 m、TODA 3500 m。请解释 TORA 和 TODA 的含义，并说明 TODA 为什么更长。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="TORA TODA">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<text x="40" y="50" font-family="sans-serif" font-size="19" font-weight="700" fill="#00447b">TAKE-OFF DISTANCES</text>
<text x="40" y="94" font-family="monospace" font-size="22" fill="#1d1d1f">TORA 3200 m</text>
<text x="40" y="128" font-family="monospace" font-size="22" fill="#1d1d1f">TODA 3500 m</text>
<line x1="40" y1="145" x2="580" y2="145" stroke="#b9cbd8"/>
<text x="40" y="170" font-family="sans-serif" font-size="14" fill="#6e6e73">跑道公布距离（示意）</text>
</svg>""",
     "kw": [["起飞滑跑", "TORA"], ["起飞距离", "起飞可用距离", "TODA"], ["净空", "越障", "CLEARWAY", "净空道"]],
     "why": "TORA 为起飞滑跑可用距离；TODA 为起飞可用距离，包含净空道，因此通常大于或等于 TORA。"},
    {"q": "图中 PAPI 显示两红两白（2 红 2 白）。请解释这组灯光表示什么。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="PAPI 两红两白">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<rect x="60" y="70" width="500" height="64" rx="8" fill="#263238"/>
<circle cx="170" cy="102" r="18" fill="#e53935"/><circle cx="230" cy="102" r="18" fill="#e53935"/>
<circle cx="300" cy="102" r="18" fill="#ffffff"/><circle cx="360" cy="102" r="18" fill="#ffffff"/>
<text x="400" y="112" font-family="sans-serif" font-size="20" font-weight="700" fill="#00447b">2 RED / 2 WHITE</text>
<text x="60" y="160" font-family="sans-serif" font-size="15" fill="#6e6e73">PAPI 灯光示意</text>
</svg>""",
     "kw": [["下滑道", "下滑", "GLIDE"], ["正确", "标准", "正常"]],
     "why": "两红两白表示航空器处于正确（标准）的下滑道上。"},
    {"q": "图中风羽符号表示什么？请写出风向和风速。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="风羽符号">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<line x1="380" y1="130" x2="380" y2="30" stroke="#00447b" stroke-width="4"/>
<line x1="380" y1="30" x2="440" y2="18" stroke="#00447b" stroke-width="4"/>
<line x1="380" y1="48" x2="440" y2="36" stroke="#00447b" stroke-width="4"/>
<line x1="380" y1="66" x2="440" y2="54" stroke="#00447b" stroke-width="4"/>
<line x1="380" y1="84" x2="430" y2="75" stroke="#00447b" stroke-width="4"/>
<line x1="380" y1="102" x2="420" y2="96" stroke="#00447b" stroke-width="4"/>
<text x="60" y="80" font-family="sans-serif" font-size="18" fill="#1d1d1f">风羽示意</text>
</svg>""",
     "kw": [["北风", "北", "360", "0度", "0°"], ["50", "50节", "50KT"]],
     "why": "风杆指向来风方向；图中为北风（360°），带 5 根 10 节风羽，风速 50 节。"},
    {"q": "图中标注 RVR 550 m。请解释 RVR 的含义，以及 550 表示什么。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="RVR 550 m">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<rect x="80" y="75" width="460" height="40" fill="#4a4a4a" stroke="#1d1d1f"/>
<line x1="80" y1="95" x2="540" y2="95" stroke="#ffffff" stroke-width="2" stroke-dasharray="16 10"/>
<text x="180" y="55" font-family="sans-serif" font-size="24" font-weight="700" fill="#00447b">RVR 550 m</text>
<path d="M120 140 L500 140" fill="none" stroke="#0b9ed6" stroke-width="2"/>
<text x="270" y="170" font-family="sans-serif" font-size="15" fill="#6e6e73">跑道示意</text>
</svg>""",
     "kw": [["跑道视程", "RVR"], ["550"], ["米", "M"]],
     "why": "RVR 是沿跑道方向的跑道视程；550 表示跑道视程为 550 米。"},
    {"q": "图中等待航线标注 MHA 2400 ft，扇区标注 MSA 3600 ft。请解释 MHA 与 MSA 的区别。",
     "svg": """<svg viewBox="0 0 620 190" width="100%" role="img" aria-label="MHA MSA">
<rect x="1" y="1" width="618" height="188" fill="#f7fbff" stroke="#c9dcec"/>
<path d="M90 100 L310 20 L530 100 Z" fill="#e8f5fd" stroke="#0b9ed6" stroke-width="2"/>
<path d="M90 100 C90 45 510 45 510 100 C510 150 90 150 90 100 Z" fill="none" stroke="#00447b" stroke-width="3"/>
<text x="210" y="135" font-family="sans-serif" font-size="20" font-weight="700" fill="#00447b">MHA 2400 ft</text>
<text x="60" y="50" font-family="sans-serif" font-size="20" font-weight="700" fill="#00447b">MSA 3600 ft</text>
<line x1="310" y1="100" x2="310" y2="40" stroke="#9aabb8" stroke-dasharray="4 4"/>
</svg>""",
     "kw": [["最低等待高度", "MHA"], ["最低安全高度", "MSA"]],
     "why": "MHA 是等待航线的最低等待高度；MSA 是区域/扇区内保证超障的最低安全高度，通常高于 MHA。"},
]


@app.route('/exam')
@login_required
def exam_page():
    db = get_db()
    u = current_user()
    import json as _json
    passed = db.execute('SELECT score,total FROM exam_passes WHERE user_id=?', (u['id'],)).fetchone()
    status = ('<p>当前状态：<b>已通过</b>（%d/%d 题）</p>' % (passed['score'], passed['total'])) if passed else '<p class="muted">还没有通过晋升考试。至少答对 8 / 11 题即可通过；副驾驶 / 机长请到考核中心参加 C 级 / B 级考核。</p>'
    qs = [{'q': q['q'], 'opts': q['opts'], 'a': q['a'], 'why': q['why']} for q in QUIZ]
    html = ('<h2 class="pagetitle">晋升考试</h2><p class="pagesub">共 %d 题，答对 8 题即通过 ｜ <a href="/exams">考核中心（C级/B级）</a> ｜ <a href="/atc-exam">管制考试（100题，90分及格）</a></p>'
            '<div class="card">%s</div><div id="quizBox"></div>'
            '<script>var EXAM=' + _json.dumps(qs, ensure_ascii=False) + r""";
var exPicked={}, exDone=false;
function exDraw(){
  var box=document.getElementById('quizBox');
  box.innerHTML=EXAM.map(function(q,i){
    return '<div class="card quizq"><h3>'+(i+1)+'. '+exEsc(q.q)+'</h3><div class="quizopts">'+
      q.opts.map(function(o,j){return '<label class="quizopt"><input type="radio" name="q'+i+'" value="'+j+'"> '+exEsc(o)+'</label>';}).join('')+
      '</div><div class="quizwhy" id="why'+i+'"></div></div>';
  }).join('')+'<div style="text-align:center;margin:12px 0 24px"><button class="btn" id="exSubmit" type="button">交卷</button></div>';
  box.querySelectorAll('input[type=radio]').forEach(function(r){ r.onchange=function(){ exPicked[r.name]=Number(r.value); }; });
  document.getElementById('exSubmit').onclick=exSubmit;
}
function exEsc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
function exSubmit(){
  if(exDone) return;
  var score=0;
  EXAM.forEach(function(q,i){
    var sel=exPicked['q'+i];
    var w=document.getElementById('why'+i);
    if(sel===q.a){ score++; w.innerHTML='<span style="color:var(--green)">✓ 正确：'+exEsc(q.why||'')+'</span>'; }
    else { w.innerHTML='<span style="color:#c0392b">✗ 正确答案：'+exEsc(q.opts[q.a])+'。'+exEsc(q.why||'')+'</span>'; }
  });
  var total=EXAM.length;
  fetch('/exam/submit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({score:score,total:total})})
   .then(function(r){return r.json();}).then(function(j){
     exDone=true;
     alert('得分：'+score+' / '+total+'，'+(j.passed?'通过！可以去申请晋升了。':'未通过，继续加油！'));
     if(j.passed) location.reload();
   }).catch(function(){ alert('提交失败，请重试'); });
}
exDraw();
</script>""")
    return render(html, '晋升考试')


@app.route('/exam/submit', methods=['POST'])
@login_required
def exam_submit():
    u = current_user()
    data = request.get_json(silent=True) or {}
    try:
        score = int(data.get('score', 0))
        total = int(data.get('total', 11))
    except (TypeError, ValueError):
        return jsonify({'ok': False})
    score = max(0, min(score, total))
    passed = score >= 8
    if passed:
        db = get_db()
        db.execute('INSERT OR REPLACE INTO exam_passes(user_id,score,total,created_at) VALUES(?,?,?,?)',
                   (u['id'], score, total, now_str()))
        db.commit()
    return jsonify({'ok': True, 'passed': passed, 'score': score, 'total': total})


# ---------------- 管制考试（100 题 · 90 分及格 · 通过后语音通话面试） ----------------
ATC_PASS_SCORE = 90
ATC_TOTAL = len(ATC_MC) + len(ATC_SA)


def _atc_norm(s):
    return re.sub(r'\s+', '', (s or '').upper())


def _atc_sa_ok(answer, groups):
    a = _atc_norm(answer)
    if not a:
        return False
    for group in groups:
        if not any(_atc_norm(k) in a for k in group):
            return False
    return True


def _atc_mc_html(num, item):
    parts = ['<div class="quizq atcq" id="atcq%d">' % num,
             '<p><b>%d.</b> %s</p>' % (num, esc_html(item['q'])),
             '<div class="quizopts">']
    for j, opt in enumerate(item['opts']):
        parts.append('<label class="quizopt"><input type="radio" name="q%d" value="%d"> %s</label>'
                     % (num, j, esc_html(opt)))
    parts.append('</div></div>')
    return ''.join(parts)


def _atc_sa_html(num, item):
    return ('<div class="quizq atcq" id="atcq%d">'
            '<p><b>%d.</b> %s</p>'
            '<div class="atc-svg">%s</div>'
            '<div class="atc-sa"><label>你的解释（简答，按关键词评分）'
            '<textarea name="q%d" rows="3" maxlength="600" placeholder="请结合图中标注写出含义，例如符号/数字/字母分别代表什么"></textarea>'
            '</label></div></div>') % (num, num, esc_html(item['q']), item['svg'], num)


def _atc_wrong_html(wrong):
    if not wrong:
        return '<div class="card"><h3>错题回顾</h3><p class="muted">全部正确。</p></div>'
    parts = ['<div class="card"><h3>错题回顾（%d 题）</h3>' % len(wrong)]
    for kind, num, item, extra in wrong:
        if kind == 'mc':
            if isinstance(extra, int) and 0 <= extra < len(item['opts']):
                yours = item['opts'][extra]
            else:
                yours = '未作答'
            body = ('<p><b>你的答案：</b>%s</p>'
                    '<p><b>正确答案：</b>%s</p>'
                    '<p><b>解析：</b>%s</p>') % (esc_html(yours), esc_html(item['ans']), esc_html(item.get('why', '')))
            head = '单选'
        else:
            yours = extra or '未作答'
            body = ('<p><b>你的回答：</b>%s</p>'
                    '<p><b>参考答案：</b>%s</p>') % (esc_html(yours), esc_html(item.get('why', '')))
            head = '航图释义'
        parts.append('<details class="faq"><summary><b>第 %d 题</b>（%s）</summary><div class="atc-wrongbody">%s</div></details>'
                     % (num, head, body))
    parts.append('</div>')
    return ''.join(parts)


@app.route('/atc-exam', methods=['GET', 'POST'])
@login_required
def atc_exam_page():
    db = get_db()
    u = current_user()

    if request.method == 'POST':
        mc_ok = 0
        sa_ok = 0
        wrong = []
        unanswered = 0

        for i, item in enumerate(ATC_MC):
            num = i + 1
            raw = request.form.get('q%d' % num)
            chosen = None
            if raw is not None:
                try:
                    chosen = int(raw)
                except (TypeError, ValueError):
                    chosen = None
            correct_index = item['opts'].index(item['ans'])
            if chosen == correct_index:
                mc_ok += 1
            else:
                if chosen is None:
                    unanswered += 1
                wrong.append(('mc', num, item, chosen))

        for j, item in enumerate(ATC_SA):
            num = len(ATC_MC) + j + 1
            ans = (request.form.get('q%d' % num) or '').strip()
            if not ans:
                unanswered += 1
            if _atc_sa_ok(ans, item['kw']):
                sa_ok += 1
            else:
                wrong.append(('sa', num, item, ans))

        score = mc_ok + sa_ok
        passed = score >= ATC_PASS_SCORE
        db.execute('INSERT INTO atc_exam_results(user_id,score,total,passed,created_at) VALUES(?,?,?,?,?)',
                   (u['id'], score, ATC_TOTAL, 1 if passed else 0, now_str()))
        db.commit()

        if passed:
            flash('已通过管制考试：%d / 100。下一步请联系 3107655912 进行语音通话面试。' % score, 'ok')
            notify(u['id'], '你已通过管制考试（%d / 100）。下一步请联系 3107655912 进行语音通话面试；面试通过后再调整职位。' % score, '/atc-exam')
            db.commit()
        else:
            flash('管制考试未通过：%d / 100，及格线 90 分。' % score, 'warn')

        res = ['<h2 class="pagetitle">管制考试成绩</h2>',
               '<div class="card atc-result">',
               '<div class="atc-score">%d<span> / %d</span></div>' % (score, ATC_TOTAL),
               '<p class="atc-verdict">%s</p>' % ('通过（90 分及以上）' if passed else '未通过（及格线 90 分）'),
               '<p class="muted">单选 %d / %d ｜ 航图释义 %d / %d ｜ 未作答 %d 题</p>'
               % (mc_ok, len(ATC_MC), sa_ok, len(ATC_SA), unanswered)]
        res.append('<p><a class="btn" href="/atc-exam">再考一次</a> '
                   '<a class="btn ghost" href="/profile">个人中心</a></p></div>')
        if passed:
            res.append('<div class="card atc-interview"><h3>下一步：语音通话面试</h3>'
                       '<p>你已通过管制考试，但不会直接晋升为管制。请<strong>联系 3107655912</strong> 进行语音通话面试。</p>'
                       '<p class="muted">面试通过后，由管理员将你的职位调整为「管制」；目前职位保持不变。</p></div>')
        res.append(_atc_wrong_html(wrong))
        res.append('<div class="card"><p class="muted">每次考试成绩都会记录；通过后不会自动晋升，需联系 3107655912 进行语音通话面试，面试通过后再调整职位。</p></div>')
        return render(''.join(res), '管制考试成绩')

    # GET：显示最近成绩和 100 道题
    hist = db.execute('SELECT score,total,passed,created_at FROM atc_exam_results WHERE user_id=? ORDER BY id DESC LIMIT 8',
                      (u['id'],)).fetchall()
    best_row = db.execute('SELECT MAX(score) AS m FROM atc_exam_results WHERE user_id=?', (u['id'],)).fetchone()
    best = best_row['m'] if best_row and best_row['m'] is not None else None
    passed_any = db.execute('SELECT 1 FROM atc_exam_results WHERE user_id=? AND passed=1 LIMIT 1',
                            (u['id'],)).fetchone()
    total_count = db.execute('SELECT COUNT(*) AS c FROM atc_exam_results WHERE user_id=?', (u['id'],)).fetchone()['c']
    if passed_any:
        status = '已通过管制考试（最好成绩 %d / 100，下一步请联系 3107655912 语音通话面试）' % (best or 0)
    elif best is not None:
        status = '尚未通过（最好成绩 %d / 100，及格线 90 分）' % best
    else:
        status = '尚未参加考试'

    rows = ''.join('<tr><td>%s</td><td>%d / %d</td><td>%s</td></tr>'
                   % (esc_html(r['created_at'][:16]), r['score'], r['total'], '通过' if r['passed'] else '未通过')
                   for r in hist)
    hist_html = ''
    if rows:
        hist_html = ('<div class="card"><h3>最近成绩（共 %d 次）</h3><table class="tbl"><thead><tr><th>时间</th><th>成绩</th><th>结果</th></tr></thead>'
                     '<tbody>%s</tbody></table></div>' % (total_count, rows))

    parts = ['<h2 class="pagetitle">管制考试</h2>',
             '<p class="pagesub">90 道单选 + 10 道航图释义简答 ｜ 满分 100 分 ｜ 90 分及以上及格 ｜ 通过后联系 3107655912 语音通话面试</p>',
             '<div class="card"><p class="muted">当前职位：<b>%s</b> ｜ 考试状态：%s ｜ <a href="/exam">普通晋升考试</a> ｜ <a href="/atc">管制席位</a></p>'
             % (esc_html(u['position'] or '成员'), esc_html(status))]
    parts.append('<p class="muted">规则：共 100 题，满分 100 分；第 91–100 题为航图释义简答，需要写出图中标注的含义，按关键词自动评分（未答到全部关键词不得分）。90 分及以上通过；通过后不会自动晋升，需要联系 3107655912 进行语音通话面试，面试通过后再调整职位。可重复考试，成绩会记录。</p>')
    parts.append('<p class="muted">注意：通过后不会自动改变职位；请主动联系 3107655912 预约语音通话面试。</p>')
    if passed_any:
        parts.append('<p><b>面试联系方式：3107655912</b></p>')
    parts.append('<p class="muted">共 100 题 · 已作答 <b class="atcCount">0</b> / 100（未作答按错误计）</p></div>')
    parts.append(hist_html)
    parts.append('<form method="post" id="atcForm" autocomplete="off">')

    idx = 0
    for sec_title, sec_count in ATC_SECTIONS:
        parts.append('<h3 class="atc-sec">%s</h3>' % esc_html(sec_title))
        for _ in range(sec_count):
            item = ATC_MC[idx]
            parts.append(_atc_mc_html(idx + 1, item))
            idx += 1
    parts.append('<h3 class="atc-sec">七、航图释义（简答，10 题）</h3>')
    parts.append('<div class="card"><p class="muted">以下 10 题请根据图中标注写出含义；按关键词评分，写出全部关键点才得分。</p></div>')
    for j, item in enumerate(ATC_SA):
        parts.append(_atc_sa_html(len(ATC_MC) + j + 1, item))

    parts.append('<div class="card" style="text-align:center"><p class="muted">共 100 题 · 已作答 <b class="atcCount">0</b> / 100</p>'
                 '<button class="btn" type="submit">交卷（100 题）</button></div></form>')
    parts.append("""<script>
(function(){
  var f=document.getElementById('atcForm');
  if(!f) return;
  function cnt(){
    var mc=f.querySelectorAll('input[type=radio]:checked').length;
    var sa=0;
    f.querySelectorAll('textarea').forEach(function(t){ if(t.value.trim()) sa++; });
    return mc+sa;
  }
  function upd(){
    var n=cnt();
    document.querySelectorAll('.atcCount').forEach(function(e){ e.textContent=n; });
  }
  f.addEventListener('change', upd);
  f.addEventListener('input', upd);
  upd();
  f.addEventListener('submit', function(e){
    var n=cnt();
    if(n<100){
      if(!confirm('还有 '+(100-n)+' 题未作答，未作答按错误计。确定交卷吗？')) e.preventDefault();
    }
  });
})();
</script>""")
    return render(''.join(parts), '管制考试')


# ---------------- 管制席位 / 席位权限 ----------------
ATC_SEAT_DEFS = [
    ('seat_del', 'DEL', '放行'),
    ('seat_gnd', 'GND', '地面'),
    ('seat_twr', 'TWR', '塔台'),
    ('seat_ptwr', 'PTWR', 'PTWR'),
    ('seat_app', 'APP', '进近'),
    ('seat_ctr', 'CTR', '区调'),
    ('seat_fss', 'FSS', 'FSS'),
]
ATC_SEAT_CODES = [x[1] for x in ATC_SEAT_DEFS]
ATC_SEAT_COL = dict((x[1], x[0]) for x in ATC_SEAT_DEFS)
ATC_SEAT_LABEL = {
    '无': '无', 'DEL': '放行 DEL', 'GND': '地面 GND', 'TWR': '塔台 TWR',
    'PTWR': 'PTWR', 'APP': '进近 APP', 'CTR': '区调 CTR', 'FSS': 'FSS',
}
ATC_RANKS = ['管制员', '实习管制员', '管制教员']
ATC_RATINGS = ['无', 'S1', 'S2', 'S3', 'C1', 'C2', 'C3', 'I1', 'I2', 'I3']
ATC_SEAT_STATES = ['可用', '见习', '无']
ATC_ONOFF = ['关闭', '开启']


def _atc_profile(r):
    """把 users LEFT JOIN atc_members 的一行整理成席位资料。"""
    keys = r.keys()

    def gv(name, default=''):
        v = r[name] if name in keys else None
        return v if v not in (None, '') else default

    b = {
        'id': r['id'],
        'username': r['username'],
        'name': r['nickname'] or r['username'],
        'cid': gv('atc_cid', str(r['id'])),
        'rank': gv('atc_rank', '管制员'),
        'platform': gv('platform', '默认平台'),
        'rating': gv('rating', '无'),
        'atc_minutes': int(r['atc_minutes'] or 0) if 'atc_minutes' in keys else 0,
        'instructor': gv('instructor', ''),
        'allow_event': gv('allow_event', '关闭'),
        'allow_online': gv('allow_online', '关闭'),
        'current_seat': gv('current_seat', '无'),
        'fsd_last_login': gv('fsd_last_login', ''),
        'last_seen': r['last_seen'] or '',
    }
    for col, code, label in ATC_SEAT_DEFS:
        b[col] = gv(col, '无')
    return b


def _atc_members(db):
    rows = db.execute(
        'SELECT u.id,u.username,u.nickname,u.position,u.last_seen,'
        'a.atc_cid,a.atc_rank,a.platform,a.rating,a.atc_minutes,a.instructor,'
        'a.seat_del,a.seat_gnd,a.seat_twr,a.seat_ptwr,a.seat_app,a.seat_ctr,a.seat_fss,'
        'a.allow_event,a.allow_online,a.current_seat,a.fsd_last_login '
        'FROM users u LEFT JOIN atc_members a ON a.user_id=u.id '
        "WHERE u.position='管制' ORDER BY u.id"
    ).fetchall()
    return [_atc_profile(r) for r in rows]


def _atc_fmt_minutes(m):
    m = max(0, int(m or 0))
    d, h, mi = m // 1440, (m % 1440) // 60, m % 60
    parts = []
    if d:
        parts.append('%d天' % d)
    if h:
        parts.append('%d小时' % h)
    if mi or not parts:
        parts.append('%d分' % mi)
    return ''.join(parts)


def _atc_chips(m):
    cls_map = {'可用': 'ok', '见习': 'obs', '无': 'no'}
    parts = []
    for col, code, label in ATC_SEAT_DEFS:
        st = m[col]
        parts.append('<span class="atcchip %s" title="%s">%s %s</span>'
                     % ('ok' if st == '可用' else ('obs' if st == '见习' else 'no'),
                        esc_html(label), code, esc_html(st)))
    parts.append('<span class="atcchip %s">活动 %s</span>'
                 % ('on' if m['allow_event'] == '开启' else 'off', esc_html(m['allow_event'])))
    parts.append('<span class="atcchip %s">在线 %s</span>'
                 % ('on' if m['allow_online'] == '开启' else 'off', esc_html(m['allow_online'])))
    return ''.join(parts)


def _atc_sel(name, options, current, labels=None):
    out = ['<select name="%s">' % name]
    for opt in options:
        label = labels.get(opt, opt) if labels else opt
        out.append('<option value="%s"%s>%s</option>'
                   % (esc_html(opt), ' selected' if str(opt) == str(current) else '', esc_html(label)))
    out.append('</select>')
    return ''.join(out)


def is_atc_instructor(u):
    """管制教员可管理席位权限（需职位为管制且职级为管制教员）。"""
    if not u or u['position'] != '管制':
        return False
    row = get_db().execute('SELECT atc_rank FROM atc_members WHERE user_id=?', (u['id'],)).fetchone()
    return bool(row and row['atc_rank'] == '管制教员')


@app.route('/atc')
def atc_page():
    db = get_db()
    u = current_user()
    mgr = is_manager(u) or is_atc_instructor(u)
    q = (request.args.get('q') or '').strip()[:40]
    all_members = _atc_members(db)
    members = all_members
    if q:
        qq = q.lower()
        members = [m for m in all_members if qq in ' '.join([
            m['cid'], m['name'], m['username'], m['rank'], m['platform'], m['rating']
        ]).lower()]
    online = [m for m in all_members if m['allow_online'] == '开启']
    active = [m for m in online if m['current_seat'] in ATC_SEAT_COL]
    if active:
        cur_seat = ATC_SEAT_LABEL.get(active[0]['current_seat'], active[0]['current_seat'])
        cur_note = active[0]['name']
        if len(active) > 1:
            cur_note += ' 等 %d 人' % len(active)
    elif online:
        cur_seat = '无'
        cur_note = '在线但未选当前席位'
    else:
        cur_seat = '无'
        cur_note = '暂无管制在线'

    parts = ['<h2 class="pagetitle">管制席位</h2>',
             '<p class="pagesub">管制成员与席位权限概览 ｜ 席位：DEL 放行 · GND 地面 · TWR 塔台 · PTWR · APP 进近 · CTR 区调 · FSS</p>',
             '<div class="atc-cards">',
             '<div class="card"><div class="atc-card-label">当前管制席位</div>'
             '<div class="atc-card-value">%s</div><p class="muted" style="font-size:12px;margin:4px 0 0">%s</p></div>'
             % (esc_html(cur_seat), esc_html(cur_note)),
             '<div class="card"><div class="atc-card-label">管制成员</div>'
             '<div class="atc-card-value">%d</div><p class="muted" style="font-size:12px;margin:4px 0 0">当前职位为管制</p></div>'
             % len(all_members),
             '<div class="card"><div class="atc-card-label">在线管制</div>'
             '<div class="atc-card-value">%d</div><p class="muted" style="font-size:12px;margin:4px 0 0">在线权限为开启</p></div>'
             % len(online),
             '<div class="card"><div class="atc-card-label">管制考试</div>'
             '<div class="atc-card-value">开放中</div><p style="font-size:12px;margin:4px 0 0"><a href="/atc-exam">去参加管制考试 →</a></p></div>',
             '</div>']

    title = '编辑管制成员' if mgr else '管制成员'
    search = ('<form method="get" action="/atc" class="atc-search">'
              '<input name="q" value="%s" placeholder="搜索 CID / 姓名 / 职级 / 平台 / Rating">'
              '<button class="btn small" type="submit">搜索</button></form>' % esc_html(q))
    parts.append('<div class="card"><div class="atc-head"><h3>%s</h3>%s</div>' % (esc_html(title), search))
    if mgr:
        parts.append('<p class="muted" style="font-size:12.5px">成员通过管制考试和语音面试后，由管理员在成员管理里设为「管制」；这里分配其可值守的席位权限。</p>')
    parts.append('<div style="overflow-x:auto"><table class="tbl atc-tbl"><thead><tr>'
                 '<th>CID</th><th>姓名</th><th>职级</th><th>平台</th><th>Rating</th><th>管制时长</th>'
                 '<th>教员</th><th>权限概览</th><th>FSD 最后登录</th><th>最后访问</th>%s</tr></thead><tbody>'
                 % ('<th></th>' if mgr else ''))
    if members:
        for m in members:
            parts.append('<tr><td>%s</td><td><a href="/member/%d">%s</a></td><td>%s</td><td>%s</td>'
                         '<td>%s</td><td>%s</td><td>%s</td>'
                         '<td style="white-space:normal;min-width:290px">%s</td>'
                         '<td>%s</td><td>%s</td>%s</tr>'
                         % (esc_html(m['cid']), m['id'], esc_html(m['name']), esc_html(m['rank']),
                            esc_html(m['platform']), esc_html(m['rating']),
                            esc_html(_atc_fmt_minutes(m['atc_minutes'])),
                            esc_html(m['instructor'] or '—'), _atc_chips(m),
                            esc_html((m['fsd_last_login'] or '—')[:19]),
                            esc_html((m['last_seen'] or '—')[:16]),
                            ('<td><a class="btn small" href="/atc/edit/%d">编辑</a></td>' % m['id']) if mgr else ''))
    else:
        msg = '没有找到匹配的管制成员。' if (q and all_members) else '暂无管制成员。成员通过管制考试、语音面试后，由管理员在成员管理里设为「管制」，再到这里分配席位权限。'
        parts.append('<tr><td colspan="%d" class="muted">%s</td></tr>' % (11 if mgr else 10, esc_html(msg)))
    parts.append('</tbody></table></div></div>')

    parts.append('<div class="card"><h3>席位权限说明</h3>'
                 '<p class="muted">可用 = 可独立值守；见习 = 需教员带岗；无 = 不可值守。活动 / 在线为该成员当前权限状态。'
                 '成为管制：先通过管制考试（100 题，90 分及格），再联系 3107655912 进行语音通话面试，面试通过后由管理员设为管制并分配席位。</p></div>')
    return render(''.join(parts), '管制席位')


@app.route('/atc/edit/<int:uid>', methods=['GET', 'POST'])
@login_required
def atc_member_edit(uid):
    db = get_db()
    u = current_user()
    if not (is_manager(u) or is_atc_instructor(u)):
        flash('需要管理员或管制教员权限', 'warn')
        return redirect(url_for('atc_page'))
    target = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not target:
        flash('成员不存在', 'warn')
        return redirect(url_for('atc_page'))
    if target['position'] != '管制':
        flash('请先在成员管理中将该成员职位设为「管制」，再来分配席位权限', 'warn')
        return redirect(url_for('atc_page'))
    prof = db.execute('SELECT * FROM atc_members WHERE user_id=?', (uid,)).fetchone()
    # 直接用 prof / 默认值组装，避免伪造 sqlite Row
    def pv(name, default=''):
        return (prof[name] if prof and prof[name] not in (None, '') else default)
    cur = {
        'cid': pv('atc_cid', str(target['id'])), 'rank': pv('atc_rank', '管制员'),
        'platform': pv('platform', '默认平台'), 'rating': pv('rating', '无'),
        'minutes': int(pv('atc_minutes', 0) or 0), 'instructor': pv('instructor', ''),
        'allow_event': pv('allow_event', '关闭'), 'allow_online': pv('allow_online', '关闭'),
        'current_seat': pv('current_seat', '无'), 'fsd': pv('fsd_last_login', ''),
    }
    for col, code, label in ATC_SEAT_DEFS:
        cur[col] = pv(col, '无')

    if request.method == 'POST':
        def pick(name, options, default):
            v = (request.form.get(name) or '').strip()
            return v if v in options else default

        cid = (request.form.get('cid') or '').strip()[:30]
        rank = pick('rank', ATC_RANKS, '管制员')
        platform = (request.form.get('platform') or '').strip()[:40] or '默认平台'
        rating = pick('rating', ATC_RATINGS, '无')
        try:
            minutes = max(0, int(request.form.get('minutes') or 0))
        except (TypeError, ValueError):
            minutes = 0
        instructor = (request.form.get('instructor') or '').strip()[:30]
        allow_event = pick('allow_event', ATC_ONOFF, '关闭')
        allow_online = pick('allow_online', ATC_ONOFF, '关闭')
        current_seat = pick('current_seat', ['无'] + ATC_SEAT_CODES, '无')
        fsd = (request.form.get('fsd') or '').strip()[:30]
        seat_vals = {}
        for col, code, label in ATC_SEAT_DEFS:
            seat_vals[col] = pick(col, ATC_SEAT_STATES, '无')
        if current_seat != '无':
            col = ATC_SEAT_COL.get(current_seat)
            if not col or seat_vals.get(col) not in ('可用', '见习'):
                flash('当前席位只能选择权限概览中为「可用」或「见习」的席位，已自动设为「无」', 'warn')
                current_seat = '无'
        db.execute('INSERT OR REPLACE INTO atc_members('
                   'user_id,atc_cid,atc_rank,platform,rating,atc_minutes,instructor,'
                   'seat_del,seat_gnd,seat_twr,seat_ptwr,seat_app,seat_ctr,seat_fss,'
                   'allow_event,allow_online,current_seat,fsd_last_login,updated_at'
                   ') VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                   (uid, cid, rank, platform, rating, minutes, instructor,
                    seat_vals['seat_del'], seat_vals['seat_gnd'], seat_vals['seat_twr'],
                    seat_vals['seat_ptwr'], seat_vals['seat_app'], seat_vals['seat_ctr'],
                    seat_vals['seat_fss'], allow_event, allow_online, current_seat, fsd, now_str()))
        db.commit()
        admin_log('保存管制席位权限：%s' % target['username'], target['username'])
        flash('已保存 %s 的管制席位权限' % target['username'], 'ok')
        return redirect(url_for('atc_page'))

    form = []
    form.append('<h2 class="pagetitle">编辑管制成员</h2>')
    form.append('<p class="pagesub">%s（CID %s） ｜ 当前职位：%s ｜ <a href="/atc">返回管制席位</a></p>'
                % (esc_html(target['nickname'] or target['username']), esc_html(str(target['id'])),
                   esc_html(target['position'])))
    form.append('<form class="card form" method="post">')
    form.append('<div class="row2">'
                '<label>CID<input name="cid" value="%s" maxlength="30"></label>'
                '<label>职级%s</label></div>' % (esc_html(cur['cid']), _atc_sel('rank', ATC_RANKS, cur['rank'])))
    form.append('<div class="row2">'
                '<label>平台<input name="platform" value="%s" maxlength="40" placeholder="默认平台 / FSD / VATSIM / IVAO"></label>'
                '<label>Rating%s</label></div>' % (esc_html(cur['platform']), _atc_sel('rating', ATC_RATINGS, cur['rating'])))
    form.append('<div class="row2">'
                '<label>管制时长（分钟）<input type="number" name="minutes" min="0" value="%d"></label>'
                '<label>教员（CID / 呼号）<input name="instructor" value="%s" maxlength="30"></label></div>'
                % (cur['minutes'], esc_html(cur['instructor'])))
    form.append('<div class="row2">'
                '<label>当前管制席位%s</label>'
                '<label>FSD 最后登录<input name="fsd" value="%s" maxlength="30" placeholder="选填"></label></div>'
                % (_atc_sel('current_seat', ['无'] + ATC_SEAT_CODES, cur['current_seat'], ATC_SEAT_LABEL), esc_html(cur['fsd'])))
    form.append('<div class="row2">'
                '<label>活动权限%s</label>'
                '<label>在线权限%s</label></div>'
                % (_atc_sel('allow_event', ATC_ONOFF, cur['allow_event']),
                   _atc_sel('allow_online', ATC_ONOFF, cur['allow_online'])))
    form.append('<h3>席位权限</h3><div class="atc-perm-grid">')
    for col, code, label in ATC_SEAT_DEFS:
        form.append('<label>%s %s%s</label>' % (code, esc_html(label), _atc_sel(col, ATC_SEAT_STATES, cur[col])))
    form.append('</div>')
    form.append('<p class="muted" style="font-size:12.5px">当前席位必须是对应权限为「可用」或「见习」的席位，否则保存时会被设为「无」。</p>')
    form.append('<button class="btn" type="submit">保存席位权限</button> '
                '<a class="btn ghost" href="/atc">取消</a>')
    form.append('</form>')
    return render(''.join(form), '编辑管制席位')



# ==========================================================================
# 机身档案（按注册号查询）
# ==========================================================================
_AIRCRAFT_KNOWN = {
    'B-919A': {
        'airline': '中国东方航空', 'serial': '001', 'delivery': '2022-12-09',
        'history': [
            ['2022.12', '交付运营', '全球首架交付的 C919，交付中国东方航空'],
            ['2023.05', '商业首航', 'MU9191 上海虹桥 — 北京首都'],
        ],
    },
}


def _http_json(url, timeout=10, ua='CHYVirtualAirline/1.0 (https://chygroup.pythonanywhere.com)'):
    import urllib.request
    req = urllib.request.Request(url, headers={'User-Agent': ua, 'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(2 * 1024 * 1024)
    import json as _json
    return _json.loads(raw.decode('utf-8', 'replace'))


def _aircraft_lookup(reg):
    import json as _json
    from urllib.parse import quote
    db = get_db()
    row = db.execute('SELECT payload,fetched_at FROM aircraft_cache WHERE reg=?', (reg,)).fetchone()
    if row:
        try:
            age = (datetime.now() - datetime.strptime(row['fetched_at'], '%Y-%m-%d %H:%M:%S')).total_seconds()
            if 0 <= age < 86400:
                return _json.loads(row['payload'])
        except Exception:
            pass
    known = _AIRCRAFT_KNOWN.get(reg) or {}
    data = {
        'reg': reg, 'airline': known.get('airline', ''), 'type': '', 'manufacturer': '',
        'icao_type': '', 'mode_s': '', 'country': '', 'owner': '', 'photo': None,
        'serial': known.get('serial', ''), 'delivery': known.get('delivery', ''),
        'history': known.get('history', []), 'source': '', 'error': '',
    }
    got = bool(known)
    try:
        j = _http_json('https://api.adsbdb.com/v0/aircraft/' + quote(reg))
        ac = (j.get('response') or {}).get('aircraft') or {}
        if ac:
            got = True
            data['type'] = ac.get('type') or ''
            data['icao_type'] = ac.get('icao_type') or ''
            data['manufacturer'] = ac.get('manufacturer') or ''
            data['mode_s'] = ac.get('mode_s') or ''
            data['owner'] = ac.get('registered_owner') or ''
            data['country'] = ac.get('registered_owner_country_name') or ''
            data['source'] = 'ADS-B DB'
    except Exception as e:
        data['error'] = '实时机队数据暂时不可用'
    try:
        j = _http_json('https://api.planespotters.net/pub/photos/reg/' + quote(reg),
                       ua='CHYVirtualAirline/1.0 (contact: chygroup@example.com)')
        photos = j.get('photos') or []
        if photos:
            got = True
            p = photos[0]
            data['photo'] = {
                'src': ((p.get('thumbnail_large') or {}).get('src') or (p.get('thumbnail') or {}).get('src') or ''),
                'page': p.get('link') or '',
                'photographer': p.get('photographer') or '',
            }
            data['source'] = (data['source'] + ' / Planespotters').strip(' /')
    except Exception:
        pass
    if not got:
        raise ValueError('没有找到这个注册号，或实时数据源暂时不可用')
    data['fetched_at'] = now_str()
    try:
        db.execute('INSERT OR REPLACE INTO aircraft_cache(reg,payload,fetched_at) VALUES(?,?,?)',
                   (reg, _json.dumps(data, ensure_ascii=False), data['fetched_at']))
        db.commit()
    except Exception:
        pass
    return data


@app.route('/aircraft-reg')
def aircraft_reg_page():
    reg = (request.args.get('reg') or '').strip().upper()
    parts = [
        '<h2 class="pagetitle">机身档案</h2>',
        '<p class="pagesub">输入飞机注册号，查航司、机型、所有人、Mode-S 与同机实拍；数据来自公开航空数据库。</p>',
        '<div class="card"><form method="get" class="reg-hero">'
        '<input class="searchinput" name="reg" value="%s" maxlength="10" placeholder="例如 B-919A / B-20C6 / B-6306" style="max-width:280px">'
        '<button class="btn" type="submit">查询档案</button>'
        '<a class="btn ghost" href="/aircraft">机型大全</a></form>'
        '<div class="reg-examples"><span class="muted" style="font-size:12px">示例：</span>'
        '<a class="chip" href="/aircraft-reg?reg=B-919A">B-919A</a>'
        '<a class="chip" href="/aircraft-reg?reg=B-20C6">B-20C6</a>'
        '<a class="chip" href="/aircraft-reg?reg=B-6306">B-6306</a></div>'
        '<p class="muted" style="font-size:12px;margin-top:8px">优先查询 ADS-B 公开机队与 Planespotters 实拍；未列明项以公开数据为准，仅供模拟飞行参考。</p></div>'
        % esc_html(reg)
    ]
    if reg:
        if not re.fullmatch(r'[A-Z0-9-]{2,10}', reg):
            parts.append('<div class="card"><p class="muted">注册号格式不正确，请输入 2–10 位字母数字（可含 -）。</p></div>')
        else:
            try:
                d = _aircraft_lookup(reg)
            except Exception as e:
                parts.append('<div class="card"><p class="muted">%s</p></div>' % esc_html(str(e) or '查询失败'))
            else:
                facts = [
                    ('注册号', d.get('reg')), ('机型', d.get('type')), ('制造商', d.get('manufacturer')),
                    ('运营人 / 所有人', d.get('owner') or d.get('airline')), ('国家 / 地区', d.get('country')),
                    ('ICAO 机型代码', d.get('icao_type')), ('Mode-S', d.get('mode_s')),
                    ('序列号 / MSN', d.get('serial')), ('交付日期', d.get('delivery')),
                ]
                fhtml = ''.join('<div class="reg-fact"><span>%s</span><b>%s</b></div>' % (esc_html(a), esc_html(b or '—')) for a, b in facts)
                photo = d.get('photo') or {}
                phtml = ''
                if photo.get('src'):
                    phtml = ('<div class="card"><h3>同机实拍</h3><img class="reg-photo" src="%s" alt="%s" loading="lazy">'
                             '<p class="muted" style="font-size:12px">摄影：%s · 来源 Planespotters.net'
                             '%s</p></div>') % (
                        esc_html(photo.get('src')), esc_html(reg),
                        esc_html(photo.get('photographer') or '—'),
                        (' · <a href="%s" target="_blank" rel="noopener">查看原图</a>' % esc_html(photo.get('page'))) if photo.get('page') else '')
                else:
                    phtml = '<div class="card"><p class="muted">暂无该机的公开实拍照片。</p></div>'
                hist = d.get('history') or []
                hhtml = ''.join('<p><b>%s</b> · %s　<span class="muted">%s</span></p>' % (esc_html(a), esc_html(b), esc_html(c)) for a, b, c in hist)
                if hhtml:
                    hhtml = '<div class="card"><h3>运营历史</h3>%s</div>' % hhtml
                parts.append('<div class="card reg-result"><h3>%s <span class="muted" style="font-size:12px;font-weight:400">%s</span></h3>'
                             '<div class="muted" style="font-size:12px">数据来源：%s</div>'
                             '<div class="reg-grid">%s</div></div>' % (
                                 esc_html(reg), esc_html(d.get('type') or '机身档案'), esc_html(d.get('source') or '公开数据'), fhtml))
                parts.append(phtml)
                parts.append(hhtml)
                parts.append('<div class="card"><p class="muted" style="font-size:12px">机身档案为公开数据聚合查询，实时匹配结果与照片版权归原数据源及摄影师所有；本站仅作虚拟航司展示与模拟飞行参考。</p></div>')
    return render(''.join(parts), '机身档案')


# ==========================================================================
# 拍机墙（航空摄影）
# ==========================================================================
def _spot_image_ext(data):
    if data.startswith(b'\xff\xd8\xff'):
        return '.jpg'
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return '.png'
    if len(data) > 12 and data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return '.webp'
    return None


def _spotter_card(r, show_status=False):
    img = url_for('uploads_get', filename=r['image'])
    badge = ''
    if show_status:
        st = r['status'] or '待审核'
        cls = 'ok' if st == '已通过' else ('wait' if st == '待审核' else 'no')
        badge = '<span class="spot-badge %s">%s</span>' % (cls, esc_html(st))
    title = esc_html(((r['airline'] or '') + ' ' + (r['aircraft'] or '')).strip() or '航空摄影')
    meta = ' · '.join([x for x in [r['registration'], r['livery'], r['shot_date'], r['location']] if x])
    photographer = r['photographer'] or r['username'] or '—'
    return ('<div class="spot-card"><a href="%s"><img src="%s" alt="%s" loading="lazy"></a>'
            '<div class="spot-body">%s<h4><a href="%s">%s</a></h4>'
            '<div class="spot-meta">%s</div><div class="spot-meta">摄影：%s</div></div></div>'
            % (url_for('spotter_photo_page', pid=r['id']), img, esc_html(title), badge,
               url_for('spotter_photo_page', pid=r['id']), title, esc_html(meta), esc_html(photographer)))


@app.route('/spotter', methods=['GET', 'POST'])
def spotter_page():
    db = get_db()
    u = current_user()
    if request.method == 'POST':
        if not u:
            flash('请先登录后再上传照片', 'warn')
            return redirect(url_for('login'))
        f = request.files.get('image')
        airline = (request.form.get('airline') or '').strip()[:40]
        aircraft = (request.form.get('aircraft') or '').strip()[:40]
        registration = (request.form.get('registration') or '').strip().upper()[:20]
        if not f or not f.filename:
            flash('请选择照片文件', 'warn')
            return redirect(url_for('spotter_page'))
        if not airline or not aircraft or not registration:
            flash('请填写航空公司、机型和注册号', 'warn')
            return redirect(url_for('spotter_page'))
        data = f.read()
        if len(data) > 6 * 1024 * 1024:
            flash('单张照片不能超过 6MB', 'warn')
            return redirect(url_for('spotter_page'))
        ext = _spot_image_ext(data)
        if not ext:
            flash('只支持 JPG / PNG / WebP 图片', 'warn')
            return redirect(url_for('spotter_page'))
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        name = 'spot_%d_%s%s' % (u['id'], secrets.token_hex(4), ext)
        with open(os.path.join(UPLOAD_DIR, name), 'wb') as out:
            out.write(data)
        shot_date = (request.form.get('shot_date') or '').strip()
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', shot_date):
            shot_date = ''
        photographer = (request.form.get('photographer') or '').strip()[:40] or (u['nickname'] or u['username'])
        db.execute('INSERT INTO spotter_photos(user_id,airline,aircraft,registration,livery,shot_date,photographer,location,image,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                   (u['id'], airline, aircraft, registration, (request.form.get('livery') or '').strip()[:40],
                    shot_date, photographer, (request.form.get('location') or '').strip()[:60], name, '待审核', now_str()))
        db.commit()
        flash('照片已提交，等待管理员审核后上墙', 'ok')
        return redirect(url_for('spotter_page'))

    rows = db.execute("SELECT s.*, u.username, u.nickname FROM spotter_photos s LEFT JOIN users u ON u.id=s.user_id WHERE s.status='已通过' ORDER BY s.id DESC LIMIT 90").fetchall()
    mine = []
    if u:
        mine = db.execute('SELECT s.*, u.username, u.nickname FROM spotter_photos s LEFT JOIN users u ON u.id=s.user_id WHERE s.user_id=? ORDER BY s.id DESC LIMIT 12', (u['id'],)).fetchall()
    pending = 0
    if is_manager(u):
        pending = db.execute("SELECT COUNT(*) c FROM spotter_photos WHERE status='待审核'").fetchone()['c']
    parts = ['<h2 class="pagetitle">拍机墙</h2>',
             '<p class="pagesub">把镜头下的飞机放上来：航空公司、机型、注册号、涂装、拍摄时间与地点，一张照片一条记录。</p>']
    if is_manager(u):
        parts.append('<div class="card"><p class="muted" style="font-size:13px">管理员：当前待审核 <b>%d</b> 张。<a class="btn small" href="/spotter/review">进入照片审核</a></p></div>' % pending)
    if u:
        parts.append(
            '<div class="card spot-form"><h3>上传照片</h3>'
            '<form method="post" enctype="multipart/form-data" autocomplete="off">'
            '<label>选择照片（JPG / PNG / WebP，单张 ≤ 6MB）<input type="file" name="image" accept="image/jpeg,image/png,image/webp" required></label>'
            '<div class="row2"><label>航空公司<input name="airline" required maxlength="40" placeholder="如 中国东方航空"></label>'
            '<label>机型<input name="aircraft" required maxlength="40" placeholder="如 C919 / A320neo"></label></div>'
            '<div class="row2"><label>注册号<input name="registration" required maxlength="20" placeholder="如 B-919A"></label>'
            '<label>涂装<input name="livery" maxlength="40" placeholder="如 标准涂装 / 东航涂装"></label></div>'
            '<div class="row2"><label>拍摄日期<input type="date" name="shot_date"></label>'
            '<label>拍摄地点<input name="location" maxlength="60" placeholder="如 上海虹桥机场"></label></div>'
            '<div class="row2"><label>拍摄者（选填）<input name="photographer" maxlength="40" value="%s"></label>'
            '<label>上传后状态<span class="muted" style="font-size:12px">提交后进入审核，通过后公开展示</span></label></div>'
            '<button class="btn" type="submit">提交到拍机墙</button>'
            '<p class="muted" style="font-size:12px">请仅上传本人拍摄或有权使用的航空摄影/模拟飞行作品；不要上传涉密、侵权或他人作品。</p></form></div>'
            % esc_html(u['nickname'] or u['username']))
    else:
        parts.append('<div class="card"><p class="muted">登录后可以上传自己的航空摄影作品。<a class="btn small" href="/login">登录</a> <a class="btn small ghost" href="/register">注册</a></p></div>')
    if mine:
        parts.append('<div class="card"><h3>我的上传</h3><div class="spot-grid">' +
                     ''.join(_spotter_card(r, True) for r in mine) + '</div></div>')
    parts.append('<div class="card"><h3>全部照片</h3>')
    if rows:
        parts.append('<div class="spot-grid">' + ''.join(_spotter_card(r) for r in rows) + '</div>')
    else:
        parts.append('<p class="muted">还没有通过审核的照片，来上传第一张吧。</p>')
    parts.append('</div>')
    return render(''.join(parts), '拍机墙')


@app.route('/spotter/<int:pid>')
def spotter_photo_page(pid):
    db = get_db()
    u = current_user()
    r = db.execute('SELECT s.*, u.username, u.nickname FROM spotter_photos s LEFT JOIN users u ON u.id=s.user_id WHERE s.id=?', (pid,)).fetchone()
    if not r:
        flash('照片不存在', 'warn')
        return redirect(url_for('spotter_page'))
    allowed = (r['status'] == '已通过') or (u and (u['id'] == r['user_id'] or is_manager(u)))
    if not allowed:
        flash('这张照片还没有通过审核', 'warn')
        return redirect(url_for('spotter_page'))
    img = url_for('uploads_get', filename=r['image'])
    st = r['status'] or '待审核'
    cls = 'ok' if st == '已通过' else ('wait' if st == '待审核' else 'no')
    meta = [
        ('航空公司', r['airline']), ('机型', r['aircraft']), ('注册号', r['registration']),
        ('涂装', r['livery']), ('拍摄日期', r['shot_date']), ('拍摄地点', r['location']),
        ('拍摄者', r['photographer']), ('上传者', r['username'] or '—'), ('状态', st),
    ]
    facts = ''.join('<div class="reg-fact"><span>%s</span><b>%s</b></div>' % (esc_html(a), esc_html(b or '—')) for a, b in meta)
    parts = ['<div class="spot-detail"><h2 class="pagetitle">照片详情</h2>'
             '<div class="card"><img src="%s" alt="%s"></div>'
             '<div class="card"><span class="spot-badge %s">%s</span>'
             '<div class="reg-grid">%s</div>' % (img, esc_html(r['aircraft'] or '航空摄影'), cls, esc_html(st), facts)]
    if r['review_note']:
        parts.append('<p class="muted">审核备注：%s</p>' % esc_html(r['review_note']))
    parts.append('</div>')
    if u and (u['id'] == r['user_id'] or is_manager(u)):
        parts.append('<form method="post" action="/spotter/%d/delete" onsubmit="return confirm(\'确定删除这张照片？\')" style="margin:10px 0"><button class="btn small danger" type="submit">删除这张照片</button></form>' % pid)
    if is_manager(u) and r['status'] != '已通过':
        parts.append('<div class="card"><h3>管理员审核</h3>'
                     '<form method="post" action="/spotter/%d/review">'
                     '<label>审核备注<input name="note" maxlength="120" placeholder="可选"></label>'
                     '<button class="btn small" name="action" value="approve" type="submit">通过并上墙</button> '
                     '<button class="btn small danger" name="action" value="reject" type="submit">不通过</button></form></div>' % pid)
    parts.append('<p><a class="btn ghost" href="/spotter">← 返回拍机墙</a></p></div>')
    return render(''.join(parts), '照片详情')


@app.route('/spotter/<int:pid>/review', methods=['POST'])
@login_required
def spotter_review(pid):
    u = current_user()
    if not is_manager(u):
        flash('需要管理员权限', 'warn')
        return redirect(url_for('spotter_page'))
    db = get_db()
    r = db.execute('SELECT * FROM spotter_photos WHERE id=?', (pid,)).fetchone()
    if not r:
        flash('照片不存在', 'warn')
        return redirect(url_for('spotter_review_page'))
    action = request.form.get('action')
    note = (request.form.get('note') or '').strip()[:200]
    if action not in ('approve', 'reject'):
        flash('请选择审核结果', 'warn')
        return redirect(url_for('spotter_review_page'))
    new = '已通过' if action == 'approve' else '未通过'
    db.execute('UPDATE spotter_photos SET status=?, review_note=?, reviewed_by=?, reviewed_at=? WHERE id=?',
               (new, note, u['id'], now_str(), pid))
    db.commit()
    if new == '已通过' and r['status'] != '已通过':
        add_points(r['user_id'], 10, '拍机墙照片上墙')
        db.commit()
        notify(r['user_id'], '你的拍机墙照片已通过审核，已公开展示。', '/spotter/%d' % pid)
    elif new == '未通过':
        notify(r['user_id'], '你的拍机墙照片未通过审核' + ('：' + note if note else '，可修改后重新上传。'), '/spotter/%d' % pid)
    db.commit()
    flash('审核结果已保存：%s' % new, 'ok')
    return redirect(url_for('spotter_review_page'))


@app.route('/spotter/review')
@login_required
def spotter_review_page():
    u = current_user()
    if not is_manager(u):
        flash('需要管理员权限', 'warn')
        return redirect(url_for('spotter_page'))
    db = get_db()
    rows = db.execute("SELECT s.*, u.username, u.nickname FROM spotter_photos s LEFT JOIN users u ON u.id=s.user_id WHERE s.status='待审核' ORDER BY s.id ASC").fetchall()
    parts = ['<h2 class="pagetitle">拍机墙 · 照片审核</h2>',
             '<p class="pagesub">核对图片与登记信息是否一致；通过后照片才会出现在拍机墙。</p>']
    if not rows:
        parts.append('<div class="card"><p class="muted">没有待审核的照片。</p></div>')
    for r in rows:
        meta = ' ｜ '.join([x for x in [r['airline'], r['aircraft'], r['registration'], r['livery'], r['shot_date'], r['location'], r['photographer']] if x])
        parts.append('<div class="spot-review"><img src="%s" alt="待审核照片" loading="lazy">'
                     '<h3>#%d %s</h3><p class="muted" style="font-size:12.5px">%s</p>'
                     '<form method="post" action="/spotter/%d/review">'
                     '<label>审核备注<input name="note" maxlength="120" placeholder="不通过时建议写明原因"></label>'
                     '<button class="btn small" name="action" value="approve" type="submit">通过并上墙</button> '
                     '<button class="btn small danger" name="action" value="reject" type="submit">不通过</button> '
                     '<a class="btn small ghost" href="/spotter/%d" target="_blank">查看详情</a></form></div>'
                     % (url_for('uploads_get', filename=r['image']), r['id'], esc_html(r['aircraft'] or '航空摄影'), esc_html(meta), r['id'], r['id']))
    parts.append('<p><a class="btn ghost" href="/spotter">← 返回拍机墙</a></p>')
    return render(''.join(parts), '照片审核')


@app.route('/spotter/<int:pid>/delete', methods=['POST'])
@login_required
def spotter_delete(pid):
    u = current_user()
    db = get_db()
    r = db.execute('SELECT * FROM spotter_photos WHERE id=?', (pid,)).fetchone()
    if not r:
        flash('照片不存在', 'warn')
        return redirect(url_for('spotter_page'))
    if u['id'] != r['user_id'] and not is_manager(u):
        flash('不能删除别人的照片', 'warn')
        return redirect(url_for('spotter_photo_page', pid=pid))
    fn = os.path.basename(r['image'] or '')
    if fn:
        try:
            os.remove(os.path.join(UPLOAD_DIR, fn))
        except Exception:
            pass
    db.execute('DELETE FROM spotter_photos WHERE id=?', (pid,))
    db.commit()
    flash('照片已删除', 'ok')
    return redirect(url_for('spotter_page'))



# ==========================================================================
# 签派系统（Dispatch Release）
# ==========================================================================
DISPATCH_EXTRA_AIRPORTS = {
    'WSSS': {'icao': 'WSSS', 'name': '新加坡樟宜国际机场', 'lat': 1.3644, 'lon': 103.9915, 'rwy': '02L/20R'},
    'VTBS': {'icao': 'VTBS', 'name': '曼谷素万那普国际机场', 'lat': 13.6811, 'lon': 100.7473, 'rwy': '01L/19R'},
    'RJAA': {'icao': 'RJAA', 'name': '东京成田国际机场', 'lat': 35.7647, 'lon': 140.3864, 'rwy': '16R/34L'},
    'RKSI': {'icao': 'RKSI', 'name': '首尔仁川国际机场', 'lat': 37.4602, 'lon': 126.4407, 'rwy': '15R/33L'},
    'OMDB': {'icao': 'OMDB', 'name': '迪拜国际机场', 'lat': 25.2528, 'lon': 55.3644, 'rwy': '12L/30R'},
    'EGLL': {'icao': 'EGLL', 'name': '伦敦希思罗机场', 'lat': 51.4700, 'lon': -0.4543, 'rwy': '09L/27R'},
    'YSSY': {'icao': 'YSSY', 'name': '悉尼金斯福德·史密斯机场', 'lat': -33.9399, 'lon': 151.1753, 'rwy': '16R/34L'},
    'WMKK': {'icao': 'WMKK', 'name': '吉隆坡国际机场', 'lat': 2.7456, 'lon': 101.7099, 'rwy': '14L/32R'},
    'EDDF': {'icao': 'EDDF', 'name': '法兰克福国际机场', 'lat': 50.0379, 'lon': 8.5622, 'rwy': '07C/25C'},
    'LFPG': {'icao': 'LFPG', 'name': '巴黎夏尔·戴高乐机场', 'lat': 49.0097, 'lon': 2.5479, 'rwy': '09R/27L'},
    'KJFK': {'icao': 'KJFK', 'name': '纽约肯尼迪国际机场', 'lat': 40.6413, 'lon': -73.7781, 'rwy': '04L/22R'},
    'KLAX': {'icao': 'KLAX', 'name': '洛杉矶国际机场', 'lat': 33.9416, 'lon': -118.4085, 'rwy': '06L/24R'},
    'YMML': {'icao': 'YMML', 'name': '墨尔本机场', 'lat': -37.6690, 'lon': 144.8410, 'rwy': '16/34'},
    'NZAA': {'icao': 'NZAA', 'name': '奥克兰机场', 'lat': -37.0082, 'lon': 174.7850, 'rwy': '05R/23L'},
}

DISPATCH_AC = {
    'C919': {'oew': 45700, 'seats': 164, 'speed': 450, 'burn': 2.2, 'taxi': 300},
    'A320neo': {'oew': 42600, 'seats': 180, 'speed': 450, 'burn': 2.2, 'taxi': 300},
    'A321neo': {'oew': 50100, 'seats': 220, 'speed': 450, 'burn': 2.6, 'taxi': 320},
    'B737-800': {'oew': 41400, 'seats': 189, 'speed': 460, 'burn': 2.5, 'taxi': 300},
    'A330-900': {'oew': 120000, 'seats': 287, 'speed': 470, 'burn': 5.5, 'taxi': 600},
    'B777-300ER': {'oew': 168000, 'seats': 396, 'speed': 475, 'burn': 7.5, 'taxi': 800},
    'B787-9': {'oew': 128000, 'seats': 290, 'speed': 470, 'burn': 5.8, 'taxi': 600},
    'A350-900': {'oew': 142000, 'seats': 334, 'speed': 480, 'burn': 5.8, 'taxi': 650},
}

DISPATCH_ALTN = {
    'ZBAA': 'ZBTJ', 'ZBAD': 'ZBTJ', 'ZSPD': 'ZSSS', 'ZGGG': 'ZGSZ', 'ZHHH': 'ZGHA',
    'ZUUU': 'ZUTF', 'ZUTF': 'ZUUU', 'ZSAM': 'ZSQZ', 'ZUCK': 'ZUYB', 'ZPPP': 'ZPJH',
    'ZLXY': 'ZBYN', 'ZSHC': 'ZSNJ', 'ZSNJ': 'ZSHC', 'ZWWW': 'ZWWW', 'ZLLL': 'ZLXY',
    'WSSS': 'WMKK', 'VTBS': 'VTBD', 'RJAA': 'RJTT', 'RKSI': 'RKSS', 'OMDB': 'OMAA',
    'EGLL': 'EGKK', 'YSSY': 'YMML', 'WMKK': 'WSSS', 'EDDF': 'EDDM', 'LFPG': 'LFPO',
    'KJFK': 'KEWR', 'KLAX': 'KONT', 'YMML': 'YSSY', 'NZAA': 'NZWN',
}

DISPATCH_SB_MAP = {
    'A20N': 'A320neo', 'A320': 'A320neo', 'A21N': 'A321neo', 'A321': 'A321neo',
    'B738': 'B737-800', 'B737': 'B737-800', 'A339': 'A330-900', 'A330': 'A330-900',
    'B77W': 'B777-300ER', 'B789': 'B787-9', 'A359': 'A350-900', 'C919': 'C919',
}


def _dispatch_airports():
    out = {}
    for a in CHY_AIRPORTS:
        if a.get('lat') is not None and a.get('lon') is not None:
            out[a['icao']] = {'icao': a['icao'], 'name': a.get('name') or a['icao'],
                              'lat': a['lat'], 'lon': a['lon'], 'rwy': a.get('rwy') or '—'}
    out.update(DISPATCH_EXTRA_AIRPORTS)
    try:
        for r in get_db().execute('SELECT icao,name,lat,lon,rwy FROM dispatch_airports').fetchall():
            if r['lat'] is not None and r['lon'] is not None:
                out[r['icao']] = {'icao': r['icao'], 'name': r['name'] or r['icao'],
                                  'lat': r['lat'], 'lon': r['lon'], 'rwy': r['rwy'] or '—'}
    except Exception:
        pass
    return out


def _dispatch_haversine(lat1, lon1, lat2, lon2):
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _dispatch_add_minutes(hm, mins):
    try:
        h, m = [int(x) for x in hm.split(':')[:2]]
        total = (h * 60 + m + int(mins)) % 1440
        return '%02d:%02d' % (total // 60, total % 60)
    except Exception:
        return ''


def _dispatch_eet_text(mins):
    try:
        mins = int(mins)
    except Exception:
        return '—'
    return '%dh %02dm' % (mins // 60, mins % 60) if mins >= 60 else '%dmin' % mins


def _dispatch_sb_fetch(username):
    import urllib.parse
    username = (username or '').strip()
    if not username:
        raise ValueError('请输入 SimBrief 用户名或数字 ID')
    key = 'userid' if username.isdigit() else 'username'
    url = 'https://www.simbrief.com/api/xml.fetcher.php?%s=%s&json=1' % (key, urllib.parse.quote(username))
    import urllib.error
    try:
        j = _http_json(url, timeout=15, ua='CHYVirtualAirline/1.0 (https://chygroup.pythonanywhere.com)')
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode('utf-8', 'replace')
            jj = json.loads(body)
            msg = ((jj.get('fetch') or {}).get('status') or '')
        except Exception:
            msg = ''
        low = msg.lower()
        if 'unknown user' in low or 'no user' in low:
            raise ValueError('SimBrief 没有这个账号，请检查用户名或数字 ID')
        if 'no flight plan' in low:
            raise ValueError('该 SimBrief 账号还没有生成过飞行计划')
        raise ValueError(msg or ('SimBrief 返回 HTTP %s' % e.code))
    except Exception:
        raise ValueError('无法连接 SimBrief，请稍后重试')
    fs = (j.get('fetch') or {}).get('status') or ''
    if fs and 'success' not in str(fs).lower():
        raise ValueError(str(fs))
    origin = j.get('origin') or {}
    destination = j.get('destination') or {}
    if not origin or not destination:
        raise ValueError('该 SimBrief 账号没有有效的飞行计划')
    general = j.get('general') or {}
    times = j.get('times') or {}
    aircraft = j.get('aircraft') or {}
    try:
        dist = int(round(float(general.get('air_distance') or general.get('gc_distance') or 0)))
    except Exception:
        dist = 0
    try:
        eet = int(round(float(times.get('est_time_enroute') or 0) / 60.0))
    except Exception:
        eet = 0
    try:
        alt = int(float(general.get('initial_altitude') or 0))
        fl = ('FL%d' % round(alt / 100.0)) if alt else ''
    except Exception:
        fl = ''
    ic = (aircraft.get('icaocode') or '').upper()
    ac_type = DISPATCH_SB_MAP.get(ic, '')
    if not ac_type and (aircraft.get('name') or '') in DISPATCH_AC:
        ac_type = aircraft.get('name')
    route = (general.get('route') or '').strip()
    if not route:
        fixes = ((j.get('navlog') or {}).get('fix') or [])
        if isinstance(fixes, dict):
            fixes = [fixes]
        idents = []
        for f in fixes:
            if isinstance(f, dict) and f.get('ident'):
                idents.append(str(f.get('ident')))
        route = ' '.join(idents[:30])
    altn = ''
    for k in ('alternate', 'altn'):
        o = j.get(k)
        if isinstance(o, list) and o:
            o = o[0]
        if isinstance(o, dict) and o.get('icao_code'):
            altn = o.get('icao_code')
            break
    def apobj(ap, code):
        try:
            lat = float(ap.get('pos_lat'))
            lonv = ap.get('pos_long')
            if lonv is None:
                lonv = ap.get('pos_lon')
            lon = float(lonv)
        except Exception:
            return None
        if not code or lat == 0 or lon == 0:
            return None
        return {'icao': code, 'name': ap.get('name') or ap.get('iata_code') or code,
                'lat': lat, 'lon': lon, 'rwy': ap.get('plan_rwy') or '—'}
    return {
        'dep': origin.get('icao_code') or '', 'des': destination.get('icao_code') or '',
        'dist_nm': dist, 'eet_min': eet, 'fl': fl, 'route': route,
        'reg': aircraft.get('reg') or '', 'ac_type': ac_type, 'altn': altn,
        'dep_ap': apobj(origin, (origin.get('icao_code') or '').upper()),
        'des_ap': apobj(destination, (destination.get('icao_code') or '').upper()),
    }


@app.route('/dispatch/simbrief')
@login_required
def dispatch_simbrief():
    u = (request.args.get('u') or '').strip()
    if not u:
        return jsonify(ok=False, message='请输入 SimBrief 用户名或数字 ID')
    try:
        data = _dispatch_sb_fetch(u)
    except Exception as e:
        return jsonify(ok=False, message=str(e) or 'SimBrief 同步失败')
    db = get_db()
    known = _dispatch_airports()
    for ap in (data.get('dep_ap'), data.get('des_ap')):
        if ap and ap.get('icao') and ap['icao'] not in known:
            try:
                db.execute('INSERT OR REPLACE INTO dispatch_airports(icao,name,lat,lon,rwy,created_at) VALUES(?,?,?,?,?,?)',
                           (ap['icao'], ap.get('name') or ap['icao'], ap.get('lat'), ap.get('lon'), ap.get('rwy') or '—', now_str()))
            except Exception:
                pass
    db.commit()
    return jsonify(ok=True, data=data)


@app.route('/dispatch')
@login_required
def dispatch_page():
    db = get_db()
    u = current_user()
    aps = _dispatch_airports()
    aps_sorted = sorted(aps.values(), key=lambda x: x['icao'])
    ap_opts = ''.join('<option value="%s">%s · %s</option>' % (a['icao'], esc_html(a['icao']), esc_html(a['name'])) for a in aps_sorted)
    ac_opts = ''.join('<option value="%s"%s>%s</option>' % (k, ' selected' if k == 'A320neo' else '', esc_html(k)) for k in DISPATCH_AC)
    today = datetime.now().strftime('%Y-%m-%d')
    uname = u['nickname'] or u['username']
    parts = []
    parts.append('<h2 class="pagetitle">签派系统</h2>')
    parts.append('<p class="pagesub">CHYFLY 运行签派 · DISPATCH SYSTEM ｜ 输入航班与航路，生成带编号与电子核验码的签派放行单。</p>')
    parts.append('<div class="dispatch-grid">')
    parts.append('<form class="card dispatch-form" method="post" action="/dispatch/generate" id="dispatchForm">')
    parts.append('<h3>航班与航路</h3>')
    parts.append('<div class="row2"><label>航班号<input name="flight_no" id="flight_no" required maxlength="12" value="CHY101"></label>'
                 '<label>执行日期（UTC）<input type="date" name="flight_date" id="flight_date" value="%s"></label></div>' % today)
    parts.append('<div class="row2"><label>计划起飞 STD (UTC)<input name="std" id="std" value="08:00" pattern="\\d{2}:\\d{2}" placeholder="08:00"></label>'
                 '<label>计划到达 STA (UTC，可留空自动计算)<input name="sta" id="sta" placeholder="自动"></label></div>')
    parts.append('<div class="row2"><label>起飞机场<input name="dep" id="dep" list="apList" required maxlength="4" value="ZHHH" placeholder="ZHHH"></label>'
                 '<label>目的地机场<input name="des" id="des" list="apList" required maxlength="4" value="ZBAA" placeholder="ZBAA"></label></div>')
    parts.append('<div class="row2"><label>机型<select name="ac_type" id="ac_type">%s</select></label>'
                 '<label>注册号<input name="reg" id="reg" maxlength="12" placeholder="如 B-1234"></label></div>' % ac_opts)
    parts.append('<div class="row2"><label>巡航高度<input name="fl" id="fl" maxlength="8" value="FL350" placeholder="FL350"></label>'
                 '<label>备降场<input name="altn" id="altn" list="apList" maxlength="4" placeholder="自动"></label></div>')
    parts.append('<label>航路（可填写 ATC 航路，或使用 SimBrief 同步）<input name="route" id="route" maxlength="300" value="DCT" placeholder="DCT 直飞或 ATC 航路"></label>')
    parts.append('<div class="row3"><label>SID<input name="sid" id="sid" maxlength="20" placeholder="—"></label>'
                 '<label>STAR<input name="star" id="star" maxlength="20" placeholder="—"></label>'
                 '<label>进近程序<input name="apch" id="apch" maxlength="20" placeholder="—"></label></div>')
    parts.append('<datalist id="apList">%s</datalist>' % ap_opts)
    parts.append('<div class="card" style="margin:12px 0;box-shadow:none"><h3>SimBrief 同步</h3>'
                 '<div class="row2"><label>SimBrief 用户名 / 数字 ID<input id="sbUser" placeholder="你的 SimBrief 用户名或 ID"></label>'
                 '<label>&nbsp;<button class="btn" type="button" id="sbBtn" style="width:100%">从 SimBrief 获取</button></label></div>'
                 '<p class="muted" id="sbStatus" style="font-size:12px">自动拉取最新 OFP 的起降机场、机型和航路；需要在 simbrief.com 已有飞行计划。</p>'
                 '<input type="hidden" name="source" id="source" value="内置估算"></div>')
    parts.append('<h3>航司抬头（只影响放行单）</h3>')
    parts.append('<div class="row2"><label>中文名称<input name="profile_cn" id="profile_cn" maxlength="60" value="CHYFLY"></label>'
                 '<label>英文名称<input name="profile_en" id="profile_en" maxlength="80" value="CHYFLY"></label></div>')
    parts.append('<div class="row3"><label>IATA 二字码<input name="profile_iata" id="profile_iata" maxlength="4" value="CHY"></label>'
                 '<label>ICAO 三字码<input name="profile_icao" id="profile_icao" maxlength="4" value="CHY"></label>'
                 '<label>无线电呼号<input name="callsign" id="callsign" maxlength="20" value="CHY"></label></div>')
    parts.append('<div class="row3"><label>航班号前缀<input name="flight_prefix" id="flight_prefix" maxlength="8" value="CHY"></label>'
                 '<label>签派员署名<input name="dispatcher" id="dispatcher" maxlength="30" value="CHYFLY OPS"></label>'
                 '<label>机长姓名<input name="captain" id="captain" maxlength="30" value="%s"></label></div>' % esc_html(uname))
    parts.append('<h3>机长签名（可选）</h3>'
                 '<canvas id="sigPad" width="480" height="110" style="width:100%;max-width:480px;height:110px;border:1px dashed var(--border);border-radius:12px;background:var(--surface);touch-action:none"></canvas>'
                 '<input type="hidden" name="sig" id="sigData">'
                 '<p><button class="btn small ghost" type="button" id="sigClear">清除签名</button></p>')
    parts.append('<div style="margin-top:12px"><button class="btn" type="submit">生成签派放行单</button> '
                 '<span class="muted" style="font-size:12px">生成后保存到「我的放行单」，可打印/存为 PDF、下载 TXT</span></div>')
    parts.append('</form>')
    parts.append('<details class="card" style="margin:10px 0"><summary><b>机场未收录？补录坐标</b></summary>'
                 '<p class="muted" style="font-size:12px">补录后与签派系统共用；SimBrief 同步时也会自动收录起降机场。</p>'
                 '<form method="post" action="/dispatch/airport"><div class="row2">'
                 '<label>ICAO 代码<input name="icao" required maxlength="4" placeholder="如 ZZZZ"></label>'
                 '<label>机场名称<input name="name" maxlength="60" placeholder="机场名称"></label></div>'
                 '<div class="row3"><label>纬度<input name="lat" id="apLat" required placeholder="如 30.7748"></label>'
                 '<label>经度<input name="lon" id="apLon" required placeholder="如 114.2137"></label>'
                 '<label>常用跑道<input name="rwy" maxlength="20" placeholder="如 04/22"></label></div>'
                 '<button class="btn small" type="submit">保存机场</button></form></details>')
    # right column
    parts.append('<div><div class="card dispatch-preview"><h3>放行单条目</h3>'
                 '<p class="muted" style="font-size:12.5px">放行单包含 10 个维度：放行概要、航路与飞行计划、燃油计划、重量与载量、起降机场、气象与通告、航空器状态、特殊运行、通信导航、签名与核验。</p>'
                 '<p class="muted" style="font-size:12px">油量、重量、航时按简化性能模型估算，仅用于模拟飞行；真实运行请以官方资料为准。</p></div>')
    rels = db.execute('SELECT id,release_no,flight_no,dep,des,ac_type,created_at FROM dispatch_releases WHERE user_id=? ORDER BY id DESC LIMIT 12', (u['id'],)).fetchall()
    parts.append('<div class="card"><h3>我的放行单</h3>')
    if rels:
        parts.append('<table class="tbl"><thead><tr><th>放行单号</th><th>航班</th><th>航段</th><th>时间</th></tr></thead><tbody>')
        for r in rels:
            parts.append('<tr><td><a href="/dispatch/release/%d">%s</a></td><td>%s</td><td>%s → %s</td><td>%s</td></tr>'
                         % (r['id'], esc_html(r['release_no']), esc_html(r['flight_no'] or ''), esc_html(r['dep'] or ''), esc_html(r['des'] or ''), esc_html((r['created_at'] or '')[:16])))
        parts.append('</tbody></table>')
    else:
        parts.append('<p class="muted">还没有放行单。</p>')
    parts.append('<p class="muted" style="font-size:12px">SimBrief 同步只拉取公开 OFP 数据；自定义航司抬头保存在本机浏览器。</p></div></div>')
    parts.append('</div>')
    # JS
    parts.append(r'''<script>
(function(){
  var $=function(id){return document.getElementById(id);};
  var sb=$('sbBtn');
  if(sb){
    sb.addEventListener('click', function(){
      var v=($('sbUser').value||'').trim();
      var st=$('sbStatus');
      if(!v){ st.textContent='请输入 SimBrief 用户名或数字 ID'; return; }
      st.textContent='正在从 SimBrief 获取…';
      fetch('/dispatch/simbrief?u='+encodeURIComponent(v), {cache:'no-store'})
        .then(function(r){return r.json();})
        .then(function(j){
          if(!j.ok){ st.textContent='同步失败：'+(j.message||'未知错误'); return; }
          var d=j.data||{};
          function setv(id,val){ var el=$(id); if(el && val!==undefined && val!==null && val!=='') el.value=val; }
          setv('dep',d.dep); setv('des',d.des); setv('ac_type',d.ac_type); setv('reg',d.reg);
          setv('fl',d.fl); setv('route',d.route); setv('altn',d.altn);
          if(d.altn){ $('altn').value=d.altn; }
          $('source').value='SimBrief';
          st.textContent='已同步 SimBrief'+(d.dist_nm?(' · 航距约 '+d.dist_nm+' NM'):'')+(d.eet_min?(' · 预计 '+Math.round(d.eet_min/60)+' 小时'):'');
        })
        .catch(function(e){ st.textContent='同步失败：'+e.message; });
    });
  }
  var pf=['profile_cn','profile_en','profile_iata','profile_icao','callsign','flight_prefix','dispatcher'];
  try{
    var o=JSON.parse(localStorage.getItem('chy_dispatch_profile')||'null');
    if(o){ pf.forEach(function(k){ var el=$(k); if(el && o[k]!==undefined) el.value=o[k]; }); }
  }catch(e){}
  function savePf(){ var o={}; pf.forEach(function(k){ var el=$(k); if(el) o[k]=el.value; }); try{ localStorage.setItem('chy_dispatch_profile',JSON.stringify(o)); }catch(e){} }
  pf.forEach(function(k){ var el=$(k); if(el) el.addEventListener('input',savePf); });

  var cv=$('sigPad');
  if(cv){
    var ctx=cv.getContext('2d'); var drawing=false, dirty=false, last=null;
    ctx.strokeStyle='#15233d'; ctx.lineWidth=2.4; ctx.lineCap='round'; ctx.lineJoin='round';
    function pos(e){
      var r=cv.getBoundingClientRect();
      var t=(e.touches&&e.touches[0])||e;
      return {x:(t.clientX-r.left)*cv.width/r.width, y:(t.clientY-r.top)*cv.height/r.height};
    }
    function down(e){ e.preventDefault(); drawing=true; dirty=true; last=pos(e); ctx.beginPath(); ctx.moveTo(last.x,last.y); ctx.lineTo(last.x,last.y); ctx.stroke(); }
    function move(e){ if(!drawing) return; e.preventDefault(); var p=pos(e); ctx.beginPath(); ctx.moveTo(last.x,last.y); ctx.lineTo(p.x,p.y); ctx.stroke(); last=p; }
    function up(){ drawing=false; }
    cv.addEventListener('pointerdown',down);
    cv.addEventListener('pointermove',move);
    window.addEventListener('pointerup',up);
    cv.addEventListener('pointercancel',up);
    var sc=$('sigClear');
    if(sc){ sc.addEventListener('click', function(){ ctx.clearRect(0,0,cv.width,cv.height); dirty=false; $('sigData').value=''; }); }
    var form=$('dispatchForm');
    if(form){ form.addEventListener('submit', function(){ $('sigData').value=dirty?cv.toDataURL('image/png'):''; }); }
  }
})();
</script>''')
    return render(''.join(parts), '签派系统')


@app.route('/dispatch/airport', methods=['POST'])
@login_required
def dispatch_add_airport():
    db = get_db()
    code = (request.form.get('icao') or '').strip().upper()
    name = (request.form.get('name') or '').strip()[:60] or code
    rwy = (request.form.get('rwy') or '').strip()[:20] or '—'
    try:
        lat = float(request.form.get('lat')); lon = float(request.form.get('lon'))
    except Exception:
        lat = lon = 0
    known = [a['icao'] for a in CHY_AIRPORTS] + list(DISPATCH_EXTRA_AIRPORTS.keys())
    if not re.fullmatch(r'[A-Z]{3,4}', code):
        flash('ICAO 代码应为 3–4 位大写字母', 'warn')
    elif code in known:
        flash('该机场已收录，无需补录', 'warn')
    elif not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
        flash('请填写有效的经纬度（例如 30.7748 / 114.2137）', 'warn')
    else:
        db.execute('INSERT OR REPLACE INTO dispatch_airports(icao,name,lat,lon,rwy,created_at) VALUES(?,?,?,?,?,?)',
                   (code, name, lat, lon, rwy, now_str()))
        db.commit()
        flash('机场 %s 已补录，可直接用于签派' % code, 'ok')
    return redirect(url_for('dispatch_page'))


@app.route('/dispatch/generate', methods=['POST'])
@login_required
def dispatch_generate():
    db = get_db()
    u = current_user()
    form = request.form
    aps = _dispatch_airports()
    try:
        flight_no = (form.get('flight_no') or '').strip().upper()[:12]
        if not flight_no:
            raise ValueError('请填写航班号')
        dep = (form.get('dep') or '').strip().upper()
        des = (form.get('des') or '').strip().upper()
        if dep not in aps:
            raise ValueError('起飞机场未收录：%s' % (dep or '空'))
        if des not in aps:
            raise ValueError('目的地机场未收录：%s' % (des or '空'))
        if dep == des:
            raise ValueError('起降机场不能相同')
        ac_type = (form.get('ac_type') or '').strip()
        if ac_type not in DISPATCH_AC:
            raise ValueError('请选择可用机型')
        ac = DISPATCH_AC[ac_type]
        flight_date = (form.get('flight_date') or '').strip()
        try:
            datetime.strptime(flight_date, '%Y-%m-%d')
        except Exception:
            raise ValueError('请填写有效的执行日期')
        std = (form.get('std') or '08:00').strip()
        if not re.fullmatch(r'\d{2}:\d{2}', std):
            raise ValueError('STD 请使用 HH:MM 格式（UTC）')
        fl = (form.get('fl') or 'FL350').strip().upper().replace(' ', '')
        if fl.isdigit():
            fl = 'FL' + fl
        if not fl.startswith('FL'):
            fl = 'FL350'
        route = (form.get('route') or 'DCT').strip()[:300] or 'DCT'
        altn = (form.get('altn') or '').strip().upper() or DISPATCH_ALTN.get(des, '—')
        reg = (form.get('reg') or '').strip().upper()[:12] or '—'
        sid = (form.get('sid') or '').strip().upper()[:20] or '—'
        star = (form.get('star') or '').strip().upper()[:20] or '—'
        apch = (form.get('apch') or '').strip().upper()[:20] or '—'
        a, b = aps[dep], aps[des]
        km = _dispatch_haversine(a['lat'], a['lon'], b['lat'], b['lon'])
        dist = max(1, int(round(km * 1.07 / 1.852)))
        eet = max(10, int(round(dist / ac['speed'] * 60 + 15)))
        taxi = int(ac['taxi'])
        trip = int(round(dist * ac['burn']))
        cont = int(round(trip * 0.05))
        altn_fuel = int(round(ac['burn'] * ac['speed'] / 60 * 30))
        res = int(round(ac['burn'] * ac['speed'] / 60 * 30))
        ramp = taxi + trip + cont + altn_fuel + res
        pax = int(round(ac['seats'] * 0.8))
        cargo = 1000
        tow = int(round(ac['oew'] + pax * 85 + cargo + ramp))
        sta = (form.get('sta') or '').strip()
        if not re.fullmatch(r'\d{2}:\d{2}', sta):
            sta = _dispatch_add_minutes(std, eet) if std else ''
        profile = {
            'cn': (form.get('profile_cn') or '').strip()[:60] or 'CHYFLY',
            'en': (form.get('profile_en') or '').strip()[:80] or 'CHYFLY',
            'iata': (form.get('profile_iata') or '').strip()[:4] or 'CHY',
            'icao': (form.get('profile_icao') or '').strip()[:4] or 'CHY',
            'callsign': (form.get('callsign') or '').strip()[:20] or 'CHY',
            'prefix': (form.get('flight_prefix') or '').strip()[:8] or 'CHY',
            'dispatcher': (form.get('dispatcher') or '').strip()[:30] or 'CHYFLY OPS',
        }
        captain = (form.get('captain') or '').strip()[:30] or (u['nickname'] or u['username'])
        sig = form.get('sig') or ''
        if not (sig.startswith('data:image/png;base64,') and len(sig) < 400000):
            sig = ''
        source = (form.get('source') or '').strip()[:20] or '内置估算'
        if source != 'SimBrief':
            source = '内置估算'
        release_no = ''
        for _ in range(50):
            rn = 'CHYDR-%s-%04d' % (flight_date.replace('-', ''), random.randint(0, 9999))
            if not db.execute('SELECT 1 FROM dispatch_releases WHERE release_no=?', (rn,)).fetchone():
                release_no = rn
                break
        if not release_no:
            raise ValueError('生成放行单编号失败，请重试')
        token = secrets.token_urlsafe(12)
        data = {
            'user_id': u['id'], 'release_no': release_no, 'token': token, 'flight_no': flight_no,
            'flight_date': flight_date, 'std': std, 'sta': sta, 'dep': dep, 'des': des,
            'ac_type': ac_type, 'reg': reg, 'fl': fl, 'altn': altn, 'route': route,
            'sid': sid, 'star': star, 'apch': apch, 'dist_nm': dist, 'eet_min': eet,
            'fuel_taxi': taxi, 'fuel_trip': trip, 'fuel_cont': cont, 'fuel_altn': altn_fuel,
            'fuel_res': res, 'fuel_ramp': ramp, 'tow_kg': tow, 'pax': pax, 'cargo': cargo,
            'captain': captain, 'captain_sig': sig, 'source': source,
            'profile_json': json.dumps(profile, ensure_ascii=False), 'created_at': now_str(),
        }
        cols = ','.join(data.keys())
        qs = ','.join(['?'] * len(data))
        db.execute('INSERT INTO dispatch_releases(%s) VALUES(%s)' % (cols, qs), tuple(data.values()))
        db.commit()
        try:
            _badge_unlock_sync(u['id'])
        except Exception:
            pass
    except ValueError as e:
        flash(str(e), 'warn')
        return redirect(url_for('dispatch_page'))
    except Exception:
        flash('生成放行单失败，请检查输入后重试', 'warn')
        return redirect(url_for('dispatch_page'))
    flash('签派放行单已生成', 'ok')
    return redirect(url_for('dispatch_release_page', rid=db.execute('SELECT id FROM dispatch_releases WHERE release_no=?', (release_no,)).fetchone()['id']))


def _dispatch_get(rid, token=None):
    db = get_db()
    if token:
        row = db.execute('SELECT * FROM dispatch_releases WHERE token=?', (token,)).fetchone()
    else:
        row = db.execute('SELECT * FROM dispatch_releases WHERE id=?', (rid,)).fetchone()
    if not row:
        return None
    if token is None:
        u = current_user()
        if not u or (u['id'] != row['user_id'] and not is_manager(u)):
            return None
    return row


def _dispatch_sheet(row, public=False):
    import json as _json
    from urllib.parse import quote
    profile = {}
    try:
        profile = _json.loads(row['profile_json'] or '{}')
    except Exception:
        pass
    if not isinstance(profile, dict):
        profile = {}
    share_url = (request.url_root or '').rstrip('/') + url_for('dispatch_share', token=row['token'])
    qr = 'https://api.qrserver.com/v1/create-qr-code/?size=150x150&data=' + quote(share_url, safe='')
    def kv(a, b):
        return '<tr><td>%s</td><td>%s</td></tr>' % (esc_html(a), esc_html(b if b not in (None, '') else '—'))
    sig = row['captain_sig'] or ''
    sig_html = ('<img src="%s" alt="机长签名">' % esc_html(sig)) if sig.startswith('data:image/png;base64,') else '<small>未签名</small>'
    profile_cn = profile.get('cn') or 'CHYFLY'
    profile_en = profile.get('en') or 'CHYFLY'
    callsign = profile.get('callsign') or 'CHY'
    dispatcher = profile.get('dispatcher') or 'CHYFLY OPS'
    parts = ['<div class="dr-sheet">',
             '<div class="dr-top"><div><div class="dr-brand">%s</div><div class="dr-sub">%s ｜ IATA %s · ICAO %s · 呼号 %s</div></div>'
             '<div class="dr-no">DISPATCH RELEASE<br><b>%s</b><br>%s</div></div>'
             % (esc_html(profile_cn), esc_html(profile_en), esc_html(profile.get('iata') or '—'), esc_html(profile.get('icao') or '—'),
                esc_html(callsign), esc_html(row['release_no']), esc_html(row['flight_date'] or '')),
             '<div class="dr-title">签派放行单 · DISPATCH RELEASE</div>',
             '<div class="dr-route"><div><div class="dr-code">%s</div><div class="dr-sub">%s</div></div>'
             '<div class="dr-arrow">→</div><div><div class="dr-code">%s</div><div class="dr-sub">%s</div></div>'
             '<div style="text-align:right"><b>%s</b><br><span class="dr-sub">%s NM · %s</span></div></div>'
             % (esc_html(row['dep'] or ''), esc_html((_dispatch_airports().get(row['dep'] or '') or {}).get('name') or ''),
                esc_html(row['des'] or ''), esc_html((_dispatch_airports().get(row['des'] or '') or {}).get('name') or ''),
                esc_html(row['ac_type'] or ''), esc_html(str(row['dist_nm'])), esc_html(_dispatch_eet_text(row['eet_min']))),
             '<div class="dr-cols">']
    # left column
    parts.append('<div class="dr-block"><h4>01 放行概要 · RELEASE SUMMARY</h4><table>'
                 + kv('航班号', row['flight_no']) + kv('执行日期', row['flight_date']) + kv('STD / STA', '%s / %s' % (row['std'], row['sta']))
                 + kv('航班号前缀', (profile.get('prefix') or 'CHY')) + kv('数据来源', row['source']) + '</table></div>')
    parts.append('<div class="dr-block"><h4>02 航路与飞行计划 · ROUTE & OFP</h4><table>'
                 + kv('航路', row['route']) + kv('巡航高度', row['fl']) + kv('SID / STAR', '%s / %s' % (row['sid'], row['star']))
                 + kv('进近', row['apch']) + kv('航距 / 航时', '%s NM / %s' % (row['dist_nm'], _dispatch_eet_text(row['eet_min']))) + '</table></div>')
    parts.append('<div class="dr-block"><h4>03 燃油计划 · FUEL PLAN</h4><table>'
                 + kv('滑行燃油', '%s kg' % row['fuel_taxi']) + kv('航路燃油', '%s kg' % row['fuel_trip'])
                 + kv('机动燃油', '%s kg' % row['fuel_cont']) + kv('备降燃油', '%s kg' % row['fuel_altn'])
                 + kv('最后储备', '%s kg' % row['fuel_res']) + kv('起飞油量', '%s kg' % row['fuel_ramp']) + '</table></div>')
    parts.append('<div class="dr-block"><h4>04 重量与载量 · WEIGHT</h4><table>'
                 + kv('起飞重量 TOW', '%s t' % ('%.1f' % (int(row['tow_kg'] or 0) / 1000.0)))
                 + kv('旅客 / 货邮', '%s 人 / %s kg' % (row['pax'], row['cargo'])) + '</table></div>')
    parts.append('<div class="dr-block"><h4>05 起降机场 · AIRPORTS</h4><table>'
                 + kv('起飞', '%s %s' % (row['dep'], (_dispatch_airports().get(row['dep'] or '') or {}).get('name') or ''))
                 + kv('目的地', '%s %s' % (row['des'], (_dispatch_airports().get(row['des'] or '') or {}).get('name') or ''))
                 + kv('备降场', row['altn']) + kv('注册号', row['reg']) + '</table></div>')
    parts.append('</div>')
    # right column
    parts.append('<div class="dr-cols">')
    parts.append('<div class="dr-block"><h4>06 气象与通告 · MET / NOTAM</h4><table>'
                 + kv('METAR / TAF', '以签派实时资料为准') + kv('NOTAM', '以 AIS 实时资料为准') + '</table></div>')
    parts.append('<div class="dr-block"><h4>07 航空器状态 · SERVICEABILITY</h4><table>'
                 + kv('机型 / 注册号', '%s / %s' % (row['ac_type'], row['reg'])) + kv('可用状态', '放行时确认') + '</table></div>')
    parts.append('<div class="dr-block"><h4>08 特殊运行 · SPECIAL OPS</h4><table>'
                 + kv('特殊运行', '—') + '</table></div>')
    parts.append('<div class="dr-block"><h4>09 通信导航 · CNS</h4><table>'
                 + kv('通信', '按运行规范') + kv('导航', '按运行规范') + '</table></div>')
    parts.append('<div class="dr-block"><h4>10 签名与核验 · SIGNATURE</h4><table>'
                 + kv('机长', row['captain']) + kv('签派员', dispatcher) + '</table>'
                 + '<div class="dr-sig"><div><small>机长签名 CAPTAIN SIGNATURE</small>' + sig_html + '</div>'
                 + '<div class="dr-qr"><img src="%s" alt="电子核验二维码"><br><small>扫码核对放行单</small></div></div></div>' % esc_html(qr))
    parts.append('</div>')
    parts.append('<div class="dr-foot">电子核验链接：<a href="%s">%s</a><br>'
                 '本放行单由 CHYFLY 虚拟航司签派系统生成，油量、重量、航时和机型性能为简化模型估算，仅用于模拟飞行与运行演练，不可用于真实飞行。'
                 '放行单编号 %s ｜ 签派说明：%s</div></div>'
                 % (esc_html(share_url), esc_html(share_url), esc_html(row['release_no']), esc_html(dispatcher)))
    # buttons and nav
    btns = ['<div class="no-print" style="max-width:900px;margin:14px auto 0;display:flex;gap:8px;flex-wrap:wrap">',
            '<button class="btn" type="button" onclick="window.print()">打印 / 存为 PDF</button>']
    if not public:
        btns.append('<a class="btn ghost" href="/dispatch/release/%d/txt">下载 TXT</a>' % row['id'])
        btns.append('<a class="btn ghost" href="/dispatch">← 返回签派系统</a>')
        btns.append('<form method="post" action="/dispatch/release/%d/delete" style="display:inline" onsubmit="return confirm(\'确定删除这份放行单？\')"><button class="btn small danger" type="submit">删除</button></form>' % row['id'])
    else:
        btns.append('<a class="btn ghost" href="/">回首页</a>')
    btns.append('</div>')
    return ''.join(parts) + ''.join(btns)


@app.route('/dispatch/release/<int:rid>')
@login_required
def dispatch_release_page(rid):
    row = _dispatch_get(rid)
    if not row:
        flash('放行单不存在或无权查看', 'warn')
        return redirect(url_for('dispatch_page'))
    return render(_dispatch_sheet(row), '放行单 ' + (row['release_no'] or ''))


@app.route('/dispatch/share/<token>')
def dispatch_share(token):
    row = _dispatch_get(0, token=token)
    if not row:
        flash('放行单链接无效', 'warn')
        return redirect(url_for('home'))
    return render(_dispatch_sheet(row, public=True), '放行单核验')


def _dispatch_txt(row):
    import json as _json
    try:
        profile = _json.loads(row['profile_json'] or '{}') or {}
    except Exception:
        profile = {}
    lines = [
        '签派放行单 / DISPATCH RELEASE',
        '=' * 48,
        '放行单号: %s' % (row['release_no'] or ''),
        '航班号: %s   日期: %s   STD/STA: %s / %s' % (row['flight_no'] or '', row['flight_date'] or '', row['std'] or '', row['sta'] or ''),
        '航段: %s -> %s' % (row['dep'] or '', row['des'] or ''),
        '机型/注册号: %s / %s' % (row['ac_type'] or '', row['reg'] or ''),
        '巡航高度: %s' % (row['fl'] or ''),
        '航路: %s' % (row['route'] or ''),
        'SID/STAR/APCH: %s / %s / %s' % (row['sid'] or '—', row['star'] or '—', row['apch'] or '—'),
        '航距/航时: %s NM / %s' % (row['dist_nm'], _dispatch_eet_text(row['eet_min'])),
        '备降场: %s' % (row['altn'] or ''),
        '--- 燃油 ---',
        '滑行 %s kg / 航路 %s kg / 机动 %s kg / 备降 %s kg / 储备 %s kg' % (row['fuel_taxi'], row['fuel_trip'], row['fuel_cont'], row['fuel_altn'], row['fuel_res']),
        '起飞油量: %s kg' % row['fuel_ramp'],
        '--- 重量 ---',
        '起飞重量: %s t / 旅客 %s 人 / 货邮 %s kg' % ('%.1f' % (int(row['tow_kg'] or 0) / 1000.0), row['pax'], row['cargo']),
        '机长: %s   签派员: %s' % (row['captain'] or '', (profile or {}).get('dispatcher') or 'CHYFLY OPS'),
        '数据来源: %s' % (row['source'] or ''),
        '核验链接: %s/dispatch/share/%s' % ((request.url_root or '').rstrip('/'), row['token']),
        '本放行单由 CHYFLY 虚拟航司签派系统生成，仅供模拟飞行。',
    ]
    return '\n'.join(lines)


@app.route('/dispatch/release/<int:rid>/txt')
@login_required
def dispatch_txt(rid):
    row = _dispatch_get(rid)
    if not row:
        flash('放行单不存在或无权查看', 'warn')
        return redirect(url_for('dispatch_page'))
    resp = Response(_dispatch_txt(row), mimetype='text/plain; charset=utf-8')
    resp.headers['Content-Disposition'] = 'attachment; filename=%s.txt' % (row['release_no'] or 'dispatch')
    return resp


@app.route('/dispatch/release/<int:rid>/delete', methods=['POST'])
@login_required
def dispatch_delete(rid):
    u = current_user()
    db = get_db()
    row = db.execute('SELECT * FROM dispatch_releases WHERE id=?', (rid,)).fetchone()
    if not row:
        flash('放行单不存在', 'warn')
    elif u['id'] != row['user_id'] and not is_manager(u):
        flash('不能删除别人的放行单', 'warn')
    else:
        db.execute('DELETE FROM dispatch_releases WHERE id=?', (rid,))
        db.commit()
        flash('放行单已删除', 'ok')
    return redirect(url_for('dispatch_page'))


@app.route('/sitemap')
def sitemap_page():
    groups = [
        ('主要页面', [('/', '首页'), ('/members', '成员'), ('/fleet', '机队规模'), ('/bases', '航司基地'), ('/branches', '分公司'),
                   ('/partners', '合作伙伴'), ('/cooperation', '合作咨询'), ('/routes', '热门航线'), ('/announcements', '公告'),
                   ('/updates', '游戏更新通知'), ('/liveries', '涂装展览'), ('/tasks', '执飞航线任务'), ('/help', '帮助中心'),
                   ('/forum', '讨论区'), ('/events', '连飞活动'), ('/messages', '私信'), ('/notifications', '通知'),
                   ('/guide', '新手指南'), ('/org', '组织结构'), ('/history', '航司大事记'), ('/about', '关于')]),
        ('个人与积分', [('/flights', '飞行记录'), ('/checkin', '每日签到'), ('/daily', '每日任务'), ('/lucky', '每日抽奖'),
                    ('/points', '积分明细'), ('/ranking', '排行榜'), ('/badges', '成就徽章'), ('/activity', '我的动态'),
                    ('/apply', '晋升申请'), ('/staff-apply', '职员申请'), ('/security', '邮箱验证'), ('/exam', '晋升考试'), ('/exams', '考核中心'), ('/atc-exam', '管制考试'), ('/atc', '管制席位'), ('/shop', '积分商城'), ('/certificate', '飞行证书'),
                    ('/favorites', '我的收藏'), ('/following', '我的关注'), ('/profile/export', '导出个人数据')]),
        ('飞行工具', [('/dispatch', '签派系统'), ('/aircraft-reg', '机身档案'), ('/spotter', '拍机墙'), ('/flightplan', '飞行计划'), ('/fuelcalc', '燃油计算'), ('/windcalc', '风分量'), ('/units', '单位换算'),
                   ('/worldclock', '世界时钟'), ('/boardingpass', '电子登机牌'), ('/weather', '基地天气'), ('/randomroute', '随机航线'),
                   ('/topdescent', '下降顶点'), ('/densityalt', '密度高度'), ('/compare', '机型对比'), ('/metardec', 'METAR 解码'),
                   ('/eta', '预达时间'), ('/topclimb', '爬升顶点'), ('/phrases', '陆空通话'), ('/quiz', '知识问答'),
                   ('/seatmap', '座位图'), ('/numberread', '数字读法'), ('/sdt', '时间速度距离'), ('/turncalc', '转弯计算'),
                   ('/glideslope', '下滑道下降率'), ('/windtriangle', '风三角'), ('/flightno', '航班号生成'), ('/distance', '机场距离'),
                   ('/tips', '飞行知识合集')]),
        ('资料与帮助', [('/charts', '航图查看'), ('/airports', '机场查询'), ('/terminal', '终端服务'), ('/checklist', 'ATIS & PDC 清单'),
                    ('/library', '资料库'), ('/aircraft', '机型大全'), ('/docs', '资料文件'), ('/changelog', '更新日志'),
                    ('/faq', '常见问题'), ('/glossary', '航空词典'), ('/stats', '数据统计'), ('/privacy', '隐私说明'),
                    ('/sitemap', '站点地图'), ('/feed', '公告 RSS')]),
    ]
    html = ['<h2 class="pagetitle">站点地图</h2><p class="pagesub">网站全部页面一览</p>']
    for name, links in groups:
        html.append('<div class="card"><h3>%s</h3><div class="chips">%s</div></div>'
                    % (esc_html(name), ''.join('<a class="chip" href="%s">%s</a>' % (u, esc_html(t)) for u, t in links)))
    return render(''.join(html), '站点地图')


@app.route('/feed')
def feed():
    db = get_db()
    base = (request.url_root or 'https://chygroup.pythonanywhere.com').rstrip('/')
    rows = db.execute("SELECT id,title,created_at FROM posts ORDER BY id DESC LIMIT 30").fetchall()
    items = ''.join('<item><title>%s</title><link>%s/posts/%d</link><guid>%s/posts/%d</guid><pubDate>%s</pubDate></item>'
                    % (esc_html(r['title']), base, r['id'], base, r['id'], r['created_at'])
                    for r in rows)
    x = ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>CHYFLY</title>'
         '<link>%s</link><description>公告与游戏更新通知</description>%s</channel></rss>' % (base, items))
    return Response(x, mimetype='application/rss+xml')


@app.route('/checkin/makeup', methods=['POST'])
@login_required
def checkin_makeup():
    db = get_db()
    u = current_user()
    yest = (datetime.now().date() - timedelta(days=1)).isoformat()
    if db.execute('SELECT 1 FROM checkins WHERE user_id=? AND day=?', (u['id'], yest)).fetchone():
        flash('昨天已经签过到了', 'warn')
    elif int(u['points'] or 0) < 10:
        flash('积分不足 10，无法补签', 'warn')
    else:
        db.execute('INSERT INTO checkins(user_id,day,created_at) VALUES(?,?,?)', (u['id'], yest, now_str()))
        add_points(u['id'], -10, '补签昨天')
        db.commit()
        flash('已补签昨天，扣除 10 积分', 'ok')
    return redirect(url_for('checkin_page'))


@app.route('/members/<int:uid>/points', methods=['POST'])
@admin_required
def member_points(uid):
    db = get_db()
    target = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    try:
        delta = int(request.form.get('delta', '0') or 0)
    except ValueError:
        delta = 0
    reason = request.form.get('reason', '').strip()[:60] or '管理员调整'
    if not target or delta == 0:
        flash('请输入有效的积分数值', 'warn')
    else:
        add_points(uid, delta, '管理员调整：' + reason)
        notify(uid, '管理员调整了你的积分：%+d（%s）' % (delta, reason), '/points')
        db.commit()
        admin_log('调整积分 %+d' % delta, target['username'])
        flash('积分已调整', 'ok')
    return redirect(url_for('member_page', uid=uid))


@app.route('/members/<int:uid>/reset_password', methods=['POST'])
@admin_required
def member_reset_password(uid):
    db = get_db()
    target = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not target:
        flash('成员不存在', 'warn')
    else:
        newpw = 'CHY' + ''.join(random.choice(string.ascii_uppercase + string.digits) for _ in range(6))
        db.execute('UPDATE users SET password_hash=? WHERE id=?', (hash_password(newpw), uid))
        notify(uid, '管理员重置了你的密码，新密码：%s（登录后请尽快修改）' % newpw, '/profile/edit')
        db.commit()
        admin_log('重置密码', target['username'])
        flash('新密码：%s（请转告该成员）' % newpw, 'ok')
    return redirect(url_for('member_page', uid=uid))


@app.route('/members/<int:uid>/reset_verify', methods=['POST'])
@admin_required
def member_reset_verify(uid):
    db = get_db()
    target = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not target:
        flash('成员不存在', 'warn')
    else:
        db.execute('UPDATE users SET verify_hash=NULL WHERE id=?', (uid,))
        notify(uid, '管理员重置了你的验证信息；请登录后在个人中心→验证信息重新设置。', '/security')
        db.commit()
        admin_log('重置验证信息', target['username'])
        flash('验证信息已重置；该成员登录后需到个人中心重新设置', 'ok')
    return redirect(url_for('member_page', uid=uid))


@app.route('/members/<int:uid>/lock', methods=['POST'])
@admin_required
def member_lock(uid):
    db = get_db()
    me = current_user()
    target = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not target or target['id'] == me['id']:
        flash('不能操作该账号', 'warn')
    else:
        newv = 0 if target['locked'] else 1
        db.execute('UPDATE users SET locked=? WHERE id=?', (newv, uid))
        notify(uid, '你的账号已被管理员' + ('封禁' if newv else '解封'), '')
        db.commit()
        admin_log('封禁账号' if newv else '解封账号', target['username'])
        flash('账号已封禁' if newv else '账号已解封', 'ok')
    return redirect(url_for('member_page', uid=uid))


@app.route('/admin/broadcast', methods=['POST'])
@admin_required
def admin_broadcast():
    content = request.form.get('content', '').strip()[:200]
    if not content:
        flash('请填写通知内容', 'warn')
        return redirect(url_for('admin_page'))
    db = get_db()
    ids = [r['id'] for r in db.execute('SELECT id FROM users').fetchall()]
    for uid in ids:
        db.execute('INSERT INTO notifications(user_id,text,link,is_read,created_at) VALUES(?,?,?,0,?)',
                   (uid, content, '', now_str()))
    db.commit()
    admin_log('全站通知', content[:60])
    flash('已发送给 %d 名成员' % len(ids), 'ok')
    return redirect(url_for('admin_page'))


@app.route('/admin/report/<int:rid>/handled', methods=['POST'])
@admin_required
def admin_report_handled(rid):
    db = get_db()
    db.execute("UPDATE reports SET status='已处理' WHERE id=?", (rid,))
    db.commit()
    admin_log('处理举报 #%d' % rid)
    flash('已标记处理', 'ok')
    return redirect(url_for('admin_page'))


@app.route('/admin/backup')
@admin_required
def admin_backup():
    admin_log('下载数据库备份')
    return send_file(DB_PATH, as_attachment=True, download_name='chy_backup_%s.db' % datetime.now().strftime('%Y%m%d_%H%M'))


@app.route('/admin/export/events')
@admin_required
def admin_export_events():
    db = get_db()
    rows = db.execute('SELECT e.title,e.event_time,u.username,u.callsign FROM events e'
                      ' LEFT JOIN event_signups s ON s.event_id=e.id LEFT JOIN users u ON u.id=s.user_id'
                      ' ORDER BY e.event_time').fetchall()
    def cq(x):
        return '"' + str(x or '').replace('"', '""') + '"'
    out = ['活动,时间,报名成员,呼号']
    for r in rows:
        out.append(','.join([cq(r['title']), cq((r['event_time'] or '').replace('T', ' ')), cq(r['username']), cq(r['callsign'])]))
    csv_data = '\ufeff' + '\n'.join(out)
    return Response(csv_data, mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_events.csv'})


@app.route('/admin/upload_doc', methods=['POST'])
@admin_required
def admin_upload_doc():
    f = request.files.get('file')
    title = request.form.get('title', '').strip()[:80]
    if not f or not f.filename:
        flash('请选择文件', 'warn')
        return redirect(url_for('docs_page'))
    fn = os.path.basename(f.filename)
    ext = os.path.splitext(fn)[1].lower()
    if ext not in ('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.md', '.zip', '.png', '.jpg', '.jpeg', '.webp'):
        flash('不支持的文件类型', 'warn')
        return redirect(url_for('docs_page'))
    safe = re.sub(r'[^A-Za-z0-9_.\-]+', '_', fn) or ('doc' + ext)
    safe = '%d_%s' % (int(time.time()), safe)
    os.makedirs(FILES_DIR, exist_ok=True)
    f.save(os.path.join(FILES_DIR, safe))
    db = get_db()
    db.execute('INSERT INTO docs(title,filename,uploaded_by,created_at) VALUES(?,?,?,?)',
               (title or fn, safe, current_user()['id'], now_str()))
    db.commit()
    admin_log('上传资料', safe)
    flash('文件已上传', 'ok')
    return redirect(url_for('docs_page'))


@app.route('/admin/delete_doc', methods=['POST'])
@admin_required
def admin_delete_doc():
    db = get_db()
    try:
        doc_id = int(request.form.get('doc_id', '0') or 0)
    except ValueError:
        doc_id = 0
    row = db.execute('SELECT * FROM docs WHERE id=?', (doc_id,)).fetchone()
    if row:
        p = os.path.join(FILES_DIR, os.path.basename(row['filename']))
        try:
            os.remove(p)
        except OSError:
            pass
        db.execute('DELETE FROM docs WHERE id=?', (doc_id,))
        db.commit()
        admin_log('删除资料', row['filename'])
        flash('文件已删除', 'ok')
    else:
        flash('文件不存在', 'warn')
    return redirect(url_for('docs_page'))


# ==========================================================================
# 第九批功能（200 项）：标签/置顶/留言板/投票/照片墙/邀请/抽奖扩展/工具/管理/帮助
# ==========================================================================

@app.route('/forum/<int:tid>/pin', methods=['POST'])
@admin_required
def forum_pin(tid):
    db = get_db()
    t = db.execute('SELECT pinned FROM forum_threads WHERE id=?', (tid,)).fetchone()
    if t:
        newv = 0 if t['pinned'] else 1
        db.execute('UPDATE forum_threads SET pinned=? WHERE id=?', (newv, tid))
        db.commit()
        admin_log('论坛置顶' if newv else '取消论坛置顶', '#%d' % tid)
        flash('已置顶' if newv else '已取消置顶', 'ok')
    return redirect(url_for('forum_thread', tid=tid))


@app.route('/messages/<int:mid>/delete', methods=['POST'])
@login_required
def message_delete(mid):
    db = get_db()
    u = current_user()
    db.execute('DELETE FROM messages WHERE id=? AND (from_id=? OR to_id=?)', (mid, u['id'], u['id']))
    db.commit()
    flash('消息已删除', 'ok')
    return redirect(url_for('messages_page'))


@app.route('/member/<int:uid>/wall', methods=['POST'])
@login_required
def member_wall(uid):
    db = get_db()
    u = current_user()
    content = request.form.get('content', '').strip()[:300]
    if content:
        db.execute('INSERT INTO profile_wall(target_id,author_id,content,created_at) VALUES(?,?,?,?)',
                   (uid, u['id'], content, now_str()))
        if uid != u['id']:
            notify(uid, '%s 在你的留言板留言' % u['username'], '/member/%d' % uid)
        db.commit()
        flash('留言已发布', 'ok')
    return redirect(url_for('member_page', uid=uid))


@app.route('/member/<int:uid>/wall/<int:wid>/delete', methods=['POST'])
@login_required
def member_wall_delete(uid, wid):
    db = get_db()
    u = current_user()
    w = db.execute('SELECT * FROM profile_wall WHERE id=? AND target_id=?', (wid, uid)).fetchone()
    if w and (u['id'] == w['author_id'] or u['id'] == uid or is_manager(u)):
        db.execute('DELETE FROM profile_wall WHERE id=?', (wid,))
        db.commit()
        flash('留言已删除', 'ok')
    else:
        flash('无权删除该留言', 'warn')
    return redirect(url_for('member_page', uid=uid))


@app.route('/member/<int:uid>/like', methods=['POST'])
@login_required
def member_like(uid):
    db = get_db()
    u = current_user()
    if uid == u['id']:
        flash('不能给自己点赞', 'warn')
        return redirect(url_for('member_page', uid=uid))
    ex = db.execute('SELECT 1 FROM member_likes WHERE target_id=? AND liker_id=?', (uid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM member_likes WHERE target_id=? AND liker_id=?', (uid, u['id']))
    else:
        db.execute('INSERT INTO member_likes(target_id,liker_id,created_at) VALUES(?,?,?)', (uid, u['id'], now_str()))
        notify(uid, '%s 赞了你' % u['username'], '/member/%d' % u['id'])
    db.commit()
    return redirect(url_for('member_page', uid=uid))


@app.route('/polls', methods=['GET', 'POST'])
def polls_page():
    import json as _json
    db = get_db()
    u = current_user()
    mgr = u and (is_manager(u) or is_admin_user(u))
    if request.method == 'POST':
        if not mgr:
            flash('只有管理员可以发起投票', 'warn')
            return redirect(url_for('polls_page'))
        q = request.form.get('question', '').strip()[:120]
        opts = [x.strip()[:60] for x in request.form.get('options', '').split('\n') if x.strip()][:6]
        if q and len(opts) >= 2:
            db.execute('INSERT INTO polls(question,options,created_by,created_at) VALUES(?,?,?,?)',
                       (q, _json.dumps(opts, ensure_ascii=False), u['id'], now_str()))
            db.commit()
            admin_log('发起投票', q)
            flash('投票已发布', 'ok')
        else:
            flash('请填写问题，并至少写两个选项（每行一个）', 'warn')
        return redirect(url_for('polls_page'))
    rows = db.execute('SELECT p.*, (SELECT COUNT(*) FROM poll_votes v WHERE v.poll_id=p.id) AS n FROM polls p ORDER BY p.id DESC').fetchall()
    cards = []
    for p in rows:
        try:
            opts = _json.loads(p['options'] or '[]')
        except Exception:
            opts = []
        votes = db.execute('SELECT choice, COUNT(*) c FROM poll_votes WHERE poll_id=? GROUP BY choice', (p['id'],)).fetchall()
        vmap = {v['choice']: v['c'] for v in votes}
        total_v = sum(vmap.values())
        my = u and db.execute('SELECT choice FROM poll_votes WHERE poll_id=? AND user_id=?', (p['id'], u['id'])).fetchone()
        lines = ''
        for i, o in enumerate(opts):
            c = vmap.get(i, 0)
            pct = int(c * 100 / total_v) if total_v else 0
            button = ''
            if u and not my and not p['closed']:
                button = ('<form method="post" action="/polls/%d/vote" style="display:inline">'
                          '<input type="hidden" name="choice" value="%d"><button class="btn small" type="submit">投这个</button></form>' % (p['id'], i))
            lines += ('<div class="task" style="display:flex;justify-content:space-between;gap:10px;align-items:center">'
                      '<div style="flex:1"><b>%s</b> <span class="muted">%d 票（%d%%）</span>'
                      '<div class="prog"><i style="width:%d%%"></i></div></div>%s</div>'
                      % (esc_html(o), c, pct, pct, button))
        mine_note = ''
        if my:
            mine_note = '<p class="muted" style="font-size:12px">你已投票：%s</p>' % esc_html(opts[my['choice']] if my['choice'] < len(opts) else '')
        if p['closed']:
            mine_note += '<p class="muted" style="font-size:12px"><span class="tag admin">已结束</span></p>'
        adm_btn = ''
        if mgr:
            adm_btn = ('<div class="actions"><form method="post" action="/polls/%d/close" style="display:inline"><button class="btn small ghost" type="submit">%s</button></form> '
                       '<form method="post" action="/polls/%d/delete" style="display:inline" onsubmit="return confirm(\'删除这个投票？\')"><button class="btn small danger" type="submit">删除</button></form></div>' % (p['id'], '重新开放' if p['closed'] else '结束投票', p['id']))
        cards.append('<div class="card"><h3>%s</h3><div class="muted" style="font-size:12px">%s ｜ 共 %d 票</div>%s%s%s</div>'
                     % (esc_html(p['question']), p['created_at'][:16], total_v, lines, mine_note, adm_btn))
    form = ''
    if mgr:
        form = ('<form class="card form" method="post"><h3>发起投票（管理员）</h3>'
                '<label>问题<input name="question" required></label>'
                '<label>选项（每行一个，最多 6 个）<textarea name="options" rows="4" required></textarea></label>'
                '<button class="btn" type="submit">发布投票</button></form>')
    html = ('<h2 class="pagetitle">站内投票</h2><p class="pagesub">成员对航司事务进行投票</p>' + form
            + (''.join(cards) or '<p class="empty">暂无投票</p>'))
    return render(html, '投票')


@app.route('/polls/<int:pid>/vote', methods=['POST'])
@login_required
def poll_vote(pid):
    import json as _json
    db = get_db()
    u = current_user()
    p = db.execute('SELECT * FROM polls WHERE id=?', (pid,)).fetchone()
    if not p:
        flash('投票不存在', 'warn')
        return redirect(url_for('polls_page'))
    try:
        choice = int(request.form.get('choice', '-1'))
    except ValueError:
        choice = -1
    try:
        opts = _json.loads(p['options'] or '[]')
    except Exception:
        opts = []
    if choice < 0 or choice >= len(opts):
        flash('选项无效', 'warn')
    elif db.execute('SELECT 1 FROM poll_votes WHERE poll_id=? AND user_id=?', (pid, u['id'])).fetchone():
        flash('你已经投过票了', 'warn')
    else:
        db.execute('INSERT INTO poll_votes(poll_id,user_id,choice,created_at) VALUES(?,?,?,?)',
                   (pid, u['id'], choice, now_str()))
        db.commit()
        flash('投票成功', 'ok')
    return redirect(url_for('polls_page'))


@app.route('/events/<int:eid>')
def event_detail(eid):
    db = get_db()
    u = current_user()
    e = db.execute('SELECT e.*, uu.username FROM events e LEFT JOIN users uu ON uu.id=e.created_by WHERE e.id=?', (eid,)).fetchone()
    if not e:
        flash('活动不存在', 'warn')
        return redirect(url_for('events_page'))
    signups = db.execute('SELECT s.*, uu.username, uu.callsign FROM event_signups s LEFT JOIN users uu ON uu.id=s.user_id'
                         ' WHERE s.event_id=? ORDER BY s.id', (eid,)).fetchall()
    names = '、'.join('<span>%s</span>' % esc_html(s['callsign'] or s['username']) for s in signups) or '暂无'
    photos = db.execute('SELECT p.*, uu.username FROM event_photos p LEFT JOIN users uu ON uu.id=p.user_id'
                        ' WHERE p.event_id=? ORDER BY p.id DESC', (eid,)).fetchall()
    pgparts = []
    for p in photos:
        pdel = ''
        if u and (u['id'] == p['user_id'] or is_manager(u)):
            pdel = ('<form method="post" action="/events/photo/%d/delete" style="display:inline"><button class="btn small ghost" type="submit">删除</button></form>' % p['id'])
        pgparts.append('<div class="card" style="padding:10px"><img class="zoomable" loading="lazy" src="/uploads/%s" style="width:100%%;border-radius:10px">'
                       '<div class="muted" style="font-size:12px">%s · %s %s</div></div>'
                       % (esc_html(p['image']), esc_html(p['username'] or '—'), p['created_at'][:16], pdel))
    pg = ''.join(pgparts) or '<p class="muted">还没有照片</p>'
    form = ''
    if u:
        form = ('<form class="card form" method="post" action="/events/%d/photo" enctype="multipart/form-data"><h3>上传活动照片</h3>'
                '<label>照片<input type="file" name="image" accept="image/*" required></label>'
                '<label>说明<input name="caption" maxlength="80"></label>'
                '<button class="btn" type="submit">上传</button></form>' % eid)
    html = ('<h2 class="pagetitle">%s</h2><div class="card"><div class="muted">%s ｜ 航线：%s ｜ 发布人：%s</div><p>%s</p>'
            '<p class="muted">已报名（%d）：%s</p></div>%s'
            '<div class="grid3" style="margin-top:12px">%s</div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/events">← 返回连飞活动</a></div>'
            % (esc_html(e['title']), (e['event_time'] or '').replace('T', ' '), esc_html(e['route'] or '—'),
               esc_html(e['username'] or '—'), esc_html(e['description'] or ''), len(signups), names, form, pg))
    if current_user() and (is_manager(current_user()) or is_admin_user(current_user())):
        html += ('<div class="chips" style="margin:8px 0"><a class="chip" href="/events/%d/edit">编辑活动</a>'
                 '<form method="post" action="/events/%d/delete" style="display:inline" onsubmit="return confirm(\'删除这个活动？\')"><button class="btn small danger" type="submit">删除活动</button></form></div>' % (eid, eid))
    cmts = db.execute('SELECT c.*, uu.username FROM event_comments c LEFT JOIN users uu ON uu.id=c.user_id WHERE c.event_id=? ORDER BY c.id DESC LIMIT 100', (eid,)).fetchall()
    chtml2 = ''.join('<div class="cmt"><b>%s</b>：%s<time>%s</time></div>' % (esc_html(c['username'] or '—'), esc_html(c['content']), c['created_at']) for c in cmts) or '<p class="muted">还没有留言</p>'
    cform = ''
    if current_user():
        cform = ('<form method="post" action="/events/%d/comment" style="margin-top:8px"><textarea name="content" rows="2" required placeholder="活动留言…" style="width:100%%;padding:8px 10px;border:1px solid var(--input-border);border-radius:10px;font-family:inherit;font-size:13px;background:transparent;color:var(--text)"></textarea>'
                 '<button class="btn small" type="submit">留言</button></form>' % eid)
    html += '<div class="card"><h3>活动留言</h3>' + chtml2 + cform + '</div>'
    return render(html, '活动详情')


@app.route('/events/<int:eid>/photo', methods=['POST'])
@login_required
def event_photo(eid):
    db = get_db()
    u = current_user()
    f = request.files.get('image')
    if not f or not f.filename:
        flash('请选择照片', 'warn')
        return redirect(url_for('event_detail', eid=eid))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ('.png', '.jpg', '.jpeg', '.webp'):
        flash('只支持 png/jpg/jpeg/webp 图片', 'warn')
        return redirect(url_for('event_detail', eid=eid))
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    name = 'ev%d_%d_%d%s' % (eid, u['id'], int(time.time()), ext)
    f.save(os.path.join(UPLOAD_DIR, name))
    db.execute('INSERT INTO event_photos(event_id,user_id,image,caption,created_at) VALUES(?,?,?,?,?)',
               (eid, u['id'], name, request.form.get('caption', '').strip()[:80], now_str()))
    db.commit()
    flash('照片已上传', 'ok')
    return redirect(url_for('event_detail', eid=eid))


@app.route('/comment/<kind>/<int:cid>/like', methods=['POST'])
@login_required
def comment_like(kind, cid):
    if kind not in ('post', 'livery', 'reply'):
        return redirect(url_for('home'))
    db = get_db()
    u = current_user()
    ex = db.execute('SELECT 1 FROM comment_likes WHERE kind=? AND ref_id=? AND user_id=?', (kind, cid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM comment_likes WHERE kind=? AND ref_id=? AND user_id=?', (kind, cid, u['id']))
    else:
        db.execute('INSERT INTO comment_likes(kind,ref_id,user_id,created_at) VALUES(?,?,?,?)', (kind, cid, u['id'], now_str()))
    db.commit()
    nxt = request.form.get('next') or '/'
    if not nxt.startswith('/'):
        nxt = '/'
    return redirect(nxt)


@app.route('/activity/following')
@login_required
def follow_feed():
    db = get_db()
    u = current_user()
    fl = db.execute('SELECT u.id, u.username FROM follows f JOIN users u ON u.id=f.followee_id WHERE f.follower_id=?', (u['id'],)).fetchall()
    ids = [r['id'] for r in fl]
    if not ids:
        html = '<h2 class="pagetitle">关注动态</h2><p class="empty">还没有关注任何人，先去<a href="/members">成员列表</a>关注几个人吧。</p>'
        return render(html, '关注动态')
    marks = ','.join('?' * len(ids))
    flights = db.execute('SELECT f.*, uu.username FROM flights f JOIN users uu ON uu.id=f.user_id WHERE f.user_id IN (' + marks + ')'
                         ' ORDER BY f.id DESC LIMIT 15', ids).fetchall()
    threads = db.execute('SELECT t.*, uu.username FROM forum_threads t JOIN users uu ON uu.id=t.user_id WHERE t.user_id IN (' + marks + ')'
                         ' ORDER BY t.id DESC LIMIT 15', ids).fetchall()
    posts = db.execute('SELECT p.*, uu.username FROM posts p JOIN users uu ON uu.id=p.author_id WHERE p.author_id IN (' + marks + ')'
                       ' ORDER BY p.id DESC LIMIT 10', ids).fetchall()
    items = []
    for f in flights:
        items.append((f['created_at'] or '', '<a href="/member/%d"><b>%s</b></a> 提交了飞行 <span class="code">%s</span>（%d 分钟）'
                      % (f['user_id'], esc_html(f['username']), esc_html(f['route']), f['duration_min'])))
    for t in threads:
        items.append((t['created_at'] or '', '<a href="/member/%d"><b>%s</b></a> 发起讨论 <a href="/forum/%d">%s</a>'
                      % (t['user_id'], esc_html(t['username']), t['id'], esc_html(t['title']))))
    for p in posts:
        items.append((p['created_at'] or '', '<a href="/member/%d"><b>%s</b></a> 发布了 <a href="/posts/%d">%s</a>'
                      % (p['author_id'], esc_html(p['username'] or '管理员'), p['id'], esc_html(p['title']))))
    items.sort(key=lambda x: x[0], reverse=True)
    rows = ''.join('<div class="task"><div class="muted" style="font-size:12px">%s</div><div>%s</div></div>' % (ts[:16], html_txt)
                   for ts, html_txt in items[:30])
    html = '<h2 class="pagetitle">关注动态</h2><p class="pagesub">你关注的成员最近在做什么</p>' + (rows or '<p class="empty">暂无动态</p>')
    return render(html, '关注动态')


@app.route('/invite')
@login_required
def invite_page():
    db = get_db()
    u = current_user()
    code = ensure_invite_code(u)
    invited = db.execute('SELECT username, created_at FROM users WHERE invited_by=? ORDER BY id DESC', (u['id'],)).fetchall()
    rows = ''.join('<tr><td>%s</td><td>%s</td></tr>' % (esc_html(r['username']), (r['created_at'] or '')[:16])
                   for r in invited) or '<tr><td colspan="2" class="muted">还没有邀请记录</td></tr>'
    link = (request.url_root.rstrip('/') + '/register?invite=' + code)
    html = ('<h2 class="pagetitle">邀请好友</h2><p class="pagesub">邀请好友注册，双方都得积分</p>'
            '<div class="card"><h3>我的邀请码</h3><div class="rawbox" style="font-size:24px;font-weight:800;text-align:center">%s</div>'
            '<p class="muted" style="margin-top:10px">邀请链接：</p>'
            '<input class="searchinput" readonly value="%s" onclick="this.select()">'
            '<p class="muted" style="font-size:12px;margin-top:6px">好友通过你的邀请链接注册：你 +20 分，好友 +10 分。</p></div>'
            '<div class="card"><h3>已邀请（%d）</h3><table class="tbl"><thead><tr><th>成员</th><th>时间</th></tr></thead><tbody>%s</tbody></table></div>'
            % (code, esc_html(link), len(invited), rows))
    return render(html, '邀请好友')


@app.route('/points/transfer', methods=['POST'])
@login_required
def points_transfer():
    db = get_db()
    u = current_user()
    to = request.form.get('to', '').strip().upper()
    try:
        amount = int(request.form.get('amount', '0'))
    except ValueError:
        amount = 0
    reason = request.form.get('reason', '').strip()[:40] or '积分转赠'
    target = db.execute('SELECT id, username FROM users WHERE username=? COLLATE NOCASE', (to,)).fetchone()
    if amount < 1 or amount > 100:
        flash('每次可转赠 1~100 分', 'warn')
    elif not target:
        flash('接收人不存在', 'warn')
    elif target['id'] == u['id']:
        flash('不能转赠给自己', 'warn')
    elif int(u['points'] or 0) < amount:
        flash('积分不足', 'warn')
    else:
        add_points(u['id'], -amount, '转赠给 ' + target['username'] + '：' + reason)
        add_points(target['id'], amount, '收到 ' + u['username'] + ' 的转赠：' + reason)
        notify(target['id'], '%s 给你转赠了 %d 积分（%s）' % (u['username'], amount, reason), '/points')
        db.commit()
        flash('已转赠 %d 分给 %s' % (amount, target['username']), 'ok')
    return redirect(url_for('points_page'))


@app.route('/dailyq')
def dailyq_page():
    import json as _json
    today = datetime.now()
    q = QUIZ[today.toordinal() % len(QUIZ)]
    opts = ''.join('<label class="quizopt"><input type="radio" name="dq" value="%d"> %s</label>'
                   % (i, esc_html(o)) for i, o in enumerate(q['opts']))
    html = ('<h2 class="pagetitle">每日一题</h2><p class="pagesub">%s · 每天一道飞行知识题</p>'
            '<div class="card quizq"><h3>%s</h3><div class="quizopts">%s</div>'
            '<div class="quizwhy" id="dqWhy"></div></div>'
            '<div class="card"><a class="btn small" href="/quiz">去知识问答</a> <a class="btn small ghost" href="/exam">晋升考试</a></div>'
            '<script>var DQANS=%d;var DQWHY=%s;'
            'document.querySelectorAll("input[name=dq]").forEach(function(r){r.onchange=function(){'
            'var w=document.getElementById("dqWhy");'
            'if(Number(r.value)===DQANS){w.innerHTML="<span style=\\"color:var(--green)\\">✓ 正确！"+DQWHY+"</span>";}'
            'else {w.innerHTML="<span style=\\"color:#c0392b\\">✗ 不对，再想想～</span>";} }; });'
            '</script>'
            % (today.strftime('%Y-%m-%d'), esc_html(q['q']), opts, q['a'], _json.dumps(q['why'], ensure_ascii=False)))
    return render(html, '每日一题')


@app.route('/monthly')
@login_required
def monthly_page():
    db = get_db()
    u = current_user()
    today = datetime.now()
    ym = today.strftime('%Y-%m')
    rows = db.execute("SELECT * FROM flights WHERE user_id=? AND substr(flight_date,1,7)=?", (u['id'], ym)).fetchall()
    total = sum(r['duration_min'] for r in rows)
    cnt = len(rows)
    routes = {}
    acs = {}
    for r in rows:
        routes[r['route']] = routes.get(r['route'], 0) + 1
        ac = r['aircraft'] or '—'
        acs[ac] = acs.get(ac, 0) + 1
    top_routes = '、'.join('%s ×%d' % (esc_html(k), v) for k, v in sorted(routes.items(), key=lambda kv: -kv[1])[:5]) or '—'
    top_acs = '、'.join('%s ×%d' % (esc_html(k), v) for k, v in sorted(acs.items(), key=lambda kv: -kv[1])[:5]) or '—'
    hist = []
    for i in range(5, -1, -1):
        y, m = today.year, today.month - i
        while m <= 0:
            m += 12
            y -= 1
        ym2 = '%04d-%02d' % (y, m)
        r = db.execute("SELECT COUNT(*) c, COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=? AND substr(flight_date,1,7)=?",
                       (u['id'], ym2)).fetchone()
        hist.append('<tr><td>%s</td><td>%d</td><td>%d</td></tr>' % (ym2, r['c'], r['s']))
    avg = round(total / cnt) if cnt else 0
    html = ('<h2 class="pagetitle">月度飞行报告</h2><p class="pagesub">%s</p>'
            '<section class="stats"><div class="card stat"><div class="num">%d</div><div class="lbl">本月飞行次数</div></div>'
            '<div class="card stat"><div class="num">%d</div><div class="lbl">本月飞行分钟</div></div>'
            '<div class="card stat"><div class="num">%d</div><div class="lbl">平均每次（分钟）</div></div></section>'
            '<div class="card"><h3>常飞航线</h3><p>%s</p><h3 style="margin-top:10px">常用机型</h3><p>%s</p></div>'
            '<div class="card"><h3>近 6 个月</h3><table class="tbl"><thead><tr><th>月份</th><th>次数</th><th>分钟</th></tr></thead><tbody>%s</tbody></table></div>'
            '<div class="chips" style="justify-content:center;margin:8px 0"><a class="chip" href="/flights">飞行记录</a><a class="chip" href="/calendar">飞行日历</a><a class="chip" href="/profile">个人中心</a></div>'
            % (ym, cnt, total, avg, top_routes, top_acs, ''.join(hist)))
    return render(html, '月度报告')


@app.route('/calendar')
@login_required
def calendar_page():
    import calendar as _cal
    db = get_db()
    u = current_user()
    today = datetime.now()
    y, m = today.year, today.month
    ym = '%04d-%02d' % (y, m)
    rows = db.execute("SELECT flight_date, route, duration_min FROM flights WHERE user_id=? AND substr(flight_date,1,7)=?"
                      ' ORDER BY flight_date', (u['id'], ym)).fetchall()
    daymap = {}
    for r in rows:
        dm = daymap.setdefault(r['flight_date'], {'min': 0, 'n': 0, 'routes': []})
        dm['min'] += r['duration_min']
        dm['n'] += 1
        dm['routes'].append(r['route'])
    weeks = _cal.Calendar(firstweekday=0).monthdayscalendar(y, m)
    head = ''.join('<div class="evday head">%s</div>' % w for w in ['一', '二', '三', '四', '五', '六', '日'])
    body = ''
    for wk in weeks:
        for d in wk:
            if d == 0:
                body += '<div class="evday empty"></div>'
                continue
            key = '%04d-%02d-%02d' % (y, m, d)
            dm = daymap.get(key)
            cls = ' has' if dm else ''
            label = ('%d 分钟 · %d 次' % (dm['min'], dm['n'])) if dm else ''
            body += ('<div class="evday%s" title="%s" style="min-height:48px"><b>%d</b>'
                     '<div style="font-size:9.5px;line-height:1.3">%s</div></div>'
                     % (cls, esc_html(label), d, esc_html(label)))
    html = ('<h2 class="pagetitle">飞行日历</h2><p class="pagesub">%s 年 %d 月 ｜ 本月飞行 %d 次，共 %d 分钟</p>'
            '<div class="card"><div class="evcal">%s%s</div></div>'
            '<div class="chips" style="justify-content:center;margin:8px 0"><a class="chip" href="/flights">飞行记录</a><a class="chip" href="/monthly">月度报告</a></div>'
            % (y, m, len(rows), sum(r['duration_min'] for r in rows), head, body))
    return render(html, '飞行日历')


@app.route('/card')
@login_required
def card_page():
    u = current_user()
    db = get_db()
    n_fl = db.execute('SELECT COUNT(*) c FROM flights WHERE user_id=?', (u['id'],)).fetchone()['c']
    t_min = db.execute('SELECT COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=?', (u['id'],)).fetchone()['s']
    lvl = level_info(int(u['points'] or 0))[0]
    nick = u['nickname'] or u['username']
    sig = ('<div class="csmall" style="margin-top:6px">%s</div>' % esc_html(u['signature'])) if u['signature'] else ''
    title = ('<div class="csmall">称号：%s</div>' % esc_html(u['title'])) if u['title'] else ''
    html = ('<h2 class="pagetitle">个人名片</h2><p class="pagesub">可打印或截图保存</p>'
            '<div class="cert" style="max-width:520px"><div class="csmall">CHYFLY · 飞行员名片</div>'
            '<div class="cname">%s</div>%s'
            '<div class="cmeta">呼号：%s ｜ 职位：%s<br>等级：%s ｜ 积分：%d<br>飞行 %d 次 ｜ %d 分钟</div>%s'
            '<div class="cseal">本名片仅用于模拟飞行交流</div></div>'
            '<div class="no-print" style="text-align:center;margin:12px 0 24px"><button class="btn" onclick="window.print()" type="button">打印名片</button></div>'
            % (esc_html(nick), title, esc_html(u['callsign'] or u['username']), esc_html(u['position']), lvl,
               int(u['points'] or 0), n_fl, t_min, sig))
    share_card = 'CHYFLY 飞行员名片 · %s ｜ 呼号 %s ｜ 职位 %s ｜ 等级 %s ｜ 积分 %d' % (nick, u['callsign'] or u['username'], u['position'], lvl, int(u['points'] or 0))
    html += ('<div class="no-print" style="text-align:center;margin:0 0 24px"><button class="btn small ghost" type="button" onclick="chyCopyText(this.getAttribute(\'data-copy\'))" data-copy="%s">复制名片文本</button></div>' % esc_html(share_card))
    return render(html, '个人名片')


@app.route('/flights/<int:fid>/edit', methods=['GET', 'POST'])
@login_required
def flight_edit(fid):
    db = get_db()
    u = current_user()
    f = db.execute('SELECT * FROM flights WHERE id=? AND user_id=?', (fid, u['id'])).fetchone()
    if not f:
        flash('记录不存在', 'warn')
        return redirect(url_for('flights_page'))
    if request.method == 'POST':
        route = request.form.get('route', '').strip().upper()
        aircraft = request.form.get('aircraft', '').strip()[:40]
        try:
            mins = int(request.form.get('duration_min', '0'))
        except ValueError:
            mins = 0
        fdate = request.form.get('flight_date', '').strip() or f['flight_date']
        remark = request.form.get('remark', '').strip()[:200]
        if not route or mins <= 0:
            flash('请填写航线和正确的飞行分钟数', 'warn')
        else:
            db.execute('UPDATE flights SET route=?,aircraft=?,duration_min=?,flight_date=?,remark=? WHERE id=?',
                       (route, aircraft, mins, fdate, remark, fid))
            db.commit()
            flash('飞行记录已更新', 'ok')
            return redirect(url_for('flights_page'))
    html = ('<h2 class="pagetitle">编辑飞行记录</h2><form class="card form" method="post"><h3>修改记录</h3>'
            '<div class="row2"><label>航线<input name="route" required value="%s"></label>'
            '<label>机型<input name="aircraft" value="%s"></label></div>'
            '<div class="row2"><label>飞行分钟<input type="number" name="duration_min" min="1" required value="%d"></label>'
            '<label>日期<input type="date" name="flight_date" value="%s"></label></div>'
            '<label>备注<input name="remark" value="%s"></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/flights">← 返回飞行记录</a></div>'
            % (esc_html(f['route']), esc_html(f['aircraft'] or ''), f['duration_min'], esc_html(f['flight_date']), esc_html(f['remark'] or '')))
    return render(html, '编辑飞行记录')


# ---------------- 工具 ----------------

@app.route('/sun')
def sun_page():
    html = r"""<h2 class="pagetitle">日出日落计算器</h2>
<p class="pagesub">根据经纬度和日期估算日出日落时间（UTC）</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>纬度（北纬为正）<input id="sunLat" type="number" step="any" value="30.59"></label>
<label>经度（东经为正）<input id="sunLon" type="number" step="any" value="114.21"></label></div>
<label>日期<input id="sunDate" type="date"></label>
<div class="actions"><button class="btn" id="sunGo" type="button">计算</button></div>
<div class="rawbox" id="sunOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">结果按标准算法估算，仅作模拟参考；极昼/极夜地区会提示无日出或日落。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  var R=Math.PI/180;
  function dayOfYear(d){var s=new Date(d.getFullYear(),0,0); return Math.floor((d-s)/86400000);}
  function calc(lat,lon,date,rise){
    var N=dayOfYear(date), lngHour=lon/15;
    var t=N+((rise?6:18)-lngHour)/24;
    var M=0.9856*t-3.289;
    var L=M+1.916*Math.sin(M*R)+0.020*Math.sin(2*M*R)+282.634;
    L=((L%360)+360)%360;
    var RA=Math.atan(0.91764*Math.tan(L*R))/R; RA=((RA%360)+360)%360;
    var Lq=Math.floor(L/90)*90, RAq=Math.floor(RA/90)*90; RA=(RA+Lq-RAq)/15;
    var sinDec=0.39782*Math.sin(L*R), cosDec=Math.cos(Math.asin(sinDec));
    var cosH=(Math.cos(90.833*R)-sinDec*Math.sin(lat*R))/(cosDec*Math.cos(lat*R));
    if(cosH>1) return null; if(cosH<-1) return 0;
    var H=(rise?360-Math.acos(cosH)/R:Math.acos(cosH)/R)/15;
    var T=H+RA-0.06571*t-6.622;
    return ((T-lngHour)%24+24)%24;
  }
  function hhmm(h){if(h===null) return '极夜（无）'; if(h===0) return '极昼（全天）'; var m=Math.round(h*60); return ('0'+Math.floor(m/60)).slice(-2)+':'+('0'+(m%60)).slice(-2);}
  el('sunGo').onclick=function(){
    var lat=parseFloat(el('sunLat').value), lon=parseFloat(el('sunLon').value);
    var ds=el('sunDate').value; var d=ds?new Date(ds+'T00:00:00'):new Date();
    if(isNaN(lat)||isNaN(lon)){el('sunOut').textContent='请输入正确的经纬度'; return;}
    var a=calc(lat,lon,d,true), b=calc(lat,lon,d,false);
    el('sunOut').textContent='日出 UTC '+hhmm(a)+' ｜ 日落 UTC '+hhmm(b)+' ｜（地方平太阳时：日出 '+hhmm(a===null?null:a+lon/15)+'，日落 '+hhmm(b===null?null:b+lon/15)+'）';
  };
  el('sunDate').value=new Date().toISOString().slice(0,10);
})();
</script>"""
    return render(html, '日出日落')


@app.route('/moon')
def moon_page():
    html = r"""<h2 class="pagetitle">月相计算器</h2>
<p class="pagesub">估算当前月相和照亮比例</p>
<div class="card" style="text-align:center"><div id="moonEmoji" style="font-size:64px">🌙</div>
<div id="moonOut" class="rawbox" style="margin-top:10px">—</div>
<p class="muted" style="font-size:12px">月相按简单朔望周期估算，仅供参考。</p></div>
<script>
(function(){
  var ref=Date.UTC(2000,0,6,18,14);
  var syn=29.530588853;
  var now=new Date();
  var days=(now.getTime()-ref)/86400000;
  var age=((days%syn)+syn)%syn;
  var illum=(1-Math.cos(2*Math.PI*age/syn))/2*100;
  var names=[[1.845,'新月 🌑'],[7.38,'蛾眉月 🌒'],[9.22,'上弦月 🌓'],[16.61,'盈凸月 🌔'],[18.46,'满月 🌕'],[22.15,'亏凸月 🌖'],[25.84,'下弦月 🌗'],[29.53,'残月 🌘']];
  var name=''; for(var i=0;i<names.length;i++){ if(age<names[i][0]){name=names[i][1]; break;} }
  document.getElementById('moonEmoji').textContent=name.split(' ')[1]||'🌙';
  document.getElementById('moonOut').textContent='月龄约 '+age.toFixed(1)+' 天 ｜ '+name+' ｜ 照亮比例约 '+illum.toFixed(0)+'%';
})();
</script>"""
    return render(html, '月相')


@app.route('/metarbatch')
def metarbatch_page():
    html = r"""<h2 class="pagetitle">批量 METAR 解码</h2>
<p class="pagesub">每行一条 METAR，一次解码多条</p>
<div class="card form"><h3>输入报文</h3>
<label>METAR 列表（每行一条）<textarea id="mbIn" rows="6" placeholder="METAR ZBAA 281430Z VRB01MPS CAVOK M04/M12 Q1027 NOSIG&#10;METAR ZHHH 281500Z 04003MPS 9999 SCT030 12/06 Q1024"></textarea></label>
<div class="actions"><button class="btn" id="mbGo" type="button">批量解码</button></div></div>
<div id="mbOut"></div>
<script>
(function(){
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
  function temp(x){var neg=x.charAt(0)==='M'; var v=Number(neg?x.slice(1):x); return neg?-v:v;}
  function dec(raw){
    var tk=raw.toUpperCase().trim().split(/\s+/); var st='',tm='',wind='',vis='',clouds=[],t='',d='',q='',wx=[],i,x,m;
    for(i=0;i<tk.length;i++){
      x=tk[i];
      if(/^[A-Z]{4}$/.test(x)&&!st){st=x;continue;}
      if(/^\d{6}Z$/.test(x)){tm=x;continue;}
      if((m=x.match(/^(\d{3}|VRB)(\d{2,3})(?:G(\d{2,3}))?(KT|MPS)$/))){wind=m[1]+'° '+m[2]+' '+(m[4]==='MPS'?'m/s':'kt')+(m[3]?' 阵风'+m[3]:'');continue;}
      if(x==='CAVOK'){vis='CAVOK(≥10km)';continue;}
      if(/^\d{4}$/.test(x)&&!vis){vis=(Number(x)===9999?'≥10km':x+'m');continue;}
      if(/^(FEW|SCT|BKN|OVC)\d{3}/.test(x)){clouds.push(x);continue;}
      if(/^(NSC|NCD|SKC|CLR)$/.test(x)){clouds.push('无云');continue;}
      if((m=x.match(/^(M?\d{2})\/(M?\d{2})$/))){t=temp(m[1]);d=temp(m[2]);continue;}
      if((m=x.match(/^Q(\d{4})$/))){q=m[1]+'hPa';continue;}
      if(/^[-+]?(TS|SH|FZ)?(RA|SN|DZ|FG|BR|HZ|TS|GR)+$/.test(x)){wx.push(x);continue;}
    }
    return st+' '+(tm||'--')+' ｜ 风 '+(wind||'--')+' ｜ 能见度 '+(vis||'--')+' ｜ 云 '+(clouds.join(',')||'--')+
      ' ｜ 温度 '+(t===''?'--':t+'°C')+'/'+(d===''?'--':d+'°C')+' ｜ 气压 '+(q||'--')+(wx.length?' ｜ 天气 '+wx.join(' '):'');
  }
  document.getElementById('mbGo').onclick=function(){
    var lines=(document.getElementById('mbIn').value||'').split('\n').map(function(x){return x.trim();}).filter(Boolean);
    var box=document.getElementById('mbOut');
    if(!lines.length){box.innerHTML='<div class="card"><p class="muted">请输入至少一行 METAR</p></div>';return;}
    box.innerHTML='<div class="card">'+lines.map(function(l){return '<div class="rawbox" style="margin-bottom:8px">'+esc(dec(l))+'</div>';}).join('')+'</div>';
  };
})();
</script>"""
    return render(html, '批量 METAR')


@app.route('/tafdec')
def tafdec_page():
    html = r"""<h2 class="pagetitle">TAF 解码器</h2>
<p class="pagesub">把 TAF 预报拆成可读的片段</p>
<div class="card form"><h3>输入 TAF</h3>
<label>TAF 报文<textarea id="tafIn" rows="3" placeholder="TAF ZBAA 281100Z 2812/2918 33010G20KT 9999 SCT030 TEMPO 2814/2818 4000 -RA BKN020"></textarea></label>
<div class="actions"><button class="btn" id="tafGo" type="button">解码</button></div></div>
<div id="tafOut"></div>
<p class="muted" style="font-size:12px">本解码器只解析常见 TAF 代码，复杂报文请以原始 TAF 为准，仅作模拟参考。</p>
<script>
(function(){
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
  var dirs=['北','东北','东','东南','南','西南','西','西北'];
  function desc(tok){
    var m;
    if((m=tok.match(/^(\d{3}|VRB)(\d{2,3})(?:G(\d{2,3}))?(KT|MPS)$/))) return '风：'+(m[1]==='VRB'?'不定向':m[1]+'° '+dirs[Math.round((Number(m[1])%360)/45)%8])+' '+m[2]+(m[4]==='MPS'?' m/s':' kt')+(m[3]?' 阵风 '+m[3]:'');
    if(tok==='CAVOK') return 'CAVOK：能见度≥10km，无重要天气';
    if(/^\d{4}$/.test(tok)) return '能见度：'+(Number(tok)===9999?'≥10km':tok+' 米');
    if((m=tok.match(/^(FEW|SCT|BKN|OVC)(\d{3})/))) return '云：'+({'FEW':'少云','SCT':'疏云','BKN':'多云','OVC':'阴云'}[m[1]])+' 云底 '+Number(m[2])*100+' 英尺';
    if(/^(NSC|NCD|SKC|CLR)$/.test(tok)) return '云：无重要云层';
    if(/^[-+]?(TS|SH|FZ)?(RA|SN|DZ|FG|BR|HZ|TS|GR)+$/.test(tok)) return '天气现象：'+tok;
    if(/^(TEMPO|BECMG|INTER)$/.test(tok)) return '变化时段：'+tok;
    if((m=tok.match(/^(\d{2})(\d{2})\/(\d{2})(\d{2})$/))) return '时段：'+m[1]+'日'+m[2]+'时 → '+m[3]+'日'+m[4]+'时 (UTC)';
    if((m=tok.match(/^(\d{2})(\d{4})Z$/))) return '发布时间：'+m[1]+'日 '+m[2]+' UTC';
    return null;
  }
  document.getElementById('tafGo').onclick=function(){
    var raw=(document.getElementById('tafIn').value||'').toUpperCase().trim();
    var box=document.getElementById('tafOut');
    if(!raw){box.innerHTML='<div class="card"><p class="muted">请输入 TAF 报文</p></div>';return;}
    var tk=raw.split(/\s+/); var st=''; var items=[];
    tk.forEach(function(t){
      if(/^[A-Z]{4}$/.test(t)&&!st&&t!=='TAF'&&t!=='AMD'&&t!=='COR'){st=t; items.push(['机场','<b>'+esc(t)+'</b>']); return;}
      var d=desc(t); if(d) items.push(['',esc(d)]);
    });
    var preview=tk.map(function(t){ var d=desc(t); return d?('<div style="margin:4px 0"><span class="code">'+esc(t)+'</span> → '+esc(d)+'</div>'):''; }).join('');
    box.innerHTML='<div class="card"><h3>'+esc(st||'TAF')+' 解码</h3>'+(preview||'<p class="muted">未能解析出已知字段</p>')+'<p class="muted" style="font-size:12px">原始报文：'+esc(raw)+'</p></div>';
  };
})();
</script>"""
    return render(html, 'TAF 解码')


@app.route('/runway')
def runway_page():
    html = r"""<h2 class="pagetitle">跑道号与航向换算</h2>
<p class="pagesub">跑道编号 ↔ 磁航向 ↔ 反向跑道</p>
<div class="card form"><h3>输入跑道号</h3>
<div class="row2"><label>跑道号（1~36）<input id="rwNo" type="number" min="1" max="36" value="17"></label>
<label>方位（可选）<select id="rwSuf"><option value="">无</option><option>L</option><option>C</option><option>R</option></select></label></div>
<div class="actions"><button class="btn" id="rwGo" type="button">换算</button></div>
<div class="rawbox" id="rwOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>说明</h3><p class="muted">跑道号 = 磁航向 / 10（四舍五入）。反向跑道号 = (原号 + 18 - 1) % 36 + 1；例如 17 → 35。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('rwGo').onclick=function(){
    var n=parseInt(el('rwNo').value,10), suf=el('rwSuf').value, out=el('rwOut');
    if(!(n>=1&&n<=36)){out.textContent='跑道号必须在 1~36 之间'; return;}
    var hdg=n*10, rev=((n+17)%36)+1;
    out.textContent='跑道 '+n+suf+' → 磁航向约 '+hdg+'° ｜ 反向跑道 '+rev+(suf==='L'?'R':suf==='R'?'L':suf)+'（磁航向约 '+rev*10+'°）';
  };
})();
</script>"""
    return render(html, '跑道航向')


@app.route('/magvar')
def magvar_page():
    html = r"""<h2 class="pagetitle">磁差换算</h2>
<p class="pagesub">真航向 ↔ 磁航向 换算</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>航向（度）<input id="mvHdg" type="number" step="any" value="360"></label>
<label>磁差（度，东磁差为正，西磁差为负）<input id="mvVar" type="number" step="any" value="-5"></label></div>
<label>换算方向<select id="mvDir"><option value="t2m">真航向 → 磁航向</option><option value="m2t">磁航向 → 真航向</option></select></label>
<div class="actions"><button class="btn" id="mvGo" type="button">计算</button></div>
<div class="rawbox" id="mvOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>记忆口诀</h3><p class="muted">东磁差：磁航向 = 真航向 − 磁差；西磁差：磁航向 = 真航向 + 磁差（东减西加）。反向换算真航向 = 磁航向 + 磁差（东加西减）。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  function norm(x){return ((x%360)+360)%360;}
  el('mvGo').onclick=function(){
    var h=parseFloat(el('mvHdg').value), v=parseFloat(el('mvVar').value), out=el('mvOut');
    if(isNaN(h)||isNaN(v)){out.textContent='请输入正确的数值'; return;}
    if(el('mvDir').value==='t2m'){ out.textContent='真航向 '+Math.round(norm(h))+'° → 磁航向 '+Math.round(norm(h-v))+'°'; }
    else { out.textContent='磁航向 '+Math.round(norm(h))+'° → 真航向 '+Math.round(norm(h+v))+'°'; }
  };
})();
</script>"""
    return render(html, '磁差换算')


@app.route('/mach')
def mach_page():
    html = r"""<h2 class="pagetitle">马赫数换算器</h2>
<p class="pagesub">马赫数 ↔ 真空速（按当地温度）</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>马赫数<input id="mcMach" type="number" step="any" value="0.78"></label>
<label>当地温度（°C）<input id="mcTemp" type="number" step="any" value="-50"></label></div>
<div class="actions"><button class="btn" id="mcGo" type="button">换算</button></div>
<div class="rawbox" id="mcOut" style="margin-top:12px">—</div></div>
<div class="card"><h3>说明</h3><p class="muted">音速 a ≈ 331.3 × √(1 + T/273.15) m/s；TAS = Mach × a。供模拟参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('mcGo').onclick=function(){
    var m=parseFloat(el('mcMach').value), t=parseFloat(el('mcTemp').value), out=el('mcOut');
    if(!(m>0)||isNaN(t)){out.textContent='请输入正确的数值'; return;}
    var a=331.3*Math.sqrt(1+t/273.15);
    var tas=a*m;
    out.textContent='音速约 '+a.toFixed(1)+' m/s（'+Math.round(a*1.94384)+' 节）｜ 真空速 TAS 约 '+Math.round(tas*1.94384)+' 节（'+Math.round(tas*3.6)+' km/h）';
  };
})();
</script>"""
    return render(html, '马赫数换算')


@app.route('/challenge')
def challenge_page():
    import json as _json
    aps = [{'icao': a['icao'], 'name': a['name']} for a in CHY_AIRPORTS if a['lat'] is not None]
    data = {'aps': aps, 'acs': list(FLEET_BURN.keys())}
    html = ('<h2 class="pagetitle">随机飞行挑战</h2><p class="pagesub">随机生成一条挑战，练练手</p>'
            '<div class="card" id="chBox"><p class="muted">点击下方按钮生成挑战</p></div>'
            '<div class="no-print" style="text-align:center;margin:12px 0 24px"><button class="btn" id="chGo" type="button">随机挑战</button></div>'
            '<div class="card"><h3>挑战内容</h3><p class="muted">随机机型、航线、高度和条件，完成后可以自己提交飞行记录（不计入积分时请遵守规则）。</p></div>'
            '<script>var CHDATA=' + _json.dumps(data, ensure_ascii=False) + r''';
document.getElementById('chGo').onclick=function(){
  var ap=CHDATA.aps; function ri(a){return a[Math.floor(Math.random()*a.length)];}
  var a=ri(ap), b=ri(ap); while(b.icao===a.icao){b=ri(ap);}
  var ac=ri(CHDATA.acs); var alt=[6000,7800,8400,8900,9200,9800,10400][Math.floor(Math.random()*7)];
  var wx=['晴朗','多云','侧风 10 节','小雨','低能见度','阵风 15 节'][Math.floor(Math.random()*6)];
  document.getElementById('chBox').innerHTML='<h3>'+a.icao+' → '+b.icao+'</h3>'+
    '<p>机型：<b>'+ac+'</b> ｜ 巡航高度：<b>'+alt+' 米</b> ｜ 条件：<b>'+wx+'</b></p>'+
    '<p class="muted">'+a.name+' → '+b.name+'</p>';
};</script>''')
    return render(html, '随机挑战')


@app.route('/emergency')
def emergency_page():
    html = ('<h2 class="pagetitle">应急程序速查</h2><p class="pagesub">常见紧急情况处置要点（模拟参考）</p>'
            '<div class="card"><h3>应答机紧急代码</h3><table class="tbl"><thead><tr><th>代码</th><th>含义</th></tr></thead><tbody>'
            '<tr><td><b>7500</b></td><td>非法干扰（劫机）</td></tr><tr><td><b>7600</b></td><td>无线电通信失效</td></tr>'
            '<tr><td><b>7700</b></td><td>紧急情况（General Emergency）</td></tr></tbody></table></div>'
            '<div class="card"><h3>常见处置</h3>'
            '<p><b>复飞：</b>不稳定进近、跑道占用、风切变警告时立即复飞，告知管制并说明意图。</p>'
            '<p><b>失压：</b>戴氧气面罩、建立通信、下降至 10000 英尺或最低安全高度、备降。</p>'
            '<p><b>发动机失效：</b>保持控制、识别故障发动机、执行检查单、联系管制申请备降。</p>'
            '<p><b>风切变：</b>立即加满推力、按 Windshear Escape 指引操作、报告管制。</p>'
            '<p><b>燃油紧急：</b>宣布 MAYDAY FUEL，请求优先着陆；不要持续盘旋转弯等待。</p>'
            '<p><b>通信失效：</b>设置应答机 7600，按目视/仪表程序继续进近并在最近合适机场着陆。</p></div>'
            '<div class="card"><h3>紧急呼叫用语</h3><p class="rawbox">MAYDAY, MAYDAY, MAYDAY, [呼号], [呼号], [呼号], [紧急情况], [意图], [位置/高度/航向], [其他信息]</p>'
            '<p class="muted" style="font-size:12px">以上仅为模拟飞行知识速查，不构成真实飞行操作依据。</p></div>')
    return render(html, '应急程序')


@app.route('/clouds')
def clouds_page():
    rows = [('CI', '卷云', '高云，丝状；天气晴好'), ('CS', '卷层云', '高云，薄幕状；常预示天气变化'),
            ('CC', '卷积云', '高云，鱼鳞状'), ('AC', '高积云', '中云，扁圆/波状'), ('AS', '高层云', '中云，灰白幕状'),
            ('SC', '层积云', '低云，团块/条状'), ('ST', '层云', '低云，均匀灰白'), ('NS', '雨层云', '低云，连续降水'),
            ('CU', '积云', '对流云，晴好天气常见'), ('CB', '积雨云', '雷暴云，伴强降水/闪电/风切变')]
    crow = ''.join('<tr><td><b>%s</b></td><td>%s</td><td>%s</td></tr>' % (a, b, c) for a, b, c in rows)
    wx = [('RA', '雨'), ('SHRA', '阵雨'), ('TSRA', '雷雨'), ('DZ', '毛毛雨'), ('SN', '雪'), ('FG', '雾'), ('BR', '轻雾'),
          ('HZ', '霾'), ('GR', '冰雹'), ('FZRA', '冻雨'), ('VCSH', '附近阵雨'), ('TEMPO', '短时变化'), ('BECMG', '逐渐变化')]
    wrow = ''.join('<tr><td><span class="code">%s</span></td><td>%s</td></tr>' % (a, b) for a, b in wx)
    html = ('<h2 class="pagetitle">云型与天气现象速查</h2><p class="pagesub">云属缩写与 METAR 常见天气代码</p>'
            '<div class="card"><h3>云属</h3><table class="tbl"><thead><tr><th>缩写</th><th>云名</th><th>特征</th></tr></thead><tbody>' + crow + '</tbody></table></div>'
            '<div class="card"><h3>天气代码</h3><table class="tbl"><thead><tr><th>代码</th><th>含义</th></tr></thead><tbody>' + wrow + '</tbody></table></div>')
    return render(html, '云型天气')


# ---------------- 管理员导出 / 通知 / 添加成员 / 全站动态 ----------------

def _csvq(x):
    return '"' + str(x or '').replace('"', '""') + '"'


@app.route('/admin/export')
@admin_required
def admin_export_page():
    db = get_db()
    counts = {
        'members': db.execute('SELECT COUNT(*) c FROM users').fetchone()['c'],
        'flights': db.execute('SELECT COUNT(*) c FROM flights').fetchone()['c'],
        'points': db.execute('SELECT COUNT(*) c FROM points_log').fetchone()['c'],
        'events': db.execute('SELECT COUNT(*) c FROM events').fetchone()['c'],
    }
    html = ('<h2 class="pagetitle">导出中心</h2><p class="pagesub">管理员数据导出</p>'
            '<div class="card"><h3>CSV 导出</h3><div class="chips">'
            '<a class="chip" href="/admin/export/members">成员（%d）</a>'
            '<a class="chip" href="/admin/export/events">活动报名（%d 场）</a>'
            '<a class="chip" href="/admin/export/ranking">飞行排名</a>'
            '<a class="chip" href="/admin/export/points">积分流水（%d 条）</a>'
            '<a class="chip" href="/admin/export/flights">飞行记录（%d 条）</a></div></div>'
            '<div class="card"><h3>数据库</h3><p class="muted">完整 SQLite 数据库备份：</p>'
            '<a class="btn" href="/admin/backup">下载数据库备份</a></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/admin">← 管理后台</a></div>'
            % (counts['members'], counts['events'], counts['points'], counts['flights']))
    return render(html, '导出中心')


@app.route('/admin/export/ranking')
@admin_required
def admin_export_ranking():
    db = get_db()
    rows = db.execute('SELECT u.username, u.role, COUNT(f.id) c, COALESCE(SUM(f.duration_min),0) s FROM users u'
                      ' LEFT JOIN flights f ON f.user_id=u.id GROUP BY u.id ORDER BY s DESC, u.id').fetchall()
    out = ['成员,角色,飞行次数,飞行分钟']
    for r in rows:
        out.append(','.join([_csvq(r['username']), _csvq(r['role']), _csvq(r['c']), _csvq(r['s'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_ranking.csv'})


@app.route('/admin/export/points')
@admin_required
def admin_export_points():
    db = get_db()
    rows = db.execute('SELECT u.username, p.created_at, p.delta, p.reason FROM points_log p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC').fetchall()
    out = ['成员,时间,变动,原因']
    for r in rows:
        out.append(','.join([_csvq(r['username']), _csvq(r['created_at']), _csvq(r['delta']), _csvq(r['reason'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_points.csv'})


@app.route('/admin/export/flights')
@admin_required
def admin_export_flights():
    db = get_db()
    rows = db.execute('SELECT u.username, f.flight_date, f.route, f.aircraft, f.duration_min, f.remark FROM flights f'
                      ' JOIN users u ON u.id=f.user_id ORDER BY f.id DESC').fetchall()
    out = ['成员,日期,航线,机型,分钟,备注']
    for r in rows:
        out.append(','.join([_csvq(r['username']), _csvq(r['flight_date']), _csvq(r['route']), _csvq(r['aircraft']),
                             _csvq(r['duration_min']), _csvq(r['remark'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_flights.csv'})


@app.route('/admin/notify', methods=['POST'])
@admin_required
def admin_notify():
    scope = request.form.get('scope', 'all')
    content = request.form.get('content', '').strip()[:200]
    if not content:
        flash('请填写通知内容', 'warn')
        return redirect(url_for('admin_page'))
    db = get_db()
    if scope == 'all':
        rows = db.execute('SELECT id FROM users').fetchall()
    elif scope == 'admin':
        rows = db.execute("SELECT id FROM users WHERE is_admin=1 OR role IN ('董事长','副董事长')").fetchall()
    elif scope.startswith('role:'):
        rows = db.execute('SELECT id FROM users WHERE role=?', (scope[5:],)).fetchall()
    elif scope.startswith('pos:'):
        rows = db.execute('SELECT id FROM users WHERE position=?', (scope[4:],)).fetchall()
    else:
        rows = []
    for r in rows:
        db.execute('INSERT INTO notifications(user_id,text,link,is_read,created_at) VALUES(?,?,?,0,?)',
                   (r['id'], content, '', now_str()))
    db.commit()
    admin_log('定向通知（%s）' % scope, content[:60])
    flash('已发送给 %d 名成员' % len(rows), 'ok')
    return redirect(url_for('admin_page'))


@app.route('/admin/add_member', methods=['POST'])
@admin_required
def admin_add_member():
    db = get_db()
    username = request.form.get('username', '').strip()
    pw = request.form.get('password', '')
    pos = request.form.get('position', '成员').strip() or '成员'
    cid = _new_cid(db)
    if not _username_ok(username):
        flash('用户名需为 2–16 位，只能包含中英文、数字、下划线，且不能是纯 4 位数字', 'warn')
    elif not _password_ok(pw):
        flash('密码需为 8–64 位，且同时包含字母和数字', 'warn')
    elif db.execute('SELECT 1 FROM users WHERE username=? COLLATE NOCASE', (username,)).fetchone():
        flash('该用户名已存在', 'warn')
    elif not cid:
        flash('CID 已用完，无法添加', 'warn')
    else:
        email = 'u%s@chy.local' % cid
        cur = db.execute(
            'INSERT INTO users(username,email,password_hash,role,position,company_id,callsign,created_at,is_admin,cid)'
            ' VALUES(?,?,?,?,?,1,?,?,0,?)',
            (username, email, hash_password(pw), '成员', pos, username, now_str(), cid))
        db.execute('UPDATE users SET invite_code=? WHERE id=?', (new_invite_code(db), cur.lastrowid))
        db.commit()
        admin_log('添加成员', username)
        flash('已添加成员 %s（初始密码 %s）' % (username, pw), 'ok')
    return redirect(url_for('admin_page'))


@app.route('/admin/feed')
@admin_required
def admin_feed():
    db = get_db()
    items = []
    for r in db.execute('SELECT f.id, f.route, f.created_at, u.username, f.user_id FROM flights f JOIN users u ON u.id=f.user_id ORDER BY f.id DESC LIMIT 15').fetchall():
        items.append((r['created_at'] or '', '<a href="/member/%d"><b>%s</b></a> 提交了飞行 <span class="code">%s</span>'
                      % (r['user_id'], esc_html(r['username']), esc_html(r['route']))))
    for r in db.execute('SELECT p.id, p.title, p.created_at, u.username, p.author_id FROM posts p LEFT JOIN users u ON u.id=p.author_id ORDER BY p.id DESC LIMIT 10').fetchall():
        items.append((r['created_at'] or '', '<a href="/member/%s">%s</a> 发布了 <a href="/posts/%d">%s</a>'
                      % (r['author_id'] or 0, esc_html(r['username'] or '管理员'), r['id'], esc_html(r['title']))))
    for r in db.execute('SELECT t.id, t.title, t.created_at, u.username, t.user_id FROM forum_threads t LEFT JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 10').fetchall():
        items.append((r['created_at'] or '', '<a href="/member/%s">%s</a> 发起讨论 <a href="/forum/%d">%s</a>'
                      % (r['user_id'] or 0, esc_html(r['username'] or '—'), r['id'], esc_html(r['title']))))
    for r in db.execute('SELECT id, username, created_at FROM users ORDER BY id DESC LIMIT 10').fetchall():
        items.append((r['created_at'] or '', '👤 新成员 <a href="/member/%d">%s</a> 加入' % (r['id'], esc_html(r['username']))))
    items.sort(key=lambda x: x[0], reverse=True)
    rows = ''.join('<div class="task"><div class="muted" style="font-size:12px">%s</div><div>%s</div></div>' % (ts[:16], txt)
                   for ts, txt in items[:40])
    html = ('<h2 class="pagetitle">全站动态</h2><p class="pagesub">成员最近飞行、公告、讨论和注册</p>'
            + (rows or '<p class="empty">暂无动态</p>')
            + '<div style="margin:12px 0"><a class="btn small ghost" href="/admin">← 管理后台</a></div>')
    return render(html, '全站动态')


@app.route('/posts/<int:pid>/edit', methods=['GET', 'POST'])
@login_required
def post_edit(pid):
    db = get_db()
    u = current_user()
    if not is_manager(u):
        flash('无权编辑', 'warn')
        return redirect(url_for('post_detail', pid=pid))
    p = db.execute('SELECT * FROM posts WHERE id=?', (pid,)).fetchone()
    if not p:
        flash('内容不存在', 'warn')
        return redirect(url_for('home'))
    if request.method == 'POST':
        title = request.form.get('title', '').strip()[:120]
        body = request.form.get('body', '').strip()[:8000]
        kind = request.form.get('kind', 'announcement')
        if kind not in ('announcement', 'update'):
            kind = p['kind']
        if title and body:
            db.execute('UPDATE posts SET title=?, body=?, kind=? WHERE id=?', (title, body, kind, pid))
            db.commit()
            admin_log('编辑公告/更新', title)
            flash('已保存', 'ok')
            return redirect(url_for('post_detail', pid=pid))
        flash('标题和内容不能为空', 'warn')
    opts = ('<option value="announcement"%s>公告</option><option value="update"%s>游戏更新通知</option>'
            % (' selected' if p['kind'] == 'announcement' else '', ' selected' if p['kind'] == 'update' else ''))
    html = ('<h2 class="pagetitle">编辑内容</h2><form class="card form" method="post"><h3>编辑</h3>'
            '<label>标题<input name="title" required value="%s"></label>'
            '<label>类型<select name="kind">%s</select></label>'
            '<label>正文（支持 **加粗**、*斜体*、`代码`、[文字](链接) 和换行）<textarea name="body" rows="10" required>%s</textarea></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/posts/%d">← 返回</a></div>'
            % (esc_html(p['title']), opts, esc_html(p['body']), pid))
    return render(html, '编辑内容')


FEATURE_HELP = [
    ('一、账号与个人', [
        ('注册 / 登录', '在「注册」页设置 4 位 CID、2–16 位用户名（中英文/数字/下划线，不能是纯 4 位数字）、必填邮箱和 8–64 位含字母数字的密码，填写邮箱验证码；QQ 号选填，填写后自动绑定 QQ 头像。用户名、CID 和邮箱各只能使用一次；邮件服务未启用时暂用 4–20 位验证信息兜底。注册后默认「成员」。登录可用 CID、用户名或邮箱 + 密码。'),
        ('CID 与 QQ 头像', 'CID 为 4 位数字，注册后不可修改；支持随机生成（每会话限 15 次）。QQ 号选填，填写后头像自动使用 QQ 头像。'),
        ('忘记密码', '登录页点「忘记密码」，填写呼号 / 注册邮箱；邮件服务启用后用邮箱验证码 + 新密码重置，未启用时仍用验证信息。验证码错误/过期可重新发送。'),
        ('编辑资料', '「我的」→「编辑资料」：改昵称、城市、最爱机型、所属分公司、个人简介、个人签名、月度飞行目标。'),
        ('头像上传', '编辑资料页「头像」卡片上传 png/jpg/jpeg/webp 图片，会显示在个人中心、成员列表和成员主页。'),
        ('修改邮箱', '编辑资料页「修改邮箱」填新邮箱和当前密码，确认后保存。'),
        ('个人签名', '编辑资料页填写，最多 80 字，显示在个人中心和成员主页。'),
        ('登录记录', '个人中心「最近登录」显示最近 8 次登录时间。'),
        ('导出个人数据', '个人中心「导出个人数据」下载 JSON，包含资料、飞行记录、签到、任务、涂装和讨论。'),
        ('邀请好友', '个人中心或「邀请好友」页查看你的邀请码/链接；好友通过邀请链接注册，你 +20 分、好友 +10 分。'),
        ('积分转赠', '「积分明细」页「积分转赠」：填对方用户名和 1~100 分即可转赠，双方都会收到通知。'),
        ('个人名片', '「个人名片」生成可打印的飞行员名片（呼号、职位、等级、积分、飞行数据）。'),
        ('飞行证书', '「飞行证书」生成可打印的证书，含呼号、职位、等级、飞行次数和时长。'),
        ('月度飞行报告', '「月度飞行报告」查看本月飞行次数、时长、常飞航线、常用机型和近 6 个月统计。'),
        ('飞行日历', '「飞行日历」用月历显示本月哪些天飞了、飞了多少分钟。'),
        ('我的动态', '「我的动态」汇总你最近的飞行、任务、活动、讨论、涂装等记录。'),
        ('成就徽章', '「成就徽章」显示已获得/未获得的徽章和进度。'),
        ('我的收藏', '「我的收藏」汇总收藏的涂装和讨论帖，可取消收藏。'),
        ('我的关注', '「我的关注」列出你关注的成员，可取消关注；成员主页点「关注」即可关注。'),
        ('关注动态', '「关注动态」显示你关注的成员最近的飞行、发帖和讨论。'),
        ('通知中心', '菜单「通知」汇总点赞、评论、回复、申请结果、留言等提醒；未读有数字红点，打开后清空未读。'),
        ('私信', '菜单「私信」可给任意成员发消息；收件箱/已发送里可以删除消息。'),
        ('每日任务', '菜单「每日任务」：每天完成签到、提交飞行记录、发帖/回复三项后可领 10 积分。'),
        ('每日签到 / 补签', '「每日签到」每次 +9999999 分（每天一次）；漏签昨天可用 10 积分在签到页「补签昨天」。'),
        ('每日抽奖', '「每日抽奖」每天抽一次，随机获得 2~10 积分。'),
        ('每日一题', '「每日一题」每天一道飞行知识选择题，选完立刻显示答案和解析。'),
        ('积分明细与筛选', '「积分明细」查看每次积分变动，可按收入/支出和原因关键词筛选。'),
        ('积分商城', '「积分商城」用积分兑换头衔（飞行达人、夜航专家、连飞之星等），头衔会显示在成员列表、个人中心和成员主页。'),
        ('晋升申请', '「晋升申请」选择职位并填理由，管理员在后台审核；副驾驶及以上需要先通过晋升考试。'),
        ('晋升考试', '「晋升考试」共 11 题，答对 8 题即通过，通过后才能申请副驾驶、机长等职位。'),
        ('人气榜', '「排行榜 → 人气榜」按粉丝数和获赞数排名。'),
        ('等级与积分规则', '积分达到门槛自动升级；具体积分获取方式见「积分明细」页的积分规则。'),
    ]),
    ('二、飞行与记录', [
        ('飞行记录', '「飞行记录」提交航线、机型、分钟、日期和备注，获得 5 分 + 每满 30 分钟再 +2 分。'),
        ('编辑飞行记录', '飞行记录每行「编辑」，可修改航线、机型、分钟、日期和备注（不重复加减积分）。'),
        ('筛选飞行记录', '飞行记录页顶部搜索框可按航线、机型、备注或日期筛选。'),
        ('删除飞行记录', '每行「删除」，会扣回提交时获得的积分。'),
        ('打印飞行记录', '飞行记录页「打印」按钮打印历史记录（只打印内容，不打印菜单）。'),
        ('导出飞行日志 CSV', '个人中心「导出飞行日志 CSV」下载自己的飞行记录。'),
        ('月度飞行目标', '编辑资料设置每月目标分钟数，个人中心显示完成进度。'),
        ('飞行足迹', '个人中心「飞行足迹」统计你飞过的机场代码和次数。'),
        ('排行榜', '「排行榜」可从飞行时间、积分、飞行次数、签到天数、任务确认、涂装热榜、人气榜等维度查看排名。'),
    ]),
    ('三、合作与集团', [
        ('分公司', '「分公司」页查看各分公司/基地和成员名单；管理员可添加、删除分公司，成员在编辑资料选择所属分公司。'),
        ('合作伙伴', '「合作伙伴」页展示合作伙伴及官网链接、QQ 群号和加群链接；点「复制群号」复制 QQ 群号。'),
        ('合作咨询', '「合作咨询」提交称呼、联系方式和合作内容；管理员在页面下方处理咨询记录。'),
        ('合作伙伴/分公司管理', '管理员在「合作伙伴」「分公司」页顶部可添加；每个卡片有「编辑」「删除」按钮。'),
        ('组织结构', '「组织结构」按董事长、副董事长、管理员、机长、副驾驶、管制、导航员、学员分组展示成员。'),
        ('航司大事记', '「航司大事记」查看 CHYFLY 的发展时间线。'),
        ('关于', '「关于」查看航司简介、基地、机队和免责声明。'),
        ('新手指南', '「新手指南」给出 7 步上手指引和常用功能快捷入口。'),
    ]),
    ('四、社区互动', [
        ('公告 / 游戏更新通知', '菜单「公告」「游戏更新通知」查看内容；管理员可在后台发布。点标题进入详情页，可看评论、点赞、阅读数；管理员可置顶、举报、编辑。'),
        ('公告/更新编辑', '管理员在详情页点「编辑」，可修改标题、类型和正文（支持简单 Markdown）。'),
        ('评论与点赞', '详情页底部可以评论、点👍；评论也可以点赞，评论作者或管理员可以删除。'),
        ('举报内容', '公告详情、涂装卡片、讨论帖底部有「举报」链接，填写原因提交；管理员后台「举报处理」可标记已处理。'),
        ('讨论区', '菜单「讨论区」发起讨论（标题、标签、正文）；顶部可搜索、按最新/最热/最多回复排序、按标签筛选；草稿自动保存在本机浏览器。'),
        ('讨论帖收藏 / 置顶', '帖子详情「收藏」可收藏（在「我的收藏」查看）；管理员可点「置顶」。'),
        ('涂装展览', '「涂装展览」上传涂装（照片、标题、机型、说明）。每件涂装有作者链接、机型和标题标签、点赞/收藏/评论，作者或管理员可编辑/删除；顶部可搜索、按机型筛选、按最新/最热排序。'),
        ('成员留言板', '成员主页「留言板」可以留言；留言作者、被留言成员或管理员可删除留言。'),
        ('成员点赞', '成员主页点「👍 赞」给成员点赞；人气榜按粉丝/获赞排名。'),
        ('成员按分公司筛选', '「成员」页支持按呼号/职位/等级搜索，以及按角色、分公司筛选。'),
        ('站内投票', '菜单「投票」查看投票并投票（每人一次）；管理员可在同一页发起投票（问题 + 每行一个选项）。'),
        ('连飞活动', '「连飞活动」查看/报名活动；管理员可发布活动；活动卡片可进入「详情 / 照片墙」上传活动照片；活动日历标出活动日期；管理员可导出报名名单 CSV。'),
        ('站内搜索', '菜单「站内搜索」搜索公告、更新、讨论、涂装、成员等内容。'),
        ('荣誉与排行', '排行榜、徽章、积分商城、头衔、证书等展示成员活跃度。'),
    ]),
    ('五、飞行工具', [
        ('飞行计划', '「飞行计划」选择起降机场和机型、巡航高度，自动计算航路距离、燃油和时间；可保存到本机、复制分享链接，也可打印。'),
        ('燃油计算', '「燃油计算」按机型、航程和备油计算所需燃油。'),
        ('风分量计算', '「风分量计算」输入跑道方向和风速，算出顶风/顺风/侧风分量。'),
        ('单位换算', '「单位换算」进行海里/公里、英尺/米、磅/公斤、节/公里每小时等换算。'),
        ('世界时钟', '「世界时钟」显示多个机场所在城市的当地时间和日期。'),
        ('电子登机牌', '「电子登机牌」生成模拟登机牌并可打印。'),
        ('基地天气', '「基地天气」显示四个基地的 METAR/TAF/ATIS，可刷新。'),
        ('自选机场天气', '基地天气页底部输入任意 4 位 ICAO 代码查询；可收藏机场，收藏列表保存在本机。'),
        ('随机航线', '「随机航线」随机推荐一条航线，显示起降机场、距离和航路。'),
        ('下降顶点 / 密度高度', '「下降顶点」计算下降开始距离；「密度高度」根据温度、气压和标高计算密度高度。'),
        ('机型对比', '「机型对比」并排比较两款机型的载客、航程等参数。'),
        ('METAR 解码 / 批量解码', '「METAR 解码」输入一条报文解码；「批量 METAR 解码」每行一条批量解码。'),
        ('TAF 解码', '「TAF 解码器」拆解常见 TAF 报文（风、能见度、云、天气、时段等）。'),
        ('预达时间 / 时区换算', '「预达时间」按起飞时间（UTC）和飞行时长算出到达 UTC 与当地时间，也可换算城市时区。'),
        ('爬升顶点', '「爬升顶点」根据速度、爬升率和目标高度计算爬升距离和时间。'),
        ('陆空通话短语', '菜单「陆空通话短语」包含标准陆空对话教学（9 章中英对照、字母读音）和常用短语速查。'),
        ('知识问答', '「知识问答」11 道飞行知识选择题，自动判分并给出解释，可上榜。'),
        ('机型座位图', '「座位图」查看 7 种机型的客舱座位布局。'),
        ('数字读法转换', '「数字读法」把数字转成陆空通话读法（幺、两、拐、洞、九），附高度读法示例。'),
        ('航空术语词典', '「航空词典」用关键词搜索 V1、ILS、QNH、CAVOK 等术语解释。'),
        ('时间-速度-距离计算器', '「时间-速度-距离计算器」已知两项求第三项。'),
        ('转弯半径计算器', '「转弯半径」根据真空速和坡度计算转弯率和转弯半径。'),
        ('下滑道下降率计算器', '「下滑道下降率」根据地速和下滑角计算所需下降率。'),
        ('风三角形计算器', '「风三角」根据航线、TAS 和高空风计算修正角、应飞航向和地速。'),
        ('航班号生成器', '「航班号生成」随机生成 CHY 航班号，可复制。'),
        ('机场距离计算器', '「机场距离」选择任意两个机场，计算大圆距离和预计时间。'),
        ('日出日落 / 月相', '「日出日落」按经纬度日期计算日出日落 UTC；「月相」显示当前月相和照亮比例。'),
        ('跑道号 / 航向换算', '「跑道号与航向」在跑道编号、磁航向和反向跑道之间换算。'),
        ('磁差换算', '「磁差换算」在真航向和磁航向之间换算（东减西加）。'),
        ('马赫数换算', '「马赫数换算」按马赫数和温度计算真空速。'),
        ('随机飞行挑战', '「随机挑战」随机给出航线、机型、高度和天气条件。'),
        ('飞行知识合集', '「飞行知识」查看全部飞行小知识。'),
        ('机场快速查询', '「机场快速查询」按中文名/ICAO/IATA/区域筛选机场，查看标高、坐标等；详情里可收藏机场、写机场笔记（保存在本机）。'),
        ('航图查看', '「航图查看」按 ICAO 搜索航图，图片可新窗口打开；航图可收藏，页面记录最近查看的航图。'),
        ('收藏航图 / 收藏机场 / 机场笔记', '在航图或机场详情里点收藏；收藏和笔记保存在本机浏览器，换设备不同步。'),
        ('终端服务', '「终端服务」输入 ICAO 查询 ATIS、METAR、TAF 等气象信息。'),
        ('ATIS & PDC 清单', '「ATIS & PDC 清单」查看各机场 ATIS/PDC 说明。'),
        ('资料库', '「资料库」查看集团发布的规则和资料。'),
        ('机型大全', '「机型大全」按名称、制造商或典型航线搜索机型参数。'),
        ('标准检查单', '「标准检查单」查看起飞前、滑行、起飞、巡航、进近、着陆、复飞和应急检查单。'),
        ('应急程序速查', '「应急程序」速查 7500/7600/7700 和常见紧急情况处置。'),
        ('云型与天气现象速查', '「云型与天气现象」速查云属缩写与 METAR 常见天气代码。'),
        ('运行手册', '「运行手册」查看航司运行手册要点。'),
        ('航空安全案例', '「航空安全案例」模拟飞行安全案例与经验。'),
        ('航空史上的今天', '「航空史上的今天」按当天日期显示航空历史事件。'),
        ('资源导航', '「资源导航」常用模拟飞行、航图、天气、社区网站链接。'),
        ('站点地图', '「站点地图」按分类列出网站全部页面链接。'),
    ]),
    ('六、管理后台', [
        ('数据概览', '管理后台顶部显示成员、飞行、涂装、签到、讨论、活动、反馈等统计。'),
        ('发布公告 / 游戏更新通知', '管理后台或对应页面发布；公告和更新可置顶、评论、点赞、举报、编辑。'),
        ('公告/更新编辑', '公告详情页「编辑」可修改标题、类型、正文。'),
        ('发布飞行任务', '「执飞航线任务」页发布任务，成员确认呼号接任务。'),
        ('发布连飞活动', '「连飞活动」页发布活动时间、航线、说明。'),
        ('成员管理', '成员页/成员主页可修改角色、职位、权限，查看成员主页；成员主页管理员操作可调整积分、重置密码、封禁/解封、查看最近登录。'),
        ('管理员调整积分', '成员主页管理操作填正负积分和原因，积分变动进流水并通知成员。'),
        ('重置成员密码', '成员主页管理操作点「重置密码」，系统生成新密码并通知成员。'),
        ('成员封禁 / 解封', '成员主页管理操作可封禁/解封账号；封禁后无法登录。'),
        ('添加成员', '管理后台「添加成员」填呼号、初始密码、职位即可直接创建成员（无需邮箱）。'),
        ('晋升申请处理', '管理后台「职位晋升申请」通过或拒绝，结果会通知成员。'),
        ('问题反馈处理', '管理后台「问题反馈处理」查看、回复、标记处理状态。'),
        ('举报处理', '管理后台「举报处理」查看待处理举报并标记已处理。'),
        ('首页通知横幅', '管理后台「首页通知横幅」设置内容（留空关闭），全站顶部显示。'),
        ('全站通知群发', '管理后台「全站通知群发」给所有成员发站内通知。'),
        ('定向通知', '管理后台「定向通知」按全部/管理员/董事长/副董事长/机长/副驾驶/学员发送通知。'),
        ('资料文件上传/删除', '「资料文件」页管理员上传文件、删除上传的文件；静态规则文件也在该页。'),
        ('合作伙伴 / 分公司 / 合作咨询管理', '见「三、合作与集团」说明。'),
        ('管理员操作日志', '管理后台「管理员操作日志」显示最近 30 条管理员操作。'),
        ('导出中心', '管理后台「导出中心」导出成员 CSV、活动报名 CSV、飞行排名 CSV、积分流水 CSV、飞行记录 CSV 和数据库备份。'),
        ('数据库备份', '管理后台「数据库备份」下载 SQLite 数据库完整备份。'),
        ('全站动态', '管理后台「全站动态」查看成员最近的飞行、公告、讨论、注册动态。'),
        ('发起投票', '「投票」页管理员表单发布投票。'),
    ]),
    ('七、其它', [
        ('深色模式', '菜单「切换深色模式」切换浅色/深色主题，选择保存在本机。'),
        ('手机底部导航', '手机端页面底部有 首页/成员/公告/航图/我的 快捷导航。'),
        ('返回顶部', '滚动超过 400px 后右下角出现 ↑ 按钮。'),
        ('顶栏 UTC 时钟', '顶栏显示当前 UTC 时间。'),
        ('站内搜索', '菜单「站内搜索」搜索公告、更新、讨论、涂装、成员。'),
        ('常见问题', '「常见问题」查看常见使用问题。'),
        ('更新日志', '「更新日志」查看网站功能和版本更新记录。'),
        ('免责声明与隐私说明', '页脚「隐私说明」说明网站定位、数据存储和第三方接口。'),
        ('公告 RSS', '访问 /feed 订阅公告与更新的 RSS。'),
        ('功能帮助', '本页：功能使用说明；首页也有「功能帮助与使用说明」入口。'),
    ]),
]


FEATURE_HELP.append(('八、新增工具与知识库（300 项）', [
    ('飞行计算器（20 个）', '在「更多功能 → 飞行员工具」或直接访问：起降跑道推荐、起飞/着陆性能估算、爬升梯度、载荷因子/失速速度、等待航线、应答机编码、用户名/呼号验证、RVR 换算、字母读音练习、数字读法练习、陆空通话情景练习、气压高度、燃油续航、大圆中点与方位、侧风极限、滑行时间、云底高度、QNH/QFE 换算、飞行高度层换算。每个工具输入参数后点按钮就能得到结果。'),
    ('航空知识库（20 篇）', '在「更多功能 → 知识库与指南」或访问 /kb：仪表速查、灯光速查、滑行道标志、尾流分类、VFR/IFR 标准、NOTAM 入门、METAR/TAF 示例、航空英语、注册号前缀、ICAO 前缀、航空名言、航空先驱、经典机型、航图教程、RFS 新手指南、连飞指南、安全文化、应急通话、气象基础。'),
    ('社区互动增强', '公告/更新可搜索、按阅读数排序、收藏和查看点赞名单；讨论区按最新/最热/最多回复/最新回复排序、按标签筛选（显示每个标签的帖子数）、回复有楼层号和点赞、可引用和删除自己的回复；发帖或回复里用 @呼号 可以提醒对方；涂装新增详情页、浏览数、1~5 星评分、按作者/机型/收藏排序；活动可留言、照片可删除、新增「我的活动」；成员列表可按等级筛选；通知可单条删除。'),
    ('个人中心增强', '个人主页可记录访客（/visitors）、显示加入天数、获赞与评论数、梦想机型/愿望单、个人主题色，并可复制飞行数据；年度报告 /yearly；我的评论 /my-comments；我的讨论 /my-forum；我的任务 /my-tasks；等级权益 /levels；徽章和名片可复制分享文本；收藏可导出 JSON；编辑资料可设置隐藏飞行记录。'),
    ('管理后台增强', '管理后台新增：成员搜索、编辑成员资料与头衔、删除公告/更新、批量加积分、批量导入成员、全站数据 ZIP 打包、操作日志页（可搜索）、全部举报记录页、活动编辑/删除、任务编辑/删除、投票结束/删除；导出中心新增涂装、论坛、签到 CSV。以上入口只有管理员能看见。'),
    ('界面增强', '主题色切换（页脚「切换主题色」）、键盘快捷键（? 查看；g+h/m/f/c/p/a 跳转）、页脚复制本页链接、PWA 添加到主屏幕、全站访问计数、页面滚动进度条、图片懒加载、深色模式跟随系统；新增自定义 404/500 页面。'),
]))


FEATURE_HELP.append(('九、官方平台连接', [
    ('官方平台页', '访问 /official 或页脚「官方平台（CAAC / eAIP）」，可一键打开 CAAC 中国民用航空局、eAIP China 中国电子航行资料汇编、AIS China 航行情报服务中心和 CAAC 办事大厅。'),
    ('机场详情入口', '在「机场快速查询」中打开任一机场详情，可直接点击 CAAC 或 eAIP 按钮跳转官方平台。'),
    ('说明', 'eAIP 与 CAAC 内容由官方平台实时发布，本站仅提供官方入口链接，不转载或缓存其受版权保护的航行资料。'),
]))
FEATURE_HELP.append(('十、安全加固（脚本登录拦截 / DDoS 防护）', [
    ('禁止脚本登录', '登录需要完成算术人机验证；注册使用 6 位邮箱验证码。登录与注册都会校验同站来源，并拒绝非浏览器 User-Agent；注册与登录接口均有频率限制。同一 IP 10 分钟内失败 5 次将锁定登录 10 分钟。'),
    ('邮箱验证码（过渡期间保留验证信息）', '邮件服务未启用时，注册 / 忘记密码 / 改邮箱仍使用 4–20 位验证信息（注册必填）；启用 Brevo 后自动切换为邮箱验证码，验证信息不再使用。登录始终不需要验证码。'),
    ('请求限流', '全站每分钟请求上限、每 IP 每分钟 180 次上限；登录、注册、上传、发帖、评论等敏感接口单独限流，超限返回 429 并提示稍后再试。'),
    ('基础防护', '限制请求体最大 8MB、URL 最大 2000 字符，响应带 X-Content-Type-Options、X-Frame-Options、Referrer-Policy 等安全头。'),
    ('说明', '应用层防护可拦住绝大多数脚本与高频请求；遭遇大流量 DDoS 时仍建议在域名前加 Cloudflare 等 CDN/WAF 清洗。'),
]))


FEATURE_HELP.append(('十一、管制考试（100 题 · 90 分及格）', [
    ('管制考试', '「更多功能 → 个人与积分 → 管制考试」或访问 /atc-exam。共 100 题：90 道单选 + 10 道航图释义简答；满分 100 分，90 分及以上及格。'),
    ('航图释义题', '第 91–100 题为看图简答，图中包含 VOR/DME、FL/QNH、MDA、IAF/FAF/MAPt、等待航线、TORA/TODA、PAPI、风羽、RVR、MHA/MSA 等标注，需要写出它们的含义；按关键词自动评分，全部关键点答到才得分。'),
    ('成绩与重考', '每次成绩都会记录；页面显示最近成绩和最好成绩。可以重复考试，未作答按错误计。'),
    ('语音面试与晋升', '通过（90 分及以上）后不会直接晋升；页面和站内通知会提示联系 3107655912 进行语音通话面试。面试通过后，由管理员将职位调整为「管制」。普通晋升申请中已不再提供「管制」选项，成为管制请先参加本考试。'),
]))


FEATURE_HELP.append(('十二、管制席位权限', [
    ('管制席位页', '访问 /atc：展示所有职位为「管制」的成员；顶部显示当前管制席位、管制成员数、在线管制数和管制考试入口。'),
    ('席位权限', '每名管制成员可配置 DEL 放行 / GND 地面 / TWR 塔台 / PTWR / APP 进近 / CTR 区调 / FSS 七类席位权限，状态为「可用 / 见习 / 无」；并显示活动、在线状态。'),
    ('成员资料', '显示 CID、姓名、职级、平台、Rating、管制时长、教员、FSD 最后登录、最后访问；可按 CID / 姓名 / 职级 / 平台 / Rating 搜索。'),
    ('编辑权限', '董事长、副董事长、管理员以及「管制教员」打开 /atc 后可点「编辑」进入编辑页，设置席位权限、当前席位、职级、Rating、管制时长、教员、活动/在线状态；当前席位必须是可用或见习席位。普通成员只读。'),
    ('成为管制', '先通过管制考试（100 题，90 分及格），联系 3107655912 进行语音通话面试；面试通过后由管理员在成员管理里设为「管制」，再在 /atc 分配席位权限。'),
]))


FEATURE_HELP.append(('十三、考核中心（C 级 / B 级）', [
    ('考核中心', '访问 /exams：两项在线考核入口与个人进度。C 级基础理论考核对应副驾驶；B 级应急程序考核对应机长。每级 20 题、每题 5 分、满分 100、80 分及格。'),
    ('C 级基础理论', '题目覆盖航路与签派放行流程、平台运行规则、陆空通话与航空气象基础；累计联飞 25 小时且考核达标，成员/学员自动晋升副驾驶。'),
    ('B 级应急程序', '先通过 C 级才会解锁；题目覆盖发动机失效、失压、火警、风切变、复飞、非正常检查单与应急通话。累计联飞 80 小时且通过 B 级，副驾驶自动晋升机长。'),
    ('规则与成绩', '考核不限次数，成绩取最高分；联飞小时按飞行记录的分钟累计折算。未达到联飞小时时，通过也只记录成绩，不自动晋升；管制、导航员、机长等职位不会被自动改职。'),
    ('原晋升申请', '副驾驶 / 机长的晋升申请现在要求先通过对应 C / B 级考核并满足联飞小时；其他职位仍需先通过旧版晋升考试。'),
]))


FEATURE_HELP.append(('十四、机身档案（注册号查询）', [
    ('机身档案', '访问 /aircraft-reg 或「更多功能 → 运行与航空摄影」。输入飞机注册号（如 B-919A / B-20C6 / B-6306）查询航司、机型、制造商、Mode-S、所有人/国家与同机实拍；数据来自 ADS-B DB 与 Planespotters，缓存 24 小时。'),
    ('与机型大全的区别', '/aircraft 是机型参数大全；/aircraft-reg 是按具体注册号查某一架飞机。'),
]))

FEATURE_HELP.append(('十五、拍机墙（航空摄影）', [
    ('拍机墙', '访问 /spotter。上传 JPG / PNG / WebP 照片（单张 ≤ 6MB），填写航空公司、机型、注册号、涂装、拍摄日期、拍摄地点与拍摄者；提交后进入待审核。'),
    ('审核与积分', '管理员在 /spotter/review 逐张审核；通过后公开展示、给上传者 +10 积分并发送通知，不通过会记录原因。'),
    ('我的上传', '登录后「我的上传」显示所有状态；本人或管理员可删除。待审核/未通过的照片只有本人和管理员可看。'),
]))

FEATURE_HELP.append(('十六、签派系统（DISPATCH SYSTEM）', [
    ('签派放行单', '访问 /dispatch（需登录）。填写航班号、执行日期、STD/STA、起降机场、机型、注册号、巡航高度、备降场、航路与 SID/STAR/APCH，生成带唯一编号的签派放行单；包含航距、航时、燃油、重量与起飞重量估算。'),
    ('SimBrief 同步', '在表单填入 SimBrief 用户名或数字 ID，点「从 SimBrief 获取」，从 /dispatch/simbrief 拉取最新 OFP，自动填入起降机场、机型、注册号、高度、航路与备降场；未收录的机场会自动补录。'),
    ('自定义航司抬头', '中文/英文名称、IATA 二字码、ICAO 三字码、无线电呼号、航班号前缀、签派员署名都可修改；保存在本机浏览器，只影响放行单，不改变站点品牌。'),
    ('签名、核验与归档', '机长可在画布上手写签名；每份放行单带二维码和公开核验链接 /dispatch/share/<token>；保存到「我的放行单」，可打印/存为 PDF、下载 TXT、删除。'),
    ('机场补录与说明', 'SimBrief 未收录机场会自动补录；也可在签派页「机场未收录？补录坐标」手动保存 ICAO/经纬度/跑道。航距、航时、燃油、重量与 TOW 使用简化模型估算，仅用于模拟飞行与运行演练，不可用于真实飞行。'),
]))

FEATURE_HELP.append(('十七、运行动态展示', [
    ('CAAC 安全飞行天数', '首页显示中国民航运输航空自 2022-03-22 起持续安全飞行天数（按本机日期动态计算）与北京时间，用于运行文化展示。'),
]))


FEATURE_HELP.append(('十八、邮箱验证码（Brevo / EmailJS）', [
    ('用途', '注册、忘记密码、修改邮箱使用 6 位邮箱验证码；验证码 10 分钟有效，同一邮箱 60 秒内不可重复发送；登录仍不需要验证码。'),
    ('Brevo 配置', '管理员进入「管理后台 → 邮件设置」/admin/mail，选择 Brevo，填写 API Key、在 Brevo Senders 验证过的发件邮箱和发件人名称；Brevo 注册需要手机验证。'),
    ('EmailJS 配置（无手机号可用）', '选择 EmailJS：注册只需邮箱；Email Services 添加 Gmail 服务并授权；Email Templates 新建模板，To Email 填 &#123;&#123;to_email&#125;&#125;、Subject 填 &#123;&#123;subject&#125;&#125;、Content 填 &#123;&#123;message&#125;&#125;；Account → General 取 Public/Private Key；Account → Security 勾选允许非浏览器 API 访问。'),
    ('为什么不走 SMTP', 'PythonAnywhere 免费账户禁止 SMTP 出站，Gmail 也没有单独的 SMTP 开关；所以使用 Brevo 或 EmailJS 的 HTTPS API，避开 SMTP 限制。'),
    ('过渡与兜底', '邮件服务未配置完整时，注册 / 忘记密码 / 改邮箱仍使用原有验证信息；配置并启用后自动切换到邮箱验证码。注册时邮箱必填。'),
    ('管理员操作', '两种服务的关键密钥都只保存在后台，页面不回显明文；修改邮箱需要当前密码 + 新邮箱验证码；发送失败先看测试发信返回的具体错误。'),
]))


FEATURE_HELP.append(('十九、CHYFLY 邮件通知与职员申请', [
    ('邮件版式', '验证码、申请结果、成就、面试等系统邮件统一使用 CHYFLY 卡片式版式；页脚链接回到 CHYFLY 官网（chygroup.pythonanywhere.com），发件人显示 CHYFLY。'),
    ('初次放行', '签发第一份签派单解锁「初次放行」成就，奖励 1000 积分；解锁后管理员首页的成就徽章会显示，并发送成就邮件。'),
    ('晋升申请结果', '管理员通过或拒绝晋升申请后，系统会给申请人发送结果邮件；站内通知仍保留。'),
    ('职员申请', '成员访问 /staff-apply 提交职员岗位和理由；管理员在 /admin/staff 查看。'),
    ('面试邀请与选择', '管理员为申请填写两个面试时间并发送邀请邮件；成员点击邮件中的链接选择时间。管理员面试后可标记通过/未通过，系统发送结果邮件。'),
    ('说明', '邮件服务未配置或成员邮箱未绑定时，站内流程仍可用，但邮件不会发出；请先在「邮件设置」配置并通过测试发信。'),
]))


@app.route('/features')
def features_page():
    u = current_user()
    mgr = bool(u and is_manager(u))
    admin_titles = {'公告/更新编辑', '合作伙伴/分公司管理', '管理后台增强'}
    cards = []
    for cat, items in FEATURE_HELP:
        if not mgr and cat == '六、管理后台':
            continue
        if not mgr:
            items = [(n, how) for n, how in items if n not in admin_titles]
        rows = ''.join('<details class="faq"><summary><b>%s</b></summary><p>%s</p></details>'
                       % (esc_html(n), how) for n, how in items)
        cards.append('<div class="card"><h3>%s</h3>%s</div>' % (esc_html(cat), rows))
    html = ('<h2 class="pagetitle">功能帮助</h2>'
            '<p class="pagesub">本站目前共有 <b>312</b> 项功能 · 下面是各项功能的使用方法</p>'
            '<div class="card"><p class="muted">用页面右上角的「三条扛」菜单或手机底部导航进入各功能。'
            '遇到问题可在「帮助中心」反馈。</p></div>'
            + ''.join(cards))
    return render(html, '功能帮助')



# ---------------- 内容与学习 ----------------

@app.route('/checklists')
def checklists_page():
    sections = [
        ('起飞前检查（模拟简化）', ['驾驶舱准备：电瓶、APU、液压增压', 'FMS：航线、离场、巡航高度、备降场', '气象：METAR/TAF、起飞着陆风、备降天气', '燃油：计划油量 + 备油 + 滑行油', '配载：重量、重心、舱单', '应急：应答机 7000、紧急设备检查']),
        ('滑行检查', ['滑行灯开、防冰按需', '刹车和转向测试', '确认滑行路线和跑道', '监听地面/塔台频率', '进入跑道前完成起飞前检查单']),
        ('起飞检查', ['着陆灯/频闪灯/起飞灯', '应答机 7000/自动', '起飞许可与跑道核实', '起飞推力稳定后开始滑跑', '达到 V1 后继续起飞，抬轮至 V2']),
        ('爬升 / 巡航', ['收起落架、检查增压', '起飞后离场程序、联系进近', '爬升到巡航高度，调定气压基准', '燃油平衡与巡航检查', '与管制保持守听']),
        ('下降 / 进近', ['进近简令：跑道、复飞、备降、天气', '设置气压基准、高度和速度限制', '进入 STAR 或接受引导', '稳定进近条件：进近构型、速度、下滑道、推力稳定', '不稳定时立即复飞']),
        ('着陆', ['建立盲降或目视进近', '跑道目视、风速、复飞计划', '接地后减速、扰流板、反推按需', '脱离跑道并报告', '联系地面滑行至停机位']),
        ('复飞', ['立即加推力、建立正爬升率', '按复飞程序或管制指令飞行', '联系管制、说明复飞原因和意图', '重新进近或备降']),
        ('应急检查单速查', ['发动机失效：保持控制、识别、执行检查单', '失压：戴氧气面罩、下降、备降', '风切变：加满推力、按 Windshear Escape 引导', '应答机 7700 紧急、7600 通信失效、7500 非法干扰']),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><ul class="steps">%s</ul></div>'
                    % (esc_html(t), ''.join('<li>%s</li>' % esc_html(x) for x in items)) for t, items in sections)
    html = ('<h2 class="pagetitle">标准检查单</h2><p class="pagesub">模拟飞行用的简化检查单，可按需打印</p>'
            '<div class="no-print" style="text-align:center;margin:0 0 14px"><button class="btn" type="button" onclick="window.print()">打印检查单</button></div>'
            + cards + '<div class="card"><p class="muted" style="font-size:12px">本检查单仅用于模拟飞行交流，不构成真实飞行操作依据。</p></div>')
    return render(html, '标准检查单')


@app.route('/links')
def links_page():
    groups = [
        ('本站相关', [('垂天云集团总部官网', 'https://www.ccflysim.cn', 'CTY 垂天云集团官网，母公司'),
                    ('航图资源', 'https://sim.voidfly.cn', '中国主要机场航图来源'), ('站内功能帮助', '/features', '本站全部功能使用说明')]),
        ('航图与气象', [('Windy', 'https://www.windy.com', '全球风场、天气和云图'),
                    ('SkyVector', 'https://skyvector.com', '航图、航路和飞行计划'), ('Aviation Weather', 'https://aviationweather.gov', 'METAR/TAF/PIREP 等航空气象'),
                    ('中国天气网', 'https://www.weather.com.cn', '国内天气查询')]),
        ('民航与社区', [('中国民用航空局', 'https://www.caac.gov.cn', '民航局官网'),
                    ('FlightAware', 'https://www.flightaware.com', '航班追踪与运行信息'),
                    ('本站讨论区', '/forum', '成员交流'), ('本站资料库', '/library', '规则和资料')]),
    ]
    cards = ''
    for name, items in groups:
        rows = ''.join('<div class="task"><h3><a href="%s" target="_blank" rel="noopener">%s ↗</a></h3><p class="muted">%s</p></div>'
                       % (esc_html(u), esc_html(t), esc_html(d)) for t, u, d in items)
        cards += '<div class="card"><h3>%s</h3>%s</div>' % (esc_html(name), rows)
    html = ('<h2 class="pagetitle">资源导航</h2><p class="pagesub">模拟飞行常用的外部资源（第三方链接）</p>'
            + cards + '<div class="card"><p class="muted" style="font-size:12px">外部链接指向第三方网站，内容与本站无关；请自行判断并遵守各网站规则。</p></div>')
    return render(html, '资源导航')


@app.route('/cases')
def cases_page():
    cases = [
        ('1977 年 特内里费空难', '两架 747 在跑道相撞，造成惨重伤亡。调查显示无线电用语、复诵和跑道占用沟通出现混淆。教训：清晰用语、完整复诵、不要假设对方理解了你的意图。'),
        ('2009 年 全美航空 1549 号', '起飞后双发失效，机组在哈德逊河成功迫降，155 人全部生还。教训：保持飞机控制、快速决策、机组资源管理和乘客撤离组织。'),
        ('1989 年 联合航空 232 号', 'DC-10 尾部液压失效，机组利用差动推力控制飞机并在苏城迫降。教训：系统知识、机组协作、操纵和检查单并行处理。'),
        ('导航/航路偏差（模拟案例）', '机组在进近时偏航并忽略了高度提示。教训：持续交叉检查航向、高度和航路，及时复飞。'),
        ('不稳定进近（模拟案例）', '距离过近、速度过大、下滑道过高时仍继续进近，导致重着陆。教训：不稳定就复飞，不要勉强落地。'),
        ('燃油管理不足（模拟案例）', '绕飞和等待导致燃油不足，最后宣布燃油紧急。教训：起飞前计算燃油、空中持续监控、尽早决定备降。'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p>%s</p></div>' % (esc_html(t), esc_html(b)) for t, b in cases)
    html = ('<h2 class="pagetitle">航空安全案例</h2><p class="pagesub">真实事故简析与模拟飞行安全经验</p>'
            + '<div class="grid2">' + cards + '</div>'
            '<div class="card"><p class="muted" style="font-size:12px">案例仅作模拟飞行安全教育参考，细节经过简化，不代替正式调查报告。</p></div>')
    return render(html, '安全案例')


@app.route('/today')
def today_page():
    events = [
        ('01-01', 1914, '世界第一条定期客运航线（圣彼得堡—坦帕）开航。'),
        ('01-15', 2009, '全美航空 1549 号班机在哈德逊河成功迫降，155 人全部生还。'),
        ('03-27', 1977, '特内里费空难发生，两架 747 在跑道相撞。'),
        ('05-20', 1927, '林白驾驶「圣路易斯精神号」开始单人跨大西洋飞行。'),
        ('05-21', 1927, '林白抵达巴黎，完成首次单人不着陆跨大西洋飞行。'),
        ('07-20', 1969, '阿波罗 11 号登月。'),
        ('07-25', 1909, '布莱里奥驾驶飞机首次飞越英吉利海峡。'),
        ('08-27', 1939, '世界上第一架喷气式飞机 Heinkel He 178 首飞。'),
        ('10-14', 1947, '查克·耶格尔驾驶 Bell X-1 首次突破音障。'),
        ('12-17', 1903, '莱特兄弟完成人类首次有动力、可控的持续飞行。'),
        ('12-17', 1935, '道格拉斯 DC-3 首飞。'),
    ]
    today = datetime.now().strftime('%m-%d')
    todays = [x for x in events if x[0] == today]
    if todays:
        body = ''.join('<div class="card"><h3>%d 年</h3><p>%s</p></div>' % (y, esc_html(t)) for _, y, t in todays)
    else:
        body = '<div class="card"><p class="muted">今天没有收录的航空史事件，来看看全部事件吧。</p></div>'
    allrows = ''.join('<tr><td>%s</td><td>%d</td><td>%s</td></tr>' % (md, y, esc_html(t)) for md, y, t in events)
    html = ('<h2 class="pagetitle">航空史上的今天</h2><p class="pagesub">%s</p>' % today
            + body + '<div class="card"><h3>全部收录事件</h3><table class="tbl"><thead><tr><th>日期</th><th>年份</th><th>事件</th></tr></thead><tbody>'
            + allrows + '</tbody></table></div>')
    return render(html, '航空史上的今天')


@app.route('/manual')
def manual_page():
    chapters = [
        ('第一章 总则', 'CHYFLY 是一个虚拟航司，所有成员在 RFS 等模拟飞行环境中活动。本手册是模拟飞行参考，不构成真实运行依据。'),
        ('第二章 成员与职位', '成员注册后为「成员」，可在「编辑资料」完善资料并选择分公司；通过积累积分、参加晋升考试和向管理员申请，可获得副驾驶、机长、管制、导航员、学员等职位。'),
        ('第三章 飞行记录与积分', '每次模拟飞行后在「飞行记录」提交航线、机型、分钟和日期，系统按规则加分；积分用于排行榜、晋升门槛、积分商城和证书等。'),
        ('第四章 晋升与考核', '申请副驾驶及以上职位前需通过「晋升考试」（至少答对 8/11 题），并满足对应积分门槛；管理员在后台审核。'),
        ('第五章 连飞活动', '管理员或负责人发布「连飞活动」，成员可报名；活动页提供日历、报名名单和照片墙。参加活动请遵守活动说明和管制指令。'),
        ('第六章 通信与安全', '请使用规范的陆空通话用语（可参考「陆空通话短语」），保持稳定进近；不稳定时复飞，不强行落地。'),
        ('第七章 社区规范', '文明交流，不发布违规内容；公告、讨论和涂装可被举报，管理员会处理。禁止冒充现实航司或他人。'),
        ('第八章 免责声明', '本航司与现实真实航司无关，不收费、不售票、不卖任何东西，不侵犯企业权益，仅用于模拟飞行交流。'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p>%s</p></div>' % (esc_html(t), esc_html(b)) for t, b in chapters)
    html = '<h2 class="pagetitle">运行手册</h2><p class="pagesub">CHYFLY 模拟运行手册（精简版）</p>' + cards
    return render(html, '运行手册')


# ==========================================================================
# 第十二批工具与知识库（300 项功能）
# ==========================================================================

@app.route('/runwaywind')
def runwaywind_page():
    html = r"""<h2 class="pagetitle">起降跑道推荐</h2>
<p class="pagesub">根据风向风速计算各跑道风分量并推荐最合适的跑道</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>风向（度，来向）<input id="rwWdir" type="number" value="320"></label>
<label>风速（节）<input id="rwWspd" type="number" value="15"></label></div>
<label>跑道磁航向（逗号分隔，如 05,23 或 90,270）<input id="rwHdgs" value="05,23"></label>
<div class="actions"><button class="btn" id="rwGo2" type="button">计算</button></div>
<div id="rwOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('rwGo2').onclick=function(){
    var wd=parseFloat(el('rwWdir').value), ws=parseFloat(el('rwWspd').value), box=el('rwOut');
    var hs=(el('rwHdgs').value||'').split(',').map(function(x){return parseFloat(x);}).filter(function(x){return !isNaN(x);});
    if(isNaN(wd)||isNaN(ws)||!hs.length){box.textContent='请输入正确的风向风速和跑道航向'; return;}
    var rows=hs.map(function(h){ var d=(wd-h)*Math.PI/180; var hw=ws*Math.cos(d), cw=ws*Math.sin(d);
      return {h:h, hw:hw, cw:cw}; });
    rows.sort(function(a,b){return b.hw-a.hw;});
    box.innerHTML='<table class="tbl"><thead><tr><th>跑道航向</th><th>顶风（节）</th><th>侧风（节）</th><th>建议</th></tr></thead><tbody>'+
      rows.map(function(r,i){return '<tr><td>'+String(Math.round(r.h)).padStart(3,'0')+'°</td><td>'+r.hw.toFixed(1)+'</td><td>'+Math.abs(r.cw).toFixed(1)+'</td><td>'+(i===0?'<b class="tag me">推荐</b>':'')+'</td></tr>';}).join('')+'</tbody></table>'+
      '<p class="muted" style="font-size:12px;margin-top:8px">顶风为正、顺风为负；仅模拟参考，实际请以管制和机场规定为准。</p>';
  };
})();
</script>"""
    return render(html, '起降跑道推荐')


@app.route('/takeoffperf')
def takeoffperf_page():
    html = r"""<h2 class="pagetitle">起飞性能估算</h2>
<p class="pagesub">按 A320 级别给出粗略所需跑道长度</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>气温（°C）<input id="tpTemp" type="number" value="15"></label>
<label>顶风（节，顺风填负数）<input id="tpWind" type="number" value="0"></label></div>
<div class="row2"><label>机场标高（英尺）<input id="tpElev" type="number" value="0"></label>
<label>可用跑道长度（米，可选）<input id="tpRwy" type="number" value=""></label></div>
<div class="actions"><button class="btn" id="tpGo" type="button">估算</button></div>
<div class="rawbox" id="tpOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">粗估：基础 1400 m，温度每高于 15°C 加 12 m，顶风每节减 18 m，顺风每节加 45 m，标高每 1000 ft 加 100 m。仅作模拟参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('tpGo').onclick=function(){
    var t=parseFloat(el('tpTemp').value), w=parseFloat(el('tpWind').value), e=parseFloat(el('tpElev').value), r=parseFloat(el('tpRwy').value);
    if(isNaN(t)||isNaN(w)||isNaN(e)){el('tpOut').textContent='请输入正确的数值'; return;}
    var need=1400 + Math.max(0,t-15)*12 - w*18 + e/1000*100;
    if(w<0) need += (-w)*27;
    need=Math.round(need);
    var s='所需起飞跑道约 '+need+' 米（约 '+Math.round(need*3.2808)+' 英尺）';
    if(!isNaN(r)&&r>0) s+=' ｜ 可用 '+r+' 米，'+(r>=need?'余量 '+(r-need)+' 米（足够）':'不足 '+Math.ceil(need-r)+' 米（需减载/换跑道）');
    el('tpOut').textContent=s;
  };
})();
</script>"""
    return render(html, '起飞性能估算')


@app.route('/landingperf')
def landingperf_page():
    html = r"""<h2 class="pagetitle">着陆距离估算</h2>
<p class="pagesub">粗略估算所需着陆跑道长度</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>气温（°C）<input id="lpTemp" type="number" value="15"></label>
<label>顶风（节，顺风填负数）<input id="lpWind" type="number" value="0"></label></div>
<div class="row2"><label>跑道状况<select id="lpCond"><option value="1">干跑道</option><option value="1.15">湿跑道</option><option value="1.4">污染/积水</option></select></label>
<label>可用跑道长度（米，可选）<input id="lpRwy" type="number" value=""></label></div>
<div class="actions"><button class="btn" id="lpGo" type="button">估算</button></div>
<div class="rawbox" id="lpOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">粗估：基础 1100 m，温度每高于 15°C 加 10 m，顶风每节减 15 m，顺风每节加 40 m，再乘跑道状况系数。仅作模拟参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('lpGo').onclick=function(){
    var t=parseFloat(el('lpTemp').value), w=parseFloat(el('lpWind').value), c=parseFloat(el('lpCond').value), r=parseFloat(el('lpRwy').value);
    if(isNaN(t)||isNaN(w)){el('lpOut').textContent='请输入正确的数值'; return;}
    var need=(1100 + Math.max(0,t-15)*10 - w*15 + (w<0?(-w)*25:0))*c;
    need=Math.round(need);
    var s='所需着陆跑道约 '+need+' 米（'+Math.round(need*3.2808)+' 英尺）';
    if(!isNaN(r)&&r>0) s+=' ｜ 可用 '+r+' 米，'+(r>=need?'足够（余量 '+(r-need)+' 米）':'不足 '+Math.ceil(need-r)+' 米');
    el('lpOut').textContent=s;
  };
})();
</script>"""
    return render(html, '着陆距离估算')


@app.route('/climbgrad')
def climbgrad_page():
    html = r"""<h2 class="pagetitle">爬升梯度计算</h2>
<p class="pagesub">根据地速和爬升率计算爬升梯度</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>地速（节）<input id="cgGs" type="number" value="160"></label>
<label>爬升率（英尺/分钟）<input id="cgVs" type="number" value="1500"></label></div>
<div class="actions"><button class="btn" id="cgGo" type="button">计算</button></div>
<div class="rawbox" id="cgOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('cgGo').onclick=function(){
    var gs=parseFloat(el('cgGs').value), vs=parseFloat(el('cgVs').value);
    if(!(gs>0)||isNaN(vs)){el('cgOut').textContent='请输入正确的数值'; return;}
    var gr=vs/(gs*6076/60)*100, ftnm=vs/(gs/60);
    el('cgOut').textContent='爬升梯度约 '+gr.toFixed(1)+'%（'+ftnm.toFixed(0)+' ft/NM）；起飞复飞常见最低要求为 2.4%，仅模拟参考。';
  };
})();
</script>"""
    return render(html, '爬升梯度')


@app.route('/loadfactor')
def loadfactor_page():
    html = r"""<h2 class="pagetitle">载荷因子与失速速度</h2>
<p class="pagesub">坡度转弯时的载荷因子和失速速度变化</p>
<div class="card form"><h3>输入</h3>
<label>坡度（度）<input id="lfBank" type="number" value="30"></label>
<div class="actions"><button class="btn" id="lfGo" type="button">计算</button></div>
<div class="rawbox" id="lfOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('lfGo').onclick=function(){
    var b=parseFloat(el('lfBank').value);
    if(isNaN(b)||b<0||b>=90){el('lfOut').textContent='请输入 0~89 之间的坡度'; return;}
    var n=1/Math.cos(b*Math.PI/180), v=Math.sqrt(n);
    el('lfOut').textContent='载荷因子约 '+n.toFixed(2)+' G ｜ 失速速度约增加 '+((v-1)*100).toFixed(0)+'%（失速速度 × '+v.toFixed(2)+'）';
  };
})();
</script>"""
    return render(html, '载荷因子')


@app.route('/holding')
def holding_page():
    html = r"""<h2 class="pagetitle">等待航线计算</h2>
<p class="pagesub">按入航航向和风计算修正角与出航航向（标准 1 分钟出航）</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>入航航向（度）<input id="hdCrs" type="number" value="360"></label>
<label>真空速 TAS（节）<input id="hdTas" type="number" value="140"></label></div>
<div class="row2"><label>风向（度，来向）<input id="hdWdir" type="number" value="270"></label>
<label>风速（节）<input id="hdWspd" type="number" value="20"></label></div>
<div class="actions"><button class="btn" id="hdGo" type="button">计算</button></div>
<div class="rawbox" id="hdOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  function norm(x){return ((x%360)+360)%360;}
  el('hdGo').onclick=function(){
    var c=parseFloat(el('hdCrs').value), t=parseFloat(el('hdTas').value), wd=parseFloat(el('hdWdir').value), ws=parseFloat(el('hdWspd').value);
    if(!(t>0)||isNaN(c)||isNaN(wd)||isNaN(ws)){el('hdOut').textContent='请输入正确的数值'; return;}
    var d=(wd-c)*Math.PI/180, x=ws*Math.sin(d)/t;
    if(Math.abs(x)>=1){el('hdOut').textContent='风速相对 TAS 过大，无法计算'; return;}
    var wca=Math.asin(x)*180/Math.PI;
    var inh=norm(c+wca), outh=norm(c+180+wca);
    el('hdOut').textContent='入航航向 '+Math.round(inh)+'° ｜ 出航航向 '+Math.round(outh)+'° ｜ 入航修正角 '+wca.toFixed(1)+'°（右转等待，出航 1 分钟，仅模拟参考）';
  };
})();
</script>"""
    return render(html, '等待航线计算')


@app.route('/squawk')
def squawk_page():
    html = r"""<h2 class="pagetitle">应答机编码生成</h2>
<p class="pagesub">随机生成 4 位八进制应答机编码</p>
<div class="card form" style="text-align:center"><div id="sqOut" class="rawbox" style="font-size:32px;font-weight:800;letter-spacing:8px">----</div>
<div class="actions" style="justify-content:center"><button class="btn" id="sqGo" type="button">换一个</button>
<button class="btn ghost" id="sqCopy" type="button">复制</button></div>
<p class="muted" style="font-size:12px">注意：7500 / 7600 / 7700 为紧急代码，本站随机结果可能包含这些编码，模拟时请按需避开。</p></div>
<script>
(function(){
  var el=document.getElementById('sqOut');
  function gen(){var s=''; for(var i=0;i<4;i++) s+=Math.floor(Math.random()*8); el.textContent=s;}
  document.getElementById('sqGo').onclick=gen;
  document.getElementById('sqCopy').onclick=function(){var v=el.textContent; if(navigator.clipboard) navigator.clipboard.writeText(v).then(function(){alert('已复制：'+v);},function(){prompt('复制',v);}); else prompt('复制',v);};
  gen();
})();
</script>"""
    return render(html, '应答机编码')


@app.route('/callsigncheck')
def callsigncheck_page():
    html = r"""<h2 class="pagetitle">用户名 / 呼号 / 航班号验证</h2>
<p class="pagesub">检查用户名、CHY 呼号和航班号格式</p>
<div class="card form"><h3>输入</h3>
<label>用户名 / 呼号或航班号<input id="csIn" placeholder="如 alice / CHY9921 / CHY123"></label>
<div class="actions"><button class="btn" id="csGo" type="button">验证</button></div>
<div class="rawbox" id="csOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">用户名规则：2–16 位，中英文/数字/下划线，不能是纯 4 位数字；CHY 呼号规则：以 CHY 开头 + 至少 2 位字母数字（总长 5~10）。模拟航班号常见格式：CHY + 3~4 位数字。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('csGo').onclick=function(){
    var v=(el('csIn').value||'').trim().toUpperCase(), out=el('csOut');
    if(!v){out.textContent='请输入内容'; return;}
    var uok=/^[A-Za-z0-9_\u4e00-\u9fff]{2,16}$/.test(v) && !/^\d{4}$/.test(v), ok=/^CHY[A-Z0-9]{2,7}$/.test(v), fn=/^CHY\d{3,4}$/.test(v);
    out.textContent=v+'：'+((uok||ok)?'✅ 符合本站用户名/呼号格式':'❌ 不符合用户名/呼号格式')+' ｜ 模拟航班号格式：'+(fn?'✅':'❌ 非 CHY+3~4 位数字');
  };
})();
</script>"""
    return render(html, '用户名/呼号验证')


@app.route('/rvr')
def rvr_page():
    html = r"""<h2 class="pagetitle">RVR / 能见度换算</h2>
<p class="pagesub">米、英尺、英里、公里互转</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>数值<input id="rvVal" type="number" value="1000"></label>
<label>单位<select id="rvUnit"><option value="m">米 m</option><option value="ft">英尺 ft</option><option value="sm">英里 SM</option><option value="km">公里 km</option></select></label></div>
<div class="actions"><button class="btn" id="rvGo" type="button">换算</button></div>
<div class="rawbox" id="rvOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('rvGo').onclick=function(){
    var v=parseFloat(el('rvVal').value), u=el('rvUnit').value;
    if(isNaN(v)){el('rvOut').textContent='请输入数值'; return;}
    var m = u==='m'?v: u==='ft'?v*0.3048: u==='sm'?v*1609.34: v*1000;
    el('rvOut').textContent='约 '+Math.round(m)+' 米 ｜ '+Math.round(m*3.2808)+' 英尺 ｜ '+(m/1609.34).toFixed(2)+' 英里 ｜ '+(m/1000).toFixed(2)+' 公里';
  };
})();
</script>"""
    return render(html, 'RVR 换算')


@app.route('/natoquiz')
def natoquiz_page():
    html = r"""<h2 class="pagetitle">航空字母读音练习</h2>
<p class="pagesub">看到字母，选出正确的 NATO 读法</p>
<div class="card" id="nqBox"><p class="muted">点击开始</p></div>
<div class="actions" style="justify-content:center"><button class="btn" id="nqNext" type="button">开始 / 下一题</button></div>
<div class="card"><p class="muted" id="nqScore">得分：0 / 0</p></div>
<script>
(function(){
  var W=['ALPHA','BRAVO','CHARLIE','DELTA','ECHO','FOXTROT','GOLF','HOTEL','INDIA','JULIET','KILO','LIMA','MIKE','NOVEMBER','OSCAR','PAPA','QUEBEC','ROMEO','SIERRA','TANGO','UNIFORM','VICTOR','WHISKEY','XRAY','YANKEE','ZULU'];
  var L='ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
  var score=0,total=0,cur=0;
  function el(id){return document.getElementById(id);}
  function draw(){
    var i=Math.floor(Math.random()*26); cur=i;
    var opts=[i]; while(opts.length<4){var x=Math.floor(Math.random()*26); if(opts.indexOf(x)<0) opts.push(x);}
    opts.sort(function(){return Math.random()-0.5;});
    var box=el('nqBox');
    box.innerHTML='<h3 style="font-size:42px;text-align:center">'+L[i]+'</h3><div class="chips" style="justify-content:center">'+
      opts.map(function(j){return '<button class="chip" type="button" data-i="'+j+'">'+W[j]+'</button>';}).join('')+'</div>';
    box.querySelectorAll('[data-i]').forEach(function(b){ b.onclick=function(){
      total++; if(Number(b.getAttribute('data-i'))===cur){score++; b.style.background='var(--green)';} else {b.style.background='var(--red)';}
      el('nqScore').textContent='得分：'+score+' / '+total; setTimeout(draw,500);
    }; });
  }
  el('nqNext').onclick=draw;
})();
</script>"""
    return render(html, '字母读音练习')


@app.route('/numquiz')
def numquiz_page():
    html = r"""<h2 class="pagetitle">数字读法练习</h2>
<p class="pagesub">选出正确的陆空通话数字读法</p>
<div class="card" id="nq2Box"><p class="muted">点击开始</p></div>
<div class="actions" style="justify-content:center"><button class="btn" id="nq2Next" type="button">开始 / 下一题</button></div>
<div class="card"><p class="muted" id="nq2Score">得分：0 / 0</p></div>
<script>
(function(){
  var M={'0':'洞','1':'幺','2':'两','3':'三','4':'四','5':'五','6':'六','7':'拐','8':'八','9':'九'};
  var score=0,total=0,cur='';
  function el(id){return document.getElementById(id);}
  function read(s){return s.split('').map(function(c){return M[c];}).join('');}
  function draw(){
    var n=String(Math.floor(100+Math.random()*9000)); cur=read(n);
    var wrong=[]; while(wrong.length<3){ var w=read(String(Math.floor(100+Math.random()*9000))); if(w!==cur && wrong.indexOf(w)<0) wrong.push(w); }
    var opts=[cur].concat(wrong).sort(function(){return Math.random()-0.5;});
    var box=el('nq2Box');
    box.innerHTML='<h3 style="font-size:34px;text-align:center">'+n+'</h3><div class="chips" style="justify-content:center">'+
      opts.map(function(o){return '<button class="chip" type="button" data-o="'+o+'">'+o+'</button>';}).join('')+'</div>';
    box.querySelectorAll('[data-o]').forEach(function(b){ b.onclick=function(){
      total++; if(b.getAttribute('data-o')===cur){score++; b.style.background='var(--green)';} else {b.style.background='var(--red)';}
      el('nq2Score').textContent='得分：'+score+' / '+total; setTimeout(draw,500);
    }; });
  }
  el('nq2Next').onclick=draw;
})();
</script>"""
    return render(html, '数字读法练习')


@app.route('/radioscenario')
def radioscenario_page():
    html = r"""<h2 class="pagetitle">陆空通话情景练习</h2>
<p class="pagesub">随机情景，先自己想再用参考答案对照</p>
<div class="card" id="rsBox"><p class="muted">点击开始</p></div>
<div class="actions" style="justify-content:center"><button class="btn" id="rsNext" type="button">下一题</button>
<button class="btn ghost" id="rsShow" type="button">显示参考答案</button></div>
<script>
(function(){
  var S=[
    ['申请放行','浦东放行，晚上好，东方 123，停机位廊桥 205 号，机型波音 767，通波 ALFA 已抄收，申请放行至北京。','Pudong DEL, good evening, CES123, stand 205, Boeing 767, I have information A, request IFR clearance to Beijing.'],
    ['请求推出开车','浦东地面，晚上好，东方 123，停机位廊桥 205，地面已准备好，请求推出开车。','Pudong GND, good evening, CES123, parking bay 205, ready for GND, request pushback and startup.'],
    ['跑道外等待','浦东塔台，晚上好，东方 123，17 左外等待。','Pudong TWR, good evening, CES123, holding short of runway 17L.'],
    ['报告离地','东方 123，离地了。','CES123, airborne now.'],
    ['联系进近','联系上海进近 125.4，再见，东方 123。','Contact Shanghai approach 125.4, good day, CES123.'],
    ['雷达识别','上海进近，晚上好，东方 123，跑道 17L 起飞了，正在上升至 600 米。','Shanghai approach, good evening, CES123, runway 17L airborne, climbing to 600 m.'],
    ['报告位置','过 P43，10 海里，东方 123。','10 nm over P43, CES123.'],
    ['复飞','东方 123，复飞。','CES123, going around.'],
    ['可以落地复诵','跑道 36R，可以落地，东方 123。','Runway 36R, cleared to land, CES123.'],
    ['脱离跑道','北京地面，东方 123，BRAVO 道口脱离了。','Beijing GND, CES123, vacated runway 36R by B.'],
  ];
  var cur=0;
  function el(id){return document.getElementById(id);}
  function draw(){
    cur=Math.floor(Math.random()*S.length);
    el('rsBox').innerHTML='<h3>'+S[cur][0]+'</h3><p class="muted">'+S[cur][1]+'</p><div id="rsAns" style="display:none"><div class="rawbox">'+S[cur][2]+'</div></div>';
  }
  el('rsNext').onclick=draw;
  el('rsShow').onclick=function(){var a=el('rsAns'); if(a) a.style.display='block';};
  draw();
})();
</script>"""
    return render(html, '情景练习')


@app.route('/pressurealt')
def pressurealt_page():
    html = r"""<h2 class="pagetitle">气压高度换算</h2>
<p class="pagesub">根据场高和气压拨正计算气压高度</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>机场标高（英尺）<input id="paElev" type="number" value="0"></label>
<label>高度表拨正 QNH（hPa）<input id="paQnh" type="number" step="any" value="1013"></label></div>
<div class="actions"><button class="btn" id="paGo" type="button">计算</button></div>
<div class="rawbox" id="paOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">气压高度 ≈ 标高 + (1013.25 − QNH) × 30 英尺。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('paGo').onclick=function(){
    var e=parseFloat(el('paElev').value), q=parseFloat(el('paQnh').value);
    if(isNaN(e)||isNaN(q)){el('paOut').textContent='请输入正确的数值'; return;}
    var pa=e+(1013.25-q)*30;
    el('paOut').textContent='气压高度约 '+Math.round(pa)+' 英尺（'+Math.round(pa*0.3048)+' 米）';
  };
})();
</script>"""
    return render(html, '气压高度')


@app.route('/endurance')
def endurance_page():
    html = r"""<h2 class="pagetitle">燃油续航时间</h2>
<p class="pagesub">根据可用燃油、耗率和地速估算续航时间与航程</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>可用燃油（kg）<input id="enFuel" type="number" value="8000"></label>
<label>耗率（kg/小时）<input id="enBurn" type="number" value="1800"></label></div>
<label>地速（节）<input id="enGs" type="number" value="430"></label>
<div class="actions"><button class="btn" id="enGo" type="button">计算</button></div>
<div class="rawbox" id="enOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('enGo').onclick=function(){
    var f=parseFloat(el('enFuel').value), b=parseFloat(el('enBurn').value), g=parseFloat(el('enGs').value);
    if(!(f>0)||!(b>0)||!(g>0)){el('enOut').textContent='请输入大于 0 的数值'; return;}
    var h=f/b; el('enOut').textContent='续航时间约 '+h.toFixed(1)+' 小时（'+Math.floor(h)+' 小时 '+Math.round((h%1)*60)+' 分）｜ 航程约 '+Math.round(h*g)+' 海里';
  };
})();
</script>"""
    return render(html, '燃油续航')


@app.route('/greatcircle')
def greatcircle_page():
    import json as _json
    aps = [{'icao': a['icao'], 'name': a['name'], 'lat': a['lat'], 'lon': a['lon']}
           for a in CHY_AIRPORTS if a['lat'] is not None and a['lon'] is not None]
    opts = ''.join('<option value="%s">%s · %s</option>' % (esc_html(a['icao']), esc_html(a['icao']), esc_html(a['name'])) for a in aps)
    html = ('<h2 class="pagetitle">大圆中点与初始方位</h2><p class="pagesub">两机场之间的初始方位、中点和距离</p>'
            '<div class="card form"><h3>选择机场</h3>'
            '<div class="row2"><label>起点<select id="gcDep">%s</select></label>'
            '<label>终点<select id="gcArr">%s</select></label></div>'
            '<div class="actions"><button class="btn" id="gcGo" type="button">计算</button></div>'
            '<div class="rawbox" id="gcOut" style="margin-top:12px">—</div></div>'
            '<script>var GCAPS=' + _json.dumps(aps, ensure_ascii=False) + r''';
function gcEl(id){return document.getElementById(id);}
function gcFind(c){for(var i=0;i<GCAPS.length;i++){if(GCAPS[i].icao===c) return GCAPS[i];} return null;}
gcEl('gcGo').onclick=function(){
  var a=gcFind(gcEl('gcDep').value), b=gcFind(gcEl('gcArr').value), out=gcEl('gcOut');
  if(!a||!b||a.icao===b.icao){out.textContent='请选择两个不同的机场'; return;}
  var R=Math.PI/180, la1=a.lat*R, lo1=a.lon*R, la2=b.lat*R, lo2=b.lon*R;
  var y=Math.sin(lo2-lo1)*Math.cos(la2), x=Math.cos(la1)*Math.sin(la2)-Math.sin(la1)*Math.cos(la2)*Math.cos(lo2-lo1);
  var brg=(Math.atan2(y,x)/R+360)%360;
  var d=2*Math.asin(Math.sqrt(Math.pow(Math.sin((la2-la1)/2),2)+Math.cos(la1)*Math.cos(la2)*Math.pow(Math.sin((lo2-lo1)/2),2)))*3437.75;
  var Bx=Math.cos(la2)*Math.cos(lo2-lo1), By=Math.cos(la2)*Math.sin(lo2-lo1);
  var la3=Math.atan2(Math.sin(la1)+Math.sin(la2), Math.sqrt((Math.cos(la1)+Bx)*(Math.cos(la1)+Bx)+By*By));
  var lo3=lo1+Math.atan2(By, Math.cos(la1)+Bx);
  out.textContent='距离约 '+Math.round(d)+' NM（'+Math.round(d*1.852)+' km）｜ 初始方位 '+Math.round(brg)+'° ｜ 大圆中点约 '+(la3/R).toFixed(1)+'° '+(la3>0?'N':'S')+', '+((lo3/R+540)%360-180).toFixed(1)+'° '+(lo3>0?'E':'W');
};
gcEl('gcDep').value='ZHHH'; gcEl('gcArr').value='ZBAA';
</script>''')
    return render(html, '大圆方位')


@app.route('/crosslimit')
def crosslimit_page():
    html = r"""<h2 class="pagetitle">侧风极限判断</h2>
<p class="pagesub">判断当前侧风是否超过机型/跑道限制</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>风向（度）<input id="clDir" type="number" value="320"></label>
<label>风速（节）<input id="clSpd" type="number" value="20"></label></div>
<div class="row2"><label>跑道磁航向（度）<input id="clRwy" type="number" value="360"></label>
<label>侧风限制（节）<input id="clLim" type="number" value="20"></label></div>
<div class="actions"><button class="btn" id="clGo" type="button">判断</button></div>
<div class="rawbox" id="clOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('clGo').onclick=function(){
    var d=parseFloat(el('clDir').value), s=parseFloat(el('clSpd').value), r=parseFloat(el('clRwy').value), l=parseFloat(el('clLim').value);
    if(isNaN(d)||isNaN(s)||isNaN(r)||isNaN(l)){el('clOut').textContent='请输入正确的数值'; return;}
    var diff=(d-r)*Math.PI/180, cw=Math.abs(s*Math.sin(diff)), hw=s*Math.cos(diff);
    el('clOut').textContent='侧风分量约 '+cw.toFixed(1)+' 节，顶风分量约 '+hw.toFixed(1)+' 节 ｜ '+(cw<=l?'✅ 在限制内（限制 '+l+' 节）':'❌ 超过限制 '+l+' 节，需换跑道或复飞');
  };
})();
</script>"""
    return render(html, '侧风极限')


@app.route('/taxitime')
def taxitime_page():
    html = r"""<h2 class="pagetitle">滑行时间计算</h2>
<p class="pagesub">根据滑行距离和速度估算滑行时间</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>滑行距离（米）<input id="txDist" type="number" value="2000"></label>
<label>平均速度（节）<input id="txSpd" type="number" value="15"></label></div>
<div class="actions"><button class="btn" id="txGo" type="button">计算</button></div>
<div class="rawbox" id="txOut" style="margin-top:12px">—</div></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('txGo').onclick=function(){
    var d=parseFloat(el('txDist').value), s=parseFloat(el('txSpd').value);
    if(!(d>0)||!(s>0)){el('txOut').textContent='请输入大于 0 的数值'; return;}
    var m=s*1852/3600, t=d/m/60;
    el('txOut').textContent='滑行时间约 '+t.toFixed(1)+' 分钟（'+Math.round(t*60)+' 秒），平均 '+m.toFixed(1)+' m/s';
  };
})();
</script>"""
    return render(html, '滑行时间')


@app.route('/cloudbase')
def cloudbase_page():
    html = r"""<h2 class="pagetitle">云底高度计算</h2>
<p class="pagesub">用温度露点差估算对流云/积云云底高度</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>温度（°C）<input id="cbT" type="number" value="20"></label>
<label>露点（°C）<input id="cbD" type="number" value="10"></label></div>
<div class="actions"><button class="btn" id="cbGo" type="button">计算</button></div>
<div class="rawbox" id="cbOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">常用估算：云底高度 ≈ (温度 − 露点) × 125 米（约 400 英尺/°C），仅作参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('cbGo').onclick=function(){
    var t=parseFloat(el('cbT').value), d=parseFloat(el('cbD').value);
    if(isNaN(t)||isNaN(d)){el('cbOut').textContent='请输入数值'; return;}
    var diff=t-d, m=diff*125;
    el('cbOut').textContent='温度露点差 '+diff.toFixed(1)+'°C ｜ 估算云底高度约 '+Math.round(m)+' 米（'+Math.round(m*3.2808)+' 英尺）';
  };
})();
</script>"""
    return render(html, '云底高度')


@app.route('/qnhqfe')
def qnhqfe_page():
    html = r"""<h2 class="pagetitle">QNH / QFE 换算</h2>
<p class="pagesub">用场高在 QNH 与 QFE 之间换算（近似）</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>场高（英尺）<input id="qqElev" type="number" value="1000"></label>
<label>气压值（hPa）<input id="qqVal" type="number" step="any" value="1013"></label></div>
<label>输入气压是<select id="qqKind"><option value="qnh">QNH（修正海压）</option><option value="qfe">QFE（场压）</option></select></label>
<div class="actions"><button class="btn" id="qqGo" type="button">换算</button></div>
<div class="rawbox" id="qqOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">近似：QFE ≈ QNH − 场高/30（hPa），QNH ≈ QFE + 场高/30，仅作模拟参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('qqGo').onclick=function(){
    var e=parseFloat(el('qqElev').value), v=parseFloat(el('qqVal').value);
    if(isNaN(e)||isNaN(v)){el('qqOut').textContent='请输入数值'; return;}
    if(el('qqKind').value==='qnh'){el('qqOut').textContent='QFE ≈ '+(v-e/30).toFixed(1)+' hPa（QNH = '+v+' hPa）';}
    else {el('qqOut').textContent='QNH ≈ '+(v+e/30).toFixed(1)+' hPa（QFE = '+v+' hPa）';}
  };
})();
</script>"""
    return render(html, 'QNH/QFE 换算')


@app.route('/flightlevel')
def flightlevel_page():
    html = r"""<h2 class="pagetitle">飞行高度层换算</h2>
<p class="pagesub">米 / 英尺 / 飞行高度层（FL）互转</p>
<div class="card form"><h3>输入</h3>
<div class="row2"><label>数值<input id="flVal" type="number" value="10400"></label>
<label>单位<select id="flUnit"><option value="m">米</option><option value="ft">英尺</option><option value="fl">飞行高度层 FL</option></select></label></div>
<div class="actions"><button class="btn" id="flGo" type="button">换算</button></div>
<div class="rawbox" id="flOut" style="margin-top:12px">—</div>
<p class="muted" style="font-size:12px">FL = 英尺 / 100。米制高度层与英尺/FL 的对应请以所在空域规定为准；仅模拟参考。</p></div>
<script>
(function(){
  function el(id){return document.getElementById(id);}
  el('flGo').onclick=function(){
    var v=parseFloat(el('flVal').value), u=el('flUnit').value;
    if(isNaN(v)){el('flOut').textContent='请输入数值'; return;}
    var ft = u==='ft'?v : u==='m'?v*3.2808 : v*100;
    el('flOut').textContent='约 '+Math.round(ft)+' 英尺 ｜ FL'+Math.round(ft/100)+' ｜ 约 '+Math.round(ft*0.3048)+' 米';
  };
})();
</script>"""
    return render(html, '高度层换算')


# ==========================================================================
# 知识库（20 篇）
# ==========================================================================
KB = {
    'instruments': {'title': '驾驶舱仪表速查', 'desc': '空速、高度、姿态、航向等仪表说明', 'sections': [
        ('空速表', ['指示空速 IAS：仪表直接读数', '真空速 TAS：修正高度和温度后的实际空速', '地速 GS：相对地面的速度', '失速速度随载荷因子和重量变化']),
        ('高度表', ['QNH：机场标高基准，用于起飞和进近', 'QNE/STD：标准气压 1013.25 hPa，用于巡航', 'QFE：场面气压，落地读数为零', '过渡高度/过渡高度层时注意拨正时机']),
        ('姿态与航向', ['姿态仪（人工地平仪）：俯仰和坡度', '航向仪：磁航向（受磁差影响）', '转弯协调仪：转弯方向与侧滑', '升降速度表：爬升/下降率（fpm）'])]},
    'lights': {'title': '航空器灯光速查', 'desc': '航行灯、防撞灯、着陆灯等用途', 'sections': [
        ('外部灯光', ['航行灯：左红右绿尾白，用于判断相对位置', '防撞灯/频闪灯：红/白闪烁，表明发动机或防撞警示', '着陆灯：起降或能见度差时使用', '滑行灯和跑道脱离灯：地面滑行时使用']),
        ('使用原则', ['地面滑行按机场要求开启滑行灯和航行灯', '起飞/落地开启着陆灯和频闪灯', '能见度差或夜间要特别注意灯光', '灯光语言以所在机场和机型手册为准'])]},
    'taxiwaysigns': {'title': '滑行道标志速查', 'desc': '跑道等待位置、滑行道标识等', 'sections': [
        ('地面标志', ['黄色实线：滑行道中线', '黄色虚线：滑行道等待/跑道外等待位置（双虚线/单虚线视规则）', '白色实线：跑道边线', '白色斑马线：跑道入口标志']),
        ('标志牌', ['红底白字：跑道等待位置（必须停止）', '黄底黑字：滑行道位置/方向', '黑底黄字：位置标识（如 A12）', '绿底白字：跑道出口方向'])]},
    'wake': {'title': '尾流分类与间隔', 'desc': '航空器尾流等级与常见间隔概念', 'sections': [
        ('等级', ['J/Super：A380 等超重型', 'H/Heavy：最大起飞重量 136 吨以上', 'M/Medium：7~136 吨', 'L/Light：7 吨以下']),
        ('间隔', ['后机跟随前机起飞/进近需要尾流间隔', '重型/超重型前机的间隔更大', '塔台可能指示“尾流间隔，起飞稍等”', '具体数值以管制指令和当地规定为准'])]},
    'vfrrules': {'title': 'VFR/IFR 最低天气标准', 'desc': '目视与仪表飞行基本天气要求', 'sections': [
        ('基本概念', ['VFR：目视飞行规则，需要满足能见度和云间距要求', 'IFR：仪表飞行规则，依靠仪表和管制间隔', '模拟飞行中按 RFS 和连飞平台规则执行']),
        ('常见要求（示意）', ['VFR 在控制空域内通常要求能见度 ≥ 3 英里/5 公里（视空域类别）', '云：距云垂直/水平最小距离（如 500/1000/2000 ft）', 'IFR 按进近程序和最低标准执行', '具体以当地法规和航图为准'])]},
    'notam': {'title': 'NOTAM 入门', 'desc': '航行通告的结构与常见缩写', 'sections': [
        ('什么是 NOTAM', ['NOTAM 是向飞行员发布临时性航行信息的通告', '内容包括跑道关闭、导航台状态、灯光、障碍物、程序变更等']),
        ('常见缩写', ['RWY：跑道；TWY：滑行道', 'CLSD：关闭；U/S：不可用', 'AVBL：可用；PJE：跳伞活动', 'OBST：障碍物；CRANE：吊车'])]},
    'metarexamples': {'title': 'METAR 示例库', 'desc': '常见 METAR 报文解读示例', 'sections': [
        ('示例 1', ['METAR ZBAA 281430Z VRB01MPS CAVOK M04/M12 Q1027 NOSIG', '北京：不定向 1 m/s，CAVOK，温度 -4/露点 -12，QNH 1027']),
        ('示例 2', ['METAR ZHHH 281500Z 04003MPS 9999 SCT030 12/06 Q1024', '武汉：040° 3 m/s，能见度≥10km，少云 3000ft，温度 12/露点 6，QNH 1024']),
        ('常用字段', ['风向风速、能见度、天气现象、云、温度露点、QNH', 'G 表示阵风；M 表示零下；VRB 为不定向'])]},
    'tafexamples': {'title': 'TAF 示例库', 'desc': '常见 TAF 预报解读示例', 'sections': [
        ('示例', ['TAF ZBAA 281100Z 2812/2918 33010G20KT 9999 SCT030 TEMPO 2814/2818 4000 -RA BKN020', '有效时段 28日12时—29日18时，330° 10节阵风20节，能见度≥10km，Temp 14-18时能见度4000米小雨多云']),
        ('变化组', ['TEMPO：短时变化', 'BECMG：逐渐变化', 'FM：从某一时刻起适用'])]},
    'aviationenglish': {'title': '航空英语词汇', 'desc': '陆空通话常用英语单词', 'sections': [
        ('基础用语', ['Roger（收到）、Wilco（照办）、Standby（稍等）、Affirm（确认）', 'Cleared for takeoff / to land：可以起飞/落地', 'Hold short：等待点等待；Line up：进跑道']),
        ('常用名词', ['Runway 跑道、Taxiway 滑行道、Apron 停机坪', 'Approach 进近、Departure 离场、Final 五边', 'Heading 航向、Altitude 高度、Speed 速度'])]},
    'registration': {'title': '航空器注册号前缀', 'desc': '各国/地区常见注册号前缀', 'sections': [
        ('常见前缀', ['中国：B-', '美国：N', '英国：G-', '日本：JA', '德国：D-', '法国：F-', '澳大利亚：VH-']),
        ('说明', ['注册号是航空器的唯一身份标识', '不同国家的格式和字母组合不同', '模拟飞行中按涂装/机型输入即可'])]},
    'icaoprefix': {'title': 'ICAO 机场代码前缀', 'desc': 'ICAO 四字码按国家/地区分配', 'sections': [
        ('常见前缀', ['中国 Z：ZB（华北）、ZG（中南）、ZS（华东）、ZU（西南）、ZL（西北）等', '美国 K；加拿大 C；日本 RJ；澳大利亚 Y；英国 EG；德国 ED；法国 LF']),
        ('说明', ['ICAO 四字码用于飞行计划和管制通信', 'IATA 三字码用于客运，如 ZBAA=PEK', '查机场可以用本站「机场快速查询」'])]},
    'quotes': {'title': '航空名言', 'desc': '航空史上的经典语句', 'sections': [
        ('名言', ['“飞行中没有无聊的时刻，只有不够专注的时刻。”', '“起飞是选择，着陆是技术。”', '“好的判断来自经验，经验来自糟糕的判断。”', '“保持飞机控制，其余都是次要的。”'])]},
    'pioneers': {'title': '航空先驱', 'desc': '早期航空人物简介', 'sections': [
        ('先驱们', ['莱特兄弟：1903 年首次有动力可控飞行', '布莱里奥：1909 年飞越英吉利海峡', '林白：1927 年单人跨大西洋', '耶格尔：1947 年首次突破音障', '阿梅莉亚·埃尔哈特：女性飞行先驱'])]},
    'classicaircraft': {'title': '经典机型', 'desc': '民航史上的经典机型', 'sections': [
        ('经典', ['DC-3：1935 年首飞，双发活塞客机', '波音 747：宽体远程客机代表', '协和式：超音速客机', 'A320：现代窄体客机代表'])]},
    'chartguide': {'title': '航图阅读教程', 'desc': '航图怎么看', 'sections': [
        ('航图类型', ['机场图（Airport Chart）', '离场图 SID、进场图 STAR', '仪表进近图 IAP']),
        ('要素', ['频率：ATIS、地面、塔台、进近', '高度和最低标准（DA/MDA）', '航路点和导航台频率', '复飞程序和障碍物'])]},
    'rfsguide': {'title': 'RFS 新手指南', 'desc': '在 RFS 里开始第一次飞行', 'sections': [
        ('起步', ['先熟悉机型和基本操纵', '起飞前检查仪表、灯光和配平', '在 ATC 模式下选择机场和跑道', '按管制指令滑行、起飞和进近']),
        ('建议', ['从简单支线航线开始', '先在白天、能见度好的天气练习', '使用本站「飞行计划」「METAR 解码」做准备'])]},
    'networkguide': {'title': '连飞流程指南', 'desc': '参加连飞活动的基本流程', 'sections': [
        ('流程', ['查看「连飞活动」并报名', '起飞前查天气、航图和频率', '守听管制频率，按规范用语通话', '落地后报告并提交飞行记录']),
        ('注意', ['不要抢占频率、不要擅自改高度航向', '不确定时先问，避免误解', '遵守活动说明和管制指令'])]},
    'safetyculture': {'title': '安全文化', 'desc': '飞行员应具备的安全态度', 'sections': [
        ('原则', ['安全第一，不勉强飞行', '不稳定就复飞', '保持情景意识和交叉检查', '诚实报告错误和偏差']),
        ('习惯', ['飞前准备、飞中监控、飞后复盘', '使用检查单，不凭记忆', '注意疲劳和压力管理'])]},
    'emergencycalls': {'title': '应急通话示例', 'desc': 'MAYDAY 与 PAN-PAN 通话示例', 'sections': [
        ('MAYDAY', ['MAYDAY, MAYDAY, MAYDAY, CHY123, CHY123, CHY123, engine failure, request immediate landing, 5 nm west of ZHHH, 3000 ft, heading 090']),
        ('PAN-PAN', ['PAN-PAN, PAN-PAN, PAN-PAN, CHY123, low fuel, request priority, 20 nm south of ZHHH']),
        ('提示', ['先说明身份和紧急性质，再给位置/高度/意图', '保持通话简短，听管制指令'])]},
    'weatherbasics': {'title': '航空气象基础', 'desc': '影响飞行的常见天气', 'sections': [
        ('要素', ['风：方向、速度、阵风、风切变', '能见度：雾、霾、降水', '云：云底高度和覆盖', '气压：QNH 影响高度表读数']),
        ('危险天气', ['雷暴：强降水、闪电、风切变和冰雹', '积冰：过冷水滴在机体冻结', '低能见度：影响起飞和进近', '大风/侧风：影响着陆'])]},
}


@app.route('/kb')
def kb_index():
    cards = ''.join('<div class="card"><h3><a href="/kb/%s">%s</a></h3><p class="muted">%s</p></div>' % (k, esc_html(v['title']), esc_html(v['desc']))
                    for k, v in KB.items())
    html = ('<h2 class="pagetitle">航空知识库</h2><p class="pagesub">常用航空知识、教程和速查表</p>'
            '<div class="grid3">' + cards + '</div>')
    return render(html, '知识库')


@app.route('/kb/<slug>')
def kb_page(slug):
    v = KB.get(slug)
    if not v:
        return redirect(url_for('kb_index'))
    secs = ''.join('<div class="card"><h3>%s</h3><ul class="steps">%s</ul></div>'
                   % (esc_html(t), ''.join('<li>%s</li>' % esc_html(x) for x in items))
                   for t, items in v['sections'])
    html = ('<h2 class="pagetitle">%s</h2><p class="pagesub">%s</p>' % (esc_html(v['title']), esc_html(v['desc']))
            + secs + '<div style="margin:12px 0"><a class="btn small ghost" href="/kb">← 返回知识库</a></div>')
    return render(html, v['title'])
# ==========================================================================
# 第十二批：社区/个人/管理/界面功能路由
# ==========================================================================

@app.route('/posts/<int:pid>/fav', methods=['POST'])
@login_required
def post_fav(pid):
    db = get_db()
    u = current_user()
    ex = db.execute('SELECT 1 FROM post_favorites WHERE post_id=? AND user_id=?', (pid, u['id'])).fetchone()
    if ex:
        db.execute('DELETE FROM post_favorites WHERE post_id=? AND user_id=?', (pid, u['id']))
        flash('已取消收藏', 'ok')
    else:
        db.execute('INSERT INTO post_favorites(post_id,user_id,created_at) VALUES(?,?,?)', (pid, u['id'], now_str()))
        flash('已收藏', 'ok')
    db.commit()
    return redirect(url_for('post_detail', pid=pid))


@app.route('/posts/<int:pid>/likes')
def post_likes_page(pid):
    db = get_db()
    p = db.execute('SELECT id,title FROM posts WHERE id=?', (pid,)).fetchone()
    if not p:
        flash('内容不存在', 'warn')
        return redirect(url_for('home'))
    rows = db.execute('SELECT u.id, u.username FROM post_likes l JOIN users u ON u.id=l.user_id'
                      ' WHERE l.post_id=? ORDER BY l.id DESC', (pid,)).fetchall()
    items = ''.join('<div class="task"><b><a href="/member/%d">%s</a></b></div>'
                    % (r['id'], esc_html(r['username'])) for r in rows) or '<p class="empty">还没有人点赞</p>'
    html = ('<h2 class="pagetitle">点赞名单</h2><p class="pagesub">《%s》 共 %d 人点赞</p>' % (esc_html(p['title']), len(rows))
            + items + '<div style="margin:12px 0"><a class="btn small ghost" href="/posts/%d">← 返回</a></div>' % pid)
    return render(html, '点赞名单')


@app.route('/events/<int:eid>/comment', methods=['POST'])
@login_required
def event_comment(eid):
    db = get_db()
    u = current_user()
    content = request.form.get('content', '').strip()[:500]
    if content:
        db.execute('INSERT INTO event_comments(event_id,user_id,content,created_at) VALUES(?,?,?,?)',
                   (eid, u['id'], content, now_str()))
        e = db.execute('SELECT created_by,title FROM events WHERE id=?', (eid,)).fetchone()
        if e and e['created_by'] and e['created_by'] != u['id']:
            notify(e['created_by'], '%s 在活动《%s》留言' % (u['username'], e['title']), '/events/%d' % eid)
        mention_notify(content, u, '/events/%d' % eid)
        db.commit()
        flash('留言已发布', 'ok')
    return redirect(url_for('event_detail', eid=eid))


@app.route('/events/photo/<int:pid>/delete', methods=['POST'])
@login_required
def event_photo_delete(pid):
    db = get_db()
    u = current_user()
    p = db.execute('SELECT * FROM event_photos WHERE id=?', (pid,)).fetchone()
    if p and (u['id'] == p['user_id'] or is_manager(u) or is_admin_user(u)):
        try:
            os.remove(os.path.join(UPLOAD_DIR, os.path.basename(p['image'])))
        except OSError:
            pass
        db.execute('DELETE FROM event_photos WHERE id=?', (pid,))
        db.commit()
        flash('照片已删除', 'ok')
        return redirect(url_for('event_detail', eid=p['event_id']))
    flash('无权删除', 'warn')
    return redirect(url_for('events_page'))


@app.route('/my-events')
@login_required
def my_events():
    db = get_db()
    u = current_user()
    rows = db.execute('SELECT e.* FROM event_signups s JOIN events e ON e.id=s.event_id WHERE s.user_id=?'
                      ' ORDER BY e.event_time DESC', (u['id'],)).fetchall()
    cards = ''.join('<div class="card"><h3><a href="/events/%d">%s</a></h3>'
                    '<p class="muted">%s ｜ 航线：%s</p></div>'
                    % (e['id'], esc_html(e['title']), (e['event_time'] or '').replace('T', ' '), esc_html(e['route'] or '—'))
                    for e in rows) or '<p class="empty">还没有报名活动</p>'
    html = '<h2 class="pagetitle">我的活动</h2><p class="pagesub">已报名的连飞活动</p>' + cards
    return render(html, '我的活动')


@app.route('/forum/<int:tid>/reply/<int:rid>/delete', methods=['POST'])
@login_required
def forum_reply_delete(tid, rid):
    db = get_db()
    u = current_user()
    r = db.execute('SELECT * FROM forum_replies WHERE id=? AND thread_id=?', (rid, tid)).fetchone()
    if r and (u['id'] == r['user_id'] or is_manager(u)):
        db.execute('DELETE FROM forum_replies WHERE id=?', (rid,))
        db.execute("DELETE FROM comment_likes WHERE kind='reply' AND ref_id=?", (rid,))
        db.commit()
        flash('回复已删除', 'ok')
    else:
        flash('无权删除该回复', 'warn')
    return redirect(url_for('forum_thread', tid=tid))


@app.route('/liveries/<int:lid>')
def livery_detail(lid):
    db = get_db()
    u = current_user()
    l = db.execute('SELECT l.*, uu.username, uu.id AS user_id FROM liveries l LEFT JOIN users uu ON uu.id=l.user_id WHERE l.id=?',
                   (lid,)).fetchone()
    if not l:
        flash('涂装不存在', 'warn')
        return redirect(url_for('liveries_page'))
    db.execute('UPDATE liveries SET views=COALESCE(views,0)+1 WHERE id=?', (lid,))
    db.commit()
    avg = db.execute('SELECT AVG(stars) a, COUNT(*) c FROM livery_ratings WHERE livery_id=?', (lid,)).fetchone()
    myrate = None
    if u:
        rr = db.execute('SELECT stars FROM livery_ratings WHERE livery_id=? AND user_id=?', (lid, u['id'])).fetchone()
        myrate = rr['stars'] if rr else None
    cmts = db.execute('SELECT c.*, uu.username FROM livery_comments c LEFT JOIN users uu ON uu.id=c.user_id'
                      ' WHERE c.livery_id=? ORDER BY c.id', (lid,)).fetchall()
    chtml = render_livery_comments(l, cmts, u) or '<p class="muted">暂无评论</p>'
    form = ''
    if u:
        opts = ''.join('<option value="%d"%s>%d 星</option>' % (i, ' selected' if myrate == i else '', i) for i in range(1, 6))
        form = ('<form method="post" action="/liveries/%d/rate" class="rowhead" style="gap:8px">'
                '<label>我的评分<select name="stars">%s</select></label>'
                '<button class="btn small" type="submit">保存评分</button></form>' % (lid, opts))
    cform = ''
    if u:
        cform = ('<form method="post" action="/liveries/%d/comment" style="margin-top:8px">'
                 '<input name="content" placeholder="评论…" required><button class="btn small" type="submit">评论</button></form>' % lid)
    pages = db.execute('SELECT id, title FROM liveries ORDER BY id DESC LIMIT 8').fetchall()
    more = '、'.join('<a href="/liveries/%d">%s</a>' % (p['id'], esc_html(p['title'] or '涂装作品')) for p in pages)
    html = ('<h2 class="pagetitle">%s</h2>'
            '<div class="card"><img class="zoomable" src="/uploads/%s" style="width:100%%;border-radius:14px">'
            '<p class="muted" style="margin-top:8px">作者 <a href="/member/%d">%s</a> · %s · 浏览 %d ｜ 评分 %s（%d 人）</p>'
            '<p>%s</p>%s</div>'
            '<div class="card"><h3>评论区</h3>%s%s</div>'
            '<div class="card"><h3>更多涂装</h3><div class="muted">%s</div></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/liveries">← 返回涂装展览</a></div>'
            % (esc_html(l['title'] or '涂装作品'), esc_html(l['image']), l['user_id'] or 0, esc_html(l['username'] or '—'),
               (l['created_at'] or '')[:16], l['views'] or 0,
               ('%.1f' % avg['a']) if avg['a'] else '—', avg['c'], esc_html(l['description'] or ''), form, chtml, cform, more))
    return render(html, l['title'] or '涂装详情')


@app.route('/liveries/<int:lid>/rate', methods=['POST'])
@login_required
def livery_rate(lid):
    db = get_db()
    u = current_user()
    try:
        stars = int(request.form.get('stars', '0'))
    except ValueError:
        stars = 0
    if stars < 1 or stars > 5:
        flash('请选择 1~5 星', 'warn')
    elif not db.execute('SELECT 1 FROM liveries WHERE id=?', (lid,)).fetchone():
        flash('涂装不存在', 'warn')
    else:
        db.execute('INSERT OR REPLACE INTO livery_ratings(livery_id,user_id,stars,created_at) VALUES(?,?,?,?)',
                   (lid, u['id'], stars, now_str()))
        db.commit()
        flash('评分已保存', 'ok')
    return redirect(url_for('livery_detail', lid=lid))


@app.route('/notifications/<int:nid>/delete', methods=['POST'])
@login_required
def notification_delete(nid):
    db = get_db()
    u = current_user()
    db.execute('DELETE FROM notifications WHERE id=? AND user_id=?', (nid, u['id']))
    db.commit()
    flash('通知已删除', 'ok')
    return redirect(url_for('notifications_page'))


@app.route('/visitors')
@login_required
def visitors_page():
    db = get_db()
    u = current_user()
    rows = db.execute('SELECT p.created_at, uu.id AS vid, uu.username FROM profile_views p JOIN users uu ON uu.id=p.viewer_id'
                      ' WHERE p.target_id=? ORDER BY p.created_at DESC LIMIT 100', (u['id'],)).fetchall()
    items = ''.join('<div class="task"><b><a href="/member/%d">%s</a></b> <span class="muted">%s</span></div>'
                    % (r['vid'], esc_html(r['username']), (r['created_at'] or '')[:16]) for r in rows) or '<p class="empty">还没有访客</p>'
    html = '<h2 class="pagetitle">访客记录</h2><p class="pagesub">最近访问过你个人主页的成员</p>' + items
    return render(html, '访客记录')


@app.route('/my-comments')
@login_required
def my_comments():
    db = get_db()
    u = current_user()
    pc = db.execute('SELECT c.content, c.created_at, p.id AS pid, p.title FROM post_comments c'
                    ' JOIN posts p ON p.id=c.post_id WHERE c.user_id=? ORDER BY c.id DESC LIMIT 100', (u['id'],)).fetchall()
    lc = db.execute('SELECT c.content, c.created_at, l.id AS lid, l.title FROM livery_comments c'
                    ' JOIN liveries l ON l.id=c.livery_id WHERE c.user_id=? ORDER BY c.id DESC LIMIT 100', (u['id'],)).fetchall()
    pcards = ''.join('<div class="task"><div class="muted"><a href="/posts/%d">%s</a> · %s</div><div>%s</div></div>'
                     % (x['pid'], esc_html(x['title']), x['created_at'][:16], esc_html(x['content'])) for x in pc) or '<p class="empty">暂无公告评论</p>'
    lcards = ''.join('<div class="task"><div class="muted"><a href="/liveries/%d">%s</a> · %s</div><div>%s</div></div>'
                     % (x['lid'], esc_html(x['title'] or '涂装作品'), x['created_at'][:16], esc_html(x['content'])) for x in lc) or '<p class="empty">暂无涂装评论</p>'
    html = ('<h2 class="pagetitle">我的评论</h2><p class="pagesub">我发过的公告评论与涂装评论</p>'
            '<div class="card"><h3>公告评论（%d）</h3>%s</div>'
            '<div class="card"><h3>涂装评论（%d）</h3>%s</div>' % (len(pc), pcards, len(lc), lcards))
    return render(html, '我的评论')


@app.route('/my-forum')
@login_required
def my_forum():
    db = get_db()
    u = current_user()
    ths = db.execute('SELECT id,title,created_at FROM forum_threads WHERE user_id=? ORDER BY id DESC LIMIT 50', (u['id'],)).fetchall()
    reps = db.execute('SELECT r.content, r.created_at, t.id AS tid, t.title FROM forum_replies r JOIN forum_threads t ON t.id=r.thread_id'
                      ' WHERE r.user_id=? ORDER BY r.id DESC LIMIT 100', (u['id'],)).fetchall()
    th = ''.join('<div class="task"><b><a href="/forum/%d">%s</a></b> <span class="muted">%s</span></div>'
                 % (x['id'], esc_html(x['title']), x['created_at'][:16]) for x in ths) or '<p class="empty">还没有发过讨论</p>'
    rp = ''.join('<div class="task"><div class="muted"><a href="/forum/%d">%s</a> · %s</div><div>%s</div></div>'
                 % (x['tid'], esc_html(x['title']), x['created_at'][:16], esc_html(x['content'])) for x in reps) or '<p class="empty">还没有回复过讨论</p>'
    html = ('<h2 class="pagetitle">我的讨论记录</h2>'
            '<div class="card"><h3>我发起的讨论（%d）</h3>%s</div>'
            '<div class="card"><h3>我的回复（%d）</h3>%s</div>' % (len(ths), th, len(reps), rp))
    return render(html, '我的讨论')


@app.route('/my-tasks')
@login_required
def my_tasks():
    db = get_db()
    u = current_user()
    rows = db.execute('SELECT t.*, c.created_at AS claimed_at FROM task_claims c JOIN tasks t ON t.id=c.task_id'
                      ' WHERE c.user_id=? ORDER BY c.id DESC', (u['id'],)).fetchall()
    cards = ''.join('<div class="task"><h3>%s <span class="tag admin">%s</span></h3>'
                    '<div class="muted">%s ｜ 确认时间：%s</div></div>'
                    % (esc_html(t['title']), esc_html(t['category']), esc_html(t['route']), (t['claimed_at'] or '')[:16])
                    for t in rows) or '<p class="empty">还没有确认过任务</p>'
    html = '<h2 class="pagetitle">我的任务记录</h2><p class="pagesub">我确认过的执飞任务</p>' + cards
    return render(html, '我的任务')


@app.route('/levels')
def levels_page():
    u = current_user()
    pts = int(u['points'] or 0) if u else 0
    rows = ''
    for need, name in LEVELS:
        if not u:
            status = '%d 分' % need
        elif pts >= need:
            status = '已达成'
        else:
            status = '还需 %d 分' % (need - pts)
        rows += '<tr><td><b>%s</b></td><td>%d 分</td><td>%s</td></tr>' % (esc_html(name), need, status)
    html = ('<h2 class="pagetitle">等级与权益</h2><p class="pagesub">积分达到门槛自动升级</p>'
            '<div class="card"><h3>等级门槛</h3><table class="tbl"><thead><tr><th>等级</th><th>所需积分</th><th>状态</th></tr></thead><tbody>'
            + rows + '</tbody></table></div>'
            '<div class="card"><h3>怎么获得积分</h3><ul class="steps">'
            '<li>每日签到 +9999999（每天一次）；补签昨天 -10</li>'
            '<li>提交飞行记录 +5，每 30 分钟再 +2</li>'
            '<li>确认执飞任务 +15</li>'
            '<li>发布涂装 +10；发布讨论 +2；回复讨论 +1</li>'
            '<li>报名活动 +2；每日任务完成 +10；每日抽奖 2~10</li>'
            '<li>邀请好友 +20；积分可转赠、可在积分商城兑换头衔</li></ul></div>')
    return render(html, '等级权益')


@app.route('/yearly')
@login_required
def yearly_page():
    db = get_db()
    u = current_user()
    y = datetime.now().year
    rows = db.execute("SELECT * FROM flights WHERE user_id=? AND substr(flight_date,1,4)=?", (u['id'], str(y))).fetchall()
    total = sum(r['duration_min'] for r in rows)
    routes = {}
    acs = {}
    for r in rows:
        routes[r['route']] = routes.get(r['route'], 0) + 1
        ac = r['aircraft'] or '—'
        acs[ac] = acs.get(ac, 0) + 1
    top_routes = '、'.join('%s ×%d' % (esc_html(k), v) for k, v in sorted(routes.items(), key=lambda kv: -kv[1])[:5]) or '—'
    top_acs = '、'.join('%s ×%d' % (esc_html(k), v) for k, v in sorted(acs.items(), key=lambda kv: -kv[1])[:5]) or '—'
    months = []
    for m in range(1, 13):
        ym = '%04d-%02d' % (y, m)
        r = db.execute("SELECT COUNT(*) c, COALESCE(SUM(duration_min),0) s FROM flights WHERE user_id=? AND substr(flight_date,1,7)=?",
                       (u['id'], ym)).fetchone()
        months.append('<tr><td>%s</td><td>%d</td><td>%d</td></tr>' % (ym, r['c'], r['s']))
    html = ('<h2 class="pagetitle">%d 年度报告</h2><p class="pagesub">%s 的年度飞行总结</p>'
            '<section class="stats"><div class="card stat"><div class="num">%d</div><div class="lbl">年度飞行次数</div></div>'
            '<div class="card stat"><div class="num">%d</div><div class="lbl">年度飞行分钟</div></div>'
            '<div class="card stat"><div class="num">%d</div><div class="lbl">飞过航线数</div></div></section>'
            '<div class="card"><h3>常飞航线</h3><p>%s</p><h3 style="margin-top:10px">常用机型</h3><p>%s</p></div>'
            '<div class="card"><h3>月度明细</h3><table class="tbl"><thead><tr><th>月份</th><th>次数</th><th>分钟</th></tr></thead><tbody>%s</tbody></table></div>'
            '<div class="chips" style="justify-content:center;margin:8px 0"><a class="chip" href="/monthly">月度报告</a><a class="chip" href="/calendar">飞行日历</a><a class="chip" href="/levels">等级权益</a></div>'
            % (y, esc_html(u['username']), len(rows), total, len(routes), top_routes, top_acs, ''.join(months)))
    return render(html, '年度报告')


@app.route('/favorites/export')
@login_required
def favorites_export():
    import json as _json
    db = get_db()
    u = current_user()
    data = {
        'liveries': [{'id': r['id'], 'title': r['title']} for r in db.execute(
            'SELECT l.id, l.title FROM livery_favorites f JOIN liveries l ON l.id=f.livery_id WHERE f.user_id=?', (u['id'],)).fetchall()],
        'threads': [{'id': r['id'], 'title': r['title']} for r in db.execute(
            'SELECT t.id, t.title FROM forum_favorites f JOIN forum_threads t ON t.id=f.thread_id WHERE f.user_id=?', (u['id'],)).fetchall()],
        'posts': [{'id': r['id'], 'title': r['title']} for r in db.execute(
            'SELECT p.id, p.title FROM post_favorites f JOIN posts p ON p.id=f.post_id WHERE f.user_id=?', (u['id'],)).fetchall()],
    }
    resp = Response(_json.dumps(data, ensure_ascii=False, indent=1), mimetype='application/json')
    resp.headers['Content-Disposition'] = 'attachment; filename=chy_favorites.json'
    return resp


@app.route('/admin/members')
@admin_required
def admin_members():
    db = get_db()
    q = request.args.get('q', '').strip()
    if q:
        rows = db.execute('SELECT id,username,role,position,points,locked FROM users WHERE username LIKE ? ORDER BY id DESC LIMIT 100',
                          ('%' + q + '%',)).fetchall()
    else:
        rows = db.execute('SELECT id,username,role,position,points,locked FROM users ORDER BY id DESC LIMIT 80').fetchall()
    trs = ''.join('<tr><td><a href="/member/%d">%s</a></td><td>%s</td><td>%s</td><td>%d</td><td>%s</td>'
                  '<td><a class="btn small ghost" href="/members/%d/edit">编辑</a></td></tr>'
                  % (r['id'], esc_html(r['username']), esc_html(r['role']), esc_html(r['position']), r['points'] or 0,
                     '已封禁' if r['locked'] else '正常', r['id']) for r in rows)
    html = ('<h2 class="pagetitle">成员搜索</h2><p class="pagesub">管理员按呼号搜索并进入编辑</p>'
            '<div class="card"><form method="get" class="rowhead" style="gap:8px">'
            '<input class="searchinput" name="q" value="%s" placeholder="输入呼号，如 CHY">'
            '<button class="btn small" type="submit">搜索</button></form></div>'
            '<div class="card"><table class="tbl"><thead><tr><th>呼号</th><th>角色</th><th>职位</th><th>积分</th><th>状态</th><th>操作</th></tr></thead>'
            '<tbody>%s</tbody></table></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/admin">← 管理后台</a></div>'
            % (esc_html(q), trs or '<tr><td colspan="6" class="muted">没有匹配成员</td></tr>'))
    return render(html, '成员搜索')


@app.route('/members/<int:uid>/edit', methods=['GET', 'POST'])
@admin_required
def admin_member_edit(uid):
    db = get_db()
    r = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
    if not r:
        flash('成员不存在', 'warn')
        return redirect(url_for('admin_members'))
    if request.method == 'POST':
        db.execute('UPDATE users SET nickname=?, city=?, bio=?, signature=? WHERE id=?',
                   (request.form.get('nickname', '').strip()[:40], request.form.get('city', '').strip()[:40],
                    request.form.get('bio', '').strip()[:300], request.form.get('signature', '').strip()[:80], uid))
        db.commit()
        admin_log('编辑成员资料', r['username'])
        flash('成员资料已保存', 'ok')
        return redirect(url_for('admin_member_edit', uid=uid))
    html = ('<h2 class="pagetitle">编辑成员：%s</h2>'
            '<form class="card form" method="post"><h3>资料</h3>'
            '<div class="row2"><label>昵称<input name="nickname" value="%s"></label>'
            '<label>城市<input name="city" value="%s"></label></div>'
            '<label>简介<textarea name="bio" rows="3">%s</textarea></label>'
            '<label>签名<input name="signature" value="%s"></label>'
            '<button class="btn" type="submit">保存资料</button></form>'
            '<form class="card form" method="post" action="/members/%d/title"><h3>设置头衔</h3>'
            '<label>头衔<input name="title" maxlength="40" value="%s" placeholder="留空为无头衔"></label>'
            '<button class="btn small" type="submit">保存头衔</button></form>'
            '<div class="chips" style="margin:8px 0"><a class="chip" href="/member/%d">成员主页</a><a class="chip" href="/admin/members">成员搜索</a></div>'
            % (esc_html(r['username']), esc_html(r['nickname'] or ''), esc_html(r['city'] or ''), esc_html(r['bio'] or ''),
               esc_html(r['signature'] or ''), uid, esc_html(r['title'] or ''), uid))
    return render(html, '编辑成员')


@app.route('/members/<int:uid>/title', methods=['POST'])
@admin_required
def admin_member_title(uid):
    db = get_db()
    t = db.execute('SELECT username FROM users WHERE id=?', (uid,)).fetchone()
    title = request.form.get('title', '').strip()[:40]
    if t:
        db.execute('UPDATE users SET title=? WHERE id=?', (title, uid))
        notify(uid, '管理员设置了你的头衔：%s' % (title or '（无）'), '/profile')
        db.commit()
        admin_log('设置成员头衔', t['username'])
        flash('头衔已更新', 'ok')
    return redirect(url_for('admin_member_edit', uid=uid))


@app.route('/posts/<int:pid>/delete', methods=['POST'])
@admin_required
def post_delete(pid):
    db = get_db()
    p = db.execute('SELECT kind,title FROM posts WHERE id=?', (pid,)).fetchone()
    if p:
        for tbl in ('post_likes', 'post_comments', 'post_favorites'):
            db.execute('DELETE FROM %s WHERE post_id=?' % tbl, (pid,))
        db.execute('DELETE FROM posts WHERE id=?', (pid,))
        db.commit()
        admin_log('删除公告/更新', p['title'])
        flash('已删除', 'ok')
        return redirect(url_for('announcements_page' if p['kind'] == 'announcement' else 'updates_page'))
    return redirect(url_for('announcements_page'))


@app.route('/admin/export/liveries')
@admin_required
def admin_export_liveries():
    db = get_db()
    rows = db.execute('SELECT l.id, l.title, l.aircraft, u.username, l.views, l.created_at,'
                      ' (SELECT COUNT(*) FROM livery_likes k WHERE k.livery_id=l.id) AS lk,'
                      ' (SELECT COUNT(*) FROM livery_favorites f WHERE f.livery_id=l.id) AS fc'
                      ' FROM liveries l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC').fetchall()
    out = ['ID,标题,机型,作者,浏览,点赞,收藏,时间']
    for r in rows:
        out.append(','.join([_csvq(r['id']), _csvq(r['title']), _csvq(r['aircraft']), _csvq(r['username']),
                             _csvq(r['views']), _csvq(r['lk']), _csvq(r['fc']), _csvq(r['created_at'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_liveries.csv'})


@app.route('/admin/export/forum')
@admin_required
def admin_export_forum():
    db = get_db()
    rows = db.execute('SELECT t.id, t.title, t.tag, u.username, t.views, t.created_at,'
                      ' (SELECT COUNT(*) FROM forum_replies r WHERE r.thread_id=t.id) AS rc'
                      ' FROM forum_threads t LEFT JOIN users u ON u.id=t.user_id ORDER BY t.id DESC').fetchall()
    out = ['ID,标题,标签,作者,浏览,回复数,时间']
    for r in rows:
        out.append(','.join([_csvq(r['id']), _csvq(r['title']), _csvq(r['tag']), _csvq(r['username']),
                             _csvq(r['views']), _csvq(r['rc']), _csvq(r['created_at'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_forum.csv'})


@app.route('/admin/export/checkins')
@admin_required
def admin_export_checkins():
    db = get_db()
    rows = db.execute('SELECT u.username, c.day, c.created_at FROM checkins c JOIN users u ON u.id=c.user_id'
                      ' ORDER BY c.day DESC, c.id DESC').fetchall()
    out = ['成员,日期,时间']
    for r in rows:
        out.append(','.join([_csvq(r['username']), _csvq(r['day']), _csvq(r['created_at'])]))
    return Response('\ufeff' + '\n'.join(out), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=chy_checkins.csv'})


@app.route('/admin/bulk')
@admin_required
def admin_bulk():
    db = get_db()
    branches = db.execute('SELECT id,name FROM branches ORDER BY id').fetchall()
    bopts = ''.join('<option value="branch:%d">%s</option>' % (b['id'], esc_html(b['name'])) for b in branches)
    html = ('<h2 class="pagetitle">批量操作</h2><p class="pagesub">批量积分、导入成员和数据打包</p>'
            '<form class="card form" method="post" action="/admin/bulk_points"><h3>批量加积分</h3>'
            '<label>范围<select name="scope"><option value="all">全部成员</option><option value="admin">管理员</option>'
            '<option value="role:董事长">董事长</option><option value="role:副董事长">副董事长</option>'
            '<option value="pos:机长">机长</option><option value="pos:副驾驶">副驾驶</option><option value="pos:学员">学员</option>'
            + bopts + '</select></label>'
            '<div class="row2"><label>积分（负数为扣分）<input name="delta" type="number" required value="10"></label>'
            '<label>原因<input name="reason" maxlength="60" placeholder="如 活动奖励"></label></div>'
            '<button class="btn" type="submit">批量调整</button></form>'
            '<form class="card form" method="post" action="/admin/import_members"><h3>批量导入成员</h3>'
            '<label>每行一个：用户名,密码,职位（密码 8–64 位含字母数字，职位可省略，默认成员）<textarea name="data" rows="5" placeholder="alice,Abcd1234,学员\\nbob,Abcd12345"></textarea></label>'
            '<button class="btn" type="submit">导入</button></form>'
            '<div class="card"><h3>其他</h3><div class="chips">'
            '<a class="chip" href="/admin/zip">全站数据打包 ZIP</a>'
            '<a class="chip" href="/admin/export">导出中心</a>'
            '<a class="chip" href="/admin/backup">数据库备份</a>'
            '<a class="chip" href="/admin">管理后台</a></div></div>')
    return render(html, '批量操作')


@app.route('/admin/bulk_points', methods=['POST'])
@admin_required
def admin_bulk_points():
    db = get_db()
    u = current_user()
    scope = request.form.get('scope', 'all')
    try:
        delta = int(request.form.get('delta', '0') or 0)
    except ValueError:
        delta = 0
    reason = request.form.get('reason', '').strip()[:60] or '批量调整'
    if scope == 'all':
        rows = db.execute('SELECT id FROM users').fetchall()
    elif scope == 'admin':
        rows = db.execute("SELECT id FROM users WHERE is_admin=1 OR role IN ('董事长','副董事长')").fetchall()
    elif scope.startswith('role:'):
        rows = db.execute('SELECT id FROM users WHERE role=?', (scope[5:],)).fetchall()
    elif scope.startswith('pos:'):
        rows = db.execute('SELECT id FROM users WHERE position=?', (scope[4:],)).fetchall()
    elif scope.startswith('branch:'):
        try:
            bid = int(scope[7:])
        except ValueError:
            bid = 0
        rows = db.execute('SELECT id FROM users WHERE branch_id=?', (bid,)).fetchall()
    else:
        rows = []
    if delta == 0 or not rows:
        flash('请输入非零积分并选择有效范围', 'warn')
        return redirect(url_for('admin_bulk'))
    for r in rows:
        add_points(r['id'], delta, '批量调整：' + reason)
        notify(r['id'], '管理员调整了你的积分：%+d（%s）' % (delta, reason), '/points')
    db.commit()
    admin_log('批量调整积分 %+d（%s）' % (delta, scope), reason)
    flash('已调整 %d 名成员的积分' % len(rows), 'ok')
    return redirect(url_for('admin_bulk'))


@app.route('/admin/import_members', methods=['POST'])
@admin_required
def admin_import_members():
    import csv as _csv
    import io as _io
    db = get_db()
    text = request.form.get('data', '').strip()
    ok = 0
    bad = 0
    for line in text.replace('\r', '').split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            row = next(_csv.reader(_io.StringIO(line)))
        except Exception:
            row = [line]
        username = (row[0] if len(row) > 0 else '').strip()
        pw = (row[1] if len(row) > 1 else 'CHY123456').strip() or 'CHY123456'
        pos = (row[2] if len(row) > 2 else '成员').strip() or '成员'
        cid = _new_cid(db) if _username_ok(username) and _password_ok(pw) else ''
        if (not _username_ok(username) or not _password_ok(pw) or not cid
                or db.execute('SELECT 1 FROM users WHERE username=? COLLATE NOCASE', (username,)).fetchone()):
            bad += 1
            continue
        cur = db.execute('INSERT INTO users(username,email,password_hash,role,position,company_id,callsign,created_at,is_admin,cid)'
                         ' VALUES(?,?,?,?,?,1,?,?,0,?)',
                         (username, 'u%s@chy.local' % cid, hash_password(pw), '成员', pos, username, now_str(), cid))
        db.execute('UPDATE users SET invite_code=? WHERE id=?', (new_invite_code(db), cur.lastrowid))
        ok += 1
    db.commit()
    admin_log('批量导入成员', '成功 %d，跳过 %d' % (ok, bad))
    flash('导入完成：成功 %d 个，跳过 %d 个' % (ok, bad), 'ok')
    return redirect(url_for('admin_bulk'))


@app.route('/admin/logs')
@admin_required
def admin_logs():
    db = get_db()
    q = request.args.get('q', '').strip()
    if q:
        rows = db.execute('SELECT l.*, u.username FROM admin_logs l LEFT JOIN users u ON u.id=l.admin_id'
                          ' WHERE l.action LIKE ? OR l.target LIKE ? ORDER BY l.id DESC LIMIT 100',
                          ('%' + q + '%', '%' + q + '%')).fetchall()
    else:
        rows = db.execute('SELECT l.*, u.username FROM admin_logs l LEFT JOIN users u ON u.id=l.admin_id'
                          ' ORDER BY l.id DESC LIMIT 100').fetchall()
    trs = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                  % (r['created_at'][:16], esc_html(r['username'] or '—'), esc_html(r['action']), esc_html(r['target'] or ''))
                  for r in rows) or '<tr><td colspan="4" class="muted">暂无日志</td></tr>'
    html = ('<h2 class="pagetitle">管理员操作日志</h2>'
            '<div class="card"><form method="get" class="rowhead" style="gap:8px">'
            '<input class="searchinput" name="q" value="%s" placeholder="搜索操作或对象">'
            '<button class="btn small" type="submit">搜索</button></form></div>'
            '<div class="card"><table class="tbl"><thead><tr><th>时间</th><th>管理员</th><th>操作</th><th>对象</th></tr></thead><tbody>%s</tbody></table></div>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/admin">← 管理后台</a></div>' % (esc_html(q), trs))
    return render(html, '操作日志')


@app.route('/admin/reports')
@admin_required
def admin_reports():
    db = get_db()
    rows = db.execute('SELECT r.*, u.username FROM reports r LEFT JOIN users u ON u.id=r.reporter_id'
                      ' ORDER BY r.id DESC LIMIT 200').fetchall()
    items = []
    for rp in rows:
        btn = ''
        if (rp['status'] or '待处理') == '待处理':
            btn = ('<form method="post" action="/admin/report/%d/handled" style="display:inline">'
                   '<button class="btn small" type="submit">标记已处理</button></form>' % rp['id'])
        items.append('<div class="task"><div class="muted">%s ｜ %s ｜ %s #%s ｜ 举报人 %s</div><div>%s</div>'
                     '<div class="actions">%s</div></div>'
                     % (rp['created_at'][:16], esc_html(rp['status'] or '待处理'), esc_html(rp['kind']), rp['ref_id'] or 0,
                        esc_html(rp['username'] or '—'), esc_html(rp['reason'] or ''), btn))
    html = ('<h2 class="pagetitle">举报记录</h2><p class="pagesub">全部举报与处理状态</p>'
            + (''.join(items) or '<p class="empty">暂无举报</p>')
            + '<div style="margin:12px 0"><a class="btn small ghost" href="/admin">← 管理后台</a></div>')
    return render(html, '举报记录')


@app.route('/events/<int:eid>/edit', methods=['GET', 'POST'])
@admin_required
def event_edit(eid):
    db = get_db()
    e = db.execute('SELECT * FROM events WHERE id=?', (eid,)).fetchone()
    if not e:
        flash('活动不存在', 'warn')
        return redirect(url_for('events_page'))
    if request.method == 'POST':
        title = request.form.get('title', '').strip()[:100]
        etime = request.form.get('event_time', '').strip()
        route = request.form.get('route', '').strip().upper()
        desc = request.form.get('description', '').strip()[:500]
        if title and etime:
            db.execute('UPDATE events SET title=?, event_time=?, route=?, description=? WHERE id=?',
                       (title, etime, route, desc, eid))
            db.commit()
            admin_log('编辑活动', title)
            flash('活动已更新', 'ok')
            return redirect(url_for('event_detail', eid=eid))
        flash('标题和时间不能为空', 'warn')
    html = ('<h2 class="pagetitle">编辑活动</h2><form class="card form" method="post">'
            '<label>标题<input name="title" required value="%s"></label>'
            '<div class="row2"><label>活动时间<input type="datetime-local" name="event_time" required value="%s"></label>'
            '<label>航线<input name="route" value="%s"></label></div>'
            '<label>说明<textarea name="description" rows="3">%s</textarea></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/events/%d">← 返回活动</a></div>'
            % (esc_html(e['title']), esc_html(e['event_time'] or ''), esc_html(e['route'] or ''), esc_html(e['description'] or ''), eid))
    return render(html, '编辑活动')


@app.route('/events/<int:eid>/delete', methods=['POST'])
@admin_required
def event_delete(eid):
    db = get_db()
    db.execute('DELETE FROM events WHERE id=?', (eid,))
    db.execute('DELETE FROM event_signups WHERE event_id=?', (eid,))
    db.execute('DELETE FROM event_photos WHERE event_id=?', (eid,))
    db.execute('DELETE FROM event_comments WHERE event_id=?', (eid,))
    db.commit()
    admin_log('删除活动', '#' + str(eid))
    flash('活动已删除', 'ok')
    return redirect(url_for('events_page'))


@app.route('/tasks/<int:tid>/edit', methods=['GET', 'POST'])
@admin_required
def task_edit(tid):
    db = get_db()
    t = db.execute('SELECT * FROM tasks WHERE id=?', (tid,)).fetchone()
    if not t:
        flash('任务不存在', 'warn')
        return redirect(url_for('tasks_page'))
    if request.method == 'POST':
        title = request.form.get('title', '').strip()[:100]
        route = request.form.get('route', '').strip().upper()
        cat = request.form.get('category', '国内航线').strip()[:20]
        desc = request.form.get('description', '').strip()[:300]
        if title and route:
            db.execute('UPDATE tasks SET title=?, route=?, category=?, description=? WHERE id=?',
                       (title, route, cat, desc, tid))
            db.commit()
            admin_log('编辑任务', title)
            flash('任务已更新', 'ok')
            return redirect(url_for('tasks_page'))
        flash('标题和航线不能为空', 'warn')
    html = ('<h2 class="pagetitle">编辑任务</h2><form class="card form" method="post">'
            '<label>标题<input name="title" required value="%s"></label>'
            '<div class="row2"><label>航线<input name="route" required value="%s"></label>'
            '<label>类别<select name="category"><option%s>国内航线</option><option%s>国际航线</option></select></label></div>'
            '<label>说明<input name="description" value="%s"></label>'
            '<button class="btn" type="submit">保存</button></form>'
            '<div style="margin:12px 0"><a class="btn small ghost" href="/tasks">← 返回任务</a></div>'
            % (esc_html(t['title']), esc_html(t['route']), ' selected' if t['category'] == '国内航线' else '',
               ' selected' if t['category'] == '国际航线' else '', esc_html(t['description'] or '')))
    return render(html, '编辑任务')


@app.route('/tasks/<int:tid>/delete', methods=['POST'])
@admin_required
def task_delete(tid):
    db = get_db()
    db.execute('DELETE FROM tasks WHERE id=?', (tid,))
    db.execute('DELETE FROM task_claims WHERE task_id=?', (tid,))
    db.commit()
    admin_log('删除任务', '#' + str(tid))
    flash('任务已删除', 'ok')
    return redirect(url_for('tasks_page'))


@app.route('/polls/<int:pid>/close', methods=['POST'])
@admin_required
def poll_close(pid):
    db = get_db()
    p = db.execute('SELECT closed, question FROM polls WHERE id=?', (pid,)).fetchone()
    if p:
        newv = 0 if p['closed'] else 1
        db.execute('UPDATE polls SET closed=? WHERE id=?', (newv, pid))
        db.commit()
        admin_log('结束投票' if newv else '重新开放投票', p['question'])
        flash('投票已结束' if newv else '投票已重新开放', 'ok')
    return redirect(url_for('polls_page'))


@app.route('/polls/<int:pid>/delete', methods=['POST'])
@admin_required
def poll_delete(pid):
    db = get_db()
    db.execute('DELETE FROM poll_votes WHERE poll_id=?', (pid,))
    db.execute('DELETE FROM polls WHERE id=?', (pid,))
    db.commit()
    admin_log('删除投票', '#' + str(pid))
    flash('投票已删除', 'ok')
    return redirect(url_for('polls_page'))


@app.route('/admin/zip')
@admin_required
def admin_zip():
    import zipfile
    import io as _io
    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        try:
            z.write(DB_PATH, 'chy.db')
        except Exception:
            pass
        if os.path.isdir(UPLOAD_DIR):
            for fn in os.listdir(UPLOAD_DIR):
                fp = os.path.join(UPLOAD_DIR, fn)
                if os.path.isfile(fp):
                    z.write(fp, 'uploads/' + fn)
        if os.path.isdir(FILES_DIR):
            for fn in os.listdir(FILES_DIR):
                fp = os.path.join(FILES_DIR, fn)
                if os.path.isfile(fp):
                    z.write(fp, 'files/' + fn)
    admin_log('全站数据打包 ZIP')
    buf.seek(0)
    return send_file(buf, as_attachment=True, mimetype='application/zip',
                     download_name='chy_data_%s.zip' % datetime.now().strftime('%Y%m%d_%H%M'))


@app.route('/manifest.webmanifest')
def manifest_route():
    import json as _json
    data = {'name': 'CHYFLY', 'short_name': 'CHYFLY', 'start_url': '/', 'display': 'standalone',
            'background_color': '#ffffff', 'theme_color': '#0071e3',
            'icons': [{'src': '/icon.png', 'sizes': '192x192', 'type': 'image/png'},
                      {'src': '/icon.png', 'sizes': '512x512', 'type': 'image/png'}]}
    return Response(_json.dumps(data, ensure_ascii=False), mimetype='application/manifest+json')


@app.errorhandler(404)
def page_not_found(e):
    html = ('<h2 class="pagetitle">404 · 页面不存在</h2><div class="card"><p class="muted">你要找的页面可能已被移动或删除。</p>'
            '<a class="btn" href="/">回首页</a> <a class="btn ghost" href="/sitemap">站点地图</a> <a class="btn ghost" href="/features">功能帮助</a></div>')
    return render(html, '页面不存在'), 404


@app.errorhandler(500)
def server_error(e):
    html = ('<h2 class="pagetitle">500 · 页面出错了</h2><div class="card"><p class="muted">服务器开小差了，请稍后再试。</p>'
            '<a class="btn" href="/">回首页</a></div>')
    try:
        return render(html, '出错了'), 500
    except Exception:
        return '500 error', 500


OFFICIAL_LINKS = [
    ('CAAC · 中国民用航空局', 'https://www.caac.gov.cn/', '民航局官网：政策法规、新闻公告、办事大厅等。'),
    ('eAIP China · 中国电子航行资料汇编', 'https://www.eaipchina.cn/', '中国电子 AIP：航路、机场、航行通告等官方电子航行资料。'),
    ('AIS China · 航行情报服务中心', 'https://www.aischina.com/', '民航局空管局航行情报服务中心：航图、航路信息与 eAIP 服务。'),
    ('CAAC 办事大厅', 'https://www.caac.gov.cn/FWDT/', '民航局行政许可与公共服务事项入口。'),
]


@app.route('/official')
def official_page():
    cards = ''.join('<div class="card"><h3><a href="%s" target="_blank" rel="noopener">%s ↗</a></h3><p class="muted">%s</p></div>'
                    % (url, esc_html(title), esc_html(desc)) for title, url, desc in OFFICIAL_LINKS)
    html = ('<h2 class="pagetitle">官方平台</h2><p class="pagesub">CHYFLY 官网连接的民航官方平台与电子航行资料入口</p>'
            '<div class="card"><p>以下为外部官方站点，点击在新窗口打开：</p>'
            '<div class="muted">CAAC 中国民用航空局 · eAIP China 中国电子航行资料汇编 · AIS China 航行情报服务中心</div></div>'
            '<div class="grid3">' + cards + '</div>'
            '<div class="card"><h3>说明</h3><ul class="steps">'
            '<li>本站通过「官方平台」页面、页脚链接和机场详情入口连接 CAAC 与 eAIP。</li>'
            '<li>CAAC 与 eAIP 的内容由官方平台提供并实时更新；本站仅提供入口链接，不转载或缓存其受版权保护的航行资料。</li>'
            '<li>实际飞行请以 CAAC / 空管发布的最新资料为准。</li></ul></div>')
    return render(html, '官方平台')


@app.route('/docs')
def docs_page():
    files = [
        ('行为准则（中文）', '垂海云飞友集团行为准则.pdf', 'PDF'),
        ('Code of Conduct (EN)', 'CHY_Group_Rules_of_Conduct_EN.pdf', 'PDF'),
        ('행동 강령 (한국어)', 'CHY_Group_Rules_of_Conduct_KR.pdf', 'PDF'),
        ('航司管理规则', 'RFS_垂海云飞友集团_航司管理规则.pdf', 'PDF'),
    ]
    cards = ''.join('<div class="card"><h3>%s</h3><p class="muted">%s</p>'
                    '<a class="btn" href="/files/%s" download>下载 %s</a></div>' % (t, f, f, ext)
                    for t, f, ext in files)
    db = get_db()
    uu = current_user()
    up = db.execute('SELECT * FROM docs ORDER BY id DESC').fetchall()
    upcards = ''
    for doc in up:
        delbtn = ''
        if uu and (is_manager(uu) or is_admin_user(uu)):
            delbtn = ('<form method="post" action="/admin/delete_doc" style="display:inline;margin-left:8px">'
                      '<input type="hidden" name="doc_id" value="%d"><button class="btn small danger" type="submit">删除</button></form>' % doc['id'])
        upcards += ('<div class="card"><h3>%s</h3><p class="muted">%s</p>'
                    '<a class="btn" href="/files/%s" download>下载 %s</a>%s</div>'
                    % (esc_html(doc['title'] or doc['filename']), esc_html((doc['created_at'] or '')[:10]),
                       esc_html(doc['filename']), esc_html(doc['filename']), delbtn))
    upload_form = ''
    if uu and (is_manager(uu) or is_admin_user(uu)):
        upload_form = ('<form class="card form" method="post" action="/admin/upload_doc" enctype="multipart/form-data"><h3>上传资料文件（管理员）</h3>'
                       '<label>文件标题<input name="title" maxlength="80" placeholder="如 航线手册"></label>'
                       '<label>文件<input type="file" name="file" required></label>'
                       '<button class="btn" type="submit">上传</button></form>')
    extra = ('<div class="grid3">' + upcards + '</div>') if upcards else ''
    return render('<h2 class="pagetitle">资料文件</h2><p class="muted">以下文件由集团发布，点击下载。</p>'
                  + upload_form + '<div class="grid3">%s</div>' % cards + extra, '资料文件')


@app.route('/files/<path:filename>')
def files_download(filename):
    return send_from_directory(FILES_DIR, filename, as_attachment=True)


@app.route('/icon.png')
def icon_png():
    return send_from_directory(BASE_DIR, 'icon.png')


@app.route('/reg_bg.jpg')
def reg_bg_jpg():
    return send_from_directory(BASE_DIR, 'reg_bg.jpg')


@app.route('/logo.png')
def logo_route():
    return send_from_directory(BASE_DIR, 'logo.png')


@app.route('/static/style.css')
def css_route():
    return Response(CSS, mimetype='text/css')


def _seed_site_defaults():
    try:
        db = get_db()
        if not db.execute('SELECT 1 FROM branches LIMIT 1').fetchone():
            db.executemany('INSERT INTO branches(name,code,base,leader,description,created_at) VALUES(?,?,?,?,?,?)', [
                ('武汉总部', 'ZHHH', '武汉天河机场', '待定', 'CHYFLY 总部，主基地位于武汉天河国际机场。', now_str()),
                ('成都分公司', 'ZUUU', '成都双流 / 成都天府机场', '待定', '西南地区分公司，负责成都双流、成都天府基地的运行。', now_str()),
                ('厦门分公司', 'ZSAM', '厦门高崎机场', '待定', '东南沿海分公司，基地位于厦门高崎国际机场。', now_str()),
            ])
        if not db.execute('SELECT 1 FROM partners LIMIT 1').fetchone():
            db.executemany('INSERT INTO partners(name,kind,description,link,created_at) VALUES(?,?,?,?,?)', [
                ('垂天云集团（CTY）', '母公司', 'CHYFLY 为垂天云集团旗下公司。', 'https://www.ccflysim.cn', now_str()),
            ])
        # 品牌统一迁移（旧数据里仍可能保留 CHY国际航空集团）
        db.execute("UPDATE companies SET name='CHYFLY' WHERE code='CHY'")
        db.execute("UPDATE branches SET description=REPLACE(description,'CHY国际航空集团','CHYFLY') WHERE description LIKE '%CHY国际航空集团%'")
        db.execute("UPDATE branches SET description=REPLACE(description,'CHY 国际航空集团','CHYFLY ') WHERE description LIKE '%CHY 国际航空集团%'")
        db.execute("UPDATE branches SET description=REPLACE(description,'CHYFLY总部','CHYFLY 总部') WHERE description LIKE 'CHYFLY总部%'")
        db.execute("UPDATE partners SET description=REPLACE(description,'CHY国际航空集团','CHYFLY') WHERE description LIKE '%CHY国际航空集团%'")
        db.execute("UPDATE partners SET description=REPLACE(description,'CHY 国际航空集团','CHYFLY ') WHERE description LIKE '%CHY 国际航空集团%'")
        db.execute("UPDATE partners SET description=REPLACE(description,'CHYFLY为','CHYFLY 为') WHERE description LIKE 'CHYFLY为%'")
        db.execute("UPDATE mail_settings SET sender_name='CHYFLY' WHERE sender_name='CHY国际航空集团'")
        db.commit()
    except Exception:
        pass


with app.app_context():
    init_db()
    _seed_site_defaults()
    try:
        _ensure_user_cids()
    except Exception:
        pass
    try:
        _backfill_badge_unlocks()
    except Exception:
        pass


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5001'))
    host = os.environ.get('HOST', '0.0.0.0')
    app.run(host=host, port=port, debug=False)
