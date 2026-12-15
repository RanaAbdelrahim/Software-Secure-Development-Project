# [F-006] FIXED: hmac and secrets imported (CSRF fix) -
# secrets generates the random CSRF token, and hmac.compare_digest
# compares tokens in constant time.
# [F-008] FIXED: threading and time imported (Rate Limiting fix) -
# time.monotonic() measures the request window, and threading.Lock
# keeps the in-memory hit counter safe across concurrent requests.
import hmac, os, secrets, sqlite3, threading, time
from functools import wraps
# [F-003] FIXED: send_file replaced by send_from_directory, and secure_filename imported (Path Traversal fix)
from flask import Flask, g, request, session, redirect, url_for, flash, jsonify, abort, send_from_directory, render_template_string, current_app
from werkzeug.utils import secure_filename
# [F-004] FIXED: Markup imported (XSS fix) to mark the already-rendered and auto-escaped body as safe HTML
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
</style></head><body>
<nav><a href="/dashboard">CyberRange</a><a href="/profile">Profile</a><a href="/logout">Logout</a></nav>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body|safe }}
</body></html>
"""

# ==========================================================
# [F-004] FIXED: XSS / TEMPLATE INJECTION (page helper)
# BEFORE (Vulnerable):
# def page(body, **kwargs):
#     return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))
# Page bodies were built with string concatenation / f-strings
# (e.g. "<h1>Team: "+t["name"]+"</h1>") and then rendered, so
# user-controlled data was inserted as raw HTML/Jinja code
# without any escaping.
#
# AFTER (Fixed):
# Every route now passes its data to the template as variables
# ({{ var }}), so Jinja2 auto-escaping neutralizes any HTML/JS.
# The already-rendered (escaped) body is wrapped in Markup() so
# it is not escaped a second time by the layout.
# ==========================================================
def page(body, **kwargs):
    return render_template_string(LAYOUT, body=Markup(render_template_string(body, **kwargs)))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
-- ==========================================================
-- [F-007] FIXED: DUPLICATE SCORING / RACE CONDITION (schema)
-- BEFORE (Vulnerable):
-- The solves table had no uniqueness rule, so the same team could
-- get several rows (and points) for the same challenge, for example
-- by sending many correct flag submissions at the same time.
--
-- AFTER (Fixed):
-- A UNIQUE index on (team_id, challenge_id) makes the database
-- itself guarantee "one solve per team per challenge", so even
-- simultaneous requests cannot both insert a row. Legacy duplicate
-- rows are deleted first (keeping the earliest one) so that the
-- index can be created.
-- ==========================================================
DELETE FROM solves WHERE id NOT IN (SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_solves_team_challenge ON solves(team_id, challenge_id);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn: conn.close()

def setup():
    conn = db()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin","admin@cyberrange.local","AdminPass!2026","admin"),
            ("maya","maya@cyberrange.local","MayaPass!2026","player"),
            ("omar","omar@cyberrange.local","OmarPass!2026","player"),
            ("sara","sara@cyberrange.local","SaraPass!2026","author")
        ]
        for u,e,p,r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u,e,generate_password_hash(p),r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title,cat,desc,pts,flag,hint,pub in [
            ("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1),
            ("Hidden in Plain Sight","Forensics","Download the evidence bundle and inspect its metadata.",150,"flag{metadata_matters}","Look beyond the visible file contents.",1),
            ("Team Spirit","Web","A challenge about team membership and access boundaries.",200,"flag{teams_need_boundaries}","Compare the UI with what the server enforces.",0),
            ("The Scorekeeper","Business Logic","One successful solve should count once.",250,"flag{one_solve_one_score}","Think about simultaneous requests.",0)
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title,cat,desc,pts,generate_password_hash(flag),hint,pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
        conn.commit()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"): return redirect("/login")
            row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
            if not row or row["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

# ==========================================================
# [F-008] FIXED: MISSING RATE LIMITING (helpers)
# BEFORE (Vulnerable):
# No limit existed on /login or /submit/<id>, so an attacker could
# send unlimited password guesses (brute force / credential
# stuffing) and unlimited flag guesses against any challenge.
#
# AFTER (Fixed):
# A small in-memory sliding-window rate limiter was added.
# RATE_LIMITS defines (max_requests, window_in_seconds) per bucket:
# "flag" = 10 attempts per 60 s, "login" = 10 attempts per 300 s.
# rate_limit_exceeded(bucket, key) drops hits older than the window,
# returns True when the limit is reached, otherwise records the hit
# and returns False. A threading.Lock protects the shared dict, and
# reset_rate_limits() clears it (useful for tests).
# New imports: threading and time.
# ==========================================================
RATE_LIMITS={"flag":(10,60),"login":(10,300)}
_rate_hits={}
_rate_lock=threading.Lock()

def reset_rate_limits():
    with _rate_lock: _rate_hits.clear()

def rate_limit_exceeded(bucket, key):
    limit,window=RATE_LIMITS[bucket]; now=time.monotonic()
    with _rate_lock:
        hits=[t for t in _rate_hits.get((bucket,key),[]) if now-t<window]
        if len(hits)>=limit:
            _rate_hits[(bucket,key)]=hits
            return True
        hits.append(now); _rate_hits[(bucket,key)]=hits
        return False

# ==========================================================
# [F-005] FIXED: BROKEN ACCESS CONTROL ON UNPUBLISHED CHALLENGES (helpers)
# BEFORE (Vulnerable):
# Challenges were fetched directly by id with no is_published check:
#     c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
#     if not c: abort(404)
# Any logged-in player could open, submit flags to, or read through
# the API the unpublished (hidden) challenges just by guessing the id.
#
# AFTER (Fixed):
# New helpers were added: current_role() / is_staff() identify
# admin/author users, and visible_challenge() returns 404 for an
# unpublished challenge unless the user is staff. All routes that
# fetch a challenge now go through visible_challenge().
# No new imports were needed (abort is already imported).
# ==========================================================
def current_role():
    row=db().execute("SELECT role FROM users WHERE id=?",(session.get("user_id"),)).fetchone()
    return row["role"] if row else None

def is_staff():
    return current_role() in ("admin","author")

def visible_challenge(challenge_id):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c or (not c["is_published"] and not is_staff()):
        abort(404)
    return c

@app.before_request
def initialize():
    setup()

# ==========================================================
# [F-006] FIXED: CROSS-SITE REQUEST FORGERY (CSRF) - token helpers
# A random per-session CSRF token is generated with
# secrets.token_urlsafe() and stored in the session
# (get_csrf_token). csrf_field() returns a hidden <input> that
# carries this token, and both helpers are registered as Jinja
# globals so every form can include {{ csrf_field() }}.
# New imports: hmac and secrets.
# ==========================================================
def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"]=secrets.token_urlsafe(32)
    return session["csrf_token"]

def csrf_field():
    return Markup('<input type="hidden" name="csrf_token" value="%s">' % get_csrf_token())

app.jinja_env.globals["csrf_token"]=get_csrf_token
app.jinja_env.globals["csrf_field"]=csrf_field

# ==========================================================
# [F-006] FIXED: CSRF VALIDATION ON ALL STATE-CHANGING REQUESTS
# BEFORE (Vulnerable):
# No check existed, so any cross-site POST was accepted.
#
# AFTER (Fixed):
# This global before_request hook runs for every POST / PUT /
# PATCH / DELETE request. The token sent in the form field
# (csrf_token) or in the X-CSRF-Token header must match the one
# stored in the session. The comparison uses hmac.compare_digest
# (constant time). A missing or wrong token aborts with 400.
# Because the check is global, it also protects routes that have
# no HTML form of their own (/team/join, /manage/announcement).
# ==========================================================
@app.before_request
def csrf_protect():
    if request.method in ("POST","PUT","PATCH","DELETE"):
        sent=request.form.get("csrf_token") or request.headers.get("X-CSRF-Token","")
        expected=session.get("csrf_token","")
        if not expected or not sent or not hmac.compare_digest(sent,expected):
            abort(400,"Missing or invalid CSRF token.")

@app.route("/")
def index():
    return redirect("/dashboard" if session.get("user_id") else "/login")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Username or password does not meet requirements.")
            return redirect("/register")
        try:
            cur=db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username,email,generate_password_hash(password)))
            db().commit()
            session["user_id"]=cur.lastrowid
            return redirect("/dashboard")
        except Exception:
            flash("Registration failed.")
            return redirect("/register")
    # [F-006] FIXED: CSRF token added to the registration form
    # ({{ csrf_field() }}) so the POST passes csrf_protect().
    return page("""<h1>Create player account</h1><form method=post>{{ csrf_field() }}
      Username<input name=username><Email><input name=email><label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")

        # ==========================================================
        # [F-008] FIXED: MISSING RATE LIMITING ON LOGIN
        # BEFORE (Vulnerable):
        # There was no limit on login attempts, so an attacker could
        # brute-force passwords for any account without being slowed down.
        #
        # AFTER (Fixed):
        # Each (client IP, identity) pair is limited to 10 attempts per
        # 300 seconds through rate_limit_exceeded("login", ...). When the
        # limit is reached the request is rejected with HTTP 429
        # (Too Many Requests) before the database is even queried.
        # ==========================================================
        if rate_limit_exceeded("login",(request.remote_addr,identity.lower())):
            abort(429)

        # ==========================================================
        # SECURITY FIX 1: SQL INJECTION IN LOGIN
        # BEFORE (Vulnerable):
        # sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
        # user = db().execute(sql).fetchone()
        #
        # AFTER (Fixed):
        # Parameterized query separates user input from SQL commands.
        # User input is treated as data, not executable SQL.
        # ==========================================================
        user=db().execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identity, identity)
        ).fetchone()

        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]
            session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")

    # [F-006] FIXED: CSRF token added to the login form
    # ({{ csrf_field() }}) so the POST passes csrf_protect().
    return page("""<h1>Sign in to CyberRange</h1><form method=post>{{ csrf_field() }}
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      <p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>
      <a href=/register>Register</a>""")

@app.route("/logout")
def logout():
    session.pop("user_id",None)
    return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns=db().execute("SELECT announcements.*,users.username author FROM announcements JOIN users ON users.id=announcements.author_id ORDER BY announcements.id DESC").fetchall()
    me=db().execute("SELECT username FROM users WHERE id=?",(session["user_id"],)).fetchone()

    # ==========================================================
    # [F-004] FIXED: XSS IN DASHBOARD
    # BEFORE (Vulnerable):
    # body="<h1>CyberRange Operations Hub</h1><p>Welcome, "+str(session.get("user_id"))+"</p>"
    # for c in comps:
    #     body+=f"<div class=card><h2>{c['name']}</h2><p>{c['description']}</p>..."
    # for a in anns:
    #     body+=f"<div class=card><h3>{a['title']}</h3><div>{a['body']}</div>..."
    # return page(body)
    #
    # AFTER (Fixed):
    # Data is passed to the template (comps, anns, me) and rendered
    # with {{ }}, so Jinja2 auto-escaping blocks injected scripts
    # (e.g. in an announcement title/body).
    # ==========================================================
    return page("""<h1>CyberRange Operations Hub</h1><p>Welcome, {{me.username if me else ''}}</p>
      {% for c in comps %}<div class=card><h2>{{c.name}}</h2><p>{{c.description}}</p>
        <a href=/competition/{{c.id}}>Open competition</a> <a href=/leaderboard/{{c.id}}>Leaderboard</a></div>{% endfor %}
      {% for a in anns %}<div class=card><h3>{{a.title}}</h3><div>{{a.body}}</div><small>By {{a.author}}</small></div>{% endfor %}""",
      comps=comps, anns=anns, me=me)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
    if not comp: abort(404)

    # ==========================================================
    # [F-005] FIXED: UNPUBLISHED CHALLENGES LISTED TO PLAYERS
    # BEFORE (Vulnerable):
    # rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(cid,)).fetchall()
    # Hidden challenges were shown to every player in the list.
    #
    # AFTER (Fixed):
    # The query adds (is_published=1 OR ?) where ? is is_staff().
    # Players only see published challenges; staff see all of them.
    # ==========================================================
    rows=db().execute("SELECT * FROM challenges WHERE competition_id=? AND (is_published=1 OR ?)",
                      (cid, int(is_staff()))).fetchall()

    # ==========================================================
    # [F-004] FIXED: XSS IN COMPETITION PAGE
    # BEFORE (Vulnerable):
    # body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"
    # for c in rows:
    #     body+=f"<div class=card><h3>{c['title']}</h3>..."
    # return page(body)
    #
    # AFTER (Fixed):
    # Data is passed as template variables and rendered with {{ }}
    # (auto-escaped) instead of being concatenated into HTML.
    # ==========================================================
    return page("""<h1>{{comp.name}}</h1><p>{{comp.description}}</p>
      {% for c in rows %}<div class=card><h3>{{c.title}}</h3><p>{{c.category}} · {{c.points}} points</p><p>{{c.description}}</p>
        <a href=/challenge/{{c.id}}>Open challenge</a></div>{% endfor %}""", comp=comp, rows=rows)

@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    # ==========================================================
    # [F-005] FIXED: DIRECT ACCESS TO UNPUBLISHED CHALLENGE PAGE
    # BEFORE (Vulnerable):
    # c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    # if not c: abort(404)
    #
    # AFTER (Fixed):
    # visible_challenge() returns 404 if the challenge is unpublished
    # and the user is not an admin/author.
    # ==========================================================
    c=visible_challenge(challenge_id)

    # ==========================================================
    # [F-004] FIXED: STORED XSS IN CHALLENGE DESCRIPTION
    # BEFORE (Vulnerable):
    # <div class=card>{{c.description|safe}}</div>
    # The |safe filter disabled escaping, so an author could store a
    # <script> in the description and run it in every player's browser.
    #
    # AFTER (Fixed):
    # The |safe filter was removed, so the description is
    # auto-escaped by Jinja2.
    # ==========================================================
    # [F-006] FIXED: CSRF token added to the flag submission form
    # ({{ csrf_field() }}) so a malicious site cannot submit flags
    # on behalf of a logged-in player.
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
      <div class=card>{{c.description}}</div>
      <details><summary>Hint</summary><p>{{c.hint}}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}">{{ csrf_field() }}<label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

# [F-006] FIXED: this POST route is now protected by the global
# csrf_protect() hook (the form in /challenge/<id> sends the token).
@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    # ==========================================================
    # [F-008] FIXED: MISSING RATE LIMITING ON FLAG SUBMISSION
    # BEFORE (Vulnerable):
    # There was no limit on flag attempts, so a player could script
    # unlimited guesses (brute-forcing flags) or flood the endpoint
    # with simultaneous requests.
    #
    # AFTER (Fixed):
    # Each (user, challenge) pair is limited to 10 submissions per
    # 60 seconds through rate_limit_exceeded("flag", ...). When the
    # limit is reached the request is rejected with HTTP 429
    # (Too Many Requests) before the flag is checked.
    # ==========================================================
    if rate_limit_exceeded("flag",(session["user_id"],challenge_id)):
        abort(429)

    conn=db()

    # ==========================================================
    # [F-005] FIXED: FLAG SUBMISSION TO UNPUBLISHED CHALLENGES
    # BEFORE (Vulnerable):
    # c=conn.execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    # if not c: abort(404)
    # Players could submit flags (and earn points) for hidden challenges.
    #
    # AFTER (Fixed):
    # The challenge is loaded through visible_challenge(), so hidden
    # challenges return 404 for non-staff users.
    # ==========================================================
    c=visible_challenge(challenge_id)
    team=conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",(session["user_id"],)).fetchone()
    if not team:
        flash("Join a team first.")
        return redirect(f"/challenge/{challenge_id}")
    flag=request.form.get("flag","").strip()
    correct=check_password_hash(c["flag_hash"],flag)
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"],team["id"],challenge_id,flag[:250],int(correct)))
    if correct:
        # ==========================================================
        # [F-007] FIXED: DUPLICATE SCORING / RACE CONDITION IN FLAG SUBMISSION
        # BEFORE (Vulnerable):
        # conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
        #              (team["id"],challenge_id,c["points"]))
        # flash("Correct flag! Points added.")
        # Every correct submission inserted a new row in solves, so
        # sending the same correct flag many times at once (simultaneous
        # requests) awarded the points to the team multiple times.
        #
        # AFTER (Fixed):
        # The insert now uses INSERT OR IGNORE together with the UNIQUE
        # index ux_solves_team_challenge (team_id, challenge_id) created
        # in the SCHEMA. Only the first insert succeeds; any duplicate is
        # ignored by the database itself. cur.rowcount tells us if a row
        # was really inserted (1) or ignored (0), so the points are only
        # announced once. No new imports were needed.
        # ==========================================================
        cur=conn.execute("INSERT OR IGNORE INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                         (team["id"],challenge_id,c["points"]))
        flash("Correct flag! Points added." if cur.rowcount==1 else "Correct, but your team already solved this challenge.")
    else:
        flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")

@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows=db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY score DESC""").fetchall()

    # ==========================================================
    # [F-004] FIXED: XSS IN LEADERBOARD
    # BEFORE (Vulnerable):
    # "".join(f"<tr><td>{r['name']}</td><td>{r['score']}</td></tr>" for r in rows)
    # concatenated into the HTML string (team names unescaped).
    #
    # AFTER (Fixed):
    # Team names are rendered via {{ r.name }} (auto-escaped).
    # ==========================================================
    return page("""<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>
      {% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.score}}</td></tr>{% endfor %}</table>""", rows=rows)

@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t: abort(404)
    members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()

    # ==========================================================
    # [F-004] FIXED: XSS / TEMPLATE INJECTION IN TEAM PAGE
    # BEFORE (Vulnerable):
    # page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" ...
    # The team name and usernames were concatenated directly into
    # the template string.
    #
    # AFTER (Fixed):
    # t and members are passed as variables and rendered with
    # {{ }} (auto-escaped).
    # ==========================================================
    return page("""<h1>Team: {{t.name}}</h1><ul>{% for m in members %}<li>{{m.username}} — {{m.member_role}}</li>{% endfor %}</ul>
      <a href=/api/team/{{t.id}}/activity>Activity API</a>""", t=t, members=members)

# [F-006] FIXED: this POST route (join team) is now protected by the
# global csrf_protect() hook, so a malicious site can no longer force
# a logged-in user to join a team.
@app.route("/team/join",methods=["POST"])
@login_required
def join_team():
    team_id=request.form.get("team_id",type=int)
    code=request.form.get("invite_code","")
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t or t["invite_code"]!=code:
        flash("Invalid invite.")
        return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",(team_id,session["user_id"]))
    db().commit()
    return redirect(f"/team/{team_id}")

@app.route("/profile",methods=["GET","POST"])
@login_required
def profile():
    if request.method=="POST":

        # ==========================================================
        # SECURITY FIX 3: PRIVILEGE ESCALATION
        # BEFORE (Vulnerable):
        # role=request.form.get("role")
        # email=request.form.get("email","")
        # if role:
        #     db().execute("UPDATE users SET role=? WHERE id=?",
        #                  (role,session["user_id"]))
        #
        # AFTER (Fixed):
        # Removed the role field from user-controlled input.
        # Users can no longer modify their own roles or privileges.
        # Only authorized administrators should manage user roles.
        # ==========================================================

        email=request.form.get("email","").strip()

        # SECURITY FIX:
        # Update only the email field.
        # The role field is excluded from the UPDATE query
        # to prevent unauthorized privilege modification.
        db().execute(
            "UPDATE users SET email=? WHERE id=?",
            (email,session["user_id"])
        )
        db().commit()
        flash("Profile updated.")
        return redirect("/profile")

    u=db().execute(
        "SELECT * FROM users WHERE id=?",
        (session["user_id"],)
    ).fetchone()

    # SECURITY FIX:
    # Display the user's role as read-only text instead of
    # an editable input field.
    # This prevents users from attempting to change their role
    # through the profile form.
    # [F-006] FIXED: CSRF token added to the profile form
    # ({{ csrf_field() }}) so a malicious site cannot change the
    # user's email through a forged request.
    return page("""<h1>Profile</h1><form method=post>{{ csrf_field() }}<label>Email</label><input name=email value="{{u.email}}">
      <p class=muted>Role: {{u.role}}</p><button>Save</button></form>""",u=u)

@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    # ==========================================================
    # [F-003] FIXED: PATH TRAVERSAL IN CHALLENGE FILE DOWNLOAD
    # BEFORE (Vulnerable):
    # path=os.path.join(app.config["UPLOAD_FOLDER"],filename)
    # if not os.path.exists(path): abort(404)
    # return send_file(path,as_attachment=True)
    #
    # AFTER (Fixed):
    # The requested filename must exist in the challenges table,
    # and the file is served with send_from_directory, which
    # blocks any path that escapes the uploads folder
    # (e.g. ../../etc/passwd).
    # ==========================================================
    if not db().execute("SELECT 1 FROM challenges WHERE file_name=?",(filename,)).fetchone():
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"],filename,as_attachment=True)

@app.route("/search")
@login_required
def search():
    q=request.args.get("q","")

    # ==========================================================
    # SECURITY FIX 2: SQL INJECTION IN SEARCH
    # BEFORE (Vulnerable):
    # sql = f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
    # rows = db().execute(sql).fetchall()
    #
    # AFTER (Fixed):
    # The LIKE pattern is passed as a separate parameter.
    # This prevents user input from modifying the SQL query structure.
    # ==========================================================
    like=f"%{q}%"

    # ==========================================================
    # [F-005] FIXED: SEARCH LEAKING UNPUBLISHED CHALLENGES
    # BEFORE (Vulnerable):
    # "SELECT id,title,category,points FROM challenges WHERE (title LIKE ? OR category LIKE ?)"
    # Search results included hidden challenges (titles, categories, points).
    #
    # AFTER (Fixed):
    # The query adds AND (is_published=1 OR ?) where ? is is_staff(),
    # so only staff can find unpublished challenges through search.
    # ==========================================================
    rows=db().execute(
        "SELECT id,title,category,points FROM challenges WHERE (title LIKE ? OR category LIKE ?) AND (is_published=1 OR ?)",
        (like, like, int(is_staff()))
    ).fetchall()

    # ==========================================================
    # [F-004] FIXED: REFLECTED XSS IN SEARCH
    # BEFORE (Vulnerable):
    # page("<h1>Search</h1><form><input name=q value='"+q+"'>...")
    # The query was concatenated into the page, so an attacker could
    # break out of the attribute and inject script via /search?q=...
    #
    # AFTER (Fixed):
    # q and rows are passed as template variables and rendered with
    # {{ q }} / {{ r.title }} (auto-escaped).
    # ==========================================================
    return page("""<h1>Search</h1><form><input name=q value="{{q}}"><button>Search</button></form>
      <ul>{% for r in rows %}<li><a href=/challenge/{{r.id}}>{{r.title}}</a></li>{% endfor %}</ul>""", q=q, rows=rows)

@app.route("/manage")
@role_required("admin","author")
def manage():
    rows=db().execute("SELECT * FROM challenges").fetchall()

    # ==========================================================
    # [F-004] FIXED: XSS IN MANAGE PAGE
    # BEFORE (Vulnerable):
    # "".join(f"<li>{r['title']} · {r['points']} points</li>" for r in rows)
    # concatenated challenge titles into the HTML string.
    #
    # AFTER (Fixed):
    # Titles are rendered via {{ r.title }} (auto-escaped).
    # ==========================================================
    return page("""<h1>Challenge Management</h1><a href=/manage/new>New challenge</a>
      <ul>{% for r in rows %}<li>{{r.title}} · {{r.points}} points</li>{% endfor %}</ul>""", rows=rows)

@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file")
        filename=None
        if f and f.filename:
            # ==========================================================
            # [F-003] FIXED: PATH TRAVERSAL IN FILE UPLOAD
            # BEFORE (Vulnerable):
            # filename=f.filename
            # f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
            #
            # AFTER (Fixed):
            # secure_filename() strips directory components and dangerous
            # characters, so the file can only be saved inside the
            # uploads folder.
            # ==========================================================
            filename=secure_filename(f.filename)
            if not filename:
                abort(400)
            f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
          (request.form.get("title"),request.form.get("category"),request.form.get("description"),
           request.form.get("points",100,type=int),generate_password_hash(request.form.get("flag","")),
           request.form.get("hint"),filename))
        db().commit()
        return redirect("/manage")
    # [F-006] FIXED: CSRF token added to the new challenge form
    # ({{ csrf_field() }}) so a malicious site cannot create
    # challenges / upload files through an admin or author's session.
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>{{ csrf_field() }}
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")

# [F-006] FIXED: this POST route (announcements) is now protected by
# the global csrf_protect() hook, so a malicious site can no longer
# post announcements through an admin or author's session.
@app.route("/manage/announcement",methods=["POST"])
@role_required("admin","author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"],request.form.get("title",""),request.form.get("body","")))
    db().commit()
    return redirect("/dashboard")

@app.route("/api/me")
@login_required
def api_me():
    u=db().execute("SELECT id,username,email,role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return jsonify(dict(u))

@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    # ==========================================================
    # [F-005] FIXED: API EXPOSING UNPUBLISHED CHALLENGES AND FLAG HASH
    # BEFORE (Vulnerable):
    # c=db().execute("SELECT * FROM challenges WHERE id=?",(cid,)).fetchone()
    # if not c: abort(404)
    # return jsonify(dict(c))
    # The API returned every column (including flag_hash) for any
    # challenge id, even unpublished ones.
    #
    # AFTER (Fixed):
    # The challenge is loaded through visible_challenge() (404 for
    # hidden challenges), and only a whitelist of safe fields is
    # returned, so flag_hash is never exposed.
    # ==========================================================
    c=visible_challenge(cid)
    public=("id","competition_id","title","category","description","points","hint","file_name","is_published")
    return jsonify({k: c[k] for k in public})

@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    rows=db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context():
        setup()
    app.run(host="127.0.0.1",port=5000,debug=True)