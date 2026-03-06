from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash, send_file
import sqlite3, hashlib, os, secrets, io
from datetime import datetime, date, timedelta
from functools import wraps
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
DB_PATH = os.path.join(os.path.dirname(__file__), 'bloodbank.db')

MAX_ACCOUNTS = 10

# ── Blood compatibility map ───────────────────────────────────────────────────
# can_donate_to[blood_type] = list of compatible recipient types
CAN_DONATE_TO = {
    'O-':  ['O-','O+','A-','A+','B-','B+','AB-','AB+'],
    'O+':  ['O+','A+','B+','AB+'],
    'A-':  ['A-','A+','AB-','AB+'],
    'A+':  ['A+','AB+'],
    'B-':  ['B-','B+','AB-','AB+'],
    'B+':  ['B+','AB+'],
    'AB-': ['AB-','AB+'],
    'AB+': ['AB+'],
}
CAN_RECEIVE_FROM = {
    'O-':  ['O-'],
    'O+':  ['O-','O+'],
    'A-':  ['O-','A-'],
    'A+':  ['O-','O+','A-','A+'],
    'B-':  ['O-','B-'],
    'B+':  ['O-','O+','B-','B+'],
    'AB-': ['O-','A-','B-','AB-'],
    'AB+': ['O-','O+','A-','A+','B-','B+','AB-','AB+'],
}

# ── DB helpers ────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_pw(pw): return hashlib.sha256(pw.encode()).hexdigest()

def init_db():
    conn = get_db(); c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'donor',
        blood_type TEXT,
        phone TEXT,
        address TEXT,
        date_of_birth TEXT,
        gender TEXT,
        facility_name TEXT,
        facility_address TEXT,
        is_active INTEGER DEFAULT 1,
        email_verified INTEGER DEFAULT 0,
        verify_token TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS blood_inventory (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        blood_type TEXT UNIQUE NOT NULL,
        units REAL NOT NULL DEFAULT 0,
        expiry_date TEXT,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS donations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        donor_id INTEGER,
        donor_name TEXT,
        blood_type TEXT NOT NULL,
        units REAL NOT NULL DEFAULT 1,
        donation_date TEXT NOT NULL,
        next_eligible_date TEXT,
        status TEXT DEFAULT 'pending',
        notes TEXT,
        processed_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(donor_id) REFERENCES users(id),
        FOREIGN KEY(processed_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS blood_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        requester_id INTEGER,
        patient_name TEXT NOT NULL,
        blood_type TEXT NOT NULL,
        units REAL NOT NULL,
        urgency TEXT DEFAULT 'normal',
        hospital TEXT,
        reason TEXT,
        status TEXT DEFAULT 'pending',
        fulfilled_date TEXT,
        notes TEXT,
        processed_by INTEGER,
        compatibility_note TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(requester_id) REFERENCES users(id),
        FOREIGN KEY(processed_by) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS appointments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        appointment_type TEXT NOT NULL,
        scheduled_date TEXT NOT NULL,
        scheduled_time TEXT,
        status TEXT DEFAULT 'scheduled',
        notes TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS login_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        email TEXT,
        full_name TEXT,
        ip_address TEXT,
        user_agent TEXT,
        status TEXT DEFAULT 'success',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS email_verifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        token TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    # Ensure inventory rows for all blood types (0 units)
    for bt in ['A+','A-','B+','B-','AB+','AB-','O+','O-']:
        c.execute("INSERT OR IGNORE INTO blood_inventory(blood_type,units) VALUES(?,0)", (bt,))
    conn.commit(); conn.close()

def log_login(user_id, email, full_name, ip, ua, status='success'):
    conn = get_db()
    conn.execute("INSERT INTO login_logs(user_id,email,full_name,ip_address,user_agent,status) VALUES(?,?,?,?,?,?)",
                 (user_id, email, full_name, ip, ua, status))
    conn.commit(); conn.close()

def count_accounts():
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close(); return n

# ── Auth decorators ────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def d(*a,**kw):
        if 'user_id' not in session: return redirect(url_for('login'))
        return f(*a,**kw)
    return d

def admin_required(f):
    @wraps(f)
    def d(*a,**kw):
        if 'user_id' not in session: return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Admin access required.','error'); return redirect(url_for('dashboard'))
        return f(*a,**kw)
    return d

# ── Auth routes ────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email','').strip().lower()
        pw    = request.form.get('password','')
        ip    = request.remote_addr
        ua    = request.headers.get('User-Agent','')
        conn  = get_db()
        user  = conn.execute("SELECT * FROM users WHERE email=? AND is_active=1", (email,)).fetchone()
        conn.close()
        if not user or user['password'] != hash_pw(pw):
            log_login(user['id'] if user else None, email, user['full_name'] if user else '—', ip, ua, 'failed')
            flash('Invalid email or password.','error')
            return render_template('login.html')
        if not user['email_verified']:
            flash('Please verify your email before logging in. Check your verification link below.','error')
            return render_template('login.html', pending_email=email)
        session.update({'user_id':user['id'],'role':user['role'],'name':user['full_name'],
                        'blood_type':user['blood_type'],'facility':user['facility_name']})
        log_login(user['id'], email, user['full_name'], ip, ua, 'success')
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/resend_verify', methods=['POST'])
def resend_verify():
    email = request.form.get('email','').strip().lower()
    conn = get_db()
    token_row = conn.execute(
        "SELECT * FROM email_verifications WHERE email=? AND used=0 ORDER BY created_at DESC LIMIT 1", (email,)).fetchone()
    conn.close()
    if token_row:
        flash(f'Verification link: <a href="{url_for("verify_email", token=token_row["token"], _external=True)}" style="color:#C8102E;font-weight:700;">Click here to verify your email</a>','info')
    else:
        flash('No pending verification found. Please register again.','error')
    return redirect(url_for('login'))

@app.route('/register', methods=['GET','POST'])
def register():
    if count_accounts() >= MAX_ACCOUNTS:
        flash(f'Account limit ({MAX_ACCOUNTS}) reached. No new accounts can be created.','error')
        return redirect(url_for('login'))
    if request.method == 'POST':
        data = {k: request.form.get(k,'').strip() for k in
                ['full_name','email','password','confirm_password','role','blood_type',
                 'phone','address','date_of_birth','gender','facility_name','facility_address']}
        data['email'] = data['email'].lower()
        if data['password'] != data['confirm_password']:
            flash('Passwords do not match.','error'); return render_template('register.html', data=data)
        if len(data['password']) < 8:
            flash('Password must be at least 8 characters.','error'); return render_template('register.html', data=data)
        if data['role'] == 'admin' and not data['facility_name']:
            flash('Facility name is required for admin accounts.','error'); return render_template('register.html', data=data)
        if count_accounts() >= MAX_ACCOUNTS:
            flash(f'Account limit ({MAX_ACCOUNTS}) reached.','error'); return redirect(url_for('login'))
        conn = get_db()
        if conn.execute("SELECT id FROM users WHERE email=?", (data['email'],)).fetchone():
            flash('Email already registered.','error'); conn.close(); return render_template('register.html', data=data)
        token = secrets.token_urlsafe(32)
        expires = (datetime.utcnow() + timedelta(hours=24)).isoformat()
        conn.execute("""INSERT INTO users(full_name,email,password,role,blood_type,phone,address,
                        date_of_birth,gender,facility_name,facility_address,email_verified,verify_token)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?)""",
                     (data['full_name'],data['email'],hash_pw(data['password']),data['role'],
                      data['blood_type'],data['phone'],data['address'],data['date_of_birth'],
                      data['gender'],data['facility_name'],data['facility_address'],token))
        conn.execute("INSERT INTO email_verifications(email,token,expires_at) VALUES(?,?,?)",
                     (data['email'],token,expires))
        conn.commit(); conn.close()
        verify_url = url_for('verify_email', token=token, _external=True)
        flash(f'Account created! Please verify your email: <a href="{verify_url}" style="color:#C8102E;font-weight:700;text-decoration:underline;">Click here to verify →</a>','success')
        return redirect(url_for('login'))
    return render_template('register.html', data={}, remaining=MAX_ACCOUNTS - count_accounts())

@app.route('/verify/<token>')
def verify_email(token):
    conn = get_db()
    row = conn.execute("SELECT * FROM email_verifications WHERE token=? AND used=0", (token,)).fetchone()
    if not row:
        conn.close(); flash('Invalid or expired verification link.','error'); return redirect(url_for('login'))
    if datetime.fromisoformat(row['expires_at']) < datetime.utcnow():
        conn.close(); flash('Verification link expired. Please register again.','error'); return redirect(url_for('login'))
    conn.execute("UPDATE users SET email_verified=1, verify_token=NULL WHERE email=?", (row['email'],))
    conn.execute("UPDATE email_verifications SET used=1 WHERE token=?", (token,))
    conn.commit(); conn.close()
    flash('Email verified! You can now log in.','success')
    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    session.clear(); return redirect(url_for('login'))

# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    inventory = conn.execute("SELECT * FROM blood_inventory ORDER BY blood_type").fetchall()
    today = date.today().isoformat()
    if session['role'] == 'admin':
        stats = {
            'total_users': conn.execute("SELECT COUNT(*) FROM users WHERE role='donor'").fetchone()[0],
            'total_donations': conn.execute("SELECT COUNT(*) FROM donations").fetchone()[0],
            'pending_requests': conn.execute("SELECT COUNT(*) FROM blood_requests WHERE status='pending'").fetchone()[0],
            'today_donations': conn.execute("SELECT COUNT(*) FROM donations WHERE donation_date=?", (today,)).fetchone()[0],
            'critical_stocks': conn.execute("SELECT COUNT(*) FROM blood_inventory WHERE units < 10 AND units > 0").fetchone()[0],
            'empty_stocks': conn.execute("SELECT COUNT(*) FROM blood_inventory WHERE units = 0").fetchone()[0],
            'total_accounts': count_accounts(),
        }
        recent_donations = conn.execute(
            "SELECT d.*, u.full_name FROM donations d LEFT JOIN users u ON d.donor_id=u.id ORDER BY d.created_at DESC LIMIT 8").fetchall()
        recent_requests = conn.execute(
            "SELECT r.*, u.full_name FROM blood_requests r LEFT JOIN users u ON r.requester_id=u.id ORDER BY r.created_at DESC LIMIT 8").fetchall()
        inv_json = [dict(r) for r in inventory]
        conn.close()
        return render_template('admin_dashboard.html', inventory=inventory, inv_json=inv_json,
                               stats=stats, recent_donations=recent_donations, recent_requests=recent_requests)
    else:
        uid = session['user_id']
        my_donations = conn.execute("SELECT * FROM donations WHERE donor_id=? ORDER BY donation_date DESC LIMIT 5",(uid,)).fetchall()
        my_requests  = conn.execute("SELECT * FROM blood_requests WHERE requester_id=? ORDER BY created_at DESC LIMIT 5",(uid,)).fetchall()
        my_apts      = conn.execute("SELECT * FROM appointments WHERE user_id=? AND scheduled_date>=? ORDER BY scheduled_date LIMIT 5",(uid,today)).fetchall()
        total_donated= conn.execute("SELECT SUM(units) FROM donations WHERE donor_id=? AND status='approved'",(uid,)).fetchone()[0] or 0
        user         = conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
        # Compatibility info
        compat_donate = CAN_DONATE_TO.get(user['blood_type'], []) if user['blood_type'] else []
        compat_receive= CAN_RECEIVE_FROM.get(user['blood_type'], []) if user['blood_type'] else []
        conn.close()
        return render_template('user_dashboard.html', inventory=inventory, my_donations=my_donations,
                               my_requests=my_requests, my_appointments=my_apts,
                               total_donated=total_donated, compat_donate=compat_donate,
                               compat_receive=compat_receive, user=user)

# ── Inventory (admin) ──────────────────────────────────────────────────────────
@app.route('/inventory')
@admin_required
def inventory():
    conn = get_db()
    inv = conn.execute("SELECT * FROM blood_inventory ORDER BY blood_type").fetchall()
    conn.close()
    return render_template('inventory.html', inventory=inv)

@app.route('/inventory/update', methods=['POST'])
@admin_required
def update_inventory():
    bt     = request.form.get('blood_type')
    action = request.form.get('action')
    units  = float(request.form.get('units',0))
    expiry = request.form.get('expiry_date','')
    conn   = get_db()
    if action == 'add':
        conn.execute("UPDATE blood_inventory SET units=units+?,expiry_date=?,updated_at=CURRENT_TIMESTAMP WHERE blood_type=?",(units,expiry,bt))
    else:
        conn.execute("UPDATE blood_inventory SET units=?,expiry_date=?,updated_at=CURRENT_TIMESTAMP WHERE blood_type=?",(units,expiry,bt))
    conn.commit(); conn.close()
    flash(f'Inventory updated for {bt}.','success')
    return redirect(url_for('inventory'))

# ── Donations ──────────────────────────────────────────────────────────────────
@app.route('/donations')
@login_required
def donations():
    conn = get_db()
    if session['role']=='admin':
        rows = conn.execute("SELECT d.*,u.full_name as user_name FROM donations d LEFT JOIN users u ON d.donor_id=u.id ORDER BY d.created_at DESC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM donations WHERE donor_id=? ORDER BY created_at DESC",(session['user_id'],)).fetchall()
    conn.close()
    return render_template('donations.html', donations=rows, is_admin=session['role']=='admin')

@app.route('/donations/new', methods=['GET','POST'])
@login_required
def new_donation():
    if request.method=='POST':
        uid    = session['user_id']
        bt     = request.form.get('blood_type')
        units  = float(request.form.get('units',1))
        ddate  = request.form.get('donation_date')
        notes  = request.form.get('notes','')
        next_e = (datetime.strptime(ddate,'%Y-%m-%d')+timedelta(days=56)).strftime('%Y-%m-%d')
        conn   = get_db()
        # Check if donor is currently eligible (last approved donation within 56 days)
        last = conn.execute("SELECT donation_date FROM donations WHERE donor_id=? AND status='approved' ORDER BY donation_date DESC LIMIT 1",(uid,)).fetchone()
        if last:
            last_date = datetime.strptime(last['donation_date'],'%Y-%m-%d')
            req_date  = datetime.strptime(ddate,'%Y-%m-%d')
            if (req_date - last_date).days < 56:
                eligible_on = (last_date+timedelta(days=56)).strftime('%Y-%m-%d')
                flash(f'Not yet eligible to donate. Next eligible date: {eligible_on}','error')
                conn.close(); return redirect(url_for('new_donation'))
        conn.execute("INSERT INTO donations(donor_id,donor_name,blood_type,units,donation_date,next_eligible_date,notes,status) VALUES(?,?,?,?,?,?,?,'pending')",
                     (uid,session['name'],bt,units,ddate,next_e,notes))
        conn.commit(); conn.close()
        flash('Donation submitted for approval!','success')
        return redirect(url_for('donations'))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?",(session['user_id'],)).fetchone()
    conn.close()
    compat = CAN_DONATE_TO.get(user['blood_type'], []) if user['blood_type'] else []
    return render_template('new_donation.html', user=user, today=date.today().isoformat(), compat=compat)

@app.route('/donations/<int:did>/approve', methods=['POST'])
@admin_required
def approve_donation(did):
    conn = get_db()
    don  = conn.execute("SELECT * FROM donations WHERE id=?",(did,)).fetchone()
    if don:
        conn.execute("UPDATE donations SET status='approved',processed_by=? WHERE id=?",(session['user_id'],did))
        conn.execute("UPDATE blood_inventory SET units=units+?,updated_at=CURRENT_TIMESTAMP WHERE blood_type=?",(don['units'],don['blood_type']))
        conn.commit()
    conn.close()
    flash('Donation approved and inventory updated.','success')
    return redirect(url_for('donations'))

@app.route('/donations/<int:did>/reject', methods=['POST'])
@admin_required
def reject_donation(did):
    conn = get_db()
    conn.execute("UPDATE donations SET status='rejected',processed_by=? WHERE id=?",(session['user_id'],did))
    conn.commit(); conn.close()
    flash('Donation rejected.','info')
    return redirect(url_for('donations'))

# ── Blood Requests ─────────────────────────────────────────────────────────────
@app.route('/requests')
@login_required
def blood_requests():
    conn = get_db()
    if session['role']=='admin':
        rows = conn.execute("""SELECT r.*,u.full_name as user_name FROM blood_requests r
            LEFT JOIN users u ON r.requester_id=u.id
            ORDER BY CASE r.urgency WHEN 'critical' THEN 1 WHEN 'urgent' THEN 2 ELSE 3 END, r.created_at DESC""").fetchall()
    else:
        rows = conn.execute("SELECT * FROM blood_requests WHERE requester_id=? ORDER BY created_at DESC",(session['user_id'],)).fetchall()
    conn.close()
    return render_template('requests.html', requests=rows, is_admin=session['role']=='admin')

@app.route('/requests/new', methods=['GET','POST'])
@login_required
def new_request():
    if request.method=='POST':
        uid  = session['user_id']
        data = {k:request.form.get(k,'') for k in ['patient_name','blood_type','patient_blood_type','units','urgency','hospital','reason']}
        # Compatibility check
        compat_note = ''
        if data['patient_blood_type'] and data['blood_type']:
            compatible = CAN_RECEIVE_FROM.get(data['patient_blood_type'], [])
            if data['blood_type'] not in compatible:
                compat_note = f"⚠️ WARNING: {data['blood_type']} is NOT compatible with patient type {data['patient_blood_type']}. Compatible types: {', '.join(compatible)}"
                flash(compat_note,'error')
                # Still allow submission but note incompatibility
        conn = get_db()
        conn.execute("""INSERT INTO blood_requests(requester_id,patient_name,blood_type,units,urgency,hospital,reason,status,compatibility_note)
                        VALUES(?,?,?,?,?,?,?,'pending',?)""",
                     (uid,data['patient_name'],data['blood_type'],float(data['units']),
                      data['urgency'],data['hospital'],data['reason'],compat_note))
        conn.commit(); conn.close()
        if not compat_note:
            flash('Blood request submitted!','success')
        return redirect(url_for('blood_requests'))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?",(session['user_id'],)).fetchone()
    conn.close()
    compat_receive = CAN_RECEIVE_FROM.get(user['blood_type'],[]) if user['blood_type'] else []
    return render_template('new_request.html', user=user,
                           compat_map=CAN_RECEIVE_FROM, compat_receive=compat_receive)

@app.route('/requests/<int:rid>/fulfill', methods=['POST'])
@admin_required
def fulfill_request(rid):
    conn = get_db()
    req  = conn.execute("SELECT * FROM blood_requests WHERE id=?",(rid,)).fetchone()
    if req:
        inv = conn.execute("SELECT units FROM blood_inventory WHERE blood_type=?",(req['blood_type'],)).fetchone()
        if inv and inv['units'] >= req['units']:
            conn.execute("UPDATE blood_requests SET status='fulfilled',fulfilled_date=?,processed_by=? WHERE id=?",
                         (date.today().isoformat(),session['user_id'],rid))
            conn.execute("UPDATE blood_inventory SET units=units-?,updated_at=CURRENT_TIMESTAMP WHERE blood_type=?",
                         (req['units'],req['blood_type']))
            conn.commit()
            flash('Request fulfilled and inventory updated.','success')
        else:
            flash(f'Insufficient stock for {req["blood_type"]}.','error')
    conn.close()
    return redirect(url_for('blood_requests'))

@app.route('/requests/<int:rid>/reject', methods=['POST'])
@admin_required
def reject_request(rid):
    notes = request.form.get('notes','')
    conn  = get_db()
    conn.execute("UPDATE blood_requests SET status='rejected',notes=?,processed_by=? WHERE id=?",(notes,session['user_id'],rid))
    conn.commit(); conn.close()
    flash('Request rejected.','info')
    return redirect(url_for('blood_requests'))

# ── Appointments ───────────────────────────────────────────────────────────────
@app.route('/appointments')
@login_required
def appointments():
    conn = get_db()
    if session['role']=='admin':
        rows = conn.execute("SELECT a.*,u.full_name,u.blood_type FROM appointments a LEFT JOIN users u ON a.user_id=u.id ORDER BY a.scheduled_date,a.scheduled_time").fetchall()
    else:
        rows = conn.execute("SELECT * FROM appointments WHERE user_id=? ORDER BY scheduled_date",(session['user_id'],)).fetchall()
    conn.close()
    return render_template('appointments.html', appointments=rows, is_admin=session['role']=='admin', today=date.today().isoformat())

@app.route('/appointments/new', methods=['GET','POST'])
@login_required
def new_appointment():
    if request.method=='POST':
        uid = session['user_id']
        conn = get_db()
        conn.execute("INSERT INTO appointments(user_id,appointment_type,scheduled_date,scheduled_time,notes) VALUES(?,?,?,?,?)",
                     (uid,request.form.get('appointment_type'),request.form.get('scheduled_date'),
                      request.form.get('scheduled_time'),request.form.get('notes','')))
        conn.commit(); conn.close()
        flash('Appointment scheduled!','success')
        return redirect(url_for('appointments'))
    return render_template('new_appointment.html', today=date.today().isoformat())

@app.route('/appointments/<int:aid>/update', methods=['POST'])
@admin_required
def update_appointment(aid):
    conn = get_db()
    conn.execute("UPDATE appointments SET status=? WHERE id=?",(request.form.get('status'),aid))
    conn.commit(); conn.close()
    flash('Appointment updated.','success')
    return redirect(url_for('appointments'))

# ── Users (admin) ──────────────────────────────────────────────────────────────
@app.route('/users')
@admin_required
def users():
    conn = get_db()
    all_users = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    return render_template('users.html', users=all_users, total=count_accounts(), max_accounts=MAX_ACCOUNTS)

@app.route('/users/<int:uid>/toggle', methods=['POST'])
@admin_required
def toggle_user(uid):
    conn = get_db()
    u = conn.execute("SELECT is_active FROM users WHERE id=?",(uid,)).fetchone()
    conn.execute("UPDATE users SET is_active=? WHERE id=?",(0 if u['is_active'] else 1,uid))
    conn.commit(); conn.close()
    flash('User status updated.','success')
    return redirect(url_for('users'))

# ── Profile ────────────────────────────────────────────────────────────────────
@app.route('/profile', methods=['GET','POST'])
@login_required
def profile():
    uid  = session['user_id']
    conn = get_db()
    if request.method=='POST':
        data = {k:request.form.get(k,'').strip() for k in ['full_name','phone','address','date_of_birth','gender','blood_type']}
        conn.execute("UPDATE users SET full_name=?,phone=?,address=?,date_of_birth=?,gender=?,blood_type=? WHERE id=?",
                     (data['full_name'],data['phone'],data['address'],data['date_of_birth'],data['gender'],data['blood_type'],uid))
        new_pw = request.form.get('new_password','')
        if new_pw and len(new_pw)>=8:
            conn.execute("UPDATE users SET password=? WHERE id=?",(hash_pw(new_pw),uid))
        conn.commit(); session['name']=data['full_name']; session['blood_type']=data['blood_type']
        flash('Profile updated!','success')
    user   = conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
    dcount = conn.execute("SELECT COUNT(*) FROM donations WHERE donor_id=? AND status='approved'",(uid,)).fetchone()[0]
    conn.close()
    compat_donate  = CAN_DONATE_TO.get(user['blood_type'],[]) if user['blood_type'] else []
    compat_receive = CAN_RECEIVE_FROM.get(user['blood_type'],[]) if user['blood_type'] else []
    return render_template('profile.html', user=user, donation_count=dcount,
                           compat_donate=compat_donate, compat_receive=compat_receive)

# ── Login Logs (admin) ─────────────────────────────────────────────────────────
@app.route('/login_logs')
@admin_required
def login_logs():
    conn = get_db()
    logs = conn.execute("SELECT * FROM login_logs ORDER BY created_at DESC LIMIT 200").fetchall()
    conn.close()
    return render_template('login_logs.html', logs=logs)

# ── Reports (admin) ────────────────────────────────────────────────────────────
@app.route('/reports')
@admin_required
def reports():
    conn = get_db()
    monthly   = conn.execute("SELECT strftime('%Y-%m',donation_date) as month,COUNT(*) as count,SUM(units) as total_units FROM donations WHERE status='approved' GROUP BY month ORDER BY month DESC LIMIT 12").fetchall()
    blood_dist= conn.execute("SELECT blood_type,SUM(units) as total FROM donations WHERE status='approved' GROUP BY blood_type").fetchall()
    top_donors= conn.execute("SELECT u.full_name,u.blood_type,COUNT(d.id) as count,SUM(d.units) as total FROM donations d JOIN users u ON d.donor_id=u.id WHERE d.status='approved' GROUP BY d.donor_id ORDER BY total DESC LIMIT 5").fetchall()
    expiring  = conn.execute("SELECT * FROM blood_inventory WHERE expiry_date <= date('now','+14 days') AND units>0 ORDER BY expiry_date").fetchall()
    activity  = conn.execute("SELECT l.* FROM login_logs l ORDER BY l.created_at DESC LIMIT 20").fetchall()
    transfusion_count = conn.execute("SELECT COUNT(*) FROM blood_requests WHERE status='fulfilled'").fetchone()[0]
    conn.close()
    return render_template('reports.html', monthly=[dict(r) for r in monthly],
                           blood_dist=[dict(r) for r in blood_dist],
                           transfusion_count=transfusion_count, top_donors=top_donors,
                           expiring=expiring, activity=activity)

# ── PDF Export ─────────────────────────────────────────────────────────────────
def make_pdf_header(story, styles, title, subtitle=''):
    """Shared PDF header builder"""
    title_style = ParagraphStyle('Title', parent=styles['Normal'],
        fontSize=22, fontName='Helvetica-Bold', textColor=colors.HexColor('#C8102E'),
        alignment=TA_CENTER, spaceAfter=4)
    sub_style = ParagraphStyle('Sub', parent=styles['Normal'],
        fontSize=11, textColor=colors.HexColor('#6B7280'), alignment=TA_CENTER, spaceAfter=2)
    date_style = ParagraphStyle('Date', parent=styles['Normal'],
        fontSize=9, textColor=colors.HexColor('#9CA3AF'), alignment=TA_CENTER, spaceAfter=16)
    story.append(Paragraph('🩸 HemoCore Blood Bank', title_style))
    story.append(Paragraph(title, ParagraphStyle('T2', parent=styles['Normal'],
        fontSize=14, fontName='Helvetica-Bold', alignment=TA_CENTER, spaceAfter=4)))
    if subtitle: story.append(Paragraph(subtitle, sub_style))
    story.append(Paragraph(f'Generated: {datetime.now().strftime("%B %d, %Y %H:%M")}', date_style))
    story.append(HRFlowable(width='100%', thickness=1.5, color=colors.HexColor('#C8102E'), spaceAfter=14))

@app.route('/reports/pdf')
@admin_required
def export_reports_pdf():
    conn = get_db()
    inventory  = conn.execute("SELECT * FROM blood_inventory ORDER BY blood_type").fetchall()
    donations  = conn.execute("SELECT d.*,u.full_name FROM donations d LEFT JOIN users u ON d.donor_id=u.id ORDER BY d.created_at DESC").fetchall()
    requests_  = conn.execute("SELECT r.*,u.full_name FROM blood_requests r LEFT JOIN users u ON r.requester_id=u.id ORDER BY r.created_at DESC").fetchall()
    top_donors = conn.execute("SELECT u.full_name,u.blood_type,COUNT(d.id) as count,SUM(d.units) as total FROM donations d JOIN users u ON d.donor_id=u.id WHERE d.status='approved' GROUP BY d.donor_id ORDER BY total DESC").fetchall()
    expiring   = conn.execute("SELECT * FROM blood_inventory WHERE expiry_date <= date('now','+14 days') AND units>0 ORDER BY expiry_date").fetchall()
    users_list = conn.execute("SELECT * FROM users ORDER BY created_at").fetchall()
    conn.close()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.5*cm, rightMargin=1.5*cm,
                             topMargin=1.5*cm, bottomMargin=1.5*cm)
    styles = getSampleStyleSheet()
    story  = []

    def section(title):
        story.append(Spacer(1, 14))
        story.append(Paragraph(title, ParagraphStyle('SH', parent=styles['Normal'],
            fontSize=12, fontName='Helvetica-Bold', textColor=colors.HexColor('#C8102E'),
            borderPad=4, spaceAfter=6)))
        story.append(HRFlowable(width='100%', thickness=0.5, color=colors.HexColor('#FECACA'), spaceAfter=8))

    def styled_table(data, col_widths=None):
        t = Table(data, colWidths=col_widths, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#C8102E')),
            ('TEXTCOLOR',  (0,0), (-1,0), colors.white),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,0), 9),
            ('ALIGN',      (0,0), (-1,0), 'CENTER'),
            ('FONTSIZE',   (0,1), (-1,-1), 8),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#FEF2F2')]),
            ('GRID',       (0,0), (-1,-1), 0.3, colors.HexColor('#FECACA')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING',   (0,0), (-1,-1), 6),
        ]))
        return t

    make_pdf_header(story, styles, 'Full Blood Bank Report',
                    f'Facility: {session.get("facility","HemoCore Facility")}')

    # Summary
    total_units = sum(i['units'] for i in inventory)
    total_don   = len(donations)
    approved    = sum(1 for d in donations if d['status']=='approved')
    fulfilled   = sum(1 for r in requests_ if r['status']=='fulfilled')
    section('Summary Statistics')
    summary_data = [['Metric','Value'],
        ['Total Blood Units in Stock', f'{total_units:.1f}'],
        ['Total Donations', str(total_don)],
        ['Approved Donations', str(approved)],
        ['Blood Requests', str(len(requests_))],
        ['Fulfilled Requests', str(fulfilled)],
        ['Registered Accounts', str(len(users_list))],
        ['Expiring Stock (14 days)', str(len(expiring))],
    ]
    story.append(styled_table(summary_data, [9*cm, 6*cm]))

    # Inventory
    section('Blood Inventory')
    inv_data = [['Blood Type','Units','Expiry Date','Status']]
    for i in inventory:
        status = 'Empty' if i['units']==0 else ('Critical' if i['units']<10 else ('Low' if i['units']<25 else 'Adequate'))
        inv_data.append([i['blood_type'], f"{i['units']:.1f}", i['expiry_date'] or '—', status])
    story.append(styled_table(inv_data))

    # Top Donors
    if top_donors:
        section('Top Donors')
        td_data = [['Donor Name','Blood Type','# Donations','Total Units']]
        for d in top_donors:
            td_data.append([d['full_name'], d['blood_type'] or '—', str(d['count']), f"{d['total']:.1f}"])
        story.append(styled_table(td_data))

    # Expiring
    if expiring:
        section('⚠ Stock Expiring Within 14 Days')
        exp_data = [['Blood Type','Units','Expiry Date']]
        for e in expiring:
            exp_data.append([e['blood_type'], f"{e['units']:.1f}", e['expiry_date']])
        story.append(styled_table(exp_data))

    # Recent Donations
    section('Donation Records')
    don_data = [['ID','Donor','Blood Type','Units','Date','Status']]
    for d in donations[:30]:
        don_data.append([f"#{d['id']}", d['full_name'] or d['donor_name'] or '—',
                         d['blood_type'], f"{d['units']:.1f}", d['donation_date'], d['status'].upper()])
    story.append(styled_table(don_data, [1.2*cm, 4*cm, 2*cm, 1.8*cm, 2.5*cm, 2.5*cm]))

    # Blood Requests
    section('Blood Requests')
    req_data = [['ID','Patient','Blood Type','Units','Urgency','Status']]
    for r in requests_[:30]:
        req_data.append([f"#{r['id']}", r['patient_name'], r['blood_type'],
                         f"{r['units']:.1f}", r['urgency'].upper(), r['status'].upper()])
    story.append(styled_table(req_data, [1.2*cm, 4*cm, 2*cm, 1.8*cm, 2.5*cm, 2.5*cm]))

    doc.build(story)
    buf.seek(0)
    return send_file(buf, mimetype='application/pdf',
                     download_name=f'hemocore_report_{date.today().isoformat()}.pdf', as_attachment=True)

@app.route('/donations/pdf')
@login_required
def export_donation_history_pdf():
    uid  = session['user_id']
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
    donations = conn.execute("SELECT * FROM donations WHERE donor_id=? ORDER BY donation_date DESC",(uid,)).fetchall()
    conn.close()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.5*cm, rightMargin=1.5*cm,
                             topMargin=1.5*cm, bottomMargin=1.5*cm)
    styles = getSampleStyleSheet()
    story  = []

    make_pdf_header(story, styles, 'Donor Donation History',
                    f'Donor: {user["full_name"]}  |  Blood Type: {user["blood_type"] or "—"}')

    # Donor details
    story.append(Spacer(1,8))
    info_data = [
        ['Full Name', user['full_name'], 'Blood Type', user['blood_type'] or '—'],
        ['Email', user['email'], 'Phone', user['phone'] or '—'],
        ['Gender', user['gender'] or '—', 'Date of Birth', user['date_of_birth'] or '—'],
    ]
    t = Table(info_data, colWidths=[3*cm,6*cm,3*cm,5*cm])
    t.setStyle(TableStyle([
        ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONTNAME', (2,0), (2,-1), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#FEF2F2')),
        ('BACKGROUND', (2,0), (2,-1), colors.HexColor('#FEF2F2')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 6),
        ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#FECACA')),
    ]))
    story.append(t)
    story.append(Spacer(1,14))

    # Compatibility
    compat_donate  = ', '.join(CAN_DONATE_TO.get(user['blood_type'],[]))  if user['blood_type'] else '—'
    compat_receive = ', '.join(CAN_RECEIVE_FROM.get(user['blood_type'],[])) if user['blood_type'] else '—'
    story.append(Paragraph('Blood Compatibility', ParagraphStyle('BH', parent=styles['Normal'],
        fontSize=11, fontName='Helvetica-Bold', textColor=colors.HexColor('#C8102E'), spaceAfter=6)))
    compat_data = [['Can Donate To', compat_donate], ['Can Receive From', compat_receive]]
    ct = Table(compat_data, colWidths=[5*cm, 12*cm])
    ct.setStyle(TableStyle([
        ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#FEF2F2')),
        ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#FECACA')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(ct)
    story.append(Spacer(1,14))
    story.append(HRFlowable(width='100%', thickness=0.5, color=colors.HexColor('#FECACA'), spaceAfter=8))

    # Stats
    approved = [d for d in donations if d['status']=='approved']
    total_u  = sum(d['units'] for d in approved)
    story.append(Paragraph(f'Total Approved Donations: {len(approved)}  |  Total Units: {total_u:.1f}',
        ParagraphStyle('S', parent=styles['Normal'], fontSize=10, fontName='Helvetica-Bold',
                       textColor=colors.HexColor('#374151'), spaceAfter=12)))

    if donations:
        don_data = [['#','Blood Type','Units','Donation Date','Next Eligible','Status','Notes']]
        for d in donations:
            don_data.append([f"#{d['id']}", d['blood_type'], f"{d['units']:.1f}",
                             d['donation_date'], d['next_eligible_date'] or '—',
                             d['status'].upper(), (d['notes'] or '—')[:30]])
        t2 = Table(don_data, colWidths=[1*cm,2*cm,1.5*cm,2.8*cm,2.8*cm,2.2*cm,4.7*cm], repeatRows=1)
        t2.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#C8102E')),
            ('TEXTCOLOR',  (0,0), (-1,0), colors.white),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,-1), 8),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#FEF2F2')]),
            ('GRID',       (0,0), (-1,-1), 0.3, colors.HexColor('#FECACA')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING',   (0,0), (-1,-1), 5),
        ]))
        story.append(t2)
    else:
        story.append(Paragraph('No donations recorded yet.', styles['Normal']))

    doc.build(story)
    buf.seek(0)
    return send_file(buf, mimetype='application/pdf',
                     download_name=f'donation_history_{user["full_name"].replace(" ","_")}_{date.today().isoformat()}.pdf',
                     as_attachment=True)

# ── API ────────────────────────────────────────────────────────────────────────
@app.route('/api/compatibility/<blood_type>')
@login_required
def api_compatibility(blood_type):
    return jsonify({
        'blood_type': blood_type,
        'can_donate_to': CAN_DONATE_TO.get(blood_type,[]),
        'can_receive_from': CAN_RECEIVE_FROM.get(blood_type,[])
    })

@app.route('/api/inventory')
@login_required
def api_inventory():
    conn = get_db()
    inv = conn.execute("SELECT blood_type,units FROM blood_inventory ORDER BY blood_type").fetchall()
    conn.close()
    return jsonify([dict(r) for r in inv])

if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
