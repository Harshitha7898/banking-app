from flask import Flask, render_template, request, redirect, session, flash, url_for, jsonify
from functools import wraps
from contextlib import contextmanager
import sqlite3
import hashlib
import os
import re
import logging
from datetime import datetime, timedelta

app = Flask(__name__)
# Use environment variable for secret key in production
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(32))
app.permanent_session_lifetime = timedelta(minutes=30)

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database manager
@contextmanager
def get_db():
    """Context manager for database connections"""
    # Use absolute path for database in production
    db_path = os.environ.get('DATABASE_PATH', 'database.db')
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Database error: {e}")
        raise
    finally:
        conn.close()

def hash_password(password: str, salt: str = None) -> tuple:
    """Hash password with salt"""
    if not salt:
        salt = os.urandom(32).hex()
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
    return salt, hashed.hex()

def verify_password(stored_salt: str, stored_hash: str, password: str) -> bool:
    """Verify password"""
    _, computed_hash = hash_password(password, stored_salt)
    return computed_hash == stored_hash

def init_database():
    """Initialize database with schema"""
    with get_db() as conn:
        cur = conn.cursor()
        
        # Users table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            balance INTEGER DEFAULT 1000 CHECK (balance >= 0),
            is_active BOOLEAN DEFAULT 1,
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
        """)
        
        # Transactions table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id TEXT UNIQUE NOT NULL,
            sender_id INTEGER,
            receiver_id INTEGER,
            sender_username TEXT NOT NULL,
            receiver_username TEXT NOT NULL,
            amount INTEGER NOT NULL CHECK (amount > 0),
            status TEXT DEFAULT 'completed',
            description TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (receiver_id) REFERENCES users(id)
        )
        """)
        
        # Create indexes
        cur.execute("CREATE INDEX IF NOT EXISTS idx_transactions_sender_id ON transactions(sender_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_transactions_receiver_id ON transactions(receiver_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_transactions_timestamp ON transactions(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")
        
        # Session tracking table
        cur.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            session_id TEXT UNIQUE,
            ip_address TEXT,
            user_agent TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_activity TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """)

# Initialize database
init_database()

# Login decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to continue', 'error')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register_page')
def register_page():
    return render_template('register.html')

@app.route('/register', methods=['POST'])
def register():
    username = request.form.get('username', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')
    confirm_password = request.form.get('confirm_password', '')
    
    errors = []
    
    if not username or not password or not email:
        errors.append("All fields are required")
    elif len(username) < 3 or len(username) > 20:
        errors.append("Username must be 3-20 characters")
    elif not re.match(r'^[a-zA-Z0-9_]+$', username):
        errors.append("Username can only contain letters, numbers, and underscores")
    elif not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        errors.append("Invalid email address")
    elif len(password) < 6:
        errors.append("Password must be at least 6 characters")
    elif password != confirm_password:
        errors.append("Passwords do not match")
    
    if errors:
        for error in errors:
            flash(error, 'error')
        return redirect(url_for('register_page'))
    
    salt, password_hash = hash_password(password)
    
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO users (username, email, salt, password_hash, balance) 
                VALUES (?, ?, ?, ?, 1000)
            """, (username, email, salt, password_hash))
            
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('home'))
    except sqlite3.IntegrityError as e:
        if 'username' in str(e):
            flash('Username already exists!', 'error')
        elif 'email' in str(e):
            flash('Email already registered!', 'error')
        else:
            flash('Registration failed. Please try again.', 'error')
        return redirect(url_for('register_page'))

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    remember = request.form.get('remember', False)
    
    if not username or not password:
        flash('Please enter both username and password', 'error')
        return redirect(url_for('home'))
    
    with get_db() as conn:
        cur = conn.cursor()
        
        # Check if account is locked
        cur.execute("""
            SELECT locked_until FROM users 
            WHERE username=? AND locked_until > CURRENT_TIMESTAMP
        """, (username,))
        locked = cur.fetchone()
        
        if locked:
            flash('Account is temporarily locked. Please try again later.', 'error')
            return redirect(url_for('home'))
        
        # Get user data
        cur.execute("""
            SELECT id, username, email, salt, password_hash, failed_login_attempts 
            FROM users WHERE username=? AND is_active=1
        """, (username,))
        user = cur.fetchone()
        
        if not user or not verify_password(user['salt'], user['password_hash'], password):
            # Increment failed attempts
            if user:
                new_attempts = user['failed_login_attempts'] + 1
                if new_attempts >= 5:
                    lock_until = datetime.now() + timedelta(minutes=15)
                    cur.execute("""
                        UPDATE users 
                        SET failed_login_attempts = ?, locked_until = ? 
                        WHERE id=?
                    """, (new_attempts, lock_until, user['id']))
                    flash('Too many failed attempts. Account locked for 15 minutes.', 'error')
                else:
                    cur.execute("""
                        UPDATE users SET failed_login_attempts = ? WHERE id=?
                    """, (new_attempts, user['id']))
                    flash('Invalid username or password', 'error')
            else:
                flash('Invalid username or password', 'error')
            return redirect(url_for('home'))
        
        # Reset failed attempts
        cur.execute("""
            UPDATE users 
            SET failed_login_attempts = 0, last_login = CURRENT_TIMESTAMP 
            WHERE id=?
        """, (user['id'],))
        
        # Set session
        session.permanent = remember
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['user_email'] = user['email']
        
        flash(f'Welcome back, {username}!', 'success')
        return redirect(url_for('dashboard'))

@app.route('/dashboard')
@login_required
def dashboard():
    with get_db() as conn:
        cur = conn.cursor()
        
        cur.execute("""
            SELECT username, email, balance, created_at, last_login 
            FROM users WHERE id=?
        """, (session['user_id'],))
        user = cur.fetchone()
        
        cur.execute("""
            SELECT 
                COUNT(*) as total_transactions,
                COALESCE(SUM(CASE WHEN sender_id = ? THEN amount ELSE 0 END), 0) as total_sent,
                COALESCE(SUM(CASE WHEN receiver_id = ? THEN amount ELSE 0 END), 0) as total_received
            FROM transactions 
            WHERE sender_id = ? OR receiver_id = ?
        """, (session['user_id'], session['user_id'], session['user_id'], session['user_id']))
        stats = cur.fetchone()
        
        page = request.args.get('page', 1, type=int)
        per_page = 10
        offset = (page - 1) * per_page
        
        cur.execute("""
            SELECT transaction_id, sender_username, receiver_username, 
                   amount, status, description, timestamp
            FROM transactions 
            WHERE sender_id = ? OR receiver_id = ? 
            ORDER BY timestamp DESC 
            LIMIT ? OFFSET ?
        """, (session['user_id'], session['user_id'], per_page, offset))
        transactions = cur.fetchall()
        
        cur.execute("""
            SELECT COUNT(*) as count FROM transactions 
            WHERE sender_id = ? OR receiver_id = ?
        """, (session['user_id'], session['user_id']))
        total_count = cur.fetchone()['count']
        
        return render_template(
            'dashboard.html',
            user=user,
            stats=stats,
            transactions=transactions,
            page=page,
            total_pages=(total_count + per_page - 1) // per_page if total_count > 0 else 1
        )

@app.route('/transfer_page')
@login_required
def transfer_page():
    return render_template('transfer.html')

@app.route('/transfer', methods=['POST'])
@login_required
def transfer():
    receiver_username = request.form.get('receiver', '').strip()
    amount_str = request.form.get('amount', '')
    description = request.form.get('description', '').strip()
    
    if not receiver_username or not amount_str:
        flash('Please fill all required fields', 'error')
        return redirect(url_for('transfer_page'))
    
    try:
        amount = int(amount_str)
        if amount <= 0 or amount > 100000:
            flash('Amount must be between 1 and 100,000', 'error')
            return redirect(url_for('transfer_page'))
    except ValueError:
        flash('Invalid amount', 'error')
        return redirect(url_for('transfer_page'))
    
    if receiver_username == session['username']:
        flash('Cannot transfer to yourself', 'error')
        return redirect(url_for('transfer_page'))
    
    with get_db() as conn:
        cur = conn.cursor()
        
        cur.execute("SELECT id, balance FROM users WHERE id=?", (session['user_id'],))
        sender = cur.fetchone()
        
        if not sender or sender['balance'] < amount:
            flash('Insufficient balance!', 'error')
            return redirect(url_for('transfer_page'))
        
        cur.execute("SELECT id, username FROM users WHERE username=? AND is_active=1", (receiver_username,))
        receiver = cur.fetchone()
        
        if not receiver:
            flash('Receiver not found!', 'error')
            return redirect(url_for('transfer_page'))
        
        transaction_id = f"TXN{datetime.now().strftime('%Y%m%d%H%M%S')}{os.urandom(4).hex()}"
        
        try:
            cur.execute("UPDATE users SET balance = balance - ? WHERE id=?", (amount, sender['id']))
            cur.execute("UPDATE users SET balance = balance + ? WHERE id=?", (amount, receiver['id']))
            cur.execute("""
                INSERT INTO transactions 
                (transaction_id, sender_id, receiver_id, sender_username, 
                 receiver_username, amount, description)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (transaction_id, sender['id'], receiver['id'], 
                  session['username'], receiver['username'], amount, description))
            
            flash(f'✅ Successfully transferred ₹{amount:,} to {receiver_username}!', 'success')
        except Exception as e:
            flash('Transaction failed. Please try again.', 'error')
            return redirect(url_for('transfer_page'))
    
    return redirect(url_for('dashboard'))

@app.route('/api/balance')
@login_required
def api_balance():
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT balance FROM users WHERE id=?", (session['user_id'],))
        balance = cur.fetchone()
        return jsonify({'balance': balance['balance'] if balance else 0})

@app.route('/profile')
@login_required
def profile():
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT username, email, balance, created_at, last_login
            FROM users WHERE id=?
        """, (session['user_id'],))
        user = cur.fetchone()
        return render_template('profile.html', user=user)

@app.route('/change_password', methods=['POST'])
@login_required
def change_password():
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')
    
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT salt, password_hash FROM users WHERE id=?", (session['user_id'],))
        user = cur.fetchone()
        
        if not user or not verify_password(user['salt'], user['password_hash'], current_password):
            flash('Current password is incorrect', 'error')
            return redirect(url_for('profile'))
        
        if len(new_password) < 6:
            flash('New password must be at least 6 characters', 'error')
            return redirect(url_for('profile'))
        
        if new_password != confirm_password:
            flash('New passwords do not match', 'error')
            return redirect(url_for('profile'))
        
        salt, password_hash = hash_password(new_password)
        cur.execute("UPDATE users SET salt=?, password_hash=? WHERE id=?", 
                   (salt, password_hash, session['user_id']))
        
        flash('Password changed successfully!', 'success')
        return redirect(url_for('profile'))

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))