#!/usr/bin/env python3
"""
SheMart - Simplified Security-Focused E-commerce Platform
Core Features: Authentication, Authorization, Input Validation, Session Management
"""

import sqlite3
import hashlib
import json
import re
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from functools import wraps
import os
import secrets
import bleach
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'shemart_fixed_secret_key_2024_do_not_use_in_production')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=30)
app.config['SESSION_COOKIE_SECURE'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# File upload configuration
ALLOWED_IMAGE_EXTENSIONS = {'jpg', 'jpeg', 'png', 'gif', 'webp'}
MAX_IMAGE_SIZE = 5 * 1024 * 1024  # 5MB
MAX_REVIEW_IMAGES = 5
REVIEW_IMAGES_FOLDER = os.path.join('static', 'review_images')

# Security configuration
MAX_LOGIN_ATTEMPTS = 5  # Maximum failed login attempts before account lock
LOGIN_ATTEMPT_RESET_TIME = timedelta(minutes=15)  # Reserved for future automatic unlock policy (currently unused)

# Ensure upload folders exist
os.makedirs(REVIEW_IMAGES_FOLDER, exist_ok=True)

def allowed_image_file(filename):
    """Check if file has allowed image extension"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS

# Security Headers
@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    # Allow fonts and styles from CDNs
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "img-src 'self' data:; "
        "script-src 'self' 'unsafe-inline'"
    )
    return response

# Simple CSRF protection
@app.context_processor
def csrf_token():
    """Generate CSRF token for templates"""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return dict(csrf_token=lambda: session['csrf_token'])

def verify_csrf_token():
    """Verify CSRF token from request"""
    if request.method == 'POST':
        token = None
        if request.is_json:
            token = request.headers.get('X-CSRFToken')
        else:
            token = request.form.get('csrf_token')
        
        session_token = session.get('csrf_token')
        if not token or not session_token or token != session_token:
            return False
    return True


# SECURITY FUNCTIONS

def get_db_connection():
    """Secure database connection"""
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')  # Enable foreign key constraints
    return conn

def hash_password(password):
    """Hash password using Werkzeug's secure pbkdf2:sha256 algorithm"""
    # Werkzeug's generate_password_hash uses pbkdf2:sha256 with salt by default
    # This is production-ready and secure (used by Flask itself)
    return generate_password_hash(password, method='pbkdf2:sha256', salt_length=16)

def verify_password(stored_password, provided_password):
    """Verify password against stored hash"""
    try:
        # Handle legacy SHA-256 passwords for backward compatibility
        if ':' in stored_password and len(stored_password) == 97:  # Old SHA-256:salt format
            password_hash, salt = stored_password.split(':')
            return password_hash == hashlib.sha256((provided_password + salt).encode()).hexdigest()
        
        # Verify Werkzeug password hash (pbkdf2:sha256)
        return check_password_hash(stored_password, provided_password)
    except Exception as e:
        print(f"Password verification error: {e}")
        return False

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r'[A-Za-z]', password):
        return False, "Password must contain at least one letter"
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one number"
    return True, "Password is valid"

def sanitize_input(text):
    """Basic input sanitization"""
    if not text:
        return ""
    # Remove potential XSS characters
    text = re.sub(r'[<>"\']', '', str(text))
    return text.strip()

def sanitize_review_html(text):
    """Sanitize HTML content for reviews - allows safe formatting tags"""
    if not text:
        return ""
    
    # Define allowed HTML tags for rich text formatting
    allowed_tags = [
        'b', 'i', 'u', 'strong', 'em', 'br',
        'ul', 'ol', 'li', 'p'
    ]
    
    # Define allowed attributes (none for security)
    allowed_attributes = {}
    
    # Clean the HTML, allowing only safe tags
    cleaned_html = bleach.clean(
        text,
        tags=allowed_tags,
        attributes=allowed_attributes,
        strip=True  # Strip disallowed tags instead of escaping
    )
    
    return cleaned_html.strip()

def log_security_event(user_id, event_type, details, ip_address):
    """Log security-related events"""
    try:
        conn = get_db_connection()
        conn.execute("""
            INSERT INTO security_logs (user_id, event_type, details, ip_address, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, event_type, json.dumps(details), ip_address, datetime.now()))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Security logging error: {e}")

def log_audit_event(admin_id, action_type, target_type, target_id, details, ip_address):
    """Log admin audit events"""
    try:
        conn = get_db_connection()
        conn.execute("""
            INSERT INTO audit_logs (admin_id, action_type, target_type, target_id, details, ip_address, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (admin_id, action_type, target_type, target_id, json.dumps(details), ip_address, datetime.now()))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Audit logging error: {e}")


# AUTHENTICATION DECORATORS

def login_required(f):
    """Decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'success': False, 'message': 'Please login to continue shopping'}), 401
        return f(*args, **kwargs)
    return decorated_function

def role_required(role):
    """Decorator to require specific role"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return jsonify({'success': False, 'message': 'You have to login to purchase'}), 401
            if session.get('user_role') != role:
                return jsonify({'success': False, 'message': 'Insufficient permissions'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def admin_required(f):
    """Decorator to require admin role"""
    return role_required('admin')(f)

def seller_required(f):
    """Decorator to require seller or admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'success': False, 'message': 'You have to login to purchase'}), 401
        if session.get('user_role') not in ['seller', 'admin']:
            return jsonify({'success': False, 'message': 'Seller access required'}), 403
        return f(*args, **kwargs)
    return decorated_function


# ROUTES - PUBLIC

@app.route('/')
def home():
    """Home page with featured products"""
    conn = get_db_connection()
    # Get 3 random active products from specified list for featured section
    allowed_products = ['Pink Bow Heels', 'Cupcake Bag', 'Sweet Perfume', 'Heart Mirror', 'Heart Candle', 'Classic Watch', 'Flower Bow Cup']
    featured_products = conn.execute('''
        SELECT id, name, price, category, image_url, stock_quantity as stock 
        FROM products 
        WHERE is_active = 1 AND stock_quantity > 0 AND name IN (?, ?, ?, ?, ?, ?, ?)
        ORDER BY RANDOM() 
        LIMIT 3
    ''', tuple(allowed_products)).fetchall()
    conn.close()
    return render_template('index.html', featured_products=featured_products)

@app.route('/login')
def login():
    """Login page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register')
def register():
    """Register page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('register.html')

@app.route('/verify-email')
def verify_email():
    """Email verification page"""
    # Check if there's a pending registration
    if 'pending_registration' not in session:
        flash('No pending verification. Please register first.', 'error')
        return redirect('/register')
    
    pending = session['pending_registration']
    
    # Check if verification has expired
    expires_at = datetime.fromisoformat(pending['expires_at'])
    if datetime.now() > expires_at:
        session.pop('pending_registration', None)
        flash('Verification code expired. Please register again.', 'error')
        return redirect('/register')
    
    return render_template('verify_email.html', 
                         email=pending['email'],
                         verification_code=pending['verification_code'])

@app.route('/products')
def products():
    """Products catalog page"""
    return render_template('products.html')

@app.route('/product/<int:product_id>')
def product_detail(product_id):
    """Product detail page"""
    try:
        conn = get_db_connection()
        product = conn.execute("""
            SELECT p.*, u.first_name || ' ' || u.last_name as seller_name
            FROM products p
            LEFT JOIN users u ON p.seller_id = u.id
            WHERE p.id = ? AND p.is_active = TRUE
        """, (product_id,)).fetchone()
        conn.close()
        
        if not product:
            flash('Product not found', 'error')
            return redirect('/products')
            
        return render_template('product_detail.html', product=product)
    except Exception as e:
        flash('Error loading product details', 'error')
        return redirect('/products')


# ROUTES - AUTHENTICATED

@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard - redirects based on role"""
    role = session.get('user_role')
    if role == 'admin':
        return redirect('/admin/dashboard')
    elif role == 'seller':
        return redirect('/seller/dashboard')
    else:
        return redirect('/customer/dashboard')

@app.route('/profile')
@login_required
def profile():
    """User profile page"""
    user_id = session.get('user_id')
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    return render_template('profile.html', user=user)

@app.route('/api/profile/update', methods=['POST'])
@login_required
def api_profile_update():
    """Update user profile"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        user_id = session.get('user_id')
        
        name = data.get('name', '').strip()
        email = data.get('email', '').strip()
        
        if not name or len(name) < 2:
            return jsonify({'success': False, 'message': 'Name must be at least 2 characters'}), 400
        
        if not validate_email(email):
            return jsonify({'success': False, 'message': 'Invalid email address'}), 400
        
        # Split name into first and last name
        name_parts = name.split(' ', 1)
        first_name = name_parts[0]
        last_name = name_parts[1] if len(name_parts) > 1 else ''
        
        conn = get_db_connection()
        
        # Check if email is already taken by another user
        existing = conn.execute('SELECT id FROM users WHERE email = ? AND id != ?', (email, user_id)).fetchone()
        if existing:
            conn.close()
            return jsonify({'success': False, 'message': 'Email already in use'}), 400
        
        # Update user profile
        conn.execute('UPDATE users SET first_name = ?, last_name = ?, email = ? WHERE id = ?', 
                    (first_name, last_name, email, user_id))
        conn.commit()
        conn.close()
        
        # Update session
        session['user_name'] = name
        
        return jsonify({'success': True, 'message': 'Profile updated successfully'})
        
    except Exception as e:
        print(f"Profile update error: {e}")
        return jsonify({'success': False, 'message': 'Failed to update profile'}), 500

@app.route('/api/profile/change-password', methods=['POST'])
@login_required
def api_profile_change_password():
    """Change user password"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        user_id = session.get('user_id')
        
        current_password = data.get('currentPassword', '')
        new_password = data.get('newPassword', '')
        
        if not current_password or not new_password:
            return jsonify({'success': False, 'message': 'All fields are required'}), 400
        
        if len(new_password) < 8:
            return jsonify({'success': False, 'message': 'New password must be at least 8 characters'}), 400
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        
        if not user:
            conn.close()
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Verify current password using the stored password (hash:salt format)
        if not verify_password(user['password'], current_password):
            conn.close()
            return jsonify({'success': False, 'message': 'Current password is incorrect'}), 400
        
        # Generate new hash:salt for new password (hash_password generates its own salt)
        new_password_combined = hash_password(new_password)
        
        # Update password in database
        conn.execute('UPDATE users SET password = ? WHERE id = ?', 
                    (new_password_combined, user_id))
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Password changed successfully'})
        
    except Exception as e:
        print(f"Password change error: {e}")
        return jsonify({'success': False, 'message': 'Failed to change password'}), 500

@app.route('/api/user/become-seller', methods=['POST'])
@login_required
def api_become_seller():
    """Allow customer to upgrade to seller role"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        user_id = session.get('user_id')
        current_role = session.get('user_role')
        
        # Only customers can become sellers
        if current_role != 'customer':
            return jsonify({'success': False, 'message': 'Only customers can become sellers'}), 400
        
        conn = get_db_connection()
        
        # Update user role to seller
        conn.execute('UPDATE users SET user_role = ? WHERE id = ?', ('seller', user_id))
        conn.commit()
        conn.close()
        
        # Update session
        session['user_role'] = 'seller'
        
        # Log the role change
        log_security_event(user_id, 'role_upgraded', 
                         {'old_role': 'customer', 'new_role': 'seller'}, 
                         request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Successfully upgraded to seller account'
        })
        
    except Exception as e:
        print(f"Become seller error: {e}")
        return jsonify({'success': False, 'message': 'Failed to upgrade account'}), 500

@app.route('/cart')
@login_required
def cart():
    """Shopping cart page"""
    # Admins should not shop - they manage the platform
    if session.get('user_role') == 'admin':
        flash('Admins cannot shop. Please create a customer account to make purchases.', 'error')
        return redirect('/admin/dashboard')
    return render_template('cart.html')

@app.route('/wishlist')
@login_required
def wishlist():
    """Wishlist page"""
    # Admins should not shop - they manage the platform
    if session.get('user_role') == 'admin':
        flash('Admins cannot use wishlist. Please create a customer account to make purchases.', 'error')
        return redirect('/admin/dashboard')
    return render_template('wishlist.html')

@app.route('/checkout')
@login_required
def checkout():
    """Checkout page"""
    # Admins should not shop - they manage the platform
    if session.get('user_role') == 'admin':
        flash('Admins cannot checkout. Please create a customer account to make purchases.', 'error')
        return redirect('/admin/dashboard')
    return render_template('checkout.html')

@app.route('/customer/dashboard')
@login_required
def customer_dashboard():
    """Customer dashboard"""
    user_id = session.get('user_id')
    
    # Get customer stats
    conn = get_db_connection()
    
    stats = {
        'total_orders': 0,
        'pending_orders': 0,
        'total_spent': 0.0,
        'total_reviews': 0
    }
    
    recent_orders = []
    cart_items = 0
    
    try:
        # Get order counts
        order_stats = conn.execute('''
            SELECT COUNT(*) as total, 
                   SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending,
                   SUM(total_amount) as spent
            FROM orders 
            WHERE user_id = ?
        ''', (user_id,)).fetchone()
        
        if order_stats:
            stats['total_orders'] = order_stats['total'] or 0
            stats['pending_orders'] = order_stats['pending'] or 0
            stats['total_spent'] = order_stats['spent'] or 0.0
        
        # Get reviews count
        reviews_count = conn.execute('''
            SELECT COUNT(*) as count
            FROM reviews
            WHERE user_id = ?
        ''', (user_id,)).fetchone()
        
        if reviews_count:
            stats['total_reviews'] = reviews_count['count'] or 0
        
        # Get cart items count
        cart_count = conn.execute('''
            SELECT COUNT(*) as count
            FROM cart_items
            WHERE user_id = ?
        ''', (user_id,)).fetchone()
        
        if cart_count:
            cart_items = cart_count['count'] or 0
        
        # Get recent orders (last 5) with product details
        orders = conn.execute('''
            SELECT o.id, o.total_amount, o.created_at
            FROM orders o
            WHERE o.user_id = ?
            ORDER BY o.created_at DESC
            LIMIT 5
        ''', (user_id,)).fetchall()
        
        recent_orders = []
        for order in orders:
            order_dict = dict(order)
            
            # Get products for this order with product details
            products = conn.execute('''
                SELECT oi.*, p.name, p.image_url, p.id as product_id,
                       CASE WHEN r.id IS NOT NULL THEN 1 ELSE 0 END as has_review
                FROM order_items oi
                JOIN products p ON oi.product_id = p.id
                LEFT JOIN reviews r ON r.product_id = p.id AND r.user_id = ?
                WHERE oi.order_id = ?
            ''', (user_id, order_dict['id'])).fetchall()
            
            order_dict['products'] = [dict(item) for item in products]
            order_dict['item_count'] = len(order_dict['products'])
            recent_orders.append(order_dict)
        
    except Exception as e:
        print(f"Error fetching customer stats: {e}")
    finally:
        conn.close()
    
    return render_template('customer_dashboard.html', 
                         stats=stats, 
                         recent_orders=recent_orders,
                         cart_items=cart_items)

@app.route('/seller/dashboard')
@seller_required
def seller_dashboard():
    """Seller dashboard"""
    user_id = session.get('user_id')
    
    conn = get_db_connection()
    
    # Get seller's products
    products = conn.execute('''
        SELECT * FROM products 
        WHERE seller_id = ?
        ORDER BY created_at DESC
    ''', (user_id,)).fetchall()
    
    # Get sales statistics
    sales_stats = conn.execute('''
        SELECT 
            COUNT(DISTINCT oi.order_id) as total_sales,
            SUM(oi.quantity * oi.price) as total_revenue
        FROM order_items oi
        JOIN products p ON oi.product_id = p.id
        WHERE p.seller_id = ?
    ''', (user_id,)).fetchone()
    
    conn.close()
    
    products_list = [dict(product) for product in products]
    
    sales = {
        'total_sales': sales_stats['total_sales'] or 0,
        'total_revenue': sales_stats['total_revenue'] or 0.0
    }
    
    return render_template('seller_dashboard.html', products=products_list, sales=sales)

@app.route('/seller/add-product')
@seller_required
def seller_add_product():
    """Add product page"""
    return render_template('seller_add_product.html')

@app.route('/seller/edit-product/<int:product_id>')
@seller_required
def seller_edit_product(product_id):
    """Edit product page"""
    return render_template('seller_edit_product.html')

@app.route('/seller/profile')
@seller_required
def seller_profile():
    """Seller profile page"""
    user_id = session.get('user_id')
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    return render_template('seller_profile.html', user=user)

@app.route('/seller/transactions')
@seller_required
def seller_transactions():
    """Seller transaction history page"""
    return render_template('seller_transactions.html')

@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    """Admin dashboard"""
    return render_template('admin_panel.html')


# API ROUTES - AUTHENTICATION

@app.route('/api/register', methods=['POST'])
def api_register():
    """User registration with security validation - stores pending data and generates verification code"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        
        # Input validation
        first_name = sanitize_input(data.get('first_name', ''))
        last_name = sanitize_input(data.get('last_name', ''))
        email = sanitize_input(data.get('email', ''))
        password = data.get('password', '')
        
        # Validation checks
        if not all([first_name, last_name, email, password]):
            return jsonify({'success': False, 'message': 'All fields are required'}), 400
        
        if not validate_email(email):
            return jsonify({'success': False, 'message': 'Invalid email format'}), 400
        
        password_valid, password_msg = validate_password(password)
        if not password_valid:
            return jsonify({'success': False, 'message': password_msg}), 400
        
        # Check if user already exists
        conn = get_db_connection()
        existing_user = conn.execute(
            'SELECT id FROM users WHERE email = ?', (email,)
        ).fetchone()
        conn.close()
        
        if existing_user:
            log_security_event(None, 'registration_attempt_duplicate', 
                             {'email': email}, request.remote_addr)
            return jsonify({'success': False, 'message': 'Email already registered'}), 400
        
        # Generate 6-digit verification code
        verification_code = str(secrets.randbelow(1000000)).zfill(6)
        
        # Store pending registration data in session
        hashed_password = hash_password(password)
        session['pending_registration'] = {
            'first_name': first_name,
            'last_name': last_name,
            'email': email,
            'password': hashed_password,
            'verification_code': verification_code,
            'expires_at': (datetime.now() + timedelta(minutes=5)).isoformat()
        }
        
        # Log verification code generation
        log_security_event(None, 'verification_code_generated', 
                         {'email': email}, request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Verification code generated',
            'requires_verification': True
        })
        
    except Exception as e:
        print(f"Registration error: {e}")
        return jsonify({'success': False, 'message': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def api_login():
    """User login with security controls and rate limiting"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        email = sanitize_input(data.get('email', ''))
        password = data.get('password', '')
        if not email or not password:
            return jsonify({'success': False, 'message': 'Email and password required'}), 400
        
        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE email = ?', (email,)
        ).fetchone()
        
        if not user:
            conn.close()
            log_security_event(None, 'login_failed', 
                             {'email': email, 'reason': 'user_not_found'}, 
                             request.remote_addr)
            return jsonify({'success': False, 'message': 'Incorrect password!'}), 401
        
        # Check if account is locked
        if user['account_locked']:
            conn.close()
            log_security_event(user['id'], 'login_attempt_locked', 
                             {'email': email}, request.remote_addr)
            return jsonify({'success': False, 'message': 'Account is locked due to too many failed login attempts. Please contact administrator.'}), 403
        
        # Verify password
        if not verify_password(user['password'], password):
            # Increment failed login attempts
            new_attempt_count = user['failed_login_attempts'] + 1
            
            # Lock account if max attempts reached
            if new_attempt_count >= MAX_LOGIN_ATTEMPTS:
                conn.execute('''
                    UPDATE users 
                    SET failed_login_attempts = ?, account_locked = TRUE 
                    WHERE id = ?
                ''', (new_attempt_count, user['id']))
                conn.commit()
                conn.close()
                
                log_security_event(user['id'], 'account_locked', 
                                 {'email': email, 'reason': 'max_login_attempts', 'attempts': new_attempt_count}, 
                                 request.remote_addr)
                
                return jsonify({'success': False, 'message': f'Account locked due to {MAX_LOGIN_ATTEMPTS} failed login attempts. Please contact administrator.'}), 403
            else:
                # Update failed attempts count
                conn.execute('''
                    UPDATE users 
                    SET failed_login_attempts = ? 
                    WHERE id = ?
                ''', (new_attempt_count, user['id']))
                conn.commit()
                conn.close()
                
                attempts_remaining = MAX_LOGIN_ATTEMPTS - new_attempt_count
                log_security_event(user['id'], 'login_failed', 
                                 {'email': email, 'reason': 'invalid_password', 'attempts': new_attempt_count}, 
                                 request.remote_addr)
                
                return jsonify({
                    'success': False, 
                    'message': f'Incorrect password! {attempts_remaining} attempt(s) remaining before account lock.'
                }), 401
        
        # Successful login - reset failed attempts
        # Check if this is first login (last_login is NULL)
        is_first_login = user['last_login'] is None
        
        # Update last login and reset failed attempts
        conn.execute('''
            UPDATE users 
            SET last_login = CURRENT_TIMESTAMP, failed_login_attempts = 0 
            WHERE id = ?
        ''', (user['id'],))
        conn.commit()
        
        session.permanent = True
        session['user_id'] = user['id']
        session['user_name'] = f"{user['first_name']} {user['last_name']}"
        session['user_role'] = user['user_role']
        session['user_email'] = user['email']
        session['session_id'] = secrets.token_hex(16)
        session['is_first_login'] = is_first_login
        
        conn.close()
        
        # Log successful login
        log_security_event(user['id'], 'login_success', 
                         {'email': email}, request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Login successful',
            'is_first_login': is_first_login,
            'user': {
                'name': session['user_name'],
                'role': session['user_role']
            }
        })
        
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({'success': False, 'message': 'Login failed'}), 500

@app.route('/api/verify-email', methods=['POST'])
def api_verify_email():
    """Verify email with code and complete registration"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        code = data.get('code', '')
        
        # Check if there's a pending registration
        if 'pending_registration' not in session:
            return jsonify({'success': False, 'message': 'No pending verification'}), 400
        
        pending = session['pending_registration']
        
        # Check if verification has expired
        expires_at = datetime.fromisoformat(pending['expires_at'])
        if datetime.now() > expires_at:
            session.pop('pending_registration', None)
            return jsonify({'success': False, 'message': 'Verification code expired'}), 400
        
        # Verify code
        if code != pending['verification_code']:
            log_security_event(None, 'verification_failed', 
                             {'email': pending['email'], 'reason': 'invalid_code'}, 
                             request.remote_addr)
            return jsonify({'success': False, 'message': 'Invalid verification code'}), 400
        
        # Code is correct - create user account
        conn = get_db_connection()
        
        # Double-check user doesn't exist (in case of race condition)
        existing_user = conn.execute(
            'SELECT id FROM users WHERE email = ?', (pending['email'],)
        ).fetchone()
        
        if existing_user:
            conn.close()
            session.pop('pending_registration', None)
            return jsonify({'success': False, 'message': 'Email already registered'}), 400
        
        # Create user with email_verified = TRUE
        cursor = conn.execute("""
            INSERT INTO users (first_name, last_name, email, password, user_role, email_verified)
            VALUES (?, ?, ?, ?, 'customer', TRUE)
        """, (pending['first_name'], pending['last_name'], pending['email'], pending['password']))
        
        user_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        # Log successful registration
        log_security_event(user_id, 'user_registered', 
                         {'email': pending['email'], 'email_verified': True}, 
                         request.remote_addr)
        
        # Clear pending registration from session
        session.pop('pending_registration', None)
        
        return jsonify({
            'success': True, 
            'message': 'Email verified successfully! Account created.'
        })
        
    except Exception as e:
        print(f"Email verification error: {e}")
        return jsonify({'success': False, 'message': 'Verification failed'}), 500

@app.route('/api/resend-verification', methods=['POST'])
def api_resend_verification():
    """Resend verification code"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Check if there's a pending registration
        if 'pending_registration' not in session:
            return jsonify({'success': False, 'message': 'No pending verification'}), 400
        
        pending = session['pending_registration']
        
        # Generate new code
        new_code = str(secrets.randbelow(1000000)).zfill(6)
        
        # Update session with new code and extended expiry
        pending['verification_code'] = new_code
        pending['expires_at'] = (datetime.now() + timedelta(minutes=5)).isoformat()
        session['pending_registration'] = pending
        
        # Log code regeneration
        log_security_event(None, 'verification_code_resent', 
                         {'email': pending['email']}, request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'New verification code generated',
            'verification_code': new_code
        })
        
    except Exception as e:
        print(f"Resend verification error: {e}")
        return jsonify({'success': False, 'message': 'Failed to resend code'}), 500

@app.route('/api/logout', methods=['POST'])
@login_required
def api_logout():
    """Secure logout"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        user_id = session.get('user_id')
        
        # Log logout
        log_security_event(user_id, 'logout', {}, request.remote_addr)
        
        # Clear session
        session.clear()
        
        return jsonify({'success': True, 'message': 'Logged out successfully'})
        
    except Exception as e:
        print(f"Logout error: {e}")
        session.clear()  # Ensure session is cleared even on error
        return jsonify({'success': True, 'message': 'Logged out successfully'})


# API ROUTES - PRODUCTS

@app.route('/api/products')
def api_products():
    """Get products with basic filtering"""
    try:
        search = request.args.get('search', '')
        category = request.args.get('category', '')
        
        conn = get_db_connection()
        query = """
            SELECT p.*, u.first_name || ' ' || u.last_name as seller_name
            FROM products p
            LEFT JOIN users u ON p.seller_id = u.id
            WHERE 1=1
        """
        params = []
        
        if search:
            search = sanitize_input(search)
            query += " AND (p.name LIKE ? OR p.description LIKE ?)"
            params.extend([f'%{search}%', f'%{search}%'])
        
        if category:
            category = sanitize_input(category)
            query += " AND p.category = ?"
            params.append(category)
        
        query += " ORDER BY p.created_at DESC"
        
        products = conn.execute(query, params).fetchall()
        conn.close()
        
        return jsonify({
            'success': True,
            'products': [dict(product) for product in products]
        })
        
    except Exception as e:
        print(f"Products API error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load products'}), 500

@app.route('/api/product/<int:product_id>')
def api_product_detail(product_id):
    """Get product details"""
    try:
        conn = get_db_connection()
        product = conn.execute("""
            SELECT p.*, u.first_name || ' ' || u.last_name as seller_name
            FROM products p
            LEFT JOIN users u ON p.seller_id = u.id
            WHERE p.id = ?
        """, (product_id,)).fetchone()
        
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found'}), 404
        
        conn.close()
        return jsonify({'success': True, 'product': dict(product)})
        
    except Exception as e:
        print(f"Product detail error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load product'}), 500


# API ROUTES - SELLER PRODUCTS

@app.route('/api/seller/products')
@seller_required
def api_seller_products():
    """Get seller's own products"""
    try:
        user_id = session.get('user_id')
        conn = get_db_connection()
        
        products = conn.execute('''
            SELECT * FROM products 
            WHERE seller_id = ?
            ORDER BY created_at DESC
        ''', (user_id,)).fetchall()
        
        conn.close()
        
        return jsonify({
            'success': True,
            'products': [dict(product) for product in products]
        })
        
    except Exception as e:
        print(f"Seller products error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load products'}), 500

@app.route('/api/seller/product/add', methods=['POST'])
@seller_required
def api_seller_add_product():
    """Add a new product"""
    try:
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        user_id = session.get('user_id')
        
        # Validate inputs
        name = sanitize_input(data.get('name', ''))
        description = sanitize_input(data.get('description', ''))
        price = data.get('price', 0)
        category = sanitize_input(data.get('category', ''))
        stock_quantity = data.get('stock_quantity', 0)
        image_url = sanitize_input(data.get('image_url', ''))
        
        if not name or len(name) < 3:
            return jsonify({'success': False, 'message': 'Product name must be at least 3 characters'}), 400
        
        try:
            price = float(price)
            if price <= 0:
                return jsonify({'success': False, 'message': 'Price must be greater than 0'}), 400
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid price format'}), 400
        
        try:
            stock_quantity = int(stock_quantity)
            if stock_quantity < 0:
                return jsonify({'success': False, 'message': 'Stock quantity cannot be negative'}), 400
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid stock quantity'}), 400
        
        if not category:
            return jsonify({'success': False, 'message': 'Category is required'}), 400
        
        conn = get_db_connection()
        cursor = conn.execute('''
            INSERT INTO products (name, description, price, category, stock_quantity, image_url, seller_id, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, TRUE)
        ''', (name, description, price, category, stock_quantity, image_url, user_id))
        
        product_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        log_security_event(user_id, 'product_created', 
                         {'product_id': product_id, 'name': name}, 
                         request.remote_addr)
        
        log_audit_event(user_id, 'product_created', 'product', product_id,
                       {'name': name, 'price': price, 'category': category},
                       request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Product added successfully',
            'product_id': product_id
        })
        
    except Exception as e:
        print(f"Add product error: {e}")
        return jsonify({'success': False, 'message': 'Failed to add product'}), 500

@app.route('/api/seller/product/<int:product_id>', methods=['PUT'])
@seller_required
def api_seller_update_product(product_id):
    """Update a product"""
    try:
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        data = request.get_json()
        user_id = session.get('user_id')
        
        conn = get_db_connection()
        
        # Check if product belongs to seller
        product = conn.execute('SELECT * FROM products WHERE id = ? AND seller_id = ?', 
                              (product_id, user_id)).fetchone()
        
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found or access denied'}), 404
        
        # Validate inputs
        name = sanitize_input(data.get('name', ''))
        description = sanitize_input(data.get('description', ''))
        price = data.get('price', 0)
        category = sanitize_input(data.get('category', ''))
        stock_quantity = data.get('stock_quantity', 0)
        image_url = sanitize_input(data.get('image_url', ''))
        is_active = data.get('is_active', True)
        
        if not name or len(name) < 3:
            conn.close()
            return jsonify({'success': False, 'message': 'Product name must be at least 3 characters'}), 400
        
        try:
            price = float(price)
            if price <= 0:
                conn.close()
                return jsonify({'success': False, 'message': 'Price must be greater than 0'}), 400
        except ValueError:
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid price format'}), 400
        
        try:
            stock_quantity = int(stock_quantity)
            if stock_quantity < 0:
                conn.close()
                return jsonify({'success': False, 'message': 'Stock quantity cannot be negative'}), 400
        except ValueError:
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid stock quantity'}), 400
        
        if not category:
            conn.close()
            return jsonify({'success': False, 'message': 'Category is required'}), 400
        
        # Update product
        conn.execute('''
            UPDATE products 
            SET name = ?, description = ?, price = ?, category = ?, 
                stock_quantity = ?, image_url = ?, is_active = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND seller_id = ?
        ''', (name, description, price, category, stock_quantity, image_url, is_active, product_id, user_id))
        
        conn.commit()
        conn.close()
        
        log_security_event(user_id, 'product_updated', 
                         {'product_id': product_id, 'name': name}, 
                         request.remote_addr)
        
        log_audit_event(user_id, 'product_updated', 'product', product_id,
                       {'name': name, 'price': price, 'is_active': is_active},
                       request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Product updated successfully'
        })
        
    except Exception as e:
        print(f"Update product error: {e}")
        return jsonify({'success': False, 'message': 'Failed to update product'}), 500

@app.route('/api/seller/product/<int:product_id>', methods=['DELETE'])
@seller_required
def api_seller_delete_product(product_id):
    """Delete a product"""
    try:
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        user_id = session.get('user_id')
        
        conn = get_db_connection()
        
        # Check if product belongs to seller
        product = conn.execute('SELECT * FROM products WHERE id = ? AND seller_id = ?', 
                              (product_id, user_id)).fetchone()
        
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found or access denied'}), 404
        
        # Delete product
        conn.execute('DELETE FROM products WHERE id = ? AND seller_id = ?', (product_id, user_id))
        conn.commit()
        conn.close()
        
        log_security_event(user_id, 'product_deleted', 
                         {'product_id': product_id}, 
                         request.remote_addr)
        
        log_audit_event(user_id, 'product_deleted', 'product', product_id,
                       {'name': product['name']}, request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Product deleted successfully'
        })
        
    except Exception as e:
        print(f"Delete product error: {e}")
        return jsonify({'success': False, 'message': 'Failed to delete product'}), 500

@app.route('/api/seller/transactions')
@seller_required
def api_seller_transactions():
    """Get seller's transaction history"""
    try:
        user_id = session.get('user_id')
        conn = get_db_connection()
        
        # Get all orders that contain the seller's products
        orders = conn.execute('''
            SELECT DISTINCT
                o.id as order_id,
                o.created_at as order_date,
                o.status,
                o.user_id as customer_id,
                u.first_name || ' ' || u.last_name as customer_name,
                u.email as customer_email
            FROM orders o
            JOIN order_items oi ON o.id = oi.order_id
            JOIN products p ON oi.product_id = p.id
            JOIN users u ON o.user_id = u.id
            WHERE p.seller_id = ?
            ORDER BY o.created_at DESC
        ''', (user_id,)).fetchall()
        
        transactions = []
        total_revenue = 0
        total_products_sold = 0
        
        for order in orders:
            # Get products for this order that belong to the seller
            products = conn.execute('''
                SELECT 
                    oi.product_id,
                    p.name,
                    p.image_url,
                    oi.quantity,
                    oi.price
                FROM order_items oi
                JOIN products p ON oi.product_id = p.id
                WHERE oi.order_id = ? AND p.seller_id = ?
            ''', (order['order_id'], user_id)).fetchall()
            
            # Calculate revenue for this transaction (only seller's products)
            transaction_revenue = sum(item['quantity'] * item['price'] for item in products)
            products_count = sum(item['quantity'] for item in products)
            
            total_revenue += transaction_revenue
            total_products_sold += products_count
            
            transactions.append({
                'order_id': order['order_id'],
                'order_date': order['order_date'],
                'status': order['status'],
                'customer_name': order['customer_name'],
                'customer_email': order['customer_email'],
                'total_revenue': transaction_revenue,
                'product_count': len(products),
                'products': [dict(item) for item in products]
            })
        
        conn.close()
        
        return jsonify({
            'success': True,
            'transactions': transactions,
            'stats': {
                'total_transactions': len(transactions),
                'total_revenue': total_revenue,
                'products_sold': total_products_sold
            }
        })
        
    except Exception as e:
        print(f"Seller transactions error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load transactions'}), 500


# API ROUTES - CART (SIMPLIFIED)

@app.route('/api/cart/count')
def api_cart_count():
    """Get cart item count"""
    try:
        if 'user_id' not in session:
            return jsonify({'count': 0})
        
        conn = get_db_connection()
        result = conn.execute("""
            SELECT COALESCE(SUM(quantity), 0) as count
            FROM cart_items
            WHERE user_id = ?
        """, (session['user_id'],)).fetchone()
        
        conn.close()
        return jsonify({'count': result['count'] if result else 0})
        
    except Exception as e:
        print(f"Cart count error: {e}")
        return jsonify({'count': 0})

@app.route('/api/cart/get')
def api_cart_get():
    """Get cart items"""
    try:
        if 'user_id' not in session:
            return jsonify({'success': True, 'items': [], 'totals': {'subtotal': 0, 'total': 0}})
        
        conn = get_db_connection()
        cart_items = conn.execute("""
            SELECT c.*, p.name, p.price, p.image_url
            FROM cart_items c
            JOIN products p ON c.product_id = p.id
            WHERE c.user_id = ?
        """, (session['user_id'],)).fetchall()
        
        items = [dict(item) for item in cart_items]
        
        # Calculate totals
        subtotal = sum(item['price'] * item['quantity'] for item in items)
        total = subtotal  # Add tax/shipping if needed
        
        conn.close()
        return jsonify({
            'success': True,
            'items': items,
            'totals': {
                'subtotal': subtotal,
                'total': total
            }
        })
        
    except Exception as e:
        print(f"Cart get error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load cart'}), 500

@app.route('/api/cart/add', methods=['POST'])
@login_required
def api_cart_add():
    """Add item to cart"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins and sellers should not shop
        user_role = session.get('user_role')
        if user_role == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot shop. Please create a customer account.'}), 403
        if user_role == 'seller':
            return jsonify({'success': False, 'message': 'Sellers cannot shop. Please login with a customer account.'}), 403
        
        data = request.get_json()
        product_id = int(data.get('product_id', 0))
        quantity = int(data.get('quantity', 1))
        
        if product_id <= 0 or quantity <= 0:
            return jsonify({'success': False, 'message': 'Invalid product or quantity'}), 400
        
        conn = get_db_connection()
        
        # Check if product exists
        product = conn.execute('SELECT id FROM products WHERE id = ?', (product_id,)).fetchone()
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found'}), 404
        
        # Add or update cart item
        existing = conn.execute("""
            SELECT id, quantity FROM cart_items 
            WHERE user_id = ? AND product_id = ?
        """, (session['user_id'], product_id)).fetchone()
        
        if existing:
            conn.execute("""
                UPDATE cart_items SET quantity = quantity + ?
                WHERE id = ?
            """, (quantity, existing['id']))
        else:
            conn.execute("""
                INSERT INTO cart_items (user_id, product_id, quantity)
                VALUES (?, ?, ?)
            """, (session['user_id'], product_id, quantity))
        
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Item added to cart'})
        
    except Exception as e:
        print(f"Cart add error: {e}")
        return jsonify({'success': False, 'message': 'Failed to add to cart'}), 500

@app.route('/api/cart/update', methods=['POST'])
@login_required
def api_cart_update():
    """Update cart item quantity"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins should not shop
        if session.get('user_role') == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot shop. Please create a customer account.'}), 403
        
        data = request.get_json()
        product_id = int(data.get('product_id', 0))
        quantity = int(data.get('quantity', 1))
        
        if product_id <= 0:
            return jsonify({'success': False, 'message': 'Invalid product'}), 400
        
        if quantity <= 0:
            return jsonify({'success': False, 'message': 'Quantity must be greater than 0'}), 400
        
        conn = get_db_connection()
        
        # Update cart item
        conn.execute("""
            UPDATE cart_items 
            SET quantity = ?
            WHERE user_id = ? AND product_id = ?
        """, (quantity, session['user_id'], product_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Cart updated'})
        
    except Exception as e:
        print(f"Cart update error: {e}")
        return jsonify({'success': False, 'message': 'Failed to update cart'}), 500

@app.route('/api/cart/remove', methods=['POST'])
@login_required
def api_cart_remove():
    """Remove item from cart"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins should not shop
        if session.get('user_role') == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot shop. Please create a customer account.'}), 403
        
        data = request.get_json()
        product_id = int(data.get('product_id', 0))
        
        if product_id <= 0:
            return jsonify({'success': False, 'message': 'Invalid product'}), 400
        
        conn = get_db_connection()
        
        # Remove cart item
        conn.execute("""
            DELETE FROM cart_items 
            WHERE user_id = ? AND product_id = ?
        """, (session['user_id'], product_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Item removed from cart'})
        
    except Exception as e:
        print(f"Cart remove error: {e}")
        return jsonify({'success': False, 'message': 'Failed to remove item'}), 500


# API ENDPOINTS - CHECKOUT

@app.route('/api/checkout', methods=['POST'])
@login_required
def api_checkout():
    """Process checkout and create order"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins and sellers should not shop
        user_role = session.get('user_role')
        if user_role == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot shop. Please create a customer account.'}), 403
        if user_role == 'seller':
            return jsonify({'success': False, 'message': 'Sellers cannot shop. Please login with a customer account.'}), 403
        
        data = request.get_json()
        user_id = session.get('user_id')
        
        # Validate required fields
        full_name = data.get('fullName', '').strip()
        address = data.get('address', '').strip()
        city = data.get('city', '').strip()
        country = data.get('country', '').strip()
        zip_code = data.get('zipCode', '').strip()
        card_number = data.get('cardNumber', '').strip()
        expiry_date = data.get('expiryDate', '').strip()
        cvv = data.get('cvv', '').strip()
        
        if not all([full_name, address, city, country, zip_code, card_number, expiry_date, cvv]):
            return jsonify({'success': False, 'message': 'All fields are required'}), 400
        
        # Calculate shipping cost based on country
        if country == 'UK':
            shipping_cost = 0  # Free shipping for UK
        else:
            shipping_cost = 8.99  # International shipping
        
        # Basic card validation (in production, use proper payment gateway)
        if len(card_number.replace(' ', '')) < 13:
            return jsonify({'success': False, 'message': 'Invalid card number'}), 400
        
        if len(cvv) != 3:
            return jsonify({'success': False, 'message': 'Invalid CVV'}), 400
        
        conn = get_db_connection()
        
        # Get cart items
        cart_items = conn.execute("""
            SELECT c.*, p.name, p.price
            FROM cart_items c
            JOIN products p ON c.product_id = p.id
            WHERE c.user_id = ?
        """, (user_id,)).fetchall()
        
        if not cart_items:
            conn.close()
            return jsonify({'success': False, 'message': 'Cart is empty'}), 400
        
        # Calculate total
        subtotal = sum(item['price'] * item['quantity'] for item in cart_items)
        total = subtotal + shipping_cost
        
        # Create shipping address with country
        shipping_address = f"{address}, {city}, {zip_code}, {country}"
        
        # Create order with 'delivered' status so customers can review immediately
        cursor = conn.execute("""
            INSERT INTO orders (user_id, total_amount, status, shipping_address, payment_method)
            VALUES (?, ?, 'delivered', ?, 'credit_card')
        """, (user_id, total, shipping_address))
        
        order_id = cursor.lastrowid
        
        # Create order items
        for item in cart_items:
            conn.execute("""
                INSERT INTO order_items (order_id, product_id, quantity, price)
                VALUES (?, ?, ?, ?)
            """, (order_id, item['product_id'], item['quantity'], item['price']))
        
        # Clear cart
        conn.execute('DELETE FROM cart_items WHERE user_id = ?', (user_id,))
        
        conn.commit()
        conn.close()
        
        # Log successful checkout
        log_security_event(user_id, 'checkout_success', 
                         {'order_id': order_id, 'total': total, 'country': country, 'shipping_cost': shipping_cost}, 
                         request.remote_addr)
        
        # Log order creation to audit log
        log_audit_event(user_id, 'order_created', 'order', order_id,
                       {'total_amount': float(total), 'item_count': len(cart_items), 
                        'shipping_address': shipping_address, 'shipping_cost': shipping_cost},
                       request.remote_addr)
        
        return jsonify({
            'success': True, 
            'message': 'Order placed successfully',
            'order_id': order_id,
            'total': total
        })
        
    except Exception as e:
        print(f"Checkout error: {e}")
        return jsonify({'success': False, 'message': 'Failed to process checkout'}), 500


# API ENDPOINTS - WISHLIST

@app.route('/api/wishlist/get')
@login_required
def api_wishlist_get():
    """Get wishlist items"""
    try:
        # Admins should not shop
        if session.get('user_role') == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot use wishlist. Please create a customer account.'}), 403
        
        user_id = session.get('user_id')
        conn = get_db_connection()
        
        wishlist_items = conn.execute("""
            SELECT w.*, p.name, p.price, p.image_url, p.description
            FROM wishlist w
            JOIN products p ON w.product_id = p.id
            WHERE w.user_id = ?
            ORDER BY w.created_at DESC
        """, (user_id,)).fetchall()
        
        conn.close()
        return jsonify({
            'success': True,
            'items': [dict(item) for item in wishlist_items]
        })
        
    except Exception as e:
        print(f"Wishlist get error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load wishlist'}), 500

@app.route('/api/wishlist/add', methods=['POST'])
@login_required
def api_wishlist_add():
    """Add item to wishlist"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins and sellers should not shop
        user_role = session.get('user_role')
        if user_role == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot use wishlist. Please create a customer account.'}), 403
        if user_role == 'seller':
            return jsonify({'success': False, 'message': 'Sellers cannot use wishlist. Please login with a customer account.'}), 403
        
        data = request.get_json()
        product_id = int(data.get('product_id', 0))
        user_id = session.get('user_id')
        
        if product_id <= 0:
            return jsonify({'success': False, 'message': 'Invalid product'}), 400
        
        conn = get_db_connection()
        
        # Check if already in wishlist
        existing = conn.execute("""
            SELECT id FROM wishlist 
            WHERE user_id = ? AND product_id = ?
        """, (user_id, product_id)).fetchone()
        
        if existing:
            conn.close()
            return jsonify({'success': False, 'message': 'Already in wishlist'}), 400
        
        # Add to wishlist
        conn.execute("""
            INSERT INTO wishlist (user_id, product_id)
            VALUES (?, ?)
        """, (user_id, product_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Added to wishlist'})
        
    except Exception as e:
        print(f"Wishlist add error: {e}")
        return jsonify({'success': False, 'message': 'Failed to add to wishlist'}), 500

@app.route('/api/wishlist/remove', methods=['POST'])
@login_required
def api_wishlist_remove():
    """Remove item from wishlist"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Admins should not shop
        if session.get('user_role') == 'admin':
            return jsonify({'success': False, 'message': 'Admins cannot use wishlist. Please create a customer account.'}), 403
        
        data = request.get_json()
        product_id = int(data.get('product_id', 0))
        user_id = session.get('user_id')
        
        if product_id <= 0:
            return jsonify({'success': False, 'message': 'Invalid product'}), 400
        
        conn = get_db_connection()
        
        conn.execute("""
            DELETE FROM wishlist 
            WHERE user_id = ? AND product_id = ?
        """, (user_id, product_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Removed from wishlist'})
        
    except Exception as e:
        print(f"Wishlist remove error: {e}")
        return jsonify({'success': False, 'message': 'Failed to remove from wishlist'}), 500


# API ENDPOINTS - REVIEWS

@app.route('/api/reviews/<int:product_id>')
def api_get_reviews(product_id):
    """Get all reviews for a product with images"""
    try:
        conn = get_db_connection()
        reviews = conn.execute('''
            SELECT r.*, u.first_name, u.last_name
            FROM reviews r
            JOIN users u ON r.user_id = u.id
            WHERE r.product_id = ?
            ORDER BY r.created_at DESC
        ''', (product_id,)).fetchall()
        
        reviews_list = []
        for review in reviews:
            # Get images for this review
            images = conn.execute('''
                SELECT image_url FROM review_images
                WHERE review_id = ?
                ORDER BY created_at
            ''', (review['id'],)).fetchall()
            
            image_urls = [img['image_url'] for img in images]
            
            reviews_list.append({
                'id': review['id'],
                'rating': review['rating'],
                'comment': review['comment'],
                'user_name': f"{review['first_name']} {review['last_name'][0]}.",
                'is_verified_purchase': review['is_verified_purchase'],
                'created_at': review['created_at'],
                'images': image_urls
            })
        
        conn.close()
        return jsonify({'success': True, 'reviews': reviews_list})
        
    except Exception as e:
        print(f"Get reviews error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load reviews'}), 500

@app.route('/api/reviews/submit', methods=['POST'])
@login_required
def api_submit_review():
    """Submit a product review with optional images"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        # Check if user is a customer (not required but recommended)
        user_role = session.get('user_role')
        if user_role not in ['customer', 'seller']:
            return jsonify({'success': False, 'message': 'Only customers can submit reviews'}), 403
        
        # Handle both JSON and form data (form data for file uploads)
        if request.is_json:
            data = request.get_json()
            product_id = data.get('product_id')
            rating = data.get('rating')
            comment = data.get('comment', '').strip()
            images = []
        else:
            # Form data with files
            product_id = request.form.get('product_id')
            rating = request.form.get('rating')
            comment = request.form.get('comment', '').strip()
            images = request.files.getlist('images')
        
        print(f"Review submission attempt: user_id={session.get('user_id')}, product_id={product_id}, rating={rating}, images={len(images)}")
        
        if not product_id or not rating:
            return jsonify({'success': False, 'message': 'Product ID and rating are required'}), 400
        
        # Validate rating
        try:
            rating = int(rating)
            if rating < 1 or rating > 5:
                return jsonify({'success': False, 'message': 'Rating must be between 1 and 5'}), 400
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid rating format'}), 400
        
        # Validate images
        if len(images) > MAX_REVIEW_IMAGES:
            return jsonify({'success': False, 'message': f'Maximum {MAX_REVIEW_IMAGES} images allowed'}), 400
        
        # Sanitize comment HTML - allow safe formatting tags
        if comment:
            comment = sanitize_review_html(comment)
        
        user_id = session['user_id']
        
        conn = get_db_connection()
        
        # Check if product exists
        product = conn.execute('SELECT id FROM products WHERE id = ?', (product_id,)).fetchone()
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found'}), 404
        
        # Check if user already reviewed this product
        existing_review = conn.execute('''
            SELECT id FROM reviews WHERE product_id = ? AND user_id = ?
        ''', (product_id, user_id)).fetchone()
        
        if existing_review:
            conn.close()
            return jsonify({'success': False, 'message': 'You have already reviewed this product'}), 400
        
        # Check if user purchased this product
        is_verified_purchase = False
        purchased = conn.execute('''
            SELECT 1 FROM order_items oi
            JOIN orders o ON oi.order_id = o.id
            WHERE o.user_id = ? AND oi.product_id = ?
            LIMIT 1
        ''', (user_id, product_id)).fetchone()
        
        if purchased:
            is_verified_purchase = True
        
        # Insert review
        cursor = conn.execute('''
            INSERT INTO reviews (product_id, user_id, rating, comment, is_verified_purchase)
            VALUES (?, ?, ?, ?, ?)
        ''', (product_id, user_id, rating, comment, is_verified_purchase))
        
        review_id = cursor.lastrowid
        
        # Process and save images
        saved_images = []
        for image in images:
            if image and image.filename and allowed_image_file(image.filename):
                # Check file size
                image.seek(0, os.SEEK_END)
                file_size = image.tell()
                image.seek(0)
                
                if file_size > MAX_IMAGE_SIZE:
                    conn.rollback()
                    conn.close()
                    return jsonify({'success': False, 'message': f'Image {image.filename} is too large. Maximum size is 5MB'}), 400
                
                # Generate secure filename
                filename = secure_filename(image.filename)
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                unique_filename = f"review_{review_id}_{timestamp}_{secrets.token_hex(4)}_{filename}"
                filepath = os.path.join(REVIEW_IMAGES_FOLDER, unique_filename)
                
                # Save file
                image.save(filepath)
                
                # Store relative path in database
                image_url = f'/static/review_images/{unique_filename}'
                conn.execute('''
                    INSERT INTO review_images (review_id, image_url)
                    VALUES (?, ?)
                ''', (review_id, image_url))
                
                saved_images.append(image_url)
                print(f"Saved review image: {image_url}")
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Review submitted successfully',
            'is_verified_purchase': is_verified_purchase,
            'images_uploaded': len(saved_images)
        })
        
    except Exception as e:
        print(f"Submit review error: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'message': 'Failed to submit review'}), 500

@app.route('/api/reviews/delete/<int:review_id>', methods=['POST'])
@login_required
def api_delete_review(review_id):
    """Delete a review (only the review author can delete)"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        user_id = session['user_id']
        
        conn = get_db_connection()
        
        # Check if review exists and belongs to user
        review = conn.execute('''
            SELECT id FROM reviews WHERE id = ? AND user_id = ?
        ''', (review_id, user_id)).fetchone()
        
        if not review:
            conn.close()
            return jsonify({'success': False, 'message': 'Review not found or unauthorized'}), 404
        
        # Delete review
        conn.execute('DELETE FROM reviews WHERE id = ?', (review_id,))
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Review deleted successfully'})
        
    except Exception as e:
        print(f"Delete review error: {e}")
        return jsonify({'success': False, 'message': 'Failed to delete review'}), 500

@app.route('/api/reviews/stats/<int:product_id>')
def api_review_stats(product_id):
    """Get review statistics for a product"""
    try:
        conn = get_db_connection()
        
        # Get average rating and count
        stats = conn.execute('''
            SELECT 
                COUNT(*) as total_reviews,
                AVG(rating) as average_rating,
                SUM(CASE WHEN rating = 5 THEN 1 ELSE 0 END) as five_star,
                SUM(CASE WHEN rating = 4 THEN 1 ELSE 0 END) as four_star,
                SUM(CASE WHEN rating = 3 THEN 1 ELSE 0 END) as three_star,
                SUM(CASE WHEN rating = 2 THEN 1 ELSE 0 END) as two_star,
                SUM(CASE WHEN rating = 1 THEN 1 ELSE 0 END) as one_star
            FROM reviews
            WHERE product_id = ?
        ''', (product_id,)).fetchone()
        
        conn.close()
        
        return jsonify({
            'success': True,
            'stats': {
                'total_reviews': stats['total_reviews'] or 0,
                'average_rating': round(stats['average_rating'], 1) if stats['average_rating'] else 0,
                'five_star': stats['five_star'] or 0,
                'four_star': stats['four_star'] or 0,
                'three_star': stats['three_star'] or 0,
                'two_star': stats['two_star'] or 0,
                'one_star': stats['one_star'] or 0
            }
        })
        
    except Exception as e:
        print(f"Review stats error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load review stats'}), 500

@app.route('/customer/reviews')
@login_required
def customer_reviews():
    """Customer reviews management page"""
    # Only customers can access
    if session.get('user_role') not in ['customer', 'seller']:
        flash('Only customers can view reviews', 'error')
        return redirect('/dashboard')
    return render_template('customer_reviews.html')

@app.route('/api/customer/reviews')
@login_required
def api_customer_reviews():
    """Get all reviews written by the current user"""
    try:
        user_id = session['user_id']
        
        conn = get_db_connection()
        reviews = conn.execute('''
            SELECT r.*, p.name as product_name, p.image_url as product_image
            FROM reviews r
            JOIN products p ON r.product_id = p.id
            WHERE r.user_id = ?
            ORDER BY r.created_at DESC
        ''', (user_id,)).fetchall()
        conn.close()
        
        reviews_list = []
        for review in reviews:
            reviews_list.append({
                'id': review['id'],
                'product_id': review['product_id'],
                'product_name': review['product_name'],
                'product_image': review['product_image'],
                'rating': review['rating'],
                'comment': review['comment'],
                'is_verified_purchase': review['is_verified_purchase'],
                'created_at': review['created_at']
            })
        
        return jsonify({'success': True, 'reviews': reviews_list})
        
    except Exception as e:
        print(f"Get customer reviews error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load reviews'}), 500

@app.route('/api/reviews/update/<int:review_id>', methods=['POST'])
@login_required
def api_update_review(review_id):
    """Update an existing review"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        user_id = session['user_id']
        data = request.get_json()
        
        rating = data.get('rating')
        comment = data.get('comment', '').strip()
        
        if not rating:
            return jsonify({'success': False, 'message': 'Rating is required'}), 400
        
        try:
            rating = int(rating)
            if rating < 1 or rating > 5:
                return jsonify({'success': False, 'message': 'Rating must be between 1 and 5'}), 400
        except ValueError:
            return jsonify({'success': False, 'message': 'Invalid rating format'}), 400
        
        # Sanitize comment HTML - allow safe formatting tags
        if comment:
            comment = sanitize_review_html(comment)
        
        conn = get_db_connection()
        
        # Check if review exists and belongs to user
        review = conn.execute('''
            SELECT id FROM reviews WHERE id = ? AND user_id = ?
        ''', (review_id, user_id)).fetchone()
        
        if not review:
            conn.close()
            return jsonify({'success': False, 'message': 'Review not found or unauthorized'}), 404
        
        # Update review
        conn.execute('''
            UPDATE reviews 
            SET rating = ?, comment = ?
            WHERE id = ? AND user_id = ?
        ''', (rating, comment, review_id, user_id))
        conn.commit()
        conn.close()
        
        return jsonify({'success': True, 'message': 'Review updated successfully'})
        
    except Exception as e:
        print(f"Update review error: {e}")
        return jsonify({'success': False, 'message': 'Failed to update review'}), 500


# API ROUTES - ADMIN

@app.route('/api/admin/stats')
@admin_required
def api_admin_stats():
    """Get admin dashboard statistics"""
    try:
        conn = get_db_connection()
        
        # Get counts
        products_count = conn.execute('SELECT COUNT(*) as count FROM products').fetchone()['count']
        users_count = conn.execute('SELECT COUNT(*) as count FROM users').fetchone()['count']
        orders_count = conn.execute('SELECT COUNT(*) as count FROM orders').fetchone()['count']
        
        conn.close()
        
        return jsonify({
            'success': True,
            'stats': {
                'products': products_count,
                'users': users_count,
                'orders': orders_count
            }
        })
        
    except Exception as e:
        print(f"Admin stats error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load statistics'}), 500

@app.route('/api/admin/users')
@admin_required
def api_admin_users():
    """Get all users for admin management"""
    try:
        conn = get_db_connection()
        users = conn.execute("""
            SELECT id, first_name, last_name, email, user_role, 
                   email_verified, account_locked, failed_login_attempts,
                   created_at, last_login
            FROM users
            ORDER BY created_at DESC
        """).fetchall()
        conn.close()
        
        return jsonify({
            'success': True,
            'users': [dict(user) for user in users]
        })
        
    except Exception as e:
        print(f"Admin users error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load users'}), 500

@app.route('/api/admin/users/<int:user_id>/toggle-role', methods=['POST'])
@admin_required
def api_admin_toggle_user_role(user_id):
    """Toggle user role between customer and seller"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        admin_id = session.get('user_id')
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        
        if not user:
            conn.close()
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Prevent changing admin roles
        if user['user_role'] == 'admin':
            conn.close()
            return jsonify({'success': False, 'message': 'Cannot modify admin roles'}), 400
        
        # Toggle between customer and seller
        new_role = 'seller' if user['user_role'] == 'customer' else 'customer'
        
        conn.execute('UPDATE users SET user_role = ? WHERE id = ?', (new_role, user_id))
        conn.commit()
        conn.close()
        
        # Log audit event
        log_audit_event(admin_id, 'user_role_changed', 'user', user_id, 
                       {'old_role': user['user_role'], 'new_role': new_role, 
                        'email': user['email']}, request.remote_addr)
        
        return jsonify({
            'success': True,
            'message': f'User role changed to {new_role}',
            'new_role': new_role
        })
        
    except Exception as e:
        print(f"Toggle role error: {e}")
        return jsonify({'success': False, 'message': 'Failed to toggle role'}), 500

@app.route('/api/admin/users/<int:user_id>/toggle-lock', methods=['POST'])
@admin_required
def api_admin_toggle_user_lock(user_id):
    """Lock or unlock user account"""
    try:
        # Verify CSRF token
        if not verify_csrf_token():
            return jsonify({'success': False, 'message': 'Invalid CSRF token'}), 403
            
        admin_id = session.get('user_id')
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        
        if not user:
            conn.close()
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Prevent locking admin accounts
        if user['user_role'] == 'admin':
            conn.close()
            return jsonify({'success': False, 'message': 'Cannot lock admin accounts'}), 400
        
        new_lock_status = not user['account_locked']
        
        # If unlocking, also reset failed login attempts
        if not new_lock_status:
            conn.execute('UPDATE users SET account_locked = ?, failed_login_attempts = 0 WHERE id = ?', 
                        (new_lock_status, user_id))
        else:
            conn.execute('UPDATE users SET account_locked = ? WHERE id = ?', (new_lock_status, user_id))
        
        conn.commit()
        conn.close()
        
        # Log audit event
        log_audit_event(admin_id, 'user_account_locked' if new_lock_status else 'user_account_unlocked', 
                       'user', user_id, {'email': user['email']}, request.remote_addr)
        
        return jsonify({
            'success': True,
            'message': f"User account {'locked' if new_lock_status else 'unlocked'}",
            'locked': new_lock_status
        })
        
    except Exception as e:
        print(f"Toggle lock error: {e}")
        return jsonify({'success': False, 'message': 'Failed to toggle lock'}), 500

@app.route('/api/admin/users/<int:user_id>', methods=['DELETE'])
@admin_required
def api_admin_delete_user(user_id):
    """Delete a user account"""
    try:
        admin_id = session.get('user_id')
        
        # Prevent self-deletion
        if user_id == admin_id:
            return jsonify({'success': False, 'message': 'Cannot delete your own account'}), 400
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        
        if not user:
            conn.close()
            return jsonify({'success': False, 'message': 'User not found'}), 404
        
        # Prevent deleting admin accounts
        if user['user_role'] == 'admin':
            conn.close()
            return jsonify({'success': False, 'message': 'Cannot delete admin accounts'}), 400
        
        conn.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.commit()
        conn.close()
        
        # Log audit event
        log_audit_event(admin_id, 'user_deleted', 'user', user_id, 
                       {'email': user['email'], 'role': user['user_role']}, request.remote_addr)
        
        return jsonify({
            'success': True,
            'message': 'User deleted successfully'
        })
        
    except Exception as e:
        print(f"Delete user error: {e}")
        return jsonify({'success': False, 'message': 'Failed to delete user'}), 500

@app.route('/api/admin/products')
@admin_required
def api_admin_products():
    """Get all products for admin management"""
    try:
        conn = get_db_connection()
        products = conn.execute("""
            SELECT p.*, u.first_name || ' ' || u.last_name as seller_name, u.email as seller_email
            FROM products p
            LEFT JOIN users u ON p.seller_id = u.id
            ORDER BY p.created_at DESC
        """).fetchall()
        conn.close()
        
        return jsonify({
            'success': True,
            'products': [dict(product) for product in products]
        })
        
    except Exception as e:
        print(f"Admin products error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load products'}), 500

@app.route('/api/admin/products/<int:product_id>', methods=['DELETE'])
@admin_required
def api_admin_delete_product(product_id):
    """Delete a product (admin only)"""
    try:
        admin_id = session.get('user_id')
        
        conn = get_db_connection()
        product = conn.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
        
        if not product:
            conn.close()
            return jsonify({'success': False, 'message': 'Product not found'}), 404
        
        conn.execute('DELETE FROM products WHERE id = ?', (product_id,))
        conn.commit()
        conn.close()
        
        # Log audit event
        log_audit_event(admin_id, 'product_deleted', 'product', product_id, 
                       {'name': product['name'], 'seller_id': product['seller_id']}, 
                       request.remote_addr)
        
        return jsonify({
            'success': True,
            'message': 'Product deleted successfully'
        })
        
    except Exception as e:
        print(f"Delete product error: {e}")
        return jsonify({'success': False, 'message': 'Failed to delete product'}), 500

@app.route('/api/admin/audit-logs')
@admin_required
def api_admin_audit_logs():
    """Get audit logs"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 50))
        offset = (page - 1) * per_page
        
        conn = get_db_connection()
        
        # Get total count
        total = conn.execute('SELECT COUNT(*) as count FROM audit_logs').fetchone()['count']
        
        # Get paginated logs
        logs = conn.execute("""
            SELECT al.*, u.first_name || ' ' || u.last_name as admin_name, u.email as admin_email
            FROM audit_logs al
            LEFT JOIN users u ON al.admin_id = u.id
            ORDER BY al.timestamp DESC
            LIMIT ? OFFSET ?
        """, (per_page, offset)).fetchall()
        
        conn.close()
        
        return jsonify({
            'success': True,
            'logs': [dict(log) for log in logs],
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total,
                'pages': (total + per_page - 1) // per_page
            }
        })
        
    except Exception as e:
        print(f"Audit logs error: {e}")
        return jsonify({'success': False, 'message': 'Failed to load audit logs'}), 500


# ERROR HANDLERS

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return render_template('index.html'), 404

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    return jsonify({'success': False, 'message': 'Internal server error'}), 500

@app.errorhandler(403)
def forbidden(error):
    """Handle 403 errors"""
    return jsonify({'success': False, 'message': 'Access forbidden'}), 403


# DATABASE INITIALIZATION


def init_database_if_needed():
    """Initialize database with schema and sample data if it doesn't exist or is empty"""
    db_exists = os.path.exists('database.db')
    
    if not db_exists:
        print("📦 Database not found. Initializing...")
        
    try:
        conn = sqlite3.connect('database.db')
        cursor = conn.cursor()
        
        # Check if users table exists and has data
        try:
            cursor.execute("SELECT COUNT(*) FROM users")
            user_count = cursor.fetchone()[0]
            
            if user_count == 0:
                print("📦 Database is empty. Loading schema and sample data...")
                conn.close()  # Close before reinitializing
                
                # Reinitialize the database
                conn = sqlite3.connect('database.db')
                with open('schema.sql', 'r', encoding='utf-8') as f:
                    conn.executescript(f.read())
                conn.commit()
                conn.close()
                
                print("✅ Database initialized successfully!")
                print("✅ Sample accounts created:")
                print("   - admin@shemart.com (admin)")
                print("   - jane@example.com (seller)")
                print("   - john@example.com (customer)")
                return
            elif not db_exists:
                print("✅ Database connected successfully!")
                
        except sqlite3.OperationalError as e:
            # Table doesn't exist, initialize database
            print(f"📦 Database schema missing. Initializing...")
            conn.close()  # Close before reinitializing
            
            conn = sqlite3.connect('database.db')
            with open('schema.sql', 'r', encoding='utf-8') as f:
                conn.executescript(f.read())
            conn.commit()
            conn.close()
            
            print("✅ Database initialized successfully!")
            print("✅ Sample accounts created:")
            print("   - admin@shemart.com (admin)")
            print("   - jane@example.com (seller)")
            print("   - john@example.com (customer)")
            return
        
        conn.close()
        
    except Exception as e:
        print(f"⚠️  Database initialization error: {e}")
        print("   Please run: python init_db.py")


# MAIN

def print_example_logins():
    print("=" * 70)
    print("🔒 SHEMART - SECURITY-FOCUSED E-COMMERCE PLATFORM")
    print("=" * 70)
    print("📧 ADMIN ACCOUNT:")
    print("   Email: admin@shemart.com")
    print("   Password: admin123")
    print("")
    print("🛒 CUSTOMER ACCOUNTS:")
    print("   Email: john@example.com  |  Password: password123")
    print("   Email: bob@example.com   |  Password: password123")
    print("")
    print("🏪 SELLER ACCOUNTS:")
    print("   Email: jane@example.com    |  Password: password")
    print("   Email: sarah@example.com   |  Password: password")
    print("   Email: emily@example.com   |  Password: password")
    print("   Email: michael@example.com |  Password: password")
    print("   Email: lisa@example.com    |  Password: password")
    print("")
    print("🔒 SECURITY FEATURES:")
    print("   ✅ Input sanitization and validation")
    print("   ✅ Password hashing with salt")
    print("   ✅ Session management")
    print("   ✅ Role-based authorization")
    print("   ✅ Security event logging")
    print("   ✅ CSRF protection")
    print("=" * 70)

# Print logins on every startup (python app.py or flask run)
print_example_logins()

if __name__ == '__main__':
    # Initialize database if needed
    init_database_if_needed()
    
    # Environment-based configuration for security
    # Set FLASK_ENV=development for debug mode, otherwise production mode
    is_development = os.environ.get('FLASK_ENV', 'production') == 'development'
    
    # Security: Only enable debug mode in development environment
    # Binding to 127.0.0.1 (localhost) in development prevents network exposure
    app.run(
        debug=is_development,  # FIXED: Bandit B201 - Debug mode controlled by environment
        host='127.0.0.1' if is_development else '0.0.0.0',  # FIXED: Bandit B104 - Localhost in dev
        port=5000
    )   