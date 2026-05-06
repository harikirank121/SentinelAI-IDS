import os
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from flask_socketio import SocketIO
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from database.models import db, User, TrafficLog, AttackLog
from sniffer.packet_capture import PacketSniffer
from datetime import datetime, timezone, timedelta
import threading
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__, 
            template_folder='dashboard/templates',
            static_folder='dashboard/static')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'cyber-sentinel-secret-key-12345')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///sentinel.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
socketio = SocketIO(app, cors_allowed_origins="*")

# Create database and default user
with app.app_context():
    db.create_all()
    if not User.query.filter_by(username='admin').first():
        hashed_password = bcrypt.generate_password_hash('admin123').decode('utf-8')
        admin_user = User(username='admin', password=hashed_password, role='admin')
        db.session.add(admin_user)
        db.session.commit()

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Routes
@app.route('/')
@login_required
def dashboard():
    attack_count = AttackLog.query.count()
    packet_count = TrafficLog.query.count()
    recent_attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).limit(5).all()
    
    # Calculate stats for charts
    stats = {
        'labels': ['Normal', 'Port Scan', 'DDoS', 'Brute Force'],
        'data': [
            max(0, TrafficLog.query.count() - attack_count),
            AttackLog.query.filter_by(attack_type='Port Scan').count(),
            AttackLog.query.filter_by(attack_type='DDoS').count(),
            AttackLog.query.filter_by(attack_type='Brute Force').count()
        ]
    }
    
    return render_template('dashboard.html', 
                           attack_count=attack_count, 
                           packet_count=packet_count,
                           recent_attacks=recent_attacks,
                           stats=stats)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        print(f"[*] Login attempt for: {username}")
        user = User.query.filter_by(username=username).first()
        if user:
            print(f"[*] User found: {user.username}")
            if bcrypt.check_password_hash(user.password, password):
                print("[+] Password correct. Redirecting...")
                login_user(user)
                return redirect(url_for('dashboard'))
            else:
                print("[!] Password incorrect.")
        else:
            print("[!] User not found.")
        flash('Login Unsuccessful. Please check username and password', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/api/stats')
@login_required
def get_stats():
    # Last 24 hours traffic stats
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)
    
    traffic_data = db.session.query(
        db.func.strftime('%H', TrafficLog.timestamp).label('hour'),
        db.func.count(TrafficLog.id).label('count')
    ).filter(TrafficLog.timestamp >= last_24h).group_by('hour').all()
    
    return jsonify({
        'traffic': [{'hour': t.hour, 'count': t.count} for t in traffic_data]
    })

@app.route('/sniffer/simulate', methods=['POST'])
@login_required
def simulate_traffic_api():
    """Endpoint for simulate_traffic.py to inject data"""
    data = request.json
    src_ip = data.get('src_ip')
    dst_ip = data.get('dst_ip', '127.0.0.1')
    protocol = data.get('protocol', 'TCP')
    length = data.get('length', 64)
    attack_type = data.get('attack_type')
    
    # Log packet
    log = TrafficLog(src_ip=src_ip, dst_ip=dst_ip, protocol=protocol, length=length)
    db.session.add(log)
    
    if attack_type and attack_type != 'Normal':
        severity = 'Medium'
        if attack_type == 'DDoS': severity = 'Critical'
        elif attack_type == 'Brute Force': severity = 'High'
        
        attack = AttackLog(
            attack_type=attack_type,
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            description=f"Simulated {attack_type} detected."
        )
        db.session.add(attack)
        
        # Emit alert
        socketio.emit('new_alert', {
            'type': attack_type,
            'severity': severity,
            'src_ip': src_ip,
            'timestamp': datetime.now().strftime('%H:%M:%S')
        })
    
    db.session.commit()
    
    # Emit packet
    socketio.emit('new_packet', {
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': protocol,
        'length': length,
        'timestamp': datetime.now().strftime('%H:%M:%S')
    })
    
    return jsonify({'status': 'success'})

# Sniffer Initialization
sniffer = None

@app.route('/sniffer/start')
@login_required
def start_sniffer():
    global sniffer
    if sniffer is None or not sniffer.is_alive():
        sniffer = PacketSniffer(app, socketio)
        sniffer.start()
        return jsonify({'status': 'started'})
    return jsonify({'status': 'already running'})

@app.route('/sniffer/stop')
@login_required
def stop_sniffer():
    global sniffer
    if sniffer:
        sniffer.stop()
        sniffer.join(timeout=2)
        return jsonify({'status': 'stopped'})
    return jsonify({'status': 'not running'})

if __name__ == '__main__':
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)
