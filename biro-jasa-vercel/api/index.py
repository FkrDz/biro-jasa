from http.server import BaseHTTPRequestHandler
import json
import os
import random
import string
import hashlib
import hmac
import base64
import time
from urllib.parse import urlparse, parse_qs
import psycopg2
from psycopg2.extras import RealDictCursor

SECRET_KEY = os.environ.get("SECRET_KEY", "rahasia-biro-jasa-2026").encode()

def get_db_connection():
    db_url = os.environ.get("POSTGRES_URL") or os.environ.get("DATABASE_URL")
    return psycopg2.connect(db_url, sslmode="require")

def init_db():
    conn = get_db_connection()
    cur = conn.cursor()
    # Tabel Pengguna
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            nama VARCHAR(100) NOT NULL,
            email VARCHAR(120) UNIQUE NOT NULL,
            no_whatsapp VARCHAR(20) NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            dibuat_pada TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    # Tabel Pesanan (terhubung dengan user_id)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS pesanan_jasa (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id),
            kode_resi VARCHAR(15) UNIQUE NOT NULL,
            nama_pemohon VARCHAR(100) NOT NULL,
            no_whatsapp VARCHAR(20) NOT NULL,
            jenis_layanan VARCHAR(100) NOT NULL,
            catatan TEXT,
            status VARCHAR(50) DEFAULT 'Menunggu Verifikasi Berkas',
            dibuat_pada TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    cur.close()
    conn.close()

# --- Fungsi Keamanan Password & Token ---
def hash_password(password):
    salt = os.urandom(16).hex()
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
    return f"{salt}${hashed}"

def verify_password(password, stored_hash):
    salt, hashed = stored_hash.split('$')
    check = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex()
    return hmac.compare_digest(hashed, check)

def create_token(user_data):
    payload = json.dumps({
        "id": user_data["id"],
        "nama": user_data["nama"],
        "email": user_data["email"],
        "no_whatsapp": user_data["no_whatsapp"],
        "exp": int(time.time()) + 86400 * 3  # Berlaku 3 hari
    }).encode()
    b64_payload = base64.urlsafe_b64encode(payload).decode()
    sig = hmac.new(SECRET_KEY, b64_payload.encode(), hashlib.sha256).hexdigest()
    return f"{b64_payload}.{sig}"

def verify_token(auth_header):
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ")[1]
    try:
        b64_payload, sig = token.split(".")
        expected_sig = hmac.new(SECRET_KEY, b64_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64_payload).decode())
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None

def generate_resi():
    angka = ''.join(random.choices(string.digits, k=6))
    return f"BJ-{angka}"

class handler(BaseHTTPRequestHandler):
    def _send_response(self, status_code, data):
        self.send_response(status_code)
        self.send_header('Content-type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-admin-key')
        self.end_headers()
        self.wfile.write(json.dumps(data, default=str).encode('utf-8'))

    def do_OPTIONS(self):
        self._send_response(200, {"status": "ok"})

    def do_GET(self):
        try:
            init_db()
            parsed_path = urlparse(self.path)
            params = parse_qs(parsed_path.query)
            conn = get_db_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)

            # 1. Endpoint Admin (Ambil Semua Pesanan)
            if parsed_path.path.endswith('/orders'):
                admin_key = self.headers.get('x-admin-key')
                if admin_key != os.environ.get("ADMIN_PASSWORD", "admin123"):
                    return self._send_response(401, {"success": False, "message": "Password admin salah."})
                cur.execute("SELECT * FROM pesanan_jasa ORDER BY dibuat_pada DESC")
                rows = cur.fetchall()
                cur.close()
                conn.close()
                return self._send_response(200, {"success": True, "data": rows})

            # 2. Wajib Login untuk endpoint pengguna di bawah ini
            user = verify_token(self.headers.get('Authorization'))
            if not user:
                cur.close()
                conn.close()
                return self._send_response(401, {"success": False, "message": "Silakan login terlebih dahulu."})

            # Cek resi spesifik
            if 'resi' in params:
                resi = params['resi'][0].strip().upper()
                cur.execute("SELECT kode_resi, nama_pemohon, jenis_layanan, status, dibuat_pada FROM pesanan_jasa WHERE kode_resi = %s", (resi,))
                row = cur.fetchone()
                cur.close()
                conn.close()
                if row:
                    return self._send_response(200, {"success": True, "data": row})
                return self._send_response(404, {"success": False, "message": "Nomor resi tidak ditemukan."})

            # Ambil riwayat pesanan milik user yang sedang login
            cur.execute("SELECT kode_resi, jenis_layanan, catatan, status, dibuat_pada FROM pesanan_jasa WHERE user_id = %s ORDER BY dibuat_pada DESC", (user["id"],))
            my_orders = cur.fetchall()
            cur.close()
            conn.close()
            return self._send_response(200, {"success": True, "user": user, "orders": my_orders})

        except Exception as e:
            self._send_response(500, {"success": False, "error": str(e)})

    def do_POST(self):
        try:
            init_db()
            content_length = int(self.headers['Content-Length'])
            body = json.loads(self.rfile.read(content_length))
            action = body.get('action', 'order')

            conn = get_db_connection()
            cur = conn.cursor(cursor_factory=RealDictCursor)

            # --- AKSI 1: REGISTRASI AKUN ---
            if action == 'register':
                nama = body.get('nama', '').strip()
                email = body.get('email', '').strip().lower()
                wa = body.get('no_whatsapp', '').strip()
                password = body.get('password', '')

                if not nama or not email or not wa or len(password) < 6:
                    return self._send_response(400, {"success": False, "message": "Semua data wajib diisi (Password minimal 6 karakter)."})

                cur.execute("SELECT id FROM users WHERE email = %s", (email,))
                if cur.fetchone():
                    return self._send_response(400, {"success": False, "message": "Email sudah terdaftar. Silakan login."})

                pw_hash = hash_password(password)
                cur.execute(
                    "INSERT INTO users (nama, email, no_whatsapp, password_hash) VALUES (%s, %s, %s, %s) RETURNING id, nama, email, no_whatsapp",
                    (nama, email, wa, pw_hash)
                )
                new_user = cur.fetchone()
                conn.commit()
                cur.close()
                conn.close()

                token = create_token(new_user)
                return self._send_response(201, {"success": True, "token": token, "user": new_user})

            # --- AKSI 2: LOGIN ---
            if action == 'login':
                email = body.get('email', '').strip().lower()
                password = body.get('password', '')

                cur.execute("SELECT * FROM users WHERE email = %s", (email,))
                user_row = cur.fetchone()
                cur.close()
                conn.close()

                if not user_row or not verify_password(password, user_row['password_hash']):
                    return self._send_response(401, {"success": False, "message": "Email atau password salah."})

                user_data = {
                    "id": user_row["id"],
                    "nama": user_row["nama"],
                    "email": user_row["email"],
                    "no_whatsapp": user_row["no_whatsapp"]
                }
                token = create_token(user_data)
                return self._send_response(200, {"success": True, "token": token, "user": user_data})

            # --- AKSI 3: BUAT PESANAN (WAJIB LOGIN) ---
            user = verify_token(self.headers.get('Authorization'))
            if not user:
                return self._send_response(401, {"success": False, "message": "Sesi habis. Silakan login kembali."})

            layanan = body.get('jenis_layanan', '').strip()
            catatan = body.get('catatan', '').strip()
            if not layanan:
                return self._send_response(400, {"success": False, "message": "Jenis layanan wajib dipilih."})

            resi = generate_resi()
            cur.execute(
                "INSERT INTO pesanan_jasa (user_id, kode_resi, nama_pemohon, no_whatsapp, jenis_layanan, catatan) VALUES (%s, %s, %s, %s, %s, %s)",
                (user["id"], resi, user["nama"], user["no_whatsapp"], layanan, catatan)
            )
            conn.commit()
            cur.close()
            conn.close()

            return self._send_response(201, {"success": True, "kode_resi": resi})

        except Exception as e:
            self._send_response(500, {"success": False, "error": str(e)})

    def do_PUT(self):
        try:
            admin_key = self.headers.get('x-admin-key')
            if admin_key != os.environ.get("ADMIN_PASSWORD", "admin123"):
                return self._send_response(401, {"success": False, "message": "Akses ditolak."})

            content_length = int(self.headers['Content-Length'])
            put_data = json.loads(self.rfile.read(content_length))
            order_id = put_data.get('id')
            status_baru = put_data.get('status')

            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("UPDATE pesanan_jasa SET status = %s WHERE id = %s", (status_baru, order_id))
            conn.commit()
            cur.close()
            conn.close()

            self._send_response(200, {"success": True, "message": "Status diperbarui."})
        except Exception as e:
            self._send_response(500, {"success": False, "error": str(e)})
