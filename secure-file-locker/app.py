import os
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, send_file, flash
from datetime import datetime
from firestore_adapter import FirestoreAdapter
from werkzeug.utils import secure_filename
from crypto_service import hash_password, check_password, derive_key, decrypt_file
import io


app = Flask(__name__)
app.secret_key = "fyp-secret-key"

db = FirestoreAdapter()


# ---------------- HELPER FUNCTIONS ----------------

def log_action(username, action, details=""):
    """Log user actions for audit trail"""
    try:
        db.add_audit_log({
            "username": username,
            "action": action,
            "details": details,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": request.remote_addr
        })
    except Exception as e:
        print(f"Error logging action: {e}")


# ---------------- LOGIN ----------------

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if not username or not password:
            error = "Please enter both username and password"
            return render_template("login.html", error=error)

        user = db.get_user(username)

        if user and check_password(password, user.get("password", "")):
            # Step 1 of 2: Password correct — store temp session, wait for PIN
            session["pre_auth_user"] = username
            session["pre_auth_role"] = user.get("role", "user")
            session["pre_auth_pwd"] = password

            log_action(username, "LOGIN_STEP1", "Password verified, awaiting PIN")
            return redirect(url_for("verify_pin"))
        else:
            log_action(username or "unknown", "LOGIN_FAILED", "Failed login attempt")
            error = "Invalid username or password"

    return render_template("login.html", error=error)


# ---------------- 2FA PIN VERIFICATION ----------------

@app.route("/verify_pin", methods=["GET", "POST"])
def verify_pin():
    if "pre_auth_user" not in session:
        return redirect(url_for("login"))

    username = session["pre_auth_user"]
    error = None

    if request.method == "POST":
        entered_pin = request.form.get("pin", "").strip()
        user = db.get_user(username)
        stored_pin = user.get("pin", "")

        if entered_pin == stored_pin:
            session["user"] = username
            session["role"] = session["pre_auth_role"]
            session["pwd"] = session["pre_auth_pwd"]
            
            # === IMPORTANT FIX ===
            session["is_admin"] = (session["role"] == "admin")

            session.pop("pre_auth_user", None)
            session.pop("pre_auth_role", None)
            session.pop("pre_auth_pwd", None)

            log_action(username, "LOGIN_SUCCESS", "Full login successful (2FA passed)")

            if session["is_admin"]:
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("dashboard"))
        else:
            log_action(username, "LOGIN_2FA_FAILED", "Incorrect PIN entered")
            error = "Incorrect PIN. Please try again."

    return render_template("verify_pin.html", username=username, error=error)

# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        pin = request.form.get("pin", "").strip()

        if not username or not password or not pin:
            error = "Please fill in all fields"
            return render_template("register.html", error=error)

        if not pin.isdigit() or len(pin) != 4:
            error = "PIN must be exactly 4 digits"
            return render_template("register.html", error=error)

        existing = db.get_user(username)
        if existing:
            error = "Username already exists"
            return render_template("register.html", error=error)

        hashed = hash_password(password)
        db.add_user(username, hashed, role="user", pin=pin)

        log_action(username, "REGISTER", "New user registered with 2FA PIN")
        return redirect(url_for("login"))

    return render_template("register.html", error=error)


# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():
    username = session.get("user", "unknown")
    log_action(username, "LOGOUT", "User logged out")
    session.clear()
    return redirect(url_for("login"))


# ---------------- USER DASHBOARD ----------------

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    
    files = db.get_user_files(session["user"])
    return render_template("dashboard.html", files=files, is_admin=False)


# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin_dashboard")
def admin_dashboard():
    if "user" not in session or not session.get("is_admin"):
        return redirect(url_for("dashboard"))
    
    files = db.get_all_files()
    return render_template("admin_dashboard.html", files=files, is_admin=True)

# ---------------- AUDIT LOGS (ADMIN ONLY) ----------------

@app.route("/audit_logs")
def audit_logs():
    if "user" not in session or not session.get("is_admin"):
        return redirect(url_for("my_logs"))
    
    logs = db.get_all_audit_logs()      # Get all logs
    return render_template("audit_logs.html", logs=logs, is_admin=True)

# ---------------- USER ACTIVITY LOGS ----------------

@app.route("/user_logs")
def my_logs():
    if "user" not in session:
        flash("Please log in to view your activity logs.", "warning")
        return redirect(url_for("login"))
    
    try:
        logs = db.get_user_audit_logs(session["user"], limit=100)
        return render_template("user_logs.html", logs=logs)
    
    except Exception as e:
        print("Error loading logs:", str(e))   # for debugging
        if "requires an index" in str(e).lower():
            flash("Firebase is setting up your logs. Please refresh in a few seconds.", "info")
        else:
            flash("Could not load activity logs at the moment.", "danger")
        return render_template("user_logs.html", logs=[])
    
# ---------------- UPLOAD PAGE ----------------
# This route only SERVES the upload page.
# It passes the session password to JavaScript so the browser
# can derive the AES key and encrypt the file client-side.

@app.route("/upload", methods=["GET"])
def upload():
    if "user" not in session:
        return redirect(url_for("login"))

    is_admin = session.get("is_admin", False) or session.get("role") == "admin"

    return render_template(
        "upload.html",
        session_password=session["pwd"],
        session_username=session["user"],
        is_admin=is_admin          
    )

# ---------------- UPLOAD ENCRYPTED (receives ciphertext from browser) ----------------
# This is the endpoint the JavaScript POSTs to AFTER encrypting in the browser.
# By the time bytes arrive here, they are already AES-256 ciphertext.
# Flask never sees the original plaintext file — true client-side encryption.

@app.route("/upload_encrypted", methods=["POST"])
def upload_encrypted():
    if "user" not in session:
        return "Unauthorized", 401

    try:
        encrypted_blob = request.files.get("file")
        original_filename = request.form.get("original_filename", "unknown")
        original_filesize = int(request.form.get("filesize", 0))

        if not encrypted_blob:
            return "No file received", 400

        encrypted_bytes = encrypted_blob.read()

        safe_filename = secure_filename(original_filename)
        if not safe_filename:
            return "Invalid filename", 400

        storage_path = db.upload_encrypted_file(
            session["user"],
            safe_filename,
            encrypted_bytes
        )

        db.add_file({
            "filename": safe_filename + ".enc",
            "original_filename": safe_filename,
            "filesize": original_filesize,
            "upload_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "owner": session["user"],
            "storage_path": storage_path,
            "status": "Encrypted (AES-256-CBC)"
        })

        log_action(
            session["user"], "UPLOAD",
            f"Client-side encrypted upload: {safe_filename} ({original_filesize} bytes)"
        )

        return "OK", 200

    except Exception as e:
        return f"Upload failed: {str(e)}", 500


# ---------------- DOWNLOAD (Firebase → decrypt in browser) ----------------
# Flask fetches ciphertext from Firebase and sends it to browser.
# Decryption happens client-side in JavaScript.

@app.route("/download/<file_id>")
def download(file_id):
    if "user" not in session:
        return redirect(url_for("login"))

    file = db.get_file(file_id)
    if not file:
        return "File not found in database", 404

    if file["owner"] != session["user"] and session.get("role") != "admin":
        log_action(session["user"], "DOWNLOAD_DENIED",
                   f"Attempted to download unauthorized file: {file['filename']}")
        return "Unauthorized access", 403

    try:
        # Fetch ciphertext from Firebase
        storage_path = file.get("storage_path", f"users/{file['owner']}/{file['filename']}")
        encrypted_bytes = db.download_encrypted_file(storage_path)

        # Derive key server-side for now and decrypt
        # (Full client-side download decryption can be added as future improvement)
        key = derive_key(session["pwd"], session["user"])
        plain_bytes = decrypt_file(encrypted_bytes, key)

        original_name = file.get("original_filename", file["filename"].replace(".enc", ""))

        log_action(session["user"], "DOWNLOAD",
                   f"Downloaded and decrypted: {original_name}")

        return send_file(
            io.BytesIO(plain_bytes),
            as_attachment=True,
            download_name=original_name,
            mimetype="application/octet-stream"
        )

    except Exception as e:
        return f"Error downloading file: {str(e)}", 500


# ---------------- DELETE ----------------

@app.route("/delete/<file_id>", methods=["POST"])
def delete(file_id):
    if "user" not in session:
        return redirect(url_for("login"))

    try:
        file = db.get_file(file_id)
        if not file:
            return "File not found", 404

        is_owner = file["owner"] == session["user"]
        is_admin = session.get("role") == "admin"

        if not is_owner and not is_admin:
            log_action(session["user"], "DELETE_DENIED",
                       f"Attempted to delete unauthorized file: {file['filename']}")
            return "Unauthorized - You can only delete your own files", 403

        storage_path = file.get("storage_path", f"users/{file['owner']}/{file['filename']}")
        db.delete_storage_file(storage_path)
        db.delete_file(file_id)

        log_action(session["user"], "DELETE",
                   f"Deleted from Firebase: {file['filename']} (Owner: {file['owner']})")

    except Exception as e:
        return f"Error deleting file: {str(e)}", 500

    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("dashboard"))


# ---------------- VERIFY ENCRYPTION ----------------

@app.route("/verify/<file_id>")
def verify_encryption(file_id):
    if "user" not in session:
        return redirect(url_for("login"))

    file = db.get_file(file_id)
    if not file:
        return "File not found", 404

    encrypted_bytes = db.download_encrypted_file(file["storage_path"])
    hex_preview = encrypted_bytes[:100].hex()
    raw_preview = repr(encrypted_bytes[:100])

    return render_template("verify.html",
        file=file,
        hex_preview=hex_preview,
        raw_preview=raw_preview
    )


# ---------------- ERROR HANDLERS ----------------

@app.errorhandler(404)
def not_found(e):
    return "Page not found", 404


@app.errorhandler(500)
def internal_error(e):
    return f"Internal server error: {str(e)}", 500


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)