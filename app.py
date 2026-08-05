from flask import Flask, render_template, request, redirect, url_for, session
from datetime import datetime
import os

from database import (
    db,
    User,
    EmailScan,
    BlockedEmail,
    ProtectedFile,
    FileAlert
)

from mailguard.detector import check_email
from fileshield.hash_utils import get_file_hash
from fileshield.detect_changes import check_file_changes

app = Flask(__name__)

app.secret_key = "SecureGuard_AI_Key"


# Database Configuration
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secureguard.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False


db.init_app(app)


# Folders

UPLOAD_FOLDER = "uploads"
MONITOR_FOLDER = "monitored_files"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(MONITOR_FOLDER, exist_ok=True)


with app.app_context():
    db.create_all()



# ---------------- HOME ----------------

@app.route("/")
def home():
    return render_template("index.html")


# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        fullname = request.form["fullname"]
        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]


        existing = User.query.filter_by(
            username=username
        ).first()


        if existing:
            return "Username already exists"


        user = User(
            fullname=fullname,
            username=username,
            email=email,
            password=password
        )


        db.session.add(user)
        db.session.commit()


        return redirect(
            url_for("login")
        )


    return render_template(
        "register.html"
    )





# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET","POST"])
def login():

    if request.method == "POST":


        username = request.form["username"]
        password = request.form["password"]


        user = User.query.filter_by(
            username=username,
            password=password
        ).first()



        if user:

            session["user_id"] = user.id

            return redirect(
                url_for("dashboard")
            )


        return "Invalid Login"



    return render_template(
        "login.html"
    )






# ---------------- LOGOUT ----------------

@app.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("login")
    )







# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    user = User.query.filter_by(
        id=session["user_id"]
    ).first()


    total = EmailScan.query.count()

    blocked = EmailScan.query.filter_by(
        status="Blocked"
    ).count()

    safe = EmailScan.query.filter_by(
        status="Safe"
    ).count()

    suspicious = EmailScan.query.filter_by(
        status="Suspicious"
    ).count()


    detection_rate = 0

    if total > 0:
        detection_rate = round(((blocked+suspicious) / total) * 100, 2)


    return render_template(
        "dashboard.html",
        user=user,
        total=total,
        blocked=blocked,
        safe=safe,
        suspicious=suspicious,
        detection_rate=detection_rate
    )

# ---------------- EMAIL SCANNER ----------------

@app.route("/scan", methods=["GET", "POST"])
def scan():

    if request.method == "POST":

        sender = request.form["sender"]
        subject = request.form["subject"]
        message = request.form["message"]

        result = check_email(subject, message)

        scan = EmailScan(
            sender=sender,
            subject=subject,
            message=message,
            status=result.get("status", "Unknown"),
            reason=", ".join(result.get("reason", [])),
            scan_time=datetime.now()
        )

        db.session.add(scan)
        db.session.commit()

        return render_template(
            "result.html",
            result=result
        )

    return render_template(
        "scan.html"
    )


# ---------------- HISTORY ----------------


@app.route("/history")
def history():


    scans = EmailScan.query.all()


    return render_template(
        "history.html",
        scans=scans
    )








# ---------------- BLOCKED EMAILS ----------------


@app.route("/blocked")
def blocked():


    emails = BlockedEmail.query.all()


    return render_template(
        "blocked.html",
        emails=emails
    )







# ---------------- ANALYTICS ----------------


@app.route("/analytics")
def analytics():


    total = EmailScan.query.count()


    blocked = EmailScan.query.filter_by(
        status="Blocked"
    ).count()



    return render_template(
        "analytics.html",
        total=total,
        blocked=blocked
    )








# ---------------- URL SCANNER ----------------

@app.route("/url_scanner", methods=["GET", "POST"])
def url_scanner():

    result = None

    if request.method == "POST":

        url = request.form.get("url")

        suspicious_words = [
            "login",
            "verify",
            "update",
            "secure",
            "bank",
            "password",
            "account",
            "free"
        ]

        score = 0

        for word in suspicious_words:
            if word in url.lower():
                score += 1

        if score >= 2:
            result = "🚨 Suspicious URL Detected - Possible Phishing Link"
        else:
            result = "✅ URL Looks Safe"

    return render_template(
        "url_scanner.html",
        result=result
    )

# ---------------- ATTACHMENT SCANNER ----------------


# ---------------- ATTACHMENT SCANNER ----------------

@app.route("/attachment_scanner", methods=["GET", "POST"])
def attachment_scanner():

    result = None

    if request.method == "POST":

        file = request.files.get("file")

        if file and file.filename:

            filename = file.filename.lower()

            # Save uploaded attachment
            upload_path = os.path.join(
                "uploads",
                file.filename
            )

            file.save(upload_path)


            # Basic attachment checking
            suspicious_extensions = [
                ".exe",
                ".bat",
                ".cmd",
                ".js",
                ".vbs",
                ".scr"
            ]


            if any(filename.endswith(ext) for ext in suspicious_extensions):

                result = (
                    "🚨 Suspicious Attachment Detected<br>"
                    "File: " + file.filename
                )

            else:

                result = (
                    "✅ Attachment Safe<br>"
                    "File: " + file.filename
                )

        else:

            result = "❌ No file selected"


    return render_template(
        "attachment_scanner.html",
        result=result
    )




# ---------------- FILE SHIELD UPLOAD ----------------

@app.route("/file_upload", methods=["GET", "POST"])
def file_upload():

    if request.method == "POST":

        file = request.files["file"]

        if file:

            filename = file.filename

            filepath = os.path.join(
                MONITOR_FOLDER,
                filename
            )

            file.save(filepath)


            file_hash = get_file_hash(filepath)

            protected = ProtectedFile(
                filename=filename,
                filepath=filepath,
                file_hash=file_hash,
                owner=session.get("username")
            )


            db.session.add(protected)
            db.session.commit()


            return redirect(
                url_for("security_monitor")
            )


    return render_template(
        "file_upload.html"
    )

# ---------------- SECURITY MONITOR ----------------


@app.route("/security_monitor")
def security_monitor():

    alerts = FileAlert.query.all()

    files = ProtectedFile.query.all()

    return render_template(
        "security_monitor.html",
        alerts=alerts,
        files=files
    )
# ---------------- FILE SCAN ----------------

@app.route("/run_file_scan")
def run_file_scan():
    print("🔥 FILE SCAN BUTTON CLICKED")
    with app.app_context():

        check_file_changes()


    return redirect(
        url_for("security_monitor")
    )

# ---------------- CONNECT ACCOUNT ----------------


@app.route("/connect")
def connect():


    return render_template(
        "connect.html"
    )






# ---------------- RUN ----------------


if __name__ == "__main__":

    app.run(
        debug=True
    )
