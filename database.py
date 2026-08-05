from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fullname = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    gmail_connected = db.Column(db.Boolean, default=False)

class LoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50))
    status = db.Column(db.String(20))
    ip_address = db.Column(db.String(100))
    login_time = db.Column(db.DateTime, default=datetime.utcnow)

class BlockedEmail(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    sender = db.Column(db.String(150))
    subject = db.Column(db.String(250))

    risk_score = db.Column(db.Integer)
    risk_level = db.Column(db.String(50))

    reason = db.Column(db.String(300))
    threat_details = db.Column(db.Text)

    possible_harm = db.Column(db.Text)

    detected_by = db.Column(db.String(100))

    blocked_date = db.Column(db.DateTime, default=datetime.utcnow)

class EmailScan(db.Model):
    id = db.Column(db.Integer, primary_key=True)

    sender = db.Column(db.String(100))
    subject = db.Column(db.String(200))
    message = db.Column(db.Text)

    status = db.Column(db.String(20))
    reason = db.Column(db.String(200))

    scan_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )
class ProtectedFile(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    filename = db.Column(
        db.String(200),
        nullable=False
    )

    filepath = db.Column(
        db.String(500)
    )

    file_hash = db.Column(
        db.String(255)
    )

    owner = db.Column(
        db.String(100)
    )

    upload_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )



class FileAlert(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    filename = db.Column(
        db.String(200)
    )

    old_hash = db.Column(
        db.String(255)
    )

    new_hash = db.Column(
        db.String(255)
    )

    status = db.Column(
        db.String(50)
    )

    alert_time = db.Column(
        db.DateTime,
        default=datetime.utcnow
    )
