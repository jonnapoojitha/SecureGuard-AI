import re


def check_email(subject, message):

    text = (subject + " " + message).lower()

    score = 0
    reasons = []


    suspicious_keywords = {

        "password": 25,
        "verify account": 25,
        "click here": 20,
        "urgent": 10,
        "login": 15,
        "bank": 15,
        "free money": 30,
        "claim prize": 25,
        "winner": 20,
        "reward": 15,
        "otp": 25,
        "confirm account": 25,
        "security alert": 15,
        "update payment": 25,
        "bitcoin": 15,
        "crypto": 15,
        "wallet": 15,
        "account has been locked": 30,
        "account will be suspended": 30,
        "install update": 20,
        "download now": 20
    }


    for word, points in suspicious_keywords.items():

        if word in text:
            score += points
            reasons.append(
                f"Suspicious keyword detected: {word}"
            )


    if re.search(r"https?://", text):

        score += 25
        reasons.append(
            "Suspicious link detected"
        )


    dangerous_domains = [
        "grabify.link",
        "iplogger.org",
        "iplogger.com",
        "bit.do",
        "cutt.ly",
        "rb.gy",
        "tinyurl.com",
        "bit.ly"
    ]


    for domain in dangerous_domains:

        if domain in text:
            score += 35
            reasons.append(
                f"Dangerous domain detected: {domain}"
            )


    dangerous_files = [
        ".exe",
        ".apk",
        ".bat",
        ".cmd",
        ".scr",
        ".js",
        ".jar",
        ".vbs",
        ".ps1",
        ".zip"
    ]


    for ext in dangerous_files:

        if ext in text:
            score += 30
            reasons.append(
                f"Dangerous attachment detected: {ext}"
            )


    if score > 100:
        score = 100


    if score >= 70:

        status = "Blocked"
        level = "HIGH"

    elif score >= 30:

        status = "Suspicious"
        level = "MEDIUM"

    else:

        status = "Safe"
        level = "LOW"


    return {
        "status": status,
        "score": score,
        "level": level,
        "reason": reasons
    }
