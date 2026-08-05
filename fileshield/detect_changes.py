import os
import sqlite3
from datetime import datetime
from fileshield.hash_utils import get_file_hash


DB_PATH = "instance/secureguard.db"
MONITOR_FOLDER = "monitored_files"


def check_file_changes():

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    alert_count = 0

    files = os.listdir(MONITOR_FOLDER)

    for filename in files:

        filepath = os.path.join(MONITOR_FOLDER, filename)

        if os.path.isfile(filepath):

            new_hash = get_file_hash(filepath)

            cursor.execute(
                """
                SELECT file_hash 
                FROM protected_file
                WHERE filename = ?
                """,
                (filename,)
            )

            result = cursor.fetchone()

            if result:

                old_hash = result[0]

                if old_hash != new_hash:

                    alert_count += 1

                    cursor.execute(
                        """
                        INSERT INTO file_alert
                        (filename, old_hash, new_hash, status, alert_time)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                          filename,
                          old_hash,
                          new_hash,
                          "Modified",
                          datetime.now()
                        )
                    )

                    print(f"🚨 ALERT: {filename} modified")

                else:
                    print(f"✅ No Change: {filename}")

    conn.commit()
    conn.close()

    return alert_count


if __name__ == "__main__":
    check_file_changes()
