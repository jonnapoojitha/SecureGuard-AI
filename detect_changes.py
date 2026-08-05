import os
import sqlite3
from datetime import datetime

from hash_utils import get_file_hash


# Folder to monitor
MONITOR_FOLDER = "monitored_files"

# Database
DATABASE = "instance/secureguard.db"

def start_scan():

    print("\n🔍 File Integrity Monitoring Started...\n")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    checked_files = set()

    total_alerts = 0


    if not os.path.exists(MONITOR_FOLDER):
        print("❌ monitored_files folder not found")
        return


    for filename in os.listdir(MONITOR_FOLDER):

        # avoid duplicate checking
        if filename in checked_files:
            continue

        checked_files.add(filename)


        filepath = os.path.join(
            MONITOR_FOLDER,
            filename
        )


        if not os.path.isfile(filepath):
            continue


        print("Checking:", filename)


        current_hash = get_file_hash(filepath)


        cursor.execute(
            """
            SELECT hash_value 
            FROM files
            WHERE filename=?
            """,
            (filename,)
        )


        result = cursor.fetchone()



        if result:


            old_hash = result[0]


            if old_hash != current_hash:


                print("🚨 SECURITY ALERT")
                print("File:", filename)


                cursor.execute(
                    """
                    UPDATE files
                    SET status=?,
                    modified_time=?
                    WHERE filename=?
                    """,
                    (
                        "Modified",
                        datetime.now(),
                        filename
                    )
                )


                total_alerts += 1



            else:

                print("✅ No Change:", filename)



        else:


            cursor.execute(
                """
                INSERT INTO files
                (
                filename,
                hash_value,
                status,
                modified_time
                )
                VALUES (?,?,?,?)
                """,
                (
                    filename,
                    current_hash,
                    "Secure",
                    datetime.now()
                )
            )


            print("✅ Added New File:", filename)



    conn.commit()
    conn.close()



    print("\nScan Completed ✅")


    if total_alerts > 0:

        print(
            "\n🚨 TOTAL ALERTS:",
            total_alerts
        )

        print(
            "WARNING! Protected files have been modified."
        )



if __name__ == "__main__":

    start_scan()
