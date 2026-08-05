import os
import sqlite3
from hash_utils import get_file_hash

folder = "monitored_files"

conn = sqlite3.connect("database.db")
cursor = conn.cursor()

for file in os.listdir(folder):

    path = os.path.join(folder, file)

    if os.path.isfile(path):

        file_hash = get_file_hash(path)

        cursor.execute(
            "INSERT INTO files(filename, hash) VALUES(?, ?)",
            (file, file_hash)
        )

conn.commit()
conn.close()

print("Hashes Saved Successfully")
