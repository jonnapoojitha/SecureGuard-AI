import sqlite3

DATABASE = "instance/secureguard.db"

conn = sqlite3.connect(DATABASE)

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS files(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT UNIQUE,
    hash_value TEXT,
    status TEXT,
    modified_time TEXT
)
""")

conn.commit()
conn.close()

print("files table created successfully ✅")
