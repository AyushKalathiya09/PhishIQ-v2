"""
One-time migration script.
Run ONCE with:  python migrate_db.py
Safe to run multiple times — skips columns that already exist.
"""

import sqlite3
import os

DB_PATH = os.path.join("instance", "database.db")

def column_exists(cursor, table, column):
    cursor.execute(f"PRAGMA table_info({table})")
    return any(row[1] == column for row in cursor.fetchall())

def migrate():
    if not os.path.exists(DB_PATH):
        print(f"Database not found at {DB_PATH}. Start app normally — it will create a fresh one.")
        return

    conn = sqlite3.connect(DB_PATH)
    cur  = conn.cursor()

    added = []

    if not column_exists(cur, "user", "failed_attempts"):
        cur.execute("ALTER TABLE user ADD COLUMN failed_attempts INTEGER DEFAULT 0")
        added.append("user.failed_attempts")

    if not column_exists(cur, "user", "locked_until"):
        cur.execute("ALTER TABLE user ADD COLUMN locked_until DATETIME")
        added.append("user.locked_until")

    conn.commit()
    conn.close()

    if added:
        print("Migration successful. Added columns:", ", ".join(added))
    else:
        print("Nothing to migrate — all columns already exist.")

if __name__ == "__main__":
    migrate()