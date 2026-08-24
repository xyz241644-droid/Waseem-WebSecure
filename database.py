import sqlite3
import json
from datetime import datetime


# ==========================================
# WebSecure v0.8
# Secure SQLite Database Layer
# ==========================================

DATABASE_NAME = "websecure.db"


# ==========================================
# Connection
# ==========================================

def get_connection():

    connection = sqlite3.connect(
        DATABASE_NAME,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


# ==========================================
# Database Initialization
# ==========================================

def initialize_database():

    connection = get_connection()

    try:

        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                url TEXT NOT NULL,

                final_url TEXT,

                score INTEGER NOT NULL DEFAULT 0,

                grade TEXT,

                rating TEXT,

                summary TEXT,

                scan_time TEXT NOT NULL,

                result_json TEXT,

                scan_status TEXT DEFAULT 'success',

                started_at TEXT,

                finished_at TEXT,

                duration REAL DEFAULT 0

            )
        """)

        # ----------------------------------
        # Migration
        # ----------------------------------

        cursor.execute("""
            PRAGMA table_info(scans)
        """)

        columns = {
            row["name"]
            for row in cursor.fetchall()
        }

        migrations = {

            "scan_status": """
                ALTER TABLE scans
                ADD COLUMN scan_status TEXT
                DEFAULT 'success'
            """,

            "started_at": """
                ALTER TABLE scans
                ADD COLUMN started_at TEXT
            """,

            "finished_at": """
                ALTER TABLE scans
                ADD COLUMN finished_at TEXT
            """,

            "duration": """
                ALTER TABLE scans
                ADD COLUMN duration REAL
                DEFAULT 0
            """
        }

        for column, sql in migrations.items():

            if column not in columns:

                cursor.execute(sql)

        # ----------------------------------
        # Indexes
        # ----------------------------------

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scans_scan_time
            ON scans(scan_time)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scans_score
            ON scans(score)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scans_grade
            ON scans(grade)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_scans_status
            ON scans(scan_status)
        """)

        connection.commit()

    finally:

        connection.close()


# ==========================================
# Save Scan
# ==========================================

def save_scan(result):

    if not isinstance(result, dict):

        raise TypeError(
            "result يجب أن يكون dictionary."
        )

    connection = get_connection()

    try:

        cursor = connection.cursor()

        scan_time = result.get(
            "scan_time"
        )

        if not scan_time:

            scan_time = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

        # ----------------------------------
        # Complete JSON result
        # ----------------------------------

        result_json = json.dumps(
            result,
            ensure_ascii=False,
            default=str
        )

        # ----------------------------------
        # Values
        # ----------------------------------

        url = str(
            result.get(
                "url",
                ""
            )
        )

        final_url = str(
            result.get(
                "final_url",
                ""
            )
        )

        score = int(
            result.get(
                "score",
                0
            ) or 0
        )

        score = max(
            0,
            min(
                score,
                100
            )
        )

        grade = str(
            result.get(
                "grade",
                ""
            )
        )

        rating = str(
            result.get(
                "rating",
                ""
            )
        )

        summary = str(
            result.get(
                "summary",
                ""
            )
        )

        scan_status = str(
            result.get(
                "scan_status",
                "success"
            )
        )

        started_at = result.get(
            "started_at"
        )

        finished_at = result.get(
            "finished_at"
        )

        duration = result.get(
            "duration",
            0
        ) or 0

        try:

            duration = float(
                duration
            )

        except (TypeError, ValueError):

            duration = 0

        # ----------------------------------
        # Insert
        # ----------------------------------

        cursor.execute("""
            INSERT INTO scans (

                url,
                final_url,
                score,
                grade,
                rating,
                summary,
                scan_time,
                result_json,
                scan_status,
                started_at,
                finished_at,
                duration

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            url,
            final_url,
            score,
            grade,
            rating,
            summary,
            scan_time,
            result_json,
            scan_status,
            started_at,
            finished_at,
            duration

        ))

        connection.commit()

        return cursor.lastrowid

    finally:

        connection.close()


# ==========================================
# Get All Scans
# ==========================================

def get_all_scans():

    connection = get_connection()

    try:

        cursor = connection.cursor()

        cursor.execute("""
            SELECT

                id,
                url,
                final_url,
                score,
                grade,
                rating,
                summary,
                scan_time,
                scan_status,
                started_at,
                finished_at,
                duration

            FROM scans

            ORDER BY id DESC
        """)

        return cursor.fetchall()

    finally:

        connection.close()


# ==========================================
# Get Single Scan
# ==========================================

def get_scan(scan_id):

    connection = get_connection()

    try:

        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM scans
            WHERE id = ?
        """, (scan_id,))

        scan = cursor.fetchone()

        if scan is None:

            return None

        data = dict(scan)

        # ----------------------------------
        # Restore JSON
        # ----------------------------------

        result_json = data.get(
            "result_json"
        )

        if result_json:

            try:

                result = json.loads(
                    result_json
                )

                if not isinstance(
                    result,
                    dict
                ):

                    return data

                result.setdefault(
                    "scan_status",
                    data.get(
                        "scan_status",
                        "success"
                    )
                )

                result.setdefault(
                    "started_at",
                    data.get(
                        "started_at"
                    )
                )

                result.setdefault(
                    "finished_at",
                    data.get(
                        "finished_at"
                    )
                )

                result.setdefault(
                    "duration",
                    data.get(
                        "duration",
                        0
                    )
                )

                result.setdefault(
                    "scan_time",
                    data.get(
                        "scan_time"
                    )
                )

                result.setdefault(
                    "url",
                    data.get(
                        "url",
                        ""
                    )
                )

                result.setdefault(
                    "final_url",
                    data.get(
                        "final_url",
                        ""
                    )
                )

                result.setdefault(
                    "score",
                    data.get(
                        "score",
                        0
                    )
                )

                result.setdefault(
                    "grade",
                    data.get(
                        "grade",
                        "F"
                    )
                )

                result.setdefault(
                    "rating",
                    data.get(
                        "rating",
                        "ضعيف"
                    )
                )

                result.setdefault(
                    "summary",
                    data.get(
                        "summary",
                        ""
                    )
                )

                return result

            except (
                json.JSONDecodeError,
                TypeError,
                ValueError
            ):

                pass

        return data

    finally:

        connection.close()


# ==========================================
# Delete Scan
# ==========================================

def delete_scan(scan_id):

    connection = get_connection()

    try:

        cursor = connection.cursor()

        cursor.execute("""
            DELETE FROM scans
            WHERE id = ?
        """, (scan_id,))

        deleted = cursor.rowcount

        connection.commit()

        return deleted > 0

    finally:

        connection.close()


# ==========================================
# Dashboard Statistics
# ==========================================

def get_statistics():

    connection = get_connection()

    try:

        cursor = connection.cursor()

        # ----------------------------------
        # Total
        # ----------------------------------

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM scans
        """)

        total = cursor.fetchone()["total"]

        # ----------------------------------
        # Average
        # ----------------------------------

        cursor.execute("""
            SELECT AVG(score) AS average
            FROM scans
        """)

        average_value = (
            cursor.fetchone()["average"]
        )

        average = round(
            average_value or 0,
            1
        )

        # ----------------------------------
        # Highest
        # ----------------------------------

        cursor.execute("""
            SELECT MAX(score) AS highest
            FROM scans
        """)

        highest = (
            cursor.fetchone()["highest"]
            or 0
        )

        # ----------------------------------
        # Lowest
        # ----------------------------------

        cursor.execute("""
            SELECT MIN(score) AS lowest
            FROM scans
        """)

        lowest = (
            cursor.fetchone()["lowest"]
            or 0
        )

        # ----------------------------------
        # Grade Distribution
        # ----------------------------------

        grades = {

            "A": 0,
            "B": 0,
            "C": 0,
            "D": 0,
            "F": 0

        }

        cursor.execute("""
            SELECT
                grade,
                COUNT(*) AS count

            FROM scans

            GROUP BY grade
        """)

        for row in cursor.fetchall():

            grade = row["grade"]

            if grade in grades:

                grades[grade] = (
                    row["count"]
                )

        # ----------------------------------
        # Latest Scans
        # ----------------------------------

        cursor.execute("""
            SELECT

                id,
                url,
                score,
                grade,
                rating,
                scan_time,
                scan_status,
                duration

            FROM scans

            ORDER BY id DESC

            LIMIT 5
        """)

        latest = cursor.fetchall()

        return {

            "total": total,

            "average": average,

            "highest": highest,

            "lowest": lowest,

            "grades": grades,

            "latest": latest

        }

    finally:

        connection.close()


# ==========================================
# Initialize Database
# ==========================================

if __name__ == "__main__":

    initialize_database()

    print("=" * 55)

    print(
        "WebSecure Database"
    )

    print(
        "Database initialized successfully."
    )

    print("=" * 55)