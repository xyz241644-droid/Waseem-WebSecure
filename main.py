# ==========================================
# WebSecure v1.0
# Final Launcher
# Defensive Website Security Scanner
# ==========================================

import os
import sys
import socket
import traceback


# ==========================================
# Configuration
# ==========================================

HOST = "0.0.0.0"
PORT = 5000


# ==========================================
# Project Directory
# ==========================================

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)


# ==========================================
# Startup Banner
# ==========================================

def print_banner():

    print()
    print("=" * 60)
    print("              WebSecure v1.0")
    print("       Defensive Website Scanner")
    print("=" * 60)
    print()
    print("Security scanner is starting...")
    print()


# ==========================================
# Check Required Files
# ==========================================

def check_project_files():

    required_files = [
        "app.py",
        "scanner.py",
        "database.py"
    ]

    missing = []

    for filename in required_files:

        path = os.path.join(
            BASE_DIR,
            filename
        )

        if not os.path.isfile(path):
            missing.append(filename)

    if missing:

        print("ERROR: Missing project files:")
        print()

        for filename in missing:
            print(" -", filename)

        print()
        print(
            "Make sure all WebSecure files "
            "are in the same folder."
        )

        return False

    return True


# ==========================================
# Check Port
# ==========================================

def check_port():

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    sock.settimeout(1)

    try:

        result = sock.connect_ex(
            ("127.0.0.1", PORT)
        )

        if result == 0:

            print(
                "WARNING: Port",
                PORT,
                "is already in use."
            )

            print(
                "Another WebSecure server "
                "may already be running."
            )

            print()

            return False

    except Exception:

        pass

    finally:

        sock.close()

    return True


# ==========================================
# Start Application
# ==========================================

def start_application():

    try:

        # Import Flask application
        from app import app

        print("WebSecure is ready.")
        print()

        print(
            "Local address:"
        )

        print(
            "http://127.0.0.1:5000"
        )

        print()

        print(
            "Network address:"
        )

        print(
            "http://0.0.0.0:5000"
        )

        print()

        print(
            "Press CTRL+C to stop the server."
        )

        print()

        # ----------------------------------
        # Production-style local settings
        # ----------------------------------

        app.run(

            host=HOST,

            port=PORT,

            debug=False,

            threaded=True

        )

    except ImportError as error:

        print()
        print(
            "ERROR: Could not import WebSecure."
        )

        print(
            str(error)
        )

        print()

        print(
            "Check that app.py, scanner.py "
            "and database.py are present."
        )

        return False

    except KeyboardInterrupt:

        print()
        print(
            "WebSecure stopped by user."
        )

        return True

    except OSError as error:

        print()
        print(
            "ERROR: Server could not start."
        )

        print(
            str(error)
        )

        print()

        print(
            "The port may already be in use."
        )

        return False

    except Exception as error:

        print()
        print(
            "ERROR: Unexpected application error."
        )

        print(
            str(error)
        )

        print()

        traceback.print_exc()

        return False

    return True


# ==========================================
# Main
# ==========================================

def main():

    print_banner()

    # --------------------------------------
    # Verify project
    # --------------------------------------

    if not check_project_files():

        print()
        print(
            "Startup aborted."
        )

        return

    print(
        "Project files: OK"
    )

    # --------------------------------------
    # Verify port
    # --------------------------------------

    if not check_port():

        print()
        print(
            "Startup aborted."
        )

        return

    print(
        "Port 5000: available"
    )

    print()

    # --------------------------------------
    # Start WebSecure
    # --------------------------------------

    start_application()


# ==========================================
# Entry Point
# ==========================================

if __name__ == "__main__":

    main()