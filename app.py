"""
app.py - run the central platform locally for DEVELOPMENT only.

    python app.py            -> http://127.0.0.1:5000

Binds to 127.0.0.1 (not 0.0.0.0) so it is not exposed to the local network.
For production use `serve.py` (waitress) or gunicorn - never this file.
"""

import os

from backend import create_app

if __name__ == "__main__":
    os.environ.setdefault("APP_ENV", "development")
    app = create_app()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
