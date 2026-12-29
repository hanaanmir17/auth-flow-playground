"""Entry point for running the Auth Flow Playground development server."""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    # Listens on every network interface, so the debugger stays off unless
    # FLASK_DEBUG=1 is set: it lets anyone who can reach it run code.
    app.run(host="0.0.0.0", port=port)
