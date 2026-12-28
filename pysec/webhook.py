#!/usr/bin/env python3
"""
Webhook handler for pysec - receives scan results from CI/CD
"""

import json
import hmac
import hashlib
import os
import re
import uuid
from pathlib import Path
from flask import Flask, request, jsonify
from datetime import datetime


app = Flask(__name__)

RESULTS_DIR = Path("scan-results")


def get_secret():
    # Read when needed, so it also works under gunicorn and "flask run".
    return os.environ.get("WEBHOOK_SECRET", "")


def verify_signature(payload, secret):
    signature = request.headers.get("X-Signature", "")
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode())


def safe_name(value):
    """Turn a repository or branch name into text that cannot change the folder."""
    return re.sub(r"[^A-Za-z0-9_-]+", "-", str(value)).strip("-")[:80] or "unknown"


@app.route("/webhook", methods=["POST"])
def handle_webhook():
    secret = get_secret()
    if not secret:
        return jsonify({"error": "WEBHOOK_SECRET is not set on the server"}), 503
    if not verify_signature(request.get_data(), secret):
        return jsonify({"error": "Invalid signature"}), 401
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("results", {}), dict):
        return jsonify({"error": "Expected a JSON object"}), 400
    
    if data.get("event") == "scan_completed":
        results = data.get("results", {})
        repo = data.get("repository", "unknown")
        branch = data.get("branch", "unknown")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = RESULTS_DIR / f"{safe_name(repo)}_{safe_name(branch)}_{timestamp}_{uuid.uuid4().hex[:8]}.json"
        
        RESULTS_DIR.mkdir(exist_ok=True)
        filename.write_text(json.dumps(results, indent=2))
        
        summary = results.get("summary", {})
        
        return jsonify({
            "status": "stored",
            "file": str(filename),
            "summary": summary,
            "message": f"Found {summary.get('total', 0)} issues"
        })
    
    return jsonify({"error": "Unknown event"}), 400


@app.route("/results", methods=["GET"])
def list_results():
    if not RESULTS_DIR.exists():
        return jsonify({"results": []})
    
    results = []
    for f in RESULTS_DIR.glob("*.json"):
        data = json.loads(f.read_text())
        results.append({
            "file": f.name,
            "summary": data.get("summary", {}),
            "timestamp": f.stat().st_mtime
        })
    
    return jsonify({"results": sorted(results, key=lambda x: x["timestamp"], reverse=True)})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "timestamp": datetime.now().isoformat()})


if __name__ == "__main__":
    if not get_secret():
        raise SystemExit("Set the WEBHOOK_SECRET environment variable first")
    app.run(host="0.0.0.0", port=8080)