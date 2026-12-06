"""Flask application server and REST API for ScamShield Hybrid AI."""

from __future__ import annotations

import gzip
import json
import os
from flask import Flask, jsonify, request
from flask_cors import CORS

from engine.analyzer import analyze_content
from engine.corpus import SAMPLE_SCENARIOS
from engine.llm_enricher import is_llm_env_configured
from engine.ml_classifier import get_classifier

app = Flask(__name__, static_folder="static", static_url_path="/static")
app.json.sort_keys = False
CORS(app)

# Eagerly warm the ML classifier at startup so the first request has zero training delay.
get_classifier()


def _has_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


@app.after_request
def apply_security_headers_and_gzip(response):
    """Attach security headers and gzip-compress large JSON 200 responses when supported."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")

    if (
        response.status_code == 200
        and not response.direct_passthrough
        and not response.headers.get("Content-Encoding")
        and "json" in (response.mimetype or "").lower()
        and "gzip" in request.headers.get("Accept-Encoding", "").lower()
    ):
        body = response.get_data()
        if len(body) >= 1024:
            compressed = gzip.compress(body, compresslevel=6)
            response.set_data(compressed)
            response.headers["Content-Encoding"] = "gzip"
            response.headers["Vary"] = "Accept-Encoding"
            response.headers["Content-Length"] = str(len(compressed))

    return response


@app.get("/")
def index():
    """Serve the single-page ScamShield AI frontend."""
    return app.send_static_file("index.html")


@app.get("/api/health")
def health():
    """Return service health and whether an LLM key is configured in env."""
    return jsonify(
        {
            "status": "ok",
            "engine": "ScamShield Hybrid AI v1.0",
            "llm_env_configured": is_llm_env_configured(),
        }
    )


@app.get("/api/samples")
def samples():
    """Return built-in interactive threat and legitimate control scenarios."""
    return jsonify({"samples": SAMPLE_SCENARIOS})


@app.get("/api/model-info")
def model_info():
    """Return ML validation metrics, model comparison, and confusion matrix."""
    return jsonify(get_classifier().get_model_card())


@app.post("/api/analyze")
def analyze():
    """Analyze text, URL, SMS, WhatsApp, email headers, or social engineering content."""
    raw_body = request.get_data(cache=True)
    if not raw_body or not raw_body.strip():
        return (
            jsonify(
                {
                    "error": "Please provide a message, URL, email, or offer to analyze."
                }
            ),
            400,
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return jsonify({"error": "Invalid JSON payload."}), 400

    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    has_input = (
        _has_text(payload.get("content"))
        or _has_text(payload.get("url"))
        or _has_text(payload.get("subject"))
    )
    if not has_input:
        return (
            jsonify(
                {
                    "error": "Please provide a message, URL, email, or offer to analyze."
                }
            ),
            400,
        )

    result = analyze_content(payload)
    return jsonify(result), 200


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
