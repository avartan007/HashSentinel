#!/usr/bin/env python3
"""Flask web application for file security scanning."""

import os
import hashlib
import tempfile
from dotenv import load_dotenv
from flask import Flask, render_template, request, jsonify, Response
from src.scanner import FileScanner
from src.database import ThreatDatabase
from src.router import FileRouter

load_dotenv()

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024  # 32 MB limit


@app.route("/robots.txt")
def robots_txt():
    body = (
        "User-agent: *\nAllow: /\nDisallow: /api/\n\n"
        "User-agent: GPTBot\nDisallow: /\n\n"
        "User-agent: ClaudeBot\nDisallow: /\n\n"
        "User-agent: Google-Extended\nDisallow: /\n"
    )
    return Response(body, mimetype="text/plain")


@app.after_request
def add_security_headers(response):
    response.headers.pop("Server", None)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.route("/health")
def health_check():
    return jsonify({"status": "ok"}), 200

# Initialize components
api_key = os.getenv("VT_API_KEY")
scanner = FileScanner(api_key=api_key)
db = ThreatDatabase()
router = FileRouter()

# File validation constants
MAX_FILE_SIZE = 32 * 1024 * 1024  # 32 MB
DANGEROUS_EXTENSIONS = {
    '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.js',
    '.jar', '.zip', '.rar', '.7z', '.iso', '.img', '.dmg', '.msi',
    '.dll', '.sys', '.drv', '.ocx', '.cab', '.msp', '.ps1'
}
SAFE_EXTENSIONS = {
    '.pdf', '.txt', '.doc', '.docx', '.xlsx', '.xls', '.pptx', '.ppt',
    '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.svg', '.mp3', '.mp4'
}


def format_bytes(bytes_val):
    """Format bytes to human-readable size."""
    for unit in ['B', 'KB', 'MB']:
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} GB"


def get_risk_color(risk_level):
    """Get CSS color for risk level."""
    colors = {
        "CLEAN": "#27ae60",
        "SUSPICIOUS": "#f39c12",
        "MALICIOUS": "#e74c3c",
        "UNKNOWN": "#95a5a6"
    }
    return colors.get(risk_level, "#95a5a6")


def calculate_file_hash(file_path):
    """Calculate SHA-256 hash of file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def classify_risk_by_extension(extension):
    """Pre-classify risk based on file extension."""
    ext = extension.lower()
    if ext in DANGEROUS_EXTENSIONS:
        return "SUSPICIOUS"
    elif ext in SAFE_EXTENSIONS:
        return "CLEAN"
    return "UNKNOWN"


# Routes
@app.route("/")
def home():
    """Serve the home/hero page."""
    return render_template("home.html")


@app.route("/scanner")
def scanner_page():
    """Serve the file scanner page."""
    return render_template("scanner.html", has_api_key=bool(api_key))


@app.route("/features")
def features():
    """Serve the features/about page."""
    return render_template("features.html")


@app.route("/scan", methods=["POST"])
def scan():
    """Handle file upload and scan with multi-stage pipeline."""
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    try:
        # Save to temporary location
        with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(file.filename)[1]) as tmp:
            file.save(tmp.name)
            tmp_path = tmp.name

        # STAGE 1: Validate file size
        try:
            file_size = os.path.getsize(tmp_path)
            if file_size > MAX_FILE_SIZE:
                return jsonify({
                    "error": f"File exceeds 32 MB limit ({format_bytes(file_size)})"
                }), 400
        except Exception as e:
            return jsonify({"error": f"File size validation failed: {str(e)}"}), 400

        # STAGE 2: Compute hash and validate type
        try:
            file_hash = calculate_file_hash(tmp_path)
            _, file_ext = os.path.splitext(file.filename)
            extension_risk = classify_risk_by_extension(file_ext)
        except Exception as e:
            return jsonify({"error": f"File processing failed: {str(e)}"}), 400

        # STAGE 3 & 4: Scan the file
        result = scanner.analyze_file(tmp_path)
        
        # Ensure hash is populated
        result["hash"] = file_hash
        result["filename"] = file.filename
        result["size_bytes"] = file_size
        
        # Add size formatting
        result["size_formatted"] = format_bytes(file_size)

        # Add color for frontend
        result["color"] = get_risk_color(result["risk_level"])

        # Check if the file is a duplicate scan
        is_duplicate = False
        try:
            is_duplicate = db.get_file(file_hash) is not None
        except Exception as db_err:
            app.logger.warning(f"Database lookup failed: {str(db_err)}")

        # STAGE 5: Route the file to appropriate categorized folder
        try:
            routed, route_msg = router.route_file(tmp_path, file.filename, result["risk_level"], is_duplicate=is_duplicate)
            result["routed"] = routed
            result["route_message"] = route_msg
        except Exception as route_err:
            app.logger.error(f"Routing failed: {str(route_err)}")
            result["routed"] = False
            result["route_message"] = f"Failed to route file: {str(route_err)}"

        # LOGGING STAGE: Store in database for audit trail
        try:
            db.add_file(
                file_hash,
                file.filename,
                file_size,
                result["risk_level"],
                result.get("source", "Web Upload"),
                result.get("reason", "No specific threat detected")
            )
        except Exception as log_err:
            app.logger.warning(f"Database logging failed: {str(log_err)}")
        
        # Clean up temp file
        try:
            os.remove(tmp_path)
        except:
            pass

        return jsonify(result)

    except Exception as e:
        app.logger.error(f"Scan error: {str(e)}")
        return jsonify({"error": "Internal scan error."}), 500


@app.route("/history", methods=["GET"])
def get_history():
    """Get recent scan history."""
    try:
        # Get recent scans from database
        history = db.get_recent_scans(limit=10)
        return jsonify({"history": history})
    except Exception as e:
        app.logger.error(f"History error: {str(e)}")
        return jsonify({"history": [], "error": "Unable to load scan history."}), 500


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({"status": "ok", "api_key_configured": bool(api_key)})


@app.route("/scan_local", methods=["POST"])
def scan_local():
    """Scan local directory or file on the system."""
    data = request.json or {}
    target_path = data.get("path")
    quarantine = data.get("quarantine", False)
    recursive = data.get("recursive", True)

    if not target_path:
        return jsonify({"error": "Path parameter is required"}), 400

    target_path = os.path.abspath(target_path)
    if not os.path.exists(target_path):
        return jsonify({"error": f"Path '{target_path}' does not exist"}), 404

    # Reset rate limiting flag for the scanner at the start of a scan
    scanner.reset_rate_limit()

    scanned_files = []
    summary = {
        "total": 0,
        "clean": 0,
        "suspicious": 0,
        "malicious": 0,
        "skipped": 0,
        "quarantined": 0,
        "failed": 0
    }

    # Helper function to check if directory should be skipped
    def should_skip_dir(name):
        return name.startswith('.') or name.lower() in {
            "node_modules", "venv", ".git", "library", "system", 
            "__pycache__", "cache", "tmp", "temp", "files"
        }

    # Find files to scan
    files_to_scan = []
    if os.path.isfile(target_path):
        files_to_scan.append(target_path)
    else:
        if recursive:
            for root, dirs, filenames in os.walk(target_path):
                dirs[:] = [d for d in dirs if not should_skip_dir(d)]
                for f in filenames:
                    if not f.startswith('.'):
                        files_to_scan.append(os.path.join(root, f))
        else:
            try:
                for entry in os.scandir(target_path):
                    if entry.is_file() and not entry.name.startswith('.'):
                        files_to_scan.append(entry.path)
            except Exception as e:
                app.logger.error(f"Failed to list directory: {str(e)}")
                return jsonify({"error": "Failed to list target directory."}), 500

    # Limit maximum files to scan in one session for performance and resource safety
    MAX_LOCAL_FILES = 500
    skipped_by_limit = 0
    if len(files_to_scan) > MAX_LOCAL_FILES:
        skipped_by_limit = len(files_to_scan) - MAX_LOCAL_FILES
        files_to_scan = files_to_scan[:MAX_LOCAL_FILES]

    for file_path in files_to_scan:
        file_name = os.path.basename(file_path)
        try:
            # 1. Size check
            size_bytes = os.path.getsize(file_path)
            if size_bytes > 100 * 1024 * 1024:
                summary["skipped"] += 1
                scanned_files.append({
                    "path": file_path,
                    "filename": file_name,
                    "status": "SKIPPED",
                    "risk_level": "UNKNOWN",
                    "reason": "File size exceeds local scan limit of 100MB",
                    "action_taken": "None"
                })
                continue

            # 2. Scan the file
            res = scanner.analyze_file(file_path)
            risk = res.get("risk_level", "UNKNOWN")

            # Update stats
            if risk == "CLEAN":
                summary["clean"] += 1
            elif risk == "SUSPICIOUS":
                summary["suspicious"] += 1
            elif risk == "MALICIOUS":
                summary["malicious"] += 1
            else:
                summary["skipped"] += 1

            action_taken = "None"
            # 3. Active quarantine/routing if threat detected
            if quarantine and risk in ["MALICIOUS", "SUSPICIOUS"]:
                # Check duplicate in threat database
                is_duplicate = False
                file_hash = res.get("hash")
                if file_hash:
                    try:
                        is_duplicate = db.get_file(file_hash) is not None
                    except:
                        pass
                
                # Route file
                routed, route_msg = router.route_file(file_path, file_name, risk, is_duplicate=is_duplicate)
                if routed:
                    summary["quarantined"] += 1
                    action_taken = route_msg
                    # True quarantine: delete original file
                    try:
                        os.remove(file_path)
                        action_taken += " (Original Deleted)"
                    except Exception as rm_err:
                        action_taken += f" (Delete Failed: {str(rm_err)})"
                else:
                    action_taken = f"Quarantine Failed: {route_msg}"

            # 4. Log scan to threat database
            if res.get("hash"):
                try:
                    db.add_file(
                        res["hash"],
                        file_name,
                        size_bytes,
                        risk,
                        res.get("source", "Local Scan"),
                        res.get("reason", "No threat detected")
                    )
                except Exception as log_err:
                    app.logger.warning(f"Database logging failed for {file_name}: {str(log_err)}")

            scanned_files.append({
                "path": file_path,
                "filename": file_name,
                "status": res.get("status", "SCANNED"),
                "risk_level": risk,
                "reason": res.get("reason"),
                "source": res.get("source", "Heuristics"),
                "size_formatted": format_bytes(size_bytes),
                "action_taken": action_taken
            })
            summary["total"] += 1

        except Exception as file_err:
            summary["failed"] += 1
            scanned_files.append({
                "path": file_path,
                "filename": file_name,
                "status": "ERROR",
                "risk_level": "UNKNOWN",
                "reason": str(file_err),
                "action_taken": "None"
            })

    result = {
        "target_path": target_path,
        "files_scanned": scanned_files,
        "summary": summary,
        "skipped_by_limit": skipped_by_limit,
        "api_rate_limited": scanner.rate_limited
    }
    return jsonify(result)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=os.environ.get("FLASK_ENV") == "development")
