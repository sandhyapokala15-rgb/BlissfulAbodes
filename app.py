"""Blissful Abodes — Student AWS Implementation Backend.

Single-file Flask application integrating:
- Amazon DynamoDB (BlissfulAbodes_Users, BlissfulAbodes_Rooms, BlissfulAbodes_Bookings)
  using least-privilege actions (GetItem, PutItem, UpdateItem, Scan) and conditional writes.
- Amazon SNS (BlissfulAbodes_Notifications) for booking, status, cancellation, and test alerts
  without broadcasting private customer emails or passwords.
- Session-based authentication, CSRF protection, role-based access control (guest/staff/admin),
  boto3 latency tracking, and interactive CLI admin creation (--create-admin).
"""

import argparse
from collections import deque
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
import getpass
import hmac
import logging
import os
import re
import secrets
import sys
import time
import uuid

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Logging Configuration (never log passwords, hashes, tokens, or AWS secrets)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("blissful_abodes")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1").strip() or "us-east-1"
DYNAMODB_USERS_TABLE = (
    os.environ.get("DYNAMODB_USERS_TABLE", "BlissfulAbodes_Users").strip()
    or "BlissfulAbodes_Users"
)
DYNAMODB_ROOMS_TABLE = (
    os.environ.get("DYNAMODB_ROOMS_TABLE", "BlissfulAbodes_Rooms").strip()
    or "BlissfulAbodes_Rooms"
)
DYNAMODB_BOOKINGS_TABLE = (
    os.environ.get("DYNAMODB_BOOKINGS_TABLE", "BlissfulAbodes_Bookings").strip()
    or "BlissfulAbodes_Bookings"
)
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

VALID_ROLES = ("guest", "staff", "admin")
VALID_ROOM_TYPES = ("Standard", "Deluxe", "Suite", "Executive")
VALID_ROOM_STATUSES = ("available", "occupied", "cleaning", "maintenance")
VALID_BOOKING_STATUSES = ("confirmed", "checked_in", "checked_out", "cancelled")
ACTIVE_BOOKING_STATUSES = ("confirmed", "checked_in")

MAX_STAY_NIGHTS = 30
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
ROOM_ID_REGEX = re.compile(r"^[A-Za-z0-9\-]{1,12}$")

BOTO_CONFIG = BotoConfig(
    retries={"max_attempts": 3, "mode": "standard"},
    connect_timeout=5,
    read_timeout=10,
)

# In-memory ring buffer for recent boto3 API latencies (per worker process)
BOTO3_LATENCY_LOG = deque(maxlen=25)

SAMPLE_ROOMS = [
    {
        "room_id": "101",
        "room_number": "101",
        "room_type": "Standard",
        "price_per_night": Decimal("120.00"),
        "capacity": 2,
        "status": "available",
        "description": "Cozy Standard Queen room with garden view, high-speed Wi-Fi, and work desk.",
    },
    {
        "room_id": "102",
        "room_number": "102",
        "room_type": "Standard",
        "price_per_night": Decimal("130.00"),
        "capacity": 2,
        "status": "available",
        "description": "Quiet Standard Double room near the courtyard with walk-in rain shower.",
    },
    {
        "room_id": "201",
        "room_number": "201",
        "room_type": "Deluxe",
        "price_per_night": Decimal("180.00"),
        "capacity": 3,
        "status": "available",
        "description": "Spacious Deluxe King room featuring a private balcony and espresso bar.",
    },
    {
        "room_id": "202",
        "room_number": "202",
        "room_type": "Deluxe",
        "price_per_night": Decimal("195.00"),
        "capacity": 3,
        "status": "available",
        "description": "Corner Deluxe room with panoramic skyline windows and seating lounge.",
    },
    {
        "room_id": "301",
        "room_number": "301",
        "room_type": "Suite",
        "price_per_night": Decimal("280.00"),
        "capacity": 4,
        "status": "available",
        "description": "Executive Suite with separate living room, soaking tub, and dining nook.",
    },
    {
        "room_id": "302",
        "room_number": "302",
        "room_type": "Suite",
        "price_per_night": Decimal("320.00"),
        "capacity": 4,
        "status": "available",
        "description": "Penthouse-level Signature Suite with wraparound terrace and lounge access.",
    },
]


def _resolve_secret_key():
    """Return configured FLASK_SECRET_KEY or an ephemeral key for single-worker dev."""
    configured = os.environ.get("FLASK_SECRET_KEY", "").strip()
    if configured and configured != "replace-with-64-char-random-hex-secret":
        return configured
    logger.warning(
        "FLASK_SECRET_KEY is not set; generating an ephemeral key. "
        "Export FLASK_SECRET_KEY before running multiple Gunicorn workers."
    )
    return secrets.token_hex(32)


app = Flask(__name__)
app.config["SECRET_KEY"] = _resolve_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# ---------------------------------------------------------------------------
# AWS SDK Helpers & Latency Tracking
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    """Return a cached or test-injected boto3 DynamoDB resource."""
    clients = app.extensions.setdefault("aws_clients", {})
    if "dynamodb_resource" not in clients:
        clients["dynamodb_resource"] = boto3.resource(
            "dynamodb", region_name=AWS_REGION, config=BOTO_CONFIG
        )
    return clients["dynamodb_resource"]


def get_sns_client():
    """Return a cached or test-injected boto3 SNS client."""
    clients = app.extensions.setdefault("aws_clients", {})
    if "sns_client" not in clients:
        clients["sns_client"] = boto3.client(
            "sns", region_name=AWS_REGION, config=BOTO_CONFIG
        )
    return clients["sns_client"]


def utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_latency(operation, target, started_at, status="OK", details=""):
    """Append a boto3 operation timing entry to the recent latency buffer."""
    elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
    BOTO3_LATENCY_LOG.appendleft(
        {
            "timestamp": utc_now_iso(),
            "operation": operation,
            "target": target,
            "latency_ms": elapsed_ms,
            "status": status,
            "details": details,
        }
    )


def parse_aws_error(exc, action_label="complete AWS request"):
    """Convert boto3 exceptions into clear, secret-free user-facing messages."""
    if isinstance(exc, NoCredentialsError):
        logger.error("AWS credentials missing while trying to %s", action_label)
        return (
            "Unable to locate AWS credentials. Verify that BlissfulAbodesEC2Role is "
            "attached to your EC2 instance or local AWS credentials are configured."
        )
    if isinstance(exc, ClientError):
        error_info = exc.response.get("Error", {})
        code = error_info.get("Code", "ClientError")
        logger.error("AWS ClientError (%s) while trying to %s", code, action_label)
        if code in ("AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"):
            return (
                f"AWS AccessDeniedException ({code}) while trying to {action_label}. "
                "Verify BlissfulAbodesAppPolicy ARNs, Region (us-east-1), and Account ID."
            )
        if code == "ResourceNotFoundException":
            return (
                f"AWS resource not found while trying to {action_label}. "
                "Verify the DynamoDB table or SNS topic exists in us-east-1."
            )
        if code == "ConditionalCheckFailedException":
            return "Conditional check failed in DynamoDB."
        if code in ("ProvisionedThroughputExceededException", "ThrottlingException"):
            return "DynamoDB is temporarily busy; please retry in a moment."
        return f"AWS error ({code}) while trying to {action_label}."
    if isinstance(exc, BotoCoreError):
        logger.error("BotoCoreError (%s) while trying to %s", type(exc).__name__, action_label)
        return f"AWS connectivity error while trying to {action_label}."
    logger.exception("Unexpected error while trying to %s", action_label)
    return f"Unexpected error while trying to {action_label}."


# ---------------------------------------------------------------------------
# DynamoDB Helpers (Using Only GetItem, PutItem, UpdateItem, Scan)
# ---------------------------------------------------------------------------
def ddb_get_item(table_name, key):
    """Fetch a single item from DynamoDB with latency tracking."""
    table = get_dynamodb_resource().Table(table_name)
    started = time.perf_counter()
    try:
        response = table.get_item(Key=key)
        item = response.get("Item")
        record_latency("dynamodb:GetItem", table_name, started, "OK", "hit" if item else "miss")
        return item
    except Exception as exc:
        record_latency("dynamodb:GetItem", table_name, started, "ERROR", type(exc).__name__)
        raise


def ddb_put_item(table_name, item, condition_expression=None, expr_names=None, expr_values=None):
    """Write an item to DynamoDB with optional ConditionExpression and latency tracking."""
    table = get_dynamodb_resource().Table(table_name)
    kwargs = {"Item": item}
    if condition_expression:
        kwargs["ConditionExpression"] = condition_expression
    if expr_names:
        kwargs["ExpressionAttributeNames"] = expr_names
    if expr_values:
        kwargs["ExpressionAttributeValues"] = expr_values

    started = time.perf_counter()
    try:
        table.put_item(**kwargs)
        record_latency("dynamodb:PutItem", table_name, started, "OK")
    except Exception as exc:
        record_latency("dynamodb:PutItem", table_name, started, "ERROR", type(exc).__name__)
        raise


def ddb_update_item(
    table_name,
    key,
    update_expression,
    expr_values,
    expr_names=None,
    condition_expression=None,
):
    """Update an item in DynamoDB with optional ConditionExpression and latency tracking."""
    table = get_dynamodb_resource().Table(table_name)
    kwargs = {
        "Key": key,
        "UpdateExpression": update_expression,
        "ExpressionAttributeValues": expr_values,
    }
    if expr_names:
        kwargs["ExpressionAttributeNames"] = expr_names
    if condition_expression:
        kwargs["ConditionExpression"] = condition_expression

    started = time.perf_counter()
    try:
        table.update_item(**kwargs)
        record_latency("dynamodb:UpdateItem", table_name, started, "OK")
    except Exception as exc:
        record_latency("dynamodb:UpdateItem", table_name, started, "ERROR", type(exc).__name__)
        raise


def ddb_scan_all(table_name):
    """Scan all items from a DynamoDB table with LastEvaluatedKey pagination."""
    table = get_dynamodb_resource().Table(table_name)
    items = []
    scan_kwargs = {}
    started = time.perf_counter()
    try:
        while True:
            response = table.scan(**scan_kwargs)
            items.extend(response.get("Items", []))
            last_key = response.get("LastEvaluatedKey")
            if not last_key:
                break
            scan_kwargs["ExclusiveStartKey"] = last_key
        record_latency("dynamodb:Scan", table_name, started, "OK", f"{len(items)} items")
        return items
    except Exception as exc:
        record_latency("dynamodb:Scan", table_name, started, "ERROR", type(exc).__name__)
        raise


def ensure_sample_rooms_seeded():
    """Seed Rooms 101-302 if the rooms table is currently empty."""
    rooms = ddb_scan_all(DYNAMODB_ROOMS_TABLE)
    if rooms:
        return rooms

    for room in SAMPLE_ROOMS:
        try:
            ddb_put_item(
                DYNAMODB_ROOMS_TABLE,
                dict(room),
                condition_expression="attribute_not_exists(room_id)",
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
    return ddb_scan_all(DYNAMODB_ROOMS_TABLE)


# ---------------------------------------------------------------------------
# Amazon SNS Helper (Shared Topic, Zero PII in Messages)
# ---------------------------------------------------------------------------
def publish_sns_notification(subject, message):
    """Publish a non-PII notification to the configured SNS topic.

    Returns (success: bool, detail: str). Never throws so core booking/check-in
    flows succeed even if SNS is unconfigured, while reporting clear status.
    """
    if not SNS_TOPIC_ARN or "YOUR_ACCOUNT_ID" in SNS_TOPIC_ARN:
        return False, "SNS_TOPIC_ARN is not configured with a valid AWS Account ID."

    sns = get_sns_client()
    started = time.perf_counter()
    try:
        response = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )
        msg_id = response.get("MessageId", "sent")
        record_latency("sns:Publish", "BlissfulAbodes_Notifications", started, "OK", msg_id[:16])
        return True, msg_id
    except Exception as exc:
        record_latency(
            "sns:Publish",
            "BlissfulAbodes_Notifications",
            started,
            "ERROR",
            type(exc).__name__,
        )
        return False, parse_aws_error(exc, "publish SNS notification")


# ---------------------------------------------------------------------------
# Session, CSRF & RBAC Helpers
# ---------------------------------------------------------------------------
def get_csrf_token():
    """Return or initialize the per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def validate_csrf_or_abort():
    """Validate the submitted CSRF token against the session token."""
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not submitted or not expected or not hmac.compare_digest(submitted, expected):
        abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


def get_current_user():
    """Return current logged-in user summary from session or None."""
    email = session.get("user_email")
    if not email:
        return None
    return {
        "email": email,
        "full_name": session.get("user_name", email),
        "role": session.get("user_role", "guest"),
    }


def login_required(view_func):
    """Require an authenticated session for the wrapped route."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    """Enforce server-side role authorization, returning HTTP 403 on mismatch."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login", next=request.path))
            if g.user.get("role") not in allowed_roles:
                abort(403, description="You do not have permission to perform this action.")
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


@app.before_request
def load_request_context():
    """Load current user and ensure CSRF token exists."""
    g.user = get_current_user()
    get_csrf_token()


@app.context_processor
def inject_template_globals():
    """Make user, CSRF token, and helper constants available in all templates."""
    return {
        "current_user": g.user,
        "csrf_token": get_csrf_token(),
        "valid_roles": VALID_ROLES,
        "valid_room_types": VALID_ROOM_TYPES,
        "valid_room_statuses": VALID_ROOM_STATUSES,
        "today_iso": date.today().isoformat(),
    }


# ---------------------------------------------------------------------------
# Domain Normalization & Date Validation Helpers
# ---------------------------------------------------------------------------
def _to_float(val, default=0.0):
    try:
        return float(val)
    except (TypeError, ValueError, InvalidOperation):
        return default


def _to_int(val, default=0):
    try:
        return int(val)
    except (TypeError, ValueError, InvalidOperation):
        return default


def normalize_room(item):
    """Normalize a DynamoDB room record for template rendering."""
    room_num = str(item.get("room_number") or item.get("room_id") or "")
    return {
        "room_id": str(item.get("room_id", room_num)),
        "room_number": room_num,
        "room_type": str(item.get("room_type", "Standard")),
        "price_per_night": _to_float(item.get("price_per_night"), 0.0),
        "capacity": _to_int(item.get("capacity"), 1),
        "status": str(item.get("status", "available")).lower(),
        "description": str(item.get("description", "")),
    }


def normalize_booking(item, room_lookup=None):
    """Normalize a DynamoDB booking record for template rendering."""
    room_id = str(item.get("room_id", ""))
    room_info = (room_lookup or {}).get(room_id, {})
    return {
        "booking_id": str(item.get("booking_id", "")),
        "room_id": room_id,
        "room_number": room_info.get("room_number", room_id),
        "room_type": room_info.get("room_type", ""),
        "guest_email": str(item.get("guest_email", "")),
        "check_in": str(item.get("check_in", "")),
        "check_out": str(item.get("check_out", "")),
        "nights": _to_int(item.get("nights"), 1),
        "total_price": _to_float(item.get("total_price"), 0.0),
        "status": str(item.get("status", "confirmed")).lower(),
        "created_at": str(item.get("created_at", "")),
    }


def parse_stay_dates(check_in_str, check_out_str):
    """Validate check-in and check-out dates and return (check_in, check_out, nights)."""
    if not check_in_str or not check_out_str:
        raise ValueError("Please select both check-in and check-out dates.")
    try:
        check_in_date = date.fromisoformat(check_in_str.strip())
        check_out_date = date.fromisoformat(check_out_str.strip())
    except ValueError as exc:
        raise ValueError("Dates must use YYYY-MM-DD format.") from exc

    today = date.today()
    if check_in_date < today:
        raise ValueError("Check-in date cannot be in the past.")
    if check_out_date <= check_in_date:
        raise ValueError("Check-out date must be after check-in date.")

    nights = (check_out_date - check_in_date).days
    if nights > MAX_STAY_NIGHTS:
        raise ValueError(f"Maximum stay length is {MAX_STAY_NIGHTS} nights per booking.")
    return check_in_date, check_out_date, nights


def dates_overlap(start_a, end_a, start_b, end_b):
    """Return True if [start_a, end_a) overlaps [start_b, end_b)."""
    return start_a < end_b and end_a > start_b


def build_session_summary():
    """Return sanitized view of the active Flask session structure for Admin inspection."""
    rows = []
    for key in sorted(session.keys()):
        raw_val = str(session.get(key, ""))
        if key == "csrf_token" and len(raw_val) > 12:
            display_val = f"{raw_val[:8]}...{raw_val[-6:]} (64-hex CSRF token)"
        else:
            display_val = raw_val
        rows.append(
            {
                "key": key,
                "value": display_val,
                "type": type(session.get(key)).__name__,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Public & Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    """Simple health probe endpoint."""
    return jsonify({"status": "ok", "region": AWS_REGION}), 200


@app.route("/")
def index():
    """Home page displaying seeded rooms and inline booking forms."""
    room_type_filter = request.args.get("room_type", "").strip()
    status_filter = request.args.get("status", "").strip().lower()
    rooms = []
    aws_error = None

    try:
        raw_rooms = ensure_sample_rooms_seeded()
        rooms = [normalize_room(r) for r in raw_rooms]
        rooms.sort(key=lambda r: (r["room_number"].zfill(6), r["room_id"]))
        if room_type_filter:
            rooms = [r for r in rooms if r["room_type"].lower() == room_type_filter.lower()]
        if status_filter:
            rooms = [r for r in rooms if r["status"] == status_filter]
    except Exception as exc:
        aws_error = parse_aws_error(exc, "load rooms from DynamoDB")
        flash(aws_error, "danger")

    return render_template(
        "index.html",
        rooms=rooms,
        room_type_filter=room_type_filter,
        status_filter=status_filter,
        aws_error=aws_error,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    """Guest registration backed by DynamoDB attribute_not_exists(email)."""
    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        validate_csrf_or_abort()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(full_name) < 2 or len(full_name) > 80:
            flash("Full name must be between 2 and 80 characters.", "danger")
            return render_template("register.html", full_name=full_name, email=email)
        if not EMAIL_REGEX.match(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html", full_name=full_name, email=email)
        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
            return render_template("register.html", full_name=full_name, email=email)
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html", full_name=full_name, email=email)

        user_item = {
            "email": email,
            "full_name": full_name,
            "password_hash": generate_password_hash(password),
            "role": "guest",
            "created_at": utc_now_iso(),
        }

        try:
            ddb_put_item(
                DYNAMODB_USERS_TABLE,
                user_item,
                condition_expression="attribute_not_exists(email)",
            )
            flash(f"Account created for {email}. Please log in.", "success")
            return redirect(url_for("login"))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                flash(
                    f"Registration blocked: {email} is already registered "
                    "(enforced by DynamoDB attribute_not_exists(email)).",
                    "danger",
                )
            else:
                flash(parse_aws_error(exc, "register account"), "danger")
        except Exception as exc:
            flash(parse_aws_error(exc, "register account"), "danger")

        return render_template("register.html", full_name=full_name, email=email)

    return render_template("register.html", full_name="", email="")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate user against BlissfulAbodes_Users and start signed session."""
    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        validate_csrf_or_abort()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("login.html", email=email)

        try:
            user = ddb_get_item(DYNAMODB_USERS_TABLE, {"email": email})
            if not user or not check_password_hash(user.get("password_hash", ""), password):
                flash("Invalid email or password.", "danger")
                return render_template("login.html", email=email)

            session.clear()
            session["user_email"] = user["email"]
            session["user_name"] = user.get("full_name", user["email"])
            session["user_role"] = user.get("role", "guest")
            session["login_at"] = utc_now_iso()
            session["csrf_token"] = secrets.token_hex(32)

            flash(f"Welcome back, {session['user_name']}!", "success")
            next_url = request.args.get("next", "")
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))
        except Exception as exc:
            flash(parse_aws_error(exc, "sign in"), "danger")
            return render_template("login.html", email=email)

    return render_template("login.html", email="")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Clear user session safely."""
    validate_csrf_or_abort()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Guest Booking & Cancellation Routes
# ---------------------------------------------------------------------------
@app.route("/rooms/<room_id>/book", methods=["POST"])
@login_required
def book_room(room_id):
    """Create a non-overlapping room booking in DynamoDB and notify via SNS."""
    validate_csrf_or_abort()
    check_in_str = request.form.get("check_in", "").strip()
    check_out_str = request.form.get("check_out", "").strip()

    try:
        check_in_date, check_out_date, nights = parse_stay_dates(check_in_str, check_out_str)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("index"))

    try:
        raw_room = ddb_get_item(DYNAMODB_ROOMS_TABLE, {"room_id": room_id})
        if not raw_room:
            flash(f"Room {room_id} was not found.", "danger")
            return redirect(url_for("index"))

        room = normalize_room(raw_room)
        if room["status"] == "maintenance":
            flash(f"Room {room['room_number']} is currently under maintenance.", "danger")
            return redirect(url_for("index"))

        # Scan bookings for overlap prevention
        all_bookings = ddb_scan_all(DYNAMODB_BOOKINGS_TABLE)
        for existing in all_bookings:
            if str(existing.get("room_id")) != room["room_id"]:
                continue
            if str(existing.get("status", "")).lower() not in ACTIVE_BOOKING_STATUSES:
                continue
            if dates_overlap(
                check_in_str,
                check_out_str,
                str(existing.get("check_in", "")),
                str(existing.get("check_out", "")),
            ):
                flash(
                    f"Room {room['room_number']} is already reserved for overlapping dates "
                    f"({existing.get('check_in')} to {existing.get('check_out')}).",
                    "danger",
                )
                return redirect(url_for("index"))

        price_per_night = Decimal(str(raw_room.get("price_per_night", "0")))
        total_price = (price_per_night * Decimal(nights)).quantize(Decimal("0.01"))
        booking_id = f"BK-{uuid.uuid4().hex[:8].upper()}"

        booking_item = {
            "booking_id": booking_id,
            "room_id": room["room_id"],
            "guest_email": g.user["email"],
            "check_in": check_in_str,
            "check_out": check_out_str,
            "nights": nights,
            "total_price": total_price,
            "status": "confirmed",
            "created_at": utc_now_iso(),
        }

        ddb_put_item(
            DYNAMODB_BOOKINGS_TABLE,
            booking_item,
            condition_expression="attribute_not_exists(booking_id)",
        )

        # Publish non-PII SNS alert (omit guest email/password)
        sns_ok, sns_detail = publish_sns_notification(
            subject="Blissful Abodes - Booking Confirmed",
            message=(
                f"Booking Confirmed\n"
                f"Booking ID: {booking_id}\n"
                f"Room: {room['room_number']} ({room['room_type']})\n"
                f"Check-In: {check_in_str}\n"
                f"Check-Out: {check_out_str}\n"
                f"Nights: {nights}\n"
                f"Total Price: ${total_price}\n"
                f"Status: confirmed"
            ),
        )
        if sns_ok:
            flash(
                f"Booking {booking_id} confirmed for Room {room['room_number']}! "
                f"SNS alert published (MessageId: {sns_detail}).",
                "success",
            )
        else:
            flash(
                f"Booking {booking_id} confirmed for Room {room['room_number']}. "
                f"(SNS notification note: {sns_detail})",
                "warning",
            )
        return redirect(url_for("dashboard"))

    except Exception as exc:
        flash(parse_aws_error(exc, f"book Room {room_id}"), "danger")
        return redirect(url_for("index"))


@app.route("/bookings/<booking_id>/cancel", methods=["POST"])
@login_required
def cancel_booking(booking_id):
    """Allow booking owner (or staff/admin) to cancel a confirmed booking."""
    validate_csrf_or_abort()
    try:
        raw_booking = ddb_get_item(DYNAMODB_BOOKINGS_TABLE, {"booking_id": booking_id})
        if not raw_booking:
            flash(f"Booking {booking_id} not found.", "danger")
            return redirect(url_for("dashboard"))

        is_owner = raw_booking.get("guest_email") == g.user["email"]
        is_privileged = g.user["role"] in ("staff", "admin")
        if not (is_owner or is_privileged):
            abort(403, description="You can only cancel your own bookings.")

        if str(raw_booking.get("status", "")).lower() != "confirmed":
            flash("Only confirmed bookings can be cancelled.", "warning")
            return redirect(url_for("dashboard"))

        ddb_update_item(
            DYNAMODB_BOOKINGS_TABLE,
            {"booking_id": booking_id},
            update_expression="SET #st = :cancelled",
            expr_names={"#st": "status"},
            expr_values={":cancelled": "cancelled", ":expected": "confirmed"},
            condition_expression="#st = :expected",
        )

        sns_ok, sns_detail = publish_sns_notification(
            subject="Blissful Abodes - Booking Cancelled",
            message=(
                f"Booking Cancelled\n"
                f"Booking ID: {booking_id}\n"
                f"Room ID: {raw_booking.get('room_id')}\n"
                f"Dates: {raw_booking.get('check_in')} to {raw_booking.get('check_out')}\n"
                f"Status: cancelled"
            ),
        )
        if sns_ok:
            flash(f"Booking {booking_id} cancelled and SNS alert sent.", "info")
        else:
            flash(f"Booking {booking_id} cancelled. (SNS note: {sns_detail})", "warning")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash("Booking status changed concurrently; please refresh.", "warning")
        else:
            flash(parse_aws_error(exc, "cancel booking"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, "cancel booking"), "danger")

    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Role-Aware Dashboard Route (Guest / Staff / Admin)
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    """Render Guest Dashboard or Staff/Admin Operations Dashboard."""
    role = g.user["role"]

    try:
        raw_rooms = ensure_sample_rooms_seeded()
        rooms = [normalize_room(r) for r in raw_rooms]
        rooms.sort(key=lambda r: (r["room_number"].zfill(6), r["room_id"]))
        room_lookup = {r["room_id"]: r for r in rooms}

        raw_bookings = ddb_scan_all(DYNAMODB_BOOKINGS_TABLE)
        bookings = [normalize_booking(b, room_lookup) for b in raw_bookings]
        bookings.sort(key=lambda b: b["created_at"], reverse=True)
    except Exception as exc:
        flash(parse_aws_error(exc, "load dashboard data"), "danger")
        rooms = []
        bookings = []

    if role == "guest":
        my_bookings = [b for b in bookings if b["guest_email"] == g.user["email"]]
        return render_template("guest_dashboard.html", bookings=my_bookings)

    # Staff & Admin analytics
    total_rooms = len(rooms)
    occupied_rooms = sum(1 for r in rooms if r["status"] == "occupied")
    available_rooms = sum(1 for r in rooms if r["status"] == "available")
    occupancy_rate = round((occupied_rooms / total_rooms) * 100.0, 1) if total_rooms else 0.0
    total_revenue = round(
        sum(
            b["total_price"]
            for b in bookings
            if b["status"] in ("confirmed", "checked_in", "checked_out")
        ),
        2,
    )

    users = []
    if role == "admin":
        try:
            raw_users = ddb_scan_all(DYNAMODB_USERS_TABLE)
            users = [
                {
                    "email": u.get("email", ""),
                    "full_name": u.get("full_name", ""),
                    "role": u.get("role", "guest"),
                    "created_at": u.get("created_at", ""),
                }
                for u in raw_users
            ]
            users.sort(key=lambda u: u["email"])
        except Exception as exc:
            flash(parse_aws_error(exc, "load users from DynamoDB"), "danger")

    return render_template(
        "dashboard.html",
        rooms=rooms,
        bookings=bookings,
        users=users,
        metrics={
            "total_rooms": total_rooms,
            "available_rooms": available_rooms,
            "occupied_rooms": occupied_rooms,
            "occupancy_rate": occupancy_rate,
            "total_bookings": len(bookings),
            "total_revenue": total_revenue,
        },
        latency_logs=list(BOTO3_LATENCY_LOG) if role == "admin" else [],
        session_rows=build_session_summary() if role == "admin" else [],
    )


# ---------------------------------------------------------------------------
# Staff Operations Routes (Staff & Admin only)
# ---------------------------------------------------------------------------
@app.route("/staff/rooms/<room_id>/status", methods=["POST"])
@role_required("staff", "admin")
def update_room_status(room_id):
    """Update a room's live operational status (Staff/Admin only)."""
    validate_csrf_or_abort()
    new_status = request.form.get("status", "").strip().lower()
    if new_status not in VALID_ROOM_STATUSES:
        flash(f"Invalid room status '{new_status}'.", "danger")
        return redirect(url_for("dashboard"))

    try:
        ddb_update_item(
            DYNAMODB_ROOMS_TABLE,
            {"room_id": room_id},
            update_expression="SET #st = :st",
            expr_names={"#st": "status"},
            expr_values={":st": new_status},
            condition_expression="attribute_exists(room_id)",
        )
        flash(f"Room {room_id} status updated to {new_status}.", "success")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash(f"Room {room_id} does not exist.", "danger")
        else:
            flash(parse_aws_error(exc, f"update Room {room_id} status"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, f"update Room {room_id} status"), "danger")

    return redirect(url_for("dashboard"))


@app.route("/staff/rooms/add", methods=["POST"])
@role_required("staff", "admin")
def add_room():
    """Add a new room to BlissfulAbodes_Rooms (Staff/Admin only)."""
    validate_csrf_or_abort()
    room_number = request.form.get("room_number", "").strip()
    room_type = request.form.get("room_type", "Standard").strip()
    price_raw = request.form.get("price_per_night", "").strip()
    capacity_raw = request.form.get("capacity", "").strip()
    description = request.form.get("description", "").strip()

    if not ROOM_ID_REGEX.match(room_number):
        flash("Room number must be 1-12 alphanumeric characters.", "danger")
        return redirect(url_for("dashboard"))
    if room_type not in VALID_ROOM_TYPES:
        flash("Invalid room type selected.", "danger")
        return redirect(url_for("dashboard"))

    try:
        price = Decimal(price_raw).quantize(Decimal("0.01"))
        if price <= 0 or price > Decimal("10000"):
            raise ValueError()
    except (InvalidOperation, ValueError):
        flash("Price per night must be a valid amount between 1 and 10000.", "danger")
        return redirect(url_for("dashboard"))

    try:
        capacity = int(capacity_raw)
        if capacity < 1 or capacity > 12:
            raise ValueError()
    except ValueError:
        flash("Capacity must be a whole number between 1 and 12.", "danger")
        return redirect(url_for("dashboard"))

    if not description:
        description = f"{room_type} Room {room_number} at Blissful Abodes."

    room_item = {
        "room_id": room_number,
        "room_number": room_number,
        "room_type": room_type,
        "price_per_night": price,
        "capacity": capacity,
        "status": "available",
        "description": description,
    }

    try:
        ddb_put_item(
            DYNAMODB_ROOMS_TABLE,
            room_item,
            condition_expression="attribute_not_exists(room_id)",
        )
        flash(f"Room {room_number} ({room_type}) added to inventory.", "success")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash(f"Room {room_number} already exists.", "danger")
        else:
            flash(parse_aws_error(exc, f"add Room {room_number}"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, f"add Room {room_number}"), "danger")

    return redirect(url_for("dashboard"))


@app.route("/staff/bookings/<booking_id>/checkin", methods=["POST"])
@role_required("staff", "admin")
def checkin_booking(booking_id):
    """Check in a confirmed guest booking and mark the room occupied."""
    validate_csrf_or_abort()
    try:
        booking = ddb_get_item(DYNAMODB_BOOKINGS_TABLE, {"booking_id": booking_id})
        if not booking:
            flash(f"Booking {booking_id} not found.", "danger")
            return redirect(url_for("dashboard"))

        if str(booking.get("status", "")).lower() != "confirmed":
            flash("Only confirmed bookings can be checked in.", "warning")
            return redirect(url_for("dashboard"))

        room_id = booking["room_id"]
        ddb_update_item(
            DYNAMODB_BOOKINGS_TABLE,
            {"booking_id": booking_id},
            update_expression="SET #st = :checked_in",
            expr_names={"#st": "status"},
            expr_values={":checked_in": "checked_in", ":expected": "confirmed"},
            condition_expression="#st = :expected",
        )
        ddb_update_item(
            DYNAMODB_ROOMS_TABLE,
            {"room_id": room_id},
            update_expression="SET #st = :occupied",
            expr_names={"#st": "status"},
            expr_values={":occupied": "occupied"},
        )

        sns_ok, sns_detail = publish_sns_notification(
            subject="Blissful Abodes - Guest Checked In",
            message=(
                f"Guest Check-In Completed\n"
                f"Booking ID: {booking_id}\n"
                f"Room ID: {room_id}\n"
                f"Room Status: occupied"
            ),
        )
        msg = f"Checked in {booking_id}; Room {room_id} is now occupied."
        if not sns_ok:
            msg += f" (SNS note: {sns_detail})"
        flash(msg, "success" if sns_ok else "warning")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash("Booking state changed concurrently; please refresh.", "warning")
        else:
            flash(parse_aws_error(exc, f"check in {booking_id}"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, f"check in {booking_id}"), "danger")

    return redirect(url_for("dashboard"))


@app.route("/staff/bookings/<booking_id>/checkout", methods=["POST"])
@role_required("staff", "admin")
def checkout_booking(booking_id):
    """Check out an active booking and return the room to available."""
    validate_csrf_or_abort()
    try:
        booking = ddb_get_item(DYNAMODB_BOOKINGS_TABLE, {"booking_id": booking_id})
        if not booking:
            flash(f"Booking {booking_id} not found.", "danger")
            return redirect(url_for("dashboard"))

        if str(booking.get("status", "")).lower() != "checked_in":
            flash("Only checked-in bookings can be checked out.", "warning")
            return redirect(url_for("dashboard"))

        room_id = booking["room_id"]
        ddb_update_item(
            DYNAMODB_BOOKINGS_TABLE,
            {"booking_id": booking_id},
            update_expression="SET #st = :checked_out",
            expr_names={"#st": "status"},
            expr_values={":checked_out": "checked_out", ":expected": "checked_in"},
            condition_expression="#st = :expected",
        )
        ddb_update_item(
            DYNAMODB_ROOMS_TABLE,
            {"room_id": room_id},
            update_expression="SET #st = :available",
            expr_names={"#st": "status"},
            expr_values={":available": "available"},
        )

        sns_ok, sns_detail = publish_sns_notification(
            subject="Blissful Abodes - Guest Checked Out",
            message=(
                f"Guest Check-Out Completed\n"
                f"Booking ID: {booking_id}\n"
                f"Room ID: {room_id}\n"
                f"Room Status: available"
            ),
        )
        msg = f"Checked out {booking_id}; Room {room_id} is now available."
        if not sns_ok:
            msg += f" (SNS note: {sns_detail})"
        flash(msg, "success" if sns_ok else "warning")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash("Booking state changed concurrently; please refresh.", "warning")
        else:
            flash(parse_aws_error(exc, f"check out {booking_id}"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, f"check out {booking_id}"), "danger")

    return redirect(url_for("dashboard"))


@app.route("/staff/sns/test", methods=["POST"])
@role_required("staff", "admin")
def send_test_sns():
    """Manually trigger a non-PII test alert to Amazon SNS."""
    validate_csrf_or_abort()
    sns_ok, detail = publish_sns_notification(
        subject="Blissful Abodes - Test SNS Alert",
        message=(
            f"Manual Test Alert from Blissful Abodes\n"
            f"Triggered By Role: {g.user['role']}\n"
            f"Timestamp (UTC): {utc_now_iso()}\n"
            f"Region: {AWS_REGION}"
        ),
    )
    if sns_ok:
        flash(f"Test SNS alert published successfully (MessageId: {detail}).", "success")
    else:
        flash(f"Test SNS alert failed: {detail}", "danger")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Admin User Management Routes (Admin only)
# ---------------------------------------------------------------------------
@app.route("/admin/users/role", methods=["POST"])
@role_required("admin")
def admin_update_user_role():
    """Change a user's RBAC role in BlissfulAbodes_Users."""
    validate_csrf_or_abort()
    target_email = request.form.get("email", "").strip().lower()
    new_role = request.form.get("role", "").strip().lower()

    if not EMAIL_REGEX.match(target_email) or new_role not in VALID_ROLES:
        flash("Invalid email or role selection.", "danger")
        return redirect(url_for("dashboard"))

    if target_email == g.user["email"] and new_role != "admin":
        flash("You cannot demote your own currently active Admin account.", "warning")
        return redirect(url_for("dashboard"))

    try:
        ddb_update_item(
            DYNAMODB_USERS_TABLE,
            {"email": target_email},
            update_expression="SET #r = :role",
            expr_names={"#r": "role"},
            expr_values={":role": new_role},
            condition_expression="attribute_exists(email)",
        )
        flash(f"Updated role for {target_email} to {new_role}.", "success")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            flash(f"User {target_email} not found.", "danger")
        else:
            flash(parse_aws_error(exc, f"update role for {target_email}"), "danger")
    except Exception as exc:
        flash(parse_aws_error(exc, f"update role for {target_email}"), "danger")

    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(500)
def handle_http_error(err):
    """Render clean HTML error responses for HTTP errors."""
    code = getattr(err, "code", 500)
    description = getattr(err, "description", "An unexpected error occurred.")
    return render_template("error.html", code=code, message=description), code


# ---------------------------------------------------------------------------
# Interactive CLI Admin Creation (python3 app.py --create-admin)
# ---------------------------------------------------------------------------
def create_admin_interactive():
    """Interactively create the initial Administrator account in DynamoDB."""
    print("=== Blissful Abodes — Create Initial Administrator ===")
    email = input("Admin Email: ").strip().lower()
    if not EMAIL_REGEX.match(email):
        print("Error: Invalid email format.", file=sys.stderr)
        return 1

    full_name = input("Full Name: ").strip()
    if len(full_name) < 2:
        print("Error: Full name must be at least 2 characters.", file=sys.stderr)
        return 1

    password = getpass.getpass("Password (min 8 chars): ")
    if len(password) < 8:
        print("Error: Password must be at least 8 characters.", file=sys.stderr)
        return 1

    confirm = getpass.getpass("Confirm Password: ")
    if password != confirm:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1

    admin_item = {
        "email": email,
        "full_name": full_name,
        "password_hash": generate_password_hash(password),
        "role": "admin",
        "created_at": utc_now_iso(),
    }

    try:
        ddb_put_item(
            DYNAMODB_USERS_TABLE,
            admin_item,
            condition_expression="attribute_not_exists(email)",
        )
        print(f"Success: Admin account '{email}' created in table '{DYNAMODB_USERS_TABLE}'.")
        return 0
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            choice = input(
                f"Account '{email}' already exists. Update role to 'admin'? [y/N]: "
            ).strip().lower()
            if choice == "y":
                ddb_update_item(
                    DYNAMODB_USERS_TABLE,
                    {"email": email},
                    update_expression="SET #r = :role, password_hash = :pw, full_name = :fn",
                    expr_names={"#r": "role"},
                    expr_values={
                        ":role": "admin",
                        ":pw": admin_item["password_hash"],
                        ":fn": full_name,
                    },
                )
                print(f"Success: Existing account '{email}' updated to Admin.")
                return 0
            print("Aborted without modifying existing user.")
            return 1
        print(f"AWS Error: {parse_aws_error(exc, 'create admin account')}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: {parse_aws_error(exc, 'create admin account')}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Blissful Abodes Flask & AWS CLI")
    parser.add_argument(
        "--create-admin",
        action="store_true",
        help="Interactively create an initial Admin user in DynamoDB.",
    )
    parser.add_argument("--host", default="0.0.0.0", help="Host interface for local dev server.")
    parser.add_argument("--port", type=int, default=8000, help="Port for local dev server.")
    args = parser.parse_args()

    if args.create_admin:
        sys.exit(create_admin_interactive())
    else:
        app.run(host=args.host, port=args.port, debug=False)
