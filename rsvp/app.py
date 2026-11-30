#!/usr/bin/env python3
"""Small same-origin RSVP API with household tokens and an authenticated admin UI."""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import sys
import traceback
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

DB_PATH = os.environ.get("RSVP_DB", "/data/rsvp.sqlite3")
ADMIN_USER = os.environ.get("RSVP_ADMIN_USER", "")
ADMIN_PASSWORD = os.environ.get("RSVP_ADMIN_PASSWORD", "")
ADMIN_HTML = Path(__file__).with_name("admin.html")


def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS invitations (
        id INTEGER PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        guests TEXT NOT NULL, extra_slots INTEGER NOT NULL DEFAULT 0,
        response TEXT, revoked INTEGER NOT NULL DEFAULT 0, token TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    columns = {row[1] for row in conn.execute("PRAGMA table_info(invitations)")}
    if "token" not in columns:
        conn.execute("ALTER TABLE invitations ADD COLUMN token TEXT")
    return conn


@contextmanager
def connect():
    conn = db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def clean_text(value, limit=500):
    return " ".join(str(value or "").split())[:limit]


def parse_id(value):
    if isinstance(value, bool):
        raise ValueError("Invalid invitation.")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    raise ValueError("Invalid invitation.")


def clean_response(response, guest_count, extra_slots):
    """Validate a stored reply so every reader can assume dicts with known fields."""
    if not isinstance(response, dict):
        raise ValueError("The RSVP response must be an object.")
    guests = response.get("guests")
    extras = response.get("extras")
    if not isinstance(guests, list) or len(guests) != guest_count:
        raise ValueError("The reply does not match this invitation.")
    if not isinstance(extras, list) or len(extras) != extra_slots:
        raise ValueError("The reply does not match this invitation.")
    clean_guests = []
    for entry in guests:
        if not isinstance(entry, dict) or not isinstance(entry.get("attending"), bool):
            raise ValueError("Please choose an attendance response for every invited guest.")
        dietary = entry.get("dietary", "")
        if not isinstance(dietary, str) or len(dietary) > 500:
            raise ValueError("Some RSVP details are too long.")
        clean_guests.append({"attending": entry["attending"], "dietary": clean_text(dietary)})
    clean_extras = []
    for entry in extras:
        if not isinstance(entry, dict):
            raise ValueError("Please check additional guest details.")
        name = entry.get("name", "")
        dietary = entry.get("dietary", "")
        if not isinstance(name, str) or len(name) > 100 or not isinstance(dietary, str) or len(dietary) > 500:
            raise ValueError("Please check additional guest details.")
        clean_extras.append({"name": clean_text(name, 100), "dietary": clean_text(dietary)})
    return {"guests": clean_guests, "extras": clean_extras}


class Handler(BaseHTTPRequestHandler):
    server_version = "WeddingRSVP"
    _sent = False

    # Do not log request bodies or paths with private data.
    def log_message(self, fmt, *args):
        pass

    def send_bytes(self, status, content_type, body, headers=()):
        self._sent = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_bytes(status, "application/json; charset=utf-8", body,
                        (("X-Content-Type-Options", "nosniff"),))

    def send_error_json(self, status, message):
        if not self._sent:
            self.send_json(status, {"error": message})

    def read_json(self):
        try:
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("application/json"):
                raise ValueError()
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > 2_000_000:
                raise ValueError()
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict):
                raise ValueError()
            return payload
        except ValueError:
            raise ValueError("Please send a valid form response.")

    def admin_ok(self):
        header = self.headers.get("Authorization", "")
        if not (ADMIN_USER and ADMIN_PASSWORD and header.startswith("Basic ")):
            return False
        try:
            supplied = base64.b64decode(header[6:], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(supplied, f"{ADMIN_USER}:{ADMIN_PASSWORD}")

    def require_admin(self):
        if self.admin_ok():
            return True
        self._sent = True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Wedding RSVP Admin", charset="UTF-8"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return False

    def invitation(self, token, conn):
        if not isinstance(token, str) or len(token) < 40 or len(token) > 200:
            return None
        return conn.execute("SELECT * FROM invitations WHERE token_hash=? AND revoked=0", (token_hash(token),)).fetchone()

    def do_GET(self):
        self.dispatch(self.handle_get)

    def do_POST(self):
        self.dispatch(self.handle_post)

    def do_PUT(self):
        self.dispatch(self.handle_put)

    def do_DELETE(self):
        self.dispatch(self.handle_delete)

    def dispatch(self, method):
        self._sent = False
        try:
            method()
        except ValueError as exc:
            self.send_error_json(400, str(exc))
        except sqlite3.IntegrityError:
            self.send_error_json(409, "That invitation could not be created.")
        except Exception:
            traceback.print_exc()
            self.send_error_json(500, "Something went wrong. Please try again.")

    def handle_get(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path == "/admin" or path == "/admin/":
            if not self.require_admin():
                return
            return self.send_bytes(200, "text/html; charset=utf-8", ADMIN_HTML.read_bytes(),
                                   (("X-Content-Type-Options", "nosniff"),))
        if path == "/api/admin/invitations":
            if not self.require_admin():
                return
            with connect() as conn:
                rows = conn.execute("SELECT * FROM invitations ORDER BY label COLLATE NOCASE").fetchall()
            return self.send_json(200, [{"id": r["id"], "label": r["label"], "guests": json.loads(r["guests"]),
                "extra_slots": r["extra_slots"], "response": json.loads(r["response"]) if r["response"] else None,
                "revoked": bool(r["revoked"]), "token": r["token"], "created_at": r["created_at"]} for r in rows])
        if path == "/api/admin/export.csv":
            if not self.require_admin():
                return
            with connect() as conn:
                rows = conn.execute("SELECT label, guests, extra_slots, response, revoked FROM invitations ORDER BY label COLLATE NOCASE").fetchall()
            output = io.StringIO()
            writer = csv.writer(output)
            def csv_safe(value):
                value = str(value or "")
                return "'" + value if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else value
            writer.writerow(["Household", "Guest", "Attending", "Dietary restrictions", "Invitation revoked"])
            for row in rows:
                guests = json.loads(row["guests"])
                response = json.loads(row["response"]) if row["response"] else {}
                answers = response.get("guests", [])
                extras = response.get("extras", [])
                for i, guest in enumerate(guests):
                    answer = answers[i] if i < len(answers) and isinstance(answers[i], dict) else {}
                    writer.writerow([csv_safe(row["label"]), csv_safe(guest), "Yes" if answer.get("attending") else ("No" if answer else "No reply"), csv_safe(answer.get("dietary", "")), "Yes" if row["revoked"] else "No"])
                for answer in extras:
                    if isinstance(answer, dict) and answer.get("name"):
                        writer.writerow([csv_safe(row["label"]), csv_safe(answer["name"]), "Yes", csv_safe(answer.get("dietary", "")), "Yes" if row["revoked"] else "No"])
            body = output.getvalue().encode("utf-8-sig")
            return self.send_bytes(200, "text/csv; charset=utf-8", body,
                                   (("Content-Disposition", 'attachment; filename="wedding-rsvps.csv"'),))
        return self.send_json(404, {"error": "Not found."})

    def handle_post(self):
        path = urlparse(self.path).path
        payload = self.read_json()
        if path == "/api/invitation":
            with connect() as conn:
                row = self.invitation(payload.get("token"), conn)
            if not row:
                return self.send_json(404, {"error": "This invitation link is unavailable. Please contact us for help."})
            return self.send_json(200, {"label": row["label"], "guests": json.loads(row["guests"]),
                "extra_slots": row["extra_slots"], "response": json.loads(row["response"]) if row["response"] else None})
        if path == "/api/admin/invitations":
            if not self.require_admin():
                return
            label = clean_text(payload.get("label"), 120)
            guests = payload.get("guests")
            extra_slots = payload.get("extra_slots", 0)
            if not label or not isinstance(guests, list) or not 1 <= len(guests) <= 30:
                return self.send_json(400, {"error": "Provide a household name and 1–30 invited guest names."})
            if not all(isinstance(x, str) and clean_text(x, 100) for x in guests):
                return self.send_json(400, {"error": "Every invited guest needs a name."})
            if isinstance(extra_slots, bool) or not isinstance(extra_slots, int) or not 0 <= extra_slots <= 20:
                return self.send_json(400, {"error": "Additional guest slots must be between 0 and 20."})
            token = secrets.token_urlsafe(32)
            with connect() as conn:
                cursor = conn.execute("INSERT INTO invitations(label, token_hash, guests, extra_slots, token) VALUES (?, ?, ?, ?, ?)",
                    (label, token_hash(token), json.dumps([clean_text(g, 100) for g in guests]), extra_slots, token))
                invite_id = cursor.lastrowid
            return self.send_json(201, {"id": invite_id, "token": token})
        if path == "/api/admin/invitations/import":
            if not self.require_admin():
                return
            source = payload.get("csv")
            if not isinstance(source, str) or len(source.encode("utf-8")) > 1_500_000:
                return self.send_json(400, {"error": "Choose a CSV file smaller than 1.5 MB."})
            try:
                reader = csv.DictReader(io.StringIO(source.lstrip("\ufeff")), strict=True)
                if reader.fieldnames is None or [h.strip().lower() for h in reader.fieldnames] != ["household", "guest", "extra_slots"]:
                    return self.send_json(400, {"error": "CSV headers must be household,guest,extra_slots in that order."})
                groups = {}
                errors = []
                for line, row in enumerate(reader, start=2):
                    if None in row or any(row.get(name) is None for name in reader.fieldnames):
                        errors.append(f"Row {line}: expected exactly three CSV columns.")
                        continue
                    household = str(row.get(reader.fieldnames[0]) or "").strip()
                    guest = clean_text(row.get(reader.fieldnames[1]), 100)
                    slots_raw = clean_text(row.get(reader.fieldnames[2]), 3)
                    if not household or len(household) > 120 or not guest:
                        errors.append(f"Row {line}: household and guest are required.")
                        continue
                    if slots_raw and (not slots_raw.isdigit() or int(slots_raw) > 20):
                        errors.append(f"Row {line}: extra_slots must be between 0 and 20.")
                        continue
                    slots = int(slots_raw or 0)
                    group = groups.setdefault(household, {"guests": [], "slots": slots, "slot_values": set()})
                    group["slot_values"].add(slots)
                    group["guests"].append(guest)
                for household, group in groups.items():
                    if len(group["slot_values"]) > 1:
                        errors.append(f"{household}: extra_slots values must agree within the household.")
                    if len(group["guests"]) > 30:
                        errors.append(f"{household}: no more than 30 guests are allowed.")
                    if group["slot_values"]:
                        group["slots"] = next(iter(group["slot_values"]))
                if errors:
                    return self.send_json(400, {"error": "Import was not applied. " + " ".join(errors[:20])})
                if not groups:
                    return self.send_json(400, {"error": "The CSV contains no guest rows."})
                with connect() as conn:
                    created = []
                    for household, group in groups.items():
                        token = secrets.token_urlsafe(32)
                        cur = conn.execute("INSERT INTO invitations(label, token_hash, guests, extra_slots, token) VALUES (?, ?, ?, ?, ?)",
                            (household, token_hash(token), json.dumps(group["guests"]), group["slots"], token))
                        created.append({"id": cur.lastrowid, "label": household, "token": token})
                return self.send_json(201, {"created": created})
            except (csv.Error, UnicodeError, TypeError):
                return self.send_json(400, {"error": "The uploaded file is not a valid CSV."})
        if path == "/api/admin/invitations/link":
            if not self.require_admin():
                return
            invite_id = parse_id(payload.get("id", 0))
            token = secrets.token_urlsafe(32)
            with connect() as conn:
                row = conn.execute("SELECT id FROM invitations WHERE id=?", (invite_id,)).fetchone()
                if not row:
                    return self.send_json(404, {"error": "Invitation not found."})
                conn.execute("UPDATE invitations SET token_hash=?, token=?, revoked=0 WHERE id=?", (token_hash(token), token, invite_id))
            return self.send_json(200, {"token": token})
        return self.send_json(404, {"error": "Not found."})

    def handle_put(self):
        path = urlparse(self.path).path
        payload = self.read_json()
        if path == "/api/rsvp":
            with connect() as conn:
                row = self.invitation(payload.get("token"), conn)
                if not row:
                    return self.send_json(404, {"error": "This invitation link is unavailable."})
                invited = json.loads(row["guests"])
                response = clean_response(payload, len(invited), row["extra_slots"])
                conn.execute("UPDATE invitations SET response=? WHERE id=?", (json.dumps(response), row["id"]))
            return self.send_json(200, {"ok": True})
        if path == "/api/admin/invitations":
            if not self.require_admin():
                return
            invite_id = parse_id(payload.get("id", 0))
            with connect() as conn:
                row = conn.execute("SELECT * FROM invitations WHERE id=?", (invite_id,)).fetchone()
                if not row:
                    return self.send_json(404, {"error": "Invitation not found."})
                label = clean_text(payload.get("label", row["label"]), 120)
                guests = payload.get("guests", json.loads(row["guests"]))
                extra_slots = payload.get("extra_slots", row["extra_slots"])
                response = payload.get("response", json.loads(row["response"]) if row["response"] else None)
                if not label or not isinstance(guests, list) or not 1 <= len(guests) <= 30 or not all(isinstance(x, str) and clean_text(x, 100) for x in guests):
                    return self.send_json(400, {"error": "Provide a household name and 1–30 invited guest names."})
                if isinstance(extra_slots, bool) or not isinstance(extra_slots, int) or not 0 <= extra_slots <= 20:
                    return self.send_json(400, {"error": "Additional guest slots must be between 0 and 20."})
                clean = None if response is None else clean_response(response, len(guests), extra_slots)
                conn.execute("UPDATE invitations SET label=?, guests=?, extra_slots=?, response=? WHERE id=?",
                    (label, json.dumps([clean_text(g, 100) for g in guests]), extra_slots,
                     json.dumps(clean) if clean is not None else None, invite_id))
            return self.send_json(200, {"ok": True})
        return self.send_json(404, {"error": "Not found."})

    def handle_delete(self):
        path = urlparse(self.path).path
        if path not in ("/api/admin/invitations", "/api/admin/invitations/permanent-delete"):
            return self.send_json(404, {"error": "Not found."})
        if not self.require_admin():
            return
        invite_id = parse_id(self.headers.get("X-Invitation-Id", "0"))
        with connect() as conn:
            if path == "/api/admin/invitations/permanent-delete":
                cur = conn.execute("DELETE FROM invitations WHERE id=?", (invite_id,))
            else:
                cur = conn.execute("UPDATE invitations SET revoked=1 WHERE id=?", (invite_id,))
        return self.send_json(200 if cur.rowcount else 404, {"ok": bool(cur.rowcount)})


if __name__ == "__main__":
    if not (ADMIN_USER and ADMIN_PASSWORD):
        print("warning: RSVP_ADMIN_USER/RSVP_ADMIN_PASSWORD are unset; admin logins will be rejected.", file=sys.stderr)
    with connect() as conn:
        conn.execute("SELECT 1")
    ThreadingHTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
