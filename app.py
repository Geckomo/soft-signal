#!/usr/bin/env python3
"""
Soft Signal backend MVP (local development only).

Stdlib-only Python + SQLite so it runs anywhere for testing the product
rules before a production deployment. Demo auth only: a production build
must use Sign in with Apple / Google / phone OTP, HTTPS, and a managed DB.

Privacy rules enforced here:
- Nearby cards never include exact location, distance, phone, email,
  full name, or social accounts.
- A card resolves only during an active visibility session.
- Waves are not messages; messages require a mutual connection.
- Blocks are checked before resolve, waves, connections, and messages.
- Waves and visibility sessions expire.
"""
import hashlib
import os
import json
import secrets
import sqlite3
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DB_PATH = "softsignal-dev.db"


def now():
    return int(time.time())


def new_id():
    return str(uuid.uuid4())


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path=DB_PATH):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.init_schema()

    def init_schema(self):
        self.db.executescript(
            """
            create table if not exists users(
              id text primary key, display_name text not null,
              short_line text default '', avatar_symbol text default '🌿',
              interests text default '[]', open_to text default 'A quiet hello',
              boundaries text default '[]', created_at integer not null);
            create table if not exists tokens(
              token_hash text primary key, user_id text not null);
            create table if not exists visibility_sessions(
              id text primary key, user_id text not null,
              anonymous_session_id text unique not null,
              expires_at integer not null, ended_at integer);
            create table if not exists waves(
              id text primary key, sender_id text not null,
              recipient_id text not null, state text not null,
              created_at integer not null, expires_at integer not null);
            create table if not exists connections(
              id text primary key, user_a text not null, user_b text not null,
              created_at integer not null, ended_at integer);
            create table if not exists messages(
              id text primary key, connection_id text not null,
              sender_id text not null, body text not null,
              created_at integer not null);
            create table if not exists blocks(
              blocker_id text not null, blocked_id text not null,
              primary key(blocker_id, blocked_id));
            create table if not exists friend_requests(
              id text primary key, sender_id text not null,
              recipient_id text not null, state text not null,
              created_at integer not null);
            create table if not exists reports(
              id text primary key, reporter_id text not null,
              reported_id text not null, reason text not null,
              detail text, created_at integer not null);
            """
        )
        for col, ddl in [("handle","alter table users add column handle text"),
                         ("phone","alter table users add column phone text"),
                         ("discoverable","alter table users add column discoverable integer default 1")]:
            cols=[r[1] for r in self.db.execute("pragma table_info(users)")]
            if col not in cols: self.db.execute(ddl)
        self.db.commit()

    def create_user(self, data):
        user_id = new_id()
        self.db.execute(
            "insert into users(id,display_name,short_line,avatar_symbol,interests,open_to,boundaries,created_at,handle,phone,discoverable) values (?,?,?,?,?,?,?,?,?,?,?)",
            (
                user_id,
                data.get("display_name", "New person")[:40],
                data.get("short_line", "")[:200],
                data.get("avatar_symbol", "🌿"),
                json.dumps(data.get("interests", [])[:8]),
                data.get("open_to", "A quiet hello"),
                json.dumps(data.get("boundaries", [])[:6]),
                now(),
                (data.get("handle") or "").strip().lower().lstrip("@")[:30] or None,
                "".join(ch for ch in (data.get("phone") or "") if ch.isdigit() or ch=="+") or None,
                1 if data.get("discoverable", True) else 0,
            ),
        )
        token = secrets.token_urlsafe(32)
        self.db.execute("insert into tokens values (?,?)", (token_hash(token), user_id))
        self.db.commit()
        return {"user_id": user_id, "token": token, "auth": "demo-only"}

    def user_for_token(self, token):
        if not token:
            return None
        row = self.db.execute(
            "select user_id from tokens where token_hash=?", (token_hash(token),)
        ).fetchone()
        return row["user_id"] if row else None

    def profile(self, user_id):
        return self.db.execute("select * from users where id=?", (user_id,)).fetchone()

    def limited_card(self, row):
        return {
            "display_name": row["display_name"],
            "short_line": row["short_line"],
            "avatar_symbol": row["avatar_symbol"],
            "interests": json.loads(row["interests"]),
            "open_to": row["open_to"],
            "boundaries": json.loads(row["boundaries"]),
        }

    def is_blocked_either_way(self, a, b):
        row = self.db.execute(
            "select 1 from blocks where (blocker_id=? and blocked_id=?) "
            "or (blocker_id=? and blocked_id=?)",
            (a, b, b, a),
        ).fetchone()
        return row is not None

    def start_visibility(self, user_id, minutes):
        minutes = max(1, min(int(minutes or 30), 120))
        anon = new_id()
        self.db.execute(
            "update visibility_sessions set ended_at=? where user_id=? and ended_at is null",
            (now(), user_id),
        )
        self.db.execute(
            "insert into visibility_sessions values (?,?,?,?,null)",
            (new_id(), user_id, anon, now() + minutes * 60),
        )
        self.db.commit()
        return {"anonymous_session_id": anon, "expires_in_minutes": minutes}

    def stop_visibility(self, user_id):
        self.db.execute(
            "update visibility_sessions set ended_at=? where user_id=? and ended_at is null",
            (now(), user_id),
        )
        self.db.commit()
        return {"visible": False}

    def resolve_nearby(self, requester_id, anonymous_ids):
        cards = []
        for anon in anonymous_ids[:50]:
            session = self.db.execute(
                "select * from visibility_sessions where anonymous_session_id=? "
                "and ended_at is null and expires_at>?",
                (anon, now()),
            ).fetchone()
            if not session:
                continue
            other_id = session["user_id"]
            if other_id == requester_id:
                continue
            if self.is_blocked_either_way(requester_id, other_id):
                continue
            card = self.limited_card(self.profile(other_id))
            card["anonymous_session_id"] = anon
            cards.append(card)
        return {"nearby": cards}

    def user_id_for_anon(self, anon):
        session = self.db.execute(
            "select user_id from visibility_sessions where anonymous_session_id=? "
            "and ended_at is null and expires_at>?",
            (anon, now()),
        ).fetchone()
        return session["user_id"] if session else None

    def send_wave(self, sender_id, recipient_anon):
        recipient_id = self.user_id_for_anon(recipient_anon)
        if not recipient_id or recipient_id == sender_id:
            return None, "recipient_not_visible"
        if self.is_blocked_either_way(sender_id, recipient_id):
            return None, "blocked"
        existing = self.db.execute(
            "select id from waves where sender_id=? and recipient_id=? "
            "and state='sent' and expires_at>?",
            (sender_id, recipient_id, now()),
        ).fetchone()
        if existing:
            return {"wave_id": existing["id"], "state": "sent"}, None
        wave_id = new_id()
        self.db.execute(
            "insert into waves values (?,?,?,?,?,?)",
            (wave_id, sender_id, recipient_id, "sent", now(), now() + 24 * 3600),
        )
        self.db.commit()
        return {"wave_id": wave_id, "state": "sent", "expires_in_hours": 24}, None

    def accept_wave(self, user_id, wave_id):
        wave = self.db.execute("select * from waves where id=?", (wave_id,)).fetchone()
        if not wave or wave["recipient_id"] != user_id or wave["state"] != "sent":
            return None, "wave_not_found"
        if wave["expires_at"] <= now():
            return None, "wave_expired"
        if self.is_blocked_either_way(user_id, wave["sender_id"]):
            return None, "blocked"
        self.db.execute("update waves set state='accepted' where id=?", (wave_id,))
        a, b = sorted([user_id, wave["sender_id"]])
        connection_id = new_id()
        self.db.execute(
            "insert into connections values (?,?,?,?,null)",
            (connection_id, a, b, now()),
        )
        self.db.commit()
        return {"connection_id": connection_id, "state": "connected"}, None

    def list_waves(self, user_id):
        rows = self.db.execute(
            "select * from waves where sender_id=? or recipient_id=? order by created_at desc",
            (user_id, user_id),
        ).fetchall()
        result = []
        for row in rows:
            other = row["recipient_id"] if row["sender_id"] == user_id else row["sender_id"]
            result.append(
                {
                    "wave_id": row["id"],
                    "direction": "sent" if row["sender_id"] == user_id else "received",
                    "state": row["state"],
                    "person": self.limited_card(self.profile(other)),
                }
            )
        return {"waves": result}

    def send_message(self, user_id, connection_id, body):
        conn = self.db.execute(
            "select * from connections where id=? and ended_at is null", (connection_id,)
        ).fetchone()
        if not conn or user_id not in (conn["user_a"], conn["user_b"]):
            return None, "connection_not_found"
        other = conn["user_b"] if conn["user_a"] == user_id else conn["user_a"]
        if self.is_blocked_either_way(user_id, other):
            return None, "blocked"
        body = (body or "").strip()[:2000]
        if not body:
            return None, "empty_message"
        message_id = new_id()
        self.db.execute(
            "insert into messages values (?,?,?,?,?)",
            (message_id, connection_id, user_id, body, now()),
        )
        self.db.commit()
        return {"message_id": message_id}, None

    def list_messages(self, user_id, connection_id):
        conn = self.db.execute(
            "select * from connections where id=?", (connection_id,)
        ).fetchone()
        if not conn or user_id not in (conn["user_a"], conn["user_b"]):
            return None, "connection_not_found"
        rows = self.db.execute(
            "select * from messages where connection_id=? order by created_at",
            (connection_id,),
        ).fetchall()
        return {
            "messages": [
                {"mine": r["sender_id"] == user_id, "body": r["body"], "created_at": r["created_at"]}
                for r in rows
            ]
        }, None

    def search_user(self, requester_id, query):
        q=(query or "").strip().lower().lstrip("@")
        digits="".join(ch for ch in q if ch.isdigit() or ch=="+")
        row=self.db.execute(
            "select * from users where discoverable=1 and (lower(handle)=? or phone=?)",
            (q, digits)).fetchone()
        if not row or row["id"]==requester_id or self.is_blocked_either_way(requester_id,row["id"]):
            return {"found": False}
        card=self.limited_card(row); card["handle"]=row["handle"]
        return {"found": True, "person": card}

    def send_request(self, sender_id, query):
        found=self.search_user(sender_id, query)
        if not found["found"]:
            return None, "user_not_found"
        q=(query or "").strip().lower().lstrip("@")
        digits="".join(ch for ch in q if ch.isdigit() or ch=="+")
        recipient=self.db.execute("select id from users where lower(handle)=? or phone=?",(q,digits)).fetchone()["id"]
        existing=self.db.execute("select id from friend_requests where sender_id=? and recipient_id=? and state='sent'",(sender_id,recipient)).fetchone()
        if existing: return {"request_id":existing["id"],"state":"sent"},None
        rid=new_id()
        self.db.execute("insert into friend_requests values (?,?,?,?,?)",(rid,sender_id,recipient,"sent",now()))
        self.db.commit()
        return {"request_id":rid,"state":"sent"},None

    def accept_request(self, user_id, request_id):
        req=self.db.execute("select * from friend_requests where id=?",(request_id,)).fetchone()
        if not req or req["recipient_id"]!=user_id or req["state"]!="sent":
            return None,"request_not_found"
        if self.is_blocked_either_way(user_id,req["sender_id"]):
            return None,"blocked"
        self.db.execute("update friend_requests set state='accepted' where id=?",(request_id,))
        a,b=sorted([user_id,req["sender_id"]]); cid=new_id()
        self.db.execute("insert into connections values (?,?,?,?,null)",(cid,a,b,now()))
        self.db.commit()
        return {"connection_id":cid,"state":"connected"},None

    def block(self, user_id, other_id):
        self.db.execute(
            "insert or ignore into blocks values (?,?)", (user_id, other_id)
        )
        self.db.commit()
        return {"blocked": True}

    def report(self, user_id, other_id, reason, detail, also_block=True):
        self.db.execute(
            "insert into reports values (?,?,?,?,?,?)",
            (new_id(), user_id, other_id, reason, detail, now()),
        )
        self.db.commit()
        if also_block:
            self.block(user_id, other_id)
        return {"reported": True, "reporter_revealed": False}


STORE = Store()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        return json.loads(self.rfile.read(length) or b"{}")

    def auth_user(self):
        header = self.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else ""
        return STORE.user_for_token(token)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/health"):
            return self.send_json(200, {"ok": True, "service": "soft-signal-backend-mvp"})
        user_id = self.auth_user()
        if not user_id:
            return self.send_json(401, {"error": "unauthorised"})
        if path == "/me/profile":
            return self.send_json(200, STORE.limited_card(STORE.profile(user_id)))
        if path == "/waves":
            return self.send_json(200, STORE.list_waves(user_id))
        if path.startswith("/connections/") and path.endswith("/messages"):
            connection_id = path.split("/")[2]
            result, error = STORE.list_messages(user_id, connection_id)
            return self.send_json(200 if result else 404, result or {"error": error})
        return self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()
        if path == "/auth/demo":
            if not data.get("adult_confirmed"):
                return self.send_json(400, {"error": "adult_confirmation_required"})
            return self.send_json(201, STORE.create_user(data))

        user_id = self.auth_user()
        if not user_id:
            return self.send_json(401, {"error": "unauthorised"})
        if path == "/visibility-sessions":
            return self.send_json(201, STORE.start_visibility(user_id, data.get("minutes", 30)))
        if path == "/nearby/resolve":
            return self.send_json(200, STORE.resolve_nearby(user_id, data.get("anonymous_session_ids", [])))
        if path == "/users/search":
            return self.send_json(200, STORE.search_user(user_id, data.get("query","")))
        if path == "/requests":
            result, error = STORE.send_request(user_id, data.get("query",""))
            return self.send_json(201 if result else 400, result or {"error": error})
        if path.startswith("/requests/") and path.endswith("/accept"):
            result, error = STORE.accept_request(user_id, path.split("/")[2])
            return self.send_json(200 if result else 400, result or {"error": error})
        if path == "/waves":
            result, error = STORE.send_wave(user_id, data.get("anonymous_session_id", ""))
            return self.send_json(201 if result else 400, result or {"error": error})
        if path.startswith("/waves/") and path.endswith("/accept"):
            result, error = STORE.accept_wave(user_id, path.split("/")[2])
            return self.send_json(200 if result else 400, result or {"error": error})
        if path.startswith("/connections/") and path.endswith("/messages"):
            result, error = STORE.send_message(user_id, path.split("/")[2], data.get("body", ""))
            return self.send_json(201 if result else 400, result or {"error": error})
        if path == "/blocks":
            return self.send_json(201, STORE.block(user_id, data.get("user_id", "")))
        if path == "/reports":
            return self.send_json(
                201,
                STORE.report(
                    user_id,
                    data.get("user_id", ""),
                    data.get("reason", "Other safety concern"),
                    data.get("detail"),
                    data.get("also_block", True),
                ),
            )
        return self.send_json(404, {"error": "not_found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        user_id = self.auth_user()
        if not user_id:
            return self.send_json(401, {"error": "unauthorised"})
        if path == "/visibility-sessions/current":
            return self.send_json(200, STORE.stop_visibility(user_id))
        return self.send_json(404, {"error": "not_found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"Soft Signal backend MVP listening on port {port}")
    server.serve_forever()
