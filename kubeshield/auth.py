"""Accounts: password hashing, roles, sign-in throttling and the first-run admin (standard library only)."""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time

log = logging.getLogger("kubeshield")

# PBKDF2-HMAC-SHA256: hashlib.scrypt is missing from some Python builds (e.g. the macOS system Python).
ITERATIONS = 600_000
ROLES = ("admin", "viewer")
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no look-alike characters (0/o, 1/l/i)
FAIL_WINDOW = 300
# attempts per window: one address against one account, one address overall, one account from anywhere
MAX_FAILS, MAX_FAILS_ADDRESS, MAX_FAILS_ACCOUNT = 8, 50, 100
HASH_SLOTS = 4  # password hashes computed at once, so a flood of sign-ins cannot take every core
COMMON_PASSWORDS = {"password123", "password1234", "1234567890", "qwertyuiop", "administrator", "kubernetes1", "kubeshield1", "changeme123"}
MIN_PASSWORD, MAX_PASSWORD = 10, 128


class AuthError(Exception):
    def __init__(self, message, status=400, code="bad_request"):
        super().__init__(message)
        self.status, self.code = status, code


def generate_password() -> str:
    """16 random characters in groups of four (about 79 bits), easy to read out of a log."""
    raw = "".join(secrets.choice(ALPHABET) for _ in range(16))
    return "-".join(raw[i:i + 4] for i in range(0, 16, 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    except ValueError:
        return False
    return hmac.compare_digest(calc.hex(), digest)


def check_password_policy(password: str, username: str) -> None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise AuthError(f"Password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters.", 400, "weak_password")
    if password.lower() == username.lower():
        raise AuthError("Password must not be the same as the username.", 400, "weak_password")
    if len(set(password)) < 5 or password.lower() in COMMON_PASSWORDS:
        raise AuthError("That password is too easy to guess.", 400, "weak_password")


def public_user(u: dict) -> dict:
    return {k: u[k] for k in ("id", "username", "role", "disabled", "must_change", "created", "last_login")}


def _serialised(fn):
    def locked(self, *args, **kwargs):
        with self.admin_lock:
            return fn(self, *args, **kwargs)
    return locked


class Accounts:
    def __init__(self, store):
        self.store = store
        self.fails = {}
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(HASH_SLOTS)
        self.admin_lock = threading.RLock()  # user changes are check-then-write: two at once must not remove the last admin

    # ---- first run / recovery
    def bootstrap(self, preset: str = ""):
        """Create the first admin if there are no users. Returns the generated password to print, or None
        (users exist, or the password was supplied and so must not be printed)."""
        if self.store.count_users():
            return None
        if preset:
            check_password_policy(preset, "admin")
        password = preset or generate_password()
        self.store.add_user("admin", hash_password(password), "admin", must_change=True)
        return None if preset else password

    def reset_admin(self) -> str:
        password = generate_password()
        user = self.store.get_user("admin")
        if user:
            self.store.set_password(user["id"], hash_password(password), must_change=True)
            self.store.update_user(user["id"], role="admin", disabled=False)
        else:
            self.store.add_user("admin", hash_password(password), "admin", must_change=True)
        return password

    # ---- sign-in
    def _attempt(self, limits):
        """Count the attempt BEFORE the password is checked, so parallel guesses cannot all slip under the limit.
        Returns the time stamp to hand to _forget when the password turns out to be right."""
        now = time.monotonic()
        with self.lock:
            if len(self.fails) > 5000:  # bound memory without ever dropping a live lockout wholesale
                self.fails = {k: v for k, v in self.fails.items() if v and now - v[-1] < FAIL_WINDOW}
                while len(self.fails) > 5000:
                    del self.fails[min(self.fails, key=lambda k: self.fails[k][-1])]
            recent = {key: [t for t in self.fails.get(key, []) if now - t < FAIL_WINDOW] for key, _ in limits}
            if any(len(recent[key]) >= limit for key, limit in limits):
                raise AuthError("Too many failed attempts. Wait a few minutes and try again.", 429, "locked")
            for key, _ in limits:
                self.fails[key] = recent[key] + [now]
        return now

    def _forget(self, limits, stamp):
        with self.lock:
            self.fails.pop(limits[0][0], None)  # this address and account start afresh
            for key, _ in limits[1:]:
                if stamp in self.fails.get(key, []):
                    self.fails[key].remove(stamp)

    def _hashed(self, fn, *args):
        if not self.slots.acquire(timeout=10):
            raise AuthError("The server is busy. Try again in a moment.", 429, "busy")
        try:
            return fn(*args)
        finally:
            self.slots.release()

    def authenticate(self, username, password, address="") -> dict:
        name = str(username).strip().lower()
        if not USERNAME.match(name):
            name = ""  # never store or log attacker-sized strings
        password = str(password)
        limits = [(("pair", name, address), MAX_FAILS), (("address", address), MAX_FAILS_ADDRESS), (("account", name), MAX_FAILS_ACCOUNT)]
        stamp = self._attempt(limits)
        user = self.store.get_user(name) if name else None
        if user and len(password) <= MAX_PASSWORD:
            ok = self._hashed(verify_password, password, user["pw_hash"])
        else:  # same cost for unknown users, so response time does not reveal which usernames exist
            self._hashed(hashlib.pbkdf2_hmac, "sha256", password[:MAX_PASSWORD].encode(), b"x" * 16, ITERATIONS)
            ok = False
        if not ok or user["disabled"]:
            log.warning("failed sign-in for %s", f"user '{user['username']}'" if user else "an unknown user")
            raise AuthError("Wrong username or password.", 401, "invalid_credentials")
        self._forget(limits, stamp)
        self.store.touch_login(user["id"])
        log.info("sign-in: %s (%s)", user["username"], user["role"])
        return self.store.get_user_by_id(user["id"])

    # ---- self service
    def change_password(self, user, current, new) -> dict:
        limits = [(("change", user["username"]), MAX_FAILS)]
        stamp = self._attempt(limits)
        if not self._hashed(verify_password, str(current), user["pw_hash"]):
            raise AuthError("Current password is wrong.", 401, "invalid_credentials")
        self._forget(limits, stamp)
        new = str(new)
        check_password_policy(new, user["username"])
        if new == str(current):
            raise AuthError("Choose a password different from the current one.", 400, "weak_password")
        self.store.set_password(user["id"], hash_password(new), must_change=False)
        log.info("password changed: %s", user["username"])
        return self.store.get_user_by_id(user["id"])

    # ---- admin operations
    def _target(self, username) -> dict:
        user = self.store.get_user(str(username).lower())
        if not user:
            raise AuthError("No such user.", 404, "not_found")
        return user

    def _guard_last_admin(self, target):
        if target["role"] == "admin" and not target["disabled"] and self.store.active_admins() <= 1:
            raise AuthError("Keep at least one active administrator.", 409, "last_admin")

    @_serialised
    def create(self, actor, username, role, password=None):
        name = str(username).strip().lower()
        if not USERNAME.match(name):
            raise AuthError("Username must be 3 to 32 characters: lowercase letters, digits, dot, dash or underscore.", 400, "bad_username")
        if role not in ROLES:
            raise AuthError("Role must be admin or viewer.", 400, "bad_role")
        if self.store.get_user(name):
            raise AuthError("That username is already taken.", 409, "exists")
        generated = None
        if password:
            check_password_policy(str(password), name)
        else:
            password = generated = generate_password()
        self.store.add_user(name, hash_password(str(password)), role, must_change=True)
        log.info("user created: %s (%s) by %s", name, role, actor["username"])
        return public_user(self.store.get_user(name)), generated

    @_serialised
    def update(self, actor, username, role=None, disabled=None) -> dict:
        target = self._target(username)
        changes = {}
        if role is not None:
            if role not in ROLES:
                raise AuthError("Role must be admin or viewer.", 400, "bad_role")
            if role != target["role"]:
                changes["role"] = role
        if disabled is not None and bool(disabled) != target["disabled"]:
            changes["disabled"] = bool(disabled)
        if target["id"] == actor["id"] and changes:
            raise AuthError("You cannot change your own role or disable your own account.", 400, "self_change")
        if changes.get("role") == "viewer" or changes.get("disabled"):
            self._guard_last_admin(target)
        if changes:
            self.store.update_user(target["id"], **changes)
            log.info("user updated: %s %s by %s", target["username"], changes, actor["username"])
        return public_user(self.store.get_user_by_id(target["id"]))

    @_serialised
    def reset_password(self, actor, username) -> str:
        target = self._target(username)
        password = generate_password()
        self.store.set_password(target["id"], hash_password(password), must_change=True)
        log.info("password reset: %s by %s", target["username"], actor["username"])
        return password

    @_serialised
    def delete(self, actor, username) -> None:
        target = self._target(username)
        if target["id"] == actor["id"]:
            raise AuthError("You cannot delete your own account.", 400, "self_change")
        self._guard_last_admin(target)
        self.store.delete_user(target["id"])
        log.info("user deleted: %s by %s", target["username"], actor["username"])
