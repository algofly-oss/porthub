"""Persistent configuration, write-only credentials and privacy-preserving usage records."""

import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet


def token():
    return "phg_" + secrets.token_urlsafe(32)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def uid():
    return secrets.token_hex(12)


def string(value, field, maximum=128, empty=False):
    if (
        not isinstance(value, str)
        or (not empty and not value.strip())
        or len(value) > maximum
    ):
        raise ValueError(f"Invalid {field}")
    return value.strip()


def number(value, field, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be between {low} and {high}")
    return value


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[\w./:-]{1,160}", value, re.ASCII
    ):
        raise ValueError("Invalid model ID")
    return value


class Store:
    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(mode=0o700, exist_ok=True, parents=True)
        master = directory / "provider.key"
        if not master.exists():
            with master.open("xb") as f:
                os.chmod(master, 0o600)
                f.write(Fernet.generate_key())
        self.cipher = Fernet(master.read_bytes())
        self.db = sqlite3.connect(directory / "gateways.db")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS gateways(id TEXT PRIMARY KEY, owner TEXT NOT NULL, config TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1);
            CREATE INDEX IF NOT EXISTS by_owner ON gateways(owner);
            CREATE TABLE IF NOT EXISTS gateway_slugs(
                gateway TEXT PRIMARY KEY REFERENCES gateways ON DELETE CASCADE,
                site TEXT NOT NULL, slug TEXT NOT NULL, UNIQUE(site,slug));
            CREATE TABLE IF NOT EXISTS gateway_groups(
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE, UNIQUE(owner,name));
            CREATE TABLE IF NOT EXISTS gateway_group_members(
                group_id TEXT REFERENCES gateway_groups ON DELETE CASCADE,
                gateway_id TEXT REFERENCES gateways ON DELETE CASCADE, PRIMARY KEY(group_id,gateway_id));
            CREATE TABLE IF NOT EXISTS credentials(gateway TEXT REFERENCES gateways ON DELETE CASCADE, provider TEXT, sealed BLOB NOT NULL, PRIMARY KEY(gateway,provider));
            CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY, gateway TEXT REFERENCES gateways ON DELETE CASCADE, name TEXT NOT NULL,
                digest TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, scope TEXT NOT NULL, expires INTEGER, revoked INTEGER);
            CREATE TABLE IF NOT EXISTS client_secrets(key_id TEXT PRIMARY KEY REFERENCES keys ON DELETE CASCADE, sealed BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS usage(id TEXT PRIMARY KEY, gateway TEXT REFERENCES gateways ON DELETE CASCADE, stamp INTEGER NOT NULL,
                key_id TEXT, alias TEXT, provider TEXT, status INTEGER, ms INTEGER, ttft INTEGER, input INTEGER, output INTEGER, cached INTEGER,
                style TEXT, skills TEXT, injected_bytes INTEGER, reason TEXT, cost REAL);
            CREATE INDEX IF NOT EXISTS usage_time ON usage(gateway,stamp);
        """)

        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            missing = self.db.execute("""
                SELECT g.id,g.owner,g.config FROM gateways g
                LEFT JOIN gateway_slugs s ON s.gateway=g.id
                WHERE s.gateway IS NULL ORDER BY g.rowid
            """).fetchall()
            for gid, owner, config in missing:
                self.assign_slug(gid, owner, json.loads(config)["name"])

    def assign_slug(self, gid, owner, name):
        site = owner.rpartition(":")[0]
        stem = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        stem = re.sub(r"-(?:inference|gateway)$", "", stem) or "gateway"
        if stem in {"g", "admin", "reveal"}:
            stem += "-gateway"
        slug = stem
        number = 1
        while not self.db.execute(
            "INSERT INTO gateway_slugs VALUES(?,?,?) ON CONFLICT(site,slug) DO NOTHING",
            (gid, site, slug),
        ).rowcount:
            number += 1
            slug = f"{stem}-{number}"

    def groups(self, owner):
        rows = self.db.execute("""
            SELECT g.id,g.name,m.gateway_id FROM gateway_groups g
            LEFT JOIN gateway_group_members m ON m.group_id=g.id
            WHERE g.owner=? ORDER BY g.name,g.id,m.gateway_id
        """, (owner,))
        groups = {}
        for group_id, name, gateway_id in rows:
            group = groups.setdefault(group_id, {"id": group_id, "name": name, "members": []})
            if gateway_id:
                group["members"].append(gateway_id)
        return list(groups.values())

    def save_group(self, owner, group_id, name):
        name = string(name, "group name", 80)
        try:
            with self.db:
                if group_id is None:
                    group_id = uid()
                    self.db.execute("INSERT INTO gateway_groups VALUES(?,?,?)", (group_id, owner, name))
                elif not self.db.execute("UPDATE gateway_groups SET name=? WHERE id=? AND owner=?",
                                         (name, group_id, owner)).rowcount:
                    raise KeyError()
        except sqlite3.IntegrityError as exc:
            raise ValueError("A gateway group already has this name") from exc
        return {"id": group_id, "name": name}

    def validate(self, raw, private_urls):
        result = {
            "name": string(raw.get("name"), "gateway name", 80),
            "public": raw.get("public", True) is True,
        }
        style = raw.get("style", "standard")
        if style not in ("light", "standard", "ultra", "mega"):
            raise ValueError("Unknown Ultracave intensity")
        result.update(style=style, ultracave=raw.get("ultracave") is True)
        for field, limit in (("skills", 16), ("providers", 32), ("routes", 128)):
            if (
                not isinstance(raw.get(field, []), list)
                or len(raw.get(field, [])) > limit
            ):
                raise ValueError(f"Too many {field}")
        result["skills"] = [
            {
                "name": string(s.get("name"), "skill name", 80),
                "text": string(s.get("text"), "skill text", 32768),
                "enabled": s.get("enabled") is True,
            }
            for s in raw.get("skills", [])
        ]
        providers = []
        seen = set()
        for p in raw.get("providers", []):
            pid = string(p.get("id"), "provider identifier", 64)
            if not re.fullmatch("[a-zA-Z0-9_-]+", pid) or pid in seen:
                raise ValueError("Provider identifiers must be unique")
            seen.add(pid)
            url = string(p.get("url"), "provider base URL", 2048).rstrip("/")
            u = urlsplit(url)
            if (
                not u.hostname
                or u.username
                or u.password
                or u.query
                or u.fragment
                or u.scheme not in ("http", "https")
            ):
                raise ValueError(
                    "Use a provider HTTP(S) base URL without credentials or query"
                )
            enabled = p.get("enabled", True)
            if type(enabled) is not bool:
                raise ValueError("Provider enabled must be a boolean")
            local = url in private_urls
            if not local and u.scheme != "https":
                raise ValueError(
                    "Cloud providers require HTTPS. Private URLs must be registered on the executor."
                )
            providers.append(
                {
                    "id": pid,
                    "name": string(p.get("name"), "provider name", 80),
                    "url": url,
                    "local": local,
                    "enabled": enabled,
                }
            )
        result["providers"] = providers
        routes = []
        bindings = set()
        for r in raw.get("routes", []):
            alias, upstream = identifier(r.get("alias")), identifier(r.get("model"))
            provider = r.get("provider")
            if provider not in seen or (alias, provider, upstream) in bindings:
                raise ValueError(
                    "Each target needs a configured provider and a unique binding"
                )
            bindings.add((alias, provider, upstream))
            rates = {}
            for f in ("input_price", "output_price"):
                rate = r.get(f)
                if rate is not None and (
                    type(rate) not in (int, float) or not 0 <= rate <= 100000
                ):
                    raise ValueError("Use a nonnegative price per million tokens")
                rates[f] = rate
            performance = r.get("performance") or {}
            if not isinstance(performance, dict):
                raise ValueError("Invalid worker performance profile")
            if performance:
                if not next(p["local"] for p in providers if p["id"] == provider):
                    raise ValueError("Worker scheduling requires a registered private provider")
                for field, default, low in (("prefill_tps", 3000, 0.01), ("decode_tps", 90, 0.01),
                                            ("batched_decode_tps", performance.get("decode_tps", 90), 0.01),
                                            ("startup_seconds", 0.4, 0)):
                    value = performance.get(field, default)
                    if type(value) not in (int, float) or not low <= value <= 10000000:
                        raise ValueError("Invalid worker performance value for " + field)
                performance = {k: performance[k] for k in ("prefill_tps", "decode_tps", "batched_decode_tps", "startup_seconds") if k in performance}
            routes.append(
                {
                    "alias": alias,
                    "model": upstream,
                    "provider": provider,
                    "context": number(r.get("context", 131072), "context", 1, 16000000),
                    "slots": number(r.get("slots", 4), "slots", 1, 1024),
                    **{
                        f: r.get(f) is True
                        for f in ("images", "tools", "schema", "local_only")
                    },
                    **rates,
                    **({"performance": performance} if performance else {}),
                }
            )
        for alias in {r["alias"] for r in routes}:
            if len({r["local_only"] for r in routes if r["alias"] == alias}) > 1:
                raise ValueError(
                    "All bindings for an alias must agree on local-only routing"
                )
            if any(
                r["local_only"]
                and not next(p["local"] for p in providers if p["id"] == r["provider"])
                for r in routes
                if r["alias"] == alias
            ):
                raise ValueError(
                    "Local-only aliases can use only registered private providers"
                )
        result["routes"] = routes
        return result

    def save(self, owner, gid, raw, private_urls):
        config = self.validate(raw, private_urls)
        with self.db:
            if gid:
                row = self.db.execute(
                    "SELECT config FROM gateways WHERE id=? AND owner=?", (gid, owner)
                ).fetchone()
                if not row:
                    raise KeyError()
                previous = json.loads(row[0])
                if "public" not in raw:
                    config["public"] = previous["public"]
                old = {p["id"]: p["url"] for p in previous["providers"]}
                changed = self.db.execute(
                    "UPDATE gateways SET config=?,revision=revision+1 WHERE id=? AND owner=? AND revision=?",
                    (json.dumps(config), gid, owner, raw.get("revision")),
                ).rowcount
                if not changed:
                    raise ValueError("This gateway changed. Reload before saving.")
                for pid, url in old.items():
                    if not any(
                        p["id"] == pid and p["url"] == url for p in config["providers"]
                    ):
                        self.db.execute(
                            "DELETE FROM credentials WHERE gateway=? AND provider=?",
                            (gid, pid),
                        )
            else:
                gid = uid()
                self.db.execute(
                    "INSERT INTO gateways(id,owner,config) VALUES(?,?,?)",
                    (gid, owner, json.dumps(config)),
                )
                self.assign_slug(gid, owner, config["name"])
            for p in raw.get("providers", []):
                if p.get("credential"):
                    secret = string(p["credential"], "credential", 8192)
                    self.db.execute(
                        "INSERT OR REPLACE INTO credentials VALUES(?,?,?)",
                        (gid, p["id"], self.cipher.encrypt(secret.encode())),
                    )
                elif p.get("clear_credential") is True:
                    self.db.execute(
                        "DELETE FROM credentials WHERE gateway=? AND provider=?",
                        (gid, p["id"]),
                    )
        return gid

    def issue(self, gid, data, config, replace=None):
        name = string(data.get("name"), "key label", 80)
        aliases = data.get("aliases")
        available = {r["alias"] for r in config["routes"]}
        if (
            not isinstance(aliases, list)
            or not aliases
            or any(a not in available for a in aliases)
        ):
            raise ValueError("Select at least one configured alias")
        scope = {
            "aliases": list(dict.fromkeys(aliases)),
            "local_only": data.get("local_only") is True,
            "rpm": number(data.get("rpm", 60), "requests per minute", 1, 10000),
            "concurrency": number(data.get("concurrency", 4), "concurrency", 1, 256),
        }
        expiry = data.get("expires")
        if expiry is not None:
            number(expiry, "expiry", int(time.time()) + 1, 253402300799)
        secret = token()
        kid = uid()
        with self.db:
            if replace:
                changed = self.db.execute(
                    "UPDATE keys SET revoked=? WHERE id=? AND gateway=? AND revoked IS NULL",
                    (int(time.time()), replace, gid),
                ).rowcount
                if not changed:
                    raise ValueError("Key is already revoked")
                self.db.execute("DELETE FROM client_secrets WHERE key_id=?", (replace,))
            self.db.execute(
                "INSERT INTO keys VALUES(?,?,?,?,?,?,?,NULL)",
                (
                    kid,
                    gid,
                    name,
                    digest(secret),
                    secret[:11],
                    json.dumps(scope),
                    expiry,
                ),
            )
            self.db.execute("INSERT INTO client_secrets VALUES(?,?)", (kid, self.cipher.encrypt(secret.encode())))
        return secret
