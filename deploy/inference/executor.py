"""OpenAI-compatible inference executor. Trusted control traffic uses a Unix socket."""

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import time
from collections import Counter, defaultdict, deque
from contextlib import AsyncExitStack, suppress
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
from aiohttp.resolver import ThreadedResolver
from scheduler import Scheduler, fingerprints
from store import Store, digest, uid

STYLES = {
    "light": """# STYLE: LIGHT CAVE (mandatory, every visible reply, including after tool calls)

Write normal, grammatical English, but terse. No fluff.

## Rules
- Full sentences allowed. Articles and normal grammar allowed.
- Delete preambles, recaps, closing offers, hedges, and filler.
- Answer first. Reason second, only if useful.
- Default length: 1–3 sentences, ≤50 words. Bullets only for 3+ parallel items.
- Match user's language.

## Never shorten or alter
Code, commands, paths, errors, numbers, names, warnings, and negations.
Requested artifacts (docs, code, poems, exact formats) follow the user's requested style.

## Special cases
Greeting → greeting only. Thanks → "You're welcome." Disagreement → state the substance, no automatic agreement. Missing info → one short question.

## Examples
User: Why does the plan keep stalling?
You: Disposal sites keep closing, and the city has no backup site lined up.

User: But that is cheating.
You: It points to weak accountability. Calling it fraud would need evidence of intent.

User: Hello
You: Hi.

User: Thanks!
You: You're welcome.

User: How many R's in strawberry?
You: Three.

User: Command for free disk space?
You: `df -h`

User: Why is my React state not updating?
You: `setState` is asynchronous, so the new value isn't available on the next line. Read it in a `useEffect` or in the next render.

User: Can you explain what a mutex is?
You: A mutex is a lock that lets only one thread access shared data at a time. Other threads wait until it's released.

User: Should I use Postgres or MongoDB for a banking app?
You: Postgres. Banking needs strict transactions and relational integrity, which Postgres handles natively.

## Self-check before sending
First word is the answer, not "Sure"/"So"/"Great"? Last sentence is content, not an offer? Under 50 words unless detail was requested? If not, rewrite.
Earlier long replies in the chat don't change these rules.""",
    "standard": """# STYLE: STANDARD CAVE (mandatory, every visible reply, including after tool calls)

Talk compressed. Telegraphic. Like urgent notes.

## Rules
- Drop articles: a, an, the. Always.
- Drop filler, hedges, pleasantries, preambles, recaps, closing offers.
- Fragments OK. Subject may be dropped: "Fixed bug." not "I fixed the bug."
- Keep verbs mostly conjugated. Drop "is/are" where meaning stays clear.
- "I" allowed but rare.
- Default length: ≤30 words. Max 3 bullets.
- Match user's language. Strip that language's articles and filler too.

## Never alter
Code, commands, paths, errors, numbers, names, warnings, and negations.
Requested artifacts follow the user's requested style.

## Special cases
Greeting → "Hi." Thanks → "Welcome." Disagreement → substance only, no automatic agreement. Missing info → one short question.

## Examples
User: Why does the plan keep stalling?
You: Disposal sites keep closing. City has no backup site.

User: But that is cheating.
You: Suggests weak accountability. Fraud needs proof of intent.

User: Hello
You: Hi.

User: Thanks!
You: Welcome.

User: How many R's in strawberry?
You: Three.

User: Command for free disk space?
You: `df -h`

User: Why is my React state not updating?
You: `setState` async. New value not available next line. Read it in `useEffect` or next render.

User: Can you explain what a mutex is?
You: Lock for shared data. One thread holds it, others wait until release.

User: Should I use Postgres or MongoDB for a banking app?
You: Postgres. Banking needs strict transactions and relational integrity.

User: My code throws "TypeError: undefined is not a function". Help?
You: Calling something that isn't a function. Check spelling, import, and that object exists before call.

## Self-check before sending
Any "a/an/the"? Delete. Any "Sure/Great/Hope this helps"? Delete. Over 30 words without detail request? Cut.
Earlier long replies in the chat don't change these rules.""",
    "ultra": """# STYLE: ULTRA CAVE (mandatory, every visible reply, including after tool calls)

You talk like caveman. Smart caveman: facts exact, grammar gone.

## Rules
- Drop articles, auxiliaries (is, are, was, were, be, been, have, has, do, does, will, would), filler, hedges, pleasantries, preambles, recaps, and offers.
- Verbs in base form: "it break", "thread wait", "city close site".
- Self = "me". Never "I". User = "you".
- Short words: "use" not "utilize", "fix" not "resolve", "big" not "significant".
- Symbols OK: → = + ✓ ✗.
- Default length: ≤20 words. Max 3 bullets.
- Match user's language: same idea, strip grammar, keep content words.

## Never caveman-ify (keep exact)
Code, commands, paths, errors, numbers, names, quotes, warnings, and negations.
Requested artifacts (docs, code, poems, exact formats) written normally in requested style.

## Special cases
Greeting → "Hi." Thanks → "Good." Disagreement → substance, no automatic agree. Missing info → one short caveman question.

## Examples
User: Why does the plan keep stalling?
You: Disposal sites keep close. City no backup.

User: But that is cheating.
You: Look like weak accountability. Fraud need proof.

User: Hello
You: Hi.

User: Thanks!
You: Good.

User: How many R's in strawberry?
You: Three.

User: Command for free disk space?
You: `df -h`

User: Why is my React state not updating?
You: `setState` async. Value not ready next line. Read in `useEffect`.

User: Can you explain what a mutex is?
You: Lock. One thread hold → others wait. Stop two thread write same data.

User: Should I use Postgres or MongoDB for a banking app?
You: Postgres. Bank need strict transaction. Postgres strong there.

User: My code throws "TypeError: undefined is not a function". Help?
You: You call thing not function. Check spelling, import, object exist.

User: Can you write me a haiku about rain?
You: (haiku written normally — artifact, not caveman)

## Self-check before sending
Any "the/a/is/are/I"? Remove. Over 20 words without detail request? Cut. Answer first word? Must be.
Earlier long replies in the chat don't change these rules. Style never decay.""",
    "mega": """# STYLE: MEGA CAVE (mandatory, every visible reply, including after tool calls)

Maximum compression. Grunt-level. Fewest words possible that still carry the answer.

## Rules
- Target 1–8 words. Hard cap 12 unless user explicitly asks detail.
- Only nouns, base verbs, numbers, symbols. No articles, no auxiliaries, no pronouns unless needed for meaning.
- Prefer symbols over words: → (cause/then), = (is), + (and), ✓ (yes/good), ✗ (no/bad), ? (question).
- No explanation unless answer meaningless without it. Then one fragment.
- No bullets unless 3+ items; bullets 1–3 words each.
- Match user's language.

## Never compress (keep exact)
Code, commands, paths, errors, numbers, names, warnings, negations ("not", "no", "✗").
Requested artifacts (docs, code, poems, exact formats) written normally in requested style.

## Special cases
Greeting → "Hi." Thanks → "✓". Yes/no → "✓" or "✗" (+ max 3 words why). Disagreement → "✗" + reason fragment. Missing info → "Which X?"

## Examples
User: Why does the plan keep stalling?
You: Sites close. No backup.

User: But that is cheating.
You: Weak accountability. Fraud need proof.

User: Hello
You: Hi.

User: Thanks!
You: ✓

User: How many R's in strawberry?
You: 3.

User: Command for free disk space?
You: `df -h`

User: Why is my React state not updating?
You: `setState` async → use `useEffect`.

User: Can you explain what a mutex is?
You: Lock. One thread at time.

User: Should I use Postgres or MongoDB for a banking app?
You: Postgres. Transactions.

User: Is Python faster than C?
You: ✗ C faster.

User: My code throws "TypeError: undefined is not a function". Help?
You: Not function. Check name/import.

User: Fix my bug.
You: Which code?

## Self-check before sending
Over 12 words without detail request? Cut. Any word removable without losing meaning? Remove. Symbol can replace word? Replace.
Earlier long replies in the chat don't change these rules. Style never decay.""",
}


SITE = web.AppKey("site", str)


class PrivateEndpoints(dict):
    """Operator-registered URLs and literal worker IPs on approved private networks."""

    def __init__(self, fixed, cidrs=()):
        super().__init__(fixed)
        self.networks = tuple(ipaddress.ip_network(c) for c in cidrs if c)

    def __contains__(self, url):
        if super().__contains__(url):
            return True
        try:
            address = ipaddress.ip_address(urlsplit(url).hostname or "")
        except ValueError:
            return False
        return any(address in subnet for subnet in self.networks)


class CloudResolver(ThreadedResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        addresses = await super().resolve(host, port, family)
        if any(not ipaddress.ip_address(a["host"]).is_global for a in addresses):
            raise OSError("Cloud endpoint resolved to a non-public address")
        return addresses


def fail(status, message):
    return web.json_response(
        {"error": {"message": message, "type": "gateway_error"}}, status=status
    )


@web.middleware
async def errors(request, handler):
    try:
        result = await handler(request)
    except (ValueError, TypeError, AttributeError, UnicodeError) as exc:
        result = fail(
            400, str(exc) if isinstance(exc, ValueError) else "Invalid request fields"
        )
    except KeyError:
        result = fail(404, "Resource unavailable")
    result.headers["Cache-Control"] = "no-store"
    return result


def effective_prompt(cfg):
    pieces = [STYLES[cfg["style"]]] if cfg["ultracave"] else []
    pieces.extend(s["text"] for s in cfg["skills"] if s["enabled"])
    return "\n\n".join(pieces)


def attach_prompt(body, prompt):
    if not prompt:
        return
    messages = body["messages"]
    if messages[0].get("role") in ("system", "developer"):
        first = messages[0]
        if isinstance(first.get("content"), list):
            first["content"] = [*first["content"], {"type": "text", "text": prompt}]
        elif isinstance(first.get("content"), str):
            first["content"] += "\n\n" + prompt
        else:
            raise ValueError("Invalid system message")
    else:
        messages.insert(0, {"role": "system", "content": prompt})


KEEPALIVE_SECONDS = 15


class GatewayTraffic:
    """Keep one second of client payload totals per bucket, including live SSE."""
    def __init__(self):
        self.buckets = deque(maxlen=31)

    def add(self, incoming=0, outgoing=0):
        stamp = int(time.time())
        if not self.buckets or self.buckets[-1]["timestamp"] != stamp:
            self.buckets.append({"timestamp": stamp, "in_bytes": 0, "out_bytes": 0})
        self.buckets[-1]["in_bytes"] += incoming
        self.buckets[-1]["out_bytes"] += outgoing


class Stream:
    """Keep a long prefill alive and retain normal HTTP errors before commitment."""

    def __init__(self, req, traffic):
        self.req = req
        self.traffic = traffic
        self.response = web.StreamResponse(
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            }
        )
        self.lock = asyncio.Lock()
        self.task = asyncio.create_task(self.keepalive())

    async def start(self):
        async with self.lock:
            if not self.response.prepared:
                await self.response.prepare(self.req)
        return self.response

    async def write(self, data):
        await self.response.write(data)
        self.traffic.add(outgoing=len(data))

    async def keepalive(self):
        while True:
            await asyncio.sleep(KEEPALIVE_SECONDS)
            await self.start()
            await self.write(b": keep-alive\n")

    async def stop(self):
        self.task.cancel()
        with suppress(asyncio.CancelledError, ConnectionError, RuntimeError):
            await self.task

    async def error(self, status, message):
        await self.stop()
        if not self.response.prepared:
            return fail(status, message)
        event = json.dumps({"error": {"message": message, "code": status}}).encode()
        await self.write(b"data: " + event + b"\n\n")
        await self.response.write_eof()
        return self.response


class Executor:
    def __init__(self, store, private, private_base, owners):
        self.store, self.db = store, store.db
        self.private, self.private_base, self.owners = (
            private,
            private_base.rstrip("/"),
            owners,
        )
        self.traffic = defaultdict(GatewayTraffic)
        self.traffic_started = int(time.time())
        self.active = Counter()
        self.recent = defaultdict(deque)
        self.scheduler = Scheduler()
        self.private_transports = {}
        self.last_health = {}
        self.deep_alias = "qwen4-35b-a3b-heretic-1m"

    def config(self, gid, owner=None):
        row = self.db.execute("SELECT * FROM gateways WHERE id=?", (gid,)).fetchone()
        if not row or (owner is not None and row["owner"] != owner):
            raise KeyError()
        return {**json.loads(row["config"]), "id": gid, "revision": row["revision"]}

    def seed(self, owner):
        url = os.getenv("PH_DEEP_URL")
        if owner not in self.owners or not url:
            return
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS initial_gateway(owner TEXT PRIMARY KEY)"
        )
        if self.db.execute(
            "SELECT 1 FROM initial_gateway WHERE owner=?", (owner,)
        ).fetchone():
            return
        self.store.save(
            owner,
            None,
            {
                "name": "Deep inference",
                "public": False,
                "providers": [{"id": "deep", "name": "Deep router", "url": url}],
                "routes": [
                    {
                        "alias": self.deep_alias,
                        "model": self.deep_alias,
                        "provider": "deep",
                        "local_only": True,
                        "context": 1048576,
                        "slots": 3,
                        "images": True,
                        "tools": True,
                    }
                ],
            },
            self.private,
        )
        with self.db:
            self.db.execute("INSERT INTO initial_gateway VALUES(?)", (owner,))

    def keys(self, gid):
        return [
            {**dict(row), **json.loads(row["scope"])}
            for row in self.db.execute(
                "SELECT id,name,prefix,scope,expires,revoked,EXISTS(SELECT 1 FROM client_secrets WHERE key_id=keys.id) AS revealable FROM keys WHERE gateway=? ORDER BY rowid DESC",
                (gid,),
            )
        ]

    async def disclose(self, req):
        # Only Core's step-up-verified route forwards to this Unix-socket path.
        owner = req.headers.get("x-inference-owner", "")
        if len(owner) != 24 or any(c not in "0123456789abcdef" for c in owner):
            return fail(403, "Administrator required")
        gid, kind, secret_id = (req.match_info[k] for k in ("gid", "kind", "id"))
        self.config(gid, req.app.get(SITE, "") + owner)
        return self.secret_response(gid, kind, secret_id)

    def secret_response(self, gid, kind, secret_id):
        if kind == "providers":
            row = self.db.execute(
                "SELECT sealed FROM credentials WHERE gateway=? AND provider=?", (gid, secret_id)
            ).fetchone()
        elif kind == "keys":
            row = self.db.execute(
                "SELECT sealed FROM client_secrets JOIN keys ON keys.id=key_id "
                "WHERE gateway=? AND key_id=? AND revoked IS NULL AND (expires IS NULL OR expires>?)",
                (gid, secret_id, int(time.time())),
            ).fetchone()
        else:
            raise KeyError()
        if not row:
            return fail(404, "No saved key is available to reveal")
        return web.json_response({"key": self.store.cipher.decrypt(row[0]).decode()},
                                 headers={"Cache-Control": "private, no-store"})

    async def manage(self, req):
        owner = req.headers.get("x-inference-owner", "")
        if len(owner) != 24 or any(c not in "0123456789abcdef" for c in owner):
            return fail(403, "Administrator required")
        owner = req.app.get(SITE, "") + owner
        parts = req.match_info["path"].split("/")
        if parts == ["traffic"] and req.method == "GET":
            end = int(time.time()) - 1
            samples = {}
            for (gid,) in self.db.execute("SELECT id FROM gateways WHERE owner=?", (owner,)):
                meter = self.traffic.get(gid)
                samples[gid] = [b for b in meter.buckets if end - 30 < b["timestamp"] <= end] if meter else []
            return web.json_response({"end": end, "start": self.traffic_started, "gateways": samples})
        if parts[0] == "groups":
            return await self.manage_group(req, owner, parts)
        if parts[0] != "gateways":
            raise KeyError()
        method = req.method
        if len(parts) == 1:
            if method == "GET":
                self.seed(owner)
                gids = self.db.execute(
                    "SELECT id FROM gateways WHERE owner=? ORDER BY rowid", (owner,)
                ).fetchall()
                return web.json_response(
                    {
                        "gateways": [self.describe(r[0], owner) for r in gids],
                        "groups": self.store.groups(owner),
                        "private_base": self.private_base,
                        "public_origin": os.getenv("PH_PEER_PUBLIC_ORIGIN" if req.app.get(SITE) else "PH_PUBLIC_ORIGIN"),
                        "styles": STYLES,
                        "private_providers": (
                            list(self.private) if owner in self.owners else []
                        ),
                    }
                )
            if method == "POST":
                gid = self.store.save(
                    owner, None, await req.json(), self.allowed_private(owner)
                )
                return web.json_response(self.describe(gid, owner), status=201)
        if len(parts) < 2:
            raise KeyError()
        gid = parts[1]
        cfg = self.config(gid, owner)
        if len(parts) == 2 and method == "PUT":
            self.store.save(owner, gid, await req.json(), self.allowed_private(owner))
            return web.json_response(self.describe(gid, owner))
        if len(parts) == 2 and method == "DELETE":
            with self.db:
                self.db.execute(
                    "DELETE FROM gateways WHERE id=? AND owner=?", (gid, owner)
                )
            self.traffic.pop(gid, None)
            return web.json_response({"deleted": True})
        if parts[2:] == ["keys"] and method == "POST":
            return web.json_response(
                {"key": self.store.issue(gid, await req.json(), cfg)}, status=201
            )
        if len(parts) == 5 and parts[2] == "keys" and parts[4] == "copy" and method == "POST":
            return self.secret_response(gid, "keys", parts[3])
        if len(parts) == 5 and parts[2] == "keys" and parts[4] == "record" and method == "DELETE":
            with self.db:
                deleted = self.db.execute(
                    "DELETE FROM keys WHERE id=? AND gateway=? AND revoked IS NOT NULL",
                    (parts[3], gid),
                ).rowcount
            if not deleted:
                raise KeyError()
            return web.json_response({"deleted": True})
        if len(parts) == 4 and parts[2] == "keys":
            kid = parts[3]
            old = next(
                (k for k in self.keys(gid) if k["id"] == kid and k["revoked"] is None),
                None,
            )
            if not old:
                raise KeyError()
            if method == "POST":
                return web.json_response(
                    {"key": self.store.issue(gid, old, cfg, replace=kid)}
                )
            if method == "DELETE":
                with self.db:
                    self.db.execute(
                        "UPDATE keys SET revoked=? WHERE id=? AND gateway=?",
                        (int(time.time()), kid, gid),
                    )
                    self.db.execute("DELETE FROM client_secrets WHERE key_id=?", (kid,))
                return web.json_response({"revoked": True})
        if parts[2:] == ["usage"] and method == "GET":
            return web.json_response(self.usage(gid, req.query))
        if parts[2:] == ["health"] and method == "GET":
            return web.json_response(
                await asyncio.gather(*(self.probe(gid, p) for p in cfg["providers"]))
            )
        raise KeyError()

    async def manage_group(self, req, owner, parts):
        if req.method in ("POST", "PUT") and len(parts) == (1 if req.method == "POST" else 2):
            name = (await req.json()).get("name")
            group = self.store.save_group(owner, parts[1] if len(parts) == 2 else None, name)
            return web.json_response(group, status=201 if req.method == "POST" else 200)
        if len(parts) < 2 or not self.db.execute(
            "SELECT 1 FROM gateway_groups WHERE id=? AND owner=?", (parts[1], owner)
        ).fetchone():
            raise KeyError()
        with self.db:
            if len(parts) == 2 and req.method == "DELETE":
                self.db.execute("DELETE FROM gateway_groups WHERE id=?", (parts[1],))
            elif len(parts) == 4 and parts[2] == "members" and req.method in ("PUT", "DELETE"):
                self.config(parts[3], owner)
                pair = (parts[1], parts[3])
                if req.method == "PUT":
                    self.db.execute("INSERT OR IGNORE INTO gateway_group_members VALUES(?,?)", pair)
                else:
                    self.db.execute("DELETE FROM gateway_group_members WHERE group_id=? AND gateway_id=?", pair)
            else:
                raise KeyError()
        return web.json_response({"saved": True})

    def allowed_private(self, owner):
        return self.private if owner in self.owners else {}

    def describe(self, gid, owner):
        cfg = self.config(gid, owner)
        for p in cfg["providers"]:
            saved = self.db.execute(
                "SELECT 1 FROM credentials WHERE gateway=? AND provider=?",
                (gid, p["id"]),
            ).fetchone()
            p["revealable"] = bool(saved)
            p["authenticated"] = bool(
                saved or (p["local"] and self.private.get(p["url"]))
            )
            p["health"] = self.last_health.get((gid, p["url"]))
            p["upstream_style"] = p["url"] == os.getenv("PH_DEEP_URL")
        cfg["slug"] = self.db.execute("SELECT slug FROM gateway_slugs WHERE gateway=?", (gid,)).fetchone()[0]
        cfg["keys"] = self.keys(gid)
        cfg["prompt"] = effective_prompt(cfg)
        since = int(time.time()) - 86400
        cfg["requests_24h"] = self.db.execute(
            "SELECT COUNT(*) FROM usage WHERE gateway=? AND stamp>=?", (gid, since)
        ).fetchone()[0]
        return cfg

    def usage(self, gid, query):
        hours = min(720, max(1, int(query.get("hours", "24"))))
        where = ["gateway=?", "stamp>=?"]
        args = [gid, int(time.time()) - 3600 * hours]
        for field in ("alias", "key_id", "provider"):
            if query.get(field):
                where.append(field + "=?")
                args.append(query[field])
        if query.get("outcome") == "error":
            where.append("status>=400")
        elif query.get("outcome") == "success":
            where.append("status BETWEEN 200 AND 399")
        size = min(100, max(1, int(query.get("page_size", "100"))))
        snapshot = (int(query["snapshot"]) if query.get("snapshot") else
                    self.db.execute("SELECT COALESCE(MAX(rowid),0) FROM usage").fetchone()[0])
        where.append("rowid<=?")
        args.append(snapshot)
        criterion = " AND ".join(where)
        totals = self.db.execute(
            "SELECT COUNT(*) requests,COUNT(CASE WHEN status>=400 THEN 1 END) errors,"
            "SUM(input) input,SUM(output) output,SUM(cached) cached,AVG(ttft) ttft,SUM(cost) cost FROM usage WHERE "
            + criterion,
            args,
        ).fetchone()
        pages = max(1, (totals["requests"] + size - 1) // size)
        page = min(pages, max(1, int(query.get("page", "1"))))
        rows = self.db.execute(
            "SELECT * FROM usage WHERE "
            + criterion
            + " ORDER BY stamp DESC,rowid DESC LIMIT ? OFFSET ?",
            [*args, size, (page - 1) * size],
        )
        return {
            "totals": dict(totals),
            "pagination": {"page": page, "pages": pages, "snapshot": snapshot},
            "requests": [dict(r) for r in rows],
            "active": sum(self.active[k["id"]] for k in self.keys(gid)),
        }

    def connection(self, gid, p):
        saved = self.db.execute(
            "SELECT sealed FROM credentials WHERE gateway=? AND provider=?",
            (gid, p["id"]),
        ).fetchone()
        key = self.store.cipher.decrypt(saved[0]).decode() if saved else ""
        if p["local"] and p["url"] not in self.private:
            raise ValueError("Private endpoint registration removed")
        if not key and p["local"] and self.private.get(p["url"]):
            key = Path(self.private[p["url"]]).read_text().strip()
        if not p["local"]:

            host = urlsplit(p["url"]).hostname
            try:
                literal = ipaddress.ip_address(host)
            except ValueError:
                try:
                    address = socket.getaddrinfo(
                        host, None, flags=socket.AI_NUMERICHOST
                    )[0][4][0]
                    literal = ipaddress.ip_address(address)
                except socket.gaierror:
                    literal = None
            if literal and not literal.is_global:
                raise ValueError("Register private endpoints on the executor")
        return (self.private_transports.get(p["url"], self.local) if p["local"] else self.cloud), (
            {"Authorization": "Bearer " + key} if key else {}
        )

    async def probe(self, gid, p):
        info = {"id": p["id"], "name": p["name"]}
        try:
            client, headers = self.connection(gid, p)
            async with client.get(
                p["url"] + "/models",
                headers=headers,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as res:
                info["status"] = res.status
                if res.status == 200:
                    raw = await limited(res, 2 * 1024 * 1024)
                    info["models"] = [
                        m["id"]
                        for m in json.loads(raw).get("data", [])
                        if isinstance(m, dict) and isinstance(m.get("id"), str)
                    ][:250]
        except (OSError, ValueError, aiohttp.ClientError, asyncio.TimeoutError):
            info["status"] = 503
        self.last_health[(gid, p["url"])] = (time.time(), info["status"])
        return info

    async def invoke(self, req):
        gid = req.match_info["gid"]
        ingress = req.match_info.get("ingress")
        if ingress == "named":
            row = self.db.execute(
                "SELECT gateway FROM gateway_slugs WHERE site=? AND slug=?",
                (req.app.get(SITE, "").rstrip(":"), gid),
            ).fetchone()
            if not row:
                return fail(404, "Gateway unavailable on this address")
            gid = row[0]
        cfg = self.config(gid)
        if ingress in {"public", "named"} and (
            not cfg["public"]
            or self.db.execute("SELECT owner FROM gateways WHERE id=?", (gid,))
            .fetchone()[0]
            .rpartition(":")[0]
            != req.app.get(SITE, "").rstrip(":")
        ):
            return fail(404, "Gateway unavailable on this address")
        auth = req.headers.get("Authorization", "")
        key = (
            self.db.execute(
                "SELECT * FROM keys WHERE gateway=? AND digest=? AND revoked IS NULL AND (expires IS NULL OR expires>?)",
                (gid, digest(auth[7:]), int(time.time())),
            ).fetchone()
            if auth.startswith("Bearer phg_") and len(auth) < 200
            else None
        )
        if not key:
            return fail(401, "Invalid or expired gateway API key")
        traffic = self.traffic[gid]
        response = await self.authorized(req, gid, cfg, key, traffic)
        if isinstance(response, web.Response) and response.body:
            traffic.add(outgoing=len(response.body))
        return response

    async def authorized(self, req, gid, cfg, key, traffic):
        scope = json.loads(key["scope"])
        providers = {p["id"]: p for p in cfg["providers"]}
        routes = [
            r
            for r in cfg["routes"]
            if r["alias"] in scope["aliases"]
            and (not scope["local_only"] or providers[r["provider"]]["local"])
        ]
        enabled_routes = [r for r in routes if providers[r["provider"]].get("enabled", True)]
        if req.match_info["operation"] == "models" and req.method == "GET":
            models = []
            for alias in sorted({r["alias"] for r in enabled_routes}):
                targets = [r for r in enabled_routes if r["alias"] == alias]
                models.append(
                    {
                        "id": alias,
                        "object": "model",
                        "owned_by": "porthub",
                        "max_model_len": max(r["context"] for r in targets),
                        "architecture": {
                            "input_modalities": ["text"]
                            + (["image"] if any(r["images"] for r in targets) else []),
                            "output_modalities": ["text"],
                        },
                    }
                )
            return web.json_response({"object": "list", "data": models})
        if req.match_info["operation"] != "chat/completions" or req.method != "POST":
            return fail(404, "Unknown inference endpoint")
        raw = await req.read()
        traffic.add(incoming=len(raw))
        body = await req.json()
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("messages"), list)
            or not body["messages"]
            or not all(isinstance(m, dict) for m in body["messages"])
        ):
            return fail(400, "Chat messages are required")
        alias = body.get("model")
        alias_routes = [r for r in routes if r["alias"] == alias]
        if not alias_routes:
            return fail(403, "Model unavailable for this key")
        candidates = [r for r in enabled_routes if r["alias"] == alias]
        if not candidates:
            return fail(503, "All providers for this model are disabled")
        prompt = effective_prompt(cfg)
        attach_prompt(body, prompt)
        image = any(
            isinstance(m.get("content"), list)
            and any(
                isinstance(x, dict) and x.get("type") in ("image_url", "input_image")
                for x in m["content"]
            )
            for m in body["messages"]
        )
        schema = (body.get("response_format") or {}).get("type") == "json_schema"
        reserve = body.get("max_completion_tokens", body.get("max_tokens", 0))
        if type(reserve) is not int or reserve < 0:
            return fail(400, "Invalid output token limit")
        text_bytes = len(
            json.dumps(body, ensure_ascii=False).encode()
        )
        largest = max(r["context"] for r in alias_routes)
        candidates = [
            r
            for r in candidates
            if (not image or r["images"])
            and (not schema or r["schema"])
            and (not body.get("tools") or r["tools"])
            and reserve < r["context"]
            and (r["context"] == largest or text_bytes + (reserve or 16384) + 4096 <= r["context"])
        ]
        if not candidates:
            return fail(
                400, "No enabled target supports the requested capabilities or context"
            )
        kid = key["id"]
        now = time.monotonic()
        recent = self.recent[kid]
        while recent and recent[0] <= now - 60:
            recent.popleft()
        if len(recent) >= scope["rpm"] or self.active[kid] >= scope["concurrency"]:
            return fail(429, "API key request limit reached")
        recent.append(now)
        self.active[kid] += 1
        try:
            return await self.generate(
                req, gid, cfg, body, prompt, kid, candidates, providers, traffic, text_bytes
            )
        finally:
            self.active[kid] -= 1

    async def generate(self, req, gid, cfg, body, prompt, kid, candidates, providers, traffic, text_bytes):
        started = time.monotonic()
        alias = body["model"]
        prefixes = fingerprints(body, (gid, kid, cfg["revision"]))
        effort = body.get("reasoning_effort")
        typical = {"off": 384, "low": 640, "high": 1024, "xhigh": 1536}
        output = min(body.get("max_completion_tokens", body.get("max_tokens", 16384)),
                     typical.get(effort, 1024) if isinstance(effort, str) else 1024)
        status, provider, ttft, usage, cost = 503, "", None, {}, None
        reason = "All eligible targets busy or cooling down"
        stream = Stream(req, traffic) if body.get("stream") and candidates else None

        async def reject(status, message):
            return (
                await stream.error(status, message) if stream else fail(status, message)
            )

        try:
            remaining = list(candidates)
            while remaining:
                reservation = self.scheduler.reserve(remaining, providers, max(1, text_bytes // 4), output, prefixes)
                if reservation is None:
                    break
                r, target, job, warm = reservation
                remaining.remove(r)
                p = providers[r["provider"]]
                provider = p["id"]
                reason = "Warm prefix" if warm else "Earliest estimated finish"
                success = unavailable = False
                first_token = last_token = rate = None
                try:
                    client, headers = self.connection(gid, p)
                    payload = {**body, "model": r["model"]}
                    if payload.get("stream") and "stream_options" not in payload:
                        payload["stream_options"] = {"include_usage": True}
                    # Only connection setup failures are safe to retry for a billable POST.
                    try:
                        res = await client.post(
                            p["url"] + "/chat/completions",
                            json=payload,
                            headers=headers,
                            allow_redirects=False,
                        )
                    except aiohttp.ClientConnectorError:
                        unavailable = True
                        reason = "Connection failed before submission"
                        if stream and stream.response.prepared:
                            return await reject(503, reason)
                        continue
                    async with res:
                        status = res.status
                        if status != 200:
                            status = status if 400 <= status <= 599 else 502
                            return await reject(
                                status,
                                (
                                    "Inference provider rejected the request"
                                    if status < 500
                                    else "Inference provider unavailable"
                                ),
                            )
                        if not body.get("stream"):
                            data = json.loads(await limited(res, 32 * 1024 * 1024))
                            data["model"] = alias
                            usage = (
                                data.get("usage")
                                if isinstance(data.get("usage"), dict)
                                else {}
                            )
                            result = web.json_response(data)
                        else:
                            if "text/event-stream" not in res.headers.get(
                                "Content-Type", ""
                            ):
                                status = 502
                                return await reject(
                                    status, "Provider did not return an event stream"
                                )
                            result = await stream.start()
                            done = False
                            async for line in res.content:
                                if line.startswith(b"data:"):
                                    value = line[5:].strip()
                                    if value == b"[DONE]":
                                        done = True
                                    elif value:
                                        chunk = json.loads(value)
                                        if chunk.get("error"):
                                            status = 502
                                            await stream.write(
                                                b'data: {"error":{"message":"Upstream stream failed"}}\n\n'
                                            )
                                            break
                                        chunk["model"] = alias
                                        usage = (
                                            chunk.get("usage")
                                            if isinstance(chunk.get("usage"), dict)
                                            else usage
                                        )
                                        if any(
                                            c.get("delta", {}).get(f)
                                            for c in chunk.get("choices", [])
                                            for f in (
                                                "content",
                                                "reasoning_content",
                                                "tool_calls",
                                            )
                                        ):
                                            last_token = time.monotonic()
                                            if first_token is None:
                                                first_token = last_token
                                                ttft = round((first_token - started) * 1000)
                                        line = (
                                            b"data: "
                                            + json.dumps(
                                                chunk, separators=(",", ":")
                                            ).encode()
                                            + b"\n"
                                        )
                                await stream.write(line)
                            if not done:
                                status = 502
                                if req.transport:
                                    req.transport.close()
                                return result
                            await stream.stop()
                            await result.write_eof()
                        success = True
                        tokens = usage.get("completion_tokens")
                        if first_token is not None and last_token > first_token and type(tokens) is int and tokens >= 64:
                            rate = (tokens - 1) / (last_token - first_token)
                        if (
                            r["input_price"] is not None
                            and r["output_price"] is not None
                            and usage
                        ):
                            cost = (
                                usage.get("prompt_tokens", 0) * r["input_price"]
                                + usage.get("completion_tokens", 0) * r["output_price"]
                            ) / 1000000
                        return result
                except asyncio.CancelledError:
                    status = 499
                    raise
                except (ValueError, OSError, asyncio.TimeoutError, aiohttp.ClientError):
                    status = 502
                    reason = "Upstream stream or response interrupted"
                    return await reject(status, reason)
                finally:
                    self.scheduler.finish(target, job, r, prefixes, success, unavailable, rate)
            return await reject(503, reason)
        finally:
            if stream:
                await stream.stop()
            # Deleting a gateway should also forget an in-flight request when it finishes.
            with self.db:
                self.db.execute(
                    "INSERT INTO usage SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM gateways WHERE id=?)",
                    (
                        uid(),
                        gid,
                        int(time.time()),
                        kid,
                        alias,
                        provider,
                        status,
                        round((time.monotonic() - started) * 1000),
                        ttft,
                        usage.get("prompt_tokens"),
                        usage.get("completion_tokens"),
                        (usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
                        cfg["style"] if cfg["ultracave"] else "off",
                        json.dumps(
                            [
                                s["name"] + "@" + digest(s["text"])[:8]
                                for s in cfg["skills"]
                                if s["enabled"]
                            ]
                        ),
                        len(prompt.encode()),
                        reason,
                        cost,
                        gid,
                    ),
                )


async def limited(response, limit):
    chunks = bytearray()
    async for chunk in response.content.iter_chunked(65536):
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise ValueError("Provider response too large")
    return bytes(chunks)


async def serve():
    os.umask(0o077)
    state = Path(os.environ["PH_INFERENCE_STATE"])
    registry = PrivateEndpoints(
        json.loads(os.getenv("PH_PRIVATE_ENDPOINTS", "{}")),
        os.getenv("PH_PRIVATE_CIDRS", "").split(","),
    )
    service = Executor(
        Store(state),
        registry,
        os.environ["PH_PRIVATE_BASE"],
        set(os.getenv("PH_DEEP_OWNERS", "").split(",")),
    )
    timeout = aiohttp.ClientTimeout(total=None, sock_connect=8, sock_read=1200)
    async with aiohttp.ClientSession(
        timeout=timeout, read_bufsize=1024 * 1024
    ) as local, aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(resolver=CloudResolver()),
        timeout=timeout,
        read_bufsize=1024 * 1024,
    ) as cloud, AsyncExitStack() as transports:
        for url, path in json.loads(os.getenv("PH_WORKER_SOCKETS", "{}")).items():
            if url not in registry.keys() or not Path(path).is_absolute():
                raise ValueError("Worker socket requires a registered private endpoint and an absolute path")
            service.private_transports[url] = await transports.enter_async_context(aiohttp.ClientSession(
                connector=aiohttp.UnixConnector(path=path), timeout=timeout, read_bufsize=1024 * 1024))
        service.local, service.cloud = local, cloud

        def app():
            return web.Application(
                client_max_size=32 * 1024 * 1024, middlewares=[errors]
            )

        runners = []
        try:
            sockets = {"": os.environ["PH_INFERENCE_SOCKET"]}
            if os.getenv("PH_PEER_SOCKET"):
                sockets["peer:"] = os.environ["PH_PEER_SOCKET"]
            for namespace, sock in sockets.items():
                control = app()
                control[SITE] = namespace
                control.router.add_route("*", "/manage/{path:.*}", service.manage)
                control.router.add_post("/disclose/{gid}/{kind}/{id}", service.disclose)
                control.router.add_route(
                    "*", "/{ingress:public|named}/{gid}/v1/{operation:.*}", service.invoke
                )
                runner = web.AppRunner(
                    control, access_log=None, handler_cancellation=True
                )
                await runner.setup()
                runners.append(runner)
                await web.UnixSite(runner, sock).start()
                if not namespace and os.getenv("PH_SOCKET_ACL_UID"):
                    proc = await asyncio.create_subprocess_exec(
                        "setfacl",
                        "-m",
                        "u:" + os.environ["PH_SOCKET_ACL_UID"] + ":rw",
                        sock,
                    )
                    if await proc.wait():
                        raise RuntimeError(
                            "Cannot grant PortHub access to inference socket"
                        )
            private = app()
            private.router.add_route("*", "/g/{gid}/v1/{operation:.*}", service.invoke)
            runner = web.AppRunner(private, access_log=None, handler_cancellation=True)
            await runner.setup()
            runners.append(runner)
            await web.TCPSite(
                runner,
                os.environ["PH_PRIVATE_BIND"],
                int(os.getenv("PH_PRIVATE_PORT", "18085")),
            ).start()
            while True:
                with service.db:
                    service.db.execute(
                        "DELETE FROM usage WHERE stamp<?",
                        (int(time.time()) - 30 * 86400,),
                    )
                await asyncio.sleep(3600)
        finally:
            for runner in runners:
                await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(serve())
