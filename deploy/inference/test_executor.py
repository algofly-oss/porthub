import asyncio
import json
import time
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from executor import Executor, Store, errors, PrivateEndpoints


class GatewayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.calls = []
        upstream = web.Application()

        async def models(req):
            return web.json_response({"data": [{"id": "physical"}]})

        async def complete(req):
            self.assertEqual(req.headers["Authorization"], "Bearer fixture-provider")
            data = await req.json()
            self.calls.append(data)
            if data.get("user") == "slow-prefill":
                await asyncio.sleep(0.15)
            if data.get("user") == "late-failure":
                await asyncio.sleep(0.15)
                return web.json_response({"error": "test"}, status=503)
            self.assertEqual(data["model"], "physical")
            if data.get("stream"):
                res = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
                await res.prepare(req)
                await res.write(
                    b'data: {"model":"physical","choices":[{"delta":{"tool_calls":[{"id":"call","index":0}]}}]}\n\n'
                )
                await res.write(
                    b'data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":1}}\n\ndata: [DONE]\n\n'
                )
                return res
            return web.json_response(
                {"model": "physical", "choices": [{"message": {"content": "ok"}}]}
            )

        upstream.router.add_get("/v1/models", models)
        upstream.router.add_post("/v1/chat/completions", complete)
        server = TestServer(upstream)
        await server.start_server()
        self.addAsyncCleanup(server.close)
        self.url = str(server.make_url("/v1"))
        self.owner = "1" * 24
        self.auth = {"x-inference-owner": self.owner}
        self.store = Store(Path(self.temp.name))
        self.addCleanup(self.store.db.close)
        self.service = Executor(
            self.store, {self.url: ""}, "http://private", {self.owner}
        )
        self.service.local = self.service.cloud = ClientSession()
        self.addAsyncCleanup(self.service.local.close)
        app = web.Application(middlewares=[errors])
        app.router.add_post("/disclose/{gid}/{kind}/{id}", self.service.disclose)
        app.router.add_route("*", "/manage/{path:.*}", self.service.manage)
        app.router.add_route(
            "*", "/{ingress}/{gid}/v1/{operation:.*}", self.service.invoke
        )
        self.http = TestClient(TestServer(app))
        await self.http.start_server()
        self.addAsyncCleanup(self.http.close)
        self.cfg = {
            "name": "Testing",
            "public": False,
            "providers": [
                {
                    "id": "one",
                    "name": "Worker",
                    "url": self.url,
                    "credential": "fixture-provider",
                }
            ],
            "routes": [
                {
                    "alias": "coding",
                    "model": "physical",
                    "provider": "one",
                    "tools": True,
                    "local_only": True,
                }
            ],
            "ultracave": True,
            "style": "light",
            "skills": [
                {"name": "review", "text": "Review carefully.", "enabled": True}
            ],
        }
        r = await self.http.post("/manage/gateways", headers=self.auth, json=self.cfg)
        self.g = (await r.json())["id"]
        self.admin = "/manage/gateways/" + self.g
        r = await self.http.post(
            self.admin + "/keys",
            headers=self.auth,
            json={"name": "test", "aliases": ["coding"], "local_only": True},
        )
        self.headers = {"Authorization": "Bearer " + (await r.json())["key"]}
        self.base = "/private/" + self.g + "/v1"

    async def test_delete_requires_revocation_and_preserves_usage(self):
        key = self.service.keys(self.g)[0]
        path = self.admin + "/keys/" + key["id"]
        response = await self.http.delete(path + "/record", headers=self.auth)
        self.assertEqual(response.status, 404)
        response = await self.http.post(
            self.base + "/chat/completions", headers=self.headers,
            json={"model": "coding", "messages": [{"role": "user", "content": "Hello"}], "stream": True},
        )
        await response.read()
        self.assertEqual(response.status, 200)
        self.assertEqual((await self.http.delete(path, headers=self.auth)).status, 200)
        self.assertEqual((await self.http.delete(path + "/record", headers=self.auth)).status, 200)
        self.assertEqual(self.service.keys(self.g), [])
        report = await self.http.get(self.admin + "/usage", headers=self.auth)
        self.assertEqual((await report.json())["requests"][0]["key_id"], key["id"])
        self.assertEqual((await self.http.get(self.base + "/models", headers=self.headers)).status, 401)

    async def test_public_default_and_existing_private_edits(self):
        config = {k:v for k,v in self.cfg.items() if k != "public"}
        created = await self.http.post("/manage/gateways", headers=self.auth, json=config)
        self.assertTrue((await created.json())["public"])
        updated = await self.http.put(self.admin, headers=self.auth, json={**config, "revision":1})
        self.assertFalse((await updated.json())["public"])

    def test_usage_pages_remain_stable_and_filter_all_history(self):
        stamp = int(time.time())
        with self.store.db:
            self.store.db.executemany("INSERT INTO usage(id,gateway,stamp,status) VALUES(?,?,?,?)",
                [(str(i),self.g,stamp,503 if i % 3 == 0 else 200) for i in range(210)])
        first = self.service.usage(self.g, {"page_size":"5", "outcome":"error"})
        self.assertEqual(first["pagination"]["pages"], 14)
        self.assertEqual(first["totals"]["errors"], 70)
        with self.store.db:
            self.store.db.execute("INSERT INTO usage(id,gateway,stamp,status) VALUES(?,?,?,?)", ("new",self.g,stamp,500))
        last = self.service.usage(self.g, {"page_size":"5","page":"14","outcome":"error","snapshot":str(first["pagination"]["snapshot"])})
        self.assertEqual([r["id"] for r in last["requests"]], ["12","9","6","3","0"])

    async def test_public_names_preserve_key_scope_and_survive_renames(self):
        named = "/named/testing/v1/models"
        self.assertEqual((await self.http.get(named, headers=self.headers)).status, 404)
        cfg = dict(self.cfg, name="Renamed", revision=1, public=True)
        saved = await self.http.put(self.admin, headers=self.auth, json=cfg)
        self.assertEqual((await saved.json())["slug"], "testing")
        self.assertEqual((await self.http.get(named)).status, 401)
        self.assertEqual((await self.http.get(named, headers=self.headers)).status, 200)
        legacy = f"/public/{self.g}/v1/models"
        self.assertEqual((await self.http.get(legacy, headers=self.headers)).status, 200)

        duplicate = await self.http.post("/manage/gateways", headers=self.auth,
                                         json=dict(self.cfg, public=True))
        self.assertEqual((await duplicate.json())["slug"], "testing-2")
        self.assertEqual((await self.http.get("/named/testing-2/v1/models", headers=self.headers)).status, 401)
        peer = self.store.save("peer:" + self.owner, None,
                               dict(self.cfg, name="Other site", public=True), {self.url: ""})
        self.assertEqual((await self.http.get("/named/other-site/v1/models", headers=self.headers)).status, 404)
        # Simulate a database from before stable names were introduced.
        with self.store.db:
            self.store.db.execute("DELETE FROM gateway_slugs WHERE gateway=?", (peer,))
        migrated = Store(Path(self.temp.name))
        self.addCleanup(migrated.db.close)
        self.assertEqual(tuple(migrated.db.execute(
            "SELECT site,slug FROM gateway_slugs WHERE gateway=?", (peer,)
        ).fetchone()), ("peer", "other-site"))

    async def test_gateway_groups_are_isolated_and_membership_survives_edits(self):
        root = "/manage/groups"
        group = await self.http.post(root,headers=self.auth,json={"name":"Lab"})
        self.assertEqual(group.status,201)
        path = root + "/" + (await group.json())["id"]
        member = path + "/members/" + self.g
        self.assertEqual((await self.http.post(root,headers=self.auth,json={"name":"lab"})).status,400)
        for _ in range(2):
            self.assertEqual((await self.http.put(member,headers=self.auth)).status,200)
        other = {"x-inference-owner":"2"*24}
        self.assertEqual((await self.http.delete(member,headers=other)).status,404)
        their_group = (await (await self.http.post(root,headers=other,json={"name":"Lab"})).json())["id"]
        self.assertEqual((await self.http.put(f"{root}/{their_group}/members/{self.g}",headers=other)).status,404)
        await self.http.put(path,headers=self.auth,json={"name":"Production"})
        catalog = await (await self.http.get("/manage/gateways",headers=self.auth)).json()
        self.assertEqual(catalog["groups"],[{"id":path.split("/")[-1],"name":"Production","members":[self.g]}])
        self.assertEqual(catalog["gateways"][0]["revision"],1)
        await self.http.delete(path,headers=self.auth)
        catalog = await (await self.http.get("/manage/gateways",headers=self.auth)).json()
        self.assertEqual(catalog["groups"],[])
        self.assertEqual(catalog["gateways"][0]["id"],self.g)

    async def test_isolation_rotation_stream_and_telemetry(self):
        r = await self.http.get("/manage/gateways", headers=self.auth)
        doc = (await r.json())["gateways"][0]
        self.assertNotIn("fixture-provider", json.dumps(doc))
        self.assertNotIn(self.headers["Authorization"][7:], json.dumps(doc))
        self.assertEqual(
            (
                await self.http.get(
                    "/public/" + self.g + "/v1/models", headers=self.headers
                )
            ).status,
            404,
        )
        self.assertEqual((await self.http.get(self.base + "/models")).status, 401)
        self.assertEqual(
            (
                await self.http.get(
                    self.admin + "/usage", headers={"x-inference-owner": "2" * 24}
                )
            ).status,
            404,
        )
        r = await self.http.get(self.base + "/models", headers=self.headers)
        self.assertEqual([m["id"] for m in (await r.json())["data"]], ["coding"])
        body = {
            "model": "coding",
            "messages": [
                {"role": "system", "content": "Existing rules"},
                {"role": "user", "content": "test"},
            ],
            "stream": True,
        }
        r = await self.http.post(
            self.base + "/chat/completions", headers=self.headers, json=body
        )
        stream = await r.text()
        self.assertIn('"tool_calls"', stream)
        self.assertIn('"model":"coding"', stream)
        self.assertIn("[DONE]", stream)
        self.assertNotIn("physical", stream)
        text = self.calls[0]["messages"][0]["content"]
        self.assertTrue(text.startswith("Existing rules"))
        self.assertIn("Review carefully.", text)
        report = await (
            await self.http.get(self.admin + "/usage", headers=self.auth)
        ).json()
        self.assertEqual(report["totals"]["input"], 11)
        self.assertEqual(report["totals"]["requests"], 1)
        self.assertNotIn("Existing rules", json.dumps(report))
        keypath = self.admin + "/keys/" + doc["keys"][0]["id"]
        replacement = await (await self.http.post(keypath, headers=self.auth)).json()
        self.assertEqual(
            (await self.http.get(self.base + "/models", headers=self.headers)).status,
            401,
        )
        headers = {"Authorization": "Bearer " + replacement["key"]}
        self.assertEqual(
            (await self.http.get(self.base + "/models", headers=headers)).status, 200
        )
        updated = (
            await (await self.http.get("/manage/gateways", headers=self.auth)).json()
        )["gateways"][0]
        await self.http.delete(
            self.admin + "/keys/" + updated["keys"][0]["id"], headers=self.auth
        )
        self.assertEqual(
            (await self.http.get(self.base + "/models", headers=headers)).status, 401
        )

    async def test_direct_private_workers_share_an_alias(self):
        # Two real HTTP listeners exercise transport, admission, alias rewriting and completion.
        started = asyncio.Queue()
        release = asyncio.Event()

        async def complete(req):
            data = await req.json()
            await started.put((req.app[worker_name], data["model"]))
            await release.wait()
            return web.json_response({"model": data["model"], "choices": []})

        worker_name = web.AppKey("worker_name", str)
        providers, routes = [], []
        for name, slots, context, speed in (("deep", 2, 1048576, 90), ("clear", 1, 131072, 114)):
            app = web.Application()
            app[worker_name] = name
            app.router.add_post("/v1/chat/completions", complete)
            server = TestServer(app)
            await server.start_server()
            self.addAsyncCleanup(server.close)
            url = str(server.make_url("/v1"))
            self.service.private[url] = ""
            providers.append({"id": name, "name": name, "url": url})
            routes.append(dict(self.cfg["routes"][0], provider=name, model="physical-" + name,
                               slots=slots, context=context, images=name == "deep",
                               performance={"prefill_tps": 4100 if slots == 2 else 3100,
                                            "startup_seconds": 0.47 if slots == 2 else 0.3,
                                            "decode_tps": speed, "batched_decode_tps": 53 if slots == 2 else speed}))
        config = dict(self.cfg, revision=1, providers=providers, routes=routes)
        self.assertEqual((await self.http.put(self.admin, headers=self.auth, json=config)).status, 200)
        body = {"model": "coding", "messages": [{"role": "user", "content": "hi"}]}
        calls = [asyncio.create_task(self.http.post(self.base + "/chat/completions", headers=self.headers, json=body)) for _ in range(4)]
        try:
            landed = [await asyncio.wait_for(started.get(), 3) for _ in calls]
            self.assertEqual(set(landed), {("deep", "physical-deep"), ("clear", "physical-clear")})
        finally:
            release.set()
            responses = await asyncio.gather(*calls)
        for resp in responses:
            self.assertEqual((await resp.json())["model"], "coding")
        for content in (["image"], "a" * 135000):
            if isinstance(content, list):
                content = [{"type": "image_url", "image_url": {"url":"data:image/png;base64,AA=="}}]
            resp = await self.http.post(self.base + "/chat/completions", headers=self.headers, json={
                **body, "messages": [{"role":"user","content":content}]})
            self.assertEqual(resp.status, 200)
            self.assertEqual(await started.get(), ("deep", "physical-deep"))
        self.assertFalse(self.service.scheduler.active)

        # Pausing a worker retains both bindings and narrows the advertised model.
        async def toggle(name, enabled):
            provider = next(p for p in providers if p["id"] == name)
            provider["enabled"] = enabled
            config["revision"] += 1
            response = await self.http.put(self.admin, headers=self.auth, json=config)
            self.assertEqual(response.status, 200)

        async def models():
            response = await self.http.get(self.base + "/models", headers=self.headers)
            return (await response.json())["data"]

        async def chat():
            return await self.http.post(self.base + "/chat/completions", headers=self.headers, json=body)

        await toggle("deep", False)
        model, = await models()
        self.assertEqual(model["max_model_len"], 131072)
        self.assertEqual(model["architecture"]["input_modalities"], ["text"])
        self.assertEqual((await chat()).status, 200)
        self.assertEqual(await asyncio.wait_for(started.get(), 2), ("clear", "physical-clear"))
        await toggle("clear", False)
        self.assertEqual(await models(), [])
        self.assertEqual((await chat()).status, 503)
        self.assertTrue(started.empty())
        await toggle("deep", True)
        self.assertEqual((await chat()).status, 200)
        self.assertEqual(await asyncio.wait_for(started.get(), 2), ("deep", "physical-deep"))

    def test_scheduler_learns_solo_rate_and_scopes_prefixes(self):
        from scheduler import Scheduler, fingerprints
        sched = Scheduler()
        prof = {"decode_tps": 90, "prefill_tps": 4100}
        a = {"provider":"a","model":"worker","slots":2,"performance":prof}
        b = dict(a,provider="b",performance=dict(prof,prefill_tps=4300))
        providers = {k: {"url":"http://" + k} for k in ("a","b")}
        body = {"model":"coding","messages":[{"role":"user","content":"abc " * 10000}]}
        prefix = fingerprints(body, ("gateway","key",1))
        _, worker, job, warm = sched.reserve([a], providers, 10000, 64, prefix)
        self.assertFalse(warm)
        sched.finish(worker, job, a, prefix, True, False, 110)
        self.assertAlmostEqual(sched.rates[worker],94)
        body["messages"].append({"role":"user","content":"follow up"})
        for scope, expected in ((("gateway","key",1),a), (("gateway","other",1),b), (("gateway","key",2),b)):
            r, target, job, warm = sched.reserve([a,b], providers, 10000, 64, fingerprints(body,scope))
            self.assertEqual(r,expected)
            self.assertEqual(warm,expected == a)
            sched.finish(target,job,r,[],False,False,None)
        r,target,job,_ = sched.reserve([a],providers,1,1,[])
        sched.finish(target,job,r,[],False,True,None)
        self.assertIsNone(sched.reserve([a],providers,1,1,[]))

    async def test_verified_disclosure_is_owner_scoped_and_revocable(self):
        catalog = (await (await self.http.get("/manage/gateways", headers=self.auth)).json())["gateways"][0]
        kid = catalog["keys"][0]["id"]
        client = self.headers["Authorization"][7:]
        for kind, item, expected in (("keys", kid, client), ("providers", "one", "fixture-provider")):
            url = f"/disclose/{self.g}/{kind}/{item}"
            self.assertNotIn(expected, json.dumps(catalog))
            r = await self.http.post(url, headers=self.auth)
            self.assertEqual((await r.json())["key"], expected)
            self.assertIn("no-store", r.headers["Cache-Control"])
            self.assertEqual((await self.http.post(url, headers={"x-inference-owner": "2"*24})).status, 404)
            self.assertEqual((await self.http.post("/manage" + url, headers=self.auth)).status, 404)
        copy_url = self.admin + "/keys/" + kid + "/copy"
        copied = await self.http.post(copy_url, headers=self.auth)
        self.assertEqual((await copied.json())["key"], client)
        self.assertIn("no-store", copied.headers["Cache-Control"])
        self.assertEqual((await self.http.post(copy_url)).status, 403)
        self.assertEqual((await self.http.post(copy_url, headers={"x-inference-owner": "2"*24})).status, 404)
        self.assertEqual((await self.http.post(self.admin + "/providers/one/copy", headers=self.auth)).status, 404)
        await self.http.delete(self.admin + "/keys/" + kid, headers=self.auth)
        self.assertEqual((await self.http.post(copy_url, headers=self.auth)).status, 404)
        self.assertEqual((await self.http.post(f"/disclose/{self.g}/keys/{kid}", headers=self.auth)).status, 404)

    async def test_card_traffic_counts_client_payloads_and_isolates_owners(self):
        body = {"model": "coding", "messages": [{"role": "user", "content": "test"}]}
        inbound = outbound = 0
        for stream in (False, True):
            data = json.dumps({**body, "stream": stream}).encode()
            response = await self.http.post(self.base + "/chat/completions", headers=self.headers, data=data)
            self.assertEqual(response.status, 200)
            inbound += len(data)
            outbound += len(await response.read())
        with mock.patch("executor.time.time", return_value=time.time() + 2):
            url = "/manage/traffic"
            samples = (await (await self.http.get(url, headers=self.auth)).json())["gateways"][self.g]
            self.assertEqual(sum(s["in_bytes"] for s in samples), inbound)
            self.assertEqual(sum(s["out_bytes"] for s in samples), outbound)
            other = await self.http.get(url, headers={"x-inference-owner": "2" * 24})
            self.assertEqual((await other.json())["gateways"], {})
        with mock.patch("executor.time.time", return_value=time.time() + 31):
            report = await (await self.http.get(url, headers=self.auth)).json()
            self.assertEqual(report["gateways"][self.g], [])

    async def test_keepalive_during_prefill_and_committed_failure(self):
        with mock.patch("executor.KEEPALIVE_SECONDS", 0.03):
            for mode in ("slow-prefill", "late-failure"):
                r = await self.http.post(
                    self.base + "/chat/completions",
                    headers=self.headers,
                    json={
                        "user": mode,
                        "model": "coding",
                        "messages": [{"role": "user", "content": "hello"}],
                        "stream": True,
                    },
                )
                self.assertEqual(r.status, 200)
                self.assertEqual(await r.content.readline(), b": keep-alive\n")
                content = await r.text()
                self.assertIn(
                    "[DONE]" if mode == "slow-prefill" else '"error"', content
                )
        self.assertEqual(len(self.calls), 2)

    def test_registered_network_accepts_only_literal_worker_addresses(self):
        registry = PrivateEndpoints({self.url: ""}, ["10.203.11.0/24"])
        self.assertIn("http://10.203.11.10:18181/v1", registry)
        self.assertNotIn("http://10.203.12.10:18181/v1", registry)
        self.assertNotIn("http://unregistered.example/v1", registry)
        self.assertNotIn("http://10.203.11.10.attacker.example/v1", registry)

    async def test_capability_privacy_and_config_revision(self):
        body = {
            "model": "coding",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": {"url": "data:image/png;base64,AA=="},
                        }
                    ],
                }
            ],
        }
        self.assertEqual(
            (
                await self.http.post(
                    self.base + "/chat/completions", headers=self.headers, json=body
                )
            ).status,
            400,
        )
        self.assertEqual(self.calls, [])
        config = {**self.cfg, "revision": 1, "public": True}
        self.assertEqual(
            (await self.http.put(self.admin, headers=self.auth, json=config)).status,
            200,
        )
        self.assertEqual(
            (await self.http.put(self.admin, headers=self.auth, json=config)).status,
            400,
        )
        self.assertEqual(
            (
                await self.http.get(
                    "/public/" + self.g + "/v1/models", headers=self.headers
                )
            ).status,
            200,
        )
        config["providers"][0]["url"] = "https://example.com/v1"
        config["revision"] = 2
        self.assertEqual(
            (await self.http.put(self.admin, headers=self.auth, json=config)).status,
            400,
        )
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
