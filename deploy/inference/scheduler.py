"""Estimate worker finish times using the slot and prefix model deployed on Deep."""

import hashlib
import heapq
import json
import time
from collections import OrderedDict
from dataclasses import dataclass


def fingerprints(payload, scope):
    settings = [scope, *(payload.get(k) for k in ("model", "tools", "reasoning_effort", "chat_template_kwargs"))]
    rolling = hashlib.sha256(json.dumps(settings, sort_keys=True).encode())
    size = 0
    turns = []
    for message in payload["messages"]:
        encoded = json.dumps(message, sort_keys=True, ensure_ascii=False).encode()
        rolling.update(encoded)
        size += len(encoded)
        if size >= 4096:
            turns.append((rolling.digest(), size // 4))
    return turns


@dataclass(eq=False)
class Job:
    started: float
    seconds: float
    learn_rate: bool


class Scheduler:
    """Selection and reservation are synchronous on the executor event loop."""

    def __init__(self):
        self.active = {}
        self.cooldowns = {}
        self.cache = OrderedDict()
        self.rates = OrderedDict()

    def reserve(self, candidates, providers, prompt_tokens, output_tokens, prefixes):
        now = time.monotonic()
        best = None
        for route in candidates:
            target = (providers[route["provider"]]["url"], route["model"])
            if self.cooldowns.get(target, 0) > now:
                continue
            self.cooldowns.pop(target, None)
            jobs = self.active.get(target, [])
            slots = route["slots"]
            profile = route.get("performance") or {}
            # Profiled workers accept queued jobs. Ordinary providers retain their concurrency limit.
            if not profile and len(jobs) >= slots:
                continue
            lanes = [0.0] * min(slots, len(jobs) + 1)
            for index, job in enumerate(jobs):
                remaining = max(0.15, job.seconds - (now - job.started)) if index < slots else job.seconds
                heapq.heapreplace(lanes, lanes[0] + remaining)
            cached = next((tokens for key, tokens in reversed(prefixes)
                           if self.cache.get((target, key), 0) > now), 0)
            prefill = max(1, prompt_tokens - min(prompt_tokens, cached) * 0.75) / profile.get("prefill_tps", 3000)
            solo = self.rates.get(target, profile.get("decode_tps", 90))
            shared = profile.get("batched_decode_tps", solo)
            overlap_tokens = min(output_tokens, (max(lanes) - lanes[0]) * shared)
            seconds = profile.get("startup_seconds", 0.4) + prefill + overlap_tokens / shared + (output_tokens - overlap_tokens) / solo
            finish = lanes[0] + seconds
            if best is None or finish < best[0]:
                best = (finish, route, target, seconds, cached)
        if best is None:
            return None
        _, route, target, seconds, cached = best
        jobs = self.active.setdefault(target, [])
        overlapping = bool(jobs)
        for job in jobs:
            job.learn_rate = False
        job = Job(now, seconds, not overlapping and prompt_tokens <= 32768)
        jobs.append(job)
        return route, target, job, bool(cached)

    def finish(self, target, job, route, prefixes, success, unavailable, rate):
        jobs = self.active[target]
        jobs.remove(job)
        if not jobs:
            del self.active[target]
        now = time.monotonic()
        if unavailable:
            self.cooldowns[target] = now + 15
            if len(self.cooldowns) > 4096:
                self.cooldowns = {k: v for k, v in self.cooldowns.items() if v > now}
        if not success:
            return
        if job.learn_rate and rate is not None and 10 <= rate <= 350:
            initial = (route.get("performance") or {}).get("decode_tps", 90)
            self.rates[target] = self.rates.get(target, initial) * 0.8 + rate * 0.2
            self.rates.move_to_end(target)
            if len(self.rates) > 4096:
                self.rates.popitem(last=False)
        for key, _ in prefixes[-8:]:
            self.cache[target, key] = now + 120
            self.cache.move_to_end((target, key))
        while len(self.cache) > 4096:
            self.cache.popitem(last=False)
