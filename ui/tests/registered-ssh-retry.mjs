import assert from "node:assert/strict";
import { retryDelay, shouldRetryConnection } from "../src/components/User/components/Terminals/retry.mjs";

for (const [attempt, maximum] of [1000, 2000, 4000, 8000, 16000, 30000, 30000].entries()) {
  const ms = retryDelay(attempt);
  assert(ms >= maximum * .8 && ms <= maximum);
}
for (const status of [408, 429, 502, 503, 504]) assert(shouldRetryConnection({ response: { status } }));
for (const status of [400, 401, 403, 404, 409, 422]) assert(!shouldRetryConnection({ response: { status } }));
assert(shouldRetryConnection({ code: "ERR_NETWORK" }));
assert(!shouldRetryConnection({ code: "ERR_CANCELED", request: {} }));
