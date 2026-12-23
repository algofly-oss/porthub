# AI Gateways

The PortHub administrator manages gateways under **AI Gateways**. Each gateway owns its providers, model aliases, independent client keys, system instructions and request statistics. Copy an active client key from the gateway overview using the owning administrator session. Revealing a stored upstream provider credential requires step-up verification. Give clients the displayed base URL, an issued key and an alias. The API implements authenticated model discovery and streamed or ordinary chat completions. Keys can be scoped to explicit aliases and private providers, with concurrency, rate and expiry limits. Rotation invalidates the old key immediately. To overlap keys, issue a second key before revoking the first.

## Enrolled inference workers

Under **Models & routing**, enter a public HTTPS base URL or an enrolled machine's private address, for example `http://worker.phub:18080/v1` or `http://10.203.11.5:18080/v1`. Enter the worker API key if required. Clients continue to use the gateway URL and their gateway keys.

Core resolves private names and IPs from the administrator's workspace and pins the machine ID when saving. Only enabled machines enrolled by that administrator qualify. A shared machine or an ordinary machine-to-machine access rule alone does not give the gateway permission. A reassigned name requires a new provider. Core verifies ownership on each request and rechecks active connections every 15 seconds.

The worker needs an active PortHub agent with private networking and peer forwarding enabled. The model server must accept HTTP on its own loopback interface on the specified port (1024–65535). Core uses the agent's authenticated connection and multiplexes requests per machine and port. Only model discovery and chat completions are forwarded. The Core host needs no mesh enrollment, per-worker SSH connection or socket mapping. Public HTTPS providers use the direct public client.

To migrate a registered `.phub` provider, save the gateway again and run its health check before retiring the legacy transport. Existing operator-managed credential files can remain in place. The Core-only `providers.sock` in the inference runtime directory must be accessible only to Core's service account.


## Executor

The PortHub Core image contains the Rust executor. Core's process supervisor starts it alongside the API and MongoDB. The executor stores gateways, keys, encrypted credentials, groups, and usage in Core's MongoDB database. To configure AI Gateways, place the executor's environment in `deploy/inference/.env` or set `PORTHUB_INFERENCE_ENV_FILE` to its location. The deployment script prepares the socket directory for Core's UID 10001. The encryption key stays in `volumes/porthub/data/inference` on the host. Worker socket and key directories are mounted read-only. Give UID 10001 permission to connect to the worker sockets and read the registered credential files.

```sh
docker compose build core
./deploy.sh
```

The main Dockerfile builds the executor from the locked Rust workspace and copies it into Core. On its first startup against MongoDB, the executor imports a legacy `gateways.db` from the inference state directory. Stop the previous writer before the production import. The migration reads SQLite without writing to it and records completion in the `inference_metadata` collection after checking counts. After checking that marker and confirming an existing gateway key works, remove `gateways.db` and any `gateways.db-wal` or `gateways.db-shm` files. Keep `provider.key` with the inference state and back it up separately from MongoDB.

| Variable | Purpose |
| --- | --- |
| MONGO_DATABASE_URI, MONGO_DATABASE_NAME | Core's existing MongoDB connection and database. Inference uses collections with the `inference_` prefix. |
| PH_INFERENCE_STATE | Private directory for the provider encryption key and legacy import file. Defaults to `/data/inference`. |
| PH_INFERENCE_SOCKET | Trusted executor socket. Defaults to `/run/porthub-inference/executor.sock`, the path Core uses for forwarding. |
| PH_PEER_SOCKET, PH_SOCKET_ACL_UID, PH_PEER_SOCKET_ACL_UID | Optional peer socket and optional additional user IDs allowed to connect to the primary and peer sockets. Grant directory traversal separately. |
| PH_PRIVATE_BIND, PH_PRIVATE_PORT, PH_PRIVATE_BASE | Optional bearer-authenticated TCP listener and its client-facing origin. Set a bind address to enable it. |
| PH_PUBLIC_ORIGIN, PH_PEER_PUBLIC_ORIGIN | Optional canonical HTTPS origins displayed for public gateways on the primary and peer sites. |
| PH_PRIVATE_ENDPOINTS | JSON object mapping operator-approved private provider base URLs to credential files mounted under `/run/porthub-inference-keys`. An empty string allows unauthenticated workers. |
| PH_WORKER_SOCKETS | Optional JSON mapping from exact registered private worker base URLs to SSH-forwarded Unix sockets mounted under `/run/porthub-inference-workers`. |
| PH_PRIVATE_CIDRS | Legacy ranges for existing direct private providers. New private HTTP addresses use enrollment verification unless explicitly registered as fixed endpoints. |
| PH_DEEP_URL, PH_DEEP_OWNERS | Optional existing Deep router URL and comma-separated administrator account IDs entitled to the private registry. These accounts receive the initial private Deep gateway. |

The Unix socket accepts trusted administrator identity from PortHub Core. Restrict the socket and its directory to the service account and Core. For a second installation, configure a separate PH_PEER_SOCKET and forward that socket over SSH. Its administrator IDs use a peer: prefix in PH_DEEP_OWNERS. Its management and public endpoints are isolated from the primary site. The private TCP listener exposes only bearer-authenticated inference. Public HTTPS requests use `/api/inference/<slug>/v1` on the owning PortHub site. PortHub assigns the slug once and preserves it when the display name changes. Existing ID-based client URLs continue to work. Production TLS proxies must allow the required prefill time and unbuffered SSE.

The gateway preserves client system instructions and tool definitions. An upstream router can apply its own response style independently. PortHub treats such a router as a single upstream. To schedule the workers in PortHub, add each private worker as a provider and give both model bindings the same client alias. Only connection setup failures are retried. Unreported token usage and costs are unknown. Metrics retain 30 days of per-request metadata. Prompts and completions are excluded.

## Routing between two private workers

In **Models & routing**, add one provider per worker. Under each provider, select **Add model binding**. Choose a shared client alias such as `coding` and enter the actual model ID reported by each worker. The routing preview shows both providers under one alias. Expand **Capabilities and scheduling**, enable **Local only** and **Use measured private worker speeds**, and enter the worker profile.

| Example profile | Worker A | Worker B |
| --- | ---: | ---: |
| Context tokens | 1,048,576 | 131,072 |
| Concurrent slots | 2 | 1 |
| Images | Yes | Yes |
| Prompt tokens/s | 4,100 | 3,100 |
| Output tokens/s alone | 90 | 114 |
| Output tokens/s per shared slot | 53 | 114 |
| Startup seconds | 0.47 | 0.30 |

The executor combines queue, prefill, and decode estimates. It prefers a faster idle profiled worker when the estimate would choose a slower profiled worker. Solo decode speed uses the median of up to five successful non-overlapping streams from the last five minutes, with the configured rate as the fallback. Recent prompt prefixes inform finish estimates for two minutes. A change of client key, model alias, gateway revision or relevant prompt settings isolates affinity hints. Each worker enforces its tokenizer's exact context limit.

For example, point OpenCode at `https://hub.example.org/api/inference/coding/v1` with a scoped client key. Run the executor on the PortHub host, with separate private connections to the workers. Keep selection and usage accounting in the executor.

When setting up another installation, verify worker reachability from the executor with authenticated model discovery. Exercise streaming and image routing through the unified gateway. Give each worker a separate credential and keep the worker listeners private. The public setting applies to the client-facing gateway.
