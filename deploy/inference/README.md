# AI Gateways

The PortHub administrator manages gateways under **AI Gateways**. Each gateway owns its providers, model aliases, independent client keys, system instructions and request statistics. Copy an active client key from the gateway overview using the owning administrator session. Revealing a stored upstream provider credential requires step-up verification. Give clients the displayed base URL, an issued key and an alias. The API implements authenticated model discovery and streamed or ordinary chat completions. Keys can be scoped to explicit aliases and private providers, with concurrency, rate and expiry limits. Rotation invalidates the old key immediately. To overlap keys, issue a second key before revoking the first.

## Executor

Run the executor once on a trusted Linux machine that can reach the workers. Install Python 3.11 or later, the dependencies in `requirements.txt`, and `setfacl` if using socket ACLs. Place the Python modules under `~/.local/share/porthub-inference/app` and the virtual environment under `~/.local/share/porthub-inference/venv`. Install the supplied systemd user service. Configure these environment variables in `~/.config/porthub/inference.env`:

| Variable | Purpose |
| --- | --- |
| PH_INFERENCE_STATE | Private persistent directory for the SQLite database and provider encryption key. Back up both with restricted access. |
| PH_INFERENCE_SOCKET | Absolute path to the trusted executor socket. Mount its parent read-only in Core at `/run/porthub-inference`. The filename there must be `executor.sock`. |
| PH_SOCKET_ACL_UID | Optional Core user ID allowed to connect to the socket. Grant directory traversal separately. |
| PH_PRIVATE_BIND, PH_PRIVATE_PORT, PH_PRIVATE_BASE | Private interface address, port, and client-facing origin. Bind to the encrypted network interface or a loopback listener behind private TLS. |
| PH_PUBLIC_ORIGIN, PH_PEER_PUBLIC_ORIGIN | Optional canonical HTTPS origins displayed for public gateways on the primary and peer sites. |
| PH_PRIVATE_ENDPOINTS | JSON object mapping operator-approved private provider base URLs to local credential file paths. An empty string allows unauthenticated workers. |
| PH_WORKER_SOCKETS | Optional JSON mapping from exact registered private worker base URLs to local Unix sockets forwarded to those workers over SSH. Worker authentication and model paths use the registered provider configuration. |
| PH_PRIVATE_CIDRS | Optional comma-separated private network ranges. Authorized administrators can add worker URLs by literal IP within those ranges in the UI. Other private hostnames require an exact operator registration. |
| PH_DEEP_URL, PH_DEEP_OWNERS | Optional existing Deep router URL and comma-separated administrator account IDs entitled to the private registry. These accounts receive the initial private Deep gateway. |

The Unix socket accepts trusted administrator identity from PortHub Core. Restrict the socket and its directory to the service account and Core. For a second installation, configure a separate PH_PEER_SOCKET and forward that socket over SSH. Its administrator IDs use a peer: prefix in PH_DEEP_OWNERS. Its management and public endpoints are isolated from the primary site. The private TCP listener exposes only bearer-authenticated inference. Public HTTPS requests use `/api/inference/<slug>/v1` on the owning PortHub site. PortHub assigns the slug once and preserves it when the display name changes. Existing ID-based client URLs continue to work. Production TLS proxies must allow the required prefill time and unbuffered SSE.

The gateway preserves client system instructions and tool definitions. The Deep router has its own fixed response style. Disabling PortHub's injection leaves that upstream behavior in effect. A gateway connected to Deep’s legacy router sees one upstream. To schedule the workers in PortHub, add each private worker as a provider and give both model bindings the same client alias. Only connection setup failures are retried. Unreported token usage and costs are unknown. Metrics retain 30 days of per-request metadata. Prompts and completions are excluded.

## Direct Deep and Clear routing

In **Models & routing**, add one provider per worker. Under each provider, select **Add model binding**. Use the client alias `qwen4-35b-a3b-heretic-1m` and upstream ID `qwen4-35b-a3b-heretic` for both. The routing preview shows both providers under one alias. Expand **Capabilities and scheduling**, enable **Local only** and **Use measured private worker speeds**, and enter the worker profile.

| Reference profile | Deep | Clear |
| --- | ---: | ---: |
| Context tokens | 1,048,576 | 131,072 |
| Concurrent slots | 2 | 1 |
| Images | Yes | Yes |
| Prompt tokens/s | 4,100 | 3,100 |
| Output tokens/s alone | 90 | 114 |
| Output tokens/s per shared slot | 53 | 114 |
| Startup seconds | 0.47 | 0.30 |

These rates reproduce the original reference scheduler and can be updated independently as worker performance changes. The executor estimates queue time across parallel slots, prefill, overlapping and solo decode, then selects the earliest eligible finish. It adjusts solo decode estimates from completed, non-overlapping streams. Recent rolling prompt hashes can favor a worker with a warm prefix for two minutes. A change of client key, model alias, gateway revision or relevant prompt settings isolates affinity hints. Each worker enforces its tokenizer's exact context limit.

The deployed executor runs on the URM2 PortHub host. OpenCode on Luna uses the HTTPS base URL `https://porthub.algofly.in/api/inference/deep/v1` with a scoped client key. Deep and Clear each maintain an outbound SSH link to a separate loopback listener on URM2. The executor reaches those listeners through the registered worker sockets. Client requests, worker selection, and usage accounting continue on URM2 independently of Luna.

When setting up another installation, verify worker reachability from the executor with authenticated model discovery. Exercise streaming and image routing through the unified gateway. Give each worker a separate credential and keep the worker listeners private. The public setting applies to the client-facing gateway.
