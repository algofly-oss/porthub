# Server worker threads

The API and edge each run a multithreaded Tokio runtime. By default, each runtime selects its worker thread count at startup using Rust's available parallelism. CPU affinity and container quotas can reduce this number. Changing the CPU allowance takes effect at the next process start.

Run `porthub-api --worker-count` or `porthub-edge --worker-count` inside the corresponding container to check the setting a fresh process would use. These commands exit without opening network sockets or connecting to the database. Set the service environment variable `TOKIO_WORKER_THREADS` to a positive integer for a manual override.

Worker threads share listeners and in-memory sessions. Multiple processes require separate coordination for sockets, relays and background tasks. Thread count does not guarantee equivalent throughput for CPU-bound or serialized work.
