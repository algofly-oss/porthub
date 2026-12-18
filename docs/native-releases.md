# Native agent release distribution

Release versions use `major.minor.patch`, defined in the root Cargo workspace.
`porthub version`, `porthub --version`, agent heartbeats and release catalogs
report this numeric version. Major releases cover incompatible changes, minor
releases add compatible features, and patch releases contain compatible fixes.
Once published, a version must not be reused for different release contents.

`porthub version --verbose` separately reports the source revision and target.
CI passes the commit through `PORTHUB_SOURCE_REVISION`; container OCI labels also
retain it independently of `org.opencontainers.image.version`. Normally assemble
from one verified CI run and promote matching images from that same revision.
Build-only version overrides remain available for isolated updater fixtures.

CI assembles `porthub-release-bundle` only after every platform job succeeds.
All ten targets must have the same workspace version and valid checksums; a
missing target or mixed version fails the release. Prefer the aggregate artifact
from a single CI run. A targeted recovery build may reuse successful artifacts
when the reused targets' production source, dependencies and build recipe are
unchanged. Test/workflow changes and fixes compiled exclusively for rebuilt
platforms are permitted. Verify the target gating and equivalence with Git,
validate the complete bundle again, and record the recovery commits and runs in
the release notes. Do not combine different feature sets under one version.
The shared version identifies the same source release; operating-system-specific
capabilities and limitations still apply.

Deployment keeps the stable current-release tags `porthub:core`, `porthub:edge`
and `porthub:firewall`. It also tags the same images with the release, for example
`porthub:core-1.2.0`, and records that version in their OCI labels. All three
labels must match before deployment starts any containers.

The Rust API resolves the latest stable GitHub release and caches requested
platform binaries under `/data/agent-releases`, inside the existing persistent
host bind mount. Production images contain no agent binaries and deployments
require no manual bundle staging:

```sh
./deploy.sh
```

An authenticated installer request checks the latest release. Concurrent checks
are coalesced, and routine agent heartbeats schedule metadata refreshes at most
once every five minutes without waiting for GitHub. The catalog lists all ten
platforms from release metadata; listing it does not download their binaries.
Only a requested target is fetched. The API checks the declared size and GitHub
SHA256 digest before publishing the cache file atomically. Concurrent requests
for that target share one download; at most two target downloads run together.

The latest index and verified binaries survive container recreation. GitHub
errors retain the last known complete catalog, and cached targets remain
available. A platform that has never been cached still needs GitHub access.
After a newer release is cached, older version directories are removed; already
open downloads retain their file descriptors and continue uninterrupted.

`PORTHUB_AGENT_RELEASE_REPOSITORY` defaults to `algofly-oss/porthub`.
`PORTHUB_AGENT_RELEASE_SOURCE=local` provides an explicit offline mode using
`PORTHUB_CLIENT_BINARY_DIR`; normal production uses `github`. Agent versions are
resolved independently of the gateway image version, so publishing a new agent
release does not require rebuilding the gateway. Source releases still validate
one consistent version across all ten platforms before publication. The CI
publisher uploads a draft first and makes it latest only when uploads finish.
Before promotion it verifies every uploaded asset's size and SHA256 digest.
Retries can finish a draft pinned to the same source; published assets are
immutable. Automatic version preparation skips versions reserved by another
draft or tag, so a source fix after a failed upload advances the patch version.

A completed full `Native agent platforms` dispatch can be promoted separately
with `Promote verified client release`, selecting its numeric run ID. This
workflow does not rebuild clients. The existing `Native agent platforms`
dispatcher also accepts `promote_run_id` for the same operation, skipping its
platform builds. Use it after server rollout and application
checks: it verifies the successful ten-platform bundle gate, repository/source
ancestry and artifact identity, downloads the exact ZIP, checks GitHub's SHA256
and length, then validates all thirty canonical files before publication. The
tag points to the original build commit, even when the promotion workflow has
subsequently changed. Failed/partial/foreign/expired runs, corrupt downloads,
archive links and mismatched platform versions cannot be promoted. Publication
uses the workflow's temporary GitHub token; no personal credential is copied to
a deployment machine. Existing publication and latest-only retention safeguards
apply. This is an explicit promotion workflow, not an automatic deployment gate.

During active development, GitHub retains only the latest verified versioned
release and its version tag by default. After publication, CI removes older
versioned releases (including binary assets) and version tags, plus unprotected
drafts and prereleases. Explicitly retained tags and their releases are listed
in the repository variable `PORTHUB_RETAIN_TAGS` (comma or whitespace separated).
An empty list means latest only; add a tag only when the user explicitly asks
to retain it. The cleanup command also accepts repeatable `--protect TAG`.

Git commit history remains intact. Stable retired versions must remain in the
retained release's ancestry; unmerged preview source must remain on an existing
branch before its tag can be deleted. Tagless drafts remove only release
metadata. Cleanup checks all source retention before deleting anything and
rechecks the latest published release before each deletion. Unrelated
non-release tags and newer stable version tags in progress are preserved. Keep release commit IDs in verification
records to rebuild older versions with `git checkout COMMIT`.

Preview cleanup with `python3 scripts/prune-github-releases.py --repository
algofly-oss/porthub --keep vVERSION --expected-commit FULL_COMMIT_SHA`; add
`--execute` to apply it. The script refuses cleanup unless the retained release
is the latest published stable release and its tag matches the verified commit.
CI artifacts expire after three days; compilation caches are retained for reuse.

Generated binaries remain outside Git. The offline `porthub-api --check-artifacts
DIRECTORY VERSION` command and release-bundle validator remain available for CI
and publishing checks; neither is part of the production image build.

All routes require the current enabled machine's ID and token; account cookies
cannot substitute for the machine credential. Retirement returns the existing
410 response, and disabled machines receive 403.

| Route | Behavior |
| --- | --- |
| `/api/machines/client/downloads/releases` | Catalog using `X-PortHub-Machine-Id` and `X-PortHub-Machine-Token` request headers |
| `/api/machines/client/downloads/agent/{target}` | Native binary using the same credential headers |
| `/api/machines/{id}/{token}/downloads/releases` | Versioned JSON catalog from the latest complete release metadata |
| `/api/machines/{id}/{token}/downloads/agent/{target}` | Native binary with attachment filename, SHA256 and release headers |
| `/api/machines/{id}/{token}/downloads/rathole/{target}` | Compatibility URL serving the native binary with existing Rathole headers |
| `/api/machines/{id}/{token}/downloads/porthub` and `/client.sh` | Transitional CLI for old self-updaters; invokes native bootstrap while preserving a legacy rollback CLI |

The catalog has `format_version: 1`, `machine_id`, `releases` and
`missing_targets`. Each release supplies `target`, `os`, `arch`, `asset`,
`version`, `sha256`, `size` and an authenticated download `url`. Generated URLs
retain the machine's configured public authority and path prefix. The API advertises the complete published platform matrix after validating release
metadata. Binaries are fetched only when requested; accepted target names alone
do not establish that a platform build or installed lifecycle has been verified.

| OS | Native target names | Asset names |
| --- | --- | --- |
| Linux | `x86_64`, `x86`, `arm64`, `armhf`, `armv7` | `porthub-{target}` |
| macOS | `darwin_x86_64`, `darwin_arm64` | `porthub-{target}` |
| Windows | `windows_x86_64`, `windows_x86`, `windows_arm64` | `porthub-{target}.exe` |

Native `x86` selects the 32-bit Linux asset. The old Rathole URL deliberately
retains its existing `x86` → `x86_64` alias; use `i686` or the native endpoint for
32-bit Linux. Common aliases such as `amd64`, `aarch64`, `darwin_amd64` and
`windows_amd64` resolve to the corresponding native target.

`PORTHUB_CLIENT_BINARY_DIR` defaults to `/app/client-bin`; `CLIENT_BINARY_DIR` is
accepted as a fallback setting. Each asset requires an adjacent `.version` file
with a nonempty version of at most 128 ASCII letters, digits, dots, underscores,
pluses or dashes. An optional `.sha256` file is checked against the actual bytes
and, if present, its filename must match the asset. The Docker build now creates
both sidecars for its own architecture. Missing or inconsistent metadata returns
503 instead of publishing an unverified release description.

Binary and sidecar files must be regular files. Leaf symlinks, oversized
metadata, malformed versions and nonregular binary files are rejected. Hashing
uses a 64 KiB buffer and a bounded cache keyed by the opened file's identity,
size and timestamps. A download streams from that same descriptor, so atomic
replacement does not change an already opened response. Publish immutable
release directories atomically; in-place writes during an active response are
not a supported publication mechanism. Production image roots are read-only.

Downloads support GET, HEAD, single byte ranges, suffix/open-ended ranges,
SHA256 ETags, Last-Modified and conditional requests. Unsatisfiable ranges return
416; multi-range and unknown range units fall back to a full response. A changed
If-Range validator also returns the full file, preventing an accidental append
to a different release. Responses use `Cache-Control: no-store` and
`Referrer-Policy: no-referrer`. Native headers use `X-PortHub-Agent-*`; the
compatibility URL additionally preserves `X-PortHub-Rathole-*` fields.

## Agent release verification

The native agent's update module selects the compilation target, verifies the
catalog's enrolled machine identity, and checks platform, asset name, version,
size and digest. ARMv7 is selected from Cargo's compilation target rather than
being confused with the ARM baseline. Catalog download URLs never introduce a
credential authority: requests are reconstructed from the saved gateway and its
configured fallbacks. Redirects and server/network failures may try another
configured gateway; authentication rejection stops the attempt.

Downloads stream into a private temporary file with a 256 MiB maximum and a
ten-minute total deadline. Header identity, exact length and SHA256 must match
before an executable is staged in an immutable hash directory. Cancellation or
failed verification removes temporary files. Verification rechecks ownership
and the staged digest, then runs only the binary's `version` command, requiring
the published version. The child has a five-second lifetime limit and bounded
output. This preparation does not stop services, publish the CLI or acknowledge
an update request.

Local checks cover corrupted/truncated/oversized bodies, stale headers, wrong
identity/platform metadata, duplicate targets, configured fallbacks, redirect
handling, cancellation and unsafe staging directories. An isolated native API
test publishes the actual agent executable, downloads and verifies it, checks
its version, and rejects subsequent version/digest mismatches.

## Updating an installed Linux agent

The CLI can inspect and update an existing public registration and its matching
private service. A stopped service stays stopped, and its boot enablement is
preserved. Other local registrations are excluded. Select the public registration
ID shown by `porthub ls`; `--profile` also accepts its enrollment file.

```sh
sudo porthub update PUBLIC_REGISTRATION_ID --check
sudo porthub update PUBLIC_REGISTRATION_ID
# For user services, use --user; --bin-dir retains a custom CLI directory.
porthub update PUBLIC_REGISTRATION_ID --user --bin-dir /absolute/bin/directory
```

After download and verification, the CLI queues a separate systemd service
through D-Bus. Typed arguments retain literal spaces, dollar signs and percent
signs. The worker runs from the immutable release, so restarting the registered
service cannot kill its updater. User workers retain the caller's XDG config/data
locations. Queueing reports a unit name; completion requires its journal to reach
`committed`, not merely acceptance by systemd.

Before activation, a private `upgrade-*` receipt retains the original profiles,
units, manifests, executable paths, CLI target and service states. The normal
installation lock serializes other native service edits. Active registrations
must report `running` with the worker's version and exact executable identity;
stale status from another PID does not satisfy public-agent readiness. Private
readiness remains mandatory when its previous state was healthy, unknown or
stale. A recent explicit `connecting` report (at most 90 seconds old) records
a pre-existing private failure; this does not roll back a healthy public update.
The private configuration stays enabled and supervised, its existing failure
remains visible, and the receipt records that distinction. A private module that
recovers between planning and activation regains its strict readiness gate.
This does not repair or replace the host resolver: Linux private DNS currently
requires the systemd-resolved D-Bus service. Once the required readiness checks
pass, the shared CLI is published and the transaction committed. An unchanged executable is not
restarted. Activation/readiness failure restores the prior service files and
states. Backups and immutable releases remain for interrupted recovery:

```sh
sudo /path/to/retained/native/porthub update --rollback /etc/porthub/native/upgrade-EXAMPLE
```

Recovery accepts interrupted unit/manifest writes, leaves untouched services
running, and refuses later credential, unit or CLI changes. Completed rollback
is idempotent. Library fixtures cover paired activation, deliberate stopped and
disabled state, failed second readiness and interrupted activation. Real systemd
user-service checks exercise queued CLI activation, data forwarding and rollback;
these checks change only their disposable registrations.

Installed Linux public services also handle authenticated API update requests.
The controller accepts an explicit pending flag, request identity and target
version only after validating the configuration's machine identity. It discovers
the registration's owned manifest, executable and service cgroup; foreground
profiles do not perform automatic service updates. A saved CLI binding preserves
custom installation directories and user workers retain their XDG locations.

One dormant task waits for requests. Download preparation runs outside the
forwarding loop, with one child using the same native executable. Its attempt
timestamp survives restarts and delays network/preparation retries for five
minutes. A rolled-back request waits for a new request identity instead of
restarting the device repeatedly. Owner requests can be repeated from the UI;
each gets a fresh identity. Revocation or cancellation stops preparation.

The worker's private receipt binds the request and target to the public
enrollment. The agent reports a handled request only when that receipt is
committed and its installed executable matches the running release. A paired
installation is migrated to one service with an embedded private module; the
receipt also proves retirement of the old private unit and preservation of its
credential binding. See [agent unification](native-agent-unification.md).
Merely observing the new version during readiness does not acknowledge
it. Rollback invalidates the proof. The API's ordinary sync acknowledgement then
clears the request target. No credentials or origin addresses are included in
routine update diagnostics.

Local verification includes the real native API and MongoDB requesting an
installed user-service update, observing the new version without acknowledgement,
and clearing the request only after commit. Service fixtures also reject a
foreign-machine configuration before download, preserve forwarding, verify one
download per request, and keep rejected/rolled-back requests unacknowledged.
Interrupted worker recovery remains available through the explicit rollback
command above.

A complete release requires all ten platform builds and package checks. Native
Linux and macOS lifecycle tests provide runtime evidence for their exercised
platforms; compiling a Windows target does not establish installation or routing
behavior on a Windows machine. Current transfer results remain in the single
`docs/benchmarks/README.md` summary with their measured release versions.

The 1.10 terminal-sharing release candidate enables the `terminal-direct` agent
feature in the default build. Unix hosts include direct transport and native
relay/auto joins without custom build flags; ordinary SSH remains the default
join method. Local transport policy still controls whether UDP is allowed, and
STUN servers require explicit local configuration. Windows retains its existing
hosting/CLI limits; browser and ordinary SSH guests do not need PortHub installed.
Minimal builds may opt out with `--no-default-features`. The feature must be
validated by the platform packaging matrix before this candidate is published.

For a test/workflow-only recovery, `Native agent platforms` accepts
`reuse_run_id=RUN` with `platform=all`, `verify_only=false`. Selection verifies a
completed run in this repository, its source ancestry, and an identical
production-input fingerprint: Cargo/toolchain/configuration, all crate/vendor
sources, build helpers, target mappings and the complete native/cross build job
recipes. Changed production inputs refuse reuse and require a full build.
Only successful platform jobs with unexpired uniquely identified artifacts are
reused. Missing or failed platforms build normally with the current tests.

The final bundle job rechecks provenance, downloads each retained archive,
verifies GitHub's SHA-256/size, rejects links and unexpected archive entries,
then runs the existing complete thirty-file version/checksum validation across
all ten platforms. Unselected build jobs may be skipped only after successful
reuse selection; failed or cancelled selected builds still block publication.
A separate `porthub-release-provenance` CI artifact records the retained platform
source, archive identities/digests and production fingerprint. Reused platforms
keep their original verbose build revision; rebuilt platforms report the new
revision. Both represent the verified same production input tree and version.
Normal release builds and latest-only release/tag retention are unchanged.


### Persisting a native server upgrade

`deploy/native/upgrade.py` preflights the staged private `.env` and standard
`porthub:{role}` image names before replacing any role. After health and route
checks pass, it retains rollback image aliases, creates immutable version aliases,
promotes the selected stable tags, and atomically persists core version metadata
without changing other settings, ownership, or permissions. The full source
revision changes only when all three roles are upgraded together.

The upgrade record retains `previous-release.env` with private permissions.
Conflicting immutable tags or an administrator edit to `.env` abort the operation.
Finalization verifies ordinary Compose rendering selects the new images and core
version; failure restores the previous tags and environment before restoring the
attempted running roles. Keep the record and old deployment directory for recovery.


The migration preflight caller grants `actions: read` to its reusable release
workflow, matching the nested client artifact-reuse job. Missing this permission
causes GitHub to reject the entire workflow before even the migration tests run.
The isolated Docker upgrade test uses image aliases under its unique Compose
project name, verifies the private environment backup and persisted Compose image
selection, and removes only its own containers and image aliases. The production
project retains its existing `porthub:{role}` image names.
