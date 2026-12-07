# Changelog

## [0.4.1] - Unreleased

### Fixed

- Box image: remove the bulk `tar` vendor swap in the npm tree (it broke `npx`/`npm ci` provider installs). Keep npm `12.2.3` with the `undici` patch only.

### Security

- Image scan: temporary `.trivyignore` entries for bundled `node-tar` inside global npm until upstream npm ships a fixed dependency tree (bulk `tar` swap is not compatible with provider installs).

## [0.4.0] - Unreleased

### Fixed

- Box image: apt upgrades for `libpam`, `libzstd1`, and `zlib1g`; npm `12.2.3` with patched `undici` and `tar` (Trivy gate).

### Added

- `SECRETS_BACKEND` (`local-sqlite` or `remote-http`), `SECRETS_URL`, and `SECRETS_TOKEN` to use a shared secrets service (`remote-http`). If `SECRETS_BACKEND` is unset and `SECRETS_URL` is set, the backend defaults to `remote-http`. `SECRETS_BACKEND=local-sqlite` with `SECRETS_URL` set is rejected.
- Tool refusals `secrets_unavailable` and `secrets_denied` when the credentials service is unreachable or rejects the box token or identity.
- `/healthz` field `store: unreachable` (HTTP 200, `status: degraded`) when the secrets service is down in `remote-http` mode.

### Changed (breaking)

- `X-Keystone-Identity` is verified only as ES256 against Keystone-MCP's JWKS. `BOX_IDENTITY_SECRET` is removed. New settings: `BOX_IDENTITY_JWKS_URL` and `BOX_IDENTITY_ISSUER`. The gateway registry entry for this box uses `auth.identity_alg: ES256`.
- Profiles, bindings and secret reads move to `keystone-secrets` (`local-sqlite`).
- The previous `box.sqlite3` is renamed, and accounts are entered again.
- `credsctl store rekey` is removed. Change the key with `keystone-secrets rekey`.
- `credsctl audit --secrets` lists the secret-store journal.
- The one-time secret form is the page from `keystone-secrets` (Russian or English). An account that is waiting for secrets exists only while its link is live. `creds_bind` to that account is refused. `creds_sync` reports bindings to it as `after_form` and writes them when the form is saved.

### Packages

- `atlassian`, `notion`, `tavily`, `yandex-tracker`, and `yandex-wiki` `2.0.0`: ES256 identity via gateway JWKS, optional shared secrets store (`needs: secrets`, `optional: true`). Accounts from `1.1.x` are not moved; enter them again after upgrade. Requires `keystonectl` `0.3.0`.

## [0.3.3] - 2026-11-11

Packages atlassian and yandex-wiki 1.1.4, notion, tavily and yandex-tracker 1.1.3 run on image 0.3.3. Image only; no dependency changes in packages.

### Security

- Image: `apt` 2.6.1 → 2.6.2 in the box image (CVE-2026-109518). The `node:22-bookworm-slim` and `python:3.12-slim-bookworm` bases are repinned to current builds with `apt` 2.6.2, and the final layer now also upgrades `apt` explicitly alongside `libssl3`/`openssl`.

## [0.3.2] - 2026-11-03

Packages atlassian and yandex-wiki 1.1.3, notion, tavily and yandex-tracker 1.1.2 run on image 0.3.2. notion, tavily and yandex-tracker 1.1.2 change only the image.

### Security

- Package `atlassian` 1.1.1: `fastmcp` (vendored by `mcp-atlassian` 0.23.1) 3.4.8 → 3.4.11 (GHSA-7xgj-8392-5q4r, authorization bypass after transforms) and `certifi` → 2026.10.23. `mcp-atlassian` stays 0.23.1 (no newer upstream release); the lock overrides its transitive `fastmcp`/`certifi` pins.
- Package `yandex-wiki` 1.1.1: `fastmcp` (vendored by `ya-wiki-mcp` 0.3.1) 4.1.0 → 4.1.4 (GHSA-7xgj-8392-5q4r, GHSA-vqqp-x5qm-5qp4) and `certifi` → 2026.10.23. `ya-wiki-mcp` stays 0.3.1 (no newer upstream release); the lock overrides its transitive `fastmcp`/`certifi` pins.
- Package `notion` 1.1.1: `@notionhq/notion-mcp-server` 2.5.2 → 2.6.0 (fixes `zod` and `body-parser` findings) plus a `fast-uri` 3.0.1 → 3.1.9 override (GHSA-w74x-v6f9-j3xg and others). `npm audit --omit=dev` is clean.
- Package `tavily` 1.1.1: `tavily-mcp` stays 0.2.22 (no newer upstream release); `package.json` overrides its transitive `@modelcontextprotocol/sdk` (→ 1.32.2, GHSA-6qxp-vccf-f47h and five more advisories), `body-parser` (→ 2.4.0, GHSA-27r3-jxmh-p828), and `fast-uri` (→ 3.1.9). `npm audit --omit=dev` is clean.
- Packages `atlassian` and `yandex-wiki` 1.1.2 locked `joserfc` 1.7.5 → 1.7.7 (GHSA-9pg5-8c7x-5hfx), but box installs a package's dependencies from the image's own copy of `packages/<pkg>/requirements.txt`, not from the package's tag; on image 0.3.1 both packages still installed joserfc 1.7.5. The fix reaches users with image 0.3.2, in packages `atlassian` and `yandex-wiki` 1.1.3.

### Notes

- Box installs a package's dependencies from the copy of `packages/<pkg>/requirements.txt` baked into the image. A package release that changes only its lock reaches users only with the next image release.

## [0.3.1] - 2026-10-28

### Security

- `mcp` 1.28.1 → 1.30.0 (four known CVEs fixed upstream; none were reachable in this image's code paths, see the 0.3.0 audit notes) and `certifi` → 2026.10.23 (compromised eMudhra root CA advisory).
- Image: upgraded `libssl3`/`openssl` in the final layer, and the npm CLI vendored by the node build stage (`npm@12.2.1`, plus a patched `undici` 6.29.1) to drop fixable CRITICAL/HIGH findings reported by Trivy (`pacote`, `sigstore`, `picomatch`, `brace-expansion`, `ip-address`, `undici`). Base images stay pinned by digest.

### Fixed

- `scripts/pin_digest.py` no longer leaves the `# placeholder until the stdio-box image release records the digest` comment above an `image:` line it has already pinned.
- `tests/packages/test_notion.py`'s `keystonectl lint` check used to hardcode a developer checkout path and silently skip everywhere else; it now reads the checkout path from `KEYSTONECTL_SRC` and skips loudly when it is not set.

### CI

- `release-image.yml` scans the built image with Trivy (CRITICAL/HIGH, ignore-unfixed) before tagging the release version, matching keystone-mcp.
- Added Dependabot for `pip`, `docker`, and `github-actions`.

## [0.3.0] - 2026-10-27

### Fixed

- `creds_desired_set` messages speak to a chat: a secret field, `secrets`, or `env_file` is refused with a message that the secret is entered on the one-time form `creds_sync` sends, not with the `credsctl` advice to give a file or env reference. Messages call the text "the set" rather than "the file".
- `creds_sync` and `credsctl sync` list bindings that the set or file does not name, and that stay because prune is off, with `action: kept`. They are not changes: they do not make a confirm code or count in `changes`. The plan's `next` says how many there are.
- `creds_profiles` returns `managed_by`, and `credsctl profile list` prints it.
- `credsctl <command> --help` prints that command's usage and exits 0; it used to be `unknown argument --help`, exit 2. `credsctl --help` also exits 0.
- The package manifests list every box tool of this build, `creds_snapshot_tools`, `creds_desired_get`, `creds_desired_set`, and `creds_sync` included, and `critical` has `creds_desired_set` and `creds_sync`, so the policy keystonectl installs marks them as the sample policy does. The package test now compares the manifests with `creds_tools` and with `policy.example.yaml`.

### Changed

- An audit row no longer bumps `meta.revision`. Only credential and binding changes do, so a call that changes nothing leaves the instance watcher alone.
- The one-time secret page at `/creds/<token>` is set in type, with the account and its already-known fields set apart from the secret inputs. The page still has no script and no external resources.

### Added

- Packages atlassian 1.1.0, notion 1.1.0, tavily 1.1.0, yandex-tracker 1.1.0, yandex-wiki 1.1.0 on image 0.3.0. They list every box tool of this build and mark `creds_desired_set` and `creds_sync` critical.
- `creds_desired_get`, `creds_desired_set`, and `creds_sync`: the `credsctl sync` set from chat. The set is stored in the box with every version (`from_version` restores an older one) and holds no secrets; `secrets`, `{file:}`, `{env:}`, and `env_file` are refused with `secret_field_in_chat`. `creds_sync` returns a plan and a confirm code, and applies only when called again with that code; the code goes stale (`sync_plan_stale`) when the set or the box changes. A profile that needs a secret gets a one-time form link. `prune` follows the `credsctl sync` rules. Refusal codes `desired_not_found`, `desired_invalid`, and `sync_plan_stale`. The sample policy lists `creds_desired_set` and `creds_sync` in `critical_tools` and `requires_human_identity`. `stdio-box box-tools` now prints fourteen names.
- Store schema 4: table `desired_sets`.
- `credsctl sync --file <path|-> [--dry-run] [--prune] [--no-check]`: brings profiles and bindings to a YAML file. Secrets are file or environment references, never values in the file; a profile that does not differ is not rewritten; a profile the provider rejects is skipped and the rest is applied, exit code 6 (`partially_applied`); `--prune` removes every binding not in the file and deletes only profiles that `sync` wrote.
- Store schema 3: `profiles.managed_by`, set to `credsctl sync` when that command writes a profile. `credsctl profile list` shows it. The migration copies the database to `backup/` first, as before.
- Package version 0.2.0.
- `creds_snapshot_tools`: takes the server's `tools/list` under the caller's own profile, stores the raw snapshot (newest five, table `tool_snapshots`), and returns its id, `sha256`, the published names, the profile, the variant, and `variant_filters_tools`. Refusal code `snapshot_invalid`.
- `credsctl snapshot list` and `credsctl snapshot export <id>`.
- `stdio-box box-tools` prints the names of the image's own `creds_*` tools as JSON. There are eleven.

## [0.1.0] - 2026-10-15

### Added

- Packages: atlassian 1.0.0, notion 1.0.0, tavily 1.0.0, yandex-tracker 1.0.0, yandex-wiki 1.0.0.
- Package `tavily` 1.0.0 (tavily-mcp 0.2.22).
- Package `yandex-tracker` 1.0.0 (@fractalizer/mcp-server-yandex-tracker 5.1.0).
- Package `yandex-wiki` 1.0.0 (ya-wiki-mcp 0.3.1).
- Package `atlassian` 1.0.0: Jira and Confluence (mcp-atlassian 0.23.1).
- Ten `creds_*` tools, ordered role bindings with `position`, `creds_bindings`; `stdio-box policy-example`.
- Package `notion` 1.0.0 (@notionhq/notion-mcp-server 2.5.2).
- Per-profile instances with lazy start, idle stop, LRU eviction, ping-based restart, backoff; user, ordered role and default bindings; per-variant tool sets; call audit.
- One image for every provider; provider directories under `packages/`; descriptor format `provider-v1`; `stdio-box validate-provider`.
- HTTP facade: bearer, signed identity with `mcp_target` and replay check, tool catalog from the provider snapshot, `stdio-box serve`.
- Encrypted profile store (SQLite, AES-256-GCM, HKDF from `BOX_STORE_KEY`), ordered role bindings, migrations with backup, key-mismatch mode, `credsctl`.
- The provider's server is installed at container start from its hash-pinned lock file into the `cache` volume, owned by a separate user; `stdio-box install`, `stdio-box snapshot-tools`.
- One-time secret entry form under `/creds/`, provider checks over HTTP with host allow-lists and no private addresses by default, rotation that keeps old values until new ones pass the check.

### Fixed

- The slot `tmp` directory is created by the spawner, so a tool call can start the child after a credential check.

### Security

- Children run under per-slot uids started by a root-only spawner; the wrapper is non-dumpable; child stderr is rate-limited and masked.
- The form needs a matching Origin, a same-site cookie and a CSRF field; links expire in 15 minutes and work once.
