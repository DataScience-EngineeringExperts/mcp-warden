# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Naming note.** The PyPI **distribution** name is `mcp-warden-cli` — the name
> `mcp-warden` is an unrelated package by a different author, and PyPI rejects
> `mcpwarden` as "too similar" to it (separator-stripping collapses both to the same
> string). The **CLI command** and the GitHub repo stay `mcp-warden`:
> `pip install mcp-warden-cli`, then run `mcp-warden`.

## Scope (v1)

mcp-warden v1 verifies an MCP server's **declared surface** — the `(name, description,
inputSchema)` metadata returned by `tools/list`, `resources/list`, and `prompts/list` —
pinned into a signed `warden.lock` and gated in CI. `pin` and `check` support stdio and
Streamable HTTP; the v0.3 `guard` proxy adds deterministic runtime *result* inspection
(ANSI/control escapes, echoed secrets, exfil domains) with default-block for stdio.

**Explicitly out of scope in v1 (documented post-1.0 roadmap):**

- **Runtime proxying over HTTP/SSE** — `guard` remains stdio-only; HTTP/SSE support in
  v1.1 applies to definition capture by `pin` and `check` (#74).
- **Prompt-injection default-block** — stays opt-in / MONITOR until field
  false-positive data justifies blocking by default.
- Behavioral-attack defense (`T-BEHAVE`), full agent-firewall mediation, and any
  compliance/regulatory claim. See `docs/THREAT_MODEL.md` for the limits.

## [Unreleased]

### Capability preparation foundation

- Add pure selection from existing exact signed grants, minimal synthetic
  tool-list projection and canonical MCP/client request preparation (DSE-725).
  A unique narrower time interval can be selected only for the same bound
  operation; equal or incomparable candidates prepare nothing.
- Preserve independent final PDP/PEP authorization. This development foundation
  adds no lease issuance, signing, transport, call accounting or live enforcement.

### Added

- Active supervised Linux guards now recheck deployment quarantine before forwarding each request and response (DSE-721).
- A committed supervised incident now denies subsequent launches of that deployment, including after vault restart and raw evidence deletion (DSE-721).
- Added an opt-in Linux stdio supervisor that attributes an incident to a custodian-enrolled deployment and a specific measured launch (DSE-721, DSE-722).
- Reviewers exporting a contained incident from a measured Linux stdio zipapp can see the digest of the archive that handled the call (DSE-721). The signed incident summary keeps its existing fields.
- Linux stdio guards can verify a self-contained Python zipapp against an independently approved SHA-256 digest and launch the sealed, freshly measured archive with `--stdio-zipapp-sha256` (DSE-722).
- DSE-722 adds an offline deployment identity format and `identity compare`.
  It compares complete, signed observations against pinned observation roots
  and reports package and deployment digests, drift dimensions, and evidence gaps.
- DSE-720 adds session-local reporting of related signals across calls in
  `guard` and directed `inspect` traces. Findings identify the attempted
  boundary and the observations that support it.

- DSE-719 adds versioned rule evidence to offline prompt-injection findings.
  Readers can identify which catalog rules matched tool output. The guard
  continues to report phrase findings by default.

## [2.3.0] — 2026-11-14

### Added

- DSE-718 opt-in Linux supplied-content normalization: independent isolated parser
  worker; all nine ingress kinds; bounded text/web/data, MIME, ZIP and conservative
  text-PDF extraction; raw and normalized inspection, labeled provenance, immutable
  worker IDs, atomic guard/offline refusal, `normalize` evidence CLI and dedicated
  real-sandbox qualification. Office/OCR, external retrieval and non-Linux worker
  execution are unsupported. No whole-ATK or arbitrary-format claim is made.

### Fixed

- Both dependency locks pin `opentelemetry-api` 1.45.2 to address
  GHSA-mf5v-w3w3-f6cg (quadratic-time traceparent parsing).
- `auth audit` accepts 26-character lowercase alphanumeric 1Password vault/item
  IDs in exact `op://vault/item/field` references. Field and fragment token checks
  and checks for other URI schemes and filesystem paths remain in force (DSE-2124).
- `check` no longer passes when `overall_digest` differs but no per-entry drift fires
  (e.g. a baseline lock with duplicate tool/resource/prompt keys): it now reports
  `digest-mismatch-unexplained` (high) and exits non-zero (DSE-2125).

## [2.2.0] — 2026-10-24

### Community corpus layout (DSE-2143)

- `check --against-community` reads entries from `locks/schema-<N>/<ecosystem>/...`,
  where `<N>` is the implemented lock schema (4). The schema-3 corpus written by 1.x
  stays at `locks/<ecosystem>/...` and is no longer read: 2.0.0 and 2.1.0 refused every
  entry there with `WRD-CONSENSUS-SCHEMA-MISMATCH`; it now reads as NOVEL until a
  schema-4 entry exists. See `docs/COMMUNITY_CORPUS.md` §4.

## [2.1.0] — 2026-10-23

### Pagination (DSE-1539)

- `pin` and `check` take `--max-pages N` (default 256, `MAX_LIST_PAGES`): a list call
  whose `nextCursor` chain runs past the cap fails capture with exit 2.
- Capture now refuses a surface that repeats a tool name, prompt name or resource URI
  (typically across pages). Each is the entry's identity in the name-keyed drift diff,
  so a repeat let one entry shadow the other. **Behaviour change:** a server that lists
  a duplicate now fails `pin`/`check` with exit 2 instead of pinning.
- SPEC §8.2 states capture completeness and identity uniqueness normatively.
- `pin`/`check` escape capture errors before printing, so a server-supplied name with
  console markup (`x[/red]`) cannot crash the CLI into exit 1 or restyle the output.

### Auth audit

- `WRD-AUTH-TOKEN-IN-CONFIG` now catches tokens joined by `-` or `_` inside a path or
  secret-manager URI (DSE-1540, CSO NF-2). `~/.aws/<uuid-shaped key>` and
  `pass://a.b/tok_<hex>` were read as file names and reported nothing. A `-`/`_`-joined
  piece of a segment (including the stem of a dotted name, so `<uuid>.json`) is now a
  literal when a part is a token-shaped run with a digit, or when its non-word,
  non-numeric parts switch between letters and digits 3+ times over 20+ characters
  (16+ if mixed case). The same rule covers URI fragments and `${VAR:?msg}` messages.
  `gcp-sa-key-prod-2024`, `id_ed25519_github-work`, GCP key files
  (`<project>-123456-<hex>.json`) and `application_default_credentials` stay names.
- Reference, locator and placeholder heuristics move from `auth_audit.py` into
  `auth_refs.py`; the rule above is the only behaviour change.

### Capture integrity

- `pin`/`check` capture is capability-aware and fails closed (DSE-1538). A declared
  `tools`/`resources`/`prompts` section whose list call errors now exits 2 instead of
  being pinned as empty; an undeclared section is empty only on JSON-RPC `-32601`.
- CI regenerates and diffs `action/requirements.lock`, the lock the published action
  installs, alongside `requirements-dev.lock`, then installs it with `--require-hashes`
  and runs `pip-audit` over its exact pins with platform markers stripped, so
  Windows-, macOS- and PyPy-only pins are audited too. The diff alone keeps existing pins
  as its baseline, so it cannot see a tampered hash or an in-range downgrade. A further
  step fails when any action-lock pin differs from the dev-lock pin CI tests.
- Security: the action lock had fallen behind the dev lock and shipped advisories in
  `mcp` 2.1.1, `starlette` 1.2.1, `cryptography` 48.0.0 and `anyio` 4.13.0. Both locks
  move to `mcp` 2.2.0, and every action-lock pin now equals the audited dev-lock pin.
- THREAT_MODEL §5.3.4 documents capture completeness and OS-trust-store TLS for `--url`.

### Signing

- `mcp-warden lock sign <lock> [--coordinate C] [--identity-token T]` signs an existing
  unsigned lock (DSE-1530), for attesters that capture inside a network-less sandbox and
  sign afterwards. Same contract as `pin --sign`: v2 statement with `--coordinate`, v1
  without, exit 1 on signing failure with no partial sidecar. It refuses (exit 2) a lock
  that fails the integrity gate or carries a stale approval, an invalid coordinate, an
  existing sidecar (a dangling symlink included), and a lock that already carries a
  signature pointer, so it never overwrites or stacks a signature. The sidecar is placed
  with `os.link` before the lock is rewritten, so a run that loses a race to another
  signer exits 2 and leaves the winner's files untouched (a filesystem without hard
  links fails closed with exit 1). A symlinked lock is resolved
  so the sidecar sits beside the file that is verified.
- `pin --sign` and `lock sign` stage the bundle in a uniquely named `O_EXCL` temp file,
  so a planted `.sigstore.tmp` symlink is never followed.

### Decision receipt foundation

- Add protocol-neutral V2 enforcement with independently authorized signed decision
  receipts before allowed effects, strengthening rules and exact finite noncritical
  overrides. Every negative path attempts evidence; failed allow evidence creates a
  separately bound deny and never invokes the handler.
- Add independent primary/fallback logs, protected-state and recovery-latch ports,
  recovery with administrator approval, verified receipt chains, pure historical replay,
  separate current eligibility and safe human/agent projections.
- Add mandatory receipt failure/restart corpus and property fuzzing. Reference
  providers remain unsupported for real platform rollback resistance; live `guard`
  integration and whole-kernel conformance remain separate gates.
- Harden frozen handlers against nested serialized code. Handler identity supports
  CPython 3.11–3.13 only, with a dedicated CI matrix; other interpreters fail closed
  at this SDK boundary. Existing artifact-signature domains and V1 defaults remain.

### Artifact trust foundation

- Add opt-in Ed25519 verification for existing policy, runtime, adapter and
  executable-bundle activation APIs, with an independently pinned public-key
  configuration and explicit artifact-kind signer roles.
- Add `trust roots-digest`, `trust prepare` and `trust verify` for enrollment
  inspection, unsigned canonical review/signing artifacts, and offline signature
  checks. Human signing stays external; signature validity alone does not permit
  effects. Durable receipts and live guard integration remain separate work.

### Release engineering

- Add a manual `verify-pypi` production OIDC exchange check in the existing release
  workflow, without building, signing, uploading or storing credentials. Identity
  mismatches, redirects, failed exchanges and malformed responses fail closed.
- Correct release documentation: existing-project publisher setup, non-reserving
  pending publishers, 2.0.0's manual recovery, and unchanged-artifact failed-job reruns.

## [2.0.0] — 2026-10-02

### Breaking compatibility

- CLI 2.0.0 and TypeScript verifier 0.2.0 implement schema level 4. Existing v1–v3
  locks remain readable, but operators must review and re-pin before v4 approval.
  Historical signatures must not be treated as approval for the expanded surface.
- The GitHub Release ships the npm-installable TypeScript tarball, signed by the
  same release identity as the Python artifacts, with SHA-256 checksums.
  This is GitHub artifact distribution, not an npm registry publication.

### Fixed — release validation

- Refresh the dev/CI and Action dependency locks from PyJWT 2.13.0 to 2.15.1
  with artifact hashes; the audited closure passes without advisory suppression.
- Re-capture the three committed public examples at schema level 4 using the same
  pinned server versions. Their prior fields are unchanged; new commitments are
  reviewed example baselines, not transferred historical signatures.

### Added — tool metadata integrity (DSE-1539)

- Schema level **4** commits complete tool annotations and output schemas, including
  output structural skeletons. Hint flips/removal and output changes cause drift;
  schema-out-* classes distinguish structural/cosmetic changes. Python/TypeScript
  share the vectors. The runtime tools/list gate compares new commitments for v4.
- Missing/null hashes JSON null; {} is distinct. Invalid object fields and v4 locks
  omitting commitments are refused. Raw annotations are not rendered, and hints
  grant no capability or proof of behavioral safety.
- V1–v3 locks remain readable. Approved legacy locks retain unapproved-change plus
  migration; unapproved old locks also fail migration rather than claiming coverage.
  Review/re-pin/re-approve for v4; historical signatures do not carry across.
  Lock rotation preserves recorded schema.
- The human checkpoint and protocol-neutral Warden direction over prompts, retrieval,
  code, and serverless adapters are documented proposals, not shipped guarantees.

### Changed

- **`mcp` SDK 2.x is now supported — the `<2` cap from #92 is lifted to `<3` (supersedes
  #96, DSE-1261).** Lock files resolve to `mcp==2.1.1` (`requirements-dev.lock`,
  `action/requirements.lock`). Two 2.x changes would have silently altered every
  committed lock and are absorbed in `capture.py` rather than re-pinned: the SDK renamed
  model fields to snake_case (`input_schema`, `mime_type`, `protocol_version`) while the
  protocol keys stayed camelCase, so a plain `model_dump()` returned no `inputSchema` at
  all; and `PromptArgument` grew a `title` field whose `None` default the server never
  sent, which leaked into `arguments_hash`. `_model_dump` now returns the wire view
  (`by_alias=True, exclude_none=True`) and the protocol version is read through it —
  identical output on 1.x and 2.x, proven by `check` against the committed
  `clean.warden.lock` and `clean_listchange.warden.lock` under 2.1.1 (`overall_digest`
  byte-identical; the mutated fixture still drifts) and pinned by
  `tests/test_capture_model_dump.py`. The three SDK-backed fixture servers are wired
  through a new `tests/fixtures/_sdk_compat.py` (decorator API on 1.x, `on_*` callbacks on
  2.x) with their declared surfaces unchanged. Prompt arguments keep the exact byte
  shape every released warden hashed: the protocol field set `name` / `description` /
  `required` is always emitted (`null` when the server omitted the optional), and only
  keys outside that set — 2.x's `title`, `_meta` — are shed when null; a non-null extra is
  kept on either SDK line. No `SCHEMA_VERSION` bump.
- **`nextCursor` pagination in capture.** `tools/list`, `resources/list` and `prompts/list`
  are now drained across every page (a server that splits its surface used to be pinned
  from page one only). A failure on any page after the first is a `CaptureError` (exit
  2) — a partial surface is never pinned — and a cursor chain longer than 256 pages is
  refused. The first-page swallow for capability-less servers is unchanged and is now
  labelled as the deliberate fail-open it is; tightening it is DSE-1538, and hashing the
  `Tool` fields capture still projects away (`annotations`, `outputSchema`) is DSE-1539.
- **Trust-anchor change for `--url` capture (from the SDK, stated plainly).** mcp 2.x
  moves HTTP to `httpx2`, which verifies TLS against the **operating-system trust store**
  via `truststore` instead of the bundled `certifi` CA set. A `pin --url` / `check --url`
  against a server whose certificate chains to a corporate or private CA installed in the
  OS store now succeeds where 1.x failed, and conversely an OS store with a removed or
  distrusted public root now fails where 1.x succeeded. This is a change in *what
  warden trusts*, not in what it captures; it is inherited from the SDK and cannot be
  toggled from the CLI.
- **`auth audit` / `doctor`: template placeholders are `WRD-AUTH-PLACEHOLDER-SECRET`
  (low), not committed credentials.** Running the audit over a 463-config public
  corpus showed 74 % of `WRD-AUTH-TOKEN-IN-CONFIG` hits were fill-me-ins
  (`<your-api-key>`, `YOUR KEY GOES HERE`, `changeme`, `xxx`) — the false highs that
  get a gate switched off. The downgrade is bounded, and the bound is stated in
  [`docs/AGENT_GATES.md`](docs/AGENT_GATES.md): vendor-pattern and entropy hits
  (24+ chars at >= 4.0 bits/char) are classified as credentials before it runs;
  below that, a value is a placeholder only when every token is a placeholder or
  filler word, a 16+-char value with a digit and any real token is never
  downgraded, only a closed scheme set may sit beside a reference,
  `${VAR:-default}` / `${VAR:=default}` counts only for an empty, reference
  (recursively) or placeholder default, locators need two segments with none
  token-shaped (case-blind: 20+ alphanumerics or 16+ at >= 3.5 bits/char), and
  short bare words are downgraded only from a closed allowlist of scheme/type
  slots — `admin`, `qwerty`, `letmein` stay high.
- **Reference forms found in the same corpus are no longer flagged as literals:**
  `${VAR:-default}` / `${VAR:?msg}` shell expansions, `%VAR%` (Windows),
  secret-manager URIs (`op://`, `vault://`, `awssm://`, `gcpsm://`, `azkv://`,
  `secretref://`, `keyring://`, `pass://`), and credential-file paths. A bare
  absolute path must have at least two directory segments so a base64 blob that
  starts with `/` is still a literal.
- **`check --against-community` follow-ups from security re-verification (DSE-1528).**
  New **`--require-consensus`**: `WRD-CONSENSUS-NOVEL` and `-INSUFFICIENT` become `high`
  and **exit 1**, so a CI job that expects a package to be attested cannot pass because
  the corpus — or a fork of it — simply withholds the entry (evidence suppression is
  now documented as the residual limit of a git corpus, with `--corpus-ref` pinning as
  the other half of the control). `git` is resolved to an absolute path once per
  process and must be **≥ 2.14.1** (older/missing is `UNREACHABLE`; the ssh option-
  injection defenses assume that release). `GIT_SSH_COMMAND` is forwarded only to the
  clone of an `ssh://`/`git@` corpus, never for https and never to checkout/rev-parse.
  The non-injective coordinate→directory mapping (`@org/name` vs `@org__name`) is
  documented as fail-closed; a redundant pre-read of each corpus lock was removed (the
  size cap is enforced by `stat()`); the verifier docstring now states precisely which
  coordinate the statement is built from.

### Fixed

- **Normative nesting bound: 512 (DSE-1527).** The TypeScript verifier refused JSON nested
  past 512 levels while the Python reference accepted anything up to the interpreter's
  ~1000-frame recursion limit, so two conforming implementations disagreed on the same
  document. `docs/SPEC.md` §4 now names 512 as the maximum depth (root = 0, each
  enclosing array/object adds one); `canon()` and `read_lock()` enforce it with an
  explicit, iterative check that raises a typed `DepthError` (a `ValueError`) before any
  serialization; `vectors/` gains `canonical/depth-512-accepted` and
  `malformed/depth-513-rejected` so both harnesses pin the exact bound. `@mcp-warden/lock`'s
  `verify()` now throws only `LockFormatError` — a canonicalizer or depth failure on the
  observed surface no longer leaks as `JcsError`/`DepthError` — and the Python vector
  harness routes every `malformed` lock through `read_lock()`, the public reader, as
  `vectors/README.md` asks of every implementation.

- **`doctor` follow-ups from the security review of #98 (DSE-1529).** `#servers` is no
  longer a reserved namespace: config entries are keyed on `(map, name)` and the display
  key is derived afterwards, unique by construction, so a server the user really named
  `x#servers` is neither overwritten by the synthetic `mcpServers`/`servers` collision
  key nor falsely flagged `WRD-DOCTOR-AMBIGUOUS-SERVER`; ambiguity is recorded per
  display key. `strip_jsonc` is one string-aware linear pass (the regex form
  back-tracked once per unterminated `/*` and went quadratic on a hostile VS Code
  `mcp.json`). `safe_text` also neutralises the soft hyphen, `U+2060`–`U+2064`, the BOM,
  and the Unicode Tags block. `docs/DOCTOR.md` now documents `--config` resolved-path
  de-duplication / explicit-replaces-discovered and the `safe_text` caveat on printed URLs.
## [1.2.0] — 2026-09-04

### Added

- **`doctor` — zero-config MCP posture scan (DSE-1516).** One command, no arguments:
  discovers every MCP client config already on the machine (Claude Code user + project,
  Claude Desktop, Cursor, VS Code, Windsurf, Codex — per-platform table in
  [`docs/DOCTOR.md`](docs/DOCTOR.md)), runs the existing `auth audit` and `WRD-SUP-*`
  launch checks over each configured server, reports every server no `warden.lock` pins
  (`WRD-DOCTOR-NO-LOCK`, low), and prints the exact, shell-quoted, secret-masked `pin`
  command per uncovered server plus the Action snippet. It **composes** existing engines
  and adds no detection catalog. Static by default — no spawn, no network, no DNS,
  asserted by a test that makes each of those raise. A discovered path with a symlink
  component is skipped with a warning so a planted link cannot widen the read set.
  `--pin` is the single opt-in that launches servers; it refuses in a non-interactive
  session without `--yes`. Exit 0 clean / 1 any finding / 2 unreadable config (fail closed).
  **Hardened after security review before merge** — the input files are attacker-reachable
  (a cloned repo ships `.mcp.json`), so: every config-controlled string is control-character
  neutralised before it reaches the terminal (no `\n`-injected second `pin` line, no
  `\x1b` repaint); `--pin` only spawns servers from a `--config` file the user named and
  prints every argv before asking; the printed `pin` command masks a doctor-local flag set
  (`--key`, `--header`, `-H`, `Key: value`, JSON-object args) plus auth-shaped URL query
  params and token-like path segments; a matching lock with `pin.approved: false` is
  reported as `WRD-DOCTOR-LOCK-UNAPPROVED` (medium) instead of silently counting as
  coverage; a malformed discovered file warns and the scan continues (exit 2 at the end);
  VS Code JSONC parses; a skipped config (symlink, > 8 MiB) is never a green exit; the
  project walk-up stops at the first `.git` or home and never walks at all from outside
  home without a `.git` boundary; `--pin` never overwrites a lock. A second review pass
  closed the residuals: every JSON config is loaded as the **union** of `mcpServers` and
  `servers` (a benign decoy map can no longer hide the one VS Code loads —
  `WRD-DOCTOR-AMBIGUOUS-SERVER` on a conflicting name); the JSONC trailing-comma pass
  is string-aware; `safe_text` also neutralises C1 controls, NEL, zero-width marks,
  `U+2028`/`U+2029`, and the bidi-override blocks (Trojan Source); underscored auth
  flags (`--openai_api_key`) mask; a URL fragment is redacted and a clean URL is
  printed byte-for-byte; `--config` is de-duplicated by resolved path. See
  `docs/DOCTOR.md`.

### Changed

- **`auth audit` snippets use the house redactor.** `WRD-AUTH-TOKEN-IN-CONFIG` snippets
  were `abcd...xy` (a 2-character suffix), wider than `redact_secret` allows everywhere
  else (prefix of at most half the value, no suffix). Now `abcd…(len=N)`. Found during the
  `doctor` security review, which made that snippet fleet-wide and wrote it to SARIF.

- **`check --against-community` — signed multi-attester lock consensus, phase 1
  (DSE-1515).** Closes the TOFU hole a single-party lock cannot: compares the freshly
  captured surface to Sigstore-signed attestations filed by independent attesters in a
  git corpus (`locks/<ecosystem>/<package>/<version>/<attester>.lock` + `.sigstore`,
  `attesters.json`). Emits `WRD-CONSENSUS-MISMATCH` / `-SPLIT` (high, exit 1),
  `-NOVEL` (low, exit 0); an unpinnable launch (`-UNRESOLVED`), an unverifiable entry
  (`-UNVERIFIABLE`: unknown attester, missing/corrupt sidecar, lock whose entries do not
  reproduce its signed digest) or an unreachable corpus (`-UNREACHABLE`) is exit 2 —
  never a skip. Compares a new launch-independent **surface digest** (`§6.1` payload minus
  `server`) so attesters and consumers using different runners agree. Opt-in; default
  `check` is byte-for-byte unchanged. Every verdict states *consensus attests
  observation, not safety*. See [`docs/COMMUNITY_CORPUS.md`](docs/COMMUNITY_CORPUS.md).
  **Phase 2 (the public `mcp-warden-locks` corpus + nightly attester) is pending.**
  Hardened after security review before merge: **the trust root is the consumer's**
  (`--attester <id>=<identity>@<issuer>` / `--attesters-file`, required; the corpus's
  `attesters.json` is discovery only, divergent or duplicate ids are exit 2,
  `WRD-CONSENSUS-UNPINNED-TRUST`); **signatures bind the package coordinate** via a new
  v2 statement (`mcp-warden-lock-digest/v2`; `pin --sign --coordinate` / `check --verify
  --coordinate`; v1 statement bytes are unchanged), so a relocated genuine signature
  fails; `--min-attesters` (default 2) with `WRD-CONSENSUS-INSUFFICIENT`; corpus URLs
  limited to `https://`/`ssh://`/`git@` and cloned with `protocol.allow=never` +
  hooks/symlinks/submodules disabled, `--` separator, scrubbed env; size caps (lock
  1 MiB, sidecar/attesters 256 KiB, 64 entries) and corpus-root path confinement;
  `WRD-CONSENSUS-SCHEMA-MISMATCH` for a corpus lock at another lock schema; any
  community option without `--against-community` is exit 2; whitespace/control
  characters in a coordinate are `UNRESOLVED`; unexpected corpus errors are exit 2 with
  the exception class only.
- **MCP Lock Format v1 conformance corpus + zero-dependency TypeScript verifier (DSE-1513).**
  `vectors/` is now the language-neutral, executable definition of a conforming
  implementation (`docs/SPEC.md` §12.1): 77 vectors — RFC 8785 canonicalization (incl. the
  UTF-16 key-order rule for astral characters), every field/entry/overall digest, every
  `WRD-DRIFT-*` class with its severity, ordering and redacted detail, and malformed locks
  that MUST be rejected — generated from the Python reference by `vectors/tools/generate.py`.
  `packages/lock-ts` ships `@mcp-warden/lock`, a verify-only TypeScript implementation with
  **no runtime dependencies** (`verify(lock, surface)`, `digest(surface)`), so a Node MCP
  server author can verify a lock without a Python toolchain. A new CI `conformance` job runs
  the corpus through BOTH implementations and proves the gate bites by flipping one hex
  character and requiring both harnesses to fail.
- **Four visible spec corrections found while building the corpus.** `WARDEN_LOCK_SCHEMA.md`
  §3.1 mandated code-point key ordering and called UTF-16 ordering "not permitted" — the
  opposite of RFC 8785 §3.2.3 and of what the shipped `rfc8785` canonicalizer does; a third
  implementation written from that sentence would disagree with every lock containing an
  astral-character key. `docs/SPEC.md` §4 said keys
  sort by Unicode code point; RFC 8785 (and the reference) sort by UTF-16 code units, which
  differs for astral characters. §7.5 said a `$ref` MUST NOT be followed; since
  schema_version 3 the reference follows same-document refs and only non-resolvable refs
  stay opaque. §12 also named `schema_version` `1` where the current level is `3`.
- **Security-review remediation of the corpus + verifier (#99).** `verify()` now runs the
  strict reader unconditionally (the duck-typed "already parsed" shortcut let a lock with
  no `overall_digest` verify `ok`); every `digest`/`drift`/`malformed` vector is asserted
  through `verify()` itself. The JCS canonicalizer rejects unpaired UTF-16 surrogates,
  non-plain objects (`Date`/`Map`/`Buffer`) and nesting past 512 levels instead of
  emitting a digest the reference can never agree with; new vectors pin all three, plus
  IEEE-754 number boundaries and astral-character entry sorting. The CI mutation proof
  now runs a control pass first and requires the failure to name the mutated vector.
  `@mcp-warden/lock` ships its LICENSE.
- **Behavior change — a lock at a `schema_version` above the implemented level is now
  rejected by both readers** (`read_lock` raises a validation error; `parseLock` throws
  `LockFormatError`). Previously the Python reader accepted e.g. `schema_version: 4` and
  compared it under level-3 rules — a silent mis-verification (SPEC.md §14.3).
- **`deploy-gate` — fail-closed CI gate for agent deployments (DSE-1257).** Verifies a
  deploy's evidence against a declared gate policy: required eval suites met their
  thresholds, required guardrails are active, a budget/quota is declared, and a human
  approval receipt is present when required. The gate **adjudicates evidence rather than
  running evals** — keeping verdicts reproducible from two JSON files, free of any eval
  framework's dependency tree, and making missing/malformed evidence an unambiguous
  failure instead of a silent skip. Nine `WRD-GATE-*` rules; exit `0` only when every
  control is satisfied, `1` on any finding, `2` on unreadable input (fail closed).
  See [`docs/AGENT_GATES.md`](docs/AGENT_GATES.md).
- **`auth audit` — static MCP auth-posture audit (DSE-1258).** Audits MCP client/server
  config for remote endpoints declaring no authentication, cleartext `http://` transport,
  and credential literals committed into config (`WRD-AUTH-*`), reusing the existing
  vendor secret patterns from `check`. **Static only** — no server spawn, no DNS, no
  network — which keeps it safe to run against any config in CI and immune to churn in
  the MCP auth specification. Deliberately does not flag loopback servers, `${VAR}`
  secret references, or local stdio servers; every credential literal is redacted in
  findings, snippets, and SARIF. Runtime capability brokering stays out of scope
  (DSE-725). See [`docs/AGENT_GATES.md`](docs/AGENT_GATES.md).

### Fixed

- **`auth audit` no longer flags `Bearer ${TOKEN}` as a committed credential.** The
  reference check only recognised a secret reference when `${VAR}` was the *entire*
  value, so the most common correct shape for an Authorization header was reported as
  a leaked secret — found within a day by running the audit against a real in-house
  config, despite the module having 100% test coverage (every fixture used the bare
  `${VAR}` form). A reference is now recognised anywhere in the value; once all
  references are stripped, the remainder may only be a short alphabetic auth-scheme
  word, so a real literal sitting beside a reference (`Bearer sk-abc… ${T}`) is still
  flagged.
- **`--json` now emits valid JSONL.** Findings are written through `rich.Console`,
  which wraps at 80 columns *even when stdout is a pipe*, splitting long findings
  mid-object and silently breaking every machine consumer. Fixed with `soft_wrap=True`
  at all five emit sites — this also repairs `check --json`, `pin --json`, and
  `diff --json`, where the same defect predates the agent gates.

Both commands reuse the `check` exit-code contract and the shared SARIF/JSONL emitters,
so an existing code-scanning pipeline needs no changes.

## [1.1.0] — 2026-07-14

### Added

- **Streamable HTTP definition capture (DSE-57, #74).** `pin` and `check` now accept
  `--url <endpoint>` as a mutually exclusive alternative to a stdio server command,
  connecting to an already-running MCP server over the SDK's Streamable HTTP transport.
  Runtime `guard` proxying remains stdio-only.
- **Injection-phrase FP-instrumentation (Refs #12).** Shippable, non-default-changing
  groundwork for eventually promoting `WRD-RES-INJECT-PHRASE` to default-block once field
  false-positive (FP) data justifies it. **No default posture changed** — the fuzzy tier
  stays monitor-only, and `WRD-RES-INJECT-PHRASE` keeps its tier, its default action, and its
  place in the error-replacement set. Added: (1) a discrete **`matched_phrases`** array on the
  finding record (JSONL) + **`matchedPhrases`** SARIF property, so per-phrase aggregation reads
  a structured field instead of parsing `message`; (2) a **`run-summary`** JSONL record + SARIF
  run property carrying **`frames_inspected`** — the base-rate denominator for a per-phrase FP
  rate — plus `inject_phrase_findings`; (3) **`--block-inject-phrase-only <file>`**, a
  default-off, per-phrase opt-in that blocks ONLY the named exact phrases while every other
  curated phrase stays monitor (narrower than `--block-inject-phrase`; the future
  deterministic-subset promotion mechanism); (4) an operator **record → inspect → label**
  FP-collection workflow in `docs/RESULT_INSPECTION.md` §10. **Security:** the telemetry
  surface emits only the curated denylist phrase, rule id, metadata, action, and counts —
  **never raw result content** (which can carry secrets/PII); all aggregation is local-only,
  no phone-home. Issue #12 stays **open** (the default-block flip remains gated on the FP data
  this instrumentation collects).
- **CI coverage / lint / CVE gates.** The `CI` workflow now enforces three new
  standing gates: (1) a **coverage floor** — `pytest --cov=mcp_warden
  --cov-fail-under=80` (whole-project coverage is ~86%; the floor is pinned below
  actual so it can only rise). Subprocess coverage of `guard_list_gate.py` (which
  only executes inside the guard child spawned by the strict-abort tests) is now
  captured via `[tool.coverage.run] parallel = true` + `COVERAGE_PROCESS_START`,
  taking it from a 0% visibility artifact to ~89%. (2) A **ruff lint gate**
  (`ruff check .`) with config in `[tool.ruff]` (pyflakes/pycodestyle/isort/
  bugbear; `line-length = 100`). (3) A **pip-audit CVE gate** in `deps-locked`
  that audits the resolved dependency closure and fails closed on any advisory.
- **Trust-root unit tests (`tests/test_signing_unit.py`).** 25 new tests drive
  the internal `signing.py` sign/verify code paths directly (mocking the sigstore
  boundary — no network, OIDC, or Fulcio/Rekor traffic), lifting `signing.py`
  line coverage from 61% to 99%. Covers the sign path (ambient + explicit token),
  the verify path (identity/issuer plumbing), and every fail-closed branch.

### Changed

- **Dependency refresh (security).** Bumped the hash-locked dev/CI closure:
  `pydantic-settings` 2.14.1 → 2.14.2 (clears advisory **GHSA-4xgf-cpjx-pc3j**),
  plus current minors of `mcp` (1.27.2 → 1.28.1), `cryptography` (→ 49.0.0),
  `anyio` (4.13.0 → 4.14.2), and others. `pytest-cov` added to the `dev` extra.

- **Runtime DNS resolution SSRF bypass detection (`WRD-RES-EXFIL-DNS-SSRF`)** (#11):
  the `guard` proxy now resolves URL hostnames from `tools/call` results at runtime
  and blocks (error-replace) when any resolved IP falls in a deny range
  (`SSRF_NETWORKS` — link-local, loopback, RFC1918, IPv6 ULA/loopback/link-local).
  This closes the bypass where `WRD-RES-EXFIL-IP-LITERAL` could not fire because the
  result contained a DNS hostname (e.g. `169.254.169.254.nip.io`) rather than a raw
  IP literal. Resolution is bounded by 1 s across all hostnames per result frame,
  fail-open (any DNS error = no hit), and opt-out via `--no-block-exfil-dns-ssrf`
  (or `--no-block-deterministic`). Raw IP literals and the offline `inspect` command
  are unchanged. New module `res_dns.py`; 23 new tests.

## [1.0.1] — 2026-06-13

Packaging-metadata point release. No code or behavior changes.

### Added

- Added `[project.urls]` packaging metadata (Homepage / Repository / Documentation /
  Changelog / Issues) so the PyPI page links back to the canonical repo and docs.
  The published 1.0.0 page carried no project URLs; for a supply-chain tool that must
  be distinguishable from the unrelated `mcp-warden` PyPI package, the back-links to
  the canonical GitHub repo and docs site are part of the trust surface.

## [1.0.0] — 2026-06-12

First stable release. No new core features over 0.3.0 — v1 is the
distribution-hygiene, self-credentialing, and documentation hardening of an already
v1-strong foundation. Highlights of the 0.3.0 → 1.0.0 arc:

### Added

- **Sigstore keyless signing + verification** of `warden.lock` via `pin --sign` and
  `check --verify` (opt-in `mcp-warden-cli[sigstore]` extra). The tool now signs its own
  release artifacts, not just others' locks. (#16)
- **Deterministic structural JSON-Schema diffing** for tool `inputSchema` changes:
  each security-relevant mutation (required dropped, enum widened/removed, type
  broadened, constraint relaxed, `additionalProperties` opened) is classified
  per-fact as `WRD-DRIFT-SCHEMA-*` instead of one opaque change. (#15)
- **In-document `$ref` resolution** in the schema differ, so `$ref` targets are diffed
  structurally instead of reported as an opaque leaf. (#29)
- **Official composite GitHub Action** wrapping `mcp-warden check` with SARIF upload to
  code scanning; all runtime deps hash-locked in `action/requirements.lock`. (#18)
- **pre-commit hook** (`mcp-warden-check`) running the identical drift verdict locally,
  with a `--strict` fail-closed mode and a pre-push variant. (#22)
- **`--strict` fail-closed mode** for the `guard` proxy: an internal inspection error
  terminates the session (exit 3, `-32003`) instead of failing open. (#21)
- **`warden diff`**: offline, redacted, human-readable comparison of two locks over the
  drift engine — never re-captures, never prints raw `server.command`/`args`. (#20)
- **Structured provenance metadata** + `warden lock rotate`: re-attest a baseline's
  provenance without re-capturing the surface (`overall_digest` stays byte-identical).
  (#19)
- **Property-based fuzzing** (Hypothesis) of the guard stdio framer, ANSI stripper,
  exfil-domain matcher, and secret redactor under `tests/fuzz/`. (#17)
- **`--strict-frame-cap`**: fail-closed on over-cap server→client result frames. (#37)
- **Raw-IP-literal exfil/SSRF matching (D6)**: deterministic matching of exfil-domain
  rules against raw IPv4/IPv6 literal hosts, closing the IP-literal bypass of the
  domain matcher. (#54)
- **`guard` startup posture banner** reporting the active enforcement stance
  (active / monitor / inactive, derived from the live `BLOCK_RULES`), plus a
  fail-closed refusal (exit 2) on non-POSIX / degraded platforms unless explicitly
  overridden. (#57)
- Vendor-neutral **MCP Lock Format v1** spec (`docs/SPEC.md`) and an education-first
  docs site with an honest comparison page. (#46, #47, #48, #50)
- **MCP Lock Format v1 compatibility & versioning policy** (`docs/SPEC.md §14`) plus a
  `THREAT_MODEL.md §5.3` self-bypass section (signed-lock replay, SARIF suppression,
  JCS canonicalization edge cases). (#56)
- **Hash-pinned dev/CI lockfile** (`requirements-dev.lock`) and a documented
  dependency-update policy in `SECURITY.md`, so the toolchain that builds a
  supply-chain gate is itself pinned. (#59, closes #14)
- **Release-on-publish GitHub workflow** with OIDC trusted publishing to PyPI and
  self Sigstore signing of the release artifacts, plus a `RELEASING.md` runbook. (#58)

### Changed

- **Distribution name `mcp-warden-cli`.** The PyPI distribution name is `mcp-warden-cli`
  because `mcp-warden` is taken on PyPI by an unrelated package, and PyPI rejects
  `mcpwarden` as "too similar" to it (separator-stripping collapses both to the same
  string). `mcp-warden-cli` normalizes to letters-only `mcpwardencli`, which is
  distinct. The CLI command (`mcp-warden`) and repo are unchanged. (#55)
- README repositioned around the lockfile / CI-gate category claim, with the
  stdio-transport scope surfaced in the opening paragraph and a "Who it's for"
  use-cases section (author-flagship first). (#45, #49, #55)

### Fixed

- `redact_secret` never discloses more than half of a detected secret. (#38)
- Removed the install hazard: every `pip install mcp-warden` snippet (README, docs
  site, example workflows) now installs `mcp-warden-cli`. The README carries a prominent
  impostor-warning banner. (#55)
- Corrected the `SPEC.md` worked-example `schema_version` from `1` to `3` to match the
  live `SCHEMA_VERSION`. (#56)

### Security

- The release pipeline signs its own artifacts (Sigstore / attestation) and publishes a
  pinned-hash lockfile for the install path — the "heal thyself" requirement for a
  supply-chain tool. (#58, #59)

## [0.3.0] — 2026 (in-tree baseline, not released to PyPI)

- Default-block deterministic result-inspection tier + `guard` proxy lifecycle
  hardening (opt-out per category with `--no-block-<category>` / `--audit-only`).
- Public-readiness: OSS community files, MIT license, gitleaks secret-scan CI. (#1)

## [0.2.0]

- Runtime tool-result inspection: `guard` (transparent stdio proxy) + `inspect`
  (offline analyzer) sharing one `WRD-RES-*` catalog.

## [0.1.0]

- Initial CI-first MCP supply-chain integrity gate: `pin` / `check` / `policy` over the
  declared surface, RFC 8785 (JCS) + SHA-256 canonicalization, SARIF output, and a live
  integrity-gate workflow with committed `clean.warden.lock`.

[Unreleased]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v2.3.0...HEAD
[2.3.0]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v2.0.0...v2.1.0
[1.1.0]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/DataScience-EngineeringExperts/mcp-warden/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/DataScience-EngineeringExperts/mcp-warden/releases/tag/v1.0.0
