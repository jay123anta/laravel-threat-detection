# Upgrading

Only versions with required action are listed. Anything not mentioned upgraded
without changes.

---

## 1.9.0 → 1.9.1

A security fix and new detections. **Nothing is required.**

```bash
composer update jayanta/laravel-threat-detection
```

### What changes on its own

1. **Stored payloads mask two more spellings of a credential:** a dotted
   name (`form.password`) and one inside JSON carried as a string (a
   Livewire `snapshot`). A dotted name that only contains a sensitive word,
   such as `form.password_hint`, is kept, just as `password_hint` is.
2. **New row types can appear:**
   - `[livewire] Livewire Synthesizer Injection (CVE-2025-54068)`
   - `[livewire] Livewire Snapshot Class Injection`
   - `[livewire] PHP Object Deserialization`
   - `[probe] Laravel Ignition RCE (CVE-2021-3129)`

   All are high severity except the probe, which uses your probe level. A
   snapshot row means someone forged a snapshot past its checksum, which
   takes your `APP_KEY`: rotate it.
3. **More rows where there were none:** `PHP Object Deserialization`, which
   matched no request before, and `SQL Boolean Check`, which now runs on
   every request rather than only beside a SELECT or UNION. The second can
   fire on prose such as "pick 1 or 2=2". Silence a field that legitimately
   carries that with `safe_fields`.
4. **A new config key, `livewire.inspect`**, on by default. A published
   config without it gets the default. `THREAT_DETECTION_LIVEWIRE_INSPECT=false`
   turns the check off.

### If you published the config and run Livewire 4

Livewire 4 serves its update endpoint from `/livewire-<hash>/update`, which
the old `livewire/*` entry does not cover. The shipped list now also has
`livewire-*/*`. A published config keeps its own list, so add it there to
stop the general scan reading what your users type:

```php
'skip_paths' => [
    // …
    'livewire/*',
    'livewire-*/*',
],
```

Either way the Livewire attack check still runs on that path.

---

## 1.8.x → 1.9.0

Security and correctness fixes, plus an AI-attacker detection line that is
entirely opt-in. **Nothing is required.** With every new feature off, the
package behaves as 1.8.0 did apart from the fixes below.

```bash
composer update jayanta/laravel-threat-detection
php artisan threat-detection:doctor
```

### What changes on its own

1. **A false-positive rule matches its row's exact path.** Marking a row as a
   false positive used to create a rule whose path was a glob, written by
   whoever sent the request — and a row on the site root created a rule with
   no path, which covered every path. Rules created from a row — including
   ones you already have — now match that path exactly, and a root row's rule
   covers the root only. If you relied on one to cover other paths, write it
   by hand in `threat_exclusion_rules` with `created_from_threat_id` left
   `NULL`; hand-written rules keep glob matching, and one with no path still
   covers every path.

   A row whose path cannot be stored exactly — unreadable, or longer than 255
   characters — is now refused with **422** and left unmarked. The dashboard
   shows the message; write the rule by hand if you need it.
2. **A new row type can appear: `[engine] Pattern Evaluation Failure`.** It
   means a pattern could not be evaluated for that request (a backtracking or
   JIT limit), which used to pass silently. On ordinary traffic it points at a
   custom pattern that backtracks badly; the log names which one.
3. **Stored User-Agents and URLs are cleaned and bounded.** Invalid UTF-8 is
   replaced, control characters and bidirectional overrides are stored as
   visible `\xNN` / `\uNNNN` text, and a value over 8 KB is cut on a character
   boundary and ends `…[truncated]`. Detection still reads the whole value.
   Ordinary values, including right-to-left text, are stored exactly as
   before.
4. **On SQLite, `/timeline` and `/summary` bucket by day** and return
   `YYYY-MM-DD` dates. They returned the year as a number.
5. **On PostgreSQL, `/stats` works.** It returned an error.
6. **Slack alerts escape `&`, `<` and `>`**, so markup in a requested URL
   reaches the channel as text. An `&` in a URL now reads `&amp;` in the raw
   payload; Slack displays it as `&`.
7. **The CSV export follows RFC 4180.** Quotes are doubled and a backslash is
   an ordinary character. Spreadsheets read it as before; a script parsing it
   with PHP's `fgetcsv()` should pass `escape: ''`.
8. **`only_paths` also matches the decoded path**, as the router does. If you
   set it, a percent-encoded spelling of a listed route is now scanned too.
9. **API inputs are validated.** `keyword` accepts a string of up to 8,192
   characters; `ip`, `type`, `country` and `cloud_provider` up to 255; a
   false-positive `reason` up to 1,000. Anything else answers 422.
10. **More credential names are masked.** A listed `redact.fields` name also
    covers any name ending in `_<name>`, so `X-Partner-Api-Key`,
    `X-Vault-Token` and `stripe_secret` are stored as `[REDACTED]`. If you
    customised `fields`, the rule applies to your list too.
11. **The exports skip addresses you cleared.** Rows marked as false positives
    no longer produce bans or count toward `--min-hits`, and `whitelisted_ips`
    are never exported. Private and reserved addresses are still exported,
    now under a `# WARNING` comment.
12. **Queued alerts read the Slack webhook from config** when the job runs,
    rather than carrying it. Jobs already queued still work.
13. **`doctor` has two new warnings:** IP decisions behind `TrustProxies` at
    `*`, and, in production, retention switched off.
14. **`purge --days` must be a whole number, 0 or more**, and exits 1
    otherwise; it used to treat anything else as "delete everything". The
    scheduled purge needs `THREAT_DETECTION_RETENTION_DAYS` of 1 or more and
    schedules nothing otherwise — `doctor` fails until it is fixed.
15. **Probe levels are lower-cased**, and one that is not high, medium or low
    falls back to the pack level, then `default_level`, then `medium`.
16. **On memcached, the dedup cache key is hashed.** Other stores are
    unchanged.
17. **`enrich` retries addresses whose lookup failed**, rather than reusing
    the cached failure for seven days.
18. **The "exclusion rule deleted" log line** has a new `scope` field, and
    `path_pattern` is logged as stored rather than as `*` when empty.
19. **Nested credentials are masked in the url column** — `user[password]=`
    and the like, which were stored in cleartext there.
20. **A false positive on a row whose path was redacted answers 422**, since
    a rule built from a masked path could never match.
21. **Correlation lists are samples.** `attacking_ips` holds at most 50
    addresses and a cluster's `actors` at most 200; `unique_ips` and
    `actor_count` remain the exact totals.
22. **A non-numeric id on `/threats/{id}` and the write routes answers 404**
    instead of 500.
23. **Detection keeps running while the cache is down.** Expect repeated
    rows for one attack during an outage — dedup needs the cache — and one
    warning in the log saying so.
24. **With queued writes, a queue that cannot take a job is bypassed**: the
    rows are written directly, and one warning says so.
25. **A `ThreatDetected` or `DdosThresholdExceeded` listener that throws** is
    logged as an error; the detection is recorded regardless. Listeners that
    relied on an exception to stop the write — which was never documented —
    no longer can.
26. **A log channel that cannot be written no longer affects requests or
    detections.**
27. **The dashboard is styled again.** Its styles are served inline instead of
    by Tailwind's CDN script, which browsers have refused since 1.7.0.

### If you published the dashboard view

The dashboard now shows web attacks and AI-related threats in separate
sections, and is styled again: a layout published from 1.7 or 1.8 loads
Tailwind's CDN script with an integrity hash, which browsers refuse. A
published view keeps the old layout until you re-publish it:

```bash
php artisan vendor:publish --tag=threat-detection-views --force
```

### If you published the config

Nothing to do. The one option added inside an existing block,
`probe_tracking.ai_infrastructure`, is filled from the package when your file
lacks it, and nothing you wrote is changed. `doctor` now lists options your file
predates at any depth; re-publish or hand-merge to customise the new blocks.

### Turning on the new features

All optional, all independent, all off by default.

| Setting | What it does | Needs |
|---|---|---|
| `THREAT_DETECTION_AI_PROBES=true` | Probes for Ollama, OpenAI-compatible, MCP and agent-config paths, at `high` | Probe tracking on. Paths your app really serves are skipped; to see unrouted probes, use a fallback or catch-all route, or register the middleware globally |
| `THREAT_DETECTION_LLM_INJECTION=true` | Reports content written for an LLM to read, including invisible-Unicode instructions | — |
| `THREAT_DETECTION_SPOTLIGHT_EXPORTS=true` | Marks attacker-controlled CSV cells as untrusted for LLM triage | — |
| `THREAT_DETECTION_ACTOR_SIGNALS=true` | Records attempt-level evidence behind mutation chains, clusters and retry bursts | The migration: `php artisan vendor:publish --tag=threat-detection-migrations && php artisan migrate` |
| `THREAT_DETECTION_ACTOR_SCORE=true` | Ranks actors by accumulated behaviour | Actor signals, for the mutation and cadence terms |
| `THREAT_DETECTION_AI_GUARD=true` | Reads bot identity from `jayanta/laravel-ai-guard` | ai-guard 3.1 or later. No dependency either way |

`doctor` checks each one you switch on.

### API additions

All additive; existing requests return what they did.

- `/threats`, `/stats`, `/timeline`, `/top-ips` and `/by-country` accept
  `category=ai` or `category=traditional`.
- `/threats` rows carry `ai_family`.
- `GET /ai-threats` is new, behind the same read guard as every other GET.
- `correlation?type=` accepts `mutations`, `clusters`, `retries` and `actors`,
  and `type=all` gains `mutation_chains`, `payload_clusters`, `retry_bursts`
  and `risky_actors` — empty arrays while those features are off.

---

## 1.7.x → 1.8.0

A security release. **One step is required of everyone; the rest depend on what
you use.** No public signature changed and nothing needs re-publishing.

```bash
composer update jayanta/laravel-threat-detection
php artisan threat-detection:doctor
```

### 1. Purge `threat_logs` — it may contain passwords

**Required.** Before 1.8.0, any request that tripped a detection while also
carrying a password field stored that password in cleartext, for the whole
retention period. Upgrading stops new ones being written. **It does not remove
the ones already there.**

```bash
php artisan threat-detection:purge --days=0
```

Run it **after** `composer update`, not before. It deletes every row written before
the moment it runs; anything that lands afterwards — including a row written in the
same second, which the purge does not reach — comes from 1.8.0 and is already
masked. Purge first and cleartext rows keep arriving until you upgrade.

If you cannot lose the history, at minimum restrict who
can read it (step 2) and rotate credentials for accounts that signed in while the
package was active — administrators first. Details in the
[security advisory](https://github.com/jay123anta/laravel-threat-detection/security/advisories/GHSA-9jh8-pj82-6ccg).

### 2. Check who can read the API

Not new in 1.8.0, but it is what made step 1 serious. The API is on by default
and guarded only by `auth` — **any logged-in user**, not an administrator. If
your app has public sign-up, restrict it:

```env
THREAT_DETECTION_API_GUARD=role
THREAT_DETECTION_API_ROLE=admin
```

or set `THREAT_DETECTION_API=false` if you do not use it.

### 3. Session-authenticated writes now need a CSRF token

`POST …/threats/{id}/false-positive` and `DELETE …/exclusion-rules/{id}` answer
**419** without one when the request is authenticated by session cookie. `_token`,
`X-CSRF-TOKEN` and the encrypted `X-XSRF-TOKEN` are all accepted.

Nothing to do if you call them with a Sanctum or bearer token — a request with no
session is not asked for one — or if you only use the built-in dashboard, which
already sent it.

### 4. Geo enrichment is HTTPS, and fails loudly

The endpoint default is now `https://ip-api.com/json`, a failed lookup is never
retried over cleartext, and a run in which **every** lookup failed exits non-zero
instead of reporting success.

ip-api.com's free tier rejects HTTPS. If you relied on it, `threat-detection:enrich`
will now fail rather than quietly send your visitors' IP addresses unencrypted.
Point it at a provider you hold a key for, or set it back and accept the
disclosure:

```env
THREAT_DETECTION_GEO_ENDPOINT=http://ip-api.com/json
```

### 5. If retention is enabled, expect a backlog to be deleted

The scheduled purge has never actually run. It reached a confirmation prompt under
cron, read EOF, and cancelled — every night, exiting 0. Retention looked configured
and removed nothing. It now runs with `--no-interaction`, so **the first scheduled
run after upgrading deletes everything older than your retention period at once.**
On a large table that is one long delete; run it by hand at a quiet time if that
matters:

```bash
php artisan threat-detection:purge --days=90
```

### 6. `relaxed` mode now logs something

Its confidence floor was 40, which no single detection could reach, so the mode
silently discarded every attack that was not also announced by a scanner user
agent. It is 25. If you chose `relaxed` for the quiet, expect high-severity rows to
start appearing — those are detections you were not seeing, not new noise.

### 7. Exports are stricter

`export-blocklist` and `export-fail2ban` skip any row whose `ip_address` is not a
valid IP, and log each one they skip. On a healthy install that set is empty. If
you write your own rows to `threat_logs`, entries that were not addresses will
disappear from generated blocklists — which is the intent.

`export-fail2ban --jail` now refuses anything outside `[A-Za-z0-9_-]` and exits 1,
rather than interpolating it into a script you run as root.

### Nothing to do

- Credentials are masked by field name regardless of whether a pattern fired. The
  default list lives in code, so an already-published config is covered without
  re-publishing. Customise it with `redact.fields` — which **replaces** the
  default list rather than adding to it.
- API responses carry `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer`.
- `threat-detection:stats` says **Recorded Detections**, not "Total Threats". The
  numbers did not change; the label did, because a detection is written once per
  IP per type per five minutes and the old one invited reading it as attempt
  volume.
- A scanner hiding behind a browser user agent is now identified, and
  `max_detections_per_request` keeps the most severe matches rather than the first
  few. Both can only add rows.

---
## 1.6.x → 1.7.0

Three defaults changed and one behaviour tightened. Run this first — it reports
most of what follows:

```bash
composer update jayanta/laravel-threat-detection
php artisan threat-detection:doctor
```

### 1. Detected secrets are now redacted before storage

Values matched by a PII or credential pattern are masked in the stored payload
**and** URL. Previously a PAN, mobile number or password that tripped a pattern
was written to `threat_logs` verbatim.

Nothing to do unless you rely on full payloads for forensics:

```env
THREAT_DETECTION_REDACT=false
```

### 2. Disabling a detection now requires elevated access

`POST /threats/{id}/false-positive` and `DELETE /exclusion-rules/{id}` are
checked against a new `api.write_guard`, defaulting to `role`. Reading the log
and the dashboard are unaffected.

**If your user model has no `hasRole()`, the false-positive button will 403.**

```env
THREAT_DETECTION_API_WRITE_GUARD=auth   # or: none, to restore 1.6.x behaviour
```

### 3. Exclusion rules match labels exactly

A rule with `pattern_label` of `SQL` previously disabled every SQL pattern by
substring match. Matching is now exact.

Rules created through the dashboard's false-positive button always stored exact
labels and are unaffected. **Hand-inserted rows relying on partial matches will
stop excluding** — they fail toward re-enabling detection, so check
`threat_exclusion_rules` if you wrote any by hand.

### 4. Expect more entries, not fewer

Several patterns that never fired now do — the request path is scanned, custom
patterns no longer need an unrelated keyword present, and cloud-metadata SSRF is
detected regardless of field name.

If your app serves a bare `/admin`, `/test`, `/debug`, `/console`, `/backup` or
`/internal` route, each now logs a low-severity entry per IP every 5 minutes.
**Delete the pattern from your published `custom_patterns`** — do not add the
route to `skip_paths`, which stops scanning it entirely and would leave your
admin panel unmonitored.

### 5. Re-publish your config, or diff it

`mergeConfigFrom()` merges top-level keys only, so a published config wins
outright for every key it defines. A file published before v1.3.1 keeps its own
`custom_patterns` and `threat_levels` — meaning none of that release's pattern
or severity fixes have ever reached you.

```bash
cp config/threat-detection.php config/threat-detection.php.bak
php artisan vendor:publish --tag=threat-detection-config --force
# then re-apply your customisations
```

`threat-detection:doctor` reports exactly which options your file predates.

### 6. If your app is API-first

`api_route_filtering` suppresses low **and medium** severity on `/api/` routes
by default — which discards SSRF, directory traversal, LFI and open redirect
after detecting them. Long-standing behaviour, but worth revisiting:

```php
'api_route_filtering' => ['enabled' => true, 'suppress_levels' => ['low']],
```

---

## 1.5.x → 1.6.0

No action required. The shipped config maps the Aadhaar pattern to the
`verhoeff` validator, so 12-digit runs failing the checksum (order ids,
timestamps, barcodes) stop being logged as PII. Published configs are
unaffected — add the key yourself to opt in.

---

## 1.3.x → 1.4.0

**Minimum PHP is now 8.2.** Laravel 10 and 11 remain supported in
`composer.json`, but modern Composer refuses to install them because every
remaining release carries an unpatched advisory. If you are on PHP 8.1, stay on
v1.3.1.

---

## 1.1.x → 1.2.0

Run the new migration — confidence scoring added columns:

```bash
php artisan vendor:publish --tag=threat-detection-migrations
php artisan migrate
```

**Skipping this silently discards every detection.** The insert fails on the
missing `confidence_score` / `confidence_label` columns, the middleware swallows
the error to stay passive, and the dashboard simply looks empty.
