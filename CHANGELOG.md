# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

XCP Pulse collects logs from XCP-ng hosts and Xen Orchestra through the
[Xen Orchestra REST API](https://docs.xen-orchestra.com/restapi).

## [Unreleased]

### Fixed

- **The NBD Connection badge and a disabled host checkbox's reason text
  both wrapped badly on the Findings page.** The "NBD Connection"/"no NBD
  Connection" pill in the Pool networks and Interfaces read tables could
  break its own text onto two lines inside the rounded badge, and a host
  checkbox whose label wraps (e.g. "xcp-ng-host3 — no SSH key configured")
  had the checkbox vertically centered between the two lines instead of
  aligned with the first one. `.tag` now sets `white-space: nowrap` so the
  pill never splits its own text, and `.check` now aligns its checkbox to
  the top of its label (`align-items: flex-start`) instead of centering it
  against however many lines the label wraps to.
- **A NIC statistics run threw away every interface it read the moment it
  confirmed nothing was wrong, so a clean report showed nothing but "No
  findings" — no interface names, no link state, no counter values — making
  it indistinguishable from a check that had done nothing at all.** Reported
  directly, from a real clean run: the stored JSON showed only
  `"examined": 11` with an empty `findings` list, and the report had no way
  to answer "what are the NIC interfaces, are they up, are they connected, do
  they have errors" even though the hosts had genuinely been read.
  `job_nic_stats.run` now stores every physical interface actually read —
  host, interface, link state, and its checked error counters — on the
  report (`Report.interfaces`), rendered as a table on the Findings page and
  in the downloaded Markdown, whether or not anything was found wrong.
  Existing stored reports with no `interfaces` key still load, with an empty
  list, rather than raising.

  Link state (up/down, carrier, speed) was also simply never read at all —
  only `ethtool -S` counters were. The first version of this fix added it by
  extending the SSH-based host script, which turned out to be the wrong call:
  Xen Orchestra already has this data (the same `attached`/`carrier`/`speed`
  its own PIF status column shows), reachable right now through the REST API
  token already configured, needing no host script change and no redeploying
  anything. `xo_client.pifs` reads it from there instead; SSH stays only for
  the driver-level counters Xen Orchestra genuinely has no route for. Reusing
  Xen Orchestra's own PIF list this way also fixed a second, previously
  unnoticed bug for free: the interface list included every one of a host's
  per-VM virtual interfaces (`vifN.M`), because a vif passes the same
  `/sys/class/net/*/device` test the host script uses to find real hardware
  — the same test a physical NIC passes. Only Xen Orchestra's PIF list can
  actually tell the two apart, since the host has no way to know that about
  itself; `job_nic_stats._physical_only` now filters every vif out before
  either the findings or the interface list are built, so a vif's counters
  can no longer produce a "check the cable" finding that makes no sense for
  one. If Xen Orchestra's PIF list cannot be read on a given run, every
  interface just reports as "unknown" link state and nothing is filtered,
  rather than the whole run failing — the SSH-read counters are still real
  either way.
- **A single SSH key was shared across every host, so saving a second host's
  key silently destroyed the first host's stored key, and any one host's key
  being compromised would have reached every other host too.** The `ssh_connection`
  table held one row (`id = 1`) for the whole application; `docs/configuration.md`'s
  own setup steps told the operator to generate a *fresh* keypair on each
  host and paste it into the same single settings field, which meant the
  second host's save silently overwrote the first's row — reported directly:
  a host that tested working came back "failed" on retest with nothing
  changed, because a second host's key had since been saved over it. Migration
  11 rekeys `ssh_connection` by `host_id` (the existing single row is dropped,
  since nothing recorded which host it belonged to); `save_connection`,
  `get_connection`, `delete_connection`, `record_test_result` and
  `load_credentials` all now take a `host_id`, and a new `list_connections`
  returns every host's stored connection. Settings gained a host picker on
  the save form and a table listing every configured host instead of one
  status block; `job_nic_stats.run` now loads each host's own key inside its
  per-host loop, so a host with no key saved for it is recorded as
  unreachable rather than the whole run using the wrong key; the Findings
  page disables the checkbox for a host with no key configured, the same way
  it already does for a host with no address. `docs/configuration.md` and
  `docs/user-guide/settings.md` are corrected to say each host needs its own
  key, generated and saved separately, instead of one key reused everywhere.
- **Settings → Host SSH connection's "Test connection" could only ever reach
  the alphabetically first host in the stored inventory, with no way to point
  it at any other one.** Reported directly: adding a second host and testing
  the connection kept reaching the first host regardless, with nothing on the
  page saying that was by design rather than a bug. `settings_ssh_test` now
  takes an optional `host_id` and the page gained a host picker next to the
  button, defaulting to the same alphabetically-first host only when nothing
  is chosen. `_render` now also builds the host list once for the template
  rather than the test route being the only place that read it.
- **When no specific cause could be found, both the failed-backup and
  silent-fallback findings told the operator to go open the run in Xen
  Orchestra themselves** — precisely the "backup failed, go look in XO
  yourself" gap this whole feature exists to close, reproduced twice in the
  fallback path of the two functions built to close it. `findings._degraded_backups`'s
  generic fallback now says Xen Orchestra's own log names no reason and
  recommends the standard fix (a manual full backup, to reset the delta
  chain) instead of sending the operator away to investigate; `findings._failed_runs`'s
  fallback, used when a run's detail cannot even be read, now recommends
  collecting XO diagnostics (this project's own tool for archiving the full
  task tree) instead of Xen Orchestra's UI.
- **The silent-fallback finding told every operator to check NBD, even when
  the run never named NBD as the cause.** Only one real line
  (`"can't connect through NBD, ..."`) actually confirms that cause; the far
  more common line, `"can't compute delta ..., fall back to a full"` /
  `"Backup fell back to a full"`, says only that a delta could not be
  computed, for any reason Xen Orchestra did not name (a broken chain, a
  missing checkpoint, anything). Found while re-checking every real backup
  run on a live pool over 30 days: one VM ("XO-CE") had fallen back to full
  three separate times with no stated cause, completely unrelated to a
  one-time, confirmed NBD outage on the same job — and both were being told
  to "check NBD is enabled," which is wrong advice for the recurring one.
  `findings._degraded_backups` now only gives the NBD-specific action, and
  only mentions NBD at all, when the kept message actually names it;
  otherwise it says plainly that Xen Orchestra gave no reason, with no
  mention of NBD one way or the other.
- **A log findings run picked whichever matching line the tar bundle happened
  to yield last as its evidence, not the line that actually happened last.**
  A bundle's members are not read in chronological order — a rotated
  `xensource.log.2.gz` can land in the archive before or after the current
  `xensource.log` — so "last one read" and "most recent event" are different
  things. `collect_log_findings` now parses each matching line's own
  timestamp (`log_dates.parse_log_timestamp`) and only replaces the kept
  evidence when the new line's parsed time is actually later; a line whose
  timestamp cannot be parsed no longer overwrites a later, dated one.
- **The silent-fallback finding below bundled every distinct cause seen in
  the window into one job-level finding, so that finding's own displayed age
  was always the *most recent* cause's — an older, separate incident's real
  date was hidden a day behind the card's own timestamp.** Reported directly,
  against a real window with three degraded runs: a single VM's generic
  "Backup fell back to a full" (the two most recent runs) and a genuine,
  far more informative NBD outage naming the actual cause and affecting seven
  VMs (an older, separate run) ended up sharing one card dated by the newer
  problem, and — before that — the older outage was discarded from the
  evidence entirely in favour of whichever run happened to be newest. A date
  range's whole point is that everything inside it is reported, each dated by
  when it actually happened. `findings._degraded_backups` now reports each
  distinct cause as its **own finding**, with its own real timestamp — the
  same way `findings._classify_events` already treats a repeated message on
  two different objects as two findings rather than one — so it falls into
  the report's overall chronological order automatically, with no ordering
  logic of its own needed. Identical (VM, cause) repeats across separate runs
  still collapse into one finding with a run count.
- **The silent-fallback finding below only ever looked at a job's single
  latest run, so an earlier degraded run inside the chosen date range went
  unreported whenever a later run in that same range had failed outright.**
  Reported directly: a 24-hour window containing both an earlier run that
  quietly fell back to full and a later run that failed outright (a real host
  outage) showed only the failure — the degraded run was inside the window
  and simply never checked, because a failed latest run short-circuited the
  whole per-job check. A date range's entire point is that everything inside
  it gets reported, not just the newest thing. `findings._degraded_backups`
  now checks every `success` run in the window, not only the latest one, and
  groups by job the same way `_failed_runs` already does — one finding per
  job, counting every degraded run in range, evidenced by the most recent.
  Fixing this also surfaced a real detection gap: the fallback substring
  match looked only for present-tense "fall back", so a VM whose sole warning
  was the past-tense "Backup fell back to a full" summary line was silently
  never detected at all; `_fallback_vms` now matches both tenses.
- **A backup job that silently fell back from delta to full for every VM
  reported nothing at all.** Confirmed live: disabling NBD on the pool's
  network connection while leaving NBD enabled in the backup job forces every
  VM in that job to fall back, and Xen Orchestra still records the run as a
  plain `success` — invisible to the specific-cause lookups above, which only
  ever look at failed runs. Real data showed three related warning lines on
  each affected VM's task: a present-tense line naming no cause and carrying
  internal object references, a past-tense clean summary, and one line
  naming the actual cause (`"can't connect through NBD, fall back to stream
  export"`) that does **not** contain "fall back to a full" — so detection
  can't search for that specific phrase, only the broader "fall back"
  substring. New `findings._degraded_backups` checks each job's *latest* run
  only, and only when it succeeded (a failed latest run is already the
  finding above — one run should not become two), via new
  `findings._fallback_vms`, which names the affected VMs and prefers the
  NBD-specific line for the reason.
- **The previous entry's specific-cause lookup only covered a whole-job
  failure, not a per-VM one** — the far more common real shape. Confirmed live
  during an actual host outage on a job backing up 7 VMs: the API's detail
  tree for that run carries no top-level `result` at all (only a whole-job
  failure puts the reason there); instead each VM has its own task, and
  either that VM task itself is the deepest failure (its steps all succeeded;
  the error came from a XAPI call the VM task made directly, e.g.
  `VDI.get_nbd_info` against the offline host) or one of its steps failed
  instead (confirmed, same run: one VM's "snapshot" step failed with
  `SR_BACKEND_FAILURE_82` while the VM's own status cascaded up to "failure"
  too, with nothing informative of its own beyond that cascade). Every one of
  those 7 VMs previously fell back to the same bare "N run(s) ended 'failure'"
  text. `findings._detail_failure_cause` now also tries a new
  `findings._locate_backup_failure`, which walks the per-VM task tree,
  prefers a failing step over its failing parent, and names both the VM
  (`data.name_label`) and the specific step/reason.
- **A failed backup or restore job's finding just said "N run(s) ended
  'failure'"**, with no hint of why, even though Xen Orchestra's own API
  carries the actual reason. Reported from a real backup deliberately broken
  by disconnecting its remote: the Findings page said a run had failed
  without saying what "couldn't instantiate any remote" — the real cause —
  was, and only appeared by coincidence in an unrelated "Task failed" entry
  further down the same report. `findings._failed_runs` now fetches the most
  recent failing run's full detail tree and folds its specific message into
  the evidence (`findings.backup_failure_message`, reading `result.message`
  the same way the diagnostics card's own per-run headlines do — one
  implementation, not two that could disagree). A detail fetch that is
  refused, or a tree with no recognisable message shape, degrades to the
  original generic text rather than losing the finding.

### Added

- **Betas, and signed images.** A beta built from `dev` can be run with the
  image tag `:beta`, and shows its own version. From 0.10.0 on, `gh attestation
  verify` shows whether an image was built by this repository, and an image is
  published only after the tests and a scan for known holes passed. See
  [Upgrading](docs/installation.md#upgrading).

- **The Collect + Package card can now collect and package more than one
  host at once, and choose between a separate archive per host or one
  combined archive covering all of them.** Raised directly: a support ticket
  is usually about a pool-wide incident, not one host in isolation, and the
  card previously offered a single host dropdown — an operator diagnosing an
  incident across a pool had to run it once per host and remember to attach
  every resulting archive to the same ticket. The host picker is now a
  checkbox list (`host_ids`, replacing the single `host_id` field), and a
  new "one package per host" / "one combined package" choice
  (`combine`) decides what happens when more than one is ticked.
  Unticked, or with only one host ticked, behaves exactly as before.
  Ticked, every collection feeds into a single `support_package` job
  (`job_support_package._run_pool`, addressed by a new `source_job_ids`
  list param alongside the existing single-collection `source_job_id`) that
  bundles each host's own redacted bundle, redaction report, and NIC
  statistics report (when it has one) under that host's own name, plus one
  shared findings report and inventory — those already cover every host XCP
  Pulse can see, so there is nothing pool-specific to resolve per host
  there. The archive is named `<n>-host-support-package.tgz` and its
  manifest lists every included host under a new `hosts` array
  (`build_pool_manifest`), rather than the flat, single-host fields
  `build_manifest` writes. A combined package is never nested under any
  single collection's card (it was never built from just one) and appears
  in its own "Multi-host packages" section instead.

- **NIC statistics now also reports the pool's own network table — name,
  VLAN, MTU, "NBD Connection", locked, automatic — and cross-references each
  physical interface to the network it belongs to and whether NBD is enabled
  there.** Raised directly: a backup job silently falling back from delta to
  full while naming NBD in its log (`findings._degraded_backups`) already
  told the operator to go check NBD in Xen Orchestra's Network tab by hand;
  there was no way to see that setting inside XCP Pulse itself. `XoClient`
  gained a `Network` record and a `networks()` method reading `/networks`
  (`nbd` is XO's own field for what its UI calls "NBD Connection") — a
  network carries no VLAN field of its own, since every PIF on one network
  shares the same tag, so it is read off the first matching PIF found via a
  second, lighter `/pifs` read. `PifStatus` (from the existing `pifs()` call)
  gained `network_id` and `vlan`, letting `job_nic_stats._interface_records`
  name each read interface's network and NBD status. Both the pool network
  table (`Report.networks`) and the enriched interface table render on the
  Findings page and in the downloaded Markdown; a report stored before this
  feature existed still loads, with an empty network list.
- **The stored inventory (pools and hosts) now keeps itself current instead of
  only changing when an operator remembers to click Refresh.** Reported
  directly: a host added to a pool in Xen Orchestra was not appearing here,
  because the inventory was read exactly once, automatically, right after the
  connection was first saved — every refresh after that required a manual
  visit to the Jobs page. `job_inventory.ensure_fresh` now queues a refresh
  whenever none has ever run or the stored one is older than 15 minutes
  (`STALE_AFTER_SECONDS`), and is called from four places: on every login, from
  Collect and Findings right before they build a host picker out of the
  inventory, from the dashboard (replacing its old first-load-only check), and
  periodically from the job worker's own idle loop. `job_runner.py` gained a
  small, generic `register_periodic` — a list of `check(conn)` callbacks run on
  every idle tick — so it can drive this without importing `job_inventory` and
  breaking the rule that this file never imports a job body. A manual refresh
  from the Jobs page still exists for "I want it now."
- **A single, general-purpose SSH connection, kept separate from the Xen
  Orchestra one, lets XCP Pulse reach a host directly for whatever the XO API
  has no route for — NIC statistics (`ethtool -S` driver counters) is the
  first check built on it.** Xen Orchestra's RRD stats cover throughput, not
  per-driver error counts, and the collected `logs.tgz` bundle does not carry
  this either, so this is the one thing in the application that connects to a
  host at all rather than going through the XO API. XCP-ng's own
  documentation is explicit that dom0 user management is deprecated and
  nobody should log in to a host directly day to day, and that there is no
  lesser account than root to create — so this connects as root, the same
  account Xen Orchestra itself uses. The actual privilege limit is a
  forced-command **dispatcher script** installed on the host
  (`host-scripts/xcp-pulse-diag.sh`, documented in `docs/configuration.md`
  with the exact `authorized_keys` line to add): OpenSSH runs that script for
  any connection using the key, the script allowlists a fixed set of
  read-only check names and refuses anything else, never a shell — so adding
  a second check later means a new allowlist entry on the host, not a second
  root-capable key. This is deliberate: the key is pasted once, into a new
  **Settings → Host SSH connection** section, and reused by every check
  rather than one key per function. Stored encrypted
  (`app/ssh_connection.py`, the same AES-GCM-over-the-secret-key scheme as
  the Xen Orchestra token), never as a file path — this was a deliberate
  choice over reading a key off the data volume, to keep private key material
  out of the container's filesystem as well as out of the database in
  plaintext. A host's SSH key is trusted the first time it is connected to
  and then required to match on every later connection (`ssh_known_hosts`,
  trust-on-first-use, tracked in the database since this container has no
  meaningful `known_hosts` of its own) rather than either trusting blindly or
  needing host keys configured up front. Which interfaces NIC statistics
  reads is not configured anywhere — the dispatcher script discovers every
  interface with a real device behind it (`/sys/class/net/*/device`) on the
  host itself at read time, so there is no operator-typed list to keep in
  sync with whatever hardware is actually on a given host. **Test connection**
  sends the dispatcher script's own `ping` probe (`app.ssh_client.PING_CHECK`)
  rather than running NIC statistics itself, so testing the connection never
  depends on any specific check having anything configured. The schema picked
  up two follow-on migrations (7 → 8 → 9 → 10, never 7 → 8 edited in place)
  as this connection was generalized after a database had already applied the
  original NIC-statistics-only table names, so an existing install carries
  its saved key and known hosts forward rather than losing them.
  `findings.collect_nic_stat_findings` flags real error/drop counters —
  deliberately not `fdir_miss` or the `fcoe_*` counters, which are
  informational and were over 700,000 on a perfectly healthy interface in
  the real support case this was built from — at warning, with evidence that
  says plainly these are cumulative counts, not a live rate, so a nonzero
  value may already be resolved rather than reading as an active incident.
  A third card on the **Findings** page, **Read NIC statistics**, ticks which
  inventoried hosts to read and runs the job — the same `Report`/`Finding`
  shape as the other two findings sources, so it renders on the same page
  with the same severity summary, evidence and action text. `correlate_reports`
  now takes `other_label`/`api_label` and appends to `confirmed_by` instead of
  overwriting it, so the one API report can be correlated against both the
  log report and this new one without the second call erasing the first —
  a finding genuinely confirmed by both now says so. The per-host setup in
  `docs/configuration.md` had the operator run `ssh-keygen` to get a bare
  key pair, then separately hand-edit `authorized_keys` to prepend the
  `command="..."` restriction onto the pasted public key text — an editing
  step with nothing to check it against, on the one line that is this
  feature's entire security boundary. `ssh-keygen` now writes the key
  directly into `/root/.ssh`, and a `printf` right after it appends the
  fully-formed, already-restricted line straight to `authorized_keys` — no
  bare key, no line left to hand-edit.

- **A seventh log-finding rule detects NFS server timeouts** — the dom0
  kernel's own `nfs: server <ip> not responding, timed out` line, written to
  `messages`/`kern.log` whenever an NFS storage repository stops answering.
  Reported from a real production incident where two hosts in the same pool
  logged this against the same NFS server over an overlapping window;
  nothing in `LOG_FINDING_RULES` matched it, so a bundle already holding the
  evidence scanned clean. `findings.py` gains `SOURCE_LOGS_NFS`, correlated
  under the existing `storage` family so it lines up with a matching
  `SR_BACKEND_FAILURE` API finding rather than reading as unrelated. Reported
  at critical, with an action that tells the operator to check the NFS
  server itself first, then — since this tool cannot see below the host's
  own network stack — the path to it: switch port error/drop counters, a bad
  cable or transceiver, and the host's own NIC error counters.

- **A "Collect XO diagnostics" card on the Collect page** puts the previous
  entry's foundation to use: three checkboxes let an operator pull backup and
  restore run detail, XAPI tasks, and messages/alarms straight from the Xen
  Orchestra API, each into its own raw and redacted JSON artifact
  (`backup-restore-detail.json`, `xapi-tasks.json`, `messages-alarms.json`),
  plus a `diagnostics-report.json` recording what was read, the per-rule hit
  counts, and — reported from the same real run above — a `failures` list
  naming each failed backup/restore run's specific cause where the detail
  tree has one, rendered on the page the same way a Findings failure is.
  None of this is host- or pool-scoped — every source is instance-wide — so
  it lives as its own independent card here rather than a separate page or
  nav entry, and rather than nested inside the per-host collection form.
  Detail (`backup_log_detail`/`restore_log_detail`) is fetched for every
  enumerated backup and restore run in the window, not only failed ones:
  this is an archive feature, meant to hand Vates everything a support
  ticket needs, not a failures-only summary. One source failing never fails
  the run. Everything is masked with the redaction rules switched on,
  including account names — built fresh each run from a live
  `XoClient.users()` call via `redact.build_username_rule`, the first caller
  of that rule and of `redact_json`. Coverage of pools reached through an XO
  Proxy has not been verified against a real one, and the card says so.

- **Foundation for collecting raw diagnostics straight from Xen Orchestra's
  API** — backup/restore job detail, XAPI tasks, and messages/alarms — rather
  than only the per-host `logs.tgz` bundle. This lays the groundwork only;
  nothing user-visible ships yet. `XoClient` gained `backup_log_detail` and
  `restore_log_detail` (`/backup-logs/{id}` and `/restore-logs/{id}` — a
  different, hyphenated pair of routes from the flat-summary `/backup/logs`
  and `/restore/logs` already used, returning the full nested per-VM/per-disk
  task tree instead of just a pass/fail line) and `users` (`/users`, feeding
  the new redaction rule below). `redact.py` gained `redact_json`, which walks
  a parsed JSON value and masks only its string leaves — safer than running
  the existing line-based masking against an already-serialized JSON string,
  where a hit landing on a quote character could corrupt the document — and a
  new "username" redaction rule, which unlike every existing rule has no
  fixed pattern of its own (a username has no consistent shape to match): it
  ships as an inert placeholder (`pattern=None`, matching nothing) until
  `build_username_rule` compiles a real one from a live account list at
  collection time.

### Changed

- **The page menu is now always on screen, down the left side, instead of
  behind a "☰ Menu" dropdown in the top bar.** Every signed-in page carries
  the same list of pages at the far left, styled like the User manual's own
  page list, with the current page highlighted, and stays in view while the
  page scrolls. Page content starts right beside it rather than centring in
  the space left over, which on a wide window left a large gap between the
  two. Settings (admins only) and Change password / 2FA sit below a
  divider at the bottom of the list, as they did at the bottom of the
  dropdown. The top bar keeps only the signed-in username and Log out. The
  user guide's directions to "Change password / 2FA" and "Activity" now
  point at the side menu.
- **Pages used a fixed 900px-wide column regardless of window size, and every
  independent card on a page stacked one under the next even when there was
  plenty of width to put them side by side** — on a wide monitor this meant
  large empty margins either side of the content plus far more vertical
  scrolling than the page's content actually needed. The shared page
  container (`.wrap`) now runs up to 1600px wide, and a page's separate,
  same-level cards or lists — the Findings page's three "run this" panels and
  its finding lists, Collect's and Jobs' action panels and job history,
  Support package's collection list, Redaction's rule list and its
  preview/result pair, and the Change password / Two-factor pair on the
  Account page — tile into columns on a wide window instead of stacking
  regardless of the space available (new `.action-cards` and `.tile-grid`
  utility classes). Cards or tables that need their own full width (job
  detail cards' nested sub-lists, and every report table) were left stacked,
  since narrowing them would just push a wide table into its own internal
  scroll. The Findings page's three action cards were also reordered so all
  three sit together above their results, instead of a result card
  interrupting the run between the second and third. On the Dashboard, the
  Inventory host row's middle columns were capped to a maximum width instead
  of stretching to fill the wider container, which had been spreading a
  host's name, address and version far apart with no content between them.

  Some pages still didn't match the rest after this, so they were brought
  in line: links used the browser's default blue (purple once visited),
  nearly unreadable on the dark theme, and now use the accent colour the
  manual already did; URL and number fields (the Xen Orchestra address, SSH
  port, and Collect's retention limits) had no styling at all and rendered
  as bright white bars; a form's submit button was stretched across the
  whole card on Settings, Users, Account and Redaction, and now keeps its
  own width as it does elsewhere (Sign in stays full width); Support
  package's "When more than one host is ticked" choice drew the browser's
  default boxed border and now uses the same small heading as other form
  labels; and Settings' connection status and form, and the Users page's
  user list and Add a user form, now tile side by side like the Account
  page's pair, with a Test connection result shown full width above them.
  Settings' Test connection button also sat lower than Delete connection
  beside it; the SSH host picker and its Test connection button stacked on
  two lines with the Save SSH key form's first label pressed against them;
  and host names on Support package and the Findings page's NIC statistics
  card wrapped their address or "no SSH key configured" onto a second line
  in a narrow grid cell. Each now sits on one line.
- **A support package no longer leaves out a NIC statistics report it could
  have shipped.** The Support package job (`job_support_package.run`)
  assembles the redacted log bundle, findings, the redaction report and the
  inventory, and states in its own module docstring that it "never ships a
  gap it could have filled" — but a NIC statistics run for the packaged host
  was never included even when one already existed, so an operator who ran
  it to diagnose the same incident had to attach it to the ticket separately.
  This job never queues a NIC statistics run itself (it needs a per-host SSH
  key set up deliberately from the Findings page, so most collections will
  have none), but now looks for the most recent successful run whose
  `host_ids` includes the collection's own `host_id` and, when found, bundles
  its JSON and Markdown into the archive and records the run's job id on the
  manifest (`nic_stats_job_id`, `null` when none exists). A report for a
  different host is never included, since that would misrepresent whose
  hardware it describes.

## [0.9.1] - 2026-09-13

### Fixed

- **The ☰ Menu had no link to Update, Support package, or Activity**, left out
  when the top nav was collapsed into that dropdown (`a09cf3e`). That was an
  unrequested navigation decision, not something asked for, and it made all
  three invisible to anyone who didn't already know the URL — including
  self-update sitting available on a deployment that had it enabled. Added
  Update and Support package alongside Redaction, and Activity next to Jobs —
  all visible to every signed-in user, matching those routes' own access
  rules.

- **No `.env.example` existed for the `DOCKER_GID` variable `docker-compose.yml`'s
  `group_add` line needs**, even though `docker-compose.yml.example` and
  `docs/configuration.md` both document that a separate, literally-named `.env`
  file is required next to `docker-compose.yml` when self-update is enabled.
  Upgrading `xcp-pulse.env` to a new release's template did nothing for this —
  it's a different file with a different job — so a host that enabled
  self-update without ever being told to create `.env` hit
  `unable to find group : no matching entries in group file` on every
  `docker compose up -d`, with no committed template to copy from. Added
  `.env.example`, `docs/configuration.md` now points at it, and
  `docs/installation.md`'s troubleshooting section now has an entry matching
  the literal error text.

## [0.9.0] - 2026-09-13

### Fixed

- **"Test connection" decided whether a restricted account could download logs
  by reading `/acl-privileges`, which does not answer that question — it lists
  privileges already attached to existing roles on the instance, not what can
  be granted.** None of Xen Orchestra's built-in role templates carry
  `export:logs`, so every restricted account read back the same three actions
  (`read`, `allow-vm`, `*`) and was told log collection needed full host
  administration, in the UI and in the docs, regardless of what a custom role
  could actually be given. Verified wrong against a live instance: a
  restricted account holding only a custom role — created through
  `POST /rest/v0/acl-roles` and `POST /rest/v0/acl-privileges` with
  `export:logs` on host — was accepted immediately.

  `check_log_export` (`app/xo_client.py`) no longer reads that catalogue at
  all. It now asks the real question: a lightweight probe
  (`probe_log_export`) opens `/hosts/{id}/audit.txt` — the smaller of the two
  log routes, gated by the same privilege as `logs.tgz` — and reads only the
  status code, closing the connection before any body arrives. With no host
  visible yet to probe, it says so plainly ("not yet known", pointing at
  Refresh inventory) rather than reporting collection as unavailable. The now
  meaningless `grantable_host_actions()` and the `LogExportSupport.grantable`
  field it fed are removed.

  Corrected the docs and on-screen notes that reported this as a hard limit
  — [roadmap.md](docs/roadmap.md), [configuration.md](docs/configuration.md),
  [first-login.md](docs/user-guide/first-login.md), and the notes in
  [collect.html](app/templates/collect.html) and
  [settings.html](app/templates/settings.html) — to describe the actual fix
  (create a custom role, grant it `export:logs`, assign it) instead. Also
  clarified two things easy to conflate with this: an existing XO 5 ACL grants
  nothing here, since it's a separate system with no `export:logs` action to
  give in the first place; and XCP Pulse's admin/restricted detection reads
  only the XO account's own Administrator/User permission, unaffected by
  groups, ACLs or RBAC roles either way. No UI exists yet on either XO version
  to create the role — XO 5's ACLs page predates RBAC v2, and XO 6's own
  Roles/Groups pages currently redirect back to that same XO 5 page — so the
  fix is three REST API calls, now documented in
  [configuration.md](docs/configuration.md); nothing here needs to change
  once a Roles UI ships, since it would just be a different way of making
  the same calls.

### Removed

- **`docs/roadmap.md`.** It was a staged-development log for the pre-1.0
  build, tracking what had shipped and what was next by version number —
  useful while the feature set and configuration surface were still moving,
  redundant now that both have settled ahead of v1.0.0: this CHANGELOG already
  records what shipped when. Its one piece of durable reference content — the
  "Which Xen Orchestra account to use" section on `export:logs` and RBAC —
  moved into [configuration.md](docs/configuration.md), the permanent doc it
  was already being linked from, rather than being lost. Its "Not planned"
  list moved there too, as "What XCP Pulse will not do". Every reference to
  it — the README table, the dashboard's own "What is coming" panel (also
  removed, per Nick — it was explicitly kept until he said otherwise), on-screen
  error text, and docstrings in `app/docs_render.py`, `app/xo_client.py`,
  `app/job_runner.py`, `app/jobs.py`, `app/job_extract.py`, `app/update.py`,
  `SECURITY.md` and `docs/functions.md` — now points at
  [configuration.md](docs/configuration.md) or has been reworded to carry its
  own reasoning inline.

### Changed

- **Moved Dashboard, Collect, Findings, Jobs, Redaction and User manual off the
  top bar and into a single "☰ Menu" dropdown**, alongside Settings
  (admin-only, same guard as before) and Change password / 2FA. Dashboard was
  previously only reachable by clicking the "XCP Pulse" brand link; it's now
  also the first item in the menu. Support package, Activity and Update are
  dropped entirely from navigation — their routes and pages are unchanged,
  `/activity` and `/update` still work, just not linked anywhere. The top bar
  itself now holds only the brand, the Menu dropdown, the username and Log
  out. It's a plain `<details>`/`<summary>` element (`.account-menu` in
  [base.html](app/templates/base.html)) — this project has no client-side
  JavaScript and none was needed here.

  Change password and two-factor authentication, previously two separate
  pages (`/account/password` and `/account/totp`), are now one combined page
  at `GET /account` — a password-change form and the 2FA on/off panel stacked
  on the same screen. The old GET routes and their templates
  (`account_password.html`, `account_totp.html`) are removed; the `POST`
  endpoints they submitted to are unchanged. The multi-step TOTP setup and
  backup-codes pages still get their own screens, since that flow is
  inherently a QR code, a confirm step, and a one-time codes reveal.

### Fixed

- **The "Run update anyway" button on a dev build ran the real pull-and-recreate
  cycle from a single, unconfirmed click, and the button's own docstring said
  plainly that it does not preserve whatever dev-branch code is running —
  exactly what happened on a live dev container.** The mechanism itself was
  working as designed; what was missing was anything standing between an idle
  click and losing a running dev build. `GET /update/apply-anyway` now serves a
  confirmation page (`app/routes/update.py:apply_anyway_confirm`,
  `app/templates/update_confirm.html`) explaining what the button does before
  its own form can `POST` to the real route; the button on the Update page is
  now a link to that page instead of a form that submits directly. This app has
  no client-side JavaScript, so there was no existing confirm pattern to reuse
  (every other destructive action here, like the Jobs page's Delete, is also
  one click) — this introduces the pattern rather than following one.

  That confirmation page also exposed a real layout bug: `.row-actions` (the
  flex row every action-button pair sits in) had no `align-items`, so it
  defaulted to `stretch`. Every existing `.row-actions` row only ever held
  `<button>` elements of identical height, so stretch was invisible there —
  this was the first row to mix a `<button>` with an `<a class="btn">`
  ("Cancel", linking back to `/update`), and the anchor stretched to match its
  sibling's full row height instead of sizing to its own content, rendering as
  a visibly oversized, misaligned button next to "Yes, run it". Fixed with
  `align-items: center` on `.row-actions`, which changes nothing for any
  existing all-button row.

  Diagnosing this also exposed a real gap: this project already knew that
  Starlette's `StaticFiles` sends no `Cache-Control` header, and had worked
  around it with a `?v=<mtime>` token on the stylesheet URL — but the token
  alone only helps a browser that chooses to revalidate; with no
  `Cache-Control` at all, a browser is free to serve a cached copy of
  `style.css` from browser heuristics alone, indefinitely, surviving even a
  hard reload. A CSS fix could sit correct on disk, correct in the running
  container, and still never reach the screen it was meant to fix — which is
  exactly what happened testing the button above. `/static` is now served by
  `app/main.py:_CacheableStaticFiles`, which adds
  `Cache-Control: public, max-age=31536000, immutable` — safe specifically
  because the mtime token already makes the URL itself change the moment the
  file's bytes do, so the same URL never needs to resolve to two different
  versions of the file.

  Once the stale-cache issue was ruled out, one real visual defect remained on
  this confirmation page: "Cancel" used `.btn-quiet`, the small secondary-link
  size used for things like Delete and Download throughout the app, sitting
  next to "Yes, run it" at the larger `.btn-primary` size — correct by that
  convention everywhere else, but wrong here, where the two are an equally
  weighted either/or choice rather than a primary action with a minor link
  beside it. Added `.btn-secondary` (full `.btn-primary` size, bordered like
  `.btn-quiet` instead of filled) and used it for Cancel.

- **The Jobs page's meta-refresh tag never actually auto-refreshed anything: it
  sat inside `{% block content %}`, which renders into `<body>`, and a
  `<meta http-equiv="refresh">` outside `<head>` is invalid HTML that browsers
  ignore.** The identical bug was already fixed on the Update page by moving its
  tag into the `head_extra` block `base.html` defines inside `<head>`; the same
  fix is applied here. The existing regression test only checked that the tag's
  text appeared and disappeared with `any_active`, which can't tell "in `<head>`"
  from "in `<body>`" from "absent" — a new test on both pages now parses the
  response and asserts the tag is actually inside `<head>`, closing the gap that
  let both instances of this bug ship with a green suite.

- **The TLS certificate section on Settings had two problems: its upload
  fields were labelled "(PEM)" while their file pickers actually accepted
  `.crt` and `.cer` for the certificate and `.key` for the private key too,
  and its description text ("XCP Pulse is currently serving HTTPS with a
  self-signed certificate") stayed on screen verbatim after uploading a real
  one.** The labels now name the accepted extensions directly ("Certificate
  (.pem, .crt or .cer)", "Private key (.pem or .key, unencrypted)"). The
  description is replaced with a table read from the certificate actually
  installed — subject, whether it's self-signed or uploaded, and its expiry
  — via a new `app/tls.py:current_certificate_info`, so the page describes
  whatever nginx is really serving at the moment it's viewed rather than a
  claim that was only ever true before the first upload.

- **`app.state.db`'s lock only covered `execute()`, not the fetch that came
  after it, so the concurrent-access race it was meant to close could still
  corrupt a row.** `_LockedConnection` serialises `execute()` calls on the
  shared connection, but `execute()` returns a live `sqlite3.Cursor` tied to
  that same connection, and `fetchall()`/`fetchone()` step the connection's
  execution state exactly as `execute()` does. Releasing the lock as soon as
  `execute()` returned left every fetch free to interleave with another
  thread's statement on the same connection object — reproducing the
  original crash (`IndexError: tuple index out of range` reading a
  `sqlite3.Row` mid-corruption) intermittently under the test suite's own
  concurrency test. `execute()` and `executemany()` now return a
  `_LockedCursor` that holds the same lock for every fetch, not just for
  obtaining the cursor. Confirmed by running the regression test
  (`tests/test_db.py::test_the_wrapped_connection_never_corrupts_a_concurrent_read`)
  eight times back to back with no failures, plus the full suite.

### Added

- **Optional TOTP two-factor authentication, per user, with a QR code for
  setup.** Off by default, and each account turns it on for itself — a
  `/account/totp` page — rather than an instance-wide switch, since a login
  credential is each user's own to opt into, the same as their password.
  Setup (`/account/totp/setup`) generates a secret, shows a QR code for
  scanning into an authenticator app (Google Authenticator, Authy,
  1Password, etc.) alongside the secret as plain text for entering by hand,
  and only turns 2FA on once the user proves they can generate a matching
  code — at which point ten one-time backup codes are shown, once, for
  recovering access if the device is lost. The QR code is rendered entirely
  server-side as inline SVG (`app/totp.py`, using `segno`, a pure-Python,
  zero-dependency QR encoder newly added to `pyproject.toml`) — no image
  library, no client-side JavaScript (this app has none), and the
  `otpauth://` URI carrying the secret is never sent to any external
  service, only encoded directly into the SVG this process renders. The
  secret is stored encrypted at rest using the same AES-GCM-over-the-app-
  secret-key scheme as the Xen Orchestra token (`app/crypto.py`); backup
  codes are stored as salted hashes, never plaintext, and a used one is
  removed from the stored list so it cannot be replayed. Turning 2FA off
  requires the current password, the same bar as changing it. Admins get a
  separate recovery path on the Users page — turning off another user's 2FA
  with no code or password check — for someone who has lost both their
  device and all ten backup codes, the same role a password reset already
  plays for a lost password.

  The login flow (`app/routes/auth.py`) now branches on whether the account
  has 2FA on: a correct password alone no longer creates a session for such
  an account. Instead it sets a short-lived, narrowly-scoped signed cookie
  (5 minutes, path-restricted to `/login/2fa`) proving only that the
  password step just succeeded, and redirects to a new code-entry page that
  accepts either a live TOTP code or a backup code before a real session is
  created. Login throttling (`is_rate_limited`) applies to the code step the
  same as it does to the password step. Accounts without 2FA enrolled are
  unaffected — password alone still creates a session directly, exactly as
  before.

  Verified against a real QR decoder during development: the exact SVG this
  module renders was rasterized and scanned back with `zbar`, confirming the
  `otpauth://` payload round-trips correctly and the code is genuinely
  scannable, not just visually plausible.

- **Self-update: check for and apply new releases from a new Update page,
  opt-in and off by default.** `XCP_PULSE_ENABLE_SELF_UPDATE=false` is the
  default; turning it on alone changes nothing until the Docker socket is
  also mounted in, because applying an update needs it and it is effectively
  host root — the opposite of this project's normal footprint, so it stays a
  deliberate, separate step (see `docs/configuration.md`). Checking is
  independent of applying and needs no socket: a new `app/update.py`
  compares the digest GHCR's `latest` tag currently points at against the
  digest the running container was actually created from (read via the
  socket, when mounted — never trusted from a remembered value, so a manual
  `docker compose pull && up -d` on the host can't leave the app advertising
  an update that's already installed) and runs once at startup and once a
  day in the background. Applying pulls the new image and hands the restart
  to a throwaway container outside the compose project (`xcp_pulse_updater`)
  — this container cannot reliably recreate itself, since `docker compose up
  -d` would be killing the very process running it partway through. The
  *replacement* container confirms success on its own startup, since the
  process that started the update does not survive to see it finish; a
  recreation that never completes is reaped after 3 minutes with an error
  naming the manual command to finish the job. New page: **Update**
  (`/update`, admin and operator — keeping the app current is day-to-day
  running, not configuration, so it isn't folded into the admin-only
  Settings page), plus a dashboard banner when an update is available and
  self-update is on. The image now ships Docker's own `docker-ce-cli` and
  `docker-compose-plugin` (from `download.docker.com`, not Debian's older
  bundled `docker-compose`, which lacks the `env_file`/`format: raw` support
  `xcp-pulse.env` depends on) — client binaries only, present at no
  additional privilege since nothing in the image can reach a socket that
  isn't explicitly mounted in. Because this container runs as a non-root
  user, reaching the socket at all also needs the host's `docker` group
  joined via `group_add`, which needs its host-specific GID supplied through
  a genuinely bare `.env` file (kept separate from `xcp-pulse.env`
  specifically to avoid Compose's own `$`-interpolation mangling the Argon2
  hash inside it) — both spelled out in `docker-compose.yml.example` and
  `docs/configuration.md`. A locally built image (`docker-compose.dev.yml`)
  keeps the same `ghcr.io/...` tag the published image uses, so it gets a
  real, different digest the moment anything changes — including a change
  that's ahead of `:latest`, not behind it, which a bare digest comparison
  can't tell apart from genuinely being outdated. `XCP_PULSE_DEV_BUILD`, set
  only by that override's build arg, stops a dev build from ever reporting
  an update against itself; the Update page explains this and offers **Run
  update anyway**, which runs the real pull-and-restart cycle against the
  published image so the mechanism can still be watched end to end without
  the false claim.

- **Multiple user accounts, three roles, and an activity log — XCP Pulse is no
  longer a single shared login.** Before this, "who is logged in" was one
  username/password-hash pair read from `XCP_PULSE_ADMIN_USER` /
  `XCP_PULSE_ADMIN_PASSWORD_HASH`, checked against every login attempt with no
  concept of a second account. A new `users` table (migration 5) holds any
  number of accounts, each with a role — **admin** (everything, including
  user management, the Xen Orchestra connection, and redaction rules),
  **operator** (run collections, redactions, extractions and support
  packages; delete artifacts; view the activity log — everything short of
  changing settings), or **viewer** (read-only: dashboard, findings, jobs,
  activity log — and, deliberately, still able to download anything already
  stored, since reading a finished report or bundle isn't an action a
  read-only account should be blocked from). The
  two environment variables still work, but only as the seed for the very
  first admin account (`app/users.py:bootstrap_admin`, run once at startup);
  once any row exists in `users`, they are no longer read. A new **Users**
  page under Settings (admin-only) adds, disables, re-enables and changes the
  role of any account, and resets anyone's password without needing their
  current one; every signed-in user, regardless of role, can change their own
  password from a new `/account/password` page reachable from their name in
  the top bar — that one does require the current password. Disabling or
  deleting the last active admin is refused outright, so the app can never be
  left with no way to manage it. A new `activity_log` table and
  `app/activity.py:log_activity` record who did what and when — every login
  and logout, every settings change, every job started, downloaded or
  deleted, every user added, disabled or reset — shown on a new **Activity**
  page (admin and operator). Disabling a user takes effect immediately, not
  just on their next login: `get_session_user` now also checks the account
  behind an existing session cookie still exists and isn't disabled, closing
  what would otherwise be a live session outliving the account for up to
  `XCP_PULSE_SESSION_HOURS`. Every new-password field — adding a user,
  admin resetting someone's password, and self-service password change — now
  asks for it twice and rejects a mismatch before writing anything, and
  signing in to a disabled account with the correct password says so
  ("This account has been disabled.") instead of the generic wrong-password
  message; a wrong password against a disabled account still gets the
  generic message, so only someone who already knows the real password
  learns the account is disabled.

- **Built-in HTTPS, no reverse proxy required.** `XCP_PULSE_ENABLE_HTTPS`
  (off by default) bundles a small `nginx-light` into the image to terminate
  TLS in front of uvicorn, rather than uvicorn holding the port directly.
  `docker/entrypoint.sh` decides which of the two actually runs; when it's
  nginx, uvicorn moves to `127.0.0.1:8081` and nginx alone holds `8080`
  (redirects every request to HTTPS, so an old bookmark still lands) and
  `8443` (terminates TLS, proxies to uvicorn) — `docker/nginx.conf` is the
  whole config. On first start with no certificate at `<data_dir>/tls/`, the
  entrypoint generates a self-signed one with `openssl`; a new **TLS
  certificate** section in Settings (visible only when built-in HTTPS is on)
  lets an operator upload their own instead — `app/tls.py` checks the
  uploaded cert and key are a valid, matching, unexpired PEM pair before
  writing them and sending nginx's master process `SIGHUP` to reload, which
  re-reads the certificate without dropping an in-flight request or needing
  a restart. Both HTTPS ports are unprivileged, so nginx runs as the same
  non-root `pulse` user as uvicorn throughout — no root-then-drop-privileges
  start, and none of nginx's own state (logs, pid, temp directories) touches
  its usual root-owned defaults, all of it redirected under `/tmp/nginx`
  instead. `XCP_PULSE_ENABLE_HTTPS=true` also implies `XCP_PULSE_HTTPS`'s
  Secure cookie flag automatically, since nginx terminating TLS right there
  means XCP Pulse always knows the browser is on HTTPS without being told
  separately — `XCP_PULSE_HTTPS` remains for the different case of an
  external reverse proxy. The container healthcheck checks nginx itself
  (over HTTPS, with certificate verification disabled — it runs inside the
  same container as the certificate it would otherwise have to trust) when
  built-in HTTPS is on, rather than only uvicorn behind it, so a wedged
  nginx with a live uvicorn does not report healthy. `installation.md` gained
  worked examples for the alternative — fronting XCP Pulse with
  nginx-proxy-manager, Caddy or Traefik instead — since that gap existed even
  though the underlying `XCP_PULSE_HTTPS` cookie mechanism already worked.

- **A User manual (`/help`) renders how to use XCP Pulse inside the app**, so
  it can be read without leaving XCP Pulse or checking out the repo: a new
  `docs/user-guide/` — one page per feature area (first login and connecting
  to Xen Orchestra, Dashboard, Collect, Redaction, Jobs, Findings, Support
  package, Date ranges, Settings), collapsible as a "User guide" group in the
  sidebar — plus Installation, Configuration and Architecture as top-level
  entries, the three GitHub docs still useful to a user rather than a
  contributor. `README.md` and `docs/functions.md` are deliberately not
  rendered here — a contributor reference and the project's public face,
  not part of using the app — and `docs/roadmap.md` never was, since it
  documents the roadmap process itself. Every page under `docs/user-guide/`
  exists only to be rendered in-app: none of it is linked from README's own
  docs table or part of the GitHub-facing doc set. A new `app/docs_render.py`
  reads and renders these once per process (they ship inside the image now —
  the Dockerfile previously copied neither `docs/` nor `README.md` into the
  runtime stage, only the build stage, so this is also the fix that makes
  "docs match the version you are running" actually true), using the new
  `markdown` dependency plus a small pass of its own: GitHub's
  `[!NOTE]`/`[!WARNING]` callout syntax becomes a styled block (plain
  Markdown treats it as an ordinary blockquote), the
  `[← back to the README]` line each mirrored page opens with is dropped in
  favour of the sidebar that replaces it, and `.md` links are rewritten — to
  another rendered page's `/help/<slug>` route if this module renders it, or
  to an absolute GitHub URL (opened in a new tab) if it does not, since a
  relative link such as `docs/functions.md` or `docs/roadmap.md` would 404
  served from a UI route instead of from its real location on GitHub. A
  search box does a case-insensitive substring scan across all pages with a
  snippet per match. Served under `/help` rather than the more obvious
  `/docs`, because FastAPI reserves `/docs` for its own auto-generated API
  documentation, which this app deliberately disables since it sits in front
  of credentials; a route at that path would have silently un-disabled it in
  effect. The nav link reads "User manual".

- **CI now scans the built Docker image for known vulnerabilities with
  [Trivy](https://github.com/aquasecurity/trivy) on every push and pull
  request**, failing the build on any HIGH or CRITICAL finding with a fix
  available (`ignore-unfixed: true`, since there's nothing to act on for one
  that isn't). This is the automated version of the manual CVE sweep that
  produced `7f5360d` (upgrading base-OS packages during the image build): the
  same class of finding is now caught continuously instead of by hand.
  Accepted exceptions, if any are ever needed, go in `.trivyignore` with a
  comment explaining why. See the new CI job in
  [ci.yml](.github/workflows/ci.yml).

## [0.8.0] - 2026-09-12

### Added

- **Date ranges narrow what a collection, extraction, findings run or support
  package keeps and reports, instead of always covering the whole bundle or
  the last 30 days.** A date-range picker — presets for the last 24 hours, 7
  days, 30 days, since the last reboot, or a custom start/end — now appears on
  the Collect page (both when collecting and when extracting from an
  existing collection), the Findings page (both the API run and the log
  analysis), and the Support package page (both "Collect + Package" and
  "Package this collection"). Xen Orchestra's own routes still have no date
  filter of any kind, so the first download of a bundle is unchanged — a range
  only affects what gets kept and shown afterwards, exactly as the roadmap
  describes. A rotated log file outside the window is skipped by its
  modification time before it is ever read; a file that straddles the window
  edge (the current, unrotated log) has its individual lines filtered by a
  best-effort timestamp parser covering XAPI's own log format and classic
  syslog — a line whose timestamp cannot be parsed is always kept, never
  silently dropped. On the Collect page, a date range applies whether or not
  any log categories are ticked: with none ticked, it queues an extraction of
  every category narrowed to that window (the same shape a date range takes
  on the Support package page), so narrowing by date doesn't also require
  picking categories by hand; picking categories still works as before, with
  the range applied to whichever ones are ticked. A date range on the API
  findings run replaces the fixed "last 30 days" window with an explicit
  start and/or end; on the log findings analysis it narrows which lines can
  raise a finding the same best-effort way extraction does. A date range on
  the Support package page ships a date-filtered log bundle in place of the
  full redacted copy, and narrows the findings packaged alongside it to
  match.

- **Redaction can now happen on demand instead of only at collection time.**
  A collection always redacted immediately, using whichever rules happened to
  be switched on at that moment — changing a rule afterwards meant collecting
  the whole bundle again. The Collect page now has a "Redact using the rules
  switched on in Redaction" checkbox, ticked by default, next to the existing
  audit-trail checkbox; unticking it stores the raw bundle only, with no
  redacted copy and no report. A collection card with no report shows a
  warning that the bundle is unmasked and a "Redact now" button that runs the
  existing "Redact a stored file" job against it — the same job the Jobs page
  has offered since v0.5.2, now also reachable from Collect and from a fresh
  collection queued raw-only. A support package built from a raw-only
  collection queues that redaction as part of its own job chain rather than
  failing, the same way it already fills in a missing findings run or
  inventory refresh — and reuses an earlier redaction of the same bundle
  rather than repeating it, so packaging the same raw-only collection twice
  does not silently redact a 433 MB bundle a second time. Pressing "Redact
  now" on the Collect page itself now updates that same collection's card
  once the redaction finishes — its report and redacted copy are produced by
  a separate job, so the card's own report and file lookups now check for
  that job's output the same rules-aware way, instead of reading "not
  redacted" forever after it plainly had been.

### Changed

- **The container image's internals were undocumented.** The Dockerfile pins
  `python:3.14-slim`, which currently resolves to Debian 13 (trixie), but
  nothing in the docs said so, so there was no way to check compatibility with
  that base without pulling the image and running `cat /etc/os-release`
  yourself. It also runs as a non-root user, strips pip/setuptools/wheel from
  the final image so it cannot install packages at runtime, stores all state
  under the `/data` volume, and serves on port 8080 with a `/healthz`
  healthcheck — none of which was written down anywhere either.
  `docs/architecture.md` now states all of this under "Shape", and notes that
  the base image tag floats with upstream so the exact Debian point release
  isn't pinned by this project.

### Fixed

- **The published image carried dozens of known CVEs in Debian base-OS
  packages, including several critical ones in `perl-base` (arbitrary Perl
  execution via a crafted `Archive::Tar` symlink or output glob, among
  others).** The Dockerfile never runs `apt-get` — `python:3.14-slim` is used
  as-is — so the image only picked up Debian's security point-release fixes
  whenever Docker Hub happened to refresh that tag, which could lag well
  behind Debian's own patches. Both build stages now run
  `apt-get update && apt-get upgrade -y` right after `FROM`, so every build
  pulls the latest point release for the base OS regardless of tag timing.
  This alone moves `perl-base` to `5.40.1-6+deb13u1`, `libc6`/`libc-bin` to
  `2.41-12+deb13u4`, `libpcre2-8-0` to `10.46-1~deb13u2`, `libsqlite3-0` to
  `3.46.1-7+deb13u2`, and `gzip` to `1.13-1+deb13u1` in a rebuilt image.

- **A concurrent request could crash any page reading jobs or artifacts.**
  FastAPI runs synchronous routes in a thread pool, and every request read and
  wrote through the one connection stored in `app.state.db` — so that
  connection was called from whichever thread happened to be serving a given
  request, several at once under load. `check_same_thread=False` only
  disables Python's same-thread assertion; it does not make SQLite's C-level
  connection object safe for concurrent statement execution, and two requests
  landing at the same instant could interleave cursor state on the shared
  connection. Reproduced live: extracting log categories right after a
  collection (one background job, one page poll, close together) turned
  `GET /jobs` into a 500 with `IndexError: tuple index out of range` reading
  back a `sqlite3.Row`, while the underlying data was intact — a second,
  uncontended request for the same page worked. `app.state.db` is now wrapped
  in a lock that serialises every call, transparently to every existing call
  site; the background job worker keeps its own separate, single-threaded
  connection and was never part of this race.

## [0.7.1] - 2026-09-11

### Fixed

- **The log bundle picker on the Findings page could not tell two collections
  of the same host apart.** Repeated collections of one host all produce a
  file named identically (e.g. `xcp-ng-host1-logs.tgz`), and the dropdown's
  option label was just that name and its size — with sizes often
  coincidentally equal too, there was nothing on screen to say which bundle a
  given entry actually was, or when it had been collected. Each option now
  also shows how long ago that collection ran, using the same `age` filter
  already used elsewhere on this page.

- **Correlating API and log findings could confirm two unrelated incidents
  weeks apart, because a log finding never carries its own timestamp.**
  `correlate_reports`'s time-window check only ran when both the API and log
  finding had an `at` value, but `collect_log_findings` never sets one — a log
  line rarely carries a timestamp the collector can parse — so every log
  finding had `at=None` and the window check was silently skipped for all of
  them. A same-family match (e.g. two "storage" findings) was confirmed
  regardless of how far apart in time they actually happened. It now falls
  back to the log report's own `created_at` — when the bundle was scanned —
  for a log finding with no timestamp of its own, so a log bundle collected
  hours or weeks away from an API findings run is compared on when it was
  read, not treated as a free match.

- **Extracting selected log categories dropped every directory from the
  output archive**, even when a directory itself belonged to a selected
  category (e.g. `blktap/` under "storage"). `job_extract`'s member filter
  rejected any non-file tar member outright before it was ever classified,
  contradicting `_redact_tarball`'s own documented contract that a directory
  entry is offered to the filter so a category match can keep it. Extracted
  archives now keep the same folder layout as the full bundle for any
  directory whose canonical name matches one of the selected categories'
  directory-style prefixes.

- **A job's live progress text mangled filenames containing four or more
  digits.** The `counts_in` template filter that adds thousands separators to
  a stored progress line (e.g. "3,477,921 line(s)") also matched digits inside
  a scanned file's own name — `collect_log_findings` reports progress as
  "Scanning {member.name}" — so a bundle member like `sa20250911` rendered as
  "Scanning var/log/sa/sa20,250,911" while a log-findings job was running. The
  filter now leaves a digit run alone when it is glued to a letter on either
  side, since that makes it part of a filename rather than a standalone count.

- **Building a support package could queue a second findings run or inventory
  refresh behind one already in progress**, doubling XO API load and running
  two findings scans concurrently. `_busy()` on the Support Package page only
  checked for an active collection or package job, not the findings and
  inventory jobs `_enqueue_chain` also queues as part of the same chain — so a
  findings run started from the Findings page, or an inventory refresh from
  the dashboard, was invisible to it. It now checks all four job kinds before
  starting a package chain.

- **Cross-source correlation between the API and log findings reports only
  matched by re-scanning each finding's title and evidence for a fixed set of
  keywords**, so two findings raised by rules that plainly detect the same
  condition could fail to correlate if neither one's wording happened to
  contain one of those keywords. `Finding` now carries an optional `family`
  set directly by the rule that raised it — every `LOG_FINDING_RULES` entry,
  and the API message names with a clear log-side counterpart (HA, storage,
  multipath) — and `correlate_reports` uses that tag when present, falling
  back to the keyword scan only for findings with no tag (a report stored
  before this field existed, or an API source with no log-side counterpart,
  like a licence expiring).

### Changed

- **The "last successful inventory" lookup used by the Collect, Support
  Package and API-findings pages is now one function**
  (`job_inventory.known_inventory`) instead of three identical private copies
  in `routes/collect.py`, `job_findings.py` and `routes/support_package.py`.
  One of those copies' own docstring already said it was "deliberately the
  same reader" as another — this makes that literally true, so a future change
  to how a missing or failed inventory job is handled can no longer be applied
  to two of the three call sites and missed on the third.

## [0.7.0] - 2026-09-11

### Added

- **Vates support package.** A new `/support-package` page assembles one
  `.tgz` to attach to a support ticket — the redacted log bundle, findings in
  Markdown and JSON, the redaction report, the inventory, and a manifest
  listing what's inside and what was masked — instead of an operator
  downloading each of those separately. Two ways to start one: **Package** an
  already-stored collection, or **Collect + Package** a host with nothing
  stored yet.

  A package never ships with a gap it could have filled itself: building one
  always queues a fresh `api_findings` run and a fresh `refresh_inventory`
  alongside the collection, rather than reusing whatever last happened to be
  stored. The new `support_package` job cannot enqueue those and wait on them
  itself — the queue is strict FIFO with a single worker thread, so a job
  waiting on another it enqueued would deadlock forever — so the chain is
  built by the route instead, the same way `job_extract` already chains an
  extraction behind a fresh collection: every job it depends on is queued
  first, addressed by `source_job_id`/`findings_job_id`/`inventory_job_id`
  rather than an artifact id that does not exist yet, and resolved once the
  package job is actually claimed. The manifest's masked-rules list is read
  straight from the redaction report packaged beside it, so the two can never
  disagree about what was redacted.

  The page itself shows progress throughout the chain, not only once a
  package job exists: a collection just started by Collect + Package gets its
  own progress bar, elapsed-time counter and cancel button on the page (not
  only on Jobs), and the page's auto-refresh now also checks for an active
  collection or a running findings/inventory job, not only an active
  `support_package` job — reported from a real screenshot where pressing
  Collect + Package showed nothing moving on this page at all while the
  collection was visibly running on Jobs, and a second screenshot where the
  progress bar moved but no elapsed-time counter did, unlike the same
  collection on the Collect page.

  A finished package also no longer disappears from the page when its source
  collection is deleted from the Collect page — that page has no idea support
  packages exist and will happily remove a collection with a finished package
  still nested under it. The archive itself does not need the raw collection
  any more, so it stays on disk and downloadable either way; it now stays
  listed too, under a new "Built from a since-deleted collection" section.

- **Extract individual log categories from a collected bundle.** Xen
  Orchestra's `logs.tgz` accepts no category filter and no date range — it is
  `xen-bugtool`'s whole `/var/log`, 609 files on a real host measured
  2026-09-11 — so a request for "just the storage logs" can only be answered
  locally, against a bundle already on the data volume. A new
  `extract_categories` job reuses `job_collect`'s tarball repack loop (via a
  new `member_filter` parameter, rather than a second copy of the
  streaming/salvage/masking logic) to pull only matching members into one
  combined archive, masked with whichever redaction rules are active at the
  moment the extraction runs — there is no separate rule choice for an
  extraction; changing what gets masked means changing the rules on the
  Redaction page first, then extracting.

  Every real file in the measured bundle classifies into one of ten
  categories (XAPI, storage, audit, security, kernel, system, high
  availability, xenstore, RRD plugins, network) in the new
  `app/log_categories.py`; anything not seen in that measurement falls into
  System rather than being dropped from an extraction silently. Rotated
  history is opt-in, the same choice the audit trail already makes — current
  logs only unless asked for.

  Two ways to start one: tick categories on the Collect form before starting
  a collection, which queues the extraction right behind it against the
  bundle just downloaded (no second transfer — the extraction is queued by
  the collection's job id, since its bundle does not exist yet, and resolved
  once the collection has actually finished); or tick them against any
  already-stored collection's raw bundle on the Collect page. An extraction
  is its own job with its own downloadable report, deletable independently of
  the collection it came from, and is refused against a redacted copy or
  anything that is not a collection's raw bundle.

- **Findings from collected logs.** The Findings page can analyze a stored
  `*-logs.tgz` bundle without downloading it again. The background job checks
  for storage failures, multipath path failures, XAPI exceptions, and HA
  fencing or heartbeat failures, groups repeated matches by condition, masks
  evidence with the active redaction rules, and stores JSON and Markdown
  reports as downloadable artifacts. The page refreshes while the job runs.
  Both this run and the API findings run now render the same server-side
  progress bar and step text `jobs.html` and `collect.html` already use, in
  place of a bare "Running…" — the Findings page was the one long-job page
  that had never gotten it. `collect_log_findings` previously only reported
  10 → 90 → 100 for a whole-tar pass, which would have made the bar jump
  rather than move; it now takes a `progress` callback and reports roughly
  once per archive member, driven off bytes consumed against the bundle's
  file size, which also makes a long log scan cancellable like the API
  findings job already is.

  A bundle that arrives truncated — measured against a real download cut
  short by the same Nginx Proxy Manager issue the redacted repack already
  salvages — used to fail the analysis outright on the `EOFError` its last
  few missing bytes raised, discarding findings read from every log file
  before the break. The scan now reads the archive in streaming order rather
  than seeking, the same reasoning the repack follows, and keeps what it read
  when the stream ends early: the report is marked as ending early and both
  the page and the Markdown copy say so, rather than losing an analysis of a
  464 MB bundle to its last few bytes. An archive that cannot be read at all
  still fails the job.

- **Two more log sources, and correlation between the API and log reports.**
  Log findings now also cover the kernel out-of-memory killer and NTP/chrony
  clock sync failures, alongside the existing storage, multipath, XAPI and HA
  rules — six local sources in total. These were named in the roadmap as
  remaining work when log findings first shipped and had no rule at all until
  now.

  The API findings report and the log findings report are two independent
  runs, often taken hours apart, and previously had no way to say when they
  described the same incident. A new `correlate_reports` pass runs whenever
  the Findings page renders both: it matches findings by condition family — HA,
  storage, XAPI, clock skew, multipath, detected from title and evidence text —
  and, when both findings carry a timestamp, requires them within an hour of
  each other. A match marks each finding as confirmed by the other with a small
  badge, so an HA fencing event that shows up in both an XO message and a host
  log reads as one incident rather than two unrelated findings on two pages.

  With both gaps closed, findings from the API and findings from collected
  logs are built and complete. The dashboard's roadmap panel and
  `docs/roadmap.md` now say so instead of "in progress" — neither is marked
  shipped or given a version number yet, since that is a release decision.

- **Status panels on the dashboard.** Beneath the inventory, four panels report
  the state of what has been built: the severity counts from the latest findings
  report, how many redaction rules are switched off, how much the data volume is
  holding and what the next cleanup would free, and the last five jobs with their
  outcome. Each reads the same stored result the owning page renders, so the
  dashboard cannot disagree with Findings, Redaction, Collect or Jobs, and none
  of it calls Xen Orchestra.

  The panels are summaries with a link, not second copies of those pages. A
  feature earns a panel only when it changes whether an operator has to act — a
  findings run with unread sources, masking that was partly off, a failed
  collection — which is why having a page is not on its own a reason to appear
  here.

- **Findings from the Xen Orchestra API.** A new **Findings** page and
  background job read seven API routes — XAPI messages, alarms, tasks, missing
  patches per pool, backup runs, restore runs and the pool dashboard — and turn
  what they report into findings, each with a severity, a title, the evidence
  behind it, a suggested action and the source it came from. It downloads
  nothing and needs no `export:logs` privilege, so it answers "is anything
  wrong?" in a second or two rather than the two minutes a log collection
  takes.

  Repeated events are grouped into one finding with a count and the most recent
  occurrence's evidence, since four messages about one storage repository are
  one problem that happened four times. Routine VM lifecycle events are dropped:
  measured on a live pool, `VM_SNAPSHOTTED`, `VM_STARTED`, `VM_SHUTDOWN` and
  `VM_MIGRATED` were 3,381 of 3,472 messages, and a report including them buries
  everything worth reading. Failed logins are dropped from the task source for
  the same reason — 13 of 16 task failures on that pool were bad passwords,
  which say nothing about the pool.

  One source failing never fails the run: a restricted account is refused the
  pool dashboard and can still read messages and tasks, so each source is tried
  and a refusal is recorded against it with its reason. A source that was
  refused is shown as **not read** rather than as clean, because an XOA without
  a support subscription cannot list patches, and reporting that as "no missing
  patches" would be a false statement about the pool.

  **The Markdown report is plain ASCII.** An em dash is three UTF-8 bytes, and
  anything opening the file as Latin-1 renders it as `â` — which happened to a
  real downloaded report even though the file on disk was valid UTF-8 and the
  download header said `charset=utf-8`. A report is emailed, pasted into
  ticketing systems and opened by other people's tools, so it now emits nothing
  that can break that way, and a test holds the whole generated document to
  ASCII.

  The sources table says **where each source comes from** and **what it holds**.
  Xen Orchestra serves all seven routes but originates only three of them — the
  rest it relays from the XCP-ng hosts — and which it is decides where to go to
  act on a finding: a XAPI message means log in to the host, a failed task means
  look in Xen Orchestra. A count of zero is written as what was checked rather
  than as a bare `0`, because "no alarms exist" and "nothing was examined" are
  different facts that a zero cannot tell apart; the patch check names the pools
  it asked, since "none missing" is its answer rather than an absence of data.

  Evidence is masked with the redaction rules switched on at the time, through
  the same `redact_line` a collected bundle uses, and the report **names any
  rule that was switched off** — on the page, above the findings, and in the
  Markdown before the first one. An unmasked value and a value no rule ever
  looked for read identically, so a report that does not say which rules were
  off cannot be judged safe to send. XO task properties carry
  usernames and the caller's IP address, so only the task's name and its failure
  message are read out of one. The report is stored as two artifacts — JSON,
  which the page renders, and Markdown, which is what goes into a support
  ticket — both downloadable from the page.

### Fixed

- **The in-app truncated-download message now points at a doc recording this
  as a known, unsolved bug**, rather than only saying "usually a reverse proxy
  in front of Xen Orchestra." `docs/installation.md` now has "Xen Orchestra
  behind a reverse proxy (known bug, unsolved)", documenting an investigation
  against a real Nginx Proxy Manager deployment — recorded so someone with
  more insight into Nginx/httpx internals, or a setup where it reproduces more
  cleanly, has a starting point. Neither of the two things tried fixed it:
  XCP-ng's log bundle is built on the fly, so XO serves it as
  `Transfer-Encoding: chunked` with no `Content-Length`, and on the tested
  deployment the proxy's connection to XO intermittently closed before the
  final chunk arrived — observed directly as `httpx.RemoteProtocolError: peer
  closed connection without sending complete message body`. **Proxy
  configuration** (`proxy_buffering off`, `proxy_set_header Connection ""`,
  and related directives) reduced how often it happened but did not eliminate
  it — identical code and configuration, run twice in a row, produced one
  complete download and one truncated at the same byte offset every earlier
  attempt had also stopped at. **Suppressing `httpx`'s default
  `Accept-Encoding: gzip, deflate` header** (it was asking the proxy to
  transport-encode an already-gzipped file) also only reduced the frequency,
  confirmed by the same back-to-back test, and was not implemented in the
  codebase since it does not actually fix anything. `proxy_http_version 1.1;`
  — which looks like the obvious next thing to try alongside `Connection ""`
  — is documented as something that broke the proxy outright on the
  deployment it was tested against, for a reason not understood. The honest
  advice recorded is to retry a collection that reports "the bundle ends
  early," not that the problem is solved.

- **The Xen Orchestra event routes are bounded by a time filter, not by
  `limit`.** Measured against XO CE: `limit` is applied to the *oldest* records
  rather than the newest, so asking `/messages` for 2,000 of a pool's 3,472 rows
  returned everything from the first month and nothing from the last — hiding
  every recent event behind a parameter that looked like it was working.
  `sort` and `order` are accepted and silently ignored. The window is now
  expressed as a `filter`, which XO applies server-side, so the response shrinks
  with the window instead of growing with pool age. The filter is built in one
  place because the two timestamp scales differ — XAPI messages and alarms carry
  seconds, XO tasks and backup runs carry milliseconds — and filtering a
  millisecond field with a seconds value matches every record, which is a bug
  indistinguishable from a working filter.

### Changed

- **Hit counts and job summary lines are thousands-separated.** A report puts
  every rule's count in one column, and on a two-host pool that column spans six
  orders of magnitude: XAPI writes a `trackid` each time the toolstack
  authenticates to itself, so session tokens reach 471,729 on a single
  collection while email addresses reach 12. Unseparated, those two are the same
  shape at a glance, and the small counts are the ones worth reading before a
  bundle is sent. Both the report table and the summary line above it are
  formatted when the page renders rather than when the job runs — a job's step
  text is stored in the database, so formatting it at write time would have left
  every previously recorded run unseparated for good. Byte sizes are left
  untouched.

- **The container image no longer ships pip, setuptools or wheel.** The
  Dockerfile now installs dependencies into a virtualenv in a build stage and
  copies only that virtualenv into the runtime image, and the base image's own
  pip is removed. A vulnerability scan of the published image reported two
  findings — `CVE-2025-47273` in setuptools 70.3.0 and `GHSA-6v7p-g79w-8964` in
  msgpack 1.1.2 — that came from pip's vendored bundle rather than from any
  dependency this project declares. Neither was reachable: the vendored
  setuptools ships only `pkg_resources`, without the `PackageIndex` class the
  advisory concerns, and the vendored msgpack is the pure-Python fallback,
  where the reported crash is in the C extension. They are now absent rather
  than argued about, and an image with no package manager cannot be made to
  install one. Nothing about the application changes; the base image's own
  Debian packages are unaffected and still track upstream.

## [0.6.3] - 2026-09-08

### Added

- **A Download button beside every file the jobs page lists.** A redaction
  stored its redacted copy and its report as real artifacts on the data volume
  and named both on the page, but rendered them as plain text with no link —
  so a file redacted from the jobs page could not be fetched from it. The
  download route already existed and already served any artifact by id; only
  the Collect page linked to it. The two pages now share one
  `serve_artifact` helper rather than a copy each.

- **A Delete button on each finished redaction.** The redacted copy and the
  report go together, along with the job row, the same way deleting a
  collection works. Restricted to redaction jobs: a collection is deleted from
  the Collect page, where its size and which copy is which are on screen,
  rather than hidden behind a button in a job list.

### Changed

- **Redacting the same file twice with the same rules is refused.** An
  identical run produces a byte-identical copy and an identical report, so it
  spends the source file's whole size again on the data volume and answers
  nothing the first run did not. The refusal names the run that already answers
  it — when it ran and which rules were off — so the operator can tell whether
  they want a different result or already have the one they need, rather than
  scrolling the history to find out whether the earlier copy is still stored. A
  different set of rules is a different result and is still allowed. The check
  reads the reports already stored — each records its source artifact and every
  rule's on/off state — so it needs no new table.

## [0.6.2] - 2026-09-07

### Changed

- **The XAPI audit trail is no longer downloaded unless a collection asks for
  it.** Every collection fetched `/hosts/{id}/audit.txt` alongside the log
  bundle, which at a measured 770 MiB was the largest file in the run — larger
  than the bundle itself, and with its redacted copy accounting for about two
  thirds of the 2.3 GiB a collection stored. It duplicates what is already
  collected: `xen-bugtool` puts `/var/log/audit.log` and its rotated copies
  inside the bundle, verified by listing a stored bundle's members. Vates' own
  support documentation asks for a bugtool status report, not a separate trail.
  The Collect page now offers it as an unticked checkbox, so the default
  collection is the bundle and its redacted copy — about 870 MB and two
  minutes. Queued jobs and any caller omitting the flag get the smaller run.

### Fixed

- **The test for refusing a duplicate inventory refresh raced the worker
  thread.** It queued the first refresh through `POST /jobs/refresh-inventory`
  and expected the second to be refused, but the background worker could claim
  and fail that job — against the fixture's unreachable `xo.example.com` —
  before the second request arrived, leaving nothing queued or running for
  `has_active` to find. The guard was then measuring thread timing rather than
  behaviour, and CI failed on Python 3.12 while passing on 3.13 for the same
  commit. The test now stops the worker and enqueues directly, matching the
  redaction test beside it, which had already been given the same treatment.
  The route itself was never wrong.

- **The Collect page told operators to expect 433 MB per host, which is the
  size of the log bundle alone.** A collection also downloads the XAPI audit
  trail — measured at 770 MiB, larger than the bundle — and then writes a
  redacted copy of each, so a single host's collection stores about 2.3 GiB.
  The figure came from the first measurement, of `logs.tgz` on its own, and was
  never widened when the audit trail and the redacted copies joined the same
  job. Someone sizing a data volume from it would have under-provisioned by
  more than fivefold. The estimate on the page, the same claim in the README,
  and the retention module's docstring now all say 2.3 GiB and name the four
  files. The timing half of the estimate was already right and is unchanged.

## [0.6.1] - 2026-09-07

### Changed

- **The dashboard's "What is coming" section listed eight shipped releases
  under a heading about future work.** The shipped stages have been removed
  from it; it now shows only what is planned, with the two findings items
  first because the Vates support package waits on them. The ordered group was
  re-checked against what has actually shipped: date ranges, individual log
  categories and findings from the API all had their prerequisite met by
  v0.2.0 and v0.6.0, so only the support package is still ordered.
  `docs/roadmap.md` was restructured to match — its "Next" section is gone,
  and findings-from-the-logs, which the dashboard had omitted entirely, is now
  listed.

### Fixed

- **The restricted-account warning on the Collect page showed for every
  connection, administrators included.** `collect.html` branched on
  `connection.is_admin`, an attribute `XoConnection` never had — it stores
  `account_type`, `"admin"` or `"restricted"`. Jinja resolves a missing
  attribute to Undefined, which is falsy, so `not connection.is_admin` was
  always true and the red "This connection uses a restricted account" box
  rendered above successful admin collections. `XoConnection` now has an
  `is_admin` property. The existing test asserted only that a restricted
  account is warned, which a warning stuck on satisfies too; a companion test
  now asserts the warning is absent for an admin connection.

- **The collection time estimate described the download, not the
  collection.** The Collect page, `README.md`, `docs/functions.md` and
  `job_collect.py` all said to expect about 100 seconds per host — the time
  `logs.tgz` takes to arrive. A collection also fetches the audit trail and
  redacts a copy of each; measured runs took 166 and 203 seconds. All four now
  say about three minutes, and the places that genuinely describe the
  `logs.tgz` transfer still say 100 seconds.

## [0.6.0] - 2026-09-07

### Added

- **Collecting a host's full log bundle, redacted and ready to send.** A new
  **Collect** page runs a per-host collection as a background job: it streams
  `logs.tgz` and `audit.txt` from Xen Orchestra to the data volume, keeps both
  raw copies, and produces a redacted copy of each. About 433 MB and 100
  seconds per host. The download is streamed a megabyte at a time and never
  held in memory; every chunk is a cancellation checkpoint, so Cancel stops a
  transfer rather than waiting for it, and a failed or cancelled download
  removes its partial file instead of leaving a half-written bundle to be
  mistaken for a collection.

  A tarball cannot be masked in place, so the redacted bundle is repacked
  member by member, each member's header size corrected — a placeholder rarely
  matches the length of what it replaced, and a stale size makes every later
  member unreadable. Compressed members are copied through unchanged, because
  masking gzip bytes rewrites the file and masks nothing. The masking is
  `redact.py`'s own `active_rules` and `Rule.apply` in the preview page's
  order, so what the preview shows is what a bundle gets.

  Both copies are kept and marked **redacted — safe to send** or **raw —
  unmasked**: the redacted copy is lossy, and the original is the only thing
  that can answer what was masked afterwards. Each collection writes a
  redaction report in the same shape the **Redact a stored file** job writes.

- **A retention policy, previewed before it acts.** The newest *n* collections
  are kept whatever their age, and only what remains is judged against an age
  limit, so a long gap in collecting cannot empty the store. The page shows
  which collections a cleanup would delete and how much space that returns
  before offering the button, and the cleanup re-plans as it runs so a
  collection finishing in between is accounted for. Individual collections can
  also be deleted outright.

- **A download route.** `GET /collect/download/{id}` streams an artifact from
  disk, so a 433 MB bundle is never read into memory to be returned. The
  browser's filename comes from the artifact row; the file on disk is a uuid,
  which keeps a host name from Xen Orchestra out of the filesystem.

### Fixed

- **A connection reset mid-download was reported as a bare errno, and threw
  away everything received.** The truncation handler caught
  `RemoteProtocolError` and `StreamClosed`, but a genuine TCP reset arrives as
  `httpx.ReadError` — verified against a socket closed with `SO_LINGER 0`,
  which raises `ReadError("[Errno 104] Connection reset by peer")`. That fell
  through to the generic handler, so the case where the bytes are most
  expensive to fetch again was the one that discarded them with a message
  reading as a local network fault. A reset is now reported as the upstream
  truncation it is, in the same words as the other two.

- **The retention pages said "1 collection(s)".** The preview, the stored-count
  line and the notice after a cleanup all carried the placeholder plural, on a
  page an operator reads before deleting gigabytes.

- **The delete button did nothing on a failed or cancelled collection.**
  `retention.delete_collection` looked the job up through `collections()`,
  which lists only *successful* jobs so that a half-written run is never
  counted as a stored result — but a failed collection is precisely what an
  operator wants to clear away, so the button posted, redirected and left the
  row on screen. It now looks the job up directly and refuses only a queued or
  running one, whose files the worker is still writing.

- **A truncated download reported a protocol error instead of naming the
  cause.** Measured against one pool: `logs.tgz` stops part-way, sometimes with
  the connection reset without ending the transfer, sometimes with an HTML
  error page appended after the archive bytes while the request still finishes
  HTTP 200 — so the status says success and only the tail gives it away. Both
  are now caught and reported as the truncation they are, with the places to
  look named, rather than an incomplete-chunked-read that reads as a network
  fault. Nothing partial is stored, and the last few kilobytes are scanned for
  the error page so a 433 MB body is still never held.

- **Documentation that had gone stale against shipped releases.** The README
  still required "a Xen Orchestra instance — once the XO connection ships",
  which shipped in v0.2.0; its status note named v0.5.2 after v0.5.3 was
  released; the Python badge said 3.13 while the image runs 3.14 and
  `pyproject.toml` requires 3.12 or newer, so it matched neither; the test
  badge counted 192 against a suite of 236. `docs/architecture.md` described
  itself as covering "v0.4.0 and the redaction work in progress" three
  redaction releases after it shipped, and `docs/roadmap.md` had no v0.5.3
  section, so its Shipped list stopped a release short. None of these change
  behaviour; all of them are read before anyone installs.

- **The build-from-source instructions generated the password hash from the
  published image, not the clone.** `docker compose run --rm xcp-pulse python
  -m app.hashpw` was given once, before the container exists, but on the clone
  path it resolves to `ghcr.io/acebmxer/xcp_pulse:latest` — verified with
  `docker compose config --images` against a copy of the sample. The hash
  itself is portable, so this worked by accident while silently pulling a
  release image; it fails for a clone that has changed `hashpw` or has no
  registry access. `docs/installation.md` now gives the overlay form of the
  command alongside it.

### Changed

- **A download that has stopped arriving is now treated as finished, not as a
  failure.** Measured against one pool through nginx: every byte of the bundle
  arrives and the response then never terminates, so the read blocked for the
  whole timeout with the complete file already on disk, and the job failed
  having thrown it away. A read timeout with data already received now ends the
  transfer and keeps what arrived, which is validated the same way a cleanly
  ended one is; with nothing received it is still reported as a real stall.
  The same download went from hanging 311 seconds and failing to returning in
  71 seconds with its bytes kept.

- **An error page appended by the host is trimmed off rather than failing the
  collection.** XCP-ng adds a few hundred bytes of HTML after the archive when
  its bundle build fails part-way, and the request still finishes HTTP 200.
  That was refused outright, which threw away 450 MB of readable logs over 263
  bytes of trailing markup; the page is now cut off and what remains is
  repacked as usual.

- **The redacted copy of a truncated bundle opened only read-only.** Archive
  tools reported it as corrupt. The repack copied the source's final member —
  the one the truncation lands in — by writing its header and then streaming
  the body, so the header promised more bytes than followed and the archive
  could not be read by random access, which is what every archive tool uses. A
  member whose body is short is now dropped rather than written, which is the
  same thing the source lost. Verified against a real 433 MiB truncated bundle:
  597 members, opening normally.

- **A truncated bundle no longer loses the whole collection.** The redacted
  copy is repacked by reading the archive as a stream rather than by random
  access, so a bundle whose end is missing — measured against one pool, the
  last member and the terminator absent — still yields a redacted copy of
  every member that arrived intact, and the job reports that the bundle ends
  early instead of failing with a bare `EOFError` and discarding a download
  that takes minutes to repeat. A bundle with nothing readable at all still
  fails, because an empty redacted copy sitting beside a raw one invites
  sending the wrong file.

- **Sizes are labelled in binary units.** `human_bytes` divides by 1024 but
  printed "MB", so a 454 MB download read as "426.0 MB" on the collect page —
  against a bundle the docs call 433 MB, which made a complete transfer look
  like a truncated one. It now prints KiB/MiB/GiB.

- **`wake_worker` is now shared route plumbing** in `app/dependencies.py`.
  Three routers had their own identical copy and a fourth was about to be
  written.

- **Byte counts are formatted in one place.** `artifacts.human_bytes` is now a
  module-level function that `Artifact.size_human` calls, because a total —
  a collection's files summed, a retention plan's freed space — has no
  `Artifact` to ask.

## [0.5.3] - 2026-09-07

### Changed

- **Building from a clone no longer means editing your own compose file.** The
  sample carried a commented `build: .` to uncomment, which is a change to the
  one file a deployment owns — easy to leave in place by accident, and it makes
  the sample awkward to copy over later. A committed `docker-compose.dev.yml`
  now adds `build: .` as an overlay, used alongside the main file
  (`docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
  --build`), so the deployment file stays untouched and the built image keeps
  the tag it already names. This matches the layout `beacon_pxe` uses.

- **The compose sample now publishes the port on all interfaces, not just
  loopback.** It bound to `127.0.0.1:8080:8080`, so a deployment on a remote
  server started, reported healthy and served nothing — `http://<server>:8080`
  simply did not load, with no error to explain why, because the port answered
  only on the Docker host itself. Nothing in the logs shows this: the container
  always reports listening on `0.0.0.0:8080` internally regardless of what is
  published, and the healthcheck calls itself from inside. Installing on a
  machine other than your desktop is the normal case for this app, so the
  sample now uses `"8080:8080"` and keeps the loopback form as a commented
  alternative for a reverse proxy on the same host. `docs/installation.md` and
  `SECURITY.md` follow, and a troubleshooting entry explains how to tell the
  two `docker ps` mappings apart.

- **The compose sample now pulls `:latest` instead of a pinned version.** A
  fresh deployment had to have its image tag edited before it would run the
  current release, because the sample carried whatever version was current when
  it was written — a new user following the quick start got an old image and no
  indication of it. `:latest` is published on every release tag, so the sample
  is now correct without editing. The pinned form is kept as a commented
  example directly above it for anyone who wants to stay on one version, and
  the upgrade instructions in `docs/installation.md` cover both.

- **The compose sample is now `docker-compose.yml.example`, not
  `compose.yaml.example`.** Both names are ones Compose looks for on its own,
  so `docker compose up -d` behaves identically either way; the change is to
  the more widely recognised of the two, which is what most projects publish
  and what an operator expects to find. The README quick start, the
  installation and configuration docs, the `.gitignore` entry for the working
  copy and the compose tests all follow the new name. Upgrading an existing
  deployment needs nothing — an existing `compose.yaml` keeps working, and
  renaming it to `docker-compose.yml` is optional. **The env file is unchanged
  and must stay `xcp-pulse.env`:** Compose auto-loads a file named `.env` as
  its own interpolation source, which mangles the `$` characters in the Argon2
  password hash and stops the container from starting.

### Fixed

- **A flaky redaction-report test that failed CI on Python 3.12.** The jobs
  tests ran queued work through `run_pending_jobs`, whose docstring claimed the
  worker thread was never started in tests — but `create_app` starts one in its
  lifespan and `TestClient` runs that lifespan, so two consumers were competing
  for the same queue. When the background worker won the claim, the helper
  found nothing left to run and returned immediately, and the assertion read a
  page whose job had not finished. It passed locally and went red on CI, which
  is the failure a synchronous helper exists to prevent. `run_pending_jobs` now
  stops the app's worker before draining the queue, making every caller
  deterministic rather than patching the one test that happened to lose the
  race.

## [0.5.2] - 2026-09-07

### Added

- **A redaction report saying what was masked in a whole file.** A new
  "Redact a stored file" job (`app/job_redact.py`, kind `redact_artifact`)
  masks a stored artifact and keeps two results against the job: a redacted
  copy, named so the suffix stays last (`xensource.log` becomes
  `xensource.redacted.log`, so it still opens as a log), and
  `redaction-report.json` holding the per-rule hit counts for the run, the
  line count, and the name, size and SHA-256 of both files — without those
  hashes the counts have nothing to attach them to once the bundle is copied
  elsewhere. The jobs page renders the report as a table, with a switched-off
  rule shown as **off** rather than as zero hits, because "nothing was found"
  and "nothing was looked for" are the two answers a person about to send a
  bundle to Vates must be able to tell apart. Rules that matched nothing get a
  row too, for the same reason.

  The file is read a line at a time and never held in memory, which is what
  lets the same job serve a few hundred bytes of `inventory.json` now and a
  433 MB log bundle once collection lands. The masking itself is
  `app/redact.py`'s existing `active_rules` and `Rule.apply`, applied in the
  same order as `redact_text`, so the preview page and a real run cannot
  diverge; a test asserts the stored copy is byte-for-byte what `redact_text`
  produces on the same input. Line endings and malformed bytes both survive
  the round trip untouched — a redacted log whose CRLFs were rewritten no
  longer matches the file it came from, and one bad byte in a real log must
  not lose the whole run.

## [0.5.1] - 2026-09-07

### Added

- **Redaction rules can be switched on and off.** Each rule on the redaction
  page now has a checkbox, and the choice is stored in the database rather than
  applying to one preview: a rule switched off stops masking everywhere
  redaction runs, and the preview shows what a collected bundle would actually
  get. Only the switched-off rules are recorded (new table
  `redaction_disabled`, migration 4), so a rule added to `RULES` in a later
  version is on from the moment it exists rather than needing a row written for
  it — storing the enabled set instead would have left every new rule silently
  inactive on existing installs. A stored name that no longer matches a rule is
  ignored, which makes renaming one safe. The page states how many rules are
  off, because a bundle collected with masking disabled is the failure this
  feature makes possible.

### Changed

- **`compose.yaml` is no longer tracked; `compose.yaml.example` is the
  committed template.** A compose file is a deployment's own — it carries the
  image tag, the port binding and any local overrides — so the repository ships
  the sample and each deployment keeps its own copy, matching how
  `xcp-pulse.env` has always worked. `compose.yaml` is now gitignored, and a
  test asserts both samples are committed and both working files are ignored.
  The download line in the README and in `docs/installation.md` fetches
  `compose.yaml.example` and writes it as `compose.yaml`; the clone path copies
  the sample before uncommenting `build: .`.

### Fixed

- **A failed read from Xen Orchestra was stored as a successful refresh with an
  empty inventory, so the dashboard told an administrator their account could
  see nothing.** The two collection readers in `app/xo_client.py` turned any
  non-200 response into an empty list, on the reasoning that a refused account
  and an empty installation are indistinguishable. That is true of `200 []`
  only. Every other status — a revoked token, a 502 from a reverse proxy, a
  rate limit — also became an empty list, which `inventory()` returned as a
  normal result, the job runner recorded as **succeeded**, and the dashboard
  rendered as "Nothing visible to this account". Observed against
  `xo-ce.pozzatech.com` with an admin token: one refresh stored
  `{"hosts": [], "pools": []}` and reported `0 pool(s), 0 host(s)`, while the
  refreshes either side of it read 1 pool and 2 hosts from the same unchanged
  connection. Both readers now share one status check and raise `XoError` for
  anything that is not a usable 200, so the failure reaches the job as an error
  and the last good inventory stays on screen.

- **The empty-inventory message asserted a cause the code had not
  established.** It told the operator the account "lacks read access", which is
  only one of the two things `200 []` can mean. It now names both possible
  causes and says they cannot be told apart from here.

## [0.5.0] - 2026-09-07

### Added

- **A redaction engine and a preview page, so what gets masked can be seen
  before anything is downloadable.** Eight rules cover IPv4 and IPv6 addresses,
  MAC addresses, UUIDs, `trackid=` session tokens, password/secret/session_id/
  API-key assignments, email addresses and dotted hostnames. Values keep their
  shape — `10.20.30.40` becomes `[IPv4]`, and equal values get equal
  placeholders, so a redacted log still shows that two lines mention the same
  host. Rule order is load-bearing: the secret rule runs before the value-shape
  rules so `password=10.0.0.1` is masked as a password, and the MAC rule runs
  before IPv6 because a MAC is also colon-separated hex. Loopback, `0.0.0.0`,
  `::1` and `localhost` are deliberately left legible, and the hostname rule
  matches only dotted names — a bare-word rule would match half the vocabulary
  of a log file. A new **Redaction** page pastes a snippet in and shows the
  result with per-rule hit counts; nothing pasted is stored. Redaction works a
  line at a time, which is the unit the streaming repack of a 56 MB log will
  use, so the same rules serve the preview and the eventual bundle.

  The hostname rule decides on an explicit suffix list rather than on shape.
  A first version matched anything dotted, which on a real XapiError paste
  masked the source filenames in the backtrace — `xapi_host.ml`, `index.mjs` —
  along with API method names like `host.setMaintenanceMode`, destroying the
  lines a support ticket exists to explain. Shape cannot separate them and
  neither can length, since `setMaintenanceMode` is longer than the longest
  real TLD. A host under an unlisted suffix is now missed rather than mangled,
  which is the safer way to be wrong: it is visible in the preview.

- **The image is published to GitHub Container Registry, so deploying no longer
  needs a clone.** `compose.yaml` pulls `ghcr.io/acebmxer/xcp_pulse` instead of
  building from the working directory, which means the compose file and an env
  file are a complete deployment — previously `build: .` required the Dockerfile
  and the whole `app/` tree to be present, and there was no published image to
  pull. A new workflow builds and pushes on a version tag, tagging `X.Y.Z`,
  `X.Y` and `latest`. Building from a clone still works: uncomment `build: .`
  and pass `--build`.

### Fixed

- **A stylesheet change reached the container but never the browser.**
  Starlette's `StaticFiles` sends an ETag and `Last-Modified` but no
  `Cache-Control`, so a browser is free to reuse a cached `style.css` without
  revalidating it — and does. Every CSS fix looked correct from the server side
  and had no effect on screen, which is indistinguishable from a fix that did
  not work. The stylesheet URL now carries the file's mtime as a query string,
  so each build is a URL no cache can match.

- **The example env file and `python -m app.hashpw` both told the user to write
  their settings into `.env`, which is the one name that cannot work.** Compose
  loads a file called `.env` as its own interpolation source, so the `$` in an
  Argon2 hash is eaten and the container starts with a mangled hash or refuses
  to start. Both now name `xcp-pulse.env`, matching what `compose.yaml` has
  always read.

## [0.4.0] - 2026-09-07

### Added

- **Work that takes time now runs in the background, and what it produced is
  kept.** A job has a state — queued, running, succeeded, failed or cancelled —
  with a percentage and a step description while it runs. A new **Jobs** page
  shows the history, live progress, and a Cancel button for anything running.

  **The queue is a database table rather than an in-memory structure**, which is
  what makes a job survive a restart and lets a web request read progress
  written by the worker thread without sharing objects with it. Claiming a job
  is a conditional `UPDATE ... WHERE state = 'queued'`, applied atomically by
  SQLite, so a separate worker process can be added later as a second consumer
  of the same table without changing the schema or any job body.

  Jobs run on a worker thread rather than as asyncio tasks: the Xen Orchestra
  client is synchronous `httpx` and log collection later runs for about 100
  seconds, which awaited on the event loop would freeze every other request. A
  running job is asked to stop rather than killed — a thread terminated
  mid-download leaves a half-written file — so cancellation is recorded and the
  body acts on it at its next progress report.

- **An artifact store for what a job produced.** Bodies are files under
  `/data/artifacts/`, with name, media type, size and SHA-256 in the database.
  The same store therefore holds the few hundred bytes of JSON an inventory
  refresh writes and the 433 MB bundle collection will write later, so no second
  mechanism is needed for the large case and SQLite never carries a blob. The
  operator-facing name is kept in the row rather than used as the filename, so a
  name coming from Xen Orchestra cannot choose where a file is written.

### Changed

- **The dashboard shows the inventory a Refresh job stored, rather than calling
  Xen Orchestra on every page load.** The gain is not speed — those routes
  answer in milliseconds — but that the inventory is now a result with a time
  attached: the page says how long ago it was read, and an unreachable Xen
  Orchestra leaves the last known pools and hosts on screen with the failure
  reported above them, instead of an error where the hosts were.

  The first load after saving a connection queues one refresh by itself, so a
  newly configured instance is not an empty page with no obvious next step.

- **A job recorded as running is marked failed at startup.** Such a row belongs
  to a thread that died with the previous process; left alone it would show as
  in progress indefinitely and, worse, block a new job of the same kind from
  being started.


## [0.3.0] - 2026-09-06

### Added

- **The dashboard lists the pools and hosts the connection can see.** Each pool
  is shown with its hosts beneath it — name, address, XCP-ng version, cores and
  memory in use — with the pool master and any disabled host marked. The
  inventory is read from Xen Orchestra on each page load rather than cached,
  which these routes answer fast enough to allow; the background job system
  arriving next is what makes caching worth having.

  **An empty inventory is explained rather than shown as an empty list.** Xen
  Orchestra answers an account without read privileges with `200` and an empty
  array, not a refusal, so a page showing no hosts would otherwise be
  indistinguishable from a healthy connection to an empty installation. Hosts
  whose pool is not visible are listed separately instead of being dropped,
  since pool and host read privileges are granted independently and an account
  can hold one without the other.

  `XoClient.inventory()` requests XO's `fields` parameter, which is what makes
  the collection routes return objects; without it they return href strings
  alone. The existing `list_pools`/`list_hosts` keep returning hrefs and are
  still what "Test connection" counts.

### Fixed

- **The function index recorded the 0.2.0 connection functions as
  unreleased.** Every row added for the Xen Orchestra connection work still
  carried `unreleased` in its "Since" column after 0.2.0 shipped, so the index
  understated what was in the last release.

- **The README test-count badge was out of date**, reading 27 against a
  suite of 76.

## [0.2.0] - 2026-09-06

### Added

- **The Xen Orchestra connection can be configured and tested.** A settings page
  takes the XO address, an API token and the account type, and stores them in a
  new `xo_connection` table. The token is encrypted with AES-GCM under a key
  derived from the application secret key (`app/crypto.py`), so a copy of the
  database alone does not yield it; it is never rendered back to the page, which
  shows only that a token is stored. Changing `XCP_PULSE_SECRET_KEY` makes the
  stored token unreadable, and that is reported as needing the token re-entered
  rather than surfacing later as an authentication failure.

  **"Test connection" reports what the account can actually reach**, not merely
  that the request succeeded. This matters because Xen Orchestra answers an
  account with no privileges with `200` and an empty list rather than a refusal,
  so a connection that can see nothing is indistinguishable from a healthy one
  by status code alone. The result names the account type, the pools and hosts
  visible, and whether log collection will be possible — the last determined by
  reading the instance's own privilege catalogue, since whether `export:logs`
  can be granted is a property of the deployment.

  All Xen Orchestra calls go through `app/xo_client.py`; nothing else builds XO
  requests.

- **Planned work is no longer given a version number.** Only shipped work has
  one; a number is assigned when the work actually starts. Numbering unbuilt
  work asserted an order that was mostly invented — of the sequence previously
  implied, only some steps are genuinely forced (redaction before any
  downloadable bundle, full collection before per-category extraction,
  published images before self-update), and the rest were numbered simply
  because they were appended to a list.

  The roadmap and the dashboard now group planned work as **any order** or
  **in this order**, and each item in the second group states what must come
  first and why. Reordering costs nothing, because there are no numbers to
  restate.

- The dashboard's **What is coming** list is a permanent part of the UI, not a
  placeholder. As stages ship its rows get updated rather than removed, and a
  test fails if the section disappears — so taking it out has to be a deliberate
  decision rather than a tidy-up.

- Four features added to the roadmap: date-range selection when collecting and
  downloading logs (v0.6.5), the documentation browsable in the web UI (v0.9.0),
  multiple user accounts with roles and an activity log (v0.10.0), and
  self-update from the UI (v1.1.0). The dashboard's stage list shows them too.

  The self-update entry records the approach used by the sibling project
  beacon_pxe — compare image digests read from the running container rather
  than version strings held in the database, and hand container recreation to a
  throwaway container outside the compose project, because a container cannot
  reliably replace itself. It also records the two prerequisites: a published
  image to compare a digest against, and the Docker socket mount, which is
  effectively host root and so is planned as opt-in.

### Changed

- **Removed the remaining version numbers from unbuilt work.** The rule that
  only shipped work is numbered was recorded but never applied outside the
  roadmap, so `v0.2.0` and `v0.4.0` were still attached to planned features in
  `README.md`, `SECURITY.md`, the architecture, installation, configuration and
  function-index pages, four source-module docstrings, and the dashboard users
  see after logging in. Each now names the work — "once log collection ships",
  "the next piece of work" — rather than a number that was guessed.

- **Documented that log collection requires an admin Xen Orchestra account, and
  recorded that the connection settings will ask which type it has.** Verified
  against a live XO CE instance running `@xen-orchestra/rest-api` 0.39.0, not
  reasoned from the documentation, which disagrees with the behaviour.

  Downloading a host's logs requires `export:logs` on host, a distinct privilege
  from read — the instance's own API specification documents this, and a
  restricted account is refused with `403 not enough privileges` naming that
  action. But `export:logs` was absent from the privilege catalogue that roles
  are built from: it offered three host privileges (`read`, `allow-vm`, `*`)
  where the API requires eighteen. Of the eight built-in roles, only
  **Administrator** — via `host:*` — could reach the logs.

  The catalogue is stored per instance and Xen Orchestra does define
  `export:logs` in its source, so this is a property of the connected instance
  rather than a fixed rule, and the version string does not distinguish the two
  cases. XCP Pulse therefore reads the catalogue from Xen Orchestra and reports
  what that instance can actually grant.

  A restricted account remains sufficient for inventory and API-based findings.
  The connection settings will take the account type alongside the URL and token
  so this can be stated plainly instead of surfacing a bare `403`.

  `SECURITY.md` now treats the stored token as equivalent to pool admin
  credentials rather than read-only access, which changes where XCP Pulse should
  be run. Separately, role-based access control is an Essential+ feature on XOA,
  so lower tiers must use an admin account regardless; installations from the
  sources are unrestricted.

### Fixed

- **`docker compose up` mangled the admin password hash, and the container
  crash-looped.** An Argon2 hash is full of `$` characters
  (`$argon2id$v=19$m=65536,...`), and Compose treats `$` as variable
  interpolation in two independent places: once on values read from `env_file`,
  and again when it auto-loads `./.env` as the variable source for interpolating
  `compose.yaml` itself. The result was a stream of `"argon2id" variable is not
  set` warnings and a hash arriving with pieces missing, so the app refused to
  start — correctly, since it will not boot without a valid hash.

  Both halves are now handled: the env file is loaded with `format: raw`, and it
  is named `xcp-pulse.env` rather than `.env` so Compose does not auto-load it.
  `.env.example` is renamed to `xcp-pulse.env.example` to match, and `.env`
  stays gitignored so a file left over from the old layout cannot be committed.
  `tests/test_compose_env.py` asserts both halves stay in place.

  Upgrading from an earlier checkout: rename your `.env` to `xcp-pulse.env`.
  No other change is needed and the hash inside it is still valid.

## [0.1.0] - 2026-09-06

First release. Ships the container, the login screen and the empty dashboard —
the shell that later stages build on. There is no Xen Orchestra connection yet;
that arrives in 0.2.0.

### Added

- **Docker image and compose file.** A single `python:3.13-slim` container
  running uvicorn as a non-root user, with a named volume mounted at `/data`
  holding the SQLite database and the session signing key. The published port
  binds to `127.0.0.1` by default, because this app holds credentials that can
  read every log on the pool and should sit behind a reverse proxy.

- **Login screen with server-side sessions.** The admin password is supplied as
  an Argon2id hash in `XCP_PULSE_ADMIN_PASSWORD_HASH`, generated by
  `python -m app.hashpw`. The app refuses to start if the hash is missing or is
  not an Argon2 hash, and has no default password to fall back to. Sessions are
  rows in SQLite referenced by a signed cookie, so logging out invalidates a
  session immediately rather than only asking the browser to forget it.

- **Login throttling.** Five failed attempts from one address inside fifteen
  minutes blocks further attempts until the window passes, including attempts
  that supply the correct password. Both figures are configurable.

- **Function index** at `docs/functions.md`, listing every public function with
  its signature, what it does and who calls it. `tests/test_function_index.py`
  walks the AST of `app/` and fails when a function has no row, or when a row
  names a function that no longer exists — so the index cannot silently rot. It
  does not check the prose columns, because a check that can be satisfied by
  typing anything would imply a guarantee it does not give.

- **Documentation**: installation, configuration, architecture and roadmap
  pages, written alongside the code rather than after it.

### Notes

The Xen Orchestra REST API was probed against a live XCP-ng 8.3 pool while
planning this release, and three findings shaped the design of later stages:
`GET /hosts/{id}/logs.tgz` returns **433 MB in about 100 seconds**; it supports
**no Range requests and no server-side filtering**, so per-category collection
must extract from a locally cached bundle rather than making a smaller request;
and real bundles contain internal addresses and session tokens, which is why
redaction is scheduled before the first downloadable bundle rather than after.

[Unreleased]: https://github.com/acebmxer/xcp_pulse/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/acebmxer/xcp_pulse/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/acebmxer/xcp_pulse/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/acebmxer/xcp_pulse/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/acebmxer/xcp_pulse/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/acebmxer/xcp_pulse/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/acebmxer/xcp_pulse/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/acebmxer/xcp_pulse/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/acebmxer/xcp_pulse/releases/tag/v0.1.0
