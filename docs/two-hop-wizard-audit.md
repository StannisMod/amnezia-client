# Two-hop install wizard — execution path audit

Scope: every user-reachable path of the two-hop installation wizard and chain
management UI, every outcome, and the continuation offered to the user after
each outcome. Audit rule: the UI must never reach a state without a logical
product continuation; every failure names the concrete broken step in
copyable text; responsibility is attributed (user's server vs our script vs
saved-state drift).

Files audited (worktree `amnezia-client-two-hop-recovery`, `1476f7d`+):
- `client/ui/qml/Pages2/PageSetupWizardTwoHop.qml` (WIZ)
- `client/ui/qml/Pages2/PageChainManagement.qml` (CHAIN)
- `client/ui/qml/Components/TwoHopHostFields.qml` (FIELDS)
- `client/ui/controllers/selfhosted/twoHopInstallUiController.{h,cpp}` (UI)
- `client/core/controllers/selfhosted/twoHopDeploymentCoordinator.{h,cpp}` (COORD)
- `client/core/controllers/selfhosted/twoHopDeploymentJournal.{h,cpp}` (JOUR)
- `client/core/controllers/selfhosted/twoHopPrerequisites.cpp` (PREQ)
- `client/core/controllers/selfhosted/twoHopSshWorker.cpp` (WORK)
- `client/core/controllers/selfhosted/twoHopWorkerBundle.cpp` (BUNDLE)
- `client/core/models/selfhosted/twoHopConfig.cpp` (CONF)

## 1. Step state machine

```
Preflight → PrepareExit → PrepareEntry → Verify → Activate → Complete
                    (any step) → RemoveEntry → RemoveExit → Removed
Complete + queued replacement → RemoveEntry → … → Removed → (new pair) Preflight → …
```

- `begin()` (CONF:184): rejects pending ("Reconcile the pending action before
  retrying"), terminal step, exhausted revision. Effect: pending=true, ++revision.
- `acknowledge()` (CONF:199): requires pending + matching operationId/step/revision.
- `requestRemoval()` (CONF:220): rejects pending or already-removal step. No
  transition back exists (see §6).
- Interrupt (JOUR:199-210): removal while pending stores `m_interrupted`; an
  unconsumed or unmatched interrupt marker invalidates the whole journal on load
  (JOUR:129) — the pair becomes unloadable (`phase()` empty, `recover()` false,
  `advance()` generic error).
- Removal branches (COORD `removeNext()`): rollback (interrupt), absence-proof
  (no durable parent plan), plan (durable parent plan must still `resume`).

## 2. Failure taxonomy (how failures reach the screen)

`twoHopStepError()` (UI:708) renders: "Two-hop step failed. The saved operation
can be retried." + "Step: <step>" + the diagnostic token **only if non-empty**.
The `ErrorCode` is never rendered. Three classes:

- **(a) token**: fixed vocabulary `two_hop_<job>_failed[:category]` captured
  from worker stderr (regex-validated, WORK:31-35) plus the client-side
  `two_hop_transfer_failed:staged_upload` (BUNDLE).
- **(b) transport**: `runPublicCommand` error — `TwoHopPinnedTransport`
  collapses **every** transport failure to `SshInternalError` (WORK:357-364);
  no code, no text reaches the user.
- **(c) silent**: `failed()` without diagnostic.

Measured counts on the coordinator-reachable paths: **68 silent `failed()`
sites in COORD** (advance 4, preflight 6, prepareExit 13, prepareEntry 15,
verifyClosed 4, activate 1+9, removeNext 16), **9 in PREQ**, **~30 in WORK**
(default `SshRequestDeniedError`). Several paths collect real category
information and only `qWarning` it or drop it:
- `removeServicePersisted` parses a fixed category set from stdout and never
  returns it (WORK:995-1008).
- `rollbackPartialRolePersisted` drops `staging.diagnostic` (WORK:1079).
- `TwoHopReviewedSessions::open` has log-only SSH categories
  (`connection_failed`, `host_key_changed`, `authentication_failed`,
  `private_key_needs_decryption`, … COORD:243-258) — an unreachable/host-key-
  changed server renders as the generic silent message.
- `preflight()` uses the no-stderr overload (COORD:204): even a valid token is
  not collected there.

## 3. Retry loop and its stops (WIZ:56, CHAIN:73)

Timer 1.5 s, gated on `automatic && hasPair && !terminal && !busy &&
error=="" && !connected`. Consequences:

- Every surfaced error stops the loop → "Retry current step".
- **Interrupted-removal failures are swallowed** (UI:792-798): while
  `removing`, even error results call `finish(QString())` — a persistently
  failing rollback (bundle-digest drift WORK:1043, lost pending plan
  WORK:1050-1064, unreachable host) retries forever with **no visible text**,
  and the stop button is disabled in remove phases.
- No-error incompleteness (prerequisite "activating", poll pending,
  `exportPending`, service `complete:false`) retries every 1.5 s indefinitely,
  indistinguishable from a hang.
- Phase `removed` + retirement failure ("Cannot finish clearing this pair's
  private transfer cache.") is a dead end: retry timer off (terminal), "Retry
  current step" hidden, stop button necessarily false ("Cannot save the stop
  request…"). Only a queued replacement re-enters advance().

## 4. `recover()` — "Resume saved pair with these SSH logins"

Returns a bare bool; **every** failure renders as "The logins do not match the
saved pair." (WIZ:338, CHAIN:338). Distinct causes collapsed into it:
- invalid credential JSON (empty host / empty secret / bad port),
- journal load failure (any §1/§3 rejection — incl. unconsumed interrupt),
- `loadInputs` failure (corrupted/missing/mismatched inputs record —
  **credentials can be perfectly correct**),
- positional `reviewedIdentity` mismatch: entry fields vs entryReview and
  exit fields vs exitReview, exact hostName/userName/port string equality
  (JOUR:212-220),
- replacement re-request failure (Complete + queued).

Positional matching traps (measured):
- The first wizard screen's server is prefilled into the **exit** field
  (WIZ `prefillExitFromFirstScreen`); a user who enters the transit server
  first swaps both sides → both mismatch while "the same two servers" were
  entered.
- `TwoHopHostFields` host field has no validator and no `host:port` split:
  "1.2.3.4:22" ≠ "1.2.3.4"; empty SSH-port field → `Number("")==0` ≠ 22
  (FIELDS:17-19).

Post-success mechanics: `clearSecret()` wipes the pasted keys from the fields
(they are only held in memory), fields lock (`hasPair && hasCredentials`),
the advance timer starts. Navigating away destroys the page:
`Component.onDestruction` clears secrets **and** `clearCredentials()` —
returning shows public fields with empty keys.

## 5. `attach()` — "Attach to an existing pair on these servers"

Visible whenever `!hasPair`; a bare bool again. Actual requirements: entry
reachable, **exactly one** `/opt/amnezia/two-hop/<uuid>` on the entry host,
admin recovery record downloadable and restorable. Collapsed causes include
"no chain exists on the entry server" (the correct action there is Install or
Resume — the button offers neither), unreachable entry, ambiguous pair count,
corrupt record. After a failure the pasted keys are still in the fields but
the message gives no direction.

## 6. Removal/replacement stuck modes

- No cancel: once step is RemoveEntry/RemoveExit there is no journal
  transition back; the stop button is disabled in those phases.
- Swallowed interrupt-removal errors retry forever silently (§3).
- Plan-branch removal requires the durable original plan to still `resume`
  (COORD:630/636): a lost/corrupt `Conf/twoHopPendingEntry`/`PendingExitService`
  record = silent failure loop with no alternative except `forgetSavedPair()`
  (local-only; server residue remains).
- `Removed` retirement failure is a dead end (§3).
- Escape hatches that do exist: `forgetSavedPair()` (local journals/caches
  only), app restart, queued replacement retry.

## 7. Locked-fields / credential lifecycle

`locked: busy || (hasPair && hasCredentials) || (!hasPair && review.length>0)`
(WIZ/FIELDS). Controller-audit findings (measured):

- **Wrong secret accepted as success**: `reviewedIdentity` compares only
  hostName/userName/port. `recover()` with a wrong password/key succeeds,
  **overwrites the stored encrypted credentials with the wrong secret** and
  locks the fields (`hasPair && hasCredentials`).
- **No re-entry path**: with `hasPair && hasCredentials` there was no in-page
  action to clear saved logins; every `selectPair` (server/share/services
  pages auto-call it) silently reloaded the same wrong stored secret.
  `forgetSavedPair` was reachable only from the orphan block, and orphans
  require **no device profile** — with a profile present there was no UI
  path at all.
- **Failed attach locked the fields**: `attach()` stored the discovered pins
  *before* checking failure → `review.length > 0` → locked fields in fresh
  wizard mode with no way to correct a typo without leaving the page.
- **`localError || error` masking**: a stale local action error hid the
  newer controller error in the combined notification.
- **Stuck `usersPending`/`userExportPending` key** (pending user action whose
  pair can never reach `complete` again) permanently blocked
  `forgetSavedPair`, `beginNewSetup`, `retryUserAction`,
  `cancelUserExport` — with two always-visible dead buttons.
- **Orphan-restore failure message** pointed at "use Resume instead" while
  the Resume button is invisible in exactly that state
  (`!hasPair && resumablePairId.empty`).
- Silent-false invokables whose QML callers ignored results: createUser,
  revokeUser, rotateSharedIdentity, issueAndExport, forgetSavedPair,
  beginNewSetup, selectPair, enableDns/disableDns; per-user Share could
  leave the global busy indicator stuck with no error.

## 8. Fixes implemented (commit series after this document)

1. **`recover()` returns the exact translated refusal** — per-cause text:
   incomplete form (naming the node side), no journal (with the pair id),
   damaged inputs (naming reinstall as the fix, explicitly not a login
   problem), endpoint mismatch naming **the node, the expected host, port
   and user**, broken replacement plan, removal-request refusal.
2. **Host-based resume matching**: crossed nodes are swapped automatically
   (the first screen prefills the exit field, so crossed entry is the common
   case) instead of failing positionally.
3. **Field normalization** in `TwoHopHostFields.credentials()`: `host:port`
   accepted (same format as the first screen), empty login = `root`, empty
   or invalid port = 22. `Number("")==0` can no longer fake a mismatch.
4. **`attach()` differentiation**: sync refusals (busy, pair selected,
   incomplete form per side) and async causes — *no chain on the server*
   (points to Install/Resume), *ambiguous pair count* (points to admin
   share import), *unreachable/key-changed host*, *SSH session refused*,
   *listing failed*, *damaged record*. Pins are stored **only on success**,
   so a failed attach no longer locks the fresh-wizard fields.
5. **"Change SSH logins" button** on both pages whenever
   `hasPair && hasCredentials`: clears the in-memory credentials, unlocks
   the forms, exposes the login form + Resume path. The central dead-end
   (locked fields with a stale secret) is gone.
6. **`requestRemoval()`/`restoreOrphan()` return exact refusals** (removal
   already running; nothing to stop; journal refused; damaged stored
   logins → enter logins and use Resume).
7. **`forgetSavedPair()`/`beginNewSetup()` no longer block on a stuck
   pending user action** — the local purge/selection escape hatch must
   always work; only a running worker still defers it.
8. **Error notification**: `variant: Error`, `selectable: true` (copyable
   text), shows the local refusal and the controller error **together**
   instead of `localError || error` masking.
9. QML callers of forgetSavedPair surface failures instead of ignoring.
10. **Plain Quick Controls styled on the two-hop surface** (measured
    2026-12-10): the app forces the Basic style in C++ and hardcodes the
    dark palette only on custom `*Type` components, so plain
    ComboBox/Label/CheckBox/Button followed the system palette (white
    protocol selector, near-invisible labels). Every plain element now
    carries explicit AmneziaStyle colors; pixel-verified offscreen
    (3792 → 138 near-white pixels).
11. **Install completion announced** like the standard installer:
    `operationCompleted()` from the controller on the Complete transition,
    translated notification + leaving the progress screen on both pages.
12. **Post-install management is read-only** (measured 2026-12-10: the
    complete-pair management page rendered a pile of dead-looking
    editable fields with wrong data and unclickable protocol selectors).
    A completed pair cannot change endpoints, logins, keys or protocols
    in place, so the management page now shows a read-only summary from
    the reviewed journal (`publicPair`), the credential/protocol fields
    exist only for the fresh wizard and the SSH-login unlock, the
    explicit "replace/rebuild pair" editing flow and its dialogs are
    removed (rebuilding = Remove + fresh Install), and user management
    (add/revoke/share/rotate/retry) moved to the Share page's Users tab
    where it belongs. The wizard page's replacement editing block was
    removed too — its "Review destructive replacement" button referenced
    a `replacePair` dialog that does not exist on that page (dead
    ReferenceError on click). The `removed`-phase dead end got a
    "Forget the removed pair records" button (goes home after purging).
    The C++ replacement machinery stays reachable through
    `approveNative(..., replaceExisting)` for API callers.
13. **Calm management page** (measured 2026-12-10: the page twitched and
    the buttons flickered active/disabled). The periodic hop diagnostic
    rode on the operation `busy` flag (every 60 s cycle disabled Remove
    etc. for the SSH duration) and the diagnostic property went "stale"
    5 s after every observation while the label re-flipped on each
    `changed()`. Diagnostics now run under their own `diagnosticPending`
    flag that never touches `busy`, staleness is 60 s (expiry 120 s,
    polled every 15 s), and the page refreshes once on entry instead of
    looping — further observations are the user's Refresh click.
14. **Share tab visible for two-hop pairs** (measured 2026-12-10: no Share
    at all despite the management entry). The home tab bar gated the Share
    tab on admin-credential server entries; the two-hop pair entry is a
    connection profile with no SSH logins (its logins live in the pair
    credential store), so the tab was hidden. The gate now also accepts
    `hasSharablePair` (any non-removed two-hop journal, read from the
    settings cache without sync).
15. **Issue-and-export must survive a busy membership observation**
    (measured 2026-12-10: "key issuance hung" — the Share spinner never
    closed; server journal showed the mutation applied after six
    idempotent retries while the entry runtime rebuilt the listener, then
    a busy post-mutation list). The export intent was consumed
    unconditionally and `exportUser` skipped silently while the membership
    refresh was pending, so no error ever reached the page. The intent now
    survives busy observations and is resumed by the membership retry
    loop; `exportUser` returns whether it started, and a completed
    membership observation that lacks the target fails loudly. The
    page's error branch no longer waits for pending flags: a terminal
    error always closes the share spinner (the pending record stays for
    the Retry button by design).
16. **Pair DNS resolvers need CAP_SETGID** (measured 2026-12-10: the
    user enabled AmneziaDNS at 19:15; both state records were written,
    the client reported success — but no resolver ever ran. dnsmasq
    calls setgroups(0, []) during its startup privilege clearing even
    while staying root; the hardened runtime containers drop ALL
    capabilities except NET_ADMIN/NET_BIND_SERVICE, so dnsmasq exited
    with code 5 and no stderr (its message went to a missing /dev/log),
    and the supervisor silently retried every 2 s — also rewriting
    dnsmasq.conf on the host HDD twice per second). The gateway and exit
    container creates now add SETGID (the entry listener container keeps
    the minimal set: it runs no dnsmasq), and the container validations
    are role- and host-aware accordingly. After recreating the live
    containers with the capability, the transit forwarder
    (10.201.0.1:53) answered through the hop tunnel via the exit
    resolver (10.202.0.1:53) — measured end to end — and the config
    rewrite churn stopped.

## 9. Remaining (next commit series)

- Stage identifiers for the 68 silent coordinator `failed()` sites and the
  SSH session categories (`connection_failed`, `host_key_changed`,
  `authentication_failed` … currently log-only) rendered as a copyable
  `stage:` line in the step error.
- Interrupted-removal error swallowing (UI advance worker `removing` flag);
  the `removed`-phase retirement dead end itself is fixed (§8.12 forget
  button).
- No-error incompleteness (prerequisite activating, poll pending) should
  show the active stage instead of silence.
- Silent-false user-operation invokables (createUser/revokeUser/rotate…)
  and the PageShare stuck busy indicator.
- Invisible stale records beyond the selected/last pair (measured
  2026-12-10): an unfinished journal that is neither `twoHopLastPair` nor
  `Complete` has no UI path — `resumablePairId()` only resolves the last
  pair and `orphanPairIds()` filters `step != Complete`. Reachable today
  only by a second unfinished pair existing (the duplicate-install path is
  now blocked two ways: endpoint-matched button visibility + the C++
  same-endpoint refusal) or by deleting the server entry mid-install.
  A preflight-stage journal (no reviewed endpoints yet) additionally
  cannot be endpoint-matched. Proper fix: a saved-chains list with
  per-pair forget (and restore for complete ones).
