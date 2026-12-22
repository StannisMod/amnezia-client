# Two-hop VPN — implementation in progress

This is **an unfinished installation mode, not a release-ready feature**. A manual
wizard, paired SSH orchestrator, cross-host journal and native WG/AWG2 deployment
path exist. WG→WG app-controller installation/profile import has passed with
controlled DNS egress; the full protocol/platform/Internet/reboot matrix remains
incomplete. Automatic single-server setup is unchanged; Manual first selects
Standard or Two-hop. Do not treat this as a finished production installer.

The approved design is greenfield, optional manual two-hop setup, with independent
protocol choices. IPsec is excluded on both legs. Existing unsupported OpenVPN
over Cloak/SS are not revived. AWG legacy has a profile adapter, but that does not
change its existing installation eligibility.

## Implemented building blocks

- All 82 scoped two-hop messages are translated in each of the 12 catalogs:
  global strict completeness/placeholder checks passed (984/984), and unrelated
  original records/language attributes were preserved. IFW
  `908d7642576e46f642a24dde35f4f84025480472b70049eb1f683bd960cc32ef`
  contains these catalogs. A read-only test preload extracted `.qm` resources
  from the actual installed executable, not from the build tree. Production QML
  loaded all 12 and checked destructive-replacement title/warning, all seven
  diagnostic states, topology and multiline backend placeholders; dynamic fallback
  also passed (Qt 15/15, no skips, 1.617s). Subsequent SS→WG replacement with
  OpenVPN TCP→protected AWG2, domain/per-app include/large-flow/loss/reconnect,
  old-copy rejection/new traffic and both-generation removal/replay passed
  (Qt 3/3, no skips, 142.500s).
  The probe uses the fixture's Qt offscreen plugin because the installed package
  ships xcb. This is installed catalog/text integration, not visual font/RTL/
  layout or native display-stack acceptance. Original frozen artifacts and
  historical d4/7fee package hashes remained unchanged; no matrix credit transfers.

Server diagnostic telemetry now distinguishes authenticated exit readiness
failure (`exit-readiness-failed`) from missing/invalid hop evidence
(`transit-unconfirmed`), and records adapter unavailability separately.
Only a fresh challenge-bound authenticated positive reply remains admissible.
`hopDiagnostic` in private gateway status is observational, never authority for
Connected/admission. The projection accepts only fixed codes, current pair/
instance and observations less than five seconds old; everything else is unknown.
Entry-control unreachability is displayed separately, without claiming the
remote host is down. A negative exit reply means configured readiness probes
failed, not proof that all Internet connectivity is absent.
**Refresh entry and hop diagnostics** uses the reviewed entry SSH identity and
a nonce-bound, exact-schema public receipt (pair/plan/current owned instance).
Only fixed codes reach QML; raw output, keys and profiles do not. Observations
expire after five seconds, including slow replies; switching pairs resets the
display to unknown. Diagnostics never authorize Connected/admission.
Python 299/299 passed in 24.225s; focused Qt freshness/replay/secret-rejection
tests passed 3/3 without skips in 5.096s. Relinked CTest passed 36/36 in 79.68s
(fixture-dependent skips remain). IFW
`7fee73fefcbdd5545890a71d5dd84f30ee5e7274f8dcc7622d349f82f31da7e5`
passed installed reviewed-SSH ready refresh before initial traffic and after
replacement, plus production QML replacement, new-profile traffic, old-copy
rejection and both-generation removal/replay (Qt 3/3, no skips, 189.136s).
Installed WG→WG negative-diagnostic gate on the same package subsequently passed:
real entry SSH outage, SIGSTOP of the real exit responder, and exit TCP/UDP DNS
denial with the responder alive. Reviewed SSH and production QML showed the
respective entry-unreachable/transit-unconfirmed/authenticated exit-readiness-failed
codes and text, then stale and recovered ready after each fault was undone.
Qt 3/3 without skips, 207.744s, followed by ordinary domain/large-flow/loss/
reconnect traffic and independent removal/stopped replay. Gate-control unit
tests cover fault cleanup on observation failure; full Python 301/301 passed
in 24.207s. External platform/Internet/reboot gates remain open; this package
does not inherit historical matrix49.

Current requirement-by-requirement gaps and local next checks:
[acceptance review](two-hop-acceptance-review.md). Historical suite PASS counts
below include fixture-dependent skips; they are not full product acceptance.

- Deployment dispatch and VPN connect are mutually exclusive on the production
  `ConnectionController`: the deployment owner reserves it before scheduling SSH
  and releases after completion/teardown; a queued VPN open also prevents a
  deployment reservation while the tunnel still reports Disconnected.
  QML confirmation rechecks eligibility at Accept; automatic/retry paths pause
  for an active or transitional VPN. Unit regressions cover both dispatch orders,
  wrong-owner release and failed-worker release.
  IFW `6afcee3c4001d680be822fb1f7d60fc61a5fc0191671e29468ddde5063b3b0b7`
  passed installed SS→WG replacement with OpenVPN TCP→protected AWG2 using the
  same production connection owner for deployment and VPN (Qt 3/3, no skips,
  199.792s). During actual replacement workers, attempted VPN connects returned
  rejection without a connect signal. Old-copy rejection, DIRECT survival,
  new TCP/UDP traffic and both-generation removal/stopped replay passed.
  Relinked CTest passed 36/36 in 79.16s. This is controlled Linux fixture evidence,
  not public Internet, cross-platform, OS reboot or a new full protocol matrix.

- Explicit cold remote-runtime bootstrap passed on IFW
  `893a7abbb6d194f6ceae9addff549ba5e94e3ff774e3ae3f300f628b1588d48f`:
  both disposable roles had empty Docker image stores and no OCI/BuildKit state
  mounts before installation; no BuildKit image was preloaded. Installed WG→WG
  then passed users/revocation, domain TCP/UDP, large-flow, exit loss/reconnect
  and removal (Qt 3/3 without skips, 295.831s). This is one successful cold
  runtime run, not a reliability guarantee, bare-host OS/Docker provisioning,
  public VPN Internet egress, cross-platform or reboot acceptance.

- Protocol/settings replacement has a separate public durable intent; original
  installation inputs are immutable. With both reviewed SSH logins available and
  no pending user mutation/export, disconnect the app VPN, choose **Change
  protocols or rebuild pair**, edit either protocol/transport/port/header
  protection and exit readiness DNS, then confirm profile revocation.
  The old entry and exit are removed in that order before a new pair is created.
  New keys and a new exit verification pin require redistributing profiles to
  every device; there is downtime and no automatic rollback. This is also the
  explicit rebuild path, not an in-place identity-preserving component upgrade.
  Local device DNS and split policy remain local settings.
  The public plan, original history and target identity survive continuation;
  SSH secrets are requested again after reopening, never stored in this plan.
  A removed source with an unfinished replacement remains manageable.
  Unit checks cover invalid plans, pending-user refusal, both removal acks and
  target-generation replay. IFW `2961441aa346fdddf7724a417a5f3d274e798f72dfbda63bfcf0e82da7a69236`
  passed production QML SS→WG replacement with OpenVPN TCP→protected AWG2,
  both port changes, controller reconstruction during exit removal, new exit
  pin, old-copy no-Connected/no-TCP/UDP-reply, DIRECT survival and new profile
  traffic (Qt 3/3 without skips, 124.064s), plus independent removal and stopped
  replay checks on BOTH generations. The first run passed Qt but its observer
  assumed one generation; the corrected observer requires exactly two only for
  replacement and rejects private remnants in either. Python 292/292 passed
  in 24.205s. Intent-before-transition recovery and selection of a removed source
  with an unfinished replacement also passed the latest 36/36 CTest (69.39s);
  UI smoke reported 6 passed and 2 fixture-dependent skips.
  Current IFW `893a7abbb6d194f6ceae9addff549ba5e94e3ff774e3ae3f300f628b1588d48f`
  repeated the complete installed replacement plus both-generation removal/replay
  gate (Qt 3/3 without skips, 130.821s). Historical matrix49 remains tied to
  `d4e41…`, not this package. These are not OS-crash, public Internet or
  cross-platform results.

- Candidate package
  `0a540d9b1c9d26fb0f6ccf6e4f338c8ebb22d3ce1fdccb424179a03a3c9c3ba3`
  passed standalone SS→OpenVPN TCP users/rotation/traffic/removal and the first
  31/49 whole matrix lanes, then failed OpenVPN TCP→UDP on explicit stop of a
  revoked profile (`Reconnecting` instead of `Disconnected`). A focused Qt
  regression reproduced late reconnect overriding stop on the old code.
  The two-hop stop-latch fix passed SshWorker/VpnConnection CTest (2/2) and
  installed QML cancellation (7/7, no skips, 70.452s) in package
  `86a4aa91a6479d69de178082b35d42d4a7310c6ceaece321f4044e40ace7e141`.
  Its standalone OpenVPN TCP→UDP whole lane passed, followed by all
  49/49 ordered matrix lanes across two runs (first 20 plus resumed 29).
  Every completed lane passed Qt 3/3 without skips and post-removal checks;
  the ordered list was checked for Cartesian completeness and duplicates.
  Protected-AWG2→VLESS initially failed UDP8192 with a
  previously generic probe error; health continued returning signed replies.
  Fixed-only probe diagnostics now distinguish timeout/socket errors from
  length/integrity mismatch, with the same ten-second deadline. A same-package
  resume from that lane passed without a production fix or package rebuild.
  The initial failure's cause remains unknown; diagnostics are not a UDP fix.
  These controlled results do not establish Internet, cold-bootstrap,
  cross-platform or OS/physical reboot acceptance.

- The subsequent test-target build and general CTest passed 36/36.
  Candidate UI tests reported 6 passed and 2 fixture-dependent skips.
  Additional installed domain-routing acceptance failed UDP to
  `vpn.fixture.test`, including without per-app selection, on that package.
  Both WG→WG and protected-AWG2→VLESS reproduced it without per-app routing.
  A separate fixture bug (valid EDNS0 queries dropped) was reproduced and fixed;
  it did not resolve the installed failure. A deterministic regression then
  reproduced domain metadata loss in the VPN lease's `net.PacketConn` wrapper.
  Preserving the extended packet interface fixed the regression without exposing
  an ownership bypass; packet reads and writes still fail after lease revocation.
  Current root Python tests passed 290/290 in 23.582s; focused engine FakeIP UDP
  DIRECT/VPN echo passed. Latest race-instrumented engine/desktop/mobile tests
  passed in 5.503/2.138/1.199s.

- Separate IFW candidate
  `f9ab4a6b9e34c974d0acad8ed6d5bd88a191b49fdc8ec4cbc17f3dab76df0071`
  passed installed WG→WG domain routing/lifecycle/users/large-flow/removal
  (Qt 3/3, no skips, 113.317s), then protected-AWG2→VLESS with domain routing,
  per-app include and actual service MainPID SIGKILL/DIRECT survival/fresh
  reconnect (Qt 3/3, no skips, 116.601s, plus removal). The old matrix package
  and original frozen artifacts were hash-checked unchanged. These are focused
  controlled-fixture results, not a 49-lane matrix on this new package.
  OpenVPN TCP→VLESS also passed domain routing/per-app exclude, actual service
  SIGKILL and exact OpenVPN child death, DIRECT survival, reconnect and removal
  (Qt 3/3, no skips, 105.136s). SS→WG shared-profile baseline subsequently failed
  UDP before rotation/process-crash/reload; those gates remain open.
  Latest Python suite passed 291/291 in 24.130s, including safe package selection.
  The SS baseline regression was isolated against unchanged `86a4` and reproduced
  in the authenticated SOCKS test: the extended lease wrapper hid framing
  headroom. It now forwards front/rear headroom and reader overhead, still without
  an unwrap bypass. Actual packet API/FQDN/payload and race engine/desktop/mobile
  tests passed (5.509/2.148/1.217s).
  New IFW `d4e41d59680efc68b0e06eb912a09b0652bcfa080f88999fbe304cc242b90004`
  passed focused installed SS→WG and VLESS→OpenVPN UDP acceptance:
  shared rotation/both-old-copy rejection/admin recovery for SS, user revocation
  for VLESS, domain TCP/UDP, per-app include/exclude, large-flow, exit-loss/DIRECT
  survival/reconnect, forced connected-UI termination/relaunch and durable reload,
  plus removal. Parent Qt 3/3 without skips in 123.205/105.635s; final reload
  Qt 3/3 without skips in 2.679/2.737s. No inherited 49-lane matrix pass,
  OS-crash, Internet, cross-platform or physical reboot evidence.
  Consolidated CTest passed 36/36 in 69.45s; production build-source comparison
  found no mismatches across 875 application/runtime files and 65 Go files.
  Offline Windows helper cross-compilation succeeded, but is not Windows runtime
  acceptance. The unchanged-runner matrix on `d4e41…` passed all 49/49
  ordered whole lanes across two runs (38 + 11), each with Qt 3/3 without skips
  and removal. A parser checked exact Cartesian completeness, unique pairs and
  the same package SHA in every lane. The first run stopped at SS→OpenVPN UDP
  with shared rotation pending after 30 retries; that pair and the remaining
  lanes passed on resume without a production fix/rebuild. The initial failure's
  cause remains unresolved. This does not close Internet/platform/reboot or
  other outstanding acceptance requirements.

- The accepted Linux package
  `74f1651c12387b310c1084a77674c45d143ea1966e451f5459e2bf00bb35c7ae`
  completed the first 39/49 ordered installed matrix lanes: all seven exit
  variants for WireGuard, AWG2, protected AWG2 and OpenVPN UDP/TCP entry,
  then SS entry to WireGuard, AWG2, protected AWG2 and OpenVPN UDP. The run
  stopped at SS→OpenVPN TCP on post-rotation membership, not protocol traffic.
  That lane and all subsequent lanes are not credited. Recent lanes reused the public
  installation and persistent BuildKit state with fresh private roles. Each
  completed lane passed Qt 3/3 without skips and post-removal checks.
  These are controlled-fixture results, not Internet, cold-bootstrap, reboot or
  cross-platform acceptance. Remaining lanes are not implied to pass.

- Installed preflight-only cancellation passed both reviewed-host absence proofs
  and independent checks for paired service units, containers and known private
  credential files (Qt 3/3 without skips in 5.093s). This does not establish
  cancellation during pending effects or rollback of partially generated private
  material.

  Pending cancellation now has an explicit interrupted-operation journal and
  bound partial-role rollback implementation. The C++ worker target compiled
  with offline Conan and its CTest passed (1/1, 7.10s); root Python tests passed
  287/287 in 24.183s, including partial-resource cleanup and replay/ownership failures.
  The real UI-controller/paired-SSH regression passed lost successful replies
  during image preparation and after exit identity, exit material and entry
  material generation, then a lost successful entry-rollback reply and controller
  retry (Qt 6/6, no skips, 92.693s). Original operation identity survived; no device
  profile was imported, both reviewed hosts had no known private leaves, units or
  pair containers, and old public worker requests could not recreate credentials.
  A separate IFW package
  `c9a8ce11e40f6bbab385e95506cec98bad694545781806fcc0f4e22aed8ea588`
  passed the same selected boundaries through the production QML stop button
  with the real installed service, plus cancellation while a pending retry's
  UI owner was busy (Qt 7/7, no skips, 64.736s). The package image was reused
  without repacking/reinstalling for the second test iteration. This establishes
  selected Linux/WG pending-cancellation acceptance, not every adapter, arbitrary
  crash timing or the remaining platform/Internet/reboot gates.

- OpenVPN→WG's instrumented whole installed rerun passed native-child death
  after MainPID SIGKILL, selected blocking, DIRECT survival, signed reconnect,
  large payloads, exit loss/recovery and removal (Qt 3/3, no skips, 943.801s).
  An earlier unclassified negative-probe failure did not recur; its cause was
  not established. This remains controlled Linux fixture evidence.

- SS→WG USERS3 passed both old-copy rejection after live password rotation and
  cached-administrator recovery, DIRECT survival, TCP1MiB/UDP through8192-byte
  integrity, exit loss/recovery and removal (Qt 3/3, no skips, 956.769s).
  Package `13aa17a9b8561eeef2da947b4ded441f564bdb35d05da07fd1ce5ea54a55549d`
  passed CTest 37/37 in 74.84s. An earlier user-action failure did not recur;
  this does not prove its cause or establish the full SS pairing matrix.

- Linux WG→WG installed MainPID SIGKILL passed selected TCP/UDP blocking,
  DIRECT survival, fresh signed reconnect and post-removal checks with package
  `dc446ad0cd514ba09d3984e64b17937918d22e57c567f567e24b1599ac752849`.
  CTest was 37/37 in 75.67s and installed Qt was 3/3 without skips in 694.648s.
  Protected AWG2→WG and OpenVPN UDP/TCP→WG issued-user lanes also passed,
  including known-credential removal. The installed
  classifier now survives owner loss with an irrevocably revoked VPN socket
  lease; root-only orphan recovery cannot reauthorize that runtime. This is not
  other-protocol, OS/physical reboot or other-platform crash acceptance.

- VLESS→WG issued-user acceptance then failed UDP8192 integrity. An independent
  pinned-Xray SOCKS loopback experiment reproduced truncation to 8182 bytes.
  A shared native-binding/server-runtime patch now uses bounded datagram-sized
  buffers without enlarging TCP buffers and preserves VLESS packet boundaries.
  Focused upstream/fork tests and patched loopback integrity passed; this initial
  fix did not yet establish installed VLESS/SS acceptance. The patched package
  `7515ee0e6f4d551f10ee1e91bbd1cc8c75dae6853422dd0b54538a5a241eaf4a`
  passed CTest 37/37 in 72.40s. This is not full protocol-matrix acceptance.

- With the additional Vision XUDP/Mux fix, VLESS→WG whole USERS2 acceptance
  passed UDP8192/TCP1MiB integrity, user revocation, DIRECT survival, exit
  loss/recovery and removal (Qt 3/3, no skips, 1043.982s), using package
  `13aa17a9b8561eeef2da947b4ded441f564bdb35d05da07fd1ce5ea54a55549d`.
  The following full-matrix WG→WG lane failed at removal after traffic passed;
  the pre-dispatch failure stage remains under investigation. The full matrix
  is not established by the individual VLESS/SS/OpenVPN results.

- Literal-endpoint routed WG/AWG teardown now waits for the privileged
  `deactivated` acknowledgement instead of publishing synthetic Disconnected
  while capture is still being removed. Delayed/missing-ack Unix IPC regression
  and CTest 37/37 passed in 73.96s. Package
  `74f1651c12387b310c1084a77674c45d143ea1966e451f5459e2bf00bb35c7ae`
  then passed the formerly failing WG→OpenVPN TCP whole removal lane
  (877.787s) and WG→WG (1602.618s), each Qt 3/3 without skips. The next matrix
  lane stalled on external runtime dependency/BuildKit downloads before traffic;
  full-matrix acceptance remains incomplete.

- An earlier WG→WG large-flow revocation run failed: after the terminal signed-health
  timeout, automatic protocol teardown released capture and a selected UDP probe
  received a reply. Package
  `756f57155881cfe59262b50b15db3b3edb270188ed14593add07d1d5c2b2678c`
  passed CTest 37/37, but **did not pass installed acceptance**. The latest fix
  retains capture with a latched error until explicit disconnect/reconnect;
  timeout validation is unchanged. Subsequent installed issued-user/large-flow
  revocation stages passed; the newest whole regression is still running.

- Installed WG→WG issued-user acceptance passed with package
  `fa125097a818e7889969f8119806fa20fbba461e0a749d357c7f9a8906668646`:
  CTest 37/37 in 56.16s; installed Qt 3/3 without skips in 689.970s.
  A normally imported issued profile carried TCP/UDP via exit; revocation
  produced zero replies while DIRECT survived, and the administrator recovered.
  Split/loss/reconnect and removal of known credentials and registered exports
  also passed. This is controlled fixture evidence, not Internet, other ingress
  protocols, service/OS crash or cross-platform acceptance.

- Six further installed lanes passed with the same IFW package
  `efd36d8cb2d10c384691a7b2f5ea8daadb44f3ae15fea8d699ba275d2b4382ce`:
  SS→WG domain/per-app include (696.795s) and exclude (718.164s),
  WG→VLESS (677.257s), VLESS→WG with actual helper hang (693.456s),
  protected AWG2→WG (725.894s), and WG→protected AWG2 (1818.599s).
  Each reported Qt 3/3 with no skips; package CTest was 37/37 in 55.23s.
  These are controlled TCP/UDP split/loss/recovery/removal results, not Internet,
  issued-user management, service/OS crash or cross-platform acceptance.

- Entry membership now has a private durable desired-state store, revision/CAS
  actions and distinct committed versus freshly applied observations. WG,
  protected AWG2, OpenVPN UDP/TCP and VLESS have independent user identities;
  SS explicitly rotates its shared password rather than claiming individual
  revocation. Normal pinned profile export saves private bytes and converted
  configuration before exact-hash remote cleanup. SS rotation updates the
  administrator's cached profile with compare-before-write and unchanged exit
  health pin. Installed issued-user traffic has passed for WG→WG as recorded
  above; other ingress protocols still require their own installed acceptance.
   A newer explicit conflict-recovery confirmation preserves intervening name/DNS
   edits without creating another rotation; identity changes remain refused.
   Replacement also checks parsed native configuration with only the password
   excluded, so a port/cipher/routing change is not treated as password rotation.
   These C++/QML paths passed the latest CTest run; full installed SS rotation
   and conflict-recovery acceptance remain outstanding.

- Export cancellation can recover a public cleanup receipt after a lost SSH
  response or revocation, without reissuing/downloading a stale private profile.
  Stopped-role cleanup removes explicit credential-bearing leaves only after
  owned processes are gone; public replay journals and unknown files survive.
   WG→WG installed acceptance covers export cancellation and known credential
   cleanup; other protocols and interrupted phases remain open. Full removal tracks
  private snapshot publication with durable public hashes, so loss of a client
  receipt does not justify guessing directories or recursive deletion.
   For roles without a service plan, a durable read-only SSH absence proof now
   rejects existing private state, units, pair containers and inspection errors;
   corrupt local plans are not absence. Dedicated embedded Python tests passed;
   Qt integration passed CTest. Bound partial-install cleanup now has selected
   real controller/SSH evidence above; do not treat removal of an activated pair as proof
   that every interrupted installation can be removed.
   Latest source additionally persists pair/role-bound bundle transfer manifests
   and user-action UID/size/hash before private SFTP uploads. Removal stops
   prepared services before cleaning these intents and does not acknowledge
   cleanup failures. Actual embedded user-staging cleanup tests cover missing
   inputs and preservation of changed/foreign/unsafe files; Qt orchestration
   passed CTest. Selected installed QML pending-cancellation cases passed as
   above; exhaustive adapter/crash-timing partial-role acceptance remains open.
   Identity/material workers now reject the removal seal under a shared
   nonblocking lifecycle lock, preventing old public requests from recreating
   private files after stop. Actual isolated worker CLI replay checks passed;
   installed replay checks are included in the running regression.
   A newer coordinator change retires this pair's transient private
   mutation/export/transfer caches only after both durable removal receipts.
   Public history, unrelated pair caches and ordinary saved server profiles
   remain intact. Its Qt regression is written and awaits the next build.

- Actual installed SS→WG helper-hang acceptance passed: Qt 3/3, zero
  failures/skips, 747.305s; CTest 37/37 in 53.17s. The service-owned routing
  helper was identified by executable, parent and start time and stopped with
  SIGSTOP. Signed Connected expired and selected TCP/UDP flows received no
  response; SIGCONT of the same helper restored a freshly authenticated path.
  Ordinary exit-loss/DIRECT-survival/reconnect and ordered removal also passed.
  This covers the token-bound helper health path, not SS domain/per-app,
  VLESS, service/OS crashes or Internet acceptance. Package SHA256:
  `8539775fcf65ebd52ae38dafc8c45b1d0402feffa6605838eb6dd11ced91cfff`.

- Installed SS→WG passed the complete frozen-launcher run: Qt 3/3,
  zero failures/skips, 1096.436s; Linux CTest 37/37 in 55.34s.
  Evidence covers reviewed SSH installation, production service IPC and signed
  Connected, selected versus DIRECT TCP/UDP, exit-loss revocation, explicit
  reconnect and ordered removal. It does not cover SS domain/per-app policy,
  helper hangs, public Internet or other platforms. The package SHA256 was
  `e0d4fe3a90e11f3acfbde59bd00b16cf2119bc5ced12c21557fe218dd7d93487`.
  Newer helper-bound health and route-ownership changes require fresh installed
  acceptance; this result must not be transferred to them.

- Reverse Qt-prepared AWG2→WG desktop/core/native/lifecycle passed (762.3s;
  3 passed, zero failed/skipped), including signed ready/lost/recovered checks
  with zero DIRECT calls. Both mixed Qt-prepared transport paths are verified;
  live service IPC/Connected and production split-policy remain unverified.

- WG→AWG2 passed the Qt-prepared transport path: installed repository profile →
  production `ConnectionController::prepareConnection` →
  `desktop.ProfileSession`/`SessionConfig.Compile` → routed core signed
  ready/lost/recovered checks with zero DIRECT calls, native DNS and lifecycle
  (807.6s; Linux36/36). DIRECT-default policy is deliberately fixture-injected;
  live `VpnConnection` split-policy, IPC and Connected are not covered here.

- WG→AWG2 installed saved-profile production routed-core health acceptance
  passed with DIRECT-default policy: ready → exit loss → recovered ready, with
  zero DIRECT calls in each phase, followed by native DNS/traffic and lifecycle
  removal (598.5s; Linux36/36 passed). Enable
  `AMNEZIA_TWO_HOP_INSTALL_CORE=1` with traffic mode.
  The core test uses mapped saved native fields, not the production Qt
  configurator/IPC/Connected path; it does not establish full split-policy or
  platform acceptance.
- Reverse AWG2→WG production routed-core ready/lost/recovered checks passed
  with zero DIRECT calls, plus native traffic and lifecycle (725.3s, no skips).

- WG→AWG2 app-installed, repository-saved native profile passed a separate
  real WireGuard device fixture: pinned fresh exit challenge, controlled UDP/TCP
  DNS through the tunnel, exit-loss rejection and recovery, followed by normal
  lifecycle removal (814.1s; 3 passed, zero failed/skipped).
  Enable `AMNEZIA_TWO_HOP_INSTALL_TRAFFIC=1` with lifecycle mode.
  The controlled resolver uses a separate internal benchmark network; RFC1918
  transit protection is not relaxed. Optional
  `AMNEZIA_TWO_HOP_INSTALL_CACHED_BUILDKIT=1` seeds only the build dependency.
  This is not production app Connected/split-tunneling or Internet acceptance.
- Reverse AWG2→WG saved-profile traffic/failure/recovery/lifecycle also passed
  (648.1s; 3 passed, zero failed/skipped), including a real AWG2 first leg.

- All four WG/AWG2 combinations passed opt-in lifecycle acceptance: recreate the production UI
  controller at Verify, recover the saved pair, finish profile import, recover
  Complete without a duplicate profile, then remove entry before exit through
  Removed. Run with `AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE=1`.
  This does not establish application-process restart or OS reboot behavior.
- AWG2→AWG2 also passed controller recreation at RemoveExit after entry
  removal, recovering the exact pending phase and finishing exit removal.
- WG→AWG2 passed saved-profile reload through an independent repository and
  exact profile preservation after Complete replay (without logging secrets).
- WG→AWG2 lifecycle installation passed with buildx removed from both hosts;
  prerequisites restored buildx on both before deployment. Reproduce with
  `AMNEZIA_TWO_HOP_INSTALL_MISSING_BUILDX=1 AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE=1`.
  This is not a completely fresh host: Docker, Python and systemd are present.
  Investigation found prerequisite oneshot startup waiting inside the 30-second
  SSH RPC. Startup now uses `systemd-run --no-block`; a 35-second systemd
  experiment returned in 35.01s without the flag versus 0.01s with it.
  Linux36 CTest passed. Post-fix paired acceptance was blocked before fixture
  startup by Docker Hub token-service connection refusal, not by Preflight.
  The original failed host's logs were not retained, so its exact apt outcome
  cannot be established.
- Post-fix paired missing-buildx WG→AWG2 lifecycle passed (674.8s):
  both hosts regained buildx, installation/profile reload/recovery/removal
  completed. Prerequisite inspection accepts only the two exact observed
  literal/escaped dollar serializations of the same ExecStart command; altered
  commands still fail validation. Linux36/36 passed.
- Removal under supervisor-lock contention returns a validated removal-bound
  incomplete receipt without desired-state or runtime effects. Entry removal
  must complete before exit removal can advance.

- AWG2→AWG2 paired app-controller/pinned-SSH installation and profile import
  passed with the same controlled DNS fixture and public native defaults.
  The launcher accepts independent entry/exit protocol arguments:
  `bash scripts/local-tests/two-hop-installer-ssh.sh amnezia-awg2 amnezia-awg2`.
  Both mixed combinations WG→AWG2 and AWG2→WG also passed. Verify/Activate return a bound
  incomplete receipt when the supervisor lock is busy, without admission
  effects; invalid actions still fail validation (Python140, Linux36 passed).
- Device export under supervisor contention returns an exact plan-bound busy
  receipt. The coordinator keeps activation pending without private import,
  cleanup or journal acknowledgement; malformed or mismatched receipts fail.

- **Paired app-controller/pinned-SSH WG→WG installation passed** on disposable
  systemd/Docker hosts: source builds, preparation, closed verification,
  activation and durable profile import. The fixture uses a synthetic UDP/TCP
  root-NS resolver, not public Internet egress. Reproduce after the full build
  with `bash scripts/local-tests/two-hop-installer-ssh.sh`. It is opt-in and
  skipped by default CTest. Full protocol/platform/Internet/reboot acceptance
  remains incomplete.
- Foreign-chain replace: `AMNEZIA_TWO_HOP_INSTALL_FOREIGN_REPLACE=1` plants a
  stale pair directory, leftover systemd unit and docker volume on the entry
  host before the install. The wizard must refuse the preflight naming the
  deployed chain, arm the replace action with the server-enumerated target
  list, tear the leftovers down through the pinned systemd teardown unit and
  finish the fresh install; the fixture then verifies from outside the client
  that nothing foreign survived. Reproduce with
  `AMNEZIA_TWO_HOP_INSTALL_FOREIGN_REPLACE=1 bash scripts/local-tests/two-hop-installer-ssh.sh`.
- Gateway admin-health destination must match the selected exit's health
  address/admin port; mismatches are rejected before remote effects. Native
  defaults now use `10.202.0.1:18080` consistently.

- Persistent-service installation stages entry inputs without running the
  legacy runtime reconciler alongside the supervisor. Install replay under a
  supervisor lock observes the exact bound durable job instead of failing.
  Python139 and Linux36 CTest passed.

- Native wizard health default is outside the exit tunnel subnet; public input
  validation rejects health/tunnel overlap and health/transport port collisions
  before remote effects (Linux build/36 CTest passed).

- Detached prerequisite job (Linux build/36 CTest and real systemd acceptance passed): persists exact
  public operation/source binding, launches a bounded root systemd recipe without
  needing Python on the target, and inspects exact unit source/command/limits.
  Both hosts are prepared sequentially before current preflight. Package-manager
  missing docker-buildx installation is verified on Ubuntu 24.04 in a disposable
  systemd host. Other distro package availability and full fresh-host SSH
  installer acceptance remain unverified.
- Production pinned-SSH prerequisite acceptance passed: a disposable Ubuntu
  host missing buildx is prepared through `TwoHopPrerequisites` and
  `TwoHopPinnedTransport`, reconnecting with the original SSH pin between polls.
  Run after the full build with `scripts/local-tests/two-hop-prerequisites-ssh.sh`.
  This prerequisite-only test is separate from paired deployment/profile import.

- Manual topology/QML wizard (full Linux build/36 CTest passed): Manual chooses
  Standard or Two-hop before protocol selection; automatic installation is
  unchanged. Two-hop UI exposes independent WG/AWG2 choices, SSH review/approval,
   resume/retry and ordered stop. Explicitly marked in development; the UI's
   prepared-host warning remains conservative pending broader bootstrap coverage.

- Asynchronous wizard controller (full Linux build/35 CTest passed): QML context
  `TwoHopInstallController` discovers both SSH identities, explicitly approves
  and persists topology/inputs, recovers saved reviews without repinning, and
  runs a single phase on a one-thread pool. Credentials remain memory-only.
  Private repository saves return to the owning UI thread; shutdown cancels the
  save waiter and joins SSH work before repository destruction.

- Persistent public installation inputs (full Linux build/35 CTest passed): exact schemas
  exclude secret fields and bind protocol/port/network selections to operation
  and topology. Production dispatcher refuses missing/changed persisted inputs.
  Records are excluded from backup.

- Preflight/production dispatcher (full Linux build/35 CTest passed): read-only checks for
  root Linux amd64/systemd/TUN/cgroup2/network tools/Docker+buildx on both reviewed
  sessions and rejects identical machine-id hashes. One-phase dispatcher links
  all core operations after detached prerequisite preparation.

- Reviewed SSH pair owner (Linux35/35 and SFTP passed): validates both endpoints
  against saved reviews before authentication and exposes two reused pinned
  transports only after both independent sessions succeed. No fallback.

- Core activation/import wiring (full Linux build/35 CTest passed): derives selected exit
  public pin from mutually bound saved identity/material/service preparation,
  then uses current activation/private export and native composition with the
  durable repository sink.

- Durable device repository sink (full Linux build/35 CTest passed): composes the pinned
  native profile, saves through ordinary server storage with explicit sync before
  success/notification, permits exact retries and refuses conflicting existing
  profiles. It does not change default server. Coordinator/UI wiring pending.

- Native device composition (full Linux build/35 CTest passed): strict snapshot schema and
  pair/protocol/public-pin checks feed the existing WG/AWG native parser, pin
  health on the selected container and retain AWG2 container identity. Composition
  neither imports nor persists a server. Production repository sink/UI pending.

- Activation/private-save coordination (full Linux build/35 CTest passed): exact saved entry
  preparation binds activation and private fetch. Caller-provided idempotent
  durable private sink must succeed before snapshot cleanup and final journal
  acknowledgement. Sink failure leaves pending activation and remote snapshot
  available for retry. Production profile repository/UI sink remains unwired.

- Current closed-path verification (Python138, Linux35/35 and installed pair
  passed): entry service --verify-closed checks fresh authenticated gateway
  health/listener/namespace under the service lock, requires running closed
  preparation and never writes activation. App persists the bound verification
  request and advances Verify only after current complete response; activation
  independently rechecks. No historical receipt grants readiness.

- Entry preparation coordinator (full Linux build/35 CTest passed): chains entry image and
  material with private exit-client fetch/staging, persistent service install,
  public receipt flush and exact-hash snapshot cleanup. Advances only to Verify;
  incomplete services remain pending and no device profile is issued.

- Exit preparation coordinator (full Linux build/35 CTest passed): reconciles saved image
  jobs then idempotent identity/material/service operations. Validated public
  receipts are flushed before PrepareExit acknowledgement. Incomplete services
  leave the parent pending; no current readiness/profile authority is inferred.

- Removal coordinator (full Linux build/35 CTest passed): executes at most one ordered
  removal action, persists journal intent before SSH, reconciles pending replay,
  and advances only after strict worker completion. Entry failure never invokes
  exit. Full installation orchestration/UI remain unfinished.

- App service removal plans (full Linux build/35 CTest passed): bind stop requests to saved
  original service plans, persist before SSH, and strictly verify completion.
  Worker completion does not itself acknowledge the cross-host journal.

- Public deployment journal (full Linux build/35 CTest passed): stores reviewed literal SSH
  endpoints/key fingerprints, topology, operation and bounded digest-only
  acknowledgement history. Loading replays legal transitions; stale snapshots
  cannot overwrite newer in-process state. No credentials/private profiles are
  accepted, and the journal is excluded from backup. This is bookkeeping, not
  proof of current path readiness; coordinator/UI integration remains pending.

- App activation/device-fetch integration (full Linux build/35 CTest passed):
  `TwoHopEntryActivationPlan` derives exact prepare+2 activation from the saved
  public entry request, persists before SSH and resumes against that same parent.
  Device fetch validates matching completed activation/material receipts, image/
  bundle/plan bindings and designated-UID path before pinned private download,
  then exact bytes/hash/schema before releasing output. Failure clears output.
  Separate exact-hash cleanup lets the caller persist the device profile first.
  No phase acknowledgement or Connected state is implied.
  Real SFTP/bootstrap regressions passed.

- Activation-gated device export (installed acceptance passed):
  `host_service.py --entry --export-device --uid ...` requires matching completed
  preparation, durable activation, running intent and a currently verified
  activated gateway/listener path. Private snapshots contain only device native
  profile and public bindings; metadata stdout contains no private material.
  UID is bound to the SSH sudo provenance. Shared reviewed snapshot publication
  and exact-hash cleanup also serve internal exit-client export. Device cleanup
  remains possible after stop/key loss. Python137 passed. App private fetch and
  user-profile composition/controller wiring are still pending.
  Two-installed-host traffic/signature/fail-closed acceptance now uses this
  production export API. Systemd recovery, full Linux build/35 CTest and
  SFTP/bootstrap regressions passed.

- Two-installed-host activated-path acceptance passed via
  `scripts/local-tests/two-hop-installed-pair.sh`. It creates two independent
  disposable systemd/Docker hosts and an isolated underlay, uses installed
  workers/services and real native material, then checks closed preparation,
  activation, exit-origin device traffic and pinned fresh-challenge identity,
  exit-loss fail-closed recovery, gateway namespace recreation and ordered stop.
  It seeds source-bound completed image receipts (image builds are tested
  separately), and reads a fixture device profile only after activation.
  This is not application/SSH/UI, public Internet or OS reboot acceptance.
  It exposed a real capability-empty-supervisor failure: host /proc PID namespace
  stat was denied. Namespace comparison now measures the exact inspected
  container's own kernel namespace through Docker exec, retaining equality
  checks without granting host ptrace capability. Python136 passed; installed
  activated-path test passed real device traffic from exit, fresh pinned exit
  signature, exit-loss fail-closed recovery, gateway namespace recreation and
  ordered durable removal. The fixture underlay uses an internal benchmark-range
  subnet, keeping exit anti-private forwarding rules intact. Full Linux build,
  35/35 CTest, real SFTP/bootstrap and image-job recovery regressions passed.

- Entry broken-pair removal (actual systemd acceptance passed):
  `MaterialEntryRuntime.for_removal` reconstructs exact container ownership
  exclusively from the public bound request/material journal. It does not read
  or regenerate entry keys, gateway config or installed image contents. This
  removal-only owner cannot reconcile/start listeners or gateway. Service stop
  persists stopped intent, closes admission and removes listener before gateway.
  Python134 passed. Real systemd stop after private material/config loss,
  full Linux build/35 CTest and SFTP/bootstrap regressions passed.

- Material-backed gateway isolation (actual systemd/Docker acceptance passed):
  the gateway now has a read-only root and config, a separate writable runtime
  directory, dropped capabilities with an exact allowlist, bounded resources and
  strict security/device/port/mount inspection. It cannot mount entry material
  or host journals. Current gateway image must match the source-verified entry
  runtime image. Health observations are bound to the running container's
  instance label/environment. Python133 passed.
  Real installed entry/exit systemd recovery and WG→AWG2/WG traffic regressions
  passed; full Linux build, 35/35 CTest, SFTP/bootstrap and image-job recovery
  regressions passed.

- App entry material/service integration (full Linux build/35 CTest passed):
  `TwoHopEntryMaterialPlan` binds the completed entry image and public protocol
  spec, persists pending before SSH and recovers the exact request. Pending entry
  material is excluded from backups. `installEntryServicePersisted` reuses private
  gateway staging and installs the persistent closed entry service without
  requiring a pre-created volume or manual host effects. Polling uses shared
  strict process-only receipt parsing. Installer controller/UI wiring is pending.

- Persistent entry supervision/activation (closed-service systemd acceptance passed):
  `host_service.py --entry` reuses owned unit installation and durable running/
  stopped state. Closed preparation is the default; a separate exact-bound
  activation request requires current closed gateway/listener observations in
  the same live namespace before persisting desired admission. Reconciliation
  closes admission on unhealthy/stale observations or namespace repair, and
  waits for listener readiness before reopening. Python131 passed.
  Actual activated installed two-host/reboot acceptance and key-loss removal
  recovery for entry remain unfinished; gateway container isolation also still
  needs hardening. These are not a finished installer.
  Real installed entry service with an intentionally unavailable exit remained
  closed, recovered gateway/supervisor SIGKILL and stopped durably with unchanged
  keys. Exit systemd and WG→AWG2/WG traffic regressions passed. Full Linux build,
  35/35 CTest, SFTP/bootstrap and image-job recovery passed; installed
  activated-path acceptance is still pending.

- `MaterialEntryRuntime` (actual Docker acceptance passed) now replaces the
  default pre-staged-volume path in installed `HostJob`: it binds completed entry
  material/image/source to the prepare-entry operation, validates private gateway
  network separation, and launches the production listener with read-only material
  and an explicitly inspected hardened container. Closed preparation requires a
  fresh listener process observation for its current instance, not merely Docker
  Running. This still does not implement persistent entry supervision/activation.
  Python126 passed. Real installed listener startup, SIGKILL/recreation and
  unchanged native keys passed, along with WG→AWG2/WG traffic/failure suites.
  Updated full Linux build, 35/35 CTest, real SFTP/bootstrap and installed
  image-job recovery regressions passed.

- `entry_runtime.py` (real traffic acceptance passed): WG/AWG2 first-leg
  listener using shared immutable native material, namespace/instance guards,
  parent-bound native process, underlay response mark and private ephemeral
  files. It owns no routes, firewall or admission. Real-entry fixture now uses
  this listener instead of manually configuring its server. Python119 passed;
  runtime archive now has eleven modules, host bundle remains fourteen.
  Real WG→AWG2 and WG→WG with the production entry listener passed DNS/link
  failure/recovery, closed staging, interface recovery and gateway SIGKILL
  lease-expiry/restart checks. Updated full Linux build, 35/35 CTest,
  SFTP/bootstrap and installed image-job regressions passed.
  Automatic entry material staging, host ownership and persistent service still
  require integration before this becomes an installer.

- `entry_material_job.py` (installed acceptance passed): first-leg native
  material generation bound to a completed entry image/source/topology/operation/
  bundle. It reuses the exit material generation journal/container boundary,
  but requires no exit identity and explicitly refuses the inherited internal
  client export API. Pending precedes crypto; completed-key loss cannot regenerate
  material. Python123 passed. Host bundle now has fifteen modules.
  Real installed entry/exit material and exit host-owner acceptance, full Linux
  build with 35/35 CTest, and SFTP/bootstrap regressions passed.

- `host_service.py` (real systemd acceptance passed): durable exit-service plan
  and desired state, owned systemd unit installation, restart-on-failure and
  Docker restart propagation. Pending precedes effects; stopped desired state
  rejects old install replay. Exact public ownership checks allow removing an
  exit container even after private-key loss. Unit/root observation never grants
  readiness, admission or profile issuance. Python discovery passed 116 tests.
  Host bundle now has fourteen modules; runtime archive remains ten. App
  service-plan integration, entry listener/lifecycle and other protocols remain
  unfinished.
  Disposable systemd PID 1 acceptance passed actual unit installation, container
  and supervisor SIGKILL recovery, Docker-service restart, unchanged private keys
  and durable no-resurrection stop. This does not establish host OS reboot
  acceptance. Updated full Linux app/service build, 35/35 CTest, real
  SFTP/bootstrap and installed image-job recovery regressions passed.
  App-side `TwoHopExitServicePlan` now has persisted-before-SSH installation,
  recovery and process polling (full Linux build and 35/35 CTest passed). It binds matching completed
  material/identity and public runtime health parameters; pending service settings
  are excluded from backups. This is not yet wired into the installer controller.

- Host `ExitRuntime` validates completed material/
  identity/image-source binding, creates a resource-bounded read-only exit
  container with separate private state and read-only identity/material mounts,
  and refuses changed command/security/network/mount settings. Reconciliation
  recreates a stopped container with a fresh instance ID without rotating keys.
  Fresh process observation is instance-bound and is not readiness/admission.
  Python discovery passed 110 tests. Actual installed-worker/Docker acceptance
  passed hardened startup, SIGKILL/recreation with unchanged keys, removal and
  refusal to adopt/delete a foreign container. Both production-exit traffic
  suites passed too. Docker CAP_ name normalization preserves an exact
  capability allowlist; CAP_SYS_ADMIN is explicitly rejected.
  The host worker bundle now has thirteen
  modules, sharing the container-side schema validation; runtime archive has ten.
  Persistent host service installation and app lifecycle orchestration remain
  unfinished. Updated full Linux app/service build, all 35 CTest suites,
  real SFTP/bootstrap and image-job SIGKILL/inherited-lock regressions passed.

- `exit_runtime.py`: namespace-owned WG/AWG2 exit
  listener and private signed/HMAC health, bound to saved material and public
  identity. Exact peer forwarding/NAT, private-WAN destination guard and IPv6
  forwarding drop are installed before listener startup. Native children share
  the gateway's parent-death process helper. Public status reports process
  observation only, never readiness or admission. Python discovery passed 104
  tests. Real WireGuard-device→AWG2/WG production-exit-owner suites passed with
  a separate WAN peer, DNS/link/process-loss recovery, denied private health over
  the public underlay and graceful exit cleanup. The fixture waits for native
  first-leg handshake retransmission after intentionally closed admission.
  Updated full Linux app/service build, 35/35 CTest, installed identity/material/
  export and real SFTP regressions passed. Host lifecycle/
  services, other exit protocols and installer wiring remain incomplete.

- Private service-client export/read:
  the root material job revalidates current private state and publishes a
  designated-SSH-UID 0600 snapshot containing only the native service profile,
  admin health key and public binding metadata. Signing and server VPN keys
  stay on exit. CLI export UID must match sudo provenance. App fetching uses
  the reviewed SSH/SFTP connection and validates exact path, binding, size,
  hash and snapshot fields before returning any private bytes. Initial installed
  root and non-root designated-user export passed (the latter cannot read the
  private exit identity); Python discovery passed 99 tests. Full Linux app/service
  build, all 35 CTest suites and real SFTP/bootstrap regression passed.
  A follow-up adds exact-hash, non-recursive,
  idempotent snapshot cleanup and app construction of a private entry gateway
  plan from the fetched profile/admin key. It checks matching topology and the
  next operation revision before using the existing staged gateway import.
  Python discovery passed 100 tests; full Linux app/service build, 35/35 CTest,
  real root/non-root export cleanup/re-export and SFTP regressions passed.
  This does not acknowledge PrepareExit,
  start a complete listener deployment, activate entry or issue profiles;
  full installer/controller integration remains unfinished.

- App-side `TwoHopExitMaterialPlan` validates a completed
  identity receipt, binds a public allowlisted protocol spec to the topology,
  persists before SSH effects and recovers the exact pending request. A material
  acknowledgement neither activates entry nor permits profile issuance. The
  installer/controller does not call it yet. Latest-source full Linux app/service
  build, 35/35 CTest and explicit named persistence/recovery test passed;
  installed identity/material and real SFTP regressions also passed.
  `HeaderProtectionKey` is rejected in this public request path; supplying it
  requires a future private-spec transfer, not logged command arguments.

- `exit_material_job.py`: host-side initialization
  bound to the exact completed exit image/identity request plus protocol spec.
  It revalidates the actual image/identity, persists pending before Docker
  material effects and calls the image-installed initializer in an isolated
  read-only/network-less container. Receipts expose only public metadata and
  material digests; missing completed keys are not regenerated.
  Python discovery passed 95 tests. Installed-job/native-crypto acceptance passed
  generation, unchanged private exit identity, stable material replay, pending
  root-ack recovery and no regeneration after completed-material deletion.
  Its image-job prerequisite receipt is synthetic. The host bundle now has eleven
  modules; the full Linux app/service build, all 35 CTest suites and real
  SFTP/bootstrap/staging/deadline regression passed for that expansion.
  This has no service-client export, listener lifecycle or installer caller.

- `exit_protocol_data.py`: container-side private
  WireGuard/AWG data generation with separate server/service-client keypairs,
  PSK, single-peer exit configuration and validated native client profile.
  The runtime fixture now consumes this renderer for WG/AWG2 instead of its
  own equivalent configuration. Python discovery passed 86 tests; production
  runtime rebuild and all five synthetic-ingress exit regressions passed.
  All five real WireGuard-ingress regressions also passed, with authenticated
  first-leg handshakes. The full Linux app/service build with the updated embedded
  source archive and all 35 CTest suites passed.
  A follow-up initializer adds pending-before-crypto
  journaling, unique 0600/fsynced atomic publication, digest-checked replay and
  refusal to regenerate missing completed material. Python discovery passed
  91 tests, including failed-generation retry and hardlink/symlink rejection.
  Its opaque binding must still be validated by a future host data job;
  it is not an authorization boundary. Host data jobs, service-client transfer,
  listener startup and OpenVPN/proxy generation are not implemented.
  The rebuilt production image passed all five synthetic-ingress exit suites;
  WG/AWG2 use the private persisted material with stable replay. All five
  real-WireGuard-ingress regressions passed too. After the final size-bound
  check, runtime rebuild/five exit suites and the full Linux app/service build
  with all 35 CTest suites passed.

- Runtime acceptance now has an optional real WireGuard device-to-entry leg
  (`scripts/local-tests/two-hop-real-entry.sh`) instead of synthetic ingress.
  It passed with AWG2, WireGuard, OpenVPN, Xray and Shadowsocks exit legs,
  including closed staging and link/DNS/process-loss recovery and explicit
  authenticated first-leg handshake assertions. This namespace fixture
  uses an already-built runtime; it is not an installer, public Internet,
  all-first-leg-protocol or host-reboot acceptance.

- Private SFTP reads now validate owner-only directories and regular 0600
  files, bounded size, exact EOF and SHA-256 before returning bytes. Failure
  clears caller output; no source is deleted and no secret is logged.
  `PinnedSshSession::downloadPrivate` reuses the reviewed management connection.
  Real acceptance passed positive/negative and stalled-read checks, including
  pinned-wrapper reads and subsequent commands on the same reviewed session.
  The updated full Linux app/service build and all 35 CTest suites passed.
  This is a transfer primitive, not service-client generation/distribution.

- `exit_identity_job.py`: durable identity
  initialization bound to a completed exit image job and image-source digest.
  It calls the native key initializer in an isolated, read-only, network-less
  container with only the private exit identity directory mounted writable.
  Completed-key loss and changed public pins fail closed, never rotate a key.
  Unit discovery passed 82 tests; installed-worker/native-crypto acceptance passed
  actual key generation, private permissions, stable pin, pending replay and
  completed-key-loss rejection. Its image-job prerequisite journal is synthetic.
  `TwoHopExitIdentityPlan` adds persisted app invocation/recovery with strict
  role/topology/image/bundle/pin binding; the ten-module Linux app/service build
  and all 35 CTest suites passed, including an explicit named identity-recovery
  test. Real SFTP/bootstrap/staging regression also passed with ten modules.
  This starts no VPN/health service
  and grants no activation or device-profile permission.

- Production runtime packaging is in progress: `two_hop/Dockerfile.runtime`
  builds the health service and TUN/SOCKS bridge from the pinned Go module and
  installs the server protocol tools. Its public-only, deterministic Docker
  context is generated by `scripts/package-two-hop-runtime.py` and embedded by
  CMake; no user profiles, identities or local build outputs enter it.
  The published AWG base currently supports amd64 only; this does not establish
  arm64 server support. The resource-capped image build and real second-leg
  acceptance passed for AWG2, WireGuard, OpenVPN, Xray and Shadowsocks, using
  image-installed workers/helpers rather than mounted native artifacts.
  The Alpine 3.19 AWG base has no `wireguard-go` package; the userspace fallback
  is built from the already pinned Go dependency instead. Linux app/service
  packaging and all 35 CTest suites passed.
  Image/volume provisioning is not wired into an installation controller yet.
- `image_job.py`: pending-before-build source publication, bounded archive
  validation, detached execution, exact receipts and failure/retry. An owned
  host-wide BuildKit is limited to 2 CPU/4 GiB and one concurrent build vertex;
  Docker clients inherit operation/global locks across Python parent death.
  The host worker bundle now contains ten modules. Python discovery previously passed
  71 tests. Installed-job/BuildKit acceptance passed after enabling the official
  DinD cgroup-v2 setup and validating Buildx-normalized TOML semantics rather than
  byte formatting. The final role/topology-bound request regression also passed.
   Real installed-job acceptance also passed SIGKILL of the Python build worker:
   the orphan Docker client retained operation/global locks, polling stayed
   pending and recovered a pinned receipt after release. The fixture gates the
   client before exec of real Docker/BuildKit; it does not simulate host reboot.
   Installer/controller integration remains outstanding.
- `TwoHopWorkerBundle` and `TwoHopImagePlan`: shared application-side worker
  staging/bootstrap and persisted role/topology/source-bound image requests are
  implemented with separate recovery/polling APIs. Unknown, failed or unpinned
  image receipts fail closed; no operation acknowledgement or activation is
  implicit. The shared staging refactor and new Qt tests passed a fresh full
  Linux app/service build and all 35 CTest suites. The Qt→Python request-digest
  contract test also passed an explicit named invocation after fixing stale
  AUTOMOC inputs in the local build runner. Python discovery passed 75 tests;
  real SFTP/bootstrap/staging regression also passed.
  This API is not connected to an installer/controller or GUI.

- `bootstrap_workers.py`: trusted self-contained bootstrap verifies all ten
  staged modules before root publication. Immutable manifest-addressed bundles
  preserve old worker code and pair state across updates. Six unit tests and
  real SFTP/inline-bootstrap/installed-importer acceptance passed.
- `TwoHopEntryPlan` / `TwoHopSshWorker`: application-side staged prepare-entry
  over the existing SSH session, with private uploads and bound public receipts.
  It never activates admission or acknowledges an operation implicitly. The
  first full build with its mock-transport Qt suite passed all 35 suites.
  Persisted-request/old-bundle recovery and bounded command execution passed the
  follow-up Linux app/service build and all 35 CTest suites. Real pinned-session
  acceptance passed private uploads, wrong-host-key rejection, JSON collection
  with large stderr and stalled-command deadlines.
  No GUI installer invokes this worker yet; image/volume/profile
  staging, full journal persistence and remaining deployment phases are unfinished.
- `prepareEntryPersisted` now writes the public pending operation and exact
  request through existing `SecureQSettings`, checks `sync()` before SSH effects,
  rejects conflicting/corrupt records and retains them on unknown remote results.
  `pendingEntry` restores polling, including the selected older worker bundle.
  The record contains no gateway/SSH secrets and is excluded from app backups.
  This is not a full lifecycle journal: transition/cleanup reconciliation and
  recovery across worker-version changes remain unfinished. Follow-up
  Linux app/service build and all 35 CTest suites passed for this addition,
  including pending-record restart recovery and conflict/corruption rejection.
- `stage_transfer.py`: trusted inline code locates the same UID/request-digest
  private transfer directory after a lost SSH reply, verifies exact file hashes
  and reuses completed files. Interrupted regular files are removed only after
  all directory entries pass owner/mode/type/single-link checks; unexpected files
  and links fail closed. No root-installed files are touched. Six unit tests and
  real SFTP partial-transfer/retry/bootstrap/cleanup acceptance passed. The
  application integration and retry receipts passed the full Linux app/service
  build and all 35 CTest suites.

- `SshSession::uploadPrivateFileToHost` / `privateSftpUpload.*`: private SFTP
  staging over the existing authenticated SSH connection. Exclusive creation,
  0600 permissions, canonical private owner directory, ancestor checks, bounded
  size and verified close/length; no secrets in shell commands or logs. Ordinary
  SCP installation is unchanged. Real loopback OpenSSH acceptance passed,
  including two uploads on one session and a stalled subsystem. Since blocking
  libssh SFTP ignored its normal timeout, an independent socket-shutdown deadline
  bounds the entire operation and cleanup. Full Linux application/service build
  after this API addition passed all 34 suites. Session options are not changed.
- `import_staged.py`: privileged import from private SSH-user staging into a
  new root-owned gateway/request file, with stable bounded read, digest, schema,
  pair and owner/path checks, exclusive atomic publication and fsync. Identical
  retries do not overwrite state. Python discovery passed 47 tests; real
  SFTP→host-import/retry acceptance also passed. The worker dependency set is
  now embedded in application resources; automatic installer wiring is pending.

- `server_scripts/two_hop/host_runtime.py`: closed-only lifecycle for already
  staged, pair-labelled entry containers. It stops/removes a listener before
  restarting its namespace owner, detects stale shared namespaces by actual
  namespace inode, requires pinned images and pair-owned data volumes, and
  serializes reconciliation. Nine unit tests pass. This has no installer/CLI,
  image/data staging, activation or remote operation receipts yet; it is not the
  complete deployment orchestrator. Actual nested-Docker lifecycle acceptance
  passed with sleeping fixture images and synthetic health receipts: owner
  restart/recreation, listener binding to the current namespace and persistent
  pair volume retention. This is independent of the real VPN-runtime suite.
- `server_scripts/two_hop/host_job.py`: durable, owner-only pending/completed
  receipts for **prepare-entry only**, binding pair, operation, revision and
  canonical request digest. Lost completion replies can be read back without
  repeating the effect; unknown results remain pending. Five unit tests pass.
  It does not stage images/data, implement the other cross-host steps or
  activate admission. A completed receipt is historical, not current readiness.
- `server_scripts/two_hop/exit_proxy_config.py`: non-mutating Xray/Shadowsocks
  exit routing overlay for the exact private health /32 and two health ports.
  It preserves the existing private-address guard and adds a dedicated outbound
  whose final rules block all other destinations. Unit tests pass; the real
  proxy fixture consumes this renderer instead of hand-written exceptions.
  Real Xray/Shadowsocks acceptance passed, including a negative test proving
  that an adjacent port on the same private health IP remains blocked.
- `twohophealth.LoadOrCreateIdentity` and health-helper `--initialize-identity`:
  exclusive, atomic private identity publication; retries/concurrent workers do
  not rotate the administrative HMAC or exit Ed25519 keys. Corrupt/mismatched
  identities fail closed instead of being replaced. Only the separate public
  identity is emitted on stdout. Race tests passed, including unsafe-parent
  rejection. All five real second-leg runtime fixtures passed with generated
  identities and repeated initialization preserving the same public pin.

- `server_scripts/two_hop/gateway_runtime.py`: private entry-namespace supervisor
  with closed startup, explicit operator admission, owned-interface recovery,
  single-instance locking and private diagnostic/control files. This is not the
  host installer. Real second-hop AWG/WG fixtures passed staging, encrypted-link
  failure and interface recovery; the first leg in these tests is synthetic.
  Additional SIGKILL/lease-expiry and supervisor-restart acceptance passed for
  both AWG2 and WireGuard. This does not establish host-reboot reconciliation.
  A subsequent live-tunnel DNS-failure test exposed a close-transition defect:
  status became closed while old nft set elements could still admit traffic.
  Explicit atomic set flushing fixed this defect: the real AWG2/WG fixtures
  passed with the compiled exit service, including DNS-failure closure and
  recovery. The broader synthetic open→closed regression also passed, along
  with 22 Python tests, three focused Qt suites and actual TUN bridge acceptance.
- `cmd/amnezia-two-hop-health`: Linux exit service for separate administrative
  HMAC and public signed client checks, backed by expiring cached TCP/UDP DNS
  egress readiness. The new command compiles; package race tests pass, including
  authentication and resolver transport checks. Installed-service acceptance
  and packaging are still outstanding. Command configuration/freshness tests
  now also pass with the race detector. The AWG2/WG namespace fixtures passed
  independent OpenSSL verification of signed ready/not-ready replies using only
  the public pin. Equivalent OpenVPN server-runtime acceptance also passed,
  including TLS peer setup, DNS failure, interface recovery and SIGKILL/restart.
  Device-side OpenVPN probe integration remains unimplemented. Xray TLS/VLESS
  and Shadowsocks-2022 second-hop runtime fixtures also passed;
  these still use synthetic first-leg ingress, not a full protocol-pair matrix.
  The first Xray fixture was rejected because v26.7.28 removed `allowInsecure`;
  it now pins the disposable TLS certificate with `pinnedPeerCertSha256`.
  Proxy supervisor crash recovery passed, including release/recreation of the
  local SOCKS listener after SIGKILL.
  Current proxy integration exposed two additional requirements: local SOCKS
  traffic must stay outside tunnel policy routing, and the exit proxy's private
  destination guard must explicitly permit only the pair's health IP/ports.
  Xray v26.7.28 `freedom.finalRules` supports this narrow exception; do not disable
  private-address protection globally. The fixture implements it. Foreground
  adapter processes use Linux parent-death signalling; proxy crash/restart
  acceptance after this change passed.
- The server bridge's private SOCKS wrapper corrects the SDK's UDP ASSOCIATE
  source-endpoint field for strict Xray SOCKS servers. Device backends are not
  changed. Real Xray/Shadowsocks tests passed; the synthetic bridge fixture now
  enforces this field rather than silently accepting a remote destination.

- `core/models/selfhosted/twoHopConfig.*`: explicit topology references, protocol
  descriptors and acknowledged-operation journal model. No credentials in the
  topology. Serialization rejects unknown policies, IPsec, non-VPN services and
  noncanonical revisions. This model is not yet wired into repository persistence.
- `core/models/selfhosted/twoHopConnectionCheck.*`: strict client-side connection
  gate with a pinned Ed25519 exit identity, fresh challenge, session/request
  binding, bounded verification and freshness. Connected to `VpnConnection`;
  Linux application integration tests and both full builds passed.
- Container serialization preserves `twoHopHealth`, including invalid metadata
  so it fails closed rather than silently disappearing. Connection preparation
  validates the descriptor; protocol-settings edits retain the existing pin.
- Desktop Xray/Shadowsocks probes explicitly use the selected local authenticated
  SOCKS5 session and a forced health-destination VPN outbound rule. Desktop
  WG/AWG now have a bounded peer-bound IPC path into the routed core's selected
  VPN outbound. Strict two-hop profiles select that core on Linux/Windows without
   changing ordinary single-hop settings. The second full Linux application/service
   build passed all 34 CTest suites after this IPC integration.
  OpenVPN, legacy/native and mobile backend probe adapters are not implemented
  yet and explicitly reject two-hop setup.
  This is unfinished integration, not an approved reduction of protocol/platform
  coverage. OS-only restore paths also require separate integration/acceptance.
- `native/routing/twohophealth`: bounded public Ed25519 exit responder for the
  client's fixed TCP challenge. Its authenticated-response, readiness-transition
  and real TCP tests have passed under the race detector.
- `engine.Runtime.ProbeTunnelHealth`: fixed private-IP challenge sent directly
  through the selected VPN adapter, with cancellation and a bounded deadline.
  Real encrypted loopback AWG and WG fixtures prove it bypasses a DIRECT default
  without a DIRECT fallback on failure. Shared mobile/desktop session delegates
  exist; native mobile binding integration is still pending.
- `server_scripts/two_hop/client_config.py`: private service-client configuration
  rendering for WG/AWG/OpenVPN and Xray/Shadowsocks. It separates transport marks,
  routing/DNS ownership and interface names. These renderers are unit-tested, not
  evidence of successful deployment/interop of every protocol or advanced setting.
- `server_scripts/two_hop/network_policy.py`: native nftables policy in a dedicated
  entry network namespace, default-closed admission, marked tunnel routes with a
  terminal blackhole, expiring readiness lease and IPv6 block. No host-wide
  firewall modification or global rule flushing.
- `server_scripts/two_hop/health.py`: authenticated challenge/response primitives
  binding pair identity and fresh nonce; bounded exit DNS UDP/TCP connectivity
  checks, expiring exit-health cache and admission update primitive. Long-running
  responder/monitor supervision and installation remain to be integrated.
- `native/routing/serverbridge`: Linux server-only TUN/gVisor to private loopback
  SOCKS5 bridge using the pinned shared SDK. No direct outbound, OS auto-routes or
  host-DNS fallback; no change to device routing policy. TCP and UDP work in the
  synthetic runtime fixture.

## Network contract

The proposed namespace owner holds the entry server, independent second-hop
client and (for proxy second hops) TUN/SOCKS bridge. Their PID namespaces must
remain separate, since existing startup scripts kill protocol processes by name.
An orchestrator must handle gateway namespace recreation and dependent restarts;
blindly restarting a gateway container is insufficient.

| Low 16-bit socket/packet mark | Purpose |
| --- | --- |
| `0xa200` | encrypted second-hop transport, uses main/WAN routes |
| `0xa201` | encrypted entry transport/replies, admitted only while ready |
| `0xa202` | user traffic, uses table 202 through `hop0` |
| `0xa203` | authenticated readiness probe, through `hop0` even while closed |

The entry IP server must mark its encrypted sockets, not decrypted user traffic.
Proxy entry replies are classified by conntrack; new proxy connections follow
the second hop. Decrypted ingress marks are overwritten.

Egress enforcement is in **postrouting**, after mark-based OUTPUT rerouting.
An OUTPUT-interface check can see the initial route instead of the effective
egress interface. Replies must retain a valid initial main route even when the
second hop disappears; a blanket pre-OUTPUT blackhole would also kill legitimate
entry transport replies.

Readiness is a kernel-expiring lease, not a permanent boolean. It gates incoming
original WAN flows, user transit and entry transport replies. Second-hop transport
and marked health probes remain possible while closed. The monitor must renew
only after successful authenticated second-hop and exit checks. Its failure or
hang must not leave admission permanently open.

Two independent tunnels are not a single end-to-end cryptographic handshake.
Blocking admission does not guarantee every device protocol changes its UI state
to “disconnected”: some clients report local interface startup as connection.
Strict “Connected only after full-chain verification” is an approved requirement.
It requires client-flow integration and separate acceptance tests, not just a
server firewall. Probes must be executed by the selected VPN transport; a normal
GUI network request can follow DIRECT application/site exclusions and is not
acceptable evidence.

The device profile pins a separate exit signing public key; it must never contain
the administrative HMAC health key. Client health uses a fixed-size `AMZC` TCP
request (4-byte magic + 32-byte fresh challenge), and a 101-byte reply (magic,
challenge, one-byte readiness, 64-byte Ed25519 signature). The signature binds the
domain `amnezia-two-hop-client-health-v1`, NUL, canonical pair UUID, NUL, challenge
and readiness byte. The exit signing identity must survive protocol changes.

## Local verification

Linux IFW fallback tooling was built from official IFW 4.11.0
(`aac2cf9c93b80a0f5959ab6c8a00bc378c54fdec`) and static Qt 6.9.1.
`scripts/local-tests/build-two-hop-ifw-source.sh` uses the extracted,
commit-named source directories configured by `AMNEZIA_STATIC_QT_SOURCE` and
`AMNEZIA_IFW_SOURCE`, builds sequentially in the dedicated
`amnezia-two-hop-ifw-build` volume, and rejects shared-Qt linkage in
`installerbase`. Tooling build passed; this alone does not verify the app package.
CPack IFW subsequently generated `AmneziaVPN_5.1.0.0_linux_x64.run` in the
full-build volume. Rebuild and package sequentially with
`bash scripts/local-tests/build-two-hop-linux-package.sh`.
Actual install/service/IPC acceptance is still required; package generation
alone is not a release-readiness result.
The real-package app fixture exposed a client platform-guard defect:
`LocalSocketController::activate` used service-only `MZ_*` macros, sending
routed profiles to legacy WG while health probes targeted the idle routing
backend. It now uses Qt desktop platform macros. The focused `EndpointIpc`
regression verifies exact routed activation without `MZ_*` defines and passed,
as did Linux CTest 36/36. Actual routed-backend startup remains under
investigation; this is not signed Connected acceptance.
Subsequently, the real IFW-installed Linux service and production
`ConnectionController`/`VpnConnection` passed WG entry → AWG2 exit acceptance:
fresh signed Connected, exit-loss revocation, explicit disconnect/reconnect
to signed Connected, and ordered paired removal (655.6 seconds, 3 passed,
0 failed/skipped; Linux CTest 36/36). Run with
`AMNEZIA_TWO_HOP_INSTALL_APP=1 AMNEZIA_TWO_HOP_INSTALL_TRAFFIC=1
AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE=1` using `two-hop-installer-ssh.sh`.
The app fixture exclusively owns device keys, installs an actual IFW package,
and uses isolated systemd/D-Bus/resolved. Its controlled DNS uses TEST-NET
192.0.2.0/24 because the production validator reserves 198.18.0.0/15 for
FakeIP. This does not establish split-flow or public Internet acceptance.
The reverse AWG2 entry → WG exit passed the same installed-service/app
assertions (627.4 seconds, 3 passed, 0 failed/skipped). Earlier attempts failed
before activation while pulling BuildKit or installing Alpine packages;
this successful retry does not establish reliable cold bootstrap.
With `AMNEZIA_TWO_HOP_INSTALL_SPLIT=1`, WG → AWG2 also passed actual
device UDP split-flow acceptance (574.4 seconds, 3 passed, 0 failed/skipped):
production Qt schema-v2 policy defaults to DIRECT, selecting one UDP port
for VPN. Fresh source-echo challenges identify the exit host versus device.
Exit loss blocks the selected flow without DIRECT fallback, while the
DIRECT flow remains usable; both recover after reconnect. This is limited
to controlled UDP/CIDR/port routing, not domain/app/TCP/Internet acceptance.
The reverse AWG2 → WG UDP split-flow scenario also passed (548.0 seconds,
3 passed, 0 failed/skipped), including exit-loss blocking and DIRECT survival.
WG → AWG2 subsequently passed the extended TCP + UDP split-flow scenario
(555.6 seconds, 3 passed, 0 failed/skipped; Linux CTest 36/36).
Both transports independently verify exit/device source identity before loss,
selected-flow failure without DIRECT fallback during exit loss, DIRECT survival,
and routing recovery after reconnect. Domain/app/Internet acceptance remains open.
AWG2 → WG passed the same TCP + UDP assertions (619.8 seconds, 3 passed,
0 failed/skipped), completing both mixed combinations for controlled port routing.
With `AMNEZIA_TWO_HOP_INSTALL_DOMAIN=1` (also requires SPLIT/APP),
WG → AWG2 passed system-resolved domain TCP/UDP acceptance (580.9 seconds,
3 passed, 0 failed/skipped; DNS fixture tests 4/4): two `.test` names resolve
to the same controlled address but follow different domain routes, with actual
exit/device source checks. Exit-loss blocking, DIRECT survival and reconnect
also passed. Native DNS is configured on the fixture interface that actually
reaches the DNS server. This is controlled DNS, not per-app or Internet evidence.
AWG2 → WG passed the reverse domain scenario as well (527.6 seconds,
3 passed, 0 failed/skipped).
With `AMNEZIA_TWO_HOP_INSTALL_SCOPE=exclude` (requires SPLIT/APP),
WG → AWG2 passed installed per-app TCP/UDP acceptance (518.5 seconds,
3 passed, 0 failed/skipped; Linux CTest 36/36). Identical selected-port
requests from the normal executable exit through VPN; a separately copied
executable excluded by production app settings uses DIRECT. Exit-loss blocking,
excluded-process DIRECT survival, signed reconnect and removal passed.
Fixture executables live under `/opt/two-hop-fixture`, not the noexec `/run`;
private profiles remain in the restricted runtime directory. Preparation errors
stop the fixture before the UI test. This is controlled Linux evidence,
not include-mode, other-platform or Internet acceptance.
AWG2 → WG subsequently passed include-mode per-app TCP/UDP acceptance
(526.1 seconds, 3 passed, 0 failed/skipped), including both source identities,
exit-loss blocking, out-of-scope DIRECT survival, signed reconnect and removal.
Combined domain/per-app coverage and the opposite scope mode for each direction
remain separate acceptance items.
Combined domain/per-app scenarios subsequently passed: WG → AWG2 include
(554.7 seconds) and AWG2 → WG exclude (585.7 seconds), each 3 passed,
0 failed/skipped. Together with the standalone scope runs, both include/exclude
modes are covered for each mixed direction on the controlled Linux fixture.
`AMNEZIA_TWO_HOP_INSTALL_HOST_RESTART=1` passed WG → AWG2 with domain/include
rules (586.1 seconds, 3 passed, 0 failed/skipped; helper tests 4/4).
The entire disposable exit systemd host is stopped and started; its enabled
supervisor restores service without a manual VPN unit start. Signed Connected
revocation, selected-flow blocking, DIRECT survival, explicit client reconnect,
restored TCP/UDP source identities and removal passed. This establishes
container-host recovery, not physical OS reboot or automatic client reconnect.
AWG2 → WG passed the same whole-exit-host recovery with domain/exclude
rules (567.9 seconds, 3 passed, 0 failed/skipped).
With `AMNEZIA_TWO_HOP_INSTALL_RESTART_ROLE=entry`, WG → AWG2 passed
whole-entry-host stop/start recovery with domain/include rules (547.6 seconds,
3 passed, 0 failed/skipped; helper tests 4/4). Persistent entry service recovery,
signed state revocation/reconnect, selected-flow rejection, DIRECT survival,
restored TCP/UDP identities and ordered removal passed. The same container-host,
explicit-reconnect limitations apply.
AWG2 → WG passed whole-entry-host recovery with domain/exclude rules too
(632.8 seconds, 3 passed, 0 failed/skipped), completing entry/exit container-host
recovery in both mixed directions.
`AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD=1` passed WG → AWG2 domain/include:
the disconnected parent syncs settings, then a fresh process loads the same
durable pair and policies without reapplying them. Signed Connected and real
TCP/UDP domain/per-app source checks passed; child disconnect precedes removal.
Parent 3/3 (516.2 seconds), child 3/3 (2.4 seconds), no failures/skips;
Linux CTest 36/36 and actual IFW package passed. This is fresh-process reload,
not parent termination/crash recovery or simultaneous tunnel ownership.
AWG2 → WG domain/exclude passed fresh-process reload as well:
parent 3/3 (583.7 seconds), child 3/3 (2.5 seconds), no failures/skips.
With `AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH=1` in addition to PROCESS_RELOAD,
WG → AWG2 domain/include passed forced UI-process termination while connected:
after real flow verification the child is killed without disconnect, CrashExit is
asserted, and a replacement loads the same durable store. Fresh signed Connected
and TCP/UDP domain/per-app source checks passed again, followed by disconnect
and ordered removal. Parent 3/3 (540.9 seconds), replacement 3/3 (2.8 seconds),
no failures/skips; Linux CTest 36/36. This does not establish service/OS crash
recovery or uninterrupted traffic guarantees during UI replacement.
AWG2 → WG domain/exclude passed forced UI kill/relaunch too:
parent 3/3 (543.3 seconds), replacement 3/3 (2.9 seconds), no failures/skips.
The OpenVPN private-material primitive now uses the shared durable material
journal, separate EC CA/server/client identities, server-name verification and
tls-crypt. Real standalone runtime acceptance consumes this generated material
for both UDP and TCP transports: controlled DNS and transport failure/recovery,
interface recreation, SIGKILL readiness-lease expiry and supervisor restart passed.
Python 146/146 and focused Qt 3/3 passed. Reconnection uses the default
single-CN replacement behavior, without `duplicate-cn` or a stale-session-blocking
`max-clients 1`. This is synthetic device ingress and a fixture exit peer:
durable installer, managed exit runtime and real-device OpenVPN integration
remain unfinished; no Internet acceptance is implied.
Managed production exit ownership now also passed generated OpenVPN UDP and TCP
with real WireGuard device ingress, including DNS/transport loss and recovery,
interface recreation, SIGKILL lease expiry and supervisor restart. Existing
managed WG/AWG2 scenarios passed on the same image. Worker membership is bound
consistently across source archive, image validation, bootstrap, SFTP and Qt
resources; Linux CTest 36/36 and IFW packaging passed. Durable OpenVPN installer
jobs/export/controller and OpenVPN device ingress remain separate unfinished work.
The durable exit material job now dispatches validated OpenVPN specs to the same
private journal. Real Docker acceptance passed OpenVPN TCP generation, bound
replay, restricted private export excluding CA/server/signing identities, hardened
exit-host ownership, SIGKILL/recreation preserving keys and foreign-container
rejection. WG job regression passed unchanged; Python 148/148 and Qt 3/3 passed.
Exit port publication, ownership checks and removal follow the validated
transport. Qt installer/controller and entry-side staging integration remain open.
The reviewed-SSH production controller subsequently passed full controlled
WG → OpenVPN (UDP exit transport) installation and lifecycle acceptance:
3 passed, 0 failed/skipped, 587.2 seconds. Actual installed service IPC, signed
Connected, domain/include per-app TCP/UDP VPN/DIRECT source identities,
exit-loss rejection without fallback, explicit reconnect and ordered removal
passed. This closes that controlled exit-role path only; OpenVPN ingress,
other combinations/transports, Internet and remaining full-scope requirements
are not established by this run.
AWG2 → OpenVPN UDP domain/exclude passed after bounding service OpenVPN
liveness to ping 2 / restart 10 seconds (531.4 seconds, 3 passed,
0 failed/skipped; Linux CTest 36/36). The former 60-second OpenVPN restart
could exhaust the unchanged 60-second device startup deadline; the successful
retry restored signed Connected in about 11 seconds. Admission, authentication,
client deadlines and no-fallback assertions were not relaxed.
WG → OpenVPN UDP passed the shorter-timer regression too (526.0 seconds,
3 passed, 0 failed/skipped), including domain/include routing and removal.
WG → OpenVPN TCP also passed installed-app domain/include lifecycle acceptance
(590.0 seconds, 3 passed, 0 failed/skipped; Linux CTest 36/36 and IFW packaging).
The following AWG2 → OpenVPN TCP attempt failed during exit image preparation:
Alpine main APKINDEX fetch returned a temporary error. It provides no TCP
traffic acceptance for that combination; cold bootstrap reliability remains open.
The AWG2 → OpenVPN TCP retry passed installed-app domain/exclude lifecycle
acceptance (519.3 seconds, 3 passed, 0 failed/skipped), including signed
Connected, TCP/UDP VPN/DIRECT identities, exit-loss blocking, explicit reconnect
and removal. This closes controlled TCP coverage for that combination, not
cold-bootstrap reliability or public Internet acceptance.
OpenVPN entry-owned material initialization now uses the common bound durable
job, without enabling ingress installation or profile export. Root-container
regression tests generate real OpenSSL material, lose the reply after generation,
recover/replay without regenerating keys, reject completed-material loss and
invalid public input, and retain activation-required export rejection.
Python 150/150 and focused Qt CTest 3/3 passed. The Docker call is a test double
in this increment; real entry provisioning/runtime/device lifecycle remain open.
The first-leg listener now supports OpenVPN `tun0`, with encrypted outer replies
marked for underlay routing; gateway still exclusively owns admission/firewall.
Source-mounted real OpenVPN UDP ingress → managed WG exit passed signed health,
closed staging, DNS/transport failure/recovery, interface recreation, SIGKILL
lease expiry and supervisor restart in isolated namespaces. Python 151/151 and
focused Qt 3/3 passed. TCP ingress established an outer connection but failed
the bounded fresh signed-health readiness check: TCP ingress remains unverified.
These are runtime tests, not host activation/export or installed-app acceptance.
Further real runtime runs passed OpenVPN UDP ingress → AWG2/OpenVPN exits
and the WG ingress regression. TCP ingress failure was traced to fixture-owned
default-route loss when OpenVPN soft reconnect recreated its tun interface.
The native fixture client now owns/reinstalls that route; bounded fresh signed
device health is required after admission recovery. OpenVPN TCP ingress → WG
then passed the full runtime failure/recovery suite without deadline changes.
Material-backed host runtime now validates OpenVPN network/interface/transport
bindings and publishes/inspects/removes the selected UDP or TCP port, rather
than hardcoded UDP. Python 165/165 and focused Qt 3/3 passed; host tests use
mocked Docker. Real host activation/export and installed-app ingress remain open.
OpenVPN TCP ingress → AWG2/OpenVPN managed exit runtime suites and the updated
UDP ingress → WG regression subsequently passed. Activation-bound private export
tests with real OpenSSL-generated UDP/TCP material passed: no pre-activation or
unhealthy-path export, exact activation/plan binding, private permissions, stable
replay, no CA/server material in the snapshot, and hash-bound cleanup.
Python 167/167 and focused Qt 3/3 passed; export service runtime remains mocked.
These results do not establish installed-app ingress or real host export.
Native OpenVPN device snapshot composition now reuses the existing OpenVPN
import representation and attaches the pinned pair health metadata to its
container. Snapshot protocol/pair/digest checks remain mandatory; missing remote
and mismatched protocol are rejected. Linux app/service build, CTest 36/36 and
IFW packaging passed (package SHA256
`ea2e444eee1bc29465c3733668e092b70bccbb58c34b72fb21986ea225afd105`).
This verifies composition only; the installer entry guard remains closed until
OpenVPN device signed-probe and connection lifecycle integration is complete.
Linux native OpenVPN probing now uses the owned service process's TUN descriptor
to select an interface, then one nonblocking kernel socket bound with
SO_BINDTODEVICE for the entire fixed AMZC exchange. It rejects absent/stopped
processes, missing interfaces and changed PID/interface index; the unchanged
client gate verifies the Ed25519 response. Unsupported platforms reject probes.
Real userspace OpenVPN UDP and TCP source-driver tests each passed 3/3 without
skips: signed positive, reachable DIRECT decoy with the owned TUN explicitly
down, and stopped-process rejection. Linux CTest 37/37 and IFW passed (SHA256
`2950efb164e830676fac6a4dc022ffb88d006f015fa9a39d755bd10117485ecf`).
The fixture uses disable-dco and an independent controlled signer. This is
production IPC-source evidence, not IPC-replica/installed-app/full-chain evidence;
device userspace selection, installer guard and full ingress lifecycle remain open.
Generated two-hop OpenVPN native profiles now explicitly select a userspace TUN
(dev/dev-type/tun-mtu/disable-dco); the service renderer accepts that selection.
With the fixture-only disable-dco override removed, real UDP/TCP owned-probe
tests each passed 3/3 again. Python 167/167 and focused Qt 3/3 passed.
The OpenVPN ingress → managed OpenVPN exit runtime regression also passed
with the updated generated material, including DNS/link failure, interface
recreation, SIGKILL lease expiry and recovery. Installed-app ingress is still open.
The real userspace UDP/TCP probe fixture subsequently passed through an actual
Qt Remote Objects replica (each 3/3, no skips), including generation/request ID
roundtrip, client signature verification, TUN-down/DIRECT-decoy rejection and
stopped-child rejection. Linux CTest 37/37 and IFW passed (package SHA256
`132cc9986d6aaf7317984cc837ff9511baa6f5ef2f9f5c18b7b96881b6f5cd32`).
This local replica fixture is not the installed service or full installer lifecycle.
Linux OpenVPN entry installation now accepts bound UDP/TCP material plans and
composes a pinned health /32 route via vpn_gateway. Other platforms still reject
these material plans until their owned-tunnel probes are implemented.
Actual reviewed-SSH OpenVPN UDP ingress → WG exit passed the installed IFW app
lifecycle (784.2 seconds, 3 passed, 0 failed/skipped): activation/export/import,
signed public Connected through the installed service, exit-loss revocation,
explicit reconnect and ordered removal. This baseline did not enable split
traffic checks and does not establish CIDR/port/domain/per-app or Internet egress.
The coordinator now requires entry transport to match its OpenVPN material
specification exactly (WG/AWG remain UDP-only). Installed OpenVPN TCP ingress
→ WG baseline lifecycle passed too (856.5 seconds, 3 passed, 0 failed/skipped;
Linux CTest 37/37). The subsequent real UDP ingress split test failed selected
UDP exit source identity (`split_udp_vpn_literal_baseline`). Native OpenVPN
currently bypasses the common flow engine; CIDR/port/domain/per-app two-hop
traffic acceptance is NOT established for OpenVPN ingress.
The shared flow engine now has an explicit `native-tunnel` transport contract.
Its VPN socket callbacks are injected only by the native host, never selected
from interface/backend fields in routing JSON; they are separate from DIRECT.
Missing ownership providers and ambiguous transport selection fail closed.
Loopback TCP/UDP adapter tests and VPN-error/no-DIRECT-callback tests passed,
along with `go test -tags with_gvisor ./engine ./desktop ./mobile`.
This is engine plumbing only: Linux owned-TUN socket authorization, desktop
capture/DNS/lifecycle wiring and the failing installed OpenVPN split test remain
unfinished. It is not native-tunnel routing acceptance.
The subsequent Linux increment adds `SnapshotOwnedTUN` (PID/start-time,
same-network-namespace, actual `/dev/net/tun` fdinfo ownership and stable UP
interface index), protected/bound numeric-destination sockets, explicit TUN
source addresses and ownership checks on socket allocation and subsequent I/O.
`StartNativeTunnel` shares desktop capture/DNS/rollback through mobile hooks.
`bash scripts/local-tests/two-hop-native-tun.sh` passed with real OpenVPN UDP
and TCP: signed TCP, UDP, selected CIDR/port TCP+UDP TUN source identities,
same-destination DIRECT underlay source identities, TUN-down blocking including
an already allocated UDP socket, DIRECT survival, TUN-up recovery and capture
removal. The fixture's UDP echo explicitly binds its destination IP so replies
retain the requested source (wildcard UDP echo is not valid capture evidence).
Existing Qt owned-probe regression also passed 3/3 per transport.
This remains controlled native-host acceptance, NOT installed-app/two-hop/
Internet acceptance. No installed OpenVPN split failure is marked resolved.
Service-owned OpenVPN-to-routing-helper IPC, native transport statistics/owner
loss notification, GUI routing selection and full DNS/application lifecycle
integration remain necessary before enabling the application path.
The routing helper now accepts a Linux-only `--native-owner-pid` launch argument,
not a profile field. It requires the native transport to be a sibling child of
the same live service (PID 1/reparented ownership rejected), and rechecks this
binding during socket I/O and statistics snapshots. Native OpenVPN policy
conversion preserves the shared rules, application scope and resolver policy
without parsing native VPN secrets; the legacy helper entry point still rejects
OpenVPN. Native statistics use kernel TUN counters, with no invented handshake
or WG netstack addresses. DNS monitoring stays in `Session.Stats`; ownership
loss aborts the shared capture while preserving its blackhole until explicit
service recovery, while a normal stop removes owned state.
The real UDP/TCP fixture additionally launches the actual statically-built helper
and checks ready/status, zero handshake timestamp, graceful stop, owner loss,
retained fail-closed policy and explicit recovery. This uses `--no-system-dns`;
it is NOT evidence of installed service/D-Bus DNS lifecycle acceptance.
Go engine/desktop/mobile/helper tests and Windows helper cross-build passed.
Qt service IPC launch/binding and client selection are still not integrated,
so the previously failing installed-app split acceptance remains outstanding.
The subsequent Qt IPC/client increment stages a policy-only profile on the
service-owned OpenVPN process, injects a fixed outer capture-exemption mark and
disables native route execution/pulled routing. Helper readiness gates native
transport readiness; public two-hop Connected still requires the pinned signed
probe. Exact generated resolver hooks are removed so helper DNS has one owner.
The first installed UDP OpenVPN→WG split run with this wiring passed baseline
CIDR/port TCP+UDP VPN/DIRECT source checks, exit-loss rejection and DIRECT
survival, but failed `installed_app_reconnect_timeout`. Therefore it is NOT
full split/lifecycle acceptance. The reconnect log showed native ping-restart
before successful TLS/TUN initialization; helper-ready was incorrectly ignored
in client `Reconnecting` state. The guard now admits Connecting/Reconnecting,
without increasing deadlines; the identical full acceptance rerun is pending.
The prior build passed Linux CTest37/37/IFW (package SHA256
`5dbdaf0ee0db4fa0a2cb73cbee0248ea50710e0e601772379450c0dd4899275f`).
The identical rerun with the reconnect guard fix passed installed UDP
OpenVPN→WG split/lifecycle: 3 passed, 0 failed/skipped, 728718ms
(`sh_20d945e820015lJm6DhDYpvoGM`). This establishes controlled installed-app
CIDR/port selected TCP+UDP exit identity, default-DIRECT underlay identity,
exit-loss blocking/DIRECT survival, signed explicit reconnect and ordered
removal for that combination. Linux CTest37/37 and IFW packaging passed;
package SHA256
`a74b995d45d4fce1c1a248a2f8f7d2c9fa80111c5d82b1854732d1e47ec16118`.
Domain/per-app, other OpenVPN ingress combinations/transports, ownership-crash
recovery, other platforms, cold bootstrap and Internet acceptance remain open.
The following installed-app batch (`sh_20da3bbff0013BKs3oX3GcBt33`)
passed all three scenarios, each 3 passed / 0 failed / 0 skipped:
UDP OpenVPN→WG with controlled system-resolved domain routing and per-app
include (777803ms), the same with per-app exclude (791194ms), and TCP
OpenVPN→WG CIDR/port split/lifecycle (713667ms). Selected and DIRECT TCP/UDP
source identities, exit-loss blocking/DIRECT survival, signed reconnect and
ordered removal were exercised. These close the listed domain/app checks for
UDP OpenVPN→WG, not all transports/combinations or public Internet acceptance.
Installed CIDR/port split/lifecycle batch `sh_20dca1a11001XQw4qgZtp0cnIT`
also passed all four scenarios, each 3/3 with no skips: OpenVPN UDP→AWG2
(746872ms), OpenVPN TCP→AWG2 (743054ms), OpenVPN UDP→OpenVPN UDP
(719792ms), OpenVPN TCP→OpenVPN TCP (719822ms). Each exercised actual
selected/DIRECT TCP+UDP source identities, exit-loss no-fallback/DIRECT
survival, signed explicit reconnect and ordered removal. These are controlled
installed-app results, not domain/per-app checks for every combination,
mixed OpenVPN transports, host/OS crash recovery or Internet acceptance.
Mixed OpenVPN transports subsequently passed installed split/lifecycle:
UDP entry→TCP exit (662865ms) and TCP entry→UDP exit (865225ms), each
3 passed / 0 failed / 0 skipped (`sh_20dfb4d40001zHjplndKBiljDA`).
That batch was interrupted by process-daemon shutdown during the entry
container-host recovery scenario. Neither entry nor exit host recovery is
established by this interrupted batch; the two completed mixed-transport
scenarios need not be repeated.
After scoped cleanup of the interrupted fixture's orphan containers/network,
entry and exit container-host recovery were rerun independently for installed
UDP OpenVPN→WG (`sh_211b01d2a00136sx4Hp4orzPa9`). Both passed 3/3 with
no skips: entry 739388ms, exit 767532ms. Persistent systemd supervision,
signed explicit reconnect, selected TCP/UDP VPN identity, DIRECT survival and
post-recovery identity plus ordered removal completed. This closes those
container-host scenarios only, not physical reboot, client-service/OS crash,
fresh-process persistence or public Internet acceptance.
Installed fresh-process persistence for UDP OpenVPN→WG subsequently passed
(`sh_211d7bbef0011Gb0hgPl1ggNZF`): parent 3/3, 877759ms; fresh process
3/3, 2660ms, no skips, signed Connected and TCP/UDP policy flows after durable
reload. A missed early management CONNECTED was fixed by requesting `state`
after subscription and handling its timestamped snapshot; the measured reload
log returned that snapshot. Linux CTest37/37/IFW passed, package SHA256
`42a79b6c52d3663be4bcfc14d3f7fcdfa486c2e9bc96b817639a652d16d65056`.
The following UI-crash scenario failed before deployment completed because
Alpine APKINDEX fetching transiently failed in exit image build. UI-crash
acceptance and cold-bootstrap reliability remain unfinished.
The actual connected UI force-kill/relaunch rerun subsequently passed
(`sh_2122233570014Tp3brt0Q5snXm`): parent 3/3, 673828ms; restarted process
3/3, 2948ms; no skips, signed Connected and real TCP/UDP flows restored,
followed by ordered removal. The client starts routing with asynchronous IPC
instead of a nested management event-loop wait. The service reclaims old
native capture only after its actual previous QProcess is NotRunning and
normal strict-firewall/explicit recovery completes; live owners remain guarded.
Linux CTest37/37/IFW passed; package SHA256
`0d8c26ac67d2f8edd20d0293e6e72932d57433067729db9c43eccc44ab611e3e`.
The test launcher now rejects CRASH without RELOAD instead of silently skipping
the crash branch. Runtime APK installation has three bounded attempts with
unchanged signed repositories and packages; extracted shell transient/
persistent-failure/wrong-architecture cases passed and real images built.
This does not establish cold-bootstrap reliability or service/OS crash recovery.
One installed UDP OpenVPN→WG run without BuildKit preseed subsequently passed
3/3, no skips, 714847ms (`sh_212318734001gqEklH8aG6BZ8P`), including
reviewed SSH installation, split source identities, exit loss, signed reconnect
and ordered removal. This is one measured cold remote-bootstrap run under the
fixture's prerequisite image/network conditions, not a general reliability
claim or public Internet VPN-egress acceptance.
Shadowsocks/Xray material generation now has a private-journal primitive using
the same `_initialize_material` binding/replay/publish discipline as the other
adapters. It generates a random 256-bit password for AES-256-GCM and separate
server/native-client JSON; public acknowledgements contain only the digest.
Two focused material tests passed (replay/binding/0600/secret exclusion and
invalid public input); the installed Xray26.7.28 binary accepted both generated
configurations with `run -test`. Xray warns that Shadowsocks is deprecated.
This is NOT installer/runtime/export activation integration or traffic evidence:
the primitive is not yet dispatched by host jobs or exposed by the wizard.
Entry/exit material jobs now validate the Shadowsocks public spec and dispatch
its initializer through the same isolated, private-mounted material container.
Root-container material/job regression passed 20/20 with no skips, including
entry/exit replay, secret-free receipts/argv and refusal of pre-activation entry
export. Docker calls in the host-job tests are fixtures, not real deployment.
Runtime ownership/listener, activation-bound export and Qt approval/installer
dispatch still need integration; proxy installation/traffic is not accepted yet.
The exit namespace runtime now accepts bound Shadowsocks material and launches
Xray without inventing a TUN interface. Its separate nft policy drops forwarding,
blocks IPv6/private egress and admits authenticated-listener TCP/UDP plus local
health sockets. Material/job/runtime unit regression passed 26/26, no skips.
The generated policy was successfully applied and listed by nft in an isolated
NET_ADMIN container. These are policy/configuration checks, not proxy traffic
or installed-app acceptance. Entry proxy admission, host ownership/export
approvals and Qt installer integration remain unfinished.
The entry listener now launches bound Shadowsocks material via Xray without
marks, a fabricated TUN, or independent route/firewall ownership. Shared gateway
proxy-mode routing and expiring admission remain authoritative. Root-container
material/job/entry/exit runtime regression passed 31/31. Network-policy acceptance
also passed proxy-mode local TCP/UDP admission/expiry and no-WAN-fallback checks.
`shadowsocks_entry_acceptance.py` additionally ran the actual entry runtime/Xray
with journal-generated credentials: real Shadowsocks TCP passed closed/open/
expired lease, reopen and hop-loss blocking, with a positively reachable WAN
decoy. This isolated fixture uses public-form 93.184.216.34 only inside network
namespaces (`--network none`): Xray freedom blocks TEST-NET destinations itself.
No production target filter was relaxed. This is not installed-app, proxy UDP,
full signed-health orchestration, or Internet acceptance; host runtime/export
and Qt approvals still need integration.
Host runtime transport/publication handling now represents Shadowsocks as
`tcp+udp`, publishing separate TCP and UDP bindings and checking their exact
set on adoption/removal. Entry host material validation recognizes the bound
proxy spec; exit ownership rejects missing or additional publications.
Host/runtime/service regression passed 73/73 in the offline root container,
including Shadowsocks entry/exit reconciliation/removal and activation-bound
private export. The generic export gate required no protocol-specific bypass:
tests reject export before activation and after health loss, preserve replay,
and require exact-hash cleanup. Docker/runtime-health observations in these
tests are fixtures; real host deployment and installed-app evidence remain
outstanding, as does Qt installer approval integration.
Qt worker public-spec admission now accepts Shadowsocks only with exact
`tcp+udp` transport; coordinator binds entry runtime transport to that spec.
Negative tests reject single-transport, wrong-protocol and public-password
requests. Linux build/CTest passed 37/37 and IFW package was generated
(`sh_21258d6dc001B7FXPH7EPwQoWr`, SHA256
`016b2c3bfa460d86dd0f09dd4f8248909b8cc21f856ab73a57de55eff9dc1d96`).
Private profile import, wizard request generation and actual installed-app
Shadowsocks acceptance are still unfinished.
Private device composition now imports only the minimal pair-issued SSXray
AES-256-GCM outbound: one numeric IPv4 endpoint, canonical 32-byte base64
password and bounded integer port. Imported routing/listeners/socket options
are rejected. A loopback SOCKS inbound is composed locally; the existing
XrayProtocol assigns fresh port and mandatory session credentials at start.
Composition/negative tests and Linux CTest37/37 passed (55.02s); IFW SHA256
`7656647d4d0c699f762a4311d473c6fb96d202d4262ddf6ac7518d228870bcf7`.
The first new test exposed use of the legacy ShadowSocks enum; it was corrected
to SSXray, not accommodated by weakening topology validation. Wizard request
generation and real installed-app acceptance remain outstanding.
The subsequent wizard/fixture integration and proxy exit corrections passed
installed Linux WireGuard→Shadowsocks acceptance
(`sh_2134d9eb4001JkUyqYVRBzA22w`): 3/3, no skips, 625620ms.
Measured selected UDP/TCP exit identities, other UDP/TCP DIRECT, exit-loss
blocking with DIRECT survival, signed reconnect and ordered removal.
Xray freedom retains its default private-target deny, with exact runtime-bound
health TCP/UDP and resolver port53 exceptions; restart validation compares
persisted server.conf against the same rendered configuration it writes.
The isolated fixture retains TEST-NET underlay and uses a public-form target
alias, with explicit UDP reply source routing; this is not Internet evidence.
Linux CTest37/37 (59.09s) and IFW passed; package SHA256
`39b7e84db5e25ab59d8898b0f81dd6a76133ea810c6b8542a987816ed4869271`.
Shadowsocks ingress, domain/per-app scope and broader lifecycle/platform/
Internet requirements are still outstanding; this is not merge readiness.
Installed WG→Shadowsocks domain + per-app include subsequently passed 3/3,
no skips, 747405ms (`sh_213692195001Cn1fKIpAlCBQV1`): system-resolved
selected/default domains and executable VPN/DIRECT TCP/UDP identities survived
the exit-loss/reconnect checks. Controlled DNS answers now follow the isolated
public-form fixture target rather than the old hardcoded TEST-NET destination.
This remains controlled-network evidence, not public Internet acceptance.
The corresponding installed WG→Shadowsocks domain + per-app exclude run passed
3/3, no skips, 744464ms (`sh_21376419c001i0LZwpyl13ar5I`), including
TCP/UDP VPN/DIRECT identities, exit-loss revocation and reconnect/removal.
The reverse SS→WG installed attempt reached gateway admission but timed out
waiting for signed device Connected (`sh_213a00dc5001EZ3ExiTJ3BFvzq`).
SS entry now receives exact health/DNS targets from the persisted exit-service
plan, bound into gateway/listener configuration digests; no blanket private-IP
allow or socket-mark bypass is added. A real Xray 26.7.28 differential namespace
experiment reproduced the original private client-health denial and passed
after the narrow exception. The reproducible entry fixture's
`AMNEZIA_SS_ENTRY_PRIVATE_HEALTH_TEST=1` mode also passed exact-address/port
negative controls, lease expiry and hop-loss blocking with a reachable WAN decoy.
These local checks do not establish installed SS ingress or Internet acceptance.
The subsequent installed SS→WG run (`sh_213dda8de001wg9swQ95LuiiDZ`)
passed signed Connected, selected/DIRECT TCP+UDP identities, exit-loss blocking,
DIRECT survival and explicit reconnect. Its final entry removal failed, so the
overall run was **2 passed / 1 failed**, 694675ms, not full acceptance.
Removal now reconstructs the listener digest from its validated public binding
record without requiring private gateway/key material; a complete rerun is pending.

Linux two-hop proxy ingress now uses the shared routing engine through a typed
authenticated loopback SOCKS adapter, instead of legacy destination routes plus
another tun2socks capture owner. DIRECT sockets remain independent. The installed
service owns Xray in-process and passes its own PID to the helper; the helper
checks actual listener inode/process lifetime and rejects listener replacement.
Only the service supplies the fixed encrypted-outer mark and live SOCKS
credentials. Owner-token replacement stops the matching capture first.
The OpenVPN sibling-owned TUN path and ordinary non-two-hop Xray path are unchanged.

VLESS/Reality now has durable private material, strict public spec/device import,
and shared proxy runtime branches under development. Generated configurations
passed real Xray 26.7.28 TCP/UDP checks against an isolated concurrent TLS1.3+h2
target, including forbidden private-port and wrong-client rejection. This is
not installed VLESS, full matrix, platform or Internet acceptance.
An offline install smoke passed on a disposable Ubuntu 24.04 host with the
desktop runtime libraries used by the existing service fixture:
`active/running`, `ExecMainStatus=0`, `NRestarts=0`, packaged
`/opt/AmneziaVPN/bin/amnezia-routing` present. The minimal server prerequisite
image alone lacks those desktop libraries; this does not prove dependency-free
installation or VPN activation. The activation fixture also needs
`systemd-resolved`, absent from that first smoke.

```sh
bash scripts/local-tests/two-hop.sh all
bash scripts/local-tests/two-hop-runtime.sh
bash scripts/local-tests/two-hop-host.sh
```

Subsets: `qt` (Python/Qt contracts), `network` (synthetic namespace policy),
`bridge` (Go race tests, pinned build and actual TUN-to-SOCKS runtime).
The separate runtime suite covers real AWG2/WG/OpenVPN/VLESS-TLS/Shadowsocks-2022
second-leg peers, compiled exit health and independent signed-response verification.
All five passed together after the shared policy and lifecycle fixes. First-leg
ingress and exit DNS/echo are synthetic; this is not Internet or pairwise acceptance.
Use `AMNEZIA_TWO_HOP_TEST_PROTOCOLS` (comma-separated names) for focused debugging.
`--rebuild` refreshes the test image through the dedicated limited builder.
Build containers are limited to 2 CPU and 4 GiB RAM, with at most two build jobs.
Do not run build suites concurrently to bypass this aggregate resource limit.

Fixtures run in disposable containers and namespaces, with no host Docker socket,
host networking during acceptance, live VPS, production credentials or writable
source mounts. The Go build uses host networking only to download locked modules.
Public module caches and synthetic build artifacts remain in dedicated/existing
test volumes.

Verified so far: model serialization/action receipts, profile-rendering security
boundaries, health-message authentication/expiry, synthetic TCP/UDP paths, admission
closure/expiry, transport replies, IPv6 block, preferred-route loss, interface
loss/recreation, repeated policy installation, and a real gVisor TUN/SOCKS5
TCP/UDP bridge with no direct fallback after bridge termination.

These checks **do not** establish real AWG/OpenVPN/Xray/Shadowsocks pairwise
interoperability, real Internet/DNS egress, VPS reboot recovery, complete app
integration or mobile/Windows/macOS acceptance.

The first full Linux app/service build passed all 34 CTest suites, including
`TwoHopVpnConnectionTest`, at the required resource limits. Following the new
WG/AWG IPC integration, all touched Go packages passed race tests, and the
standalone endpoint/IPC suite passed its four suites. The subsequent full SDK
build also passed all 34 suites; those results do not establish installed-package egress.
