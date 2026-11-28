# Two-hop acceptance review — 2026-11-27

**Not merge-ready.** This is a local requirements/evidence reconciliation, not a
complete security audit or a waiver of the original acceptance criteria.
The external task specification remains `../TASK-TWO-HOP-VPN.md`.

## Evidence boundaries

| Boundary | Measured evidence | Remaining acceptance |
| --- | --- | --- |
| Adapter matrix | Historical IFW `d4e41…`: 49/49 controlled installed lanes. Current `b2cf453d…`: segments passed 13/12/9 lanes with cleanup. SS→AWG2 observed repeats passed, including fixture-DNS-corrected Qt 3/3/no skips 141.958s plus cleanup; 22 membership samples matched | Original SS→AWG2 pending rotation (Qt 2 pass/1 fail, 155.798s), lane14 UDP4096 mismatch, lane27 positive-control no-reply and historical membership failure remain unexplained. Separate later prepare-exit blocker measured as FakeIP DNS→registry timeout; explicit disposable-host LAN DNS restores build/run. Not a production fix or clean full matrix |
| Current production package | IFW `b2cf453d…`: SS→WG → OpenVPN TCP→protected AWG2 replacement, Qt 3/3, no skips, 134.131s; installed traffic/large-flow, loss/reconnect, DIRECT survival, domain/per-app include; both generations removed/stopped replay checked | Selected controlled Linux fixture only, not current full matrix, real Internet or physical reboot/platform acceptance |
| Deployment/VPN integration | Both dispatch orders tested; installed replacement uses same production connection owner and rejects concurrent connect. Native restore now defers wrapper attachment until deployment release; common arbitration tested on Linux | Android native restore/service lifetime not executed; no platform-wide exclusion claim |
| Ordinary workflows | Current CTest 36/36 in 79.09s has **13** internal skips (historical 33), **0 profile-driven**. Synthetic coverage includes backup, admin import/export, seven-category multiple imports/removal, rename/edit handlers, invalid operations, signals, model synchronization, default changes and all six Xray codec cases. Latest multiple-import/removal Qt 4/4 without skips, 1.016s. Candidate UI separately: 21 passed, 2 explicit live-fixture skips | Remaining 13 skips are isolated tunnel/service/SSH, platform encryption or live gateway prerequisites. Synthetic Premium verifies storage only and emits missing gateway-client diagnostic; no live subscription claim. A suite PASS does not close these remaining cases |
| Installed SSD/VMess-new fixes | New IFW SHA-256 `b2cf453d8dfab01d9f86a4b722814122a36ecc72d7db4c83de424855d26c8ec9`: actual installed executable UI import and second-process restore passed offline; exact persisted payloads/full records/model IDs/default checked. Identical probe rejects pre-fix IFW908d as negative control | Fixture-supplied offscreen plugin/test-only introspection, not native visual acceptance. Selected traffic/replacement lifecycle now rerun on this package; full matrix and other candidate-specific gates remain open |
| Cold bootstrap | IFW `893a7…`: both remote image stores empty/no public BuildKit/OCI preseed; WG→WG Qt 3/3, 295.831s | OS/Docker prerequisites preinstalled; bare-host installation and dependency-failure reliability not established |
| Client routing/lifecycle | Controlled domain, include/exclude, large-flow, exit-loss, DIRECT survival, reload/UI/service-loss cases recorded in main evidence document | Not universal platform/protocol/failure coverage; no public Internet or actual OS reboot result |
| Settings/component changes | Explicit destructive rebuild, ordered removal, new keys/pin/profile redistribution; Native single-server updater rejected; local MTU retains pin after repository reopen | No identity-preserving two-hop updater is claimed; remaining settings/navigation/restore paths require review |
| Users/private state | Controlled issue/export/revoke/rotation and private transfer/replay tests | Current replacement run used USERS=0; do not credit it as a new all-protocol user-management run |
| Localization | All 12 catalogs complete at 82/82 scoped messages (984/984 total). Global strict gate passed; original records preserved. IFW `908d7642…` installed executable's embedded catalogs extracted read-only and loaded in production QML: 15/15 no skips, 1.617s, including destructive warning and all diagnostic states; replacement/traffic 3/3 no skips, 142.500s, both-generation cleanup passed | Headless plugin supplied by fixture, not the package's xcb display stack. No native platform/font/RTL layout or independent linguistic review claim |
| Operational diagnostics | Bounded gateway codes delivered through reviewed entry SSH with per-request nonce, pair/plan and server-owned instance binding. Installed WG→WG faults verified entry-unreachable, transit-unconfirmed, authenticated exit-readiness-failed, QML text, stale expiry and recovery; Qt 3/3 without skips, 207.744s on `7fee73fe…`. Python 301/301 passed | Controlled Linux fixture only. A timeout cannot prove a transit fault; authenticated negative exit readiness is not proof of universal Internet absence. General step errors remain generic |
| Backup/admin portability | Synthetic production UI/controller backup restore preserves Native profile, exit pin, default server and DNS after clearing original store and reopening repository; deployment journal remains excluded | No portable two-node SSH administration or encrypted-settings/native platform acceptance claim |

Full package hashes and scenario limitations are in [two-hop-vpn.md](two-hop-vpn.md).
Older incremental paragraphs there are historical, not current open/closed truth.

## Locally actionable queue (no new credentials needed)

1. Finish native restore and user-operation connection-owner review;
   add focused races for any uncovered production path, then affected tests.
2. Implement bounded, secret-free operational diagnostics with explicit unknown/
   stale states; test entry-unreachable, transit failure and no-exit-Internet
   distinction instead of inferring current health from a completed journal.
3. Review native display/font/RTL layout across locales; installed catalog text/
   diagnostic/destructive-warning integration is measured on `908d7642…`.
4. Replace supplied-profile/backup-only skip dependencies with disposable
   synthetic local fixtures where appropriate. Keep genuinely live tests separate.
5. Add bounded membership reconciliation observations to an isolated targeted
   SS rotation run. The historical raw failure log is no longer at its recorded
   path; a possible-state regression is not a historical root-cause fix.
6. Assess disposable KVM OS-reboot/bare-host tests using public cached images and
   fresh private overlays. KVM availability alone is not reboot acceptance.
7. After production fixes, bind fresh acceptance to the final source/package
   identity. Do not rerun the full matrix merely to inflate evidence; do not
   transfer historical 49/49 to a new package without an appropriate final gate.

## Gates requiring external resources

- Public entry and foreign-exit hosts, reviewed SSH/sudo access and authorization
  to install/modify/reboot: real public TCP/UDP/DNS/exit IP, independent packet
  observations, exit loss/recovery, host reboot and ordered cleanup.
- Windows/macOS installed environments and other supported client-platform
  runners: native service/routing, per-app where supported, reconnect/owner loss,
  settings encryption, navigation and ordinary workflow regressions.
- Real OS/physical reboot on the intended hosts/clients remains separate from
  restarting containers/systemd fixtures. A disposable VM can close only its
  measured VM scenario.

No push/PR/merge has been authorized by the local-commit workflow. Test gates and
review findings above must not be described as a merge-ready approval.
