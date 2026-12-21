# Local Docker validation

Two-hop building-block contracts and isolated network/bridge fixtures:
`bash scripts/local-tests/two-hop.sh all`. This is not yet a deployable app
feature or a real VPN protocol-matrix acceptance suite. See
[two-hop implementation status](../../docs/two-hop-vpn.md).

Additional two-hop checks (run sequentially, not concurrently):

```sh
bash scripts/local-tests/two-hop-image.sh
bash scripts/local-tests/two-hop-image-job.sh
bash scripts/local-tests/two-hop-sftp.sh
bash scripts/local-tests/two-hop-exit-identity.sh
bash scripts/local-tests/two-hop-real-entry.sh
bash scripts/local-tests/two-hop-exit-runtime.sh
```

The image check builds the same public source context embedded by CMake and
exercises its installed helpers/workers with five real second-leg protocols.
The image-job check uses a synthetic offline context in disposable DinD to test
the installed detached worker, resource-bounded BuildKit and durable receipts.
It uses the official DinD cgroup-v2 setup rather than weakening resource guards.
Neither check establishes the full two-leg protocol matrix or a complete installer.
The real-entry check uses the already-built production runtime and a real
WireGuard device-to-entry tunnel with each of the five tested exit protocols.
It exercises namespace traffic/failure recovery, not a two-host installer,
public Internet connectivity, all first-leg protocols or host reboot.
The exit-runtime check adds the image-installed WG/AWG2 exit owner and a
separate WAN/DNS/echo namespace. The public device/entry/exit underlay uses its
own L2 bridge, not forwarding through the hardened exit. It also checks that
signed private health is unavailable over that underlay and that graceful exit
shutdown removes its own interface/private runtime files. This still does not
exercise a host-installed service or the two-host installer.
For focused installed-owner testing, `AMNEZIA_TWO_HOP_IMAGE_BUILD_ONLY=1 bash
scripts/local-tests/two-hop-image.sh` builds the runtime without running the
baseline matrix. Run the relevant acceptance launcher afterwards; a build-only
success is not runtime verification. Without that flag the baseline matrix
remains enabled.
The exit-identity check requires the source-labelled runtime from the image check.
It runs the installed identity job and real native key initializer in disposable
DinD; its completed-image journal is synthetic. It verifies pin stability,
private-file permissions, pending replay and refusal to regenerate a lost
completed identity. No private key is emitted in a receipt.

From the repository root:

```sh
bash scripts/local-tests/run.sh all
bash scripts/local-tests/build-full.sh
```

The first command runs the production-shell fault-injection tests, Qt endpoint
and routing contract tests, and real WireGuard/AWG update/rollback acceptance.
Use `qt`, `vpn`, `wireguard`, `awg` or `awg2` instead of `all` to select a suite.
`awg2` runs both real AWG 2-to-3 compatible-update profiles; `all`/`vpn` also
include standard WireGuard and protected AWG 3 updates. The old daemon/tools are
built from pinned source commits in `client/tests/protocol-update/Dockerfile.awg2`.

The second command builds the Linux application, service and Qt regression tests
with Go 1.27.1 and Qt 6.10.1, then runs the regression suite. It downloads SDKs
and Conan dependencies on the first run. Initialize the pinned Linux submodules
before building:

```sh
git submodule update --init --depth 1 client/3rd/SortFilterProxyModel client/3rd/qtkeychain
```

Full-build SDK images are reused when present. After changing their Dockerfiles,
use `bash scripts/local-tests/build-full.sh --rebuild` to rebuild the toolchain.

VPN tests run a separate privileged Docker-in-Docker container per protocol.
The host Docker socket is never mounted inside it. Test ports, `host` networking
used by the synthetic client, keys, snapshots and container names all belong to
the nested environment. The wrapper removes its generated runner and anonymous
volumes on exit. It does not remove existing host containers or run global prune.
The source repository and kernel modules are mounted read-only.

Image builds and the full-build container use the host network to download
dependencies correctly when the host uses a VPN DNS proxy with synthetic IPs.
The VPN runners retain a separate network and use public DNS. No host firewall
or Docker daemon settings are changed.

Full-build source copies, dependencies and artifacts live in the dedicated
`amnezia-local-full-build` Docker volume. SDK/test images remain cached locally.
The runner records source-content hashes and refreshes mtimes for changed bytes
before invoking Ninja/AUTOMOC. Preserved/older copy timestamps therefore cannot
silently reuse stale objects or an obsolete Qt test-method table.
Ninja has two jobs; Go package compilation uses one because a Go helper command
can overlap a C++ compilation in that same Ninja build.
The full-build source copy is writable so Qt translation tools cannot alter the
original checkout. Linux tests here do not replace Windows or Apple SDK builds.

Self-hosted signed connection updates have a separate disposable deployment check:

```sh
bash scripts/local-tests/connection-updates-deploy.sh
```

It tests the production installer, pinned HTTPS, publication durability and token
revocation. Go race tests run from `client/server_scripts/connection_updates`;
client/controller security tests are included in the full build's CTest suite.
See [connection updates](../../docs/selfhosted-connection-updates.md).

Controlled AWG 3 header protection has a real server/client acceptance suite:

```sh
bash scripts/local-tests/connection-updates-deploy.sh rollout
```

It checks device-key readiness, unchanged identities, protected fresh traffic and
rollback after signed publication. The full SDK wrapper also supports linked Git
worktrees using a private copy of their Git metadata; host metadata stays read-only.

The unsigned iPhoneOS ARM64 build uses the standard
`macos-15-intel` host when the hosted ARM64 pool cannot acquire runners.
Both native macOS CPU lanes and the ARM64 race-CAS/performance diagnostics
remain enabled.

### Server migration

`bash scripts/local-tests/migration-scenario.sh` creates two disposable Docker
hosts and checks unchanged WireGuard/AWG clients, DNS through the tunnels,
original signed HTTPS subscription tokens/certificate, cutover and rollback
without lowering replay counters. It uses dedicated synthetic-data cache volumes
`amnezia-migration-acceptance-source` and `amnezia-migration-acceptance-target`.
No host Docker socket is mounted inside the fixtures. See
[server migration](../../docs/server-migration.md) for the app flow and limits.
`python3 client/tests/migration/test_agent.py` checks archive boundaries and replay
floors; `bash scripts/local-tests/migration-ssh.sh` checks actual SSH/SFTP.

`bash scripts/local-tests/migration-relay.sh` checks the app's actual new-host pull
path: old SSH is blocked to an administrator actor and reachable only from the
new host, with no archive downloaded by the app. It also checks a detached copy,
reviewed host keys before password auth, both authentication methods and direct
rollback preserving the signed revision floor.
# Reuse public two-hop fixtures

## Reviewed SSH transport

`bash scripts/local-tests/two-hop-jump-ssh.sh` runs `jumpTransportThroughEntry`
from the built `test_two_hop_ssh_worker` binary against one disposable
container with two sshd instances: the systemd service on port 22 is the entry
node and a manually spawned second sshd on port 2222 is the exit node. It
measures the exit-via-entry mechanics end to end: identity discovery,
authentication, exec and SFTP ride the entry's forwarding channel (the client
never dials the exit directly), a forged exit pin is rejected before any exit
credentials are sent, the exit session survives the entry `PinnedSshSession`
object's destruction, interleaved entry/exit operations serialize, a closed
target port fails cleanly, and the entry sshd's death cascades as a bounded
failure instead of a hang.

`bash scripts/local-tests/ssh-port-reboot.sh` measures the ssh-port reboot
persistence matrix on a privileged systemd container: dual-family listener
overrides survive reboot on the reviewed port, a stolen or corrupt listener
falls back to the stock port, a masked socket model is unmasked and enforced,
and rollback leaves no trace. Run it after any change to
`client/server_scripts/two_hop/ssh_port_job.py`.

## Pending cancellation

`bash scripts/local-tests/two-hop-pending-rollback.sh` runs the opt-in
controller/paired-SSH gate with the built `test_two_hop_ssh_worker` binary.
It covers interrupted image/identity/material work and lost cleanup replies,
not installed VPN traffic.

The installed-context variant uses the separate
`test_two_hop_pending_installed_ui` target, `AmneziaApplication`, the production
QML stop button and the real IFW-installed service. Build its package into
`/work/pending-cancel-package` (`cpack -B`), **not** over the accepted matrix
package. `two-hop-pending-installed-image.sh` caches that public installation by
package/base/recipe hashes. Run with `AMNEZIA_TWO_HOP_ROLLBACK_INSTALLED=1` and
`AMNEZIA_TWO_HOP_ROLLBACK_CLIENT_IMAGE` set to that helper's output. Both variants
share the fixture build lock and preserve the running matrix's driver.
If only test code changes, rebuild only the dedicated test target and reuse the
same package image; do not repack/reinstall it for each test retry.

Once an old matrix run has ended, a new candidate can use
`AMNEZIA_TWO_HOP_INSTALL_TEST_BINARY=test_two_hop_installer_candidate` and
`AMNEZIA_TWO_HOP_INSTALL_APP_IMAGE` pointing to a cached
`amnezia-two-hop-pending-installed:<digest>` image. The fixture validates the
driver name and public package label and reports its SHA-256. Defaults still
select the original driver/package; candidate builds need not overwrite either.
To keep multiple candidates, set `AMNEZIA_TWO_HOP_INSTALL_PACKAGE_SUBDIR` when
calling `two-hop-pending-installed-image.sh` (default `pending-cancel-package`).
It selects a single lowercase alphanumeric/hyphen directory below `/work`;
package contents, not the directory name, determine the installation cache key.

`AMNEZIA_TWO_HOP_INSTALL_REPLACE=1` additionally exercises production QML
destructive replacement after the initial installed traffic gate. It requires
APP/TRAFFIC/SPLIT/LIFECYCLE and changes both protocols and ports to OpenVPN TCP
and protected AWG2. It reconstructs the controller during old exit removal,
checks immutable original inputs/new exit pin, rejects the old copy, and measures
new-profile TCP/UDP plus DIRECT. Post-removal assertions and stopped-worker replay
must cover exactly two generations; ordinary fixtures still require exactly one.

`AMNEZIA_TWO_HOP_INSTALL_COLD_BOOTSTRAP=1` requires
`AMNEZIA_TWO_HOP_INSTALL_CACHED_BUILDKIT=0` and an empty
`AMNEZIA_TWO_HOP_INSTALL_RUNTIME_CACHE`. Each fresh role must have no Docker
images; shared OCI and BuildKit state mounts are forbidden. Public app/base-image
caches remain usable. This measures cold **remote runtime** download/build and
bootstrap, not bare-host OS/Docker installation, Internet egress or reboot.

`AMNEZIA_TWO_HOP_INSTALL_DIAGNOSTIC_FAULTS=1` requires APP/TRAFFIC and adds a
pre-traffic diagnostic gate on disposable roles. It stops entry SSH, SIGSTOPs
the real exit health responder, then denies exit DNS egress in a temporary nft
table while the responder remains live. Production reviewed SSH/QML must show
entry-unreachable, transit-unconfirmed and authenticated exit-readiness-failed,
expire each to stale, then recover ready after each fault is undone. Observer
cleanup resumes SSH/responder/removes only its nft table even on assertion
failure. These are controlled fault observations, not public Internet or native
platform acceptance. No synthetic diagnostic response is injected.

### Two-hop localization

Project translation workflow is documented in `README.md` (“Help us with
translations”); catalogs are compiled by `qt6_add_translations` in
`client/CMakeLists.txt`. Extract with Qt 6 `lupdate` from:
`PageSetupWizardTopology.qml`, `PageSetupWizardTwoHop.qml`,
`TwoHopHostFields.qml`, `PageSettingsServerData.qml`, and
`twoHopInstallUiController.cpp`, using `-locations none -ts <temporary.ts>`.
Then run:

```sh
python3 scripts/local-tests/two-hop-translations.py <temporary.ts> --merge
python3 scripts/local-tests/two-hop-translations.py <temporary.ts> --require-translated
```

The helper limits the existing server-settings page to its two new management
messages, adds only missing entries, preserves existing translation records, and
checks placeholders in finished translations. Missing entries fail every check;
unfinished entries fail `--require-translated`. Do not mark English copies as
completed translations to turn that gate green. Compile all catalogs with Qt
`lrelease`; `diagnosticQmlRetranslatesAndFallsBack` checks QML translator context,
dynamic retranslation and source fallback using an explicit test translator,
not a claim that the real language catalogs are translated.

Authoring batches can be imported with `--import-json <source-to-translation.json>
--language <TS-language>`; imports must cover the exact scoped source set, and
placeholder checks run before writing. Existing messages outside the scope are
not replaced. To test a real freshly compiled Russian catalog, set
`AMNEZIA_TWO_HOP_QM_DIR` to the freshly compiled `.qm` directory and run
`test_two_hop_installer_candidate diagnosticQmlLoadsRealCatalog`.
The data rows cover all 12 catalogs: Russian, French, Spanish, Ukrainian, Simplified
Chinese, Korean, Hindi, Arabic, Persian, Urdu, Thai and Burmese.
Text/placeholder checks do not establish native font or RTL layout acceptance.

`AMNEZIA_TWO_HOP_INSTALL_LOCALIZATION=1` requires APP and runs the installed
executable with the test-only `two_hop_localization_probe` preload library. It
copies the 12 embedded public `.qm` resources into the disposable fixture, then
the production-QML test loads those exact files and checks destructive-replacement
title/warning, all diagnostic states, topology and backend placeholders, plus
dynamic fallback. No build-tree catalog is substituted. The probe never accesses
profiles, starts a VPN or changes translators, and terminates only its own
disposable process after extraction. Qt's offscreen plugin comes from the fixture
(the installed GUI package ships xcb); this is installed catalog/text integration,
not packaged display-stack, visual font/RTL/layout acceptance. Ordinary installed
traffic/replacement and independent cleanup still run afterward.

`BackupExportImportTest` no longer needs `BACKUP_PATH` for its default round-trip.
Without that variable it generates a private temporary backup from a synthetic
pinned two-hop Native profile and local settings, clears the original store,
then restores through the production UI/controller path. It checks exact server/
pin/default identity, DNS, repository reopen and exclusion of the deployment
journal. Routing/default fields are seeded explicitly; the existing round-trip
comparison is not weakened. `BACKUP_PATH` still selects an external fixture when
provided. This is local backup integration, not remote administration recovery or
enabled-platform encryption acceptance.

`AdminSelfHostedExportTest` defaults to a synthetic compressed `vpn://` full-access
WireGuard administrator profile when
`SELF_HOSTED_ADMIN_EXPORT_ROUND_TRIP_VPN_KEY` is absent. It exercises real import,
cached-device material exclusion from full-access export, nonmutation of the
original repository, and re-import/reopen in a fresh store. SSH credentials are
preserved as required for an administrator export. Raw export keys/config JSON
are not logged. A supplied external key still runs the original compatibility
round-trip; synthetic success does not establish live remote-server operation.

`MultipleImportsTest::testMultipleImportsRemoval` generates separate synthetic
AWG2 and VLESS/Xray Native keys for missing `THIRD_PARTY_AWG_VPN_KEY` /
`THIRD_PARTY_XRAY_VPN_KEY`. It exercises production import/removal, repository and
UI model counts, default-index transitions and stable default ID, exact imported
descriptions, and an empty reopened repository after removing both records.
External overrides remain supported. The separate seven-profile import scenario
still needs its original fixtures; this test is not VPN connectivity evidence.

`ServerRenameTest` now runs ordinary AWG and pinned two-hop AWG rows without
external keys, using the shared `syntheticNativeKey` test utility. It verifies
model/repository names, unchanged default identity and unchanged record contents
apart from description, followed by repository reopen. Only whitespace in the
JSON-encoded `last_config` is normalized for comparison; all client fields,
native-config strings and health metadata remain compared. External AWG input
is still supported for the ordinary row; the pinned row is always synthetic.

`ServerEdgeCasesTest::testInvalidIndexOperations` defaults to shared synthetic
AWG2 and Xray Native fixtures, with per-protocol external overrides retained.
Both rows check invalid indices and an absent UUID: no removal/edit/default
signals, no new record, unchanged original record/default identity/model count,
and unchanged state after repository reopen. The empty-repository case remains.

`SignalOrderTest` uses the shared synthetic AWG2/Xray fixtures by default, with
external overrides retained. Import checks actual `serverAdded → importFinished`
order and record visibility; deleting the default checks
`defaultServerChanged → serverRemoved`, signal arguments and coherent in-memory
repository state during callbacks, followed by repository reopen. This does not
claim that storage is already synchronized at every intermediate signal.

`ServersModelSyncTest` uses shared AWG2, Xray and WireGuard Native fixtures for
missing external keys. It checks import/rename/removal per protocol and a
three-record default-selection sequence, including row IDs, unique default flags,
middle/default/last removal and reopened repository state. The model is required,
not an optional skip condition. Shared fixtures are codec/repository inputs only,
not live connection or server installation evidence.

`DefaultServerChangeTest` defaults to the shared AWG2/Xray/WireGuard fixtures.
It verifies selection signals, idempotent repeated selection, exactly one model
default flag and unchanged profile records. Removal checks distinguish stable
default identity from a shifted index, then verify final default clearing and an
empty reopened repository. Per-protocol external overrides remain supported.

`XraySerializationTest::testSS` defaults to a synthetic AES-256-GCM SS URI
on TEST-NET when `THIRD_PARTY_SHADOWSOCKS_IMPORT_DATA` is absent. It checks
decoded endpoint/method/password, production import and persisted record reopen.
Private record/password assertions do not dump values. This is codec/storage
coverage, not live SS connectivity.

`XraySerializationTest::testVless` defaults to a synthetic TEST-NET VLESS
TLS/WebSocket URI; `THIRD_PARTY_VLESS_IMPORT_DATA` still overrides it. Checks
include endpoint, UUID, encryption, TLS SNI, WebSocket path/Host, production
import, exact persisted outbound and repository reopen. Random local SOCKS
inbound credentials are deliberately not compared across separate decodes.
The codec test resets the repository cache between cases. All six codec cases
now have synthetic defaults; these tests do not establish live protocol connectivity.

`XraySerializationTest::testTrojan` defaults to a synthetic TEST-NET TLS URI,
retaining `THIRD_PARTY_TROJAN_IMPORT_DATA` overrides. It checks decoded
endpoint/password/SNI/alias, production import, exact stored outbound and full
record equality after repository reopen, without dumping credentials.

`XraySerializationTest::testVmess` defaults to a synthetic base64-JSON VMess
TLS/WebSocket URI, retaining `THIRD_PARTY_VMESS_IMPORT_DATA`. It checks endpoint,
UUID, cipher, default alterId, TLS verification/SNI and WebSocket path, production
import and exact stored outbound/full record after reopen. Default-valued fields
may be omitted by QJsonStruct's `F()` serialization. No live VPN claim.

`XraySerializationTest::testSSd` defaults to a two-node TEST-NET SSD subscription,
retaining `THIRD_PARTY_SHADOWSOCKS_SUBSCRIPTION_IMPORT_DATA`. It checks shared
cipher/password, global and per-node ports, then production first-node import,
node name, persisted outbound and repository reopen. Import remains first-node
only. Production now passes the decoder's JSON member rather than its node name
to `extractXrayConfig`; the fixture reproduced the previous invalid-config error.

`XraySerializationTest::testVmessNew` defaults to a synthetic TEST-NET
`vmess://ws+tls:UUID-0@host:port` URI, retaining
`THIRD_PARTY_VMESS_NEW_IMPORT_DATA`. It checks schema, endpoint, UUID, default
alterId/cipher, TLS verification/SNI, WebSocket path/Host, production import,
exact stored outbound and full record after reopen. The decoder now emits
`inbounds`, not the invalid singular `inbound`; production already has a
dedicated VMess-new dispatch branch.

`ServerEditTest` handler/default-preservation cases use shared synthetic AWG2
and Xray keys when external overrides are absent. They check production rename,
edited signal identity, model names/IDs/default flags, unchanged typed profile
contents apart from description and repository reopen. Private record equality
uses boolean assertions, not raw profile dumps. This is local storage/UI-model
coverage, not network connectivity evidence.

`MultipleImportsTest::testMultipleImports` now defaults missing inputs across
all seven original categories to synthetic records (AWG2, Xray, WG, OpenVPN,
Cloak, SSXray, Premium). External inputs remain per-category overrides. Checks
include sequential signals/count/default, model names, stable unique row IDs,
unique default flag and exact private record equality after reopen.
OpenVPN/Cloak fixtures are storage profiles, not connectable certificate sets.
Premium contains no working gateway endpoint: the missing gateway-client
diagnostic is expected and remains visible; live gateway acceptance is separate.

### Installed codec import regression

Build `AmneziaVPN` and package into a new directory, preserving accepted artifacts:
`cpack -G IFW -D QTIFWDIR=/ifw/build-ifw -B /work/codec-import-package`
inside the serialized 2-CPU/4-GiB builder. Build `installed_codec_probe` separately.
Cache the real IFW installation with
`AMNEZIA_TWO_HOP_INSTALL_PACKAGE_SUBDIR=codec-import-package bash scripts/local-tests/two-hop-pending-installed-image.sh`.
Then run:

```sh
AMNEZIA_CODEC_APP_IMAGE=<returned-image> bash scripts/local-tests/installed-codec-regression.sh
```

This starts the installed executable twice in one disposable offline container.
The test-only Qt preload calls the application's real UI importer through its
QML context, checks persisted SSD/VMess-new fields, then checks the full record
snapshot, model IDs and default after process restart. No importer/repository
implementation is linked into the probe. Private settings/snapshots/logs stay
inside the disposable container; only package hash and pass markers are printed.
The offscreen plugin is fixture-supplied. This is not native visual, service/VPN,
Internet, physical reboot or complete installed lifecycle acceptance.
Use `--only-language fr_FR` with
`--require-translated` for a language-scoped catalog gate; an empty language
selection fails rather than silently passing. The default gate still checks all
catalogs.

For a pre-populated Conan cache, configure with
`-DAMNEZIA_CONAN_OFFLINE=ON`. This adds `--no-remote` alongside the required
platform options (it does not replace them). The default remains online.
Missing cached dependencies fail rather than silently fetching replacements.
Configuration-only regression:
`cmake -P scripts/local-tests/test-conan-offline.cmake`.

Repeated installed two-hop scenarios reuse the public application installation
by package SHA-256 and base image ID. No application settings or VPN credentials
are present when that layer is committed. Each scenario still starts a fresh
service and obtains independent SSH identities and private profiles.

Nested Docker uses `overlay2` on disposable dedicated volumes instead of `vfs`.
Only the public runtime builder state survives in
`amnezia-two-hop-public-cache-builder-v1` (override with
`AMNEZIA_TWO_HOP_INSTALL_BUILDER_CACHE`, restricted to the public-cache prefix).
Whole fixture invocations are serialized with a host lock. Role Docker data roots
are **not** cached; they are removed with the role containers. Local OCI cache
export is unnecessary when the persistent BuildKit state is mounted.

Simple local `build-two-hop-image.sh -t IMAGE -f DOCKERFILE CONTEXT` calls reuse
a content-addressed image without invoking BuildKit/export/load again. Context
contents, modes, symlinks and the Dockerfile determine the key. Other argument
forms retain normal BuildKit behavior. Set `AMNEZIA_TWO_HOP_REFRESH_IMAGES=1`
to bypass fast reuse and refresh upstream base image metadata. Cached fixture
runs are not cold-bootstrap acceptance. No VM images are created by these scripts.


### Existing-profile probe address over SSH

After building the Linux Qt tests, run:

```sh
bash scripts/local-tests/path-probe-ssh.sh deploy/build/client/tests/test_connection_updates_controller
```

The test creates an internal Docker network and a disposable SSH server with its
own Docker daemon. It preloads a local image, so the internal daemon does not pull
from a registry. Named `wg0`/`awg0` interfaces carry controlled IPv4/IPv6 addresses;
they are dummy interfaces for management-command testing, not encrypted VPN peers.
The application uses its normal SSH reader and asynchronous profile migration.
The second phase stops the WG container and verifies failed reads leave the output
unchanged. Keys and credentials are synthetic; no host VPN or production server is
used. Cleanup removes the daemon, its volumes and the internal network.

This is required by the Linux routing build/package workflows. The same Qt test
is skipped in a plain CTest run without the fixture environment; that skip does
not substitute for the separate SSH integration step.
