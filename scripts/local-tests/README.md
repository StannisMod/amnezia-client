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
