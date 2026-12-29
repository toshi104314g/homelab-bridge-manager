# Homelab Bridge Manager

A standalone macOS utility for discovering UTM Host Only bridges, planning physical VLAN attachment, and optionally applying a guarded VLAN membership change.

## Requirements

- macOS
- Python 3 (uses only the standard library)
- UTM

## Usage

Run with the default UTM Documents directory:

```sh
python3 homelab-bridge-manager.py
```

For VMs stored in multiple locations, provide each storage root, `.utm` bundle, or `config.plist`:

```sh
python3 homelab-bridge-manager.py \
  --vm-dir "$HOME/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --vm-dir "/path/to/other/UTM VMs"
```

`UNKNOWN` means none of the VM MAC addresses was present in a bridge forwarding table when inspected. The bridge learns a MAC only after traffic is seen, and entries expire. `AMBIGUOUS` means matches were found on more than one bridge. Neither result causes a network change.

## VLAN attachment dry run

The example configuration targets `Mgmt-LAN1` (VLAN 20 on `vlan2`, parent `en7`). Multiple targets are supported by the Planner and Executor, but have not yet been validated on the real machine; do not expand the deployed configuration without a separately approved test. Copy `networks.example.json` to the ignored `networks.json`, then replace `REPLACE_WITH_UUID` with the Host Only network UUID assigned to this LAN:

```sh
cp networks.example.json networks.json
# Edit networks.json and set the real HostNetUuid.
python3 homelab-bridge-manager.py \
  --vm-dir "$HOME/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --config networks.json \
  --dry-run
```

For the UTM version currently installed, named Host Only networks and UUIDs are stored in the `HostNetworks` preference as an embedded binary plist:

```sh
python3 - <<'PY'
import plistlib
from pathlib import Path

path = Path.home() / "Library/Containers/com.utmapp.UTM/Data/Library/Preferences/com.utmapp.UTM.plist"
with path.open("rb") as preferences_file:
    preferences = plistlib.load(preferences_file)
for network in plistlib.loads(preferences["HostNetworks"]):
    print(f"{network['Name']}: {network['Uuid']}")
PY
```

The planner reports `ADD`, `NOOP`, `WAIT`, or `BLOCK` with a reason. `WAIT` is used when discovery is incomplete, the FDB has not learned the UUID's MAC, or the physical VLAN/parent is absent. Only a matching FDB entry learned on a `vmenetN` member can identify a Host Only bridge; a match learned on a physical VLAN member is ignored. A matching FDB port absent from the bridge member list is blocked.

Every `vmenetN` member on the candidate bridge must be associated with a configured HostNetUuid using a live FDB entry; an unverified port returns `WAIT`, and a port associated with a competing UUID returns `BLOCK`. Unknown additional MACs on an already verified port (for example, VRRP MACs) do not by themselves imply a UUID conflict. The Planner checks both candidate bridges and any bridge already containing the target VLAN, even if the target UUID has no learned FDB entry. A known FDB port/membership mismatch, competing UUID, or unexpected member on either bridge returns `BLOCK` before `WAIT`. The bridge may contain `vmenetN` members and the configured target VLAN only; another VLAN, physical interface, or `feth` is unexpected. Unrelated unmanaged bridges are not treated as candidate or existing target bridges. Planner-mode discovery treats malformed Host NIC entries, duplicate MACs on distinct Host NICs, and missing VM `config.plist` files as incomplete and returns `WAIT`. Configuration validation rejects duplicate names, UUIDs, VLAN interfaces and parent-interface/VLAN-ID pairs.

An FDB entry is eligible to identify a VM only when it is dynamic, not marked `static`, and has a positive remaining expiry. Numeric expiry `0` and static entries are not proof of a live VM and result in `WAIT` when no other valid entry identifies the port. Expiry seconds are not compared as part of the pre-apply fingerprint because they naturally count down; the MAC, learned port, and FDB VLAN must remain the same.

FDB MAC octets with omitted leading zeroes are normalized to two hexadecimal digits before matching; VM inventory and policy MACs still require the canonical two-digit form. Any malformed nonblank FDB line, or normalized FDB MAC appearing on different ports within one bridge and FDB VLAN, makes discovery incomplete and the plan `WAIT`, unless another safety check requires `BLOCK`. Other MACs, such as a gateway, may appear in several bridges or FDB VLANs. An inventory VM MAC is stricter: appearing on more than one bridge/port location, including uplink ports and static or expired entries, also makes discovery incomplete.

Bridge members, VLAN IDs, and parent interfaces are read from one `/sbin/ifconfig -a` invocation with a timeout. macOS does not include learned FDB entries in that output, so the manager then reads each bridge's FDB with `/sbin/ifconfig bridgeN addr`; any failed read makes the plan `WAIT`. These calls are not an atomic kernel snapshot; `--apply` therefore rediscovers and revalidates immediately before changing membership, but cannot eliminate every operating-system race.

## Applying a planned VLAN attachment

The default discovery command and `--dry-run` remain read-only. `--apply` is an explicit, root-only opt-in and must be used with `--config`; the two modes are mutually exclusive:

```sh
sudo /usr/bin/python3 -I /usr/local/sbin/homelab-bridge-manager.py \
  --vm-dir "/Users/your-user/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --config /usr/local/etc/homelab/networks.json \
  --apply
```

The manager plans all configured networks before changing anything: any `BLOCK` stops every change and persistently inhibits the Executor. A network-specific `WAIT` permits another target's `ADD` only if the latter's bridge and `vmenet` ownership are independently verified. Of the eligible `ADD` candidates, the lowest UUID is selected; at most one `ifconfig addm` is attempted per run, and the other candidates are logged as `DEFERRED`. The choice is not changed after guard creation. Direct VM discovery and Inventory-backed Apply use the same multi-network safety checks; direct discovery additionally requires complete, trusted VM configuration roots and distinct MACs for distinct Host NICs.

If revalidation detects a Planner `BLOCK`, per-network results identify the actual blocked targets and distinguish targets stopped because of them, regardless of configuration order. If a target is already being changed, its result is `UNVERIFIED`; the Executor remains inhibited and retains the guard. Global precondition or command failures also stop and report other targets consistently regardless of their position.

Before the selected `ADD`, the manager reads interface indices before and after each discovery snapshot and refuses to proceed if relevant network interfaces changed during collection. It rediscovers and revalidates every target, including the selected identity, after acquiring the guard. The fingerprint includes the HostNetUuid, bridge/VLAN/parent/vmenet interface indices, all bridge memberships, VLAN ID, and matching FDB MAC/port/VLAN tuples (FDB expiry is deliberately excluded). It then runs only `/sbin/ifconfig bridgeN addm vlanN`, with a five-second timeout. Post-execution verification rechecks all targets and requires a fresh `NOOP` for the selected target; the only allowed bridge membership difference is adding its VLAN to its target bridge. A nonselected target's unchanged `WAIT` is allowed. Unexpected identity, interface, or membership changes and command timeouts are `UNVERIFIED`. There is no automatic `delm`, VLAN move, retry, or rollback.

`NOOP`, `WAIT`, and `BLOCK` plans are printed distinctly; in apply mode they are reported as `SKIPPED [NOOP|WAIT|BLOCK]` and never invoke `ifconfig`. Each Executor run also logs the selected target, attempted count, verified changes, pending targets, final Executor state, and guard status; `UNKNOWN` means that status could not be established. Exit codes are `0` for all targets converged or absent automatic authorization, `2` for unchanged `WAIT`, `3` for pre-change `BLOCK`, `1` for `ABORTED`/`FAILED`/`UNVERIFIED` or persistence failure, `4` for existing privilege/usage errors, and `5` when one `ADD` was verified but `WAIT` or `DEFERRED` remains. Exit `5` requires successful post-verification, durable `READY`, and guard cleanup. Execution errors take precedence over `BLOCK` and pending work. A nonblocking `fcntl.flock()` lock at `/var/run/homelab-bridge-manager.lock` prevents concurrent manager executions.

Use Python isolated mode (`-I`) for root execution to ignore `PYTHONPATH`, Python environment variables, and user site-packages. `--apply` requires root and rejects a script or configuration path containing symlinks or any file/directory that is not root-owned or is group/world-writable. Inventory mode is separate from direct UTM discovery and always reads only the fixed inbox path: schema-v1 policy permits Dry Run only, while schema-v2 policy adds a root-managed UUID/MAC allowlist for Inventory Apply. It never falls back to direct UTM discovery.

The VM `.utm/config.plist` files normally remain owned and writable by the logged-in user; their HostNetUuid and MAC data is therefore an operator-controlled trust input, not authenticated identity. FDB learning is also unauthenticated and MACs can be spoofed. A live FDB entry and ifindex revalidation reduce mistakes but do not establish trust against hostile guests/users or eliminate kernel-state races. Use `--apply` only when the UTM configurations and VMs are trusted. The LaunchDaemon template below is dry-run-only and is not installed or bootstrapped by this project.

## Persistent Executor inhibition and transaction guard (Phase 7B.1A)

Apply requires an explicitly initialized, root-controlled state file:

| Path | Owner | Mode |
| --- | --- | --- |
| `/Library/HomelabBridgeManager/state/` | `root:wheel` | `700` |
| `state/executor-state.json` | `root:wheel` | `600` |
| `state/transaction-guard.json` | `root:wheel` | `600` when present |

The executor state document has schema version 1 and one of three statuses: `READY`, `IN_PROGRESS`, or `INHIBITED`. Apply is allowed only when the validated state is `READY` and the transaction guard is absent. The manager never creates a missing state file as part of Apply. Initialize it once, explicitly, as an administrator:

The guard, when present, is a root-owned schema-version-1 JSON record containing `created_at` (UTC) and a bounded audit reason. Its existence blocks Apply even when the executor state currently reads `READY`.

```sh
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --state-init
```

`--state-init` creates only the state directory and initial `READY` file; it refuses to replace an existing state and cannot bypass a present or malformed transaction guard. `--state-status` reports the validated executor state and whether a valid transaction guard is present. Both, like `--clear-inhibit`, require root and share the nonblocking Apply lock.

For an `ADD`, Apply revalidates the plan, durably creates the transaction guard, and then atomically persists `IN_PROGRESS`; both writes fsync their temporary file and the state directory. It performs a final discovery and identity revalidation after these durable writes and immediately before invoking `ifconfig`. If guard creation or `IN_PROGRESS` persistence fails, `ifconfig` is not run. Only after post-Apply verification succeeds does the manager persist `READY` and then remove and fsync the guard. If finalization or guard cleanup reports an error, the result reports that persistence error separately; any guard that remains blocks subsequent Apply.

A timeout, failed command, `UNVERIFIED` result, final revalidation `BLOCK`, or process exit during a transaction leaves the guard in place; the manager also attempts to persist `INHIBITED` for detected failures. If the process exits or the Mac restarts before finalization, the guard and/or `IN_PROGRESS` state blocks the next Apply. Missing, malformed, symlinked, incorrectly owned, or incorrectly permissioned state or guard is fail-closed. `WAIT`, `NOOP`, and pre-change `ABORTED` results do not create or alter the guard or state file. Dry Run does not read or write them.

The guard must be durably created before any network mutation; this does not guarantee recovery if the storage itself becomes unwritable or loses previously acknowledged writes. Do not treat a persistence error as proof that the state was durably recorded.

Before clearing an inhibition or guard, an administrator must inspect the actual bridge membership, VLAN parent/tag, and learned FDB state, and confirm the current Dry Run plan. For example:

```sh
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --state-status

ifconfig bridgeN
ifconfig vlanN
ifconfig bridgeN addr

# Confirm the current plan in a separate Dry Run before clearing.
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --inventory-policy /Library/HomelabBridgeManager/inventory-policy.json \
  --config /Library/HomelabBridgeManager/networks.json \
  --dry-run

sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --clear-inhibit "Verified bridge membership and VLAN state manually"
```

`--clear-inhibit` requires a non-empty audit reason. Under the Apply lock it first removes and durably syncs any auto-Apply authorization, then records the reason in a new `READY` state and removes a present guard. If authorization invalidation fails, the inhibited state is not cleared. Automatic Apply remains disabled until a fresh `--auto-enable` approval. This is also the only supported CLI path for clearing a guard when the state already reads `READY`. If the guard is malformed or cannot be removed durably, Apply remains blocked or the command reports the cleanup error; do not retry Apply or manually delete state files as a workaround. Resolve any invalid file type or storage error through an administrator-reviewed recovery. The LaunchDaemon must never invoke `--state-init` or `--clear-inhibit`; the existing template remains Dry Run-only.

## LaunchDaemon dry-run integration (Phase 7A)

`launchd/com.toshi104314g.homelab-bridge-manager.plist.template` is a system-domain LaunchDaemon template. It runs `/usr/bin/python3 -I` as root at load and every 30 seconds. It uses `--inventory-policy`, `--config`, and `--dry-run`; it does not use `--vm-dir` or enable `--apply`. The daemon reads network identity only from the fixed user-owned inbox, while it continues to read bridge/FDB state from macOS. Keep `networks.json` restricted to the single `Mgmt-LAN1` network until expansion has been separately tested.

## Automatic Apply authorization (Phase 7C.2)

The separate `launchd/com.toshi104314g.homelab-bridge-manager.auto-apply.plist.template` invokes `--auto-apply` every 30 seconds. It uses the same service Label as the Dry Run LaunchDaemon, so install or register **only one** of those templates at a time. The existing Dry Run template remains unchanged and is the default; adding the auto-Apply template does not install or activate it.

Automatic network changes require both a loaded LaunchDaemon and an explicit root-managed authorization at `/Library/HomelabBridgeManager/state/auto-apply-authorization.json` (`root:wheel`, mode `600`). The authorization records the enable time, audit reason, and stable SHA-256 fingerprints of the approved Policy and `networks.json`. Changes to JSON formatting or key/list ordering do not invalidate approval, but semantic Policy or network configuration changes block auto-Apply and persist executor inhibition. Removing the authorization does not change executor state, the transaction guard, VLAN interfaces, or bridge membership.

After initializing Executor state and confirming a fresh, correct inventory and Dry Run, an administrator can inspect or change authorization explicitly:

```sh
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --auto-status

sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --auto-enable "Phase 7C: approved Mgmt-LAN1 automatic Apply"

# Stop future automatic Apply runs; an in-progress Apply is not killed.
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --auto-disable "maintenance window"
```

`--auto-enable` requires root, `READY`, no transaction guard or existing authorization, a valid schema-v2 allowlist Policy with nonempty MACs for every configured network, and the shared Apply lock. It only records authorization and never changes networking. A durable transaction guard blocks Apply throughout authorization persistence; an interrupted or failed pre-commit transition retains the guard for administrator review and recovery. Guard removal is the authorization commit point. If syncing that removal fails after commit, enable reports success with a warning: authorization is effective now, but after a crash the guard may reappear and block Apply. To replace an existing authorization, disable it first. `--auto-disable` waits for the shared lock and removes only the authorization file; it is allowed while the executor is `INHIBITED`. `--auto-status` lists all configured targets and reports authorization separately from effective status, which also requires `READY` and no guard. `--auto-apply` skips without network changes when authorization is absent, rechecks the approved fingerprints on every run, and otherwise delegates to the existing guarded Executor. It never initializes state, clears inhibition, or removes a transaction guard. Keep automatic Apply disabled until the separate real-machine validation phases are approved and complete.

After a forced termination or output error, the CLI response may be indeterminate even if authorization committed; always run `--auto-status` to verify the actual state. A post-commit lock cleanup error is reported as successful authorization with a warning; investigate the lock error before further operation.

If `--auto-disable` fails after deleting authorization because the directory fsync failed, **do not treat the disable as successful**: the file may reappear after a restart. Stop the LaunchDaemon, repair the storage error, rerun `--auto-disable`, and confirm the result with `--auto-status` before proceeding.

Inventory-backed Apply rereads Inventory after final pre-change discovery and after post-change discovery, checking freshness and the exact allowlist again. A missing, stale, or incomplete final pre-change Inventory returns `WAIT`; invalid Inventory or an allowlist mismatch returns `BLOCK`. A simultaneous Policy/configuration fault takes precedence. An anomaly found after a change returns `UNVERIFIED` and retains the guard. These checks reduce, but cannot eliminate, races; stop automatic Apply before editing Policy or configuration.

After a fingerprint mismatch or invalid authorization inhibits the Executor, correcting the file alone does not resume operation. An administrator must inspect the current network and Dry Run, use the existing `--clear-inhibit` recovery procedure, and explicitly run `--auto-enable` again to record approval for the corrected inputs.

The job writes stdout and stderr separately under `/Library/Logs/HomelabBridgeManager`. Create the directory as `root:wheel` mode `750` and the log files as `root:wheel` mode `640`. `launchd/com.toshi104314g.homelab-bridge-manager.newsyslog.conf` supplies size-based `newsyslog` rotation: rotate each log at 1 MiB, keep at most five compressed (`gzip`) archives, and do not signal a process. This bounds normal retained log use to approximately 12 MiB across both active files and their archives, excluding brief rotation overhead. macOS `newsyslog` periodically checks the size; a log can temporarily exceed the threshold between checks.

The original Phase 7A system LaunchDaemon was tested with direct UTM discovery, then booted out and disabled after TCC denied access. Keep it disabled. The updated inbox-based LaunchDaemon and LaunchAgent templates are not installed or registered by the project.

1. Install the root-controlled manager, Collector, and one-network `networks.json` as in Phase 6A. Confirm owner, mode, ACLs, and that every root-controlled parent directory is not group/world writable. Create the log directory and files as before. Create the inbox as the Collector user with mode `700`:

   ```sh
   sudo install -d -o root -g wheel -m 750 /Library/Logs/HomelabBridgeManager
   sudo touch /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   sudo chown root:wheel /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   sudo chmod 640 /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   sudo install -d -o your-short-name -g staff -m 700 \
     /Library/HomelabBridgeManager/inbox
   ```

2. Make a private deployment copy of `inventory-policy.example.json`, replace the sample `collector_uid` with the numeric UID from `id -u your-short-name`, and replace the sample UUID/MAC pair in `allowed_networks` with the complete normalized UUID/MAC mapping expected from the configured Collector roots. Never commit real UID, UUID, or MAC values. Install the policy root-owned with mode `600`; keep the fixed `inventory_path` and `maximum_age_seconds` at or below 60. Install the LaunchDaemon template; it has no user-specific VM path. In the private user LaunchAgent plist, set `--vm-dir` to the actual absolute VM directory (for example, `/Users/your-short-name/VirtualMachines`).

   ```sh
   cp inventory-policy.example.json "$HOME/inventory-policy.json"
   # Replace the sample UID and allowlist only in this private copy.
   sudo install -o root -g wheel -m 600 \
     "$HOME/inventory-policy.json" \
     /Library/HomelabBridgeManager/inventory-policy.json

   LABEL=com.toshi104314g.homelab-bridge-manager
   PLIST="/Library/LaunchDaemons/$LABEL.plist"
   sudo install -o root -g wheel -m 644 \
     launchd/com.toshi104314g.homelab-bridge-manager.plist.template \
     "$PLIST"
   sudo plutil -lint "$PLIST"
   sudo plutil -p "$PLIST"
   ```

   Verify `Label`, `UserName`, `ProgramArguments`, `StartInterval`, `RunAtLoad`, `KeepAlive`, `StandardOutPath`, and `StandardErrorPath`. The daemon arguments must contain `--inventory-policy` and end in `--dry-run`; reject the plist if it contains `--apply` or `--vm-dir`. Verify the config is only Mgmt-LAN1.

3. Install and preview the rotation policy:

   ```sh
   sudo install -o root -g wheel -m 644 \
     launchd/com.toshi104314g.homelab-bridge-manager.newsyslog.conf \
     /etc/newsyslog.d/com.toshi104314g.homelab-bridge-manager.conf
   sudo newsyslog -n -v
   ```

   The `-n` option is a preview and does not rotate logs. Confirm the installed log paths and settings before proceeding.

4. Do not register either job as part of this phase. Keep the system LaunchDaemon booted out and disabled. If it was previously loaded, unload and disable it:

   ```sh
   sudo launchctl bootout system/com.toshi104314g.homelab-bridge-manager
   sudo launchctl disable system/com.toshi104314g.homelab-bridge-manager
   ```

   A later integration test must first confirm fresh Collector output and receive separate approval before enabling or bootstrapping either job. View daemon output and errors with:

   ```sh
   sudo tail -f /Library/Logs/HomelabBridgeManager/stdout.log
   sudo tail -f /Library/Logs/HomelabBridgeManager/stderr.log
   ```

### UTM configuration access, TCC, and permissions

The original system LaunchDaemon accessed UTM's sandbox container directly and was denied by TCC. The Phase 7A.2 Inventory mode does not read UTM config files; the user LaunchAgent/Collector does. A successful manual run is not proof that launchd has the same TCC access. Do not treat `WAIT`, `Operation not permitted`, an unreadable `config.plist`, or an incomplete inventory as a successful empty scan.

If the Collector reports an access error, inspect the user LaunchAgent and its logs, then check unified logs and the actual `--vm-dir` path:

```sh
DOMAIN="gui/$(id -u)"
launchctl print "$DOMAIN/com.toshi104314g.homelab-bridge-manager.inventory"
tail -n 100 "$HOME/Library/Logs/HomelabBridgeManager/inventory.stdout.log"
tail -n 100 "$HOME/Library/Logs/HomelabBridgeManager/inventory.stderr.log"
sudo log show --last 15m --style compact \
  --predicate 'subsystem == "com.apple.TCC" OR eventMessage CONTAINS[c] "Operation not permitted" OR eventMessage CONTAINS[c] "config.plist"'
```

Inspect ownership, POSIX permissions, ACLs, and flags on the configured VM directory and its `.utm/config.plist` files. Do not bypass TCC, ignore read errors, grant Full Disk Access, or broaden permissions automatically. Resolve access only through an administrator-approved least-privilege policy; alternatively, use UTM's supported VM Move operation to place the VM outside the protected container and verify Collector access there. The root reader maps missing/stale/incomplete inventory to `WAIT` and malformed or unsafe inventory to `BLOCK`.

## User-owned UTM inventory collection (Phase 7A.1)

The Phase 7A system LaunchDaemon was denied access to UTM's sandbox container by TCC. `utm-inventory-collector.py` separates only UTM-config discovery: it runs as the logged-in user in a LaunchAgent, reads one or more VM directories, `.utm` bundles, or `config.plist` files, and atomically writes the JSON inventory to `/Library/HomelabBridgeManager/inbox/utm-inventory.json`. It never uses `sudo`, invokes `ifconfig`, or changes network configuration. The current LaunchAgent template points to `/Users/REPLACE_WITH_UTM_USER/VirtualMachines`; replace that placeholder in the private installed copy.

The inventory is an **untrusted input**, not proof of VM or MAC identity. It is generated from user-controlled UTM configuration files and can be altered by that user. Mode `600` limits access to the owner, but does not make the contents authentic. The Phase 7A.2 root reader validates the fixed path, directory/file types, owner, modes, size, schema, identities, freshness, and `complete` state. It never treats a user-produced inventory as authenticated authorization to change networking.

`complete=true` means that every configured search root was scanned successfully; it does not prove that the configured roots include every VM on the Mac. The current `nictestvm3` move test covers only that VM directory. Do not use a partial test inventory for future Apply or automatic operation; first include and verify all required VM roots.

Schema version 1 has this shape:

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-24T00:00:00Z",
  "complete": true,
  "networks": [
    {
      "uuid": "12345678-1234-1234-1234-123456789ABC",
      "macs": ["aa:bb:cc:dd:ee:01"]
    }
  ],
  "errors": []
}
```

UUIDs are normalized to uppercase, MACs to lowercase, and lists are sorted. Multiple VMs using one Host Only UUID are merged, but a MAC repeated by distinct Host NICs is an error even when the UUID is the same. Reaching the same `config.plist` through overlapping roots is deduplicated before parsing and is not a duplicate NIC. A duplicate MAC, malformed Host NIC identity, failed directory enumeration, missing/unreadable config, or malformed plist makes `complete` false and is described in `errors`. An accessible directory with no `.utm` bundles is a valid complete empty result; it is not equivalent to a failed scan.

The collector first atomically publishes an incomplete marker, then publishes the collected result using a same-directory temporary file, mode `600`, and `os.replace()`. Thus a collection error replaces any previous complete result with an incomplete inventory, rather than leaving a stale success in place. If it cannot write the marker or final result, it reports failure on stderr and exits nonzero; it does not claim that the old inventory is current.

The LaunchAgent template is `launchd/com.toshi104314g.homelab-bridge-manager.inventory.plist.template`. It runs as the logged-in user at load and every 15 seconds (`KeepAlive=false`, `RunAtLoad=true`); the checked-in template has no actual username. The inbox must already exist and be owned by this user with mode `700`. The following is an installation example only; **do not register it as part of this phase**:

```sh
LABEL=com.toshi104314g.homelab-bridge-manager.inventory
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/Library/Logs/HomelabBridgeManager"

mkdir -p "$HOME/Library/LaunchAgents" "$LOG_DIR"
touch "$LOG_DIR/inventory.stdout.log" "$LOG_DIR/inventory.stderr.log"
chmod 600 "$LOG_DIR/inventory.stdout.log" "$LOG_DIR/inventory.stderr.log"

install -m 600 \
  launchd/com.toshi104314g.homelab-bridge-manager.inventory.plist.template \
  "$PLIST"
# Replace REPLACE_WITH_UTM_USER in the --vm-dir value with the actual short name.
/usr/libexec/PlistBuddy -c \
  "Set :ProgramArguments:4 /Users/your-short-name/VirtualMachines" "$PLIST"
plutil -lint "$PLIST"
plutil -p "$PLIST"
```

Install the Collector at the absolute path used by the template, readable by the user but not user-writable (for example, root-owned `/Library/HomelabBridgeManager/utm-inventory-collector.py`). Ensure the manager script beside it is also readable:

```sh
sudo install -d -o root -g wheel -m 755 /Library/HomelabBridgeManager
sudo install -o root -g wheel -m 755 \
  utm-inventory-collector.py \
  /Library/HomelabBridgeManager/utm-inventory-collector.py
```

Run a one-shot check as the logged-in user before considering future registration. It writes only to the inbox path:

```sh
/usr/bin/python3 -I /Library/HomelabBridgeManager/utm-inventory-collector.py \
  --vm-dir "$HOME/VirtualMachines" \
  --output /Library/HomelabBridgeManager/inbox/utm-inventory.json
stat -f '%Sp %Su %N' \
  /Library/HomelabBridgeManager/inbox/utm-inventory.json
```

Exit `0` means collection completed, exit `2` means an incomplete inventory was written, and exit `1` means the collector could not complete its write/operation. Do not ignore stderr or interpret an incomplete inventory as an empty successful scan. An accessible search root containing no VMs yields `complete: true` and an empty `networks` array.

This user LaunchAgent reads UTM config in that user's context, which may avoid the system LaunchDaemon's TCC denial; it does not bypass TCC. If access remains denied, inspect the Collector's stderr and macOS privacy logs. Do not grant Full Disk Access, change TCC/PPPC, or broaden filesystem permissions automatically. The Phase 7A.1 implementation does not register either launchd job or perform VM/network operations.

## Root-side inventory reader and Executor (Phase 7B.2)

The manager accepts `--inventory-policy` with `--config` and either `--dry-run` or `--apply`. It is mutually exclusive with `--vm-dir`. Policy schema version 1 remains Dry Run-only. Version 2 requires `allowed_networks`, a non-empty list of unique normalized UUID/MAC mappings; Apply is allowed only when the complete normalized mapping in the fresh Inventory exactly matches this root-owned policy and every configured target UUID has a nonempty allowlist. Unsupported policy versions and mismatches are rejected; there is no fallback to direct UTM discovery. Inventory mode requires root and validates the manager script, config, and policy as root-controlled inputs.

`inventory-policy.example.json` is a schema-v2 example with synthetic sample identities. Install a private root-owned copy as `/Library/HomelabBridgeManager/inventory-policy.json`, mode `600`; set `collector_uid` to the actual numeric UID of the LaunchAgent user and replace the sample allowlist with the exact identities expected from all configured Collector roots. The reader accepts a maximum age from 1 through 60 seconds and a small, fixed 5-second allowance for future clock skew. The policy path must name the fixed inbox file; the inventory cannot supply a path or command.

The expected ownership and modes are:

| Path | Owner | Mode |
| --- | --- | --- |
| `/Library/HomelabBridgeManager/` | `root:wheel` | `755` |
| `homelab-bridge-manager.py`, `utm-inventory-collector.py` | `root:wheel` | `644`, `755` |
| `networks.json`, `inventory-policy.json` | `root:wheel` | `600` |
| `/Library/HomelabBridgeManager/inbox/` | Collector user | `700` |
| `inbox/utm-inventory.json` | Collector user | `600` |

The Reader opens the fixed inbox relative to directory file descriptors with no-follow and nonblocking flags, then verifies file type, UID, mode, and a 1 MiB maximum size using `fstat()`. This prevents symlink traversal and FIFO hangs. It rejects duplicate JSON keys, unsupported schema versions, noncanonical UUID/MAC values, duplicate UUIDs or MACs, malformed shapes, incomplete errors on a purportedly complete inventory, and invalid timestamps. Missing, stale, or `complete=false` inventory produces `WAIT` (exit 2); unsafe file metadata or invalid content produces `BLOCK` (exit 3). A complete empty network list is valid input: under schema v1 it proceeds through the Planner, while under schema v2 it fails the required non-empty allowlist match and returns `BLOCK`.

Inventory Apply uses the same Planner, pre-change Executor, Transaction Guard, and Persistent Inhibition as direct Apply, with a fresh Inventory-backed state read at initial discovery, pre-Apply revalidation, post-Guard final revalidation, and post-execution verification. Each read safely reloads the policy and `networks.json`, rechecking their ownership and permissions before comparing canonical semantic fingerprints. Because Discovery itself takes time, the files are checked again immediately after final pre-Apply Discovery and before `ifconfig`; after post-execution Discovery and identity verification they are checked again before `APPLIED` can be returned, and once more before the Executor is persisted as `READY`. Whitespace, JSON key order, and ordering within policy allowlists or the config's network list do not count as changes. A policy or config change, disappearance, unsafe metadata, invalid JSON, or unsupported policy detected before `ifconfig` returns `BLOCK` and persistently inhibits; after `ifconfig`, it returns `UNVERIFIED`, leaves the Guard in place, and inhibits further Apply until an administrator inspects and clears it. Inventory `generated_at` may advance between reads as long as its identity mapping remains unchanged. A recoverable Inventory `WAIT` before mutation leaves the Executor `READY`; after `ifconfig`, a `WAIT`, `BLOCK`, or identity change is `UNVERIFIED`.

For Inventory `--apply` using the canonical `/Library/HomelabBridgeManager/networks.json`, a missing file, unsafe owner/mode, or invalid configuration is an operational fault: when state is `READY` and no Guard exists, startup records persistent inhibition and returns `BLOCK` (exit 3). If inhibition cannot be recorded, startup reports `ABORTED` (exit 1). Restoring the file does not clear inhibition; an administrator must inspect and explicitly clear it. A noncanonical `--config` path remains available for manual Apply compatibility; invalid custom paths are treated as invocation errors and do not change state. Dry Run reports invalid configuration as `BLOCK` (exit 3) without changing state. An invalid Policy at the fixed installed path follows the same persistent-inhibition rule. If state is missing, invalid, already inhibited, or guarded, it is left fail-closed and the error is reported. A wrong `--inventory-policy` path is an invocation error and does not change Executor state. These checks reduce races but do not authenticate VM/MAC identity or eliminate external network changes.

Example dry-run invocation:

```sh
sudo /usr/bin/python3 -I \
  /Library/HomelabBridgeManager/homelab-bridge-manager.py \
  --inventory-policy /Library/HomelabBridgeManager/inventory-policy.json \
  --config /Library/HomelabBridgeManager/networks.json \
  --dry-run
```

After separate review and explicit manual approval, the one-network Inventory Apply CLI uses the same arguments with `--apply` instead of `--dry-run`. Do not use the example identities as an authorization policy. The LaunchDaemon template remains `--dry-run`-only and must not invoke Apply. This code change does not install files, enable either launchd job, start a VM, or execute network changes; real-machine Apply remains a later, separately approved phase.

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes are available only through the explicit root-only `--apply` mode. The Phase 7A LaunchDaemon remains disabled after the TCC denial; the Phase 7A.1 LaunchAgent is an unregistered template.
