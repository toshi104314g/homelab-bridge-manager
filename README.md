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

The planner currently targets only `Mgmt-LAN1` (VLAN 20 on `vlan2`, parent `en7`). Copy `networks.example.json` to the ignored `networks.json`, then replace `REPLACE_WITH_UUID` with the Host Only network UUID assigned to this LAN:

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

Every `vmenetN` member on the candidate bridge must be associated with a configured HostNetUuid using a live FDB entry; an unverified port returns `WAIT`, and a port associated with a competing UUID returns `BLOCK`. Unknown additional MACs on an already verified port (for example, VRRP MACs) do not by themselves imply a UUID conflict. Any FDB port/membership mismatch on the candidate bridge blocks changes, including entries for other UUIDs. The bridge may contain `vmenetN` members and the configured target VLAN only. Any other member (including another VLAN, a physical interface, or `feth`) returns `BLOCK` to prevent unintended L2 network joining. Planner-mode discovery treats malformed Host NIC entries and missing VM `config.plist` files as incomplete and returns `WAIT`. Configuration validation rejects duplicate normalized network names and duplicate parent-interface/VLAN-ID pairs.

An FDB entry is eligible to identify a VM only when it is dynamic, not marked `static`, and has a positive remaining expiry. Numeric expiry `0` and static entries are not proof of a live VM and result in `WAIT` when no other valid entry identifies the port. Expiry seconds are not compared as part of the pre-apply fingerprint because they naturally count down; the MAC and learned port must remain the same.

Bridge members, VLAN IDs, and parent interfaces are read from one `/sbin/ifconfig -a` invocation with a timeout. macOS does not include learned FDB entries in that output, so the manager then reads each bridge's FDB with `/sbin/ifconfig bridgeN addr`; any failed read makes the plan `WAIT`. These calls are not an atomic kernel snapshot; `--apply` therefore rediscovers and revalidates immediately before changing membership, but cannot eliminate every operating-system race.

## Applying a planned VLAN attachment

The default discovery command and `--dry-run` remain read-only. `--apply` is an explicit, root-only opt-in and must be used with `--config`; the two modes are mutually exclusive:

```sh
sudo /usr/bin/python3 -I /usr/local/sbin/homelab-bridge-manager.py \
  --vm-dir "/Users/your-user/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --config /usr/local/etc/homelab/networks.json \
  --apply
```

Before each `ADD`, the manager reads interface indices before and after each discovery snapshot and refuses to proceed if relevant network interfaces changed during collection. It then reacquires discovery and requires the plan and identity fingerprint to remain unchanged. The fingerprint includes the HostNetUuid, bridge/VLAN/parent/vmenet interface indices, bridge memberships, VLAN ID, and matching FDB MAC/port pairs (FDB expiry is deliberately excluded). It then runs only `/sbin/ifconfig bridgeN addm vlanN`, with a five-second timeout. Post-execution verification requires a fresh `NOOP` plan and confirms the only allowed membership difference is adding the configured VLAN to the target bridge; changes to relevant interface indices or other bridge memberships yield `UNVERIFIED`. A timeout is also reported as `UNVERIFIED`; if this occurs, all later networks in the same run are marked `ABORTED` without further changes. There is no automatic retry or rollback.

`NOOP`, `WAIT`, and `BLOCK` plans are printed distinctly; in apply mode they are reported as `SKIPPED [NOOP|WAIT|BLOCK]` and never invoke `ifconfig`. Exit codes are `0` for successful planning/application or `NOOP`, `2` for `WAIT`, `3` for `BLOCK`, `1` for `ABORTED`/`FAILED`/`UNVERIFIED`, and `4` when root privileges or trusted installation paths are missing. Execution errors take precedence over `BLOCK`, which takes precedence over `WAIT`, when results are mixed. A nonblocking `fcntl.flock()` lock at `/var/run/homelab-bridge-manager.lock` prevents concurrent manager executions.

Use Python isolated mode (`-I`) for root execution to ignore `PYTHONPATH`, Python environment variables, and user site-packages. `--apply` requires root and rejects a script or configuration path containing symlinks or any file/directory that is not root-owned or is group/world-writable. Install the script and `networks.json` at root-controlled paths such as the example paths above; pass the actual user's UTM Documents directory explicitly because root has a different home directory.

The VM `.utm/config.plist` files normally remain owned and writable by the logged-in user; their HostNetUuid and MAC data is therefore an operator-controlled trust input, not authenticated identity. FDB learning is also unauthenticated and MACs can be spoofed. A live FDB entry and ifindex revalidation reduce mistakes but do not establish trust against hostile guests/users or eliminate kernel-state races. Use `--apply` only when the UTM configurations and VMs are trusted. The LaunchDaemon template below is dry-run-only and is not installed or bootstrapped by this project.

## LaunchDaemon dry-run integration (Phase 7A)

`launchd/com.toshi104314g.homelab-bridge-manager.plist.template` is a system-domain LaunchDaemon template. It runs `/usr/bin/python3 -I` as root at load and every 30 seconds. Its arguments contain only `--dry-run`; it does not enable or invoke `--apply`. The job points to the root-managed script and configuration installed during Phase 6A and to the UTM Documents directory of the account that owns the VMs. The checked-in template uses a placeholder username, not a machine-specific path. Replace it with the actual absolute path before installation. Keep `networks.json` restricted to the single `Mgmt-LAN1` network until expansion has been separately tested.

The job writes stdout and stderr separately under `/Library/Logs/HomelabBridgeManager`. Create the directory as `root:wheel` mode `750` and the log files as `root:wheel` mode `640`. `launchd/com.toshi104314g.homelab-bridge-manager.newsyslog.conf` supplies size-based `newsyslog` rotation: rotate each log at 1 MiB, keep at most five compressed (`gzip`) archives, and do not signal a process. This bounds normal retained log use to approximately 12 MiB across both active files and their archives, excluding brief rotation overhead. macOS `newsyslog` periodically checks the size; a log can temporarily exceed the threshold between checks.

The original Phase 7A system LaunchDaemon was tested, then booted out and disabled after its TCC-restricted UTM discovery produced `UNKNOWN`/`WAIT`. Keep it disabled. This Phase 7A.1 user LaunchAgent template is not installed or registered by the project.

1. Install the root-controlled script and the one-network `networks.json` as in Phase 6A. Confirm owner, mode, ACLs, and that every parent directory is not group/world writable. Create the log directory and files:

   ```sh
   sudo install -d -o root -g wheel -m 750 /Library/Logs/HomelabBridgeManager
   sudo touch /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   sudo chown root:wheel /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   sudo chmod 640 /Library/Logs/HomelabBridgeManager/stdout.log \
     /Library/Logs/HomelabBridgeManager/stderr.log
   ```

2. Install a copy of the template and replace `REPLACE_WITH_UTM_USER` with the actual short account name whose UTM VMs are being discovered. If UTM Documents is stored elsewhere, use that real absolute path instead. Do not leave `$HOME`, `~`, or the placeholder in the installed plist.

   ```sh
   LABEL=com.toshi104314g.homelab-bridge-manager
   PLIST="/Library/LaunchDaemons/$LABEL.plist"
   sudo install -o root -g wheel -m 644 \
     launchd/com.toshi104314g.homelab-bridge-manager.plist.template \
     "$PLIST"
   sudo /usr/libexec/PlistBuddy -c \
     "Set :ProgramArguments:4 /Users/your-short-name/Library/Containers/com.utmapp.UTM/Data/Documents" \
     "$PLIST"
   sudo plutil -lint "$PLIST"
   sudo plutil -p "$PLIST"
   ```

   Verify `Label`, `UserName`, `ProgramArguments`, `StartInterval`, `RunAtLoad`, `KeepAlive`, `StandardOutPath`, and `StandardErrorPath`. The final argument must be `--dry-run`; reject the plist if it contains `--apply`. Verify the config is only Mgmt-LAN1.

3. Install and preview the rotation policy:

   ```sh
   sudo install -o root -g wheel -m 644 \
     launchd/com.toshi104314g.homelab-bridge-manager.newsyslog.conf \
     /etc/newsyslog.d/com.toshi104314g.homelab-bridge-manager.conf
   sudo newsyslog -n -v
   ```

   The `-n` option is a preview and does not rotate logs. Confirm the installed log paths and settings before proceeding.

4. Do not bootstrap while UTM configuration access is still denied. The current service is booted out and disabled. Only after resolving TCC access, confirming a successful root Dry Run, and receiving separate approval, re-enable and load it:

   ```sh
   sudo launchctl enable system/com.toshi104314g.homelab-bridge-manager
   sudo launchctl bootstrap system "$PLIST"
   sudo launchctl print system/com.toshi104314g.homelab-bridge-manager
   ```

   To unload it for the current boot:

   ```sh
   sudo launchctl bootout system/com.toshi104314g.homelab-bridge-manager
   ```

   To keep it disabled across reboot, also run:

   ```sh
   sudo launchctl disable system/com.toshi104314g.homelab-bridge-manager
   ```

   View output and errors with:

   ```sh
   sudo tail -f /Library/Logs/HomelabBridgeManager/stdout.log
   sudo tail -f /Library/Logs/HomelabBridgeManager/stderr.log
   ```

### UTM configuration access, TCC, and permissions

A system LaunchDaemon runs as root, but root ownership does not automatically bypass macOS TCC privacy controls for a user's `Library/Containers` data. A successful Dry Run from Terminal is not proof that the system LaunchDaemon has the same TCC access. Do not treat `WAIT`, `Operation not permitted`, an unreadable `config.plist`, or an empty/incomplete discovery as success; inspect the reported reason and logs.

If launchd cannot read UTM settings:

1. Inspect the service's state and last exit status, then read both daemon logs:

   ```sh
   sudo launchctl print system/com.toshi104314g.homelab-bridge-manager
   sudo tail -n 100 /Library/Logs/HomelabBridgeManager/stdout.log
   sudo tail -n 100 /Library/Logs/HomelabBridgeManager/stderr.log
   ```

2. Check unified logs for TCC denials and filesystem errors:

   ```sh
   sudo log show --last 15m --style compact \
     --predicate 'subsystem == "com.apple.TCC" OR eventMessage CONTAINS[c] "Operation not permitted" OR eventMessage CONTAINS[c] "config.plist"'
   ```

3. Inspect ownership, POSIX permissions, ACLs, and flags along the actual VM path. Include the relevant `.utm/config.plist` files:

   ```sh
   sudo ls -ldeO@ /Users/your-short-name \
     /Users/your-short-name/Library \
     /Users/your-short-name/Library/Containers \
     /Users/your-short-name/Library/Containers/com.utmapp.UTM \
     /Users/your-short-name/Library/Containers/com.utmapp.UTM/Data \
     /Users/your-short-name/Library/Containers/com.utmapp.UTM/Data/Documents
   ```

4. If logs identify a TCC denial, determine which executable macOS attributes the access to and grant only the required privacy access using the supported local policy for that macOS version (or an approved PPPC profile). Do not assume that running as root is sufficient, do not suppress the read error, and do not proceed with periodic operation until a launched Dry Run can read all required UTM configurations and reports the expected plan. After any permission change, re-enable/bootstrap the job only with separate approval, then inspect `launchctl print` and the logs.

## User-owned UTM inventory collection (Phase 7A.1)

The Phase 7A system LaunchDaemon was denied access to UTM's sandbox container by TCC. `utm-inventory-collector.py` separates only the UTM-config discovery step: it runs as the logged-in user in a LaunchAgent, reads one or more UTM Documents directories, `.utm` bundles, or `config.plist` files, and writes a JSON inventory. It never uses `sudo`, invokes `ifconfig`, or changes network configuration. The existing Planner and Executor remain independent; root-side inventory consumption is not implemented in this phase.

The inventory is an **untrusted input**, not proof of VM or MAC identity. It is generated from user-controlled UTM configuration files and can be altered by that user. Mode `600` limits access to the owner, but does not make the contents authentic. A future root reader must validate the schema, owner, mode, age, and `complete` state, and must not treat a user-produced inventory as authenticated authorization to change networking.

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

UUIDs are normalized to uppercase, MACs to lowercase, and lists are sorted. Multiple VMs using one Host Only UUID are merged; duplicate UUID/MAC pairs are deduplicated. A MAC observed under multiple UUIDs, a malformed Host NIC identity, failed directory enumeration, missing/unreadable config, or malformed plist makes `complete` false and is described in `errors`. An accessible directory with no `.utm` bundles is a valid complete empty result; it is not equivalent to a failed scan.

The collector first atomically publishes an incomplete marker, then publishes the collected result using a same-directory temporary file, mode `600`, and `os.replace()`. Thus a collection error replaces any previous complete result with an incomplete inventory, rather than leaving a stale success in place. If it cannot write the marker or final result, it reports failure on stderr and exits nonzero; it does not claim that the old inventory is current.

The LaunchAgent template is `launchd/com.toshi104314g.homelab-bridge-manager.inventory.plist.template`. It runs as the logged-in user at load and every 15 seconds (`KeepAlive=false`, `RunAtLoad=true`); it contains no username specific to a machine. The following is an installation example only; **do not register it as part of this phase**:

```sh
LABEL=com.toshi104314g.homelab-bridge-manager.inventory
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
DATA_DIR="$HOME/Library/Application Support/HomelabBridgeManager"
LOG_DIR="$HOME/Library/Logs/HomelabBridgeManager"

mkdir -p "$HOME/Library/LaunchAgents" "$DATA_DIR" "$LOG_DIR"
chmod 700 "$DATA_DIR"
touch "$LOG_DIR/inventory.stdout.log" "$LOG_DIR/inventory.stderr.log"
chmod 600 "$LOG_DIR/inventory.stdout.log" "$LOG_DIR/inventory.stderr.log"

install -m 600 \
  launchd/com.toshi104314g.homelab-bridge-manager.inventory.plist.template \
  "$PLIST"
# Replace every REPLACE_WITH_UTM_USER in this private copy with the account's
# actual short name, and add another --vm-dir/path pair for each extra root.
plutil -lint "$PLIST"
plutil -p "$PLIST"
```

Install the collector at the absolute path used by the template, readable by the user but not user-writable (for example, root-owned `/Library/HomelabBridgeManager/utm-inventory-collector.py`). Ensure the manager script beside it is also readable:

```sh
sudo install -d -o root -g wheel -m 755 /Library/HomelabBridgeManager
sudo install -o root -g wheel -m 755 \
  utm-inventory-collector.py \
  /Library/HomelabBridgeManager/utm-inventory-collector.py
```

Run a one-shot check as the logged-in user before considering future registration:

```sh
/usr/bin/python3 -I /Library/HomelabBridgeManager/utm-inventory-collector.py \
  --vm-dir "$HOME/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --output "$HOME/Library/Application Support/HomelabBridgeManager/utm-inventory.json"
stat -f '%Sp %Su %N' \
  "$HOME/Library/Application Support/HomelabBridgeManager/utm-inventory.json"
```

Exit `0` means collection completed, exit `2` means an incomplete inventory was written, and exit `1` means the collector could not complete its write/operation. Do not ignore stderr or interpret an incomplete inventory as an empty successful scan. An accessible search root containing no VMs yields `complete: true` and an empty `networks` array.

This user LaunchAgent reads UTM config in that user's context, which may avoid the system LaunchDaemon's TCC denial; it does not bypass TCC. If access remains denied, inspect the collector's stderr and macOS privacy logs. Do not grant Full Disk Access, change TCC/PPPC, or broaden filesystem permissions automatically. Resolve access only through an administrator-approved, least-privilege policy and verify a complete inventory before any later consumer is built. No LaunchAgent registration, root Inventory Reader, or VM/network operation is part of Phase 7A.1.

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes are available only through the explicit root-only `--apply` mode. The Phase 7A LaunchDaemon remains disabled after the TCC denial; the Phase 7A.1 LaunchAgent is an unregistered template.
