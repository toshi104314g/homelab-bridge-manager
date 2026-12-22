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

The VM `.utm/config.plist` files normally remain owned and writable by the logged-in user; their HostNetUuid and MAC data is therefore an operator-controlled trust input, not authenticated identity. FDB learning is also unauthenticated and MACs can be spoofed. A live FDB entry and ifindex revalidation reduce mistakes but do not establish trust against hostile guests/users or eliminate kernel-state races. Use `--apply` only when the UTM configurations and VMs are trusted. LaunchDaemon installation is not included.

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes are available only through the explicit root-only `--apply` mode. LaunchDaemon installation is not implemented.
