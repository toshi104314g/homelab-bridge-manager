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

The candidate bridge may contain `vmenetN` members and the configured target VLAN only. Any other member (including another VLAN, a physical interface, or `feth`) returns `BLOCK` to prevent unintended L2 network joining. `BLOCK` also indicates conflicting UUID/bridge matches, a mismatched VLAN definition, an invalid learned port, or an existing target VLAN membership on a different bridge. Planner-mode discovery treats malformed Host NIC entries and missing VM `config.plist` files as incomplete and returns `WAIT`. Configuration validation rejects duplicate normalized network names and duplicate parent-interface/VLAN-ID pairs.

Bridge members, VLAN IDs, and parent interfaces are read from one `/sbin/ifconfig -a` invocation with a timeout. macOS does not include learned FDB entries in that output, so the manager then reads each bridge's FDB with `/sbin/ifconfig bridgeN addr`; any failed read makes the plan `WAIT`. These calls are not an atomic kernel snapshot; `--apply` therefore rediscovers and revalidates immediately before changing membership, but cannot eliminate every operating-system race.

## Applying a planned VLAN attachment

The default discovery command and `--dry-run` remain read-only. `--apply` is an explicit, root-only opt-in and must be used with `--config`; the two modes are mutually exclusive:

```sh
sudo /usr/bin/python3 /usr/local/sbin/homelab-bridge-manager.py \
  --vm-dir "/Users/your-user/Library/Containers/com.utmapp.UTM/Data/Documents" \
  --config /usr/local/etc/homelab/networks.json \
  --apply
```

Before each `ADD`, the manager reacquires discovery and requires the plan and an identity fingerprint to remain unchanged. The fingerprint includes the HostNetUuid, bridge/VLAN/parent interface indices, bridge member names and indices, VLAN ID, and matching FDB MAC/port pairs (FDB expiry is deliberately excluded). It then runs only `/sbin/ifconfig bridgeN addm vlanN`, with a five-second timeout, and verifies the resulting membership with a fresh discovery and `NOOP` plan. A timeout is reported as `UNVERIFIED`; there is no automatic retry or rollback.

`NOOP`, `WAIT`, and `BLOCK` plans are reported as `SKIPPED` and never invoke `ifconfig`. Revalidation changes are `ABORTED`; command errors are `FAILED`. A nonblocking `fcntl.flock()` lock at `/var/run/homelab-bridge-manager.lock` prevents concurrent manager executions. `--apply` requires root and rejects a script or configuration whose file or parent path is not root-owned and free of group/world write permissions. Install the script and configuration at root-controlled paths such as the example paths above; pass the actual user's UTM Documents directory explicitly because root has a different home directory. The script does not delete or move VLANs, and the check-to-command interval cannot eliminate every operating-system race. LaunchDaemon installation is not included.

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes are available only through the explicit root-only `--apply` mode. LaunchDaemon installation is not implemented.
