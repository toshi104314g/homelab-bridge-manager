# Homelab Bridge Manager

A standalone macOS utility for discovering the bridge associated with UTM Host Only networks and planning physical VLAN attachment. It is read-only: it never changes interface or bridge configuration.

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

The candidate bridge may contain `vmenetN` members and the configured target VLAN only. Any other member (including another VLAN, a physical interface, or `feth`) returns `BLOCK` to prevent unintended L2 network joining. `BLOCK` also indicates conflicting UUID/bridge matches, a mismatched VLAN definition, an invalid learned port, or an existing target VLAN membership on a different bridge. Planner-mode discovery treats malformed Host NIC entries and missing VM `config.plist` files as incomplete and returns `WAIT`. Configuration validation rejects duplicate normalized network names and duplicate parent-interface/VLAN-ID pairs. The `--config` option requires `--dry-run`; there is no executor or `ifconfig addm`/`deletem` path.

Bridge members, VLAN IDs, and parent interfaces are read from one `/sbin/ifconfig -a` invocation with a timeout. macOS does not include learned FDB entries in that output, so the manager then reads each bridge's FDB with `/sbin/ifconfig bridgeN addr`; any failed read makes the plan `WAIT`. These calls are not an atomic kernel snapshot, so the planner remains advisory and a future executor would need to revalidate immediately before any change.

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes and LaunchDaemon installation are not implemented.
