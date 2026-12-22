# Homelab Bridge Manager

A standalone macOS utility for discovering the bridge associated with UTM Host Only networks. The current implementation is read-only: it matches `HostNetUuid` and guest MAC addresses from UTM VM `config.plist` files against MAC addresses learned in the forwarding databases of active `bridgeN` interfaces. It does not create interfaces or change bridge membership.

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

## Tests

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

VLAN membership changes and LaunchDaemon installation are not implemented yet; validate the UUID-to-bridge mapping before adding either.
