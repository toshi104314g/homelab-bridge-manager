import contextlib
import importlib.util
import io
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1]
    / "homelab-bridge-manager.py"
)
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class UTMHostOnlyBridgeDiscoveryTests(unittest.TestCase):
    def test_reads_host_only_uuids_and_macs_from_multiple_vm_directories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            documents = Path(temp_dir)
            for name, network in (
                (
                    "vm1",
                    {
                        "Mode": "Host",
                        "HostNetUuid": "12345678-1234-1234-1234-123456789abc",
                        "MacAddress": "AA:BB:CC:DD:EE:01",
                    },
                ),
                (
                    "vm2",
                    {
                        "Mode": "Host",
                        "HostNetUuid": "12345678-1234-1234-1234-123456789ABC",
                        "MacAddress": "aa:bb:cc:dd:ee:02",
                    },
                ),
            ):
                bundle = documents / f"{name}.utm"
                bundle.mkdir()
                with (bundle / "config.plist").open("wb") as config_file:
                    plistlib.dump({"Network": [network]}, config_file)

            networks = MODULE.get_vm_networks([documents])

        self.assertEqual(
            networks,
            {
                "12345678-1234-1234-1234-123456789ABC": {
                    "aa:bb:cc:dd:ee:01",
                    "aa:bb:cc:dd:ee:02",
                }
            },
        )

    def test_ignores_non_host_networks_and_invalid_mac_addresses(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            bundle = Path(temp_dir) / "vm.utm"
            bundle.mkdir()
            with (bundle / "config.plist").open("wb") as config_file:
                plistlib.dump(
                    {
                        "Network": [
                            {
                                "Mode": "Bridged",
                                "HostNetUuid": "bridged-network",
                                "MacAddress": "aa:bb:cc:dd:ee:01",
                            },
                            {
                                "Mode": "Host",
                                "HostNetUuid": "invalid-mac",
                                "MacAddress": "not-a-mac",
                            },
                        ]
                    },
                    config_file,
                )

            self.assertEqual(MODULE.get_vm_networks([bundle]), {})

    def test_extracts_only_vmnet_fdb_entries(self):
        fdb = "\n".join(
            [
                "aa:bb:cc:dd:ee:01 Vlan1 vmenet0 644 flags=0<>",
                "aa:bb:cc:dd:ee:02 Vlan1 en7 644 flags=0<>",
                "invalid Vlan1 vmenet1 644 flags=0<>",
            ]
        )

        self.assertEqual(
            MODULE.parse_bridge_fdb(fdb),
            {"aa:bb:cc:dd:ee:01"},
        )

    def test_reports_unique_unknown_and_ambiguous_bridges(self):
        networks = {
            "unique": {"aa:bb:cc:dd:ee:01"},
            "unknown": {"aa:bb:cc:dd:ee:02"},
            "ambiguous": {"aa:bb:cc:dd:ee:03"},
        }
        bridges = {
            "bridge100": {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:03"},
            "bridge101": {"aa:bb:cc:dd:ee:03"},
        }

        self.assertEqual(
            MODULE.discover_bridges(networks, bridges),
            {
                "unique": ["bridge100"],
                "unknown": [],
                "ambiguous": ["bridge100", "bridge101"],
            },
        )

    def test_discovers_only_numbered_bridge_interfaces(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "lo0 bridge0 vlan2 bridge100 bridgeX",
                "",
                "aa:bb:cc:dd:ee:01 Vlan1 vmenet0 5 flags=0<>",
            ],
        ) as ifconfig:
            bridges = MODULE.get_bridge_fdb()

        self.assertEqual(
            bridges,
            {
                "bridge0": set(),
                "bridge100": {"aa:bb:cc:dd:ee:01"},
            },
        )
        self.assertEqual(
            ifconfig.call_args_list[2].args,
            ("bridge100", "addr"),
        )

    def test_warns_when_a_bridge_disappears_during_fdb_read(self):
        with patch.object(
            MODULE,
            "ifconfig",
            side_effect=[
                "bridge100",
                MODULE.subprocess.CalledProcessError(1, ["ifconfig"]),
            ],
        ):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                bridges = MODULE.get_bridge_fdb()

        self.assertEqual(bridges, {})
        self.assertIn("bridge disappeared", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
