import importlib.util
import json
import plistlib
import tempfile
import unittest
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "homelab-bridge-manager.py"
SPEC = importlib.util.spec_from_file_location("homelab_bridge_manager", SCRIPT_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


UUID_A = "12345678-1234-1234-1234-123456789abc"
UUID_B = "87654321-4321-4321-4321-cba987654321"


class ValidationTests(unittest.TestCase):
    def write_config(self, value):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        path = Path(temp_dir.name) / "networks.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_loads_and_normalizes_network_config(self):
        configs = MODULE.load_network_config(
            self.write_config(
                {
                    "networks": [
                        {
                            "name": "Mgmt-LAN1",
                            "host_net_uuid": UUID_A,
                            "uplink": {
                                "interface": "vlan2",
                                "parent": "en7",
                                "vlan_id": 20,
                            },
                        }
                    ]
                }
            )
        )

        self.assertEqual(
            configs,
            [MODULE.NetworkConfig("Mgmt-LAN1", UUID_A.upper(), "vlan2", "en7", 20)],
        )

    def test_strict_vm_discovery_rejects_malformed_host_nic(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            bundle = Path(temp_dir) / "broken.utm"
            bundle.mkdir()
            with (bundle / "config.plist").open("wb") as config_file:
                plistlib.dump(
                    {
                        "Network": [
                            {"Mode": "Host", "HostNetUuid": UUID_A}
                        ]
                    },
                    config_file,
                )

            with self.assertRaisesRegex(ValueError, "invalid MacAddress"):
                MODULE.get_vm_networks([Path(temp_dir)], strict=True)

    def test_strict_direct_discovery_rejects_distinct_nics_with_same_mac(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            for name in ("first.utm", "second.utm"):
                bundle = Path(temp_dir) / name
                bundle.mkdir()
                with (bundle / "config.plist").open("wb") as config_file:
                    plistlib.dump({"Network": [{
                        "Mode": "Host", "HostNetUuid": UUID_A,
                        "MacAddress": "aa:bb:cc:dd:ee:01",
                    }]}, config_file)
            with self.assertRaisesRegex(ValueError, "duplicate Host NIC MAC"):
                MODULE.get_vm_networks([Path(temp_dir)], strict=True)

    def test_strict_vm_discovery_ignores_valid_non_host_nic(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            bundle = Path(temp_dir) / "vm.utm"
            bundle.mkdir()
            with (bundle / "config.plist").open("wb") as config_file:
                plistlib.dump(
                    {
                        "Network": [
                            {"Mode": "Emulated", "MacAddress": "AA:BB:CC:DD:EE:FF"}
                        ]
                    },
                    config_file,
                )

            self.assertEqual(
                MODULE.get_vm_networks([Path(temp_dir)], strict=True),
                {},
            )

    def test_strict_vm_discovery_rejects_bundle_without_config_plist(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            (Path(temp_dir) / "broken.utm").mkdir()

            with self.assertRaisesRegex(FileNotFoundError, "config.plist"):
                MODULE.get_vm_networks([Path(temp_dir)], strict=True)

    def test_rejects_placeholder_uuid(self):
        path = self.write_config(
            {
                "networks": [
                    {
                        "name": "Mgmt-LAN1",
                        "host_net_uuid": "REPLACE_WITH_UUID",
                        "uplink": {
                            "interface": "vlan2",
                            "parent": "en7",
                            "vlan_id": 20,
                        },
                    }
                ]
            }
        )

        with self.assertRaisesRegex(ValueError, "valid UUID"):
            MODULE.load_network_config(path)

    def test_rejects_invalid_vlan_id_and_boolean_vlan_id(self):
        for vlan_id in (0, 4095, True):
            with self.subTest(vlan_id=vlan_id):
                path = self.write_config(
                    {
                        "networks": [
                            {
                                "name": "Mgmt-LAN1",
                                "host_net_uuid": UUID_A,
                                "uplink": {
                                    "interface": "vlan2",
                                    "parent": "en7",
                                    "vlan_id": vlan_id,
                                },
                            }
                        ]
                    }
                )
                with self.assertRaisesRegex(ValueError, "vlan_id"):
                    MODULE.load_network_config(path)

    def test_rejects_duplicate_host_uuid_and_uplink(self):
        network = {
            "name": "Mgmt-LAN1",
            "host_net_uuid": UUID_A,
            "uplink": {"interface": "vlan2", "parent": "en7", "vlan_id": 20},
        }
        duplicate_uuid = dict(network, name="Mgmt-LAN2")
        with self.assertRaisesRegex(ValueError, "duplicate HostNetUuid"):
            MODULE.load_network_config(self.write_config({"networks": [network, duplicate_uuid]}))

        duplicate_interface = dict(
            network,
            name="Mgmt-LAN2",
            host_net_uuid=UUID_B,
        )
        with self.assertRaisesRegex(ValueError, "duplicate uplink interface"):
            MODULE.load_network_config(
                self.write_config({"networks": [network, duplicate_interface]})
            )

    def test_strips_network_names_before_duplicate_validation(self):
        network = {
            "name": "Mgmt-LAN1 ",
            "host_net_uuid": UUID_A,
            "uplink": {"interface": "vlan2", "parent": "en7", "vlan_id": 20},
        }
        duplicate = {
            "name": "Mgmt-LAN1",
            "host_net_uuid": UUID_B,
            "uplink": {"interface": "vlan20", "parent": "en7", "vlan_id": 30},
        }

        with self.assertRaisesRegex(ValueError, "duplicate network name"):
            MODULE.load_network_config(
                self.write_config({"networks": [network, duplicate]})
            )

    def test_rejects_duplicate_parent_and_vlan_id(self):
        network = {
            "name": "Mgmt-LAN1",
            "host_net_uuid": UUID_A,
            "uplink": {"interface": "vlan2", "parent": "en7", "vlan_id": 20},
        }
        duplicate_pair = {
            "name": "Mgmt-LAN2",
            "host_net_uuid": UUID_B,
            "uplink": {"interface": "vlan20", "parent": "en7", "vlan_id": 20},
        }

        with self.assertRaisesRegex(ValueError, "duplicate parent interface and VLAN ID"):
            MODULE.load_network_config(
                self.write_config({"networks": [network, duplicate_pair]})
            )

    def test_detects_duplicate_macs_across_host_uuids(self):
        self.assertEqual(
            MODULE.validate_mac_uniqueness(
                {
                    UUID_A: {"aa:bb:cc:dd:ee:01"},
                    UUID_B: {"AA:BB:CC:DD:EE:01"},
                }
            ),
            {"aa:bb:cc:dd:ee:01": {UUID_A, UUID_B}},
        )

    def test_reverses_uuid_to_bridge_matches(self):
        self.assertEqual(
            MODULE.reverse_bridge_matches(
                {
                    UUID_A: ["bridge100"],
                    UUID_B: ["bridge100", "bridge101"],
                }
            ),
            {
                "bridge100": {UUID_A, UUID_B},
                "bridge101": {UUID_B},
            },
        )


if __name__ == "__main__":
    unittest.main()
