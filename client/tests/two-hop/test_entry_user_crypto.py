import json
import copy
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from host_runtime import MaterialEntryRuntime, PAIR_LABEL, ROLE_LABEL


class EntryUserCryptoTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.runtime = MaterialEntryRuntime.__new__(MaterialEntryRuntime)
        self.runtime.users_directory = self.directory
        self.runtime.entry_image = "sha256:" + "a" * 64
        self.runtime.pair_id = "11223344-5566-4788-9900-aabbccddeeff"

    def tearDown(self):
        self.temporary.cleanup()

    def test_private_stdin_pinned_image_and_no_host_tool_or_network(self):
        private = b"private fixture key\n"
        with patch("host_runtime.subprocess.run", return_value=SimpleNamespace(
                returncode=0, stdout=b"fixture public key\n")) as run:
            result = self.runtime.run_user_crypto(["wg", "pubkey"], private)
        self.assertEqual(result, b"fixture public key\n")
        command = run.call_args.args[0]
        self.assertEqual(command[0:2], ["docker", "run"])
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertEqual(command[command.index("--log-driver") + 1], "none")
        self.assertEqual(command[command.index("--cap-drop") + 1], "ALL")
        self.assertIn("--read-only", command)
        self.assertNotIn("--privileged", command)
        self.assertNotIn("--mount", command)
        self.assertEqual(command[-4:], [self.runtime.entry_image, "15", "wg", "pubkey"])
        self.assertEqual(run.call_args.kwargs["input"], private)
        self.assertNotIn(private.decode().strip(), json.dumps(command))

    def test_openssl_mounts_only_exact_scratch_not_private_membership_store(self):
        scratch = self.directory / ".entry-user-12345678"
        scratch.mkdir(mode=0o700)
        arguments = ["openssl", "req", "-keyout", str(scratch / "client.key"),
                     "-out", str(scratch / "client.csr"), "-subj", "/CN=public-fixture"]
        with patch("host_runtime.subprocess.run", return_value=SimpleNamespace(
                returncode=0, stdout=b"")) as run:
            self.runtime.run_user_crypto(arguments)
        command = run.call_args.args[0]
        mounts = [command[index + 1] for index, item in enumerate(command) if item == "--mount"]
        self.assertEqual(mounts, ["type=bind,source=" + str(scratch) + ",target=" + str(scratch)])

    def test_unknown_tools_foreign_paths_symlink_scratch_and_unbounded_output_rejected(self):
        for arguments in (["sh", "-c", "fixture"], ["openssl", "req", "-out", "/etc/private"],
                          ["openssl", "req", "-out", "relative"]):
            with self.subTest(arguments=arguments):
                with patch("host_runtime.subprocess.run") as run:
                    with self.assertRaises(ValueError):
                        self.runtime.run_user_crypto(arguments)
                    run.assert_not_called()
        (self.directory / ".entry-user-12345678").symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.runtime.run_user_crypto(["openssl", "req", "-out",
                                         str(self.directory / ".entry-user-12345678/client.key")])
        for code, output in ((1, b""), (0, b"x" * 4097)):
            with patch("host_runtime.subprocess.run", return_value=SimpleNamespace(returncode=code, stdout=output)):
                with self.assertRaisesRegex(ValueError, "entry_user_crypto_generation_failed"):
                    self.runtime.run_user_crypto(["awg", "genkey"])

    def test_crypto_removal_refuses_foreign_owners_before_stop_or_rm(self):
        expected = {"Config": {"Image": self.runtime.entry_image, "Labels": {
            PAIR_LABEL: self.runtime.pair_id, ROLE_LABEL: "entry-user-crypto"}},
            "HostConfig": {"NetworkMode": "none", "Privileged": False, "CapDrop": ["ALL"]},
            "State": {"Running": True}}
        for field in ("image", "pair", "role", "network", "privileged", "caps"):
            row = copy.deepcopy(expected)
            if field == "image":
                row["Config"]["Image"] = "sha256:" + "b" * 64
            elif field == "pair":
                row["Config"]["Labels"][PAIR_LABEL] = "foreign"
            elif field == "role":
                row["Config"]["Labels"][ROLE_LABEL] = "foreign"
            elif field == "network":
                row["HostConfig"]["NetworkMode"] = "bridge"
            elif field == "privileged":
                row["HostConfig"]["Privileged"] = True
            else:
                row["HostConfig"]["CapDrop"] = []
            calls = []
            def call(arguments):
                calls.append(arguments)
                return b"fixture-crypto\n"
            self.runtime.docker = SimpleNamespace(call=call, inspect=lambda _: row)
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "foreign_entry_crypto_container"):
                    self.runtime.remove_user_crypto()
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0:2], ["container", "ls"])
