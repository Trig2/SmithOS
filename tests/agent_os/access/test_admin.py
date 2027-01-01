import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_os_access import admin


class AdminConfigTests(unittest.TestCase):
    def test_atomic_json_is_root_owned_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "config.json"
            admin._atomic_root_json(target, {"peers": {}})
            self.assertEqual(json.loads(target.read_text()), {"peers": {}})
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            self.assertEqual(target.stat().st_uid, 0)

    def test_rejects_group_writable_config(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "config.json"
            target.write_text('{"allow": []}')
            target.chmod(0o660)
            with self.assertRaises(PermissionError):
                admin._read_root_json(target)

    def test_requires_root(self):
        with patch.object(admin.os, "geteuid", return_value=1000):
            self.assertEqual(admin.main(["list-audit"]), 77)


if __name__ == "__main__":
    unittest.main()
