import json
import tempfile
import unittest
from pathlib import Path

import pcguard


class TestPCGuardCLI(unittest.TestCase):
    def test_baseline_and_verify_detects_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("hello", encoding="utf-8")
            (root / "b.tmp").write_text("temp", encoding="utf-8")
            manifest_path = Path(tmp) / "base.json"

            manifest = pcguard.build_manifest(root)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(len(manifest), 2)

            # Modify a.txt and add c.txt
            (root / "a.txt").write_text("tampered", encoding="utf-8")
            (root / "c.txt").write_text("new", encoding="utf-8")

            curr = pcguard.build_manifest(root)
            self.assertNotEqual(curr["a.txt"]["sha256"], manifest["a.txt"]["sha256"])
            self.assertIn("c.txt", curr)
            self.assertNotIn("c.txt", manifest)

    def test_junk_scan_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cache.tmp").write_bytes(b"1234")
            (root / "debug.log").write_bytes(b"abcd")
            (root / "keep.txt").write_bytes(b"ok")

            class Args:
                dir = str(root)
                min_mb = 50

            rc = pcguard.cmd_junk_scan(Args())
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
