from pathlib import Path
import tempfile
import unittest
from src.drift_monitor import run_demo


class TestDrift(unittest.TestCase):
    def test_detects_all_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = run_demo(Path(td))
            types = {a["type"] for a in r["alerts"]}
            self.assertEqual(types, {"NEW_ASSET", "HEADER_REGRESSION", "TLS_EXPIRY_THRESHOLD", "DMARC_DOWNGRADE"})


if __name__ == "__main__":
    unittest.main()
