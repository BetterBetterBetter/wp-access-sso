import subprocess
import unittest
from pathlib import Path


class AccessWaitingTests(unittest.TestCase):
    def test_post_checkout_waiting_decisions(self):
        result = subprocess.run(
            ["php", str(Path(__file__).with_name("access-waiting-test.php"))],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
