import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from iptables_to_haproxy import main


class ConverterTests(unittest.TestCase):
    def test_ip2location_header_and_no_snippet_file(self):
        source = """# -------------------------------------------------------
# Free IP2Location Firewall List by Country
# Source: https://www.ip2location.com/free/visitor-blocker
# Last Generated: 13 Dec 2026 20:40:01 GMT
# [Important] Please update this list every month
# -------------------------------------------------------
iptables -A INPUT -s 2.57.3.0/24 -j ACCEPT
iptables -A INPUT -s 2.144.0.0/14 -j ACCEPT
iptables -A INPUT -s 2.176.0.0/12 -j ACCEPT
iptables -A INPUT -s 5.1.43.0/24 -j ACCEPT
"""
        with tempfile.TemporaryDirectory() as directory:
            outdir = Path(directory)
            input_path = outdir / "firewall.txt"
            input_path.write_text(source, encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main([str(input_path)])

            self.assertEqual(result, 0)
            self.assertEqual(
                (outdir / "haproxy-allow.lst").read_text(encoding="utf-8").splitlines(),
                ["2.57.3.0/24", "2.144.0.0/14", "2.176.0.0/12", "5.1.43.0/24"],
            )
            self.assertFalse((outdir / "haproxy-snippet.cfg").exists())
            self.assertNotIn("skipped", output.getvalue())


if __name__ == "__main__":
    unittest.main()
