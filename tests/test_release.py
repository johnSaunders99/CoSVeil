"""Independent fixtures for the release scanner; no compiler or network required."""
import runpy
from pathlib import Path
import tempfile
import unittest
import zipfile

release = runpy.run_path(str(Path(__file__).resolve().parents[1] / ".github" / "release.py"))


class ReleaseGate(unittest.TestCase):
    def test_foreign_toolchain_metadata_in_packaged_payload(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "release.zip"
            for marker in [r"C:\Users\runneradmin\.cargo\registry\src\hashbrown\mod.rs",
                           "D:/Users/someone/std.rs", "/Users/ci/tree", "/home/ci/tree",
                           "symbol.PDB", "RSDS", "WS2_32.dll", "WSOCK32.DLL",
                           "mswsock.dll", "WinHTTP.DLL", "wininet.dll"]:
                for enc in ["utf-8", "utf-16le", "utf-16be"]:
                    with self.subTest(marker=marker, enc=enc):
                        with zipfile.ZipFile(archive, "w") as z:
                            z.writestr("cosveil.exe", b"MZ" + marker.encode(enc))
                        with self.assertRaises(ValueError):
                            release["inspect_archive"](archive, "cosveil.exe", ())

    def test_relative_paths_allowed_but_native_build_root_rejected(self):
        inspect = release["inspect_executable"]
        inspect(b"MZ/src/main.rs /rustc/toolchain/std.rs /buildroot/module")
        with self.assertRaises(ValueError):
            inspect(b"MZD:/agent/work/module.rs", [Path("D:/agent/work")])
