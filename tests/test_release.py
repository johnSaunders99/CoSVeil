"""Independent fixtures for the release scanner; no compiler or network required."""
import io
import runpy
from pathlib import Path
import tarfile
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

    def test_unix_archives_allow_pe_tokens_but_reject_paths(self):
        # Rust coalesces the audit vocabulary's "yrs" and "dst" into "yrsdst" on Unix.
        # That is data, not a PE CodeView record.
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "release.tar.gz"
            for magic in (b"\x7fELF", b"\xcf\xfa\xed\xfe"):
                prefix = magic + b"wksmosyrsdstsrc .pdb "
                for marker in ("", "/Users/ci/src", "/home/ci/src", r"C:\Users\ci\src", "/private/build/src"):
                    for enc in ("utf-8", "utf-16le", "utf-16be"):
                        with self.subTest(magic=magic, marker=marker, enc=enc):
                            data = prefix + marker.encode(enc)
                            with tarfile.open(archive, "w:gz") as tar:
                                info = tarfile.TarInfo("cosveil")
                                info.size = len(data)
                                tar.addfile(info, io.BytesIO(data))
                            if marker:
                                with self.assertRaises(ValueError) as err:
                                    release["inspect_archive"](archive, "cosveil", ["/private/build"])
                                self.assertIn("offset", str(err.exception))
                                self.assertNotIn(marker, str(err.exception))
                            else:
                                release["inspect_archive"](archive, "cosveil", ["/private/build"])

    def test_windows_archive_requires_a_pe_payload(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "release.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("cosveil.exe", b"\x7fELF" + b"WS2_32.dll")
            with self.assertRaises(ValueError):
                release["inspect_archive"](archive, "cosveil.exe", ())

    def test_redacted_offset_is_a_byte_offset(self):
        prefix = b"MZ\0\x80"
        with self.assertRaisesRegex(ValueError, "build root.*offset 0x4") as err:
            release["inspect_executable"](prefix + "/private/build".encode("utf-16be"), ["/private/build"])
        self.assertNotIn("private", str(err.exception))

    def test_rejected_rebuild_leaves_last_good_archive_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            exe, out = base / "cosveil", base / "dist"
            target = "x86_64-unknown-linux-gnu"
            bundle = out / f"cosveil-{target}.tar.gz"
            exe.write_bytes(b"\x7fELF" + b"yrsdst")
            release["package_executable"](exe, target, out, ())
            accepted = bundle.read_bytes()
            with self.assertRaisesRegex(ValueError, "unexpected ELF payload"):
                release["inspect_archive"](bundle, "cosveil", (), expected="Mach-O")
            for rejected in (b"\x7fELF/home/ci/src", b"\xcf\xfa\xed\xfe"):
                with self.subTest(rejected=rejected):
                    exe.write_bytes(rejected)
                    with self.assertRaises(ValueError):
                        release["package_executable"](exe, target, out, ())
                    self.assertEqual(bundle.read_bytes(), accepted)

    def test_each_binary_must_report_its_own_manifest_and_tag(self):
        check = release["verify_version"]
        check("cosveil-gui", "2.1.0", "cosveil-gui 2.1.0", "v2.1.0")
        for report, tag in [("cosveil 2.1.0", None), ("cosveil-gui 2.0.0", None),
                            ("cosveil-gui 2.1.0", "v2.0.0")]:
            with self.assertRaises(ValueError):
                check("cosveil-gui", "2.1.0", report, tag)

    def test_companion_packages_pass_the_same_archive_gate(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            for target, name, suffix, magic in [
                ("x86_64-pc-windows-msvc", "cosveil-gui.exe", ".zip", b"MZ"),
                ("x86_64-unknown-linux-gnu", "cosveil-gui", ".tar.gz", b"\x7fELF"),
                ("aarch64-apple-darwin", "cosveil-gui", ".tar.gz", b"\xcf\xfa\xed\xfe"),
            ]:
                exe, out = base / name, base / "dist"
                archive = out / ("cosveil-gui-" + target + suffix)
                exe.write_bytes(magic + b"clean")
                release["package_executable"](exe, target, out, (), "cosveil-gui")
                release["inspect_archive"](archive, name, ())
                with self.assertRaises(ValueError):
                    release["inspect_archive"](archive, name.replace("-gui", ""), ())
                good = archive.read_bytes()
                for bad in [b"/home/ci"] + ([b"WinHTTP.DLL", b"ws2_32.dll", b"RSDS", b".PDB"] if suffix == ".zip" else []):
                    with self.subTest(target=target, bad=bad):
                        exe.write_bytes(magic + bad)
                        with self.assertRaises(ValueError):
                            release["package_executable"](exe, target, out, (), "cosveil-gui")
                        self.assertEqual(archive.read_bytes(), good)
