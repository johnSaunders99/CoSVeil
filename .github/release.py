"""Build on a native runner; refuse to package a binary containing a build path."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile


def inspect_executable(data, roots=(), *, formats=("PE", "ELF", "Mach-O")):
    """Reject profile/build paths on every target, and Windows debug/import markers on PE."""
    if data.startswith(b"MZ"):
        kind = "PE"
    elif data.startswith(b"\x7fELF"):
        kind = "ELF"
    elif data.startswith((b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")):
        kind = "Mach-O"
    else:
        raise ValueError("unrecognized release executable format")
    if kind not in formats:
        raise ValueError(f"unexpected {kind} payload; expected {' or '.join(formats)}")

    folded = data.lower()
    forbidden = [("/users/", "user profile"), ("\\users\\", "user profile"), ("/home/", "user home")]
    if kind == "PE":
        # RSDS is a CodeView signature in PE, not a debug record in ELF or Mach-O.
        forbidden.extend([(".pdb", "PDB reference"), ("rsds", "CodeView record")])
        forbidden.extend((dll, "network DLL reference") for dll in
                         ("ws2_32.dll", "wsock32.dll", "mswsock.dll", "winhttp.dll", "wininet.dll"))
    for root in roots:
        forbidden.extend((str(root).replace("\\", sep).replace("/", sep), "build root")
                         for sep in ("/", "\\"))
    for marker, label in forbidden:
        for encoding in ("utf-8", "utf-16le", "utf-16be"):
            offset = folded.find(marker.lower().encode(encoding))
            if offset != -1:
                # Labels are fixed; never echo the matched root or surrounding bytes into CI logs.
                raise ValueError(f"refusing {kind} with {label} ({encoding}) at byte offset {offset:#x}")


def inspect_archive(path, name, roots, *, expected=None):
    if name.endswith(".exe"):
        with zipfile.ZipFile(path) as archive:
            if archive.namelist() != [name]:
                raise ValueError("unexpected Windows release contents")
            data = archive.read(name)
        formats = ("PE",)
    else:
        with tarfile.open(path, "r:gz") as archive:
            if archive.getnames() != [name] or not archive.getmember(name).isfile():
                raise ValueError("unexpected release contents")
            data = archive.extractfile(name).read()
        formats = ("ELF", "Mach-O")
    if expected is not None and expected not in formats:
        raise ValueError("archive type does not match the release target")
    inspect_executable(data, roots, formats=(expected,) if expected else formats)


PACKAGES = {"cosveil": Path("Cargo.toml"), "cosveil-gui": Path("gui/Cargo.toml")}


def build(target, out=Path("dist"), package="cosveil", offline=False):
    manifest = PACKAGES[package]
    windows = target.endswith("-windows-msvc")
    name = package + (".exe" if windows else "")
    home = Path.home()
    paths = [(Path.cwd(), "/src"), (Path(os.environ.get("CARGO_HOME", home / ".cargo")), "/cargo"),
             (Path(os.environ.get("RUSTUP_HOME", home / ".rustup")), "/toolchains"), (home, "/buildroot")]
    if "CARGO_TARGET_DIR" in os.environ:
        paths.append((Path(os.environ["CARGO_TARGET_DIR"]).resolve(), "/build-target"))
    # Encoded RUSTFLAGS permits both native Windows paths and workspaces with spaces.
    flags = [f"--remap-path-prefix={p}={alias}" for p, alias in reversed(paths)]
    # cc 1.0.83 splits CFLAGS on whitespace, even inside quotes. Hosted build
    # roots have no spaces; never silently split a local developer path.
    if not windows and any(any(ch.isspace() for ch in str(p)) for p, _ in paths):
        raise SystemExit("native release builds need whitespace-free runner roots")
    cflags = ["/DNDEBUG"] if windows else [f"-ffile-prefix-map={p}={alias}"
              for p, alias in paths]
    if windows:
        flags += ["-C", "link-arg=/DEBUG:NONE", "-C", "link-arg=/PDBALTPATH:%_PDB%"]
    env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
               CFLAGS=" ".join(cflags), CARGO_PROFILE_RELEASE_STRIP="symbols",
               CARGO_PROFILE_RELEASE_DEBUG="0", CARGO_PROFILE_RELEASE_PANIC="abort",
               CARGO_PROFILE_RELEASE_LTO="thin", CARGO_INCREMENTAL="0")
    if offline:
        env["CARGO_NET_OFFLINE"] = "true"
    offline_args = ["--offline"] if offline else []
    subprocess.run(["cargo", "build", "--manifest-path", manifest, *offline_args, "--locked", "--release",
                    "--target", target], env=env, check=True)
    exe = Path(env.get("CARGO_TARGET_DIR", manifest.parent / "target")) / target / "release" / name
    version = subprocess.check_output([exe.resolve(), "--version"], text=True).strip()
    print(version, flush=True)
    graph = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--manifest-path", manifest, "--no-deps", "--format-version", "1",
         "--locked"], env=env))
    declared = next(p["version"] for p in graph["packages"] if p["name"] == package)
    verify_version(package, declared, version, os.environ.get("RELEASE_TAG"))
    package_executable(exe, target, out, [p for p, _ in paths], package)


def verify_version(package, declared, reported, tag):
    if reported != f"{package} {declared}":
        raise ValueError("built executable identity/version does not match its manifest")
    if tag and tag != f"v{declared}":
        raise ValueError("release tag does not match the built executable version")


def package_executable(exe, target, out, roots, package="cosveil"):
    """Check the linked file and the single payload read back from the staged archive."""
    windows = target.endswith("-windows-msvc")
    name = package + (".exe" if windows else "")
    if package not in PACKAGES:
        raise ValueError("unexpected package")
    expected = "PE" if windows else ("Mach-O" if target.endswith("-apple-darwin") else "ELF")
    inspect_executable(exe.read_bytes(), roots, formats=(expected,))
    out.mkdir(parents=True, exist_ok=True)
    filename = f"{package}-{target}" + (".zip" if windows else ".tar.gz")
    # Verify the payload read back FROM the archive; never publish a partial or rejected bundle.
    with tempfile.TemporaryDirectory(dir=out) as stage:
        candidate = Path(stage) / filename
        if windows:
            with zipfile.ZipFile(candidate, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.write(exe, arcname=name)
        else:
            with tarfile.open(candidate, "w:gz") as archive:
                info = archive.gettarinfo(str(exe), arcname=name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755
                with exe.open("rb") as f:
                    archive.addfile(info, f)
        inspect_archive(candidate, name, roots, expected=expected)
        os.replace(candidate, out / filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("--package", choices=PACKAGES, default="cosveil")
    parser.add_argument("--offline", action="store_true", help="build using only pre-cached dependencies")
    args = parser.parse_args()
    try:
        build(args.target, package=args.package, offline=args.offline)
    except ValueError as exc:
        # Gate diagnostics already identify the rejected marker without exposing a local path.
        raise SystemExit(str(exc)) from None
