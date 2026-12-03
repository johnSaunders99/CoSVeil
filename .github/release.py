"""Build on a native runner; refuse to package a binary containing a build path."""
import os
from pathlib import Path
import subprocess
import sys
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


def build(target, out=Path("dist")):
    windows = target.endswith("-windows-msvc")
    name = "cosveil.exe" if windows else "cosveil"
    home = Path.home()
    paths = [(Path.cwd(), "/src"), (Path(os.environ.get("CARGO_HOME", home / ".cargo")), "/cargo"),
             (Path(os.environ.get("RUSTUP_HOME", home / ".rustup")), "/toolchains"), (home, "/buildroot")]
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
    subprocess.run(["cargo", "build", "--locked", "--release", "--target", target], env=env, check=True)
    exe = Path("target") / target / "release" / name
    version = subprocess.check_output([exe.resolve(), "--version"], text=True).strip()
    print(version, flush=True)
    tag = os.environ.get("RELEASE_TAG")
    if tag and (not tag.startswith("v") or version != f"cosveil {tag[1:]}"):
        raise ValueError("release tag does not match the built CLI version")
    package_executable(exe, target, out, [p for p, _ in paths])


def package_executable(exe, target, out, roots):
    """Check the linked file and the single payload read back from the staged archive."""
    windows = target.endswith("-windows-msvc")
    name = "cosveil.exe" if windows else "cosveil"
    expected = "PE" if windows else ("Mach-O" if target.endswith("-apple-darwin") else "ELF")
    inspect_executable(exe.read_bytes(), roots, formats=(expected,))
    out.mkdir(parents=True, exist_ok=True)
    filename = f"cosveil-{target}" + (".zip" if windows else ".tar.gz")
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
    try:
        build(sys.argv[1])
    except ValueError as exc:
        # Gate diagnostics already identify the rejected marker without exposing a local path.
        raise SystemExit(str(exc)) from None
