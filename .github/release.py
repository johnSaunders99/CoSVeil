"""Build on a native runner; refuse to package a binary containing a build path."""
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def inspect_executable(data, roots=()):
    """Fail closed, including diagnostics from the compiler supplier's prebuilt std."""
    folded = data.lower()
    forbidden = [("/users/", "user profile"), ("\\users\\", "user profile"),
                 ("/home/", "user home"), (".pdb", "PDB reference"), ("rsds", "CodeView record")]
    if data.startswith(b"MZ"):
        # PE import/delay-import names are ASCII. Also reject literal wide DLL
        # names so a future dynamic loader cannot silently weaken this release gate.
        forbidden.extend((dll, "network DLL reference") for dll in
                         ("ws2_32.dll", "wsock32.dll", "mswsock.dll", "winhttp.dll", "wininet.dll"))
    for root in roots:
        forbidden.extend((str(root).replace("\\", sep).replace("/", sep), "build root")
                         for sep in ("/", "\\"))
    for marker, label in forbidden:
        for encoding in ("utf-8", "utf-16le", "utf-16be"):
            if marker.lower().encode(encoding) in folded:
                raise ValueError(f"refusing executable with {label}; rebuild with a path-clean toolchain")


def inspect_archive(path, name, roots):
    if name.endswith(".exe"):
        with zipfile.ZipFile(path) as archive:
            if archive.namelist() != [name]:
                raise ValueError("unexpected Windows release contents")
            inspect_executable(archive.read(name), roots)
    else:
        with tarfile.open(path, "r:gz") as archive:
            if archive.getnames() != [name] or not archive.getmember(name).isfile():
                raise ValueError("unexpected release contents")
            inspect_executable(archive.extractfile(name).read(), roots)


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
    subprocess.run([exe.resolve(), "--version"], check=True)
    roots = [p for p, _ in paths]
    inspect_executable(exe.read_bytes(), roots)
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
        inspect_archive(candidate, name, roots)
        os.replace(candidate, out / filename)


if __name__ == "__main__":
    build(sys.argv[1])
