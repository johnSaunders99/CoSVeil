"""Audit the complete locked graph, including crates with no manifest rust-version."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def version(value):
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (3 - len(parts))


def metadata(*args):
    return json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", *args]))


def reviewed():
    path = Path(__file__).with_name("msrv-evidence.txt")
    records = {}
    for line in path.read_text(encoding="utf8").splitlines():
        if line and not line.startswith("#"):
            key, *details = line.split(" | ")
            if key in records:
                raise SystemExit(f"duplicate MSRV review: {key}")
            records[key] = details
    return records


def compile_probe(graph, packages, floor):
    """Activate otherwise dormant libraries, without installing targets or resolving new crates."""
    compiler = subprocess.check_output([os.environ.get("RUSTC", "rustc"), "-V"], text=True).split()[1]
    if version(compiler) != version(floor):
        raise SystemExit(f"--probe requires the project compiler ({floor}), got {compiler}")
    with tempfile.TemporaryDirectory(prefix="cosveil-msrv-") as tmp:
        root = Path(tmp)
        manifest = root / "Cargo.toml"
        lines = ['[workspace]', '[package]', 'name="cosveil-msrv-probe"', 'version="0.0.0"',
                 'edition="2021"', '[lib]', 'path="lib.rs"', '[dependencies]']
        features = {n["id"]: n["features"] for n in graph["resolve"]["nodes"]}
        for p in packages:
            # The project may carry a reviewed local patch (e.g. its ABI-14 Python grammar).
            # Cargo ignores SemVer build metadata in requirements; the full
            # resolved ID, including any such suffix, is still checked below.
            src = ('version="=' + p["version"].partition("+")[0] + '"' if p["source"] else
                   "path=" + json.dumps(str(Path(p["manifest_path"]).parent)))
            enabled = json.dumps(features[p["id"]])
            lines.append(f'{p["name"]} = {{{src}, default-features=false, features={enabled}}}')
        manifest.write_text("\n".join(lines) + "\n", encoding="utf8")
        (root / "lib.rs").write_text("#![no_std]\n", encoding="utf8")
        shutil.copyfile(Path(graph["workspace_root"]) / "Cargo.lock", root / "Cargo.lock")
        args = ["--offline", "--manifest-path", str(manifest)]
        # Cargo prunes the copied lock for this smaller graph. Require the exact
        # package IDs from the real lock *before* running even a build script.
        probe = metadata(*args)
        actual = {p["id"] for p in probe["packages"]} - {probe["resolve"]["root"]}
        allowed = {p["id"] for p in graph["packages"]}
        if actual - allowed or {p["id"] for p in packages} - actual:
            raise SystemExit("MSRV probe did not resolve exclusively to the selected locked packages")
        subprocess.run(["cargo", "check", "--locked", *args], check=True, env=dict(
            os.environ, CARGO_TARGET_DIR=str(Path(graph["target_directory"]) / "msrv-probe")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="also compile undocumented libraries on the exact MSRV")
    args = parser.parse_args()
    graph = metadata("--locked", "--all-features")
    packages = graph["packages"]
    floor = next(p["rust_version"] for p in packages if p["id"] == graph["resolve"]["root"])
    reviews, probe = reviewed(), []
    declared = documented = 0
    for p in packages:
        key = f'{p["name"]} {p["version"]}'
        bound = p["rust_version"]
        if bound:
            declared += 1
        else:
            row = reviews.pop(key, None)
            if not row:
                raise SystemExit(f"{key} has no rust-version and no release-specific MSRV review")
            if row == ["probe"]:
                probe.append(p)
                continue
            bound, path, text = row
            evidence = (Path(p["manifest_path"]).parent / path).read_text(encoding="utf8")
            if bound not in text or text not in evidence:
                raise SystemExit(f"{key}: missing reviewed Rust {bound} evidence in {path}")
            documented += 1
        if version(bound) > version(floor):
            raise SystemExit(f"{key} requires Rust {bound} (project: {floor})")
    if reviews:
        raise SystemExit("stale MSRV review: " + ", ".join(sorted(reviews)))
    if args.probe:
        compile_probe(graph, probe, floor)
    status = "compiled on" if args.probe else "require --probe on"
    print(f"{len(packages)} locked packages: {declared} manifest floors, {documented} reviewed upstream "
          f"README/CI bounds, {len(probe)} libraries {status} Rust {floor}. "
          "Library probes do not replace real target builds or establish upstream support policies.")


if __name__ == "__main__":
    main()
