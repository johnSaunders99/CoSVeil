"""Check even target-only dependencies that none of the native CI jobs select."""
import json
import subprocess


def version_tuple(value):
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (3 - len(parts))


def main():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--all-features", "--format-version", "1",
    ]))
    packages = metadata["packages"]
    root = next(p for p in packages if p["id"] == metadata["resolve"]["root"])
    floor = root["rust_version"]
    declared = [p for p in packages if p["rust_version"]]
    too_new = [p for p in declared if version_tuple(p["rust_version"]) > version_tuple(floor)]
    if too_new:
        raise SystemExit("\n".join(f"{p['name']} {p['version']} needs Rust {p['rust_version']} (project: {floor})"
                                   for p in too_new))
    print(f"Checked {len(packages)} locked packages: {len(declared)} declare an MSRV, none above {floor}. "
          "Compile the native target graphs to check actual compatibility.")


if __name__ == "__main__":
    main()
