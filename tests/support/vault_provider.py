"""Offline pipe fixture, NOT encryption. No provider or key is installed.

Write before stdin EOF to exercise pipe backpressure. Open can emit bytes
before authenticating its trailer: the caller must also check the exit code.
"""
import hashlib
import hmac
import io
import os
import sys
import threading


def main():
    mode, log = sys.argv[1:]
    if any(key in os.environ for key in (
        "COSVEIL_VAULT_SEAL_CMD", "COSVEIL_VAULT_OPEN_CMD", "COSVEIL_PASSPHRASE"
    )):
        return 21
    expected_dir = os.environ.get("COSVEIL_FIXTURE_PROVIDER_DIR")
    if expected_dir and not os.path.samefile(os.getcwd(), expected_dir):
        return 22
    with open(log, "a", encoding="ascii") as f:
        f.write(mode + "\n")
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    if mode == "fail":
        sink.write(b"PRIVATE-provider-output")
        sys.stderr.write("PRIVATE-provider-error")
        return 17
    if mode == "empty":
        source.read()
        return 0
    if mode == "invalid":
        source.read()
        sink.write(b'{"schema_version":"PRIVATE-from-serde"}')
        return 0
    if mode == "oversize":
        for _ in range(65):
            sink.write(b"x" * (1024 * 1024))
        return 0
    if mode == "noisy":
        sys.stderr.buffer.write(b"x" * (256 * 1024))
        return 0
    if mode == "wrong-plaintext":
        source.read()
        source, mode = io.BytesIO(b"wrong but authenticated"), "seal"
    if mode not in ("seal", "open"):
        return 2

    table = bytes(i ^ 0xa5 for i in range(256))
    header = os.urandom(16) if mode == "seal" else source.read(16)
    mac = hmac.new(b"public-fixture-key", header, hashlib.sha256)
    if mode == "seal":
        sink.write(header)
    trailer = b""
    for data in iter(lambda: source.read(8192), b""):
        if mode == "seal":
            data = data.translate(table)
            mac.update(data)
            sink.write(data)
        else:
            combined = trailer + data
            data, trailer = combined[:-32], combined[-32:]
            mac.update(data)
            sink.write(data.translate(table))
        sink.flush()
    if mode == "seal":
        sink.write(mac.digest())
    elif not hmac.compare_digest(mac.digest(), trailer):
        return 19
    return 0


if __name__ == "__main__":
    # A pipe regression should fail its test, not hang the whole test runner.
    deadline = threading.Timer(45, lambda: os._exit(124))
    deadline.daemon = True
    deadline.start()
    sys.exit(main())
