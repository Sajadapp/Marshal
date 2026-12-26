"""Retired path-based preparation entry point. Every request fails before file I/O."""
import json
import sys


class PreparationDisabledError(ValueError):
    """The former Python filesystem boundary is disabled."""


def refuse():
    raise PreparationDisabledError(
        "Python path-based pairing preparation is disabled. Owner must first approve and validate the protected native reviewer."
    )


def sha256(path):
    """Do not open an untrusted pathname for hashing."""
    refuse()


def regular_file(path):
    """Do not make a path check that could be mistaken for a security boundary."""
    refuse()


def make_payload(directory, release):
    """No policy, pin, release or directory argument can enable this operation."""
    refuse()


def main(argv=None):
    # Arguments are deliberately neither interpreted nor echoed. There is no
    # override flag, native-program launcher, PATH lookup, or output-file option.
    print(json.dumps({"schema_version": 1, "ok": False, "error": {
        "code": "E_NATIVE_REVIEW_REQUIRED", "operation": "prepare public pairing payload",
        "retryable": False, "message": "Python filesystem preparation is retired.",
        "resource": "retired Python filesystem workflow",
        "recovery": "Use the protected native reviewer after owner-controlled public approval provisioning. This tool cannot authorize signing."}}, sort_keys=True))
    return 1


if __name__ == "__main__":
    sys.exit(main())
