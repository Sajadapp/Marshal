"""Public policy consistency checks. No key generation, key import, or signing."""
import argparse
import hashlib
import json
import re
import struct


class PolicyError(Exception):
    """A stable, actionable policy failure without secret input in diagnostics."""
    def __init__(self, code, operation, recovery):
        super().__init__(recovery)
        self.record = {"code": code, "operation": operation, "resource": "public pairing policy",
                       "recovery": recovery}


class PublicParser(argparse.ArgumentParser):
    def error(self, message):
        # Unknown argument values might contain accidentally pasted credentials.
        raise PolicyError("E_ARGUMENT", "parse arguments",
                          "Use --help for public-only arguments. Key and signing inputs are unsupported.")


def unique_object(pairs):
    value = {}
    for name, item in pairs:
        if name in value:
            raise PolicyError("E_CONFIG", "parse policy", "Remove duplicate JSON fields and obtain renewed owner review.")
        value[name] = item
    return value


def validate_policy(value, expected_fingerprint, expected_release):
    """Compare policy to independent public approval values, without authenticating the caller."""
    if (type(value) is not dict or set(value) != {"schema_version", "public_key_hex", "release"}
            or type(value["schema_version"]) is not int or value["schema_version"] != 1):
        raise PolicyError("E_CONFIG", "validate fields", "Use exactly schema_version=1, public_key_hex and release.")
    release = value["release"]
    if type(release) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", release) is None:
        raise PolicyError("E_CONFIG", "validate release", "Supply a 1-128 character ASCII release using letters, digits, '.', '_' or '-'.")
    if release != expected_release:
        raise PolicyError("E_APPROVAL_MISMATCH", "compare release", "Restore the independently approved release or obtain a new owner decision.")
    text = value["public_key_hex"]
    if type(text) is not str or re.fullmatch(r"[0-9a-f]{818,832}", text) is None or len(text) % 2:
        raise PolicyError("E_CONFIG", "validate public blob", "Supply canonical lowercase hex for an RSA-3072 public blob with a 1-8 byte exponent.")
    blob = bytes.fromhex(text)
    magic, bits, exponent, modulus, prime1, prime2 = struct.unpack("<6I", blob[:24])
    if (magic != 0x31415352 or bits != 3072 or not 1 <= exponent <= 8 or modulus != 384
            or prime1 != 0 or prime2 != 0 or len(blob) != 24 + exponent + modulus):
        raise PolicyError("E_CONFIG", "validate public header", "Use an RSA1 public header with exact RSA-3072 public-only lengths.")
    if type(expected_fingerprint) is not str or re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint) is None:
        raise PolicyError("E_APPROVAL_MISSING", "check public approval", "Supply the independently approved SHA-256 of the raw public blob.")
    if hashlib.sha256(blob).hexdigest() != expected_fingerprint:
        raise PolicyError("E_APPROVAL_MISMATCH", "compare public fingerprint", "Restore the independently approved public blob or obtain a new owner decision.")
    return value


def load_policy(path, expected_fingerprint, expected_release):
    """Retired. Caller-controlled filesystem policy is never an approval source."""
    raise PolicyError("E_NATIVE_REVIEW_REQUIRED", "load caller-selected policy",
                      "Use the separately approved native reviewer and fixed protected public approval. No path is opened.")
