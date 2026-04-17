#!/usr/bin/env python3
"""
BrowserDump — Shared DPAPI utility functions.

Provides common DPAPI-related operations used across Chromium browser
extraction scripts (Chrome, Edge, Opera, Yandex):
  - Master key file parsing ({GUID}:hex format)
  - DPAPI blob decryption via dpapick3
  - Local State encrypted_key extraction
  - GUID conversion and lookup
  - dploot / impacket-dpapi integration
"""
from __future__ import annotations

import ast
import base64
import json
import logging
import re
import subprocess
import sys
import tempfile
from pathlib import Path

log = logging.getLogger("browserdump.dpapi")


class BrowserDumpError(Exception):
    """Base exception for all BrowserDump operational errors."""


class MasterKeyError(BrowserDumpError):
    """Master key file parsing or decryption failed."""


class DPAPIError(BrowserDumpError):
    """DPAPI blob decryption failed."""


class ProfileError(BrowserDumpError):
    """Profile directory or required file not found."""

# ---------------------------------------------------------------------------
# Optional dpapick3 for DPAPI blob decryption
# ---------------------------------------------------------------------------
try:
    from dpapick3 import blob as _dpapi_blob_mod
    HAS_DPAPICK3 = True
except ImportError:
    _dpapi_blob_mod = None
    HAS_DPAPICK3 = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DPAPI_GUID_OFF = 24
DPAPI_GUID_LEN = 16
DPAPI_BLOB_MAGIC = b"\x01\x00\x00\x00\xd0\x8c\x9d\xdf"

MK_LINE_RE = re.compile(
    r"^\s*\{([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}:([0-9a-fA-F]+)\s*$"
)


# ---------------------------------------------------------------------------
# Master key file parsing
# ---------------------------------------------------------------------------

def mk_lines_to_dict(mk_lines: list[str]) -> dict[str, bytes]:
    """Convert '{GUID}:hex' lines to {guid_lower: key_bytes} dict for dpapick3."""
    result: dict[str, bytes] = {}
    for line in mk_lines:
        m = MK_LINE_RE.match(line)
        if m:
            result[m.group(1).lower()] = bytes.fromhex(m.group(2))
    return result


def parse_masterkeys_file(path: Path) -> list[str]:
    """Parse a dploot-format master keys file (.mkf).

    Returns list of '{GUID}:hex' strings (lowercase).
    Raises SystemExit if no valid lines found.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    lines_out: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "[+]" in s and "Found MasterKey" in s:
            continue
        m = MK_LINE_RE.match(s)
        if not m:
            continue
        guid, hx = m.group(1), m.group(2)
        lines_out.append("{%s}:%s" % (guid.lower(), hx.lower()))
    if not lines_out:
        raise MasterKeyError(
            "No {GUID}:<hex> lines found in master keys file. "
            "Expected output from: dploot masterkeys -outputfile"
        )
    return lines_out


# ---------------------------------------------------------------------------
# DPAPI blob decryption (dpapick3)
# ---------------------------------------------------------------------------

def dpapi_decrypt(
    blob_bytes: bytes, mk_dict: dict[str, bytes], entropy: bytes | None = None
) -> bytes | None:
    """Decrypt a DPAPI blob using dpapick3 with master key dictionary.

    Args:
        blob_bytes: Raw DPAPI blob bytes.
        mk_dict: {guid_lower: key_bytes} from mk_lines_to_dict().
        entropy: Optional entropy for CNG key decryption.

    Returns:
        Decrypted cleartext bytes, or None on failure.
    """
    if not HAS_DPAPICK3:
        return None
    try:
        b = _dpapi_blob_mod.DPAPIBlob(blob_bytes)
    except Exception:
        return None
    guid = b.mkguid.lower()
    if guid not in mk_dict:
        return None
    if b.decrypt(mk_dict[guid], entropy=entropy):
        return b.cleartext
    return None


# ---------------------------------------------------------------------------
# GUID helpers
# ---------------------------------------------------------------------------

def blob_guid_to_str(guid_bytes: bytes) -> str:
    """Convert 16-byte GUID from DPAPI blob to '{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}' string."""
    if len(guid_bytes) != 16:
        return ""
    a = int.from_bytes(guid_bytes[0:4], "little")
    b = int.from_bytes(guid_bytes[4:6], "little")
    c = int.from_bytes(guid_bytes[6:8], "little")
    d = guid_bytes[8:10].hex()
    e = guid_bytes[10:16].hex()
    return f"{a:08x}-{b:04x}-{c:04x}-{d}-{e}"


def masterkey_guid_from_blob(blob_bytes: bytes) -> str:
    """Extract the MasterKey GUID string from a raw DPAPI blob."""
    if len(blob_bytes) < DPAPI_GUID_OFF + DPAPI_GUID_LEN:
        raise ValueError("DPAPI blob too short to contain GUID")
    return blob_guid_to_str(blob_bytes[DPAPI_GUID_OFF: DPAPI_GUID_OFF + DPAPI_GUID_LEN])


# ---------------------------------------------------------------------------
# Local State extraction
# ---------------------------------------------------------------------------

def extract_dpapi_blob(local_state_path: str) -> bytes:
    """Extract the DPAPI blob (encrypted_key minus 'DPAPI' prefix) from a Chromium Local State file.

    Works for Chrome, Edge, Opera, Yandex.
    """
    path = Path(local_state_path)
    if not path.exists():
        raise ProfileError("Local State: file not found: %s" % local_state_path)
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    encrypted_b64 = data.get("os_crypt", {}).get("encrypted_key")
    if not encrypted_b64:
        raise DPAPIError("Local State: no os_crypt.encrypted_key")
    raw = base64.b64decode(encrypted_b64)
    if len(raw) < 5 or raw[:5] != b"DPAPI":
        raise DPAPIError("Local State: encrypted_key does not start with DPAPI")
    return raw[5:]


def get_app_bound_blob(local_state_path: str) -> bytes | None:
    """Extract app_bound_encrypted_key DPAPI blob from Local State (for v20).

    Format: APPB (4 bytes) + DPAPI blob.
    Returns None if not present (browser uses v10/v11).
    """
    with open(local_state_path, encoding="utf-8") as f:
        data = json.load(f)
    b64 = data.get("os_crypt", {}).get("app_bound_encrypted_key")
    if not b64:
        return None
    raw = base64.b64decode(b64)
    if len(raw) < 5 or raw[:4] != b"APPB":
        return None
    return raw[4:]


# ---------------------------------------------------------------------------
# dploot CLI integration
# ---------------------------------------------------------------------------

def run_dploot_blob(blob_path: str, mkfile_path: str) -> bytes:
    """Run 'dploot blob' to decrypt a DPAPI blob file using a master keys file.

    Returns decrypted bytes (first 32 bytes = AES key).
    Raises SystemExit on failure.
    """
    result = subprocess.run(
        ["dploot", "blob", "-blob", blob_path, "-mkfile", mkfile_path, "-t", "LOCAL"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise DPAPIError("dploot blob failed: %s" % (result.stderr or result.stdout))
    for line in result.stdout.splitlines():
        if "Data decrypted:" in line:
            rest = line.split("Data decrypted:", 1)[1].strip()
            break
    else:
        raise DPAPIError(
            "dploot blob did not output 'Data decrypted'. "
            "Verify the master keys file contains the correct GUID."
        )
    try:
        key_bytes = ast.literal_eval(rest)
    except (ValueError, SyntaxError):
        raise DPAPIError("Could not parse decrypted data from dploot output")
    if not isinstance(key_bytes, bytes) or len(key_bytes) < 32:
        raise DPAPIError("Decrypted data is not 32+ bytes")
    return key_bytes[:32]


def get_key_from_dploot_blob(
    blob_path: str, mkfile_path: str = None, mk_key_line: str = None
) -> bytes:
    """Decrypt a DPAPI blob via dploot, returning the 32-byte AES key.

    Either mkfile_path (file with {GUID}:hex lines) or mk_key_line (single line) must be provided.
    """
    blob_path = str(Path(blob_path).resolve())
    if not Path(blob_path).exists():
        raise ProfileError("Blob file not found: %s" % blob_path)
    if mk_key_line:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".mk", delete=False, encoding="utf-8") as f:
            f.write(mk_key_line.strip() + "\n")
            mkfile_path = f.name
        try:
            return run_dploot_blob(blob_path, mkfile_path)
        finally:
            Path(mkfile_path).unlink(missing_ok=True)
    mkfile_path = str(Path(mkfile_path).resolve())
    if not Path(mkfile_path).exists():
        raise ProfileError("MK file not found: %s" % mkfile_path)
    return run_dploot_blob(blob_path, mkfile_path)


# ---------------------------------------------------------------------------
# impacket-dpapi integration
# ---------------------------------------------------------------------------

def get_key_from_impacket(local_state_path: str, masterkey_hex: str) -> bytes:
    """Decrypt the Local State DPAPI blob using impacket-dpapi unprotect.

    Args:
        local_state_path: Path to Chromium Local State file.
        masterkey_hex: Master key in hex format (with or without 0x prefix).

    Returns:
        32-byte AES key.
    """
    blob = extract_dpapi_blob(local_state_path)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
        tf.write(blob)
        blob_path = tf.name
    try:
        key_hex = masterkey_hex.strip()
        if not key_hex.lower().startswith("0x"):
            key_hex = "0x" + key_hex
        result = subprocess.run(
            ["impacket-dpapi", "unprotect", "-file", blob_path, "-key", key_hex],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise DPAPIError("impacket-dpapi unprotect failed: %s" % (result.stderr or result.stdout))
        key_hex_parts = []
        for line in result.stdout.splitlines():
            m = re.match(r"^\s*[0-9a-fA-F]{4}\s+([0-9a-fA-F\s]+)", line)
            if m:
                key_hex_parts.append("".join(re.findall(r"[0-9a-fA-F]{2}", m.group(1))))
        hex_str = "".join(key_hex_parts)
        if len(hex_str) < 64:
            raise DPAPIError("Could not parse decrypted key from impacket output")
        return bytes.fromhex(hex_str[:64])[:32]
    finally:
        Path(blob_path).unlink(missing_ok=True)
