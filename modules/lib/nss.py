"""BrowserDump -- Shared Firefox NSS utility functions.

Canonical implementations of NSS crypto routines used by:
  - mozila/firefox_extract.py
  - mozila/firefox_brute.py
  - mozila/firefox_quick.py

Firefox version compatibility:
  Firefox 32-57  : key3.db (DBM)       -- not supported
  Firefox 58-74  : key4.db, logins 3DES-CBC,     global_salt 20 bytes -> SHA-1
  Firefox 75-143 : key4.db, logins AES-256-CBC,  global_salt 20 bytes -> SHA-1
  Firefox 75+    : key4.db, logins AES-256-CBC,  global_salt 48 bytes -> SHA-384
  Firefox 144+   : key4.db, logins AES-256-CBC,  global_salt 20/48 bytes (auto-select)

Hash selection algorithm (NSS sftkpwd.c):
  len(global_salt) == 48  ->  SHA-384(global_salt + password)
  otherwise               ->  SHA-1(global_salt + password)
"""
from __future__ import annotations

import logging

log = logging.getLogger("browserdump.nss")

import hmac as hm
import json
import sqlite3
import tempfile
from base64 import b64decode
from hashlib import sha1, sha384, pbkdf2_hmac
from pathlib import Path
from typing import Optional

from Cryptodome.Cipher import DES3, AES
from Cryptodome.Util.Padding import unpad
from pyasn1.codec.der import decoder


# CKA_ID for the password key (NSS)
CKA_ID = bytes.fromhex("f8000000000000000000000000000001")


def nss_intermediate_key(global_salt: bytes, password: bytes) -> bytes:
    """Compute the NSS intermediate key from global_salt and password.

    NSS sftkdb_passwordToKey (security/nss/lib/softoken/sftkpwd.c):
      global_salt length 48 bytes (SHA384_LENGTH) -> SHA-384(salt + password)
      otherwise                                    -> SHA-1(salt + password)

    This hash is then passed to PBKDF2-SHA256 as the 'password'.
    """
    if len(global_salt) == 48:
        return sha384(global_salt + password).digest()
    return sha1(global_salt + password).digest()


def decrypt_moz_3des(
    global_salt: bytes,
    master_password: bytes,
    entry_salt: bytes,
    encrypted_data: bytes,
) -> bytes:
    """NSS 3DES decryption (pbeWithSha1AndTripleDES-CBC).

    Derives a 24-byte key and 8-byte IV from global_salt, master_password,
    and entry_salt using SHA-1 + HMAC-SHA1, then decrypts with 3DES-CBC.
    """
    hp = sha1(global_salt + master_password).digest()
    pes = entry_salt + b"\x00" * (20 - len(entry_salt))
    chp = sha1(hp + entry_salt).digest()
    k1 = hm.new(chp, pes + entry_salt, sha1).digest()
    tk = hm.new(chp, pes, sha1).digest()
    k2 = hm.new(chp, tk + entry_salt, sha1).digest()
    k = k1 + k2
    iv = k[-8:]
    key = k[:24]
    return DES3.new(key, DES3.MODE_CBC, iv).decrypt(encrypted_data)


def decrypt_pbe_block(
    decoded_item,
    master_password: bytes,
    global_salt: bytes,
) -> tuple[bytes, str]:
    """Decrypt a PBE block from key4.db (item2 or a11).

    Supports two algorithms:
      - 1.2.840.113549.1.12.5.1.3  pbeWithSha1AndTripleDES-CBC  (Firefox 58-74)
      - 1.2.840.113549.1.5.13      pkcs5 PBES2 / AES-256-CBC    (Firefox 75+)

    Args:
        decoded_item: ASN.1 decoded object (result of pyasn1 decoder.decode).
        master_password: Firefox Primary Password as bytes (b"" if unset).
        global_salt: The global_salt from key4.db metadata table.

    Returns:
        Tuple of (decrypted_bytes, algorithm_oid_string).

    Raises:
        ValueError: If the PBE algorithm OID is not recognized.
    """
    pbe_algo = str(decoded_item[0][0])

    if pbe_algo == "1.2.840.113549.1.12.5.1.3":  # pbeWithSha1AndTripleDES-CBC
        entry_salt = decoded_item[0][0][1][0].asOctets()
        cipher_t = decoded_item[0][1].asOctets()
        key = decrypt_moz_3des(global_salt, master_password, entry_salt, cipher_t)
        return key, pbe_algo

    if pbe_algo == "1.2.840.113549.1.5.13":  # pkcs5 PBES2 / AES-256-CBC
        inner = decoded_item[0][1]
        entry_salt = inner[0][1][0].asOctets()
        iteration_count = int(inner[0][1][1])
        key_length = int(inner[0][1][2])
        iv_octets = inner[1][1].asOctets()
        iv = b"\x04\x0e" + iv_octets  # OCTETSTRING tag+len
        cipher_t = decoded_item[1].asOctets()
        k = nss_intermediate_key(global_salt, master_password)
        key = pbkdf2_hmac("sha256", k, entry_salt, iteration_count, dklen=key_length)
        clear_text = AES.new(key, AES.MODE_CBC, iv).decrypt(cipher_t)
        return clear_text, pbe_algo

    raise ValueError("Unsupported PBE algo: %s" % pbe_algo)


def parse_encrypted_field(data_b64: str) -> tuple[bytes, bytes, bytes]:
    """ASN.1 decode a single encrypted login field.

    Parses encryptedUsername or encryptedPassword from logins.json.
    Supports both [0]-indexing and getComponentByPosition (pyasn1).

    Args:
        data_b64: Base64-encoded ASN.1 DER blob from logins.json.

    Returns:
        Tuple of (key_id, iv, ciphertext) as raw bytes.
    """
    decoded, _ = decoder.decode(b64decode(data_b64))
    if hasattr(decoded, "getComponentByPosition"):
        key_id = decoded.getComponentByPosition(0).asOctets()
        inner = decoded.getComponentByPosition(1)
        iv = inner.getComponentByPosition(1).asOctets()
        ciphertext = decoded.getComponentByPosition(2).asOctets()
    else:
        key_id = decoded[0][0].asOctets()
        iv = decoded[0][1][1].asOctets()
        ciphertext = decoded[0][2].asOctets()
    return key_id, iv, ciphertext


def extract_nss_keys(
    profile_dir_or_key4_path: Path,
    master_password: bytes,
    debug: bool = False,
) -> tuple[list[bytes], list[bytes], Optional[str]]:
    """Extract decryption keys from key4.db.

    Reads the key4.db SQLite database, verifies the master password against
    the password-check entry, then extracts all matching nssPrivate keys
    (CKA_ID entries). Multiple keys are possible.

    Args:
        profile_dir_or_key4_path: Path to the Firefox profile directory
            (containing key4.db) or direct path to a key4.db file.
        master_password: Firefox Primary Password as bytes (b"" if unset).
        debug: If True, print diagnostic info on password mismatch.

    Returns:
        Tuple of (keys_3des, keys_aes, algo):
          keys_3des -- list of 24-byte keys (for logins with 8-byte IV),
          keys_aes  -- list of 32-byte keys (for logins with 16-byte IV, Firefox 75+),
          algo      -- algorithm OID string, or None on failure.
    """
    path = Path(profile_dir_or_key4_path)
    if path.is_dir():
        key4 = path / "key4.db"
    else:
        key4 = path
    if not key4.exists():
        return [], [], None

    conn = sqlite3.connect(str(key4))
    cur = conn.cursor()
    cur.execute("SELECT item1, item2 FROM metadata WHERE id = 'password';")
    row = cur.fetchone()
    if not row:
        conn.close()
        return [], [], None

    global_salt = row[0]
    item2 = row[1]
    decoded_item2, _ = decoder.decode(item2)

    clear_text: Optional[bytes] = None
    algo: Optional[str] = None

    for pwd_bytes in password_variants(master_password):
        try:
            clear_text, algo = decrypt_pbe_block(decoded_item2, pwd_bytes, global_salt)
            if clear_text == b"password-check\x02\x02":
                master_password = pwd_bytes
                break
        except Exception:
            continue

    if clear_text is None:
        try:
            clear_text, algo = decrypt_pbe_block(
                decoded_item2, master_password, global_salt,
            )
        except Exception:
            conn.close()
            return [], [], None

    if clear_text != b"password-check\x02\x02":
        if debug:
            import sys
            print(
                "[debug] password-check: expected b'password-check\\\\x02\\\\x02', "
                "got: %s" % clear_text.hex(),
                file=sys.stderr,
            )
            print(
                "[debug] Password does not match this key4.db. "
                "Close Firefox on the host, re-download blobs, and retry.",
                file=sys.stderr,
            )
        conn.close()
        return [], [], None

    keys_3des: list[bytes] = []
    keys_aes: list[bytes] = []
    cur.execute("SELECT a11, a102 FROM nssPrivate;")
    for row in cur:
        if row[0] is None or row[1] != CKA_ID:
            continue
        try:
            decoded_a11, _ = decoder.decode(row[0])
            key_clear, _ = decrypt_pbe_block(decoded_a11, master_password, global_salt)
        except Exception:
            continue
        if len(key_clear) >= 16 and key_clear[-1] <= 16:
            try:
                key_clear = unpad(key_clear, AES.block_size)
            except ValueError:
                pass
        if len(key_clear) == 24:
            keys_3des.append(key_clear)
        elif len(key_clear) == 32:
            keys_aes.append(key_clear)

    conn.close()
    return keys_3des, keys_aes, algo


def verify_primary_password(key4_bytes: bytes, password: bytes) -> bool:
    """Check if a password is correct for the given key4.db bytes.

    Writes key4_bytes to a temporary file, opens it as SQLite, reads the
    global_salt and password-check entry, decrypts with the candidate
    password, and checks for the expected cleartext.

    Args:
        key4_bytes: Raw bytes of the key4.db file.
        password: Candidate Firefox Primary Password as bytes.

    Returns:
        True if the password matches, False otherwise.
    """
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = tmp.name
        tmp.write(key4_bytes)
    try:
        conn = sqlite3.connect(tmp_path)
        row = conn.execute(
            "SELECT item1, item2 FROM metadata WHERE id='password'",
        ).fetchone()
        conn.close()
        if not row:
            return False
        tup = decoder.decode(row[1])
        # Use the same _decrypt_pbe_from_tuple path as firefox_brute.py:
        # tup is (decoded_object, remainder) -- pass tup[0] which is the
        # top-level SEQUENCE, wrapped so decrypt_pbe_block sees [0][0] etc.
        # But firefox_brute passes the full tuple, so we replicate that.
        algo = str(tup[0][0][0])
        if algo == "1.2.840.113549.1.12.5.1.3":  # 3DES
            entry_salt = tup[0][0][0][1][0].asOctets()
            cipher_t = tup[0][0][1].asOctets()
            clear = decrypt_moz_3des(row[0], password, entry_salt, cipher_t)
        elif algo == "1.2.840.113549.1.5.13":  # AES-256
            inner = tup[0][0][1]
            entry_salt = inner[0][1][0].asOctets()
            iteration_count = int(inner[0][1][1])
            key_length = int(inner[0][1][2])
            iv = b"\x04\x0e" + inner[1][1].asOctets()
            cipher_t = tup[0][1].asOctets()
            k = nss_intermediate_key(row[0], password)
            key = pbkdf2_hmac(
                "sha256", k, entry_salt, iteration_count, dklen=key_length,
            )
            clear = AES.new(key, AES.MODE_CBC, iv).decrypt(cipher_t)
        else:
            return False
        return clear == b"password-check\x02\x02"
    except Exception:
        return False
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def decrypt_nss_field(data_b64: str, key: bytes) -> str:
    """Decrypt an encryptedUsername or encryptedPassword field.

    Unified decryption for both 3DES (8-byte IV or 24-byte key) and
    AES-256-CBC (12/16-byte IV or 32-byte key) login fields.

    Args:
        data_b64: Base64-encoded ASN.1 DER blob from logins.json.
        key: The decryption key (24 bytes for 3DES, 32 bytes for AES-256).

    Returns:
        Decrypted plaintext as a UTF-8 string.
    """
    raw = b64decode(data_b64)
    asn = decoder.decode(raw)[0]
    iv = asn[1][1].asOctets()
    ciphertext = asn[2].asOctets()

    if len(iv) == 8 or len(key) == 24:  # 3DES
        clear = DES3.new(key[:24], DES3.MODE_CBC, iv).decrypt(ciphertext)
        clear = clear.rstrip(bytes([clear[-1]]))
    else:  # AES-256
        clear = AES.new(key[:32], AES.MODE_CBC, iv).decrypt(ciphertext)
        try:
            clear = unpad(clear, AES.block_size)
        except Exception:
            pass
    return clear.decode("utf-8", errors="replace")


def password_variants(password: bytes) -> list[bytes]:
    """Generate byte-representation variants of a password.

    Produces multiple encodings and whitespace variations to handle
    edge cases where the password was entered with different encoding
    or trailing/leading whitespace on the target system.

    Variants generated:
      - Original bytes (UTF-8)
      - Stripped (leading + trailing whitespace)
      - Stripped trailing CR/LF
      - With trailing space
      - With leading space
      - UTF-16-LE encoding
      - UTF-16-BE encoding

    Args:
        password: The password as bytes (typically UTF-8 encoded).

    Returns:
        List of unique byte variants of the password.
    """
    variants: list[bytes] = [password]
    try:
        s = password.decode("utf-8")
        for t in [s.strip(), s.rstrip("\r\n"), s + " ", " " + s]:
            if t.encode("utf-8") not in variants:
                variants.append(t.encode("utf-8"))
        if password != s.encode("utf-16-le"):
            variants.append(s.encode("utf-16-le"))
        if password != s.encode("utf-16-be"):
            variants.append(s.encode("utf-16-be"))
    except Exception:
        pass
    return variants
