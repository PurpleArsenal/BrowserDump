#!/usr/bin/env python3
"""
BrowserDump -- Mozilla Firefox password decryption (key4.db + logins.json).

Similar to yandex_extract: profile can be specified as a directory or individual files.

Usage:
  Without Primary Password (not set):
    python3 firefox_extract.py -d /path/to/profile_dir
  With Primary Password:
    python3 firefox_extract.py -d /path/to/profile_dir --master-password "password"
  Bruteforce from wordlist:
    python3 firefox_extract.py -d /path/to/profile_dir --wordlist passwords.txt

Firefox (NSS) does not use DPAPI for key4.db -- the key is derived from the master password or an empty string.
"""
import argparse
import json
import logging
import sys
from pathlib import Path

log = logging.getLogger("browserdump.firefox")

from Cryptodome.Cipher import DES3, AES
from Cryptodome.Util.Padding import unpad

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lib.nss import (
    CKA_ID, nss_intermediate_key, decrypt_moz_3des, decrypt_pbe_block,
    parse_encrypted_field, extract_nss_keys, verify_primary_password,
    decrypt_nss_field, password_variants,
)

# --- Firefox version compatibility ---------------------------------------------------
# Firefox 32-57  : key3.db (DBM)       -- not supported by this script
# Firefox 58-74  : key4.db, logins 3DES-CBC,     global_salt 20 bytes -> SHA-1
# Firefox 75-143 : key4.db, logins AES-256-CBC,  global_salt 20 bytes -> SHA-1
# Firefox 75+    : key4.db, logins AES-256-CBC,  global_salt 48 bytes -> SHA-384
# Firefox 144+   : key4.db, logins AES-256-CBC,  global_salt 20/48 bytes (auto-select)
# Hash selection algorithm: NSS sftkpwd.c -> global_salt length == 48 -> SHA-384, else SHA-1
# -------------------------------------------------------------------------------------


def load_login_entries(profile_dir: Path) -> list:
    """Load (key_id, iv_user, ct_user, iv_pass, ct_pass, hostname) from logins.json."""
    logins_path = profile_dir / "logins.json"
    if not logins_path.exists():
        return []
    with open(logins_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    logins = data.get("logins", [])
    result = []
    for row in logins:
        if "encryptedUsername" not in row or "encryptedPassword" not in row:
            continue
        try:
            u = parse_encrypted_field(row["encryptedUsername"])
            p = parse_encrypted_field(row["encryptedPassword"])
        except Exception:
            continue
        result.append((u[0], u[1], u[2], p[1], p[2], row.get("hostname", "")))
    return result


def extract(
    profile_dir,
    master_password="",
    wordlist=None,
    verbose=False,
    debug=False,
    host: str = "",
    user: str = "",
) -> list[dict]:
    """Extract Firefox credentials. Returns list of dicts with keys:
    url, username, password, browser="firefox", version="nss", host, user.

    Args:
        profile_dir: Path to Firefox profile directory (containing key4.db
            and logins.json).
        master_password: Firefox Primary Password string (empty if unset).
        wordlist: Optional path to a wordlist file for bruteforce.
        verbose: If True, print progress during bruteforce.
        debug: If True, print diagnostic info on password mismatch.

    Returns:
        List of dicts, each with keys: url, username, password, browser,
        version, host, user.
    """
    profile_dir = Path(profile_dir).resolve()
    if not profile_dir.is_dir():
        raise FileNotFoundError("Not a directory: %s" % profile_dir)
    if not (profile_dir / "key4.db").exists():
        raise FileNotFoundError("key4.db not found in %s" % profile_dir)
    if not (profile_dir / "logins.json").exists():
        raise FileNotFoundError("logins.json not found in %s" % profile_dir)

    logins = load_login_entries(profile_dir)
    if not logins:
        return []

    mp_bytes = master_password.encode("utf-8") if isinstance(master_password, str) else master_password

    # Wordlist bruteforce
    if wordlist is not None:
        wl_path = Path(wordlist)
        if not wl_path.exists():
            raise FileNotFoundError("Wordlist file not found: %s" % wl_path)
        tried = 0
        found = False
        with open(wl_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                candidate = line.strip()
                if not candidate:
                    continue
                tried += 1
                if verbose or tried % 100 == 0:
                    print("    [%d] trying: %s" % (tried, candidate[:50]), file=sys.stderr)
                k3, ka, _ = extract_nss_keys(profile_dir, candidate.encode("utf-8"), debug=False)
                if k3 or ka:
                    mp_bytes = candidate.encode("utf-8")
                    print("    [OK] Password #%d matched." % tried, file=sys.stderr)
                    found = True
                    break
        if not found:
            return []

    keys_3des, keys_aes, algo = extract_nss_keys(profile_dir, mp_bytes, debug=debug)
    if not keys_3des and not keys_aes:
        return []

    _host = host
    _user = user
    if not _host or not _user:
        parts = profile_dir.parts
        for i, part in enumerate(parts):
            if part.startswith("blobs_") or part.startswith("blobs"):
                if not _host:
                    _host = part.replace("blobs_", "", 1).replace("blobs", "", 1)
                if not _user and i + 1 < len(parts):
                    _user = parts[i + 1]
                break

    results = []
    for key_id, iv_user, ct_user, iv_pass, ct_pass, hostname in logins:
        if key_id != CKA_ID:
            continue
        dec_user = dec_pass = None
        if len(iv_user) == 8 and len(iv_pass) == 8 and keys_3des:
            for key_3des in keys_3des:
                try:
                    dec_user = unpad(DES3.new(key_3des, DES3.MODE_CBC, iv_user).decrypt(ct_user), 8)
                    dec_pass = unpad(DES3.new(key_3des, DES3.MODE_CBC, iv_pass).decrypt(ct_pass), 8)
                    break
                except Exception:
                    continue
        elif len(iv_user) in (12, 16) and len(iv_pass) in (12, 16) and keys_aes:
            for key_aes in keys_aes:
                try:
                    dec_user = unpad(AES.new(key_aes, AES.MODE_CBC, iv_user).decrypt(ct_user), AES.block_size)
                    dec_pass = unpad(AES.new(key_aes, AES.MODE_CBC, iv_pass).decrypt(ct_pass), AES.block_size)
                    break
                except Exception:
                    continue
        if dec_user is not None and dec_pass is not None:
            results.append({
                "url": hostname,
                "username": dec_user.decode("utf-8", errors="replace"),
                "password": dec_pass.decode("utf-8", errors="replace"),
                "browser": "firefox",
                "version": "nss",
                "host": _host,
                "user": _user,
            })
    return results


def main():
    parser = argparse.ArgumentParser(
        description="BrowserDump -- Firefox password decryption (key4.db + logins.json)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "-d", "--profile-dir",
        required=True,
        help="Path to Firefox profile directory (containing key4.db and logins.json)",
    )
    parser.add_argument(
        "--master-password",
        dest="master_password",
        metavar="PASSWORD",
        help="Firefox Primary Password, if set",
    )
    parser.add_argument(
        "--wordlist",
        dest="wordlist",
        metavar="FILE",
        help="Password wordlist file for bruteforce (one per line)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="On master password verification failure, print decrypted bytes (hex)",
    )
    args = parser.parse_args()

    profile_dir = Path(args.profile_dir).resolve()
    if not profile_dir.is_dir():
        print("Error: not a directory: %s" % profile_dir, file=sys.stderr)
        sys.exit(1)
    if not (profile_dir / "key4.db").exists():
        print("Error: key4.db not found in %s" % profile_dir, file=sys.stderr)
        sys.exit(1)
    if not (profile_dir / "logins.json").exists():
        print("Error: logins.json not found in %s" % profile_dir, file=sys.stderr)
        sys.exit(1)

    logins = load_login_entries(profile_dir)
    if not logins:
        print("No entries in logins.json or failed to parse.")
        sys.exit(0)

    master_password = b""
    if args.master_password is not None:
        master_password = args.master_password.encode("utf-8")
        print("[*] Mode: Primary Password")
    elif args.wordlist:
        wl_path = Path(args.wordlist)
        if not wl_path.exists():
            print("Error: wordlist file not found: %s" % wl_path, file=sys.stderr)
            sys.exit(1)
        print("[*] Bruteforcing Primary Password from wordlist: %s" % wl_path)
        tried = 0
        with open(wl_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                candidate = line.strip()
                if not candidate:
                    continue
                tried += 1
                if args.verbose or tried % 100 == 0:
                    print("    [%d] trying: %s" % (tried, candidate[:50]), file=sys.stderr)
                k3, ka, _ = extract_nss_keys(profile_dir, candidate.encode("utf-8"), debug=False)
                if k3 or ka:
                    master_password = candidate.encode("utf-8")
                    print("    [OK] Password #%d matched." % tried, file=sys.stderr)
                    break
        if master_password == b"":
            print("No password from the wordlist matched.", file=sys.stderr)
            sys.exit(1)
    else:
        print("[*] Mode: no Primary Password (empty password)")

    print("[*] Reading key4.db, extracting key(s)...")
    keys_3des, keys_aes, algo = extract_nss_keys(profile_dir, master_password, debug=args.debug)
    if not keys_3des and not keys_aes:
        print("Failed to extract key from key4.db. Is Primary Password set? Use --master-password or --wordlist.", file=sys.stderr)
        sys.exit(1)
    print("[OK] Key(s) from key4.db (3DES: %d, AES: %d)" % (len(keys_3des), len(keys_aes)))

    print("")
    print("[*] Decrypted logins")
    print("    Total: %d" % len(logins))
    print("")
    print("url\tlogin\tpassword")
    print("-" * 60)

    decrypted_count = 0
    for key_id, iv_user, ct_user, iv_pass, ct_pass, hostname in logins:
        if key_id != CKA_ID:
            if args.verbose:
                print("[skip] hostname=%s -- not CKA_ID" % hostname, file=sys.stderr)
            continue
        # By IV length: 8 -> 3DES, 12/16 -> AES-256
        dec_user = dec_pass = None
        if len(iv_user) == 8 and len(iv_pass) == 8 and keys_3des:
            for key_3des in keys_3des:
                try:
                    dec_user = unpad(DES3.new(key_3des, DES3.MODE_CBC, iv_user).decrypt(ct_user), 8)
                    dec_pass = unpad(DES3.new(key_3des, DES3.MODE_CBC, iv_pass).decrypt(ct_pass), 8)
                    break
                except Exception:
                    continue
        elif len(iv_user) in (12, 16) and len(iv_pass) in (12, 16) and keys_aes:
            for key_aes in keys_aes:
                try:
                    dec_user = unpad(AES.new(key_aes, AES.MODE_CBC, iv_user).decrypt(ct_user), AES.block_size)
                    dec_pass = unpad(AES.new(key_aes, AES.MODE_CBC, iv_pass).decrypt(ct_pass), AES.block_size)
                    break
                except Exception:
                    continue
        if dec_user is not None and dec_pass is not None:
            username = dec_user.decode("utf-8", errors="replace")
            password = dec_pass.decode("utf-8", errors="replace")
            print("%s\t%s\t%s" % (hostname, username, password))
            decrypted_count += 1
        else:
            print("[skip] %s -- decryption failed (IV %d/%d bytes)" % (hostname, len(iv_user), len(iv_pass)), file=sys.stderr)


if __name__ == "__main__":
    main()
