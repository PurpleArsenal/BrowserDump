#!/usr/bin/env python3
r"""
BrowserDump -- Microsoft Edge offline password decryption (Login Data).

v10/v11 (Edge < 127) -- user DPAPI:
  python3 edge_extract.py -b blobs/user -m user_masterkeys.mkf
  python3 edge_extract.py -l "Local State" -d "Login Data" --dploot-key "{GUID}:hex"

v20 (Edge 127+, app-bound) -- SYSTEM DPAPI + USER DPAPI (CNG not required):
  python3 edge_extract.py -b blobs/user -m user_mk.mkf --system-mk system_mk.mkf
  python3 edge_extract.py -l "Local State" -d "Login Data" -m user_mk.mkf \
    --system-mk system_mk.mkf

Dependencies: pycryptodome, dpapick3 (for v20).
"""
from __future__ import annotations

import argparse
import struct
import sys
import tempfile
from pathlib import Path

from Cryptodome.Cipher import AES

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lib.dpapi import (
    MK_LINE_RE, HAS_DPAPICK3,
    mk_lines_to_dict, dpapi_decrypt, extract_dpapi_blob, get_app_bound_blob,
    blob_guid_to_str, masterkey_guid_from_blob, parse_masterkeys_file,
    run_dploot_blob, get_key_from_dploot_blob, get_key_from_impacket,
    BrowserDumpError, MasterKeyError, DPAPIError, ProfileError,
)
from lib.chromium import (
    decrypt_chromium_login,
    resolve_profile_root,
    get_aes_key_dploot_mkfile,
    masterkey_guid_from_local_state_blob,
    try_aes_key_impacket_fallback,
    process_chromium_login_db,
    resolve_aes_key_from_blobs,
)


# -- v20 Edge: SYSTEM DPAPI -> USER DPAPI -> key_data = v20 key --

def get_v20_aes_key(
    local_state_path: str,
    system_mk_lines: list[str],
    user_mk_lines: list[str],
    verbose: bool = False,
) -> bytes | None:
    """Edge v20: double DPAPI -> AppBoundKey -> key_data (32 bytes) = v20 master key."""
    if not HAS_DPAPICK3:
        print("[!] v20: dpapick3 is not installed (pip install dpapick3)", file=sys.stderr)
        return None

    system_mk = mk_lines_to_dict(system_mk_lines)
    user_mk = mk_lines_to_dict(user_mk_lines)

    app_blob = get_app_bound_blob(local_state_path)
    if not app_blob:
        if verbose:
            print("[!] v20: app_bound_encrypted_key not found", file=sys.stderr)
        return None
    if verbose:
        print("[*] v20: decrypting app_bound_encrypted_key...")

    dec1 = dpapi_decrypt(app_blob, system_mk)
    if not dec1:
        print("[!] v20: SYSTEM DPAPI failed (check --system-mk)", file=sys.stderr)
        return None
    if verbose:
        print("  [1/3] SYSTEM DPAPI -> OK (%d bytes)" % len(dec1))

    dec2 = dpapi_decrypt(dec1, user_mk)
    if not dec2:
        print("[!] v20: USER DPAPI failed (check -m/--masterkeys)", file=sys.stderr)
        return None
    if verbose:
        print("  [2/3] USER DPAPI -> OK (%d bytes)" % len(dec2))

    if len(dec2) < 8:
        print("[!] v20: AppBoundKey too short (%d bytes)" % len(dec2), file=sys.stderr)
        return None
    path_len = struct.unpack("<I", dec2[0:4])[0]
    off = 4 + path_len
    if off + 4 > len(dec2):
        print("[!] v20: path_len=%d exceeds buffer boundary" % path_len, file=sys.stderr)
        return None
    kd_len = struct.unpack("<I", dec2[off : off + 4])[0]
    kd = dec2[off + 4 : off + 4 + kd_len]

    if len(kd) < 32:
        print("[!] v20: key_data=%d bytes (need 32)" % len(kd), file=sys.stderr)
        return None

    if verbose:
        path_data = dec2[4 : 4 + path_len]
        print(
            '  [3/3] AppBoundKey: path="%s", key=%d bytes -> v20 master key'
            % (path_data.decode("utf-8", errors="replace"), len(kd))
        )

    return kd[:32]


# -- extract() API --

def extract(
    blobs_dir: str | Path,
    masterkeys_path: str | Path,
    user: str | None = None,
    system_mk_path: str | Path | None = None,
    verbose: bool = False,
    host: str = "",
) -> list[dict]:
    """Programmatic entry point: decrypt Edge passwords and return structured results.

    Args:
        blobs_dir: Path to blobs root (containing user dirs) or user profile dir.
        masterkeys_path: Path to USER master keys file ({GUID}:hex format).
        user: Optional user subdirectory name within blobs_dir.
        system_mk_path: Optional SYSTEM master keys file (for v20).
        verbose: Print progress to stderr.
        host: Target host identifier (for metadata).

    Returns:
        List of dicts with keys: url, username, password, browser, version, host, user.
    """
    blobs_dir = Path(blobs_dir).resolve()
    masterkeys_path = Path(masterkeys_path).resolve()

    root = resolve_profile_root(blobs_dir, user)
    aeskey, login_data_path = resolve_aes_key_from_blobs(
        root, masterkeys_path, verbose, browser_subdir="edge"
    )

    # Determine the user name from the directory structure
    resolved_user = user or root.name

    # v20 key
    v20_key = None
    if system_mk_path:
        system_mk_lines = parse_masterkeys_file(Path(system_mk_path).resolve())
        user_mk_lines = parse_masterkeys_file(masterkeys_path)
        local_state_for_v20 = str(root / "edge" / "Local State")
        v20_key = get_v20_aes_key(local_state_for_v20, system_mk_lines, user_mk_lines, verbose)

    logins, _ = process_chromium_login_db(
        str(login_data_path), aeskey, verbose, v20_key=v20_key, browser="edge"
    )

    results: list[dict] = []
    for url, username, password, version in logins:
        results.append({
            "url": url,
            "username": username,
            "password": password,
            "browser": "edge",
            "version": version,
            "host": host,
            "user": resolved_user,
        })
    return results


# -- main --

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decrypt Microsoft Edge saved passwords (Login Data) offline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "-b", "--blobs", metavar="DIR",
        help="User blobs directory (containing edge/) or blobs root combined with --user",
    )
    parser.add_argument("--user", metavar="NAME", help="User subdirectory when -b points to the blobs root")
    parser.add_argument(
        "-m", "--masterkeys", metavar="FILE",
        help="USER master key file: output of dploot masterkeys -outputfile",
    )
    parser.add_argument("-l", "--local-state", help="Path to Local State file")
    parser.add_argument("-d", "--login-data", help="Path to Login Data (defaults to sibling of -l)")
    parser.add_argument("-k", "--masterkey", help="DPAPI master key hex -- impacket-dpapi (with -l)")
    parser.add_argument("--key", dest="key_hex", help="Pre-decrypted AES key as 64 hex characters")
    parser.add_argument("--dploot-key", help="Single {GUID}:hex line for dploot blob")
    parser.add_argument(
        "--system-mk", metavar="FILE",
        help="SYSTEM master key file (for v20): output of dploot machinemasterkeys -outputfile",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    if args.masterkeys and not args.blobs and not args.local_state:
        parser.error("-m/--masterkeys requires -b/--blobs or -l/--local-state")

    system_mk_lines = None
    if args.system_mk:
        smk = Path(args.system_mk).resolve()
        if not smk.exists():
            parser.error("SYSTEM master key file not found: %s" % smk)
        system_mk_lines = parse_masterkeys_file(smk)
        if args.verbose:
            print("[*] SYSTEM master keys loaded: %d" % len(system_mk_lines))

    local_state_for_v20 = None
    user_mk_lines = None

    if args.blobs:
        if not args.masterkeys:
            parser.error("-b/--blobs requires -m/--masterkeys")
        blobs_root = resolve_profile_root(Path(args.blobs).resolve(), args.user)
        aeskey, login_data_path = resolve_aes_key_from_blobs(
            blobs_root, Path(args.masterkeys).resolve(), args.verbose,
            browser_subdir="edge",
        )
        local_state_for_v20 = str(blobs_root / "edge" / "Local State")
        user_mk_lines = parse_masterkeys_file(Path(args.masterkeys).resolve())
    else:
        if not args.local_state:
            parser.error("Specify -b/--blobs with -m, or -l/--local-state with a key")
        login_data_path = args.login_data
        if not login_data_path:
            login_data_path = str(Path(args.local_state).parent / "Login Data")
        if not login_data_path or not Path(login_data_path).exists():
            parser.error("Login Data not found. Use -d or place Login Data next to -l.")
        local_state_for_v20 = args.local_state
        if args.masterkeys:
            user_mk_lines = parse_masterkeys_file(Path(args.masterkeys).resolve())

        aeskey = None
        if args.key_hex:
            raw = args.key_hex.strip().replace(" ", "")
            if len(raw) < 64:
                parser.error("--key must be at least 64 hex characters (32 bytes)")
            aeskey = bytes.fromhex(raw[:64])
            if args.verbose:
                print("[*] Key from --key")
        elif args.dploot_key and args.local_state:
            if args.verbose:
                print("[*] Key from Local State + --dploot-key (dploot blob)...")
            blob = extract_dpapi_blob(args.local_state)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
                tf.write(blob)
                tmp_blob = tf.name
            try:
                aeskey = get_key_from_dploot_blob(tmp_blob, mk_key_line=args.dploot_key)
            finally:
                Path(tmp_blob).unlink(missing_ok=True)
            if args.verbose:
                print("[OK] Key from dploot")
            if args.dploot_key:
                user_mk_lines = [args.dploot_key.strip()]
        elif args.masterkeys and args.local_state:
            mk_lines_v10 = parse_masterkeys_file(Path(args.masterkeys).resolve())
            mk_dict_v10 = mk_lines_to_dict(mk_lines_v10) if HAS_DPAPICK3 else {}
            blob_v10 = extract_dpapi_blob(args.local_state)
            dec_v10 = dpapi_decrypt(blob_v10, mk_dict_v10) if mk_dict_v10 else None
            if dec_v10 and len(dec_v10) >= 32:
                aeskey = dec_v10[:32]
                if args.verbose:
                    print("[OK] v10 key from Local State + -m (dpapick3)")
            elif args.system_mk:
                aeskey = b'\x00' * 32
                if args.verbose:
                    print("[*] v10 key not extracted; v20 decryption will proceed")
            else:
                raise DPAPIError(
                    "v10 key could not be decrypted from Local State. "
                    "Check master keys (-m) or use --dploot-key."
                )
        elif args.system_mk:
            aeskey = b'\x00' * 32
            if args.verbose:
                print("[*] v20-only mode (no v10 key provided)")
        else:
            parser.error("Need --key, --dploot-key with -l, -m with -l, or --system-mk")

    v20_key = None
    if system_mk_lines and local_state_for_v20:
        if not user_mk_lines:
            user_mk_lines = []
        v20_key = get_v20_aes_key(
            local_state_for_v20, system_mk_lines, user_mk_lines, args.verbose,
        )
        if v20_key:
            if args.verbose:
                print("[OK] v20 AES key obtained (%d bytes)" % len(v20_key))
        else:
            print("[!] v20: key not obtained", file=sys.stderr)

    logins, v20_count = process_chromium_login_db(
        str(login_data_path), aeskey, args.verbose, v20_key=v20_key, browser="edge"
    )
    print("")
    print("[*] Decrypted logins (Microsoft Edge)")
    print("    Total: %d" % len(logins))

    decrypted_ok = sum(1 for (_, _, p, _) in logins if p)
    v20_decrypted = sum(1 for (_, _, p, v) in logins if v == "v20" and p)
    if v20_count > 0:
        if v20_key:
            print("    v20 (app-bound): %d (decrypted: %d)" % (v20_count, v20_decrypted))
        else:
            print("    v20 (app-bound, need --system-mk): %d" % v20_count)
    if decrypted_ok:
        print("    Passwords decrypted: %d" % decrypted_ok)
    elif logins and not args.verbose:
        print("    (no passwords decrypted -- run with -v for details)")

    print("")
    hdr = "  %-40s %-25s %-25s %s" % ("URL", "Login", "Password", "Ver")
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))
    for url, username, pwd, ver in logins:
        u = url if len(url) <= 40 else url[:37] + "..."
        print("  %-40s %-25s %-25s %s" % (u, username, pwd or "", ver))


if __name__ == "__main__":
    main()
