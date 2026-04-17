#!/usr/bin/env python3
r"""
BrowserDump -- Offline DPAPI master key file decryption from dploot -export-dir output.

User keys (by password):
  python3 mk_convert.py -e ./usermasterkeys_192.168.1.50 -p 'Password123'

User keys (specific user):
  python3 mk_convert.py -e ./usermasterkeys_192.168.1.50 -p 'Password123' --user alice

User keys (DC backup key .pvk):
  python3 mk_convert.py -e ./usermasterkeys_192.168.1.50 --pvk backupkey.pvk

System keys (SYSTEM + SECURITY hives):
  python3 mk_convert.py -e ./machinemasterkeys_192.168.1.50 --system SYSTEM --security SECURITY

System keys (DPAPI_SYSTEM hex directly):
  python3 mk_convert.py -e ./machinemasterkeys_192.168.1.50 --dpapi-system 0x<machinekey_hex><userkey_hex>

Save to file:
  python3 mk_convert.py -e ./usermasterkeys_192.168.1.50 -p 'Password123' -o masterkeys.mkf
"""

import argparse
import hashlib
import os
import re
import sys
from binascii import hexlify, unhexlify
from pathlib import Path

from Cryptodome.Cipher import PKCS1_v1_5
from impacket.dpapi import (
    MasterKeyFile, MasterKey, DomainKey,
    CredHist, DPAPI_DOMAIN_RSA_MASTER_KEY,
    PVK_FILE_HDR, PRIVATE_KEY_BLOB, privatekeyblob_to_pkcs1,
    deriveKeysFromUser, deriveKeysFromUserkey,
)
from impacket.examples.secretsdump import LocalOperations, LSASecrets

SID_RE = re.compile(r"S-1-5-\d[\d-]+")
GUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def parse_masterkey_file(data: bytes):
    """Parse MasterKeyFile bytes into (MasterKey, BackupMasterKey, DomainKey)."""
    mkf = MasterKeyFile(data)
    rest = data[len(mkf):]

    mk = bkmk = dk = None
    if mkf["MasterKeyLen"] > 0:
        mk = MasterKey(rest[: mkf["MasterKeyLen"]])
        rest = rest[len(mk):]
    if mkf["BackupKeyLen"] > 0:
        bkmk = MasterKey(rest[: mkf["BackupKeyLen"]])
        rest = rest[len(bkmk):]
    if mkf["CredHistLen"] > 0:
        ch = CredHist(rest[: mkf["CredHistLen"]])
        rest = rest[len(ch):]
    if mkf["DomainKeyLen"] > 0:
        dk = DomainKey(rest[: mkf["DomainKeyLen"]])
    return mk, bkmk, dk


def full_key_to_sha1(full_key: bytes) -> str:
    """Compute SHA-1 hash of the decrypted master key material."""
    return hashlib.sha1(full_key).hexdigest()


def decrypt_with_user_password(mk, bkmk, sid: str, password: str):
    """Derive keys from user password + SID and attempt decryption."""
    key1, key2, key3 = deriveKeysFromUser(sid, password)
    for label, obj in [("MasterKey", mk), ("BackupKey", bkmk)]:
        if obj is None:
            continue
        for key in (key3, key2, key1):
            dec = obj.decrypt(key)
            if dec:
                return dec
    return None


def decrypt_with_nt_hash(mk, bkmk, sid: str, nthash: bytes):
    """Derive keys from NT hash + SID and attempt decryption."""
    derived = deriveKeysFromUserkey(sid, nthash)
    for obj in (mk, bkmk):
        if obj is None:
            continue
        for key in derived:
            dec = obj.decrypt(key)
            if dec:
                return dec
    return None


def decrypt_with_backup_key(dk, pvk_data: bytes):
    """Decrypt DomainKey using a DC backup key (.pvk)."""
    if dk is None:
        return None
    key_blob = PRIVATE_KEY_BLOB(pvk_data[len(PVK_FILE_HDR()):])
    private = privatekeyblob_to_pkcs1(key_blob)
    cipher = PKCS1_v1_5.new(private)
    dec = cipher.decrypt(dk["SecretData"][::-1], None)
    if dec:
        domain_mk = DPAPI_DOMAIN_RSA_MASTER_KEY(dec)
        return domain_mk["buffer"][: domain_mk["cbMasterKey"]]
    return None


def decrypt_with_dpapi_system_keys(mk, bkmk, machine_key: bytes, user_key: bytes, sid: str | None = None):
    """Decrypt system master key using DPAPI_SYSTEM (MachineKey / UserKey)."""
    for raw_key in (user_key, machine_key):
        for obj in (mk, bkmk):
            if obj is None:
                continue
            dec = obj.decrypt(raw_key)
            if dec:
                return dec
    if sid:
        for raw_key in (user_key, machine_key):
            derived = deriveKeysFromUserkey(sid, raw_key)
            for obj in (mk, bkmk):
                if obj is None:
                    continue
                for k in derived:
                    dec = obj.decrypt(k)
                    if dec:
                        return dec
    return None


def get_dpapi_system_from_hives(system_path: str, security_path: str):
    """Extract DPAPI_SYSTEM (MachineKey, UserKey) from registry hives."""
    dpapi_system = {}

    def callback(secret_type, secret):
        if secret.startswith("dpapi_machinekey:"):
            mk_line, uk_line = secret.split("\n")
            dpapi_system["MachineKey"] = unhexlify(mk_line.split(":")[1][2:])
            dpapi_system["UserKey"] = unhexlify(uk_line.split(":")[1][2:])

    local_ops = LocalOperations(system_path)
    boot_key = local_ops.getBootKey()
    lsa = LSASecrets(security_path, boot_key, None, isRemote=False, history=False, perSecretCallback=callback)
    lsa.dumpSecrets()

    if "MachineKey" not in dpapi_system:
        print("[!] DPAPI_SYSTEM not found in SECURITY hive", file=sys.stderr)
        sys.exit(1)
    return dpapi_system["MachineKey"], dpapi_system["UserKey"]


def enumerate_masterkey_files(export_dir: Path, user_filter: str | None = None):
    """Walk export-dir, yield (sid, guid, filepath, username) for each master key file."""
    for root, dirs, files in os.walk(export_dir):
        root_path = Path(root)
        sid_match = SID_RE.search(str(root_path))
        if not sid_match:
            continue
        sid = sid_match.group()

        parts = root_path.parts
        try:
            users_idx = [p.lower() for p in parts].index("users")
            username = parts[users_idx + 1]
        except (ValueError, IndexError):
            username = "?"

        if user_filter and username.lower() != user_filter.lower():
            continue

        for fname in files:
            if GUID_RE.match(fname):
                yield sid, fname, root_path / fname, username


def main():
    parser = argparse.ArgumentParser(
        description="Offline DPAPI master key file decryption -> {GUID}:SHA1 format (dploot-compatible)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-e", "--export-dir", required=True,
                        help="Directory from dploot -export-dir")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Save results to file (dploot format)")
    parser.add_argument("--user", metavar="NAME",
                        help="Decrypt only for the specified user")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose output (show decryption errors)")

    grp_user = parser.add_argument_group("User keys")
    grp_user.add_argument("-p", "--password", help="User password")
    grp_user.add_argument("--nthash", metavar="HEX",
                          help="User NT hash (32 hex chars, with or without 0x prefix)")
    grp_user.add_argument("--pvk", metavar="FILE",
                          help="DC backup key (.pvk file)")

    grp_sys = parser.add_argument_group("System keys")
    grp_sys.add_argument("--system", metavar="FILE",
                         help="SYSTEM registry hive")
    grp_sys.add_argument("--security", metavar="FILE",
                         help="SECURITY registry hive")
    grp_sys.add_argument("--dpapi-system", metavar="HEX",
                         help="DPAPI_SYSTEM hex: 0x<machinekey 40hex><userkey 40hex>")

    args = parser.parse_args()
    export_dir = Path(args.export_dir)
    if not export_dir.is_dir():
        print("[!] Directory not found: %s" % export_dir, file=sys.stderr)
        sys.exit(1)

    mode = None
    pvk_data = None
    nthash_bytes = None
    machine_key = user_key = None

    if args.password:
        mode = "password"
    elif args.nthash:
        mode = "nthash"
        raw = args.nthash
        if raw.startswith("0x"):
            raw = raw[2:]
        raw = raw.replace(":", "")
        if len(raw) != 32:
            print("[!] NT hash must be 32 hex characters (16 bytes), got: %d" % len(raw), file=sys.stderr)
            sys.exit(1)
        nthash_bytes = unhexlify(raw)
        print("[*] NT hash: %s" % raw)
    elif args.pvk:
        mode = "pvk"
        pvk_data = Path(args.pvk).read_bytes()
    elif args.system and args.security:
        mode = "hives"
        machine_key, user_key = get_dpapi_system_from_hives(args.system, args.security)
        print("[*] DPAPI_SYSTEM extracted from hives")
    elif args.dpapi_system:
        mode = "dpapi_hex"
        raw = args.dpapi_system
        if raw.startswith("0x"):
            raw = raw[2:]
        raw_bytes = unhexlify(raw)
        if len(raw_bytes) < 40:
            print("[!] DPAPI_SYSTEM too short (need 40 bytes: 20 machine + 20 user)", file=sys.stderr)
            sys.exit(1)
        machine_key = raw_bytes[:20]
        user_key = raw_bytes[20:40]
        print("[*] DPAPI_SYSTEM from hex: MachineKey=%s UserKey=%s" % (
            hexlify(machine_key).decode(), hexlify(user_key).decode()))
    else:
        parser.error("Specify decryption method: -p PASSWORD | --nthash HEX | --pvk FILE | --system + --security | --dpapi-system HEX")

    entries = list(enumerate_masterkey_files(export_dir, args.user))
    if not entries:
        print("[!] No master key files found in %s" % export_dir, file=sys.stderr)
        sys.exit(1)

    users_seen = {}
    for _, _, _, uname in entries:
        sid_for_user = [s for s, _, _, u in entries if u == uname]
        if sid_for_user:
            users_seen[uname] = sid_for_user[0]

    print("[*] Found master key files: %d" % len(entries))
    print("[*] Users: %d (%s)" % (
        len(users_seen),
        ", ".join(sorted(users_seen.keys())),
    ))
    print()

    results = []
    per_user = {}
    current_user = None

    for sid, guid, fpath, username in sorted(entries, key=lambda x: (x[3], x[1])):
        if username not in per_user:
            per_user[username] = {"sid": sid, "total": 0, "ok": 0, "keys": []}

        per_user[username]["total"] += 1

        if username != current_user:
            current_user = username
            print("  [%s] SID: %s" % (username, sid))

        try:
            data = fpath.read_bytes()
            mk, bkmk, dk = parse_masterkey_file(data)
        except Exception as exc:
            if args.verbose:
                print("    [-] %s: parse error: %s" % (guid, exc))
            continue

        dec = None
        if mode == "password":
            dec = decrypt_with_user_password(mk, bkmk, sid, args.password)
        elif mode == "nthash":
            dec = decrypt_with_nt_hash(mk, bkmk, sid, nthash_bytes)
        elif mode == "pvk":
            dec = decrypt_with_backup_key(dk, pvk_data)
        elif mode in ("hives", "dpapi_hex"):
            dec = decrypt_with_dpapi_system_keys(mk, bkmk, machine_key, user_key, sid)

        if dec:
            sha1 = full_key_to_sha1(dec)
            line = "{%s}:%s" % (guid, sha1)
            results.append(line)
            per_user[username]["ok"] += 1
            per_user[username]["keys"].append(line)
            print("    [+] %s -> %s" % (guid, sha1))
        else:
            if args.verbose:
                print("    [-] %s: decryption failed" % guid)

    total_ok = sum(u["ok"] for u in per_user.values())
    total_all = sum(u["total"] for u in per_user.values())

    print()
    print("=" * 60)
    print("  Results by user:")
    print("=" * 60)
    for uname in sorted(per_user):
        info = per_user[uname]
        if info["ok"] == info["total"]:
            status = "\033[92m OK \033[0m"
        elif info["ok"] > 0:
            status = "\033[93mPART\033[0m"
        else:
            status = "\033[91mNONE\033[0m"
        print("  [%s] %-25s  %d / %d  keys" % (status, uname, info["ok"], info["total"]))

    print()
    print("[*] Decrypted: %d / %d" % (total_ok, total_all))

    if results:
        print()
        print("=" * 60)
        print("  dploot format ({GUID}:SHA1):")
        print("=" * 60)
        for uname in sorted(per_user):
            info = per_user[uname]
            if not info["keys"]:
                continue
            print()
            print("  # %s (%d keys)" % (uname, info["ok"]))
            for line in info["keys"]:
                print("  " + line)

        all_lines = []
        for uname in sorted(per_user):
            all_lines.extend(per_user[uname]["keys"])

        if args.output:
            with open(args.output, "w") as f:
                for uname in sorted(per_user):
                    info = per_user[uname]
                    if not info["keys"]:
                        continue
                    f.write("# %s\n" % uname)
                    for line in info["keys"]:
                        f.write(line + "\n")
            print()
            print("[*] Saved to: %s" % args.output)


if __name__ == "__main__":
    main()
