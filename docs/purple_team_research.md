# BrowserDump Purple Team Extension — Defensive/Blue Team Feature Research

**Date**: 2026-04-09
**Status**: Research Complete
**Scope**: Risk assessment reporting, remediation guidance, detection rules, commercial comparison

---

## 1. Risk Assessment Report Features

### 1.1 Metrics for Blue Team Reports

A Purple Team browser credential report should include these metric categories:

#### Exposure Score (Composite 0–100)

A weighted composite score reflecting overall credential risk posture:


| Component             | Weight | Calculation                                                      |
| --------------------- | ------ | ---------------------------------------------------------------- |
| Credential Volume     | 15%    | `min(100, total_stored_passwords / expected_threshold * 100)`    |
| Decryption Rate       | 20%    | `(decrypted / total) * 100` — higher = worse (easier to extract) |
| Password Reuse Rate   | 25%    | `(reused_passwords / unique_passwords) * 100`                    |
| Weak Password Rate    | 15%    | `(weak_passwords / total_decrypted) * 100`                       |
| Admin Panel Exposure  | 15%    | `min(100, admin_panel_creds * 20)` — each admin cred = 20 points |
| Lateral Movement Risk | 10%    | `min(100, lateral_creds * 15)` — VPN/RDP/SSH/cloud creds         |


**Score interpretation**:

- **0–25** (Low): Minimal stored credentials, strong hygiene
- **26–50** (Medium): Some stored credentials, limited reuse
- **51–75** (High): Significant credential exposure, reuse detected
- **76–100** (Critical): Widespread storage, heavy reuse, admin panel creds exposed

#### Password Hygiene Metrics


| Metric                    | What It Measures                                  | How to Calculate                           |
| ------------------------- | ------------------------------------------------- | ------------------------------------------ |
| **Unique Password Ratio** | % of passwords that are unique across all sites   | `unique_passwords / total_passwords * 100` |
| **Reuse Cluster Size**    | Average number of sites sharing the same password | `sum(reuse_counts) / num_reuse_groups`     |
| **Max Reuse Count**       | Worst-case single password reuse                  | `max(reuse_count)`                         |
| **Weak Password %**       | Passwords matching known-weak patterns            | `weak / total * 100`                       |
| **Short Password %**      | Passwords < 12 characters                         | Count from results                         |
| **Common Password %**     | Passwords in top-10K lists                        | Match against HaveIBeenPwned top list      |
| **Entropy Distribution**  | Password complexity histogram                     | `log2(charset^length)` per password        |
| **Browser Diversity**     | How many browsers store passwords per user        | `browsers_per_user` average                |
| **MFA-Protected Sites**   | % of sites likely requiring MFA (heuristic)       | Check URL patterns for SSO/SAML endpoints  |


#### Per-Host Risk Card

Each host should have:

- Total stored credentials
- Decryption success rate
- Browsers with saved passwords (per user)
- v20 (app-bound encryption) status — indicates Chrome 127+ hardening
- Firefox Primary Password status — protected vs. unprotected
- Yandex master password status — protected vs. unprotected
- DPAPI protection level (user-only vs. system+user)

#### Per-User Risk Profile

- Cross-site password reuse count
- Weak passwords stored
- Admin/infrastructure credentials in browser
- Internal resource credentials exposed
- Lateral movement credential pairs (VPN, RDP, SSH, cloud)

### 1.2 Finding Prioritization for Remediation

Findings should be prioritized using a risk-based triage model:


| Priority           | Category                           | Criteria                                                               | SLA      |
| ------------------ | ---------------------------------- | ---------------------------------------------------------------------- | -------- |
| **P0 — Immediate** | Admin panel credentials            | Credentials for /admin, /wp-admin, /jenkins, /grafana, Portainer, etc. | 24 hours |
| **P0 — Immediate** | Domain/infrastructure credentials  | AD credentials, VPN, cloud console (AWS/Azure/GCP)                     | 24 hours |
| **P1 — Urgent**    | Cross-environment reuse            | Same password on internal + external sites                             | 72 hours |
| **P1 — Urgent**    | Weak passwords on critical systems | Default/common passwords on admin panels                               | 72 hours |
| **P2 — High**      | Lateral movement credentials       | SSH, RDP, Citrix, internal wiki/Confluence passwords                   | 1 week   |
| **P2 — High**      | Password reuse (any)               | Same password on 3+ sites                                              | 1 week   |
| **P3 — Medium**    | Weak passwords (general)           | Common passwords, all-digit, pattern-match                             | 30 days  |
| **P3 — Medium**    | Internal resource credentials      | .local/.corp domain passwords in browser                               | 30 days  |
| **P4 — Low**       | General browser password storage   | Any password stored in browser without GPO controls                    | 90 days  |
| **P4 — Low**       | No Firefox Primary Password        | Firefox profile without master password protection                     | 90 days  |


### 1.3 Compliance Framework Mapping

#### PCI DSS 4.0


| Requirement   | Relevance to Browser-Stored Credentials                                                                                                           |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Req 8.2.1** | Unique IDs for all users — browser-stored shared passwords violate this if credentials are shared                                                 |
| **Req 8.2.4** | Password complexity: 12+ chars, mixed case, numbers, special — weak browser passwords fail this                                                   |
| **Req 8.3.1** | MFA for all access to cardholder data environment — browser-stored passwords bypass MFA intent                                                    |
| **Req 8.3.6** | Password minimum length 12 characters — measure against stored passwords                                                                          |
| **Req 8.3.9** | Password change every 90 days (if no MFA) — stale browser passwords indicate non-rotation                                                         |
| **Req 8.6.1** | Interactive login credentials for service/system accounts must be uniquely assigned — browser-stored service account passwords risk shared access |
| **Req 3.3.1** | Protect stored credential data — DPAPI encryption is the control; successful decryption proves the control is insufficient against local admin    |


**Report mapping**: For each finding, map to the specific PCI DSS requirement. Browser-stored credentials for systems handling cardholder data are a direct compliance gap.

#### SOC 2 (Trust Services Criteria)


| Criteria  | Relevance                                                                                                                           |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| **CC6.1** | Logical access controls — browser password stores bypass centralized access management                                              |
| **CC6.2** | Authentication mechanisms — stored credentials undermine authentication controls                                                    |
| **CC6.3** | Authorization enforcement — password reuse across privilege levels violates least privilege                                         |
| **CC6.6** | Encryption of data in transit and at rest — DPAPI provides at-rest encryption, but extractability demonstrates insufficient control |
| **CC7.2** | Monitor for anomalies — credential theft from browsers is a detectable event that should trigger alerts                             |


SOC 2 auditors evaluate alignment with NIST SP 800-63B. Browser-stored passwords contradict:

- Password compromise screening (stored passwords not checked against breach lists)
- Centralized credential management requirements
- Access review and deprovisioning (stored passwords persist after role changes)

#### HIPAA (Security Rule)


| Standard                  | Relevance                                                                                                      |
| ------------------------- | -------------------------------------------------------------------------------------------------------------- |
| **§164.312(a)(1)**        | Access Control — browser-stored credentials for ePHI systems bypass access controls                            |
| **§164.312(a)(2)(i)**     | Unique User Identification — shared browser-stored passwords violate unique identification                     |
| **§164.312(a)(2)(iv)**    | Encryption and Decryption — stored passwords encrypted with DPAPI; extractability is a control failure         |
| **§164.312(d)**           | Person or Entity Authentication — browser autofill bypasses authentication intent                              |
| **§164.308(a)(5)(ii)(D)** | Password Management — covered entities must have procedures for creating, changing, and safeguarding passwords |


#### NIST 800-53 Rev 5


| Control      | Relevance                                                                                              |
| ------------ | ------------------------------------------------------------------------------------------------------ |
| **IA-5**     | Authenticator Management — browser-stored passwords are unmanaged authenticators                       |
| **IA-5(1)**  | Password-based Authentication — password quality requirements can be measured against stored passwords |
| **IA-5(2)**  | PKI-based Authentication — browser passwords indicate lack of PKI/certificate-based auth adoption      |
| **IA-5(6)**  | Protection of Authenticators — DPAPI protection level vs. extractability                               |
| **IA-5(13)** | Expiration of Cached Authenticators — browser passwords never expire                                   |
| **AC-2**     | Account Management — stored passwords outside centralized identity management                          |
| **AC-7**     | Unsuccessful Logon Attempts — browser autofill may mask brute-force concerns                           |
| **SI-4**     | System Monitoring — detection of credential extraction from browsers                                   |


#### CIS Controls v8


| Control | Relevance                                                                             |
| ------- | ------------------------------------------------------------------------------------- |
| **5.2** | Use unique passwords — measurable from password reuse analysis                        |
| **5.4** | Restrict administrator privileges — admin panel creds in browser                      |
| **6.3** | Require MFA for externally-exposed applications — browser passwords indicate MFA gaps |
| **6.5** | Require MFA for remote network access — VPN/RDP creds in browser                      |
| **4.7** | Manage default accounts — default/common passwords detected                           |


### 1.4 Risk Scoring Models

#### Model A: Per-Host Credential Risk Score (CRS)

```
CRS = (V × 0.15) + (D × 0.20) + (R × 0.25) + (W × 0.15) + (A × 0.15) + (L × 0.10)

Where:
  V = min(100, stored_credential_count / 50 × 100)
  D = decryption_success_rate × 100
  R = password_reuse_rate × 100
  W = weak_password_rate × 100
  A = min(100, admin_panel_credential_count × 25)
  L = min(100, lateral_movement_credential_count × 20)
```

#### Model B: Organization-Wide Credential Exposure Index (CEI)

```
CEI = Σ(host_CRS × host_criticality_weight) / Σ(host_criticality_weight)

host_criticality_weight:
  Domain Controller = 5.0
  Server = 3.0
  Privileged workstation = 2.5
  Standard workstation = 1.0
```

#### Model C: Time-Decay Risk (for trend reporting)

```
Risk_t = CRS × decay_factor(days_since_assessment)

Where decay_factor increases risk over time:
  decay_factor(d) = 1.0 + (d / 90) × 0.5
  (Risk increases 50% after 90 days without remediation)
```

---

## 2. Remediation Guidance

### 2.1 GPO Policies to Disable Browser Password Saving

#### Google Chrome Enterprise


| Policy Name                          | Registry Path                                                           | Value           | Effect                                                 |
| ------------------------------------ | ----------------------------------------------------------------------- | --------------- | ------------------------------------------------------ |
| **PasswordManagerEnabled**           | `HKLM\SOFTWARE\Policies\Google\Chrome\PasswordManagerEnabled`           | `REG_DWORD = 0` | Disables password save prompts and manager access      |
| **PasswordManagerOnboardingEnabled** | `HKLM\SOFTWARE\Policies\Google\Chrome\PasswordManagerOnboardingEnabled` | `REG_DWORD = 0` | Suppresses onboarding flow encouraging password saving |
| **PasswordSharingEnabled**           | `HKLM\SOFTWARE\Policies\Google\Chrome\PasswordSharingEnabled`           | `REG_DWORD = 0` | Prevents password sharing between users                |
| **PasswordLeakDetectionEnabled**     | `HKLM\SOFTWARE\Policies\Google\Chrome\PasswordLeakDetectionEnabled`     | `REG_DWORD = 0` | Disable (or enable to warn users)                      |
| **AutofillAddressEnabled**           | `HKLM\SOFTWARE\Policies\Google\Chrome\AutofillAddressEnabled`           | `REG_DWORD = 0` | Disables address autofill                              |
| **AutofillCreditCardEnabled**        | `HKLM\SOFTWARE\Policies\Google\Chrome\AutofillCreditCardEnabled`        | `REG_DWORD = 0` | Disables credit card autofill                          |


**ADMX deployment**:

1. Download Chrome ADMX templates from [https://chromeenterprise.google/browser/download/](https://chromeenterprise.google/browser/download/)
2. Copy `chrome.admx` → `C:\Windows\PolicyDefinitions\`
3. Copy `chrome.adml` → `C:\Windows\PolicyDefinitions\en-US\`
4. Configure via `gpedit.msc` → Computer Configuration → Administrative Templates → Google → Google Chrome → Password manager

#### Microsoft Edge Enterprise


| Policy Name                  | Registry Path                                                    | Value           | Effect                                             |
| ---------------------------- | ---------------------------------------------------------------- | --------------- | -------------------------------------------------- |
| **PasswordManagerEnabled**   | `HKLM\SOFTWARE\Policies\Microsoft\Edge\PasswordManagerEnabled`   | `REG_DWORD = 0` | Disables password save/autofill                    |
| **PasswordGeneratorEnabled** | `HKLM\SOFTWARE\Policies\Microsoft\Edge\PasswordGeneratorEnabled` | `REG_DWORD = 0` | Disables password generator suggestions            |
| **PasswordMonitorAllowed**   | `HKLM\SOFTWARE\Policies\Microsoft\Edge\PasswordMonitorAllowed`   | `REG_DWORD = 0` | Disables breach monitoring (or enable for defense) |
| **PasswordRevealEnabled**    | `HKLM\SOFTWARE\Policies\Microsoft\Edge\PasswordRevealEnabled`    | `REG_DWORD = 0` | Disables password reveal button                    |


**ADMX deployment**: Edge ADMX templates bundled with Windows 10/11 or downloadable from [https://www.microsoft.com/en-us/edge/business/download](https://www.microsoft.com/en-us/edge/business/download). Path: `MSEdge.admx` → Administrative Templates → Microsoft Edge → Password manager and protection.

#### Mozilla Firefox Enterprise

**Method 1: policies.json** (place in Firefox install directory):

```json
{
  "policies": {
    "PasswordManagerEnabled": false,
    "OfferToSaveLogins": false,
    "OfferToSaveLoginsDefault": false,
    "DisableMasterPasswordCreation": false,
    "DisableFormHistory": true
  }
}
```

File location: `C:\Program Files\Mozilla Firefox\distribution\policies.json`

**Method 2: GPO/ADMX**:


| Policy                     | Registry Path                                                   | Value           |
| -------------------------- | --------------------------------------------------------------- | --------------- |
| **PasswordManagerEnabled** | `HKLM\SOFTWARE\Policies\Mozilla\Firefox\PasswordManagerEnabled` | `REG_DWORD = 0` |
| **OfferToSaveLogins**      | `HKLM\SOFTWARE\Policies\Mozilla\Firefox\OfferToSaveLogins`      | `REG_DWORD = 0` |


ADMX templates: [https://github.com/mozilla/policy-templates/releases](https://github.com/mozilla/policy-templates/releases)

#### Opera

Opera does not have an enterprise management suite. Mitigation options:

- Block Opera installation via AppLocker/WDAC
- Use SRP (Software Restriction Policy) to prevent execution
- Registry-based Chrome policies partially apply (Opera uses Chromium): `HKLM\SOFTWARE\Policies\Opera Software\Opera Stable\PasswordManagerEnabled = 0`

#### Yandex Browser

Yandex has limited enterprise management. Mitigation:

- Block installation via AppLocker/WDAC
- Yandex uses Chromium base; test Chrome policy registry paths under `HKLM\SOFTWARE\Policies\Yandex\YandexBrowser\`
- Primary defense: prevent installation entirely on managed endpoints

### 2.2 Enforcing Enterprise Password Managers

#### Bitwarden (GPO Deployment)

**Chrome force-install**:

```
Computer Configuration → Administrative Templates → Google Chrome → Extensions
→ Configure the list of force-installed apps and extensions
→ Add: nngceckbapebfimnlniiiahkandclblb;https://clients2.google.com/service/update2/crx
```

**Edge force-install**:

```
Computer Configuration → Administrative Templates → Microsoft Edge → Extensions
→ Control which extensions are installed silently
→ Add: jbkfoedolllekgbhcbcoahefnbanhhlh;https://edge.microsoft.com/extensionwebstorebase/v1/crx
```

**Firefox force-install** (policies.json):

```json
{
  "policies": {
    "ExtensionSettings": {
      "{446900e4-71c2-419f-a6a7-df9c091e268b}": {
        "installation_mode": "force_installed",
        "install_url": "https://addons.mozilla.org/firefox/downloads/latest/bitwarden-password-manager/latest.xpi"
      }
    }
  }
}
```

#### 1Password (GPO Deployment)

**Chrome force-install**:

```
Extension ID: aeblfdkhhhdcdjpifhhbdiojplfjncoa
URL: https://clients2.google.com/service/update2/crx
```

**Edge force-install**: Same ID via Edge extension store.

1Password also supports SCIM provisioning and custom deployment via 1Password Business.

#### Combined Policy (Disable Native + Force Enterprise PM)

The recommended GPO bundle:

1. Disable `PasswordManagerEnabled` on Chrome, Edge, Firefox
2. Force-install enterprise password manager extension on all browsers
3. Block autofill for addresses and credit cards
4. Configure the enterprise PM to auto-lock after idle timeout
5. Push a user communication explaining the change

### 2.3 LAPS Integration and Password Rotation

Browser-stored passwords that match local admin accounts should trigger:

1. **Immediate LAPS rotation**: If a local admin password is found in browser storage, rotate via LAPS immediately
2. **Detection query**: Cross-reference extracted passwords against LAPS-managed accounts
3. **Report flag**: "Local admin credential found in browser — LAPS rotation recommended"

Integration points for the tool:

- Parse extracted credentials for usernames matching `Administrator`, `admin`, local account patterns
- If password matches a known LAPS-managed account, flag as P0
- Generate PowerShell snippet for immediate rotation:

```powershell
# Force LAPS password rotation
Reset-AdmPwdPassword -ComputerName "HOSTNAME"
# Or for Windows LAPS (Server 2025+):
Reset-LapsPassword -Identity "HOSTNAME"
```

---

## 3. Monitoring/Detection Module

### 3.1 Sigma Rules for Browser Credential Theft

#### Rule 1: Browser Credential File Access by Uncommon Process

**Sigma Rule ID**: `91cb43db-302a-47e3-b3c8-7ede481e27bf`
**Source**: SigmaHQ `file_access_win_susp_process_access_browser_cred_files.yml`

```yaml
title: Suspicious File Access to Browser Credential Storage
id: 91cb43db-302a-47e3-b3c8-7ede481e27bf
status: stable
description: Detects file access to browser credential storage by non-browser processes
logsource:
    category: file_access
    product: windows
detection:
    selection_paths:
        TargetFilename|contains:
            - '\Google\Chrome\User Data\Default\Login Data'
            - '\Microsoft\Edge\User Data\Default\Login Data'
            - '\Opera Software\Opera Stable\Login Data'
            - '\Mozilla\Firefox\Profiles\'
            - '\Yandex\YandexBrowser\User Data\Default\Ya Passman Data'
    selection_files:
        TargetFilename|endswith:
            - '\Login Data'
            - '\key4.db'
            - '\logins.json'
            - '\Local State'
            - '\Ya Passman Data'
            - '\Cookies'
    filter_browsers:
        Image|endswith:
            - '\chrome.exe'
            - '\msedge.exe'
            - '\firefox.exe'
            - '\opera.exe'
            - '\browser.exe'
    condition: (selection_paths or selection_files) and not filter_browsers
level: high
tags:
    - attack.credential_access
    - attack.t1555.003
```

#### Rule 2: DPAPI Master Key Access by Uncommon Application

**Sigma Rule ID**: `46612ae6-86be-4802-bc07-39b59feb1309`
**Source**: SigmaHQ `file_access_win_susp_dpapi_master_key_access.yml`

```yaml
title: Access To Windows DPAPI Master Keys By Uncommon Applications
id: 46612ae6-86be-4802-bc07-39b59feb1309
status: stable
description: Detects file access to DPAPI master key directories by non-system processes
logsource:
    category: file_access
    product: windows
detection:
    selection:
        TargetFilename|contains:
            - '\Microsoft\Protect\S-1-5-18\'
            - '\Microsoft\Protect\S-1-5-21-'
    filter_system:
        Image|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
            - 'C:\Program Files\'
            - 'C:\Program Files (x86)\'
    condition: selection and not filter_system
level: high
tags:
    - attack.credential_access
    - attack.t1555.004
```

#### Rule 3: Potential Browser Data Stealing via Copy Commands

**Sigma Rule ID**: `47147b5b-9e17-4d76-b8d2-7bac24c1ce1b`
**Source**: SigmaHQ `proc_creation_win_susp_copy_browser_data.yml`

```yaml
title: Potential Browser Data Stealing
id: 47147b5b-9e17-4d76-b8d2-7bac24c1ce1b
status: stable
description: Detects copy commands targeting browser credential files
logsource:
    category: process_creation
    product: windows
detection:
    selection_tools:
        CommandLine|contains:
            - 'copy-item'
            - 'copy '
            - 'xcopy'
            - 'robocopy'
            - '[System.IO.File]::Copy'
            - 'esentutl'
    selection_targets:
        CommandLine|contains:
            - '\Login Data'
            - '\Local State'
            - '\key4.db'
            - '\logins.json'
            - '\Cookies'
            - '\Ya Passman Data'
    condition: selection_tools and selection_targets
level: high
tags:
    - attack.credential_access
    - attack.t1555.003
```

#### Rule 4: SMB Access to Browser Credential Paths (BrowserDump-specific)

This is a custom rule BrowserDump should generate based on what it exploited:

```yaml
title: Remote SMB Access to Browser Credential Files
id: custom-browserdump-smb-cred-access
status: experimental
description: Detects remote SMB access to browser credential file paths
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 5145
        ShareName: '\\*\C$'
        RelativeTargetName|contains:
            - '\Google\Chrome\User Data\'
            - '\Microsoft\Edge\User Data\'
            - '\Mozilla\Firefox\Profiles\'
            - '\Opera Software\Opera Stable\'
            - '\Yandex\YandexBrowser\User Data\'
        RelativeTargetName|endswith:
            - '\Login Data'
            - '\Local State'
            - '\key4.db'
            - '\logins.json'
            - '\Ya Passman Data'
    condition: selection
level: critical
tags:
    - attack.credential_access
    - attack.t1555.003
    - attack.lateral_movement
    - attack.t1021.002
```

#### Rule 5: Credential Manager Access by Uncommon Applications

**Sigma Rule ID**: `407aecb1-e762-4acf-8c7b-d087bcff3bb6`

```yaml
title: Credential Manager Access By Uncommon Applications
id: 407aecb1-e762-4acf-8c7b-d087bcff3bb6
status: stable
description: Detects suspicious processes accessing Windows Credential Manager
logsource:
    category: file_access
    product: windows
detection:
    selection:
        TargetFilename|contains:
            - '\Microsoft\Credentials\'
            - '\Microsoft\Vault\'
    filter_system:
        Image|startswith:
            - 'C:\Windows\System32\'
            - 'C:\Windows\explorer.exe'
            - 'C:\Program Files\'
    condition: selection and not filter_system
level: medium
tags:
    - attack.credential_access
    - attack.t1003
    - attack.t1555
```

### 3.2 YARA Rules for Credential Dumping Tool Detection

#### Rule 1: Generic Browser Credential Stealer

```yara
rule BrowserCredentialStealer_Generic
{
    meta:
        description = "Detects tools that access browser credential databases"
        author = "BrowserDump Detection Module"
        mitre_attack = "T1555.003"
        severity = "high"

    strings:
        $sql1 = "SELECT origin_url" ascii wide
        $sql2 = "SELECT action_url" ascii wide
        $sql3 = "FROM logins" ascii wide
        $sql4 = "password_value" ascii wide
        $sql5 = "username_value" ascii wide
        $sql6 = "select * from moz_logins" ascii wide nocase
        $sql7 = "FROM active_keys" ascii wide

        $path1 = "Login Data" ascii wide
        $path2 = "Local State" ascii wide
        $path3 = "key4.db" ascii wide
        $path4 = "logins.json" ascii wide
        $path5 = "Ya Passman Data" ascii wide

        $dpapi1 = "CryptUnprotectData" ascii wide
        $dpapi2 = "DPAPI" ascii wide
        $dpapi3 = "MasterKey" ascii wide

        $func1 = "GetOperaLoginData" ascii wide
        $func2 = "GetChromePassword" ascii wide
        $func3 = "DecryptBrowserPasswords" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            (3 of ($sql*)) or
            (2 of ($path*) and 1 of ($dpapi*)) or
            (any of ($func*))
        )
}
```

#### Rule 2: Python-Based Browser Password Extractor

```yara
rule PythonBrowserExtractor
{
    meta:
        description = "Detects Python scripts designed to extract browser passwords"
        author = "BrowserDump Detection Module"
        mitre_attack = "T1555.003"

    strings:
        $py_import1 = "from Cryptodome" ascii
        $py_import2 = "import sqlite3" ascii
        $py_import3 = "pycryptodome" ascii
        $py_import4 = "dpapick3" ascii
        $py_import5 = "from pyasn1" ascii

        $py_path1 = "Chrome\\User Data" ascii wide
        $py_path2 = "Edge\\User Data" ascii wide
        $py_path3 = "Mozilla\\Firefox\\Profiles" ascii wide
        $py_path4 = "Opera Software\\Opera Stable" ascii wide
        $py_path5 = "YandexBrowser\\User Data" ascii wide

        $py_func1 = "CryptUnprotectData" ascii
        $py_func2 = "dpapi_decrypt" ascii
        $py_func3 = "extract_dpapi_blob" ascii
        $py_func4 = "decrypt_moz_3des" ascii
        $py_func5 = "AES.new" ascii

    condition:
        (2 of ($py_import*)) and
        (2 of ($py_path*)) and
        (1 of ($py_func*))
}
```

#### Rule 3: Memory-Resident Browser Passwords

```yara
rule BrowserPasswordInMemory
{
    meta:
        description = "Detects browser passwords extracted to memory"
        author = "BrowserDump Detection Module"

    strings:
        $hdr1 = "\"url\":" ascii
        $hdr2 = "\"username\":" ascii
        $hdr3 = "\"password\":" ascii
        $hdr4 = "\"browser\":" ascii
        $hdr5 = "credentials.json" ascii wide

        $pattern1 = /https?:\/\/[^\s"]{5,}\",\s*\"username\":\s*\"[^"]+\",\s*\"password\":\s*\"[^"]+\"/

    condition:
        (4 of ($hdr*)) or $pattern1
}
```

### 3.3 SIEM Queries for DPAPI Abuse Detection

#### Elastic Security (KQL/EQL)

**Query 1: DPAPI Master Key File Access**

```kql
file where host.os.type == "windows" and
  file.path : ("*\\Microsoft\\Protect\\S-1-5-21-*", "*\\Microsoft\\Protect\\S-1-5-18\\*") and
  not process.executable : (
    "C:\\Windows\\System32\\*",
    "C:\\Windows\\SysWOW64\\*",
    "C:\\Program Files\\*",
    "C:\\Program Files (x86)\\*"
  )
```

**Query 2: Remote Access to Browser Credential Files via SMB**

```kql
event.code : "5145" and
  winlog.event_data.ShareName : "\\\\*\\C$" and
  winlog.event_data.RelativeTargetName : (
    "*Login Data*" or "*Local State*" or
    "*key4.db*" or "*logins.json*" or
    "*Ya Passman Data*"
  )
```

**Query 3: ms-PKI-DPAPIMasterKeys AD Attribute Access**

```eql
any where host.os.type == "windows" and event.code == "4662" and
  winlog.event_data.Properties : "*b3f93023-9239-4f7c-b99c-6745d87adbc2*" and
  not winlog.event_data.SubjectUserSid : "S-1-5-18" and
  not winlog.event_data.AccessMask in ("0x0", "0x100")
```

**Query 4: DPAPI CryptUnprotectData API Call Pattern**

```kql
process where event.type == "start" and
  process.pe.imports_names_hash : "*CryptUnprotectData*" and
  not process.executable : (
    "C:\\Program Files\\Google\\Chrome\\*",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\*",
    "C:\\Program Files\\Mozilla Firefox\\*"
  )
```

#### Splunk (SPL)

**Query 1: DPAPI Master Key Access**

```spl
index=sysmon sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=11 OR EventCode=15
| where match(TargetFilename, "(?i)Microsoft\\\\Protect\\\\S-1-5-")
| where NOT match(Image, "(?i)C:\\\\Windows\\\\System32")
| where NOT match(Image, "(?i)C:\\\\Program Files")
| stats count by Image, TargetFilename, Computer, User
| sort -count
```

**Query 2: SMB Access to Browser Credential Paths**

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=5145
ShareName="\\\\*\\C$"
(RelativeTargetName="*Login Data*" OR RelativeTargetName="*Local State*"
 OR RelativeTargetName="*key4.db*" OR RelativeTargetName="*logins.json*"
 OR RelativeTargetName="*Ya Passman Data*")
| stats count by src_ip, SubjectUserName, RelativeTargetName, Computer
| sort -count
```

**Query 3: Registry Access to DPAPI System Keys**

```spl
index=sysmon EventCode=13
TargetObject="*\\SOFTWARE\\Microsoft\\Cryptography\\Protect\\Providers\\*"
| where NOT match(Image, "(?i)C:\\\\Windows\\\\System32\\\\lsass.exe")
| stats count by Image, TargetObject, Computer
| sort -count
```

**Query 4: CNG SystemKey Access (Chrome v20)**

```spl
index=sysmon (EventCode=11 OR EventCode=15)
TargetFilename="*\\Google\\Chrome\\SystemKeys\\*"
| where NOT match(Image, "(?i)\\\\chrome.exe$")
| stats count by Image, TargetFilename, Computer
```

### 3.4 Detection Rule Generation Based on Exploitation Results

BrowserDump should auto-generate detection rules based on what it successfully exploited. The module would work as follows:

#### Input: Extraction results + exploitation metadata

For each successful extraction, record:

- Target host IP
- Access method (SMB with C$ share)
- Files accessed (Login Data, Local State, key4.db, etc.)
- DPAPI method used (user masterkey, system masterkey, backup key)
- CNG keys accessed (if v20)

#### Output: Tailored detection package

```
detection_rules/
├── sigma/
│   ├── smb_browser_cred_access.yml      # SMB file access rules
│   ├── dpapi_masterkey_access.yml        # DPAPI master key file access
│   ├── cng_systemkey_access.yml          # Chrome v20 CNG SystemKey access
│   └── remote_registry_dpapi.yml         # DPAPI_SYSTEM via remote registry
├── elastic/
│   ├── browser_cred_theft.ndjson         # Elastic detection rules (importable)
│   └── dashboards.ndjson                 # Elastic dashboards
├── splunk/
│   ├── browser_cred_theft.conf           # Splunk saved searches
│   └── dashboard.xml                     # Splunk dashboard
├── yara/
│   ├── browser_stealer_generic.yar       # Generic stealer detection
│   └── browserdump_artifacts.yar         # BrowserDump-specific artifacts
└── README.md                             # Deployment instructions
```

The generator should produce rules that are:

1. **Specific to the attack surface found** — if Firefox wasn't exploitable (Primary Password set), skip Firefox-specific rules
2. **Tuned to the environment** — use actual file paths observed, not generic wildcards
3. **Prioritized by exploitation success** — rules for successfully exploited vectors marked as Critical
4. **Include false-positive guidance** — list legitimate processes that access these files
5. **Include response playbooks** — what to do when the rule triggers

---

## 4. Commercial Tool Comparison

### 4.1 How Commercial Platforms Handle Browser Credential Assessment

#### Pentera

- **Credential Exposure Module**: Validates leaked credentials across AD, endpoints, and cloud
- **Approach**: Automated adversarial testing → validates which leaked credentials are actually exploitable
- **Workflow**: Discover → Validate → Prioritize (AI-driven) → Remediate (automated via Pentera Resolve)
- **Key differentiator**: Focuses on "the 1% of leaked credentials proven exploitable"
- **Browser-specific**: Tests credential extraction as part of endpoint compromise scenarios
- **Reporting**: Risk-prioritized findings with automated remediation workflows

#### AttackIQ

- **Breach and Attack Simulation (BAS)**
- **Approach**: MITRE ATT&CK-aligned continuous testing
- **Browser credential testing**: T1555.003 (Credentials from Web Browsers) scenario emulation
- **Purple Team workflow**: Joint red-blue testing with real-time feedback
- **Detection validation**: Runs the attack, then checks if SIEM/EDR detected it
- **Key differentiator**: Continuous testing, not point-in-time; measures detection coverage gaps

#### SafeBreach

- **Largest attack simulation library**: 30,000+ attack methods
- **CART (Continuous Automated Red Teaming)**: Automated red team methodology
- **Browser credential scenario**: Simulates credential extraction, validates detection
- **Workflow**: Deploy simulators → Simulate attacks → Analyze results → Prioritize → Remediate → Monitor
- **Key differentiator**: Breadth of attack simulations, continuous risk monitoring

#### Cymulate

- **Breach and Attack Simulation + Continuous Threat Exposure Management**
- **Browser testing**: Credential theft simulation as part of endpoint assessment
- **Approach**: Safe simulation with known-good indicators
- **Reporting**: Risk-based dashboards with trend analysis

### 4.2 Features an Open-Source Tool Could Replicate


| Commercial Feature            | BrowserDump Implementation                                | Difficulty                 |
| ----------------------------- | --------------------------------------------------------- | -------------------------- |
| **Risk scoring dashboard**    | HTML report with exposure score, trends                   | Medium                     |
| **MITRE ATT&CK mapping**      | Map each finding to T1555.003, T1555.004, T1021.002       | Low                        |
| **Detection validation**      | Export Sigma rules, check if SIEM has matching detections | Medium                     |
| **Automated remediation**     | Generate GPO scripts, PowerShell remediation commands     | Medium                     |
| **Compliance mapping**        | Map findings to PCI-DSS/SOC2/HIPAA/NIST controls          | Low                        |
| **Trend analysis**            | Session comparison (diff two runs)                        | Medium                     |
| **Executive summary**         | Already exists in HTML report; enhance with risk scores   | Low                        |
| **Detection rule export**     | Generate Sigma/Elastic/Splunk rules from results          | Medium                     |
| **GPO policy validation**     | Check if browser password-saving GPOs are enforced        | High (needs AD access)     |
| **Password manager adoption** | Detect if enterprise PM extensions are installed          | High (needs endpoint data) |


### 4.3 Typical Purple Team Browser Credential Assessment Workflow

```
Phase 1: Preparation (Blue Team)
├── Document current browser password GPO settings
├── Verify SIEM detection rules for T1555.003
├── Establish baseline: which hosts have browser passwords?
└── Note existing controls: LAPS, MFA, password policies

Phase 2: Execution (Red Team / BrowserDump)
├── Run BrowserDump against scope
│   └── browserdump run --scope 10.0.0.0/24 -u USER -p PASS --dc DC_IP -o report.html
├── Document: hosts compromised, credentials extracted, encryption bypassed
├── Attempt lateral movement with extracted credentials (if in scope)
└── Document detection gaps: did Blue Team see the attack?

Phase 3: Analysis (Purple Team Joint)
├── Review BrowserDump report together
│   ├── Exposure score per host
│   ├── Password reuse across environment
│   ├── Admin panel credentials found
│   └── Lateral movement paths identified
├── Check SIEM/EDR alerts
│   ├── Were SMB file accesses to browser paths detected?
│   ├── Were DPAPI master key accesses detected?
│   ├── Were credential file copies detected?
│   └── Gap analysis: what was missed?
├── Validate detection rules against BrowserDump's exported rules
└── Identify control gaps

Phase 4: Remediation (Blue Team)
├── Deploy GPO policies to disable browser password saving
├── Force-install enterprise password manager via GPO
├── Rotate compromised credentials (priority order from report)
├── Deploy/tune detection rules from BrowserDump export
├── Implement DPAPI monitoring
├── LAPS rotation for any exposed local admin passwords
└── User awareness training on password managers

Phase 5: Validation (Purple Team)
├── Re-run BrowserDump after remediation
├── Compare before/after exposure scores
├── Verify detection rules fire correctly
├── Verify GPO policies are effective
└── Document in final report with trend comparison
```

### 4.4 Proposed BrowserDump CLI Extensions for Purple Team

```bash
# Generate Blue Team report with risk scores and compliance mapping
browserdump report --input session_dir/ --format purple-team \
    --compliance pci-dss,soc2,nist-800-53 -o purple_team_report.html

# Export detection rules based on what was exploitable
browserdump detect --input session_dir/ --format sigma,elastic,splunk \
    -o detection_rules/

# Generate remediation scripts (GPO, PowerShell)
browserdump remediate --input session_dir/ --format gpo,powershell \
    -o remediation/

# Diff two sessions (before/after remediation)
browserdump diff --before session_v1/ --after session_v2/ -o trend_report.html

# Validate that GPO controls are in place (requires AD access)
browserdump audit --scope 10.0.0.0/24 -u USER -p PASS \
    --check-gpo --check-password-manager -o audit_report.html
```

---

## 5. Implementation Recommendations

### Priority Order for Implementation

1. **Risk scoring in existing HTML report** (Low effort, high value)
  - Add composite exposure score to analysis.py
  - Add per-host risk cards with color-coded scores
  - Add compliance framework mapping table
2. **Detection rule export** (Medium effort, high value)
  - New `lib/detection.py` module
  - Generate Sigma YAML from extraction results
  - Generate Elastic NDJSON and Splunk SPL
  - New `browserdump detect` subcommand
3. **Remediation guidance in report** (Low effort, medium value)
  - Add GPO policy recommendations to HTML report
  - Include specific registry paths and values
  - Generate PowerShell remediation script
4. **Session comparison / trend reporting** (Medium effort, medium value)
  - Compare credentials.json between sessions
  - Calculate score delta
  - Highlight new exposures vs. remediated ones
5. **YARA rule generation** (Low effort, niche value)
  - Generate YARA rules for detecting BrowserDump-like tools
  - Include in detection package

### Existing Code to Extend

The current `lib/analysis.py` already has:

- `detect_password_reuse()` — needs: severity classification, reuse cluster analysis
- `detect_weak_passwords()` — needs: entropy calculation, breach list matching
- `detect_admin_panels()` — needs: criticality scoring, compliance mapping
- `detect_internal_resources()` — needs: network zone classification
- `detect_lateral_movement()` — needs: attack path chaining
- `analyze_credentials()` — needs: composite risk score, per-host scoring

The current `lib/output.py` HTML template already has:

- Executive summary section — needs: risk score, compliance tags
- Findings sections — needs: priority labels, remediation steps
- Per-host cards — needs: risk score badge, detection status

---

## Appendix A: MITRE ATT&CK Mapping for BrowserDump Operations


| Technique ID | Technique Name                                   | BrowserDump Action                               |
| ------------ | ------------------------------------------------ | ------------------------------------------------ |
| T1555.003    | Credentials from Web Browsers                    | Core functionality — extract saved passwords     |
| T1555.004    | Windows Credential Manager                       | DPAPI master key extraction                      |
| T1021.002    | Remote Services: SMB/Windows Admin Shares        | SMB C$ share access for blob download            |
| T1003.004    | OS Credential Dumping: LSA Secrets               | DPAPI_SYSTEM extraction via remote registry      |
| T1003.005    | OS Credential Dumping: Cached Domain Credentials | Domain backup key retrieval                      |
| T1552.001    | Unsecured Credentials: Credentials in Files      | Browser credential databases                     |
| T1078.002    | Valid Accounts: Domain Accounts                  | Using extracted credentials for lateral movement |
| T1552.004    | Unsecured Credentials: Private Keys              | CNG SystemKeys for Chrome v20                    |


## Appendix B: Windows Event IDs to Monitor


| Event ID | Source   | Description                     | Relevance                               |
| -------- | -------- | ------------------------------- | --------------------------------------- |
| 4663     | Security | Object access attempt           | File access to credential stores        |
| 5145     | Security | Network share object access     | SMB access to browser files via C$      |
| 4662     | Security | Directory service object access | DPAPI master key AD attribute access    |
| 4688     | Security | Process creation                | Suspicious process accessing cred files |
| 1        | Sysmon   | Process creation                | Tool execution detection                |
| 11       | Sysmon   | File creation                   | Credential file copy/exfiltration       |
| 15       | Sysmon   | File stream creation            | ADS-based credential exfiltration       |
| 17/18    | Sysmon   | Pipe created/connected          | Named pipe for remote registry          |
| 13       | Sysmon   | Registry value set              | DPAPI/CNG registry access               |


