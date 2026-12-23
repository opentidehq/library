[Catalogue](../README.md) / [Threat vectors](README.md)

# AppLocker bypass using writable folders

*Threat vector · `threat::1.0` · version 1 · modified 2025-07-15 · TLP:CLEAR*

AppLocker bypass using writable folders is a technique where an attacker
exploits the fact that AppLocker only checks the executable file's path,
not the path of the folder containing the executable. By placing a malicious
executable in a writable folder that is not restricted by AppLocker, an
attacker can bypass AppLocker controls.  

AppLocker uses a set of rules to determine which applications are allowed
to run. These rules are based on factors like the application's path,
publisher, and hash. If a threat actor can write to a folder that is allowed
by AppLocker, they can potentially bypass the restrictions.  

### Examples for AppLocker writable folders

The list below includes some of the folders in Windows where a standard user
have write permissions by default. These permissions can be used by threat
actors and let them to bypass AppLocker Windows whitelisting functionality.
For more information please check ref [1], [2].  

- `C:\Windows\Tasks` - Windows Tasks directory, writable by the "Users" group
- `C:\Windows\Temp`  - Temporary Files
- `C:\Windows\tracing`
- `C:\Windows\Registration\CRMLog`
- `C:\Windows\System32\FxsTmp`
- `C:\Windows\System32\com\dmp`
- `C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys`
- `C:\Windows\System32\spool\PRINTERS`
- `C:\Windows\System32\spool\SERVERS`
- `C:\Windows\System32\spool\drivers\color`
- `C:\Windows\System32\Tasks\Microsoft\Windows\SyncCenter`
- `C:\Windows\System32\Tasks_Migrated`
   (after peforming a version upgrade of Windows 10)
- `C:\Windows\SysWOW64\FxsTmp`
- `C:\Windows\SysWOW64\com\dmp`
- `C:\Windows\SysWOW64\Tasks\Microsoft\Windows\SyncCenter`
- `C:\Windows\SysWOW64\Tasks\Microsoft\Windows\PLA\System`

Additional ref [3], [4]:

- `%APPDATA%`                        # Application Data / Roaming User Data
- `%LOCALAPPDATA%`                   # Local Application Data / Local User Data
- `%USERPROFILE%\Desktop`            # User's Desktop): Desktop
- `%USERPROFILE%\AppData\Local\Temp` # Local Low, this is a subfolder of %LOCALAPPDATA%

### Other possible writable folders in AppLocker

There are some other possible writable folders in `C:\WINDOWS` where a
standard Windows user may have write permissions by default. For example,
'accesschk.exe' from Sysinternals Suite can be used to find folders that
are writable and can be leveraged. Furthermore, 'icacls.exe' can be used to
determine if we also have execute rights within the targeted folder.

Different threat actors are actively exploiting this AppLocker bypass
technique to deploy malware, execute malicious code, and gain persistence
on compromised systems.

### Example

Lenovo devices include a file, MFGSTAT.zip, in C:\\Windows that is writable
by authenticated users. An attacker can embed a malicious payload into an
NTFS alternate data stream within this ZIP file and invoke it via a signed
Windows binary (e.g., AppVLP.exe), bypassing AppLocker rules.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Windows, Windows::Desktop, Customer Support |
| Actors | [Enterprise] Lazarus Group, Lazarus Group |
| ATT&CK | [`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs and initial access to a Windows system and user's write
permissions where AppLocker policies allow execution from common writable
directories like C:\\Windows\\Temp or Tasks.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Data Breach<br>Business disruption<br>Lose Capabilities<br>Reputational Damages | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of AppLocker bypass using writable folders
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr3{{"AppLocker enumerating<br>policy bypass"}}
        thr4{{"AppLocker bypass using<br>DLLs"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"AppLocker bypass"}}
    end
    thr1{{"AppLocker bypass using<br>writable folders"}}
    thr2 ==>|"implemented"| thr1
    thr2 ==>|"implemented"| thr3
    thr2 ==>|"implemented"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://techyrick.com/applocker-bypass-windows-privilege-escalation](https://techyrick.com/applocker-bypass-windows-privilege-escalation) |
| Public | 2 | [https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/Generic-AppLockerbypasses.md](https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/Generic-AppLockerbypasses.md) |
| Public | 3 | [https://www.windowscentral.com/software-apps/windows-11/what-is-the-appdata-folder-windows-11-app-data-storage-explained](https://www.windowscentral.com/software-apps/windows-11/what-is-the-appdata-folder-windows-11-app-data-storage-explained) |
| Public | 4 | [https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid?redirectedfrom=MSDN#roaming](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid?redirectedfrom=MSDN#roaming) |
| Public | 5 | [https://www.reddit.com/r/sysadmin/comments/dvu43i/psa_applocker_default_rules_can_be_easily_bypassed](https://www.reddit.com/r/sysadmin/comments/dvu43i/psa_applocker_default_rules_can_be_easily_bypassed) |
| Public | 6 | [https://gist.github.com/egre55/6b91444b8da8ccff65a9670a334fc05d](https://gist.github.com/egre55/6b91444b8da8ccff65a9670a334fc05d) |
| Public | 7 | [https://cybersecuritynews.com/writable-file-in-lenovos-windows-directory](https://cybersecuritynews.com/writable-file-in-lenovos-windows-directory) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `ff8c52ac-77d0-4bee-9f6d-e40fc6e0da63` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-14` |
| Modified | `2025-07-15` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
