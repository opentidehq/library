[Catalogue](../README.md) / [Threat vectors](README.md)

# Credential manipulation on local Windows endpoint

*Threat vector · `threat::1.1` · version 4 · modified 2025-10-01 · TLP:CLEAR*

Credential manipulation on a local Windows endpoint refers to an act of
modifying, altering, or stealing sensitive information such as usernames,
passwords, and other authentication data.   

An example of credential manipulation could be the usage of a tool, for
example like Mimikatz to extract login credentials from memory or to
manipulate and modify existing credentials stored on the local system.
The threat actor could use these manipulated credentials to gain
unauthorized access to other systems or network resources.   

The threat actors abuse and some legitimate administrator tools, such as
the Microsoft Sysinternals tool: ProcDump or Task Manager to dump lsass.exe
process memory and to collect credentials. This approach is common and
known as "living-off-the-land", which means usage of legit native Windows
tools in order to avoid possible detection.   

Threat actors can gather, modify or delete credentials on the local Windows
system also by using Windows Explorer manually or with scrips to access
local files that may store user's or system credentials. For example
Keepass or other local databases which contain passwords.   

Examples:   

Threat actors are using Mimikatz LSADUMP Module to collect SAM registry
hashes.   

lsadump::sam   

Or to extract credentials from LSASS Dump files. 
Mimikatz module lsass.exe dumps credentials in a more stealthy mode.
The lsass.exe process manages many user credential secrets and can be
associated with credential theft behavior.   

sekurlsa::minidump lsass.dmp
log lsass.txt
sekurlsa::logonPasswords   

For extracting of Domain Controller cached credentials is used LSADUMP module:
lsadump::cache   

Locally, the threat actors can run sekurlsa Mimikatz module to obtain logon
credentials:   

sekurlsa::Minidump lsassdump.dmp
sekurlsa::logonPasswords   

Built-in Windows tools such as comsvcs.dll can also be used:   

rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump PID lsass.dmp full   

There are variety of different tools that the threat actors use for
memory dump, for example:   

- Taskmgr.exe
- ProcDump
- ProcessExplorer.exe
- Process Hacker
- SQLDumper
- PowerSploit – Out-MiniDump
- VM Memory Dump Files
- Hibernation Files

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Active Directory, Windows::Desktop, Remote Access, Microsoft::System Center, Web Servers |
| Actors | [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] MuddyWater, MuddyWater, [Enterprise] Mustang Panda, RedDelta, [Enterprise] Fox Kitten, Fox Kitten |
| ATT&CK | [`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1003.001`](https://attack.mitre.org/techniques/T1003/001) OS Credential Dumping: LSASS Memory<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor is using already compromised Windows endpoint.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation<br>NTLM credentials dumping<br>via SMB connection"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +2"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact"])
        kc18(["Objectives"])
    end
    kc1 --> kc2
    kc2 --> kc3
    kc3 --> kc4
    kc4 --> kc5
    kc5 --> kc6
    kc6 --> kc7
    kc7 --> kc8
    kc9 --> kc10
    kc10 --> kc11
    kc11 --> kc12
    kc12 --> kc13
    kc13 --> kc14
    kc15 --> kc16
    kc16 --> kc17
    kc17 --> kc18
    lane1 --> lane2 --> lane3
    classDef phase fill:#f9fafb,stroke:#d0d5dd,color:#475467
    classDef focus stroke-width:3px
    class kc1,kc2,kc3,kc4,kc5,kc6,kc7,kc8,kc9,kc10,kc11,kc12,kc13,kc14,kc15,kc16,kc17,kc18 phase
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc7,kc11,kc12,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| Fox Kitten | `misp::bfb0bc20-5bdf-47ff-b07f-dbd9a3cb9772` | misp | PIONEER KITTEN is an Iran-based adversary that has been active since at least 2017 and has a suspected nexus to the Iranian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) | OS Credential Dumping: LSASS Memory | Credential Access | *No rule* | Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Credential manipulation on local Windows endpoint
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr16{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr8{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr9{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr10{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr12{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr13{{"PowerShell usage for<br>credential manipulation"}}
        thr14{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr1{{"Credential manipulation on<br>local Windows endpoint"}}
        thr2{{"ProcDump cookie<br>exfiltration"}}
        thr3{{"Pass-the-cookie Attack"}}
        thr4{{"Retrieve browser cookie<br>with Python"}}
        thr5{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr6{{"MFA Bypass Techniques"}}
        thr11{{"Mimikatz execution on<br>compromised endpoint"}}
        thr15{{"Manipulation of<br>credentials stored in<br>LSASS"}}
    end
    subgraph lane6["Lateral Movement"]
        thr7{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 ==>|"implemented"| thr2
    thr1 -->|"precedes"| thr4
    thr3 ==>|"implemented"| thr4
    thr5 -->|"precedes"| thr3
    thr6 ==>|"implemented"| thr3
    thr6 ==>|"implemented"| thr5
    thr7 -->|"precedes"| thr1
    thr8 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr1
    thr10 -->|"precedes"| thr1
    thr11 ==>|"implemented"| thr1
    thr12 ==>|"implemented"| thr1
    thr13 ==>|"implemented"| thr1
    thr14 ==>|"implemented"| thr1
    thr1 -->|"precedes"| thr15
    thr16 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Pass-the-hash on SMB network shares](pass-the-hash-on-smb-network-shares.md) | sequence | In a Pass-the-Hash attack (PtH), Attackers may use offensive tools to load the NTLM hash and try to connect to SMB network shares that are... |
| `succeeds` | [Pass the ticket using Kerberos ticket](pass-the-ticket-using-kerberos-ticket.md) | sequence | Pass-the-Ticket using Kerberos tickets is an advanced method wherein threat actors illicitly extract and exploit Kerberos tickets to gain unauthorized... |
| `succeeds` | [Pass the hash using impersonation within an existing process](pass-the-hash-using-impersonation-within-an-existing-process.md) | sequence | Adversaries may use a particular flavor of pass the hash - to leverage an acquired handle (hash) on NT AUTHORITY\SYSTEM access token to spawn a new ... |
| `succeeds` | [Pass the hash attack to elevate privileges](pass-the-hash-attack-to-elevate-privileges.md) | sequence | Elevating privileges on Windows to System allows a threat actor (or sysadmin) to do things that are not possible without SYSTEM/root privileges. |
| `implements` | [Mimikatz execution on compromised endpoint](mimikatz-execution-on-compromised-endpoint.md) | atomicity | Mimikatz is a very versatile tool that comes with a lot of options and capabilities. Detection of known Atomic IOCs of the mimikatz tool itself or... |
| `implements` | [Using a Windows command prompt for credential manipulation](using-a-windows-command-prompt-for-credential-manipulation.md) | atomicity | Threat actors may use Windows commad prompt commands to search for, access in order to manipulate (create, modify, delete, read) user's credentials... |
| `implements` | [PowerShell usage for credential manipulation](powershell-usage-for-credential-manipulation.md) | atomicity | Threat actors are using different methods to manipulate user's credentials. One example of credential manipulation is by using PowerShell commands or ... |
| `implements` | [Script execution on Windows for credential manipulation](script-execution-on-windows-for-credential-manipulation.md) | atomicity | One example of script execution for credential manipulation is the use of a Python or other type of script to access and read/change a user's credential... |
| `precedes` | [Manipulation of credentials stored in LSASS](manipulation-of-credentials-stored-in-lsass.md) | sequence | Credentials can be stored in the Local Security Authority Subsystem Service (LSASS) process in memory for use by the account. LSASS stores credentials... |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://support.microsoft.com/en-us/windows/accessing-credential-manager-1b5c916a-6a16-889f-8581-fc16e8165ac0](https://support.microsoft.com/en-us/windows/accessing-credential-manager-1b5c916a-6a16-889f-8581-fc16e8165ac0) |
| Public | 2 | [https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/credentials-processes-in-windows-authentication) |
| Public | 3 | [https://www.pwndefend.com/2021/08/07/dumping-credentails-with-mimikatz-and-passing-the-hash-pth/](https://www.pwndefend.com/2021/08/07/dumping-credentails-with-mimikatz-and-passing-the-hash-pth/) |
| Public | 4 | [https://www.microsoft.com/en-us/security/blog/2019/05/09/detecting-credential-theft-through-memory-access-modelling-with-microsoft-defender-atp/](https://www.microsoft.com/en-us/security/blog/2019/05/09/detecting-credential-theft-through-memory-access-modelling-with-microsoft-defender-atp/) |
| Public | 5 | [https://www.microsoft.com/en-us/security/blog/2018/09/27/out-of-sight-but-not-invisible-defeating-fileless-malware-with-behavior-monitoring-amsi-and-next-gen-av/](https://www.microsoft.com/en-us/security/blog/2018/09/27/out-of-sight-but-not-invisible-defeating-fileless-malware-with-behavior-monitoring-amsi-and-next-gen-av/) |
| Public | 6 | [https://www.whiteoaksecurity.com/blog/attacks-defenses-dumping-lsass-no-mimikatz/](https://www.whiteoaksecurity.com/blog/attacks-defenses-dumping-lsass-no-mimikatz/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `ec8201d4-c135-406b-a3b5-4a070e80a2ee` |
| Schema | `threat::1.1` |
| Version | `4` |
| Created | `2023-02-02` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
