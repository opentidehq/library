[Catalogue](../README.md) / [Threat vectors](README.md)

# Manipulation of credentials stored in LSASS

*Threat vector · `threat::1.0` · version 4 · modified 2025-10-01 · TLP:CLEAR*

Credentials can be stored in the Local Security Authority Subsystem
Service (LSASS) process in memory for use by the account. LSASS stores
credentials in memory on behalf of users with active Windows sessions.
LSASS can store user or system credentials in several different ways: 
Reversibly encrypted plaintext, Kerberos Tickets, NT hashes or LM
hashes. 

The threat actors can harvest these credentials with an administrative
user or SYSTEM. Administrative accounts are used by users to carry out
tasks that require special permissions, such as installing software or
renaming a computer and they need higher administrative privileges. In
the most cases the threat actors are using different tools to manipulate
the credentials in LSASS process in memory, for example: Mimikatz, Cobalt
Strike, Impacket, Metasploit, PowerSploit, Empire, Pwdump, Dumpert and
others.

Mimikatz is a tool that allows an attacker to extract clear text passwords,
hash values, and Kerberos tickets from LSASS. The tool can be used to
retrieve password information for a user account that is currently logged
into a system, or to extract the hashes of all user accounts on a system,
which can then be used to perform offline password cracking.

By manipulating LSASS, an attacker can gain access to sensitive information,
such as passwords and other credentials, and use that information to
compromise the security of a system or network.

For example, on thetarget host threat actors can use procdump:

procdump -ma lsass.exe lsass_dump

Example for a local credential dumping from LSASS memory with Mimikatz
sekurlsa:

sekurlsa::Minidump lsassdump.dmp
sekurlsa::logonPasswords

Example for process dumping memory of lsass.exe to obtain credentials.
Threat actors are using dynamic-link libraries (DLLs) like Rundll32 to
manipulate the process in LSASS memory.

rundll32 C:\windows\system32\comsvcs.dll MiniDump lsass.dmp

OR

process == rundll32.exe
&&
command_line_includes ('MiniDump')

Example for a process that access LSASS memory:

process == ('powershell.exe' || 'taskmgr.exe' || 'rundll32.exe' || 'procdump.exe' 
|| 'procexp.exe' || [other native processes that don’t normally access LSASS]) &&
cross_process_handle_to ('lsass.exe')

Threat actors can use PowerShell scripts to request process access to
lsass.exe process (an example for access to PROCESS_ALL_ACCESS – 0x1F0FFF
process):

$Handle = [Uri].Assembly.GetType('Microsoft.Win32.NativeMethods')::OpenProcess(0x1F0FFF, $False, (Get-Process lsass).Id)

If the key value pair in the registry for LSASS is changed to 1, this
is an indicator that the passwords are stored in cleartext in LSASS memory.

Example for a DWORD in the registry: 

HKEY_LOCAL_MACHINE/SYSTEM/CurrentControlSet/Control/SecurityProviders/WDigest/UseLogonCredentia

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Application Layer::HTTP, Remote Access, Windows::Desktop, Microsoft::System Center, Web Servers |
| Actors | [Enterprise] APT28, APT28, [Enterprise] FIN6, FIN6, [Enterprise] Leviathan, APT40, [Enterprise] Fox Kitten, Fox Kitten, [Enterprise] MuddyWater, MuddyWater |
| ATT&CK | [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) OS Credential Dumping: LSASS Memory<br>[`T1218.011`](https://attack.mitre.org/techniques/T1218/011) System Binary Proxy Execution: Rundll32<br>[`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised Windows endpoint with elevated access
rights to SYSTEM user.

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
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] Leviathan](https://attack.mitre.org/groups/G0065)<br>*also MUDCARP, Kryptonite Panda, Gadolinium, BRONZE MOHAWK and 4 more* | `att&ck::G0065` | att&ck | [Leviathan](https://attack.mitre.org/groups/G0065) is a Chinese state-sponsored cyber espionage group that has been attributed to the Ministry of State Security's (MSS) Hainan State Security Department and an affiliated front company. |
| APT40 | `misp::5b4b6980-3bc7-11e8-84d6-879aaac37dd9` | misp | Leviathan is an espionage actor targeting organizations and high-value targets in defense and government. |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| Fox Kitten | `misp::bfb0bc20-5bdf-47ff-b07f-dbd9a3cb9772` | misp | PIONEER KITTEN is an Iran-based adversary that has been active since at least 2017 and has a suspected nexus to the Iranian government. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1218.011`](https://attack.mitre.org/techniques/T1218/011) | System Binary Proxy Execution: Rundll32 | Stealth | *No rule* | Adversaries may abuse rundll32.exe to proxy execution of malicious code. |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) | OS Credential Dumping: LSASS Memory | Credential Access | *No rule* | Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Manipulation of credentials stored in LSASS
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr11{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr4{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr5{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr6{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr8{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr9{{"PowerShell usage for<br>credential manipulation"}}
        thr10{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr1{{"Manipulation of<br>credentials stored in<br>LSASS"}}
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr7{{"Mimikatz execution on<br>compromised endpoint"}}
    end
    subgraph lane6["Lateral Movement"]
        thr3{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 -->|"precedes"| thr2
    thr7 ==>|"implemented"| thr2
    thr8 ==>|"implemented"| thr2
    thr9 ==>|"implemented"| thr2
    thr10 ==>|"implemented"| thr2
    thr11 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/hh994565(v=ws.11)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/hh994565%28v=ws.11%29) |
| Public | 2 | [https://www.volexity.com/blog/2021/03/02/active-exploitation-of-microsoft-exchange-zero-day-vulnerabilities/](https://www.volexity.com/blog/2021/03/02/active-exploitation-of-microsoft-exchange-zero-day-vulnerabilities/) |
| Public | 3 | [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32) |
| Public | 4 | [https://www.sentinelone.com/cybersecurity-101/mimikatz/](https://www.sentinelone.com/cybersecurity-101/mimikatz/) |
| Public | 5 | [https://learn.microsoft.com/id-id/sysinternals/downloads/procdump](https://learn.microsoft.com/id-id/sysinternals/downloads/procdump) |
| Public | 6 | [https://www.deepinstinct.com/blog/lsass-memory-dumps-are-stealthier-than-ever-before](https://www.deepinstinct.com/blog/lsass-memory-dumps-are-stealthier-than-ever-before) |
| Public | 7 | [https://www.reliaquest.com/i/blog/credential-dumping-part-1-a-closer-look-at-vulnerabilities-with-windows-authentication-and-credential-management/](https://www.reliaquest.com/i/blog/credential-dumping-part-1-a-closer-look-at-vulnerabilities-with-windows-authentication-and-credential-management/) |
| Public | 8 | [https://www.eideon.com/2017-09-09-THL01-Mimikatz/](https://www.eideon.com/2017-09-09-THL01-Mimikatz/) |
| Public | 9 | [https://redcanary.com/threat-detection-report/techniques/lsass-memory/](https://redcanary.com/threat-detection-report/techniques/lsass-memory/) |
| Public | 10 | [https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=90010](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventid=90010) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2d0beed6-6520-4114-be1f-24067628e93c` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2023-01-31` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
