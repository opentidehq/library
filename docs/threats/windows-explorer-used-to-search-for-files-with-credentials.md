[Catalogue](../README.md) / [Threat vectors](README.md)

# Windows explorer used to search for files with credentials

*Threat vector · `threat::1.0` · version 1 · modified 2025-03-12 · TLP:CLEAR*

Credential dumping is the process of extracting sensitive information, such
as passwords, normally in the form of a hash or a clear text content, as well
as any other secrets stored on the compromised host ref [1], [2].         

On Windows, the user's passwords and secrets can be stored in multiple
possible locations, accessible with Windows File Explorer.  

For example:

### Security Accounts Manager (SAM) database location

Location of the SAM database, contains the local users of the host as well
as the local groups: 

`%SystemRoot%/system32/config/SAM`

### Windows Security configuration file

Security config file contains LSA Secrets, for example DPAPI machine key,
account cleartext passwords for Windows services or scheduled tasks that
are configured on the host. Data Protection API (DPAPI) performs symmetric
encryption of asymmetric private keys and it's used by the operation system
to securely store passwords, encryption keys or any other type of sensitive
data ref [3], [4] and [5].        

`%SystemRoot%/system32/config/SECURITY`

### AppData local user folder

AppData in the local user folder contains cleartext passwords,
web browsers cookies and other cached browser data:  

`%SYSTEMDRIVE%\Users\<USERNAME>\AppData\Local\Microsoft\Vault\<GUID>`

### Other possible Windows explorer locations for browsing

Some other paths in Windows Explorer may contain password manager details,
for example KeePass Password Database or similar.  

Examples for paths in Windows Explorer (local locations or network shares):

- `C:\Users\Public\TempWorkingFiles\PGM\Documents\Keepass\`
- `C:\Users\vernada\AppData\Local\Microsoft\AppV\Client\Integration\{identifier_string}\Root`
- `C:\ProgramData\AppV\{identifier_string}\Root\KeePass.exe`
- `C:\Users\USERNAME\Downloads\EBSI credentials\`
- `E:\KeePass-db\`  

### Automated scripts

The threat actors are using automated scripts that can search for specific
file extentions in Windows Explorer that usually contain sensitive data as 
user and system credentials.  

#### Batch script to search for files by a name

Example:

```
@echo off
set /p search_term=Enter search term: 
for /f "delims=" %%a in ('dir /b /s *%search_term%*') do echo %%a
```

#### PowerShell script to search for files in Windows by content

Example:

```
$search_term = Read-Host "Enter search term"
Get-ChildItem -Path C:\ -Recurse | Select-String -Pattern $search_term
```

#### Known extentions for files (possible to be discovered via Windows Explorer)

Browsing through Windows Explorer, threat actors are usually looking for
file extentions of files which may contain user's credentials ref [6].  

Example for file extensions that may contain credentials:  

- Compressed (archive) files: .zip, .tar, .gz, .tgz, .rar, and others
- Java source files: .java
- Text files: .txt
- PDF documents: .pdf 
- Office file documents: .doc, .docx, .rtf, .xlsx, .pptx, .pps, .ppsm, .ppsx, .ppt
- Backup files: .bak, .old and others
- Archive files: .7z, .zip , .rar
- Database files: .kd , kdbx, mdb
- Configuration files: .config, .xml, .xsml, .xsl, .xsd, .xps, .sys
- Execution files: .exe, .cmd, .ps1
- Libraries: .dll
- Shell configuration files: .bashrc, .zshrc, .cshrc
- User AWS Folder .aws/credentials
- Other possible files that may contain credentials: csv, tmp, .ssh, .wxs

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Windows::Desktop, Remote Access, Microsoft::System Center, Web Servers, Customer Support |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT29, APT29, [Enterprise] OilRig, OilRig |
| ATT&CK | [`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1005`](https://attack.mitre.org/techniques/T1005) Data from Local System<br>[`T1552`](https://attack.mitre.org/techniques/T1552) Unsecured Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor is using an already compromised Windows endpoint.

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
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement"])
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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Tampering<br>Infrastructure Compromise<br>Information Disclosure | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Web Servers | HTTP servers and reverse proxies |
| Customer Support | Customer support and helpdesk platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] OilRig](https://attack.mitre.org/groups/G0049)<br>*also COBALT GYPSY, IRN2, APT34, Helix Kitten and 7 more* | `att&ck::G0049` | att&ck | [OilRig](https://attack.mitre.org/groups/G0049) is a suspected Iranian threat group that has targeted Middle Eastern and international victims since at least 2014. |
| OilRig | `misp::42be2a84-5a5c-4c6d-9864-3f09d75bb0ba` | misp | OilRig is an Iranian threat group operating primarily in the Middle East by targeting organizations in this region that are in a variety of different industries; however, this group has occasionally targeted organizations outside of the… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1552`](https://attack.mitre.org/techniques/T1552) | Unsecured Credentials | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search compromised systems to find and obtain insecurely stored credentials. |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |
| [`T1005`](https://attack.mitre.org/techniques/T1005) | Data from Local System | Collection | *No rule* | Adversaries may search local system sources, such as file systems, configuration files, local databases, virtual machine files, or process memory, to find files of interest and sensitive data prior to Exfiltration. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.tipsdotcom.com/how-to-search-for-files-in-windows-10.html](https://www.tipsdotcom.com/how-to-search-for-files-in-windows-10.html) |
| Public | 2 | [https://pureinfotech.com/access-network-shared-folder-windows-11](https://pureinfotech.com/access-network-shared-folder-windows-11) |
| Public | 3 | [https://woshub.com/cached-domain-logon-credentials-windows/](https://woshub.com/cached-domain-logon-credentials-windows/) |
| Public | 4 | [https://knowledge.complexsecurity.io/cryptography/dpapi](https://knowledge.complexsecurity.io/cryptography/dpapi) |
| Public | 5 | [https://www.coresecurity.com/core-labs/articles/reading-dpapi-encrypted-keys-mimikatz](https://www.coresecurity.com/core-labs/articles/reading-dpapi-encrypted-keys-mimikatz) |
| Public | 6 | [https://blog.gitguardian.com/top-10-file-extensions/](https://blog.gitguardian.com/top-10-file-extensions/) |
| Public | 7 | [https://news.softpedia.com/news/russian-apts-prefer-windows-office-internet-explorer-exploits-507051.shtml](https://news.softpedia.com/news/russian-apts-prefer-windows-office-internet-explorer-exploits-507051.shtml) |
| Public | 8 | [https://spectralops.io/blog/where-your-code-secrets-hide-filetypes](https://spectralops.io/blog/where-your-code-secrets-hide-filetypes) |
| Public | 9 | [https://www.converter365.com/blog/most-common-file-extensions-for-windows/](https://www.converter365.com/blog/most-common-file-extensions-for-windows/) |
| Public | 10 | [https://unit42.paloaltonetworks.com/behind-the-scenes-with-oilrig/](https://unit42.paloaltonetworks.com/behind-the-scenes-with-oilrig/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `78d80d14-7260-44b8-95e9-6cf3693b0024` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-03-10` |
| Modified | `2025-03-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
