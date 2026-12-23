[Catalogue](../README.md) / [Threat vectors](README.md)

# Credential file download to compromised Windows endpoint

*Threat vector · `threat::1.0` · version 1 · modified 2025-03-12 · TLP:CLEAR*

A credential file download to Windows compromised endpoint
refers to a process where an attacker downloads sensitive
credential files to this system. A threat actor usually
target to download files containing passwords, authentication
tokens, or other sensitive information. Threat actors may use
remote tools to download Windows credential files and to
extract their content if its decrypted ref [1], [2].  

### Methods used by the threat actors

Threat actors may use various methods to download credential files,
for example:

- SMB (Server Message Block) exploitation: Attackers may exploit
vulnerabilities in SMB to gain access to the compromised endpoint
and download credential files.
- PowerShell scripts: Attackers may use PowerShell scripts to
download credential files from the compromised endpoint.
- Remote Desktop Protocol (RDP): Attackers may use RDP to gain
access to the compromised endpoint and download credential files.
- Malware: Attackers may use malware to download credential files
from the compromised endpoint.
- Curl for Windows (via HTTP requests) - Adversaries could abuse
`Curl` to download files or upload data to a remote URL address
ref [2].  
- Remote Desktop PassView - this tool can access Windows credential
files via .rdp files. It's possible such file to contain user's
credentials ref [3]. 

### Known types of files which may contain user's credentials 

The following types of credential files may be downloaded by the
attackers through a compromised network:

- SAM (Security Account Manager) files: These files contain hashed
passwords for local user accounts.
- NTDS.DIT files: These files contain hashed passwords for Active
Directory user accounts.
- Credential Manager files: These files contain stored credentials
for applications and services.
- SSH key files: These files contain private SSH keys used for
authentication.  

### An example 

Threat actors can download and use the accessed credential user's
files to connect to a database further, without having to enter
login credentials each time they access the database. The database
system will authenticate their login based on the information
stored in the credential file.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Windows::Desktop, Remote Access, Database Management |
| Actors | [Enterprise] TA505, TA505, [Enterprise] Leafminer, RASPITE, [Enterprise] APT33, APT33 |
| ATT&CK | [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1555.004`](https://attack.mitre.org/techniques/T1555/004) Credentials from Password Stores: Windows Credential Manager |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised Windows endpoint.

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
| Impact | Identity Theft<br>Lose Capabilities<br>Nuisance<br>Reputational Damages | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Tampering<br>Infrastructure Compromise | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Database Management | Database management systems |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TA505](https://attack.mitre.org/groups/G0092)<br>*also Hive0065, Spandex Tempest, CHIMBORAZO* | `att&ck::G0092` | att&ck | [TA505](https://attack.mitre.org/groups/G0092) is a cyber criminal group that has been active since at least 2014. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| [[Enterprise] Leafminer](https://attack.mitre.org/groups/G0077)<br>*also Raspite* | `att&ck::G0077` | att&ck | [Leafminer](https://attack.mitre.org/groups/G0077) is an Iranian threat group that has targeted government organizations and business entities in the Middle East since at least early 2017. |
| RASPITE | `misp::2c8994ba-367c-46f6-bfb0-390c8760dd9e` | misp | Dragos has identified a new activity group targeting access operations in the electric utility sector. |
| [[Enterprise] APT33](https://attack.mitre.org/groups/G0064)<br>*also HOLMIUM, Elfin, Peach Sandstorm* | `att&ck::G0064` | att&ck | [APT33](https://attack.mitre.org/groups/G0064) is a suspected Iranian threat group that has carried out operations since at least 2013. |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |
| [`T1555.004`](https://attack.mitre.org/techniques/T1555/004) | Credentials from Password Stores: Windows Credential Manager | Credential Access | *No rule* | Adversaries may acquire credentials from the Windows Credential Manager. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://blog.bitsadmin.com/extracting-credentials-from-remote-windows-system](https://blog.bitsadmin.com/extracting-credentials-from-remote-windows-system) |
| Public | 2 | [https://www.elastic.co/guide/en/security/8.17/potential-file-transfer-via-curl-for-windows.html](https://www.elastic.co/guide/en/security/8.17/potential-file-transfer-via-curl-for-windows.html) |
| Public | 3 | [https://www.nirsoft.net/utils/remote_desktop_password.html](https://www.nirsoft.net/utils/remote_desktop_password.html) |
| Public | 4 | [https://www.digitalcitizen.life/credential-manager-where-windows-stores-passwords-other-login-details/](https://www.digitalcitizen.life/credential-manager-where-windows-stores-passwords-other-login-details/) |
| Public | 5 | [https://serverfault.com/questions/770996/where-does-credential-manager-store-credentials-on-the-file-system](https://serverfault.com/questions/770996/where-does-credential-manager-store-credentials-on-the-file-system) |
| Public | 6 | [https://www.proofpoint.com/us/blog/threat-insight/whatta-ta-ta505-ramps-activity-delivers-new-flawedgrace-variant](https://www.proofpoint.com/us/blog/threat-insight/whatta-ta-ta505-ramps-activity-delivers-new-flawedgrace-variant) |
| Public | 7 | [https://www.proofpoint.com/us/threat-insight/post/threat-actor-profile-ta505-dridex-globeimposter](https://www.proofpoint.com/us/threat-insight/post/threat-actor-profile-ta505-dridex-globeimposter) |
| Public | 8 | [https://www.mandiant.com/resources/blog/apt33-insights-into-iranian-cyber-espionage](https://www.mandiant.com/resources/blog/apt33-insights-into-iranian-cyber-espionage) |
| Public | 9 | [https://symantec-enterprise-blogs.security.com/blogs/threat-intelligence/leafminer-espionage-middle-east](https://symantec-enterprise-blogs.security.com/blogs/threat-intelligence/leafminer-espionage-middle-east) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `94b7287b-ae84-4b89-8093-63898c7475c9` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-03-12` |
| Modified | `2025-03-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
