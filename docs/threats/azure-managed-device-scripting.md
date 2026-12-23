[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Managed Device Scripting

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

The following threat vector involves adversaries abusing device management capabilities 
to execute code on devices through services like Intune and Entra ID (AzureAD).

## Example Attack Scenario

An attacker who gains administrative access to AzureAD or Intune can deploy PowerShell 
or Python scripts to managed devices. For example, a compromised AzureAD account 
with device management rights could push a malicious PowerShell script to employee 
laptops using Intune, which then installs ransomware or exfiltrates sensitive data 
without user interaction.

## Attack Goals and Impact

The primary goal is to achieve **remote code execution** across a fleet of managed 
devices. Attackers may aim to:
- Steal credentials or sensitive files
- Install persistence mechanisms for future access
- Deploy ransomware, spyware, or other malware
This can lead to widespread compromise, significant data breaches, and business 
disruption, particularly because device scripting can touch many endpoints simultaneously.

## Attack Flow and Methodology

1. Use administrative capabilities (such as `microsoft.directory/devices/basic/update`) 
to push scripts to selected managed devices.
2. The scripts execute with system-level privileges if the targeting configuration 
is misused, allowing the attacker to harvest data, pivot to other internal resources, 
or further entrench their presence.
3. Attackers may cover tracks by modifying or deleting audit logs accessible through IntuneAuditLogs.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Azure::Security::Entra ID, Windows, Windows::Desktop, Mobile, Azure |
| Actors | [Enterprise] Akira, APT19, APT28, APT29, [Enterprise] APT3, APT32, APT37, [Enterprise] Dragonfly, [Enterprise] RedCurl, Rocke, Tonto Team, APT31 |
| ATT&CK | [`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter<br>[`T1021`](https://attack.mitre.org/techniques/T1021) Remote Services<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries obtain elevated access within AzureAD or Intune; often
via credential theft, privilege escalation, or social engineering.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Persistence with Azure<br>Automanage Machine<br>Configuration +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Cloud IAM role assumption<br>+3"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Elevation of privilege<br>Information Disclosure | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Mobile | Mobile operating systems (Android, iOS) |
| Azure | Microsoft Azure cloud platform |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Akira](https://attack.mitre.org/groups/G1024)<br>*also GOLD SAHARA, PUNK SPIDER, Howling Scorpius* | `att&ck::G1024` | att&ck | [Akira](https://attack.mitre.org/groups/G1024) is a ransomware variant and ransomware deployment entity active since at least March 2023. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] APT3](https://attack.mitre.org/groups/G0022)<br>*also Gothic Panda, Pirpi, UPS Team, Buckeye and 2 more* | `att&ck::G0022` | att&ck | [APT3](https://attack.mitre.org/groups/G0022) is a China-based threat group that researchers have attributed to China's Ministry of State Security. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| [[Enterprise] RedCurl](https://attack.mitre.org/groups/G1039) | `att&ck::G1039` | att&ck | [RedCurl](https://attack.mitre.org/groups/G1039) is a threat actor active since 2018 notable for corporate espionage targeting a variety of locations, including Ukraine, Canada and the United Kingdom, and a variety of industries… |
| Rocke | `misp::53583c40-935e-11e9-b4fc-d7e217a306d2` | misp | This threat actor initially came to our attention in April 2018, leveraging both Western and Chinese Git repositories to deliver malware to honeypot systems vulnerable to an Apache Struts vulnerability. |
| Tonto Team | `misp::0ab7c8de-fc23-4793-99aa-7ee336199e26` | misp | Tonto Team is a Chinese-speaking APT group that has been active since at least 2013. |
| APT31 | `misp::6bf7e6b6-5917-45a6-9567-f0baba79768c` | misp | FireEye characterizes APT31 as an actor specialized on intellectual property theft, focusing on data and projects that make a particular organization competetive in its field. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1021`](https://attack.mitre.org/techniques/T1021) | Remote Services | Lateral Movement | *No rule* | Adversaries may use [Valid Accounts](https://attack.mitre.org/techniques/T1078) to log into a service that accepts remote connections, such as telnet, SSH, and VNC. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Managed Device Scripting
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr22{{"Azure - Gather Application<br>Information"}}
        thr23{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr25{{"Spearphishing Link"}}
        thr26{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr11{{"Azure - App registration<br>persistence"}}
        thr18{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr15{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr8{{"Cloud IAM role assumption"}}
        thr10{{"Azure AD Connect abuse"}}
        thr20{{"Azure app registration -<br>privilege escalation"}}
        thr21{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr1{{"Azure - Managed Device<br>Scripting"}}
        thr5{{"Code execution via custom<br>script extensions in Azure"}}
        thr12{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr4{{"Azure - Valid Credentials"}}
        thr9{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr13{{"Ghost logins attempts"}}
        thr19{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr7{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr24{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr27{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr14{{"Azure - Hijack Entra ID<br>Applications"}}
        thr17{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr16{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr4 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr5
    thr1 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr7
    thr2 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr8
    thr5 -.->|"enabled"| thr2
    thr5 -.->|"enabled"| thr4
    thr4 -->|"precedes"| thr7
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr10
    thr4 -->|"precedes"| thr11
    thr4 -->|"precedes"| thr12
    thr4 -->|"precedes"| thr13
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr15
    thr4 -->|"precedes"| thr16
    thr4 -->|"precedes"| thr17
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr6
    thr19 ==>|"implemented"| thr9
    thr10 -.->|"enabled"| thr4
    thr20 -->|"precedes"| thr11
    thr20 -.->|"enabled"| thr21
    thr20 -.->|"enabled"| thr4
    thr20 -.->|"enabled"| thr22
    thr21 -->|"precedes"| thr4
    thr21 -->|"precedes"| thr22
    thr19 ==>|"implemented"| thr13
    thr22 -.->|"enabled"| thr2
    thr22 -.->|"enabled"| thr23
    thr24 -.->|"enabled"| thr22
    thr25 -->|"precedes"| thr23
    thr26 -->|"precedes"| thr23
    thr9 -->|"precedes"| thr3
    thr27 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane9 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Azure - Gather Role Information](azure-gather-role-information.md) | sequence | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `succeeds` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | sequence | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `succeeds` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `precedes` | [Code execution via custom script extensions in Azure](code-execution-via-custom-script-extensions-in-azure.md) | sequence | Adversaries must have an Azure role that grants the ability to write or deploy custom script extensions on virtual machines. |
| `precedes` | [Persistence with Azure Automanage Machine Configuration](persistence-with-azure-automanage-machine-configuration.md) | sequence | The adversary needs the owner access role on the targeted Azure subscription to apply the Azure Policy and grant permissions for the system-managed identities. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://techcommunity.microsoft.com/t5/security-compliance-and-identity/introducing-the-azure-threat-research-matrix/ba-p/3584976](https://techcommunity.microsoft.com/t5/security-compliance-and-identity/introducing-the-azure-threat-research-matrix/ba-p/3584976) |
| Public | 2 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Execution/AZT303/AZT303/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Execution/AZT303/AZT303/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4d9cc646-debc-477b-93cb-4ea74c47c02c` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-09-01` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
