[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Virtual Machine Scripting

*Threat vector · `threat::1.1` · version 1 · modified 2025-09-04 · TLP:CLEAR*

This threat vector refers to adversaries running scripts or commands directly 
on Azure virtual machines via built-in features, enabling malicious code execution 
and system compromise.

## Example Attack Scenario
An attacker gains access to Azure portal credentials (via phishing or leaked secrets), 
allowing privilege escalation to interact with the management plane of Azure resources. 
The attacker then uses features like **RunCommand**, **CustomScriptExtension**, 
or **Serial Console** to execute PowerShell or shell scripts directly on a targeted VM. 
For instance, leveraging **CustomScriptExtension**, the intruder injects a script 
to dump credentials, establish persistence, or exfiltrate sensitive files—all as SYSTEM user.

## Attack Goals and Impact
- The primary **goal** is to execute arbitrary commands with SYSTEM privileges, 
enabling full compromise of the VM and escalation to additional assets connected to the VM.
- **Impact** includes:
  - Data exfiltration (sensitive file theft, database dumps)
  - Persistence (deploying webshells, creating new users)
  - Lateral movement (pivoting from VM to network or cloud resources)
  - Disruption (cryptomining, ransomware deployment)
  - Evasion (disabling defenses on the VM level).

## Attack Flow and Methodology
1. The attacker identifies exposed or misconfigured Azure virtual machines, focusing 
  on accounts with management access.
2. - The attacker uses management plane operations: for example, `Microsoft.Compute/virtualMachines/runCommand/action`, 
  `Microsoft.Compute/virtualMachines/extensions/write`, or serial console access.
  - Executes malicious scripts (PowerShell, Bash) as SYSTEM.
3. - Harvests credentials, establishes persistence, or launches further attacks.
  - May leverage logging gaps to avoid detection, or clean up traces after execution.
4. - Activity can be detected via auditing specific events such as `Microsoft.Compute/virtualMachines/extensions/write` 
  or anomalous use of VM scripting features.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Azure, Windows, Linux, Azure::Compute::Virtual Machines |
| Actors | APT29, [Enterprise] Akira, APT19, APT28, APT29, [Enterprise] APT3, APT32, APT33, [Enterprise] APT38, APT39, APT41, APT42, APT5, [Enterprise] Aquatic Panda, [Enterprise] BlackByte, [Enterprise] Blue Mockingbird, [Enterprise] Chimera, Winter Vivern, Turla, Thrip |
| ATT&CK | [`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1204`](https://attack.mitre.org/techniques/T1204) User Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Through compromised account credentials or misused RBAC permissions, adversaries 
obtains sufficient access to invoke scripting features (RunCommand, extensions).

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +2"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Adversary in the Middle<br>phishing sites to bypass<br>MFA +3"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - SAS URI Generation"])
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
    class kc1,kc3,kc6,kc8,kc11,kc13,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Infrastructure Compromise | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] Akira](https://attack.mitre.org/groups/G1024)<br>*also GOLD SAHARA, PUNK SPIDER, Howling Scorpius* | `att&ck::G1024` | att&ck | [Akira](https://attack.mitre.org/groups/G1024) is a ransomware variant and ransomware deployment entity active since at least March 2023. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] APT3](https://attack.mitre.org/groups/G0022)<br>*also Gothic Panda, Pirpi, UPS Team, Buckeye and 2 more* | `att&ck::G0022` | att&ck | [APT3](https://attack.mitre.org/groups/G0022) is a China-based threat group that researchers have attributed to China's Ministry of State Security. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| APT42 | `misp::35f887ad-6709-4d0b-8e9c-6b3fa09c783f` | misp | Iranian state-sponsored cyber espionage group tasked with conducting information collection and surveillance operations against individuals and organizations of strategic interest to the Iranian government. |
| APT5 | `misp::a47b79ae-7a0c-4308-9efc-294af19cc795` | misp | We have observed one APT group, which we call APT5, particularly focused on telecommunications and technology companies. |
| [[Enterprise] Aquatic Panda](https://attack.mitre.org/groups/G0143) | `att&ck::G0143` | att&ck | [Aquatic Panda](https://attack.mitre.org/groups/G0143) is a suspected China-based threat group with a dual mission of intelligence collection and industrial espionage. |
| [[Enterprise] BlackByte](https://attack.mitre.org/groups/G1043)<br>*also Hecamede* | `att&ck::G1043` | att&ck | [BlackByte](https://attack.mitre.org/groups/G1043) is a ransomware threat actor operating since at least 2021. |
| [[Enterprise] Blue Mockingbird](https://attack.mitre.org/groups/G0108) | `att&ck::G0108` | att&ck | [Blue Mockingbird](https://attack.mitre.org/groups/G0108) is a cluster of observed activity involving Monero cryptocurrency-mining payloads in dynamic-link library (DLL) form on Windows systems. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| Winter Vivern | `misp::b7497d28-02de-4722-8b97-1fc53e1d1b68` | misp | Winter Vivern is a cyberespionage group first revealed by DomainTools in 2021. |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |
| Thrip | `misp::98be4300-a9ef-11e8-9a95-bb9221083cfc` | misp | This threat actor targets organizations in the satellite communications, telecommunications, geospatial-imaging, and defense sectors in the United States and Southeast Asia for espionage purposes. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1204`](https://attack.mitre.org/techniques/T1204) | User Execution | Execution | *No rule* | An adversary may rely upon specific actions by a user in order to gain execution. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Virtual Machine Scripting
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Azure - Storage container<br>reconnaissance"}}
        thr10{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr11{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr30{{"Spearphishing Link"}}
        thr31{{"Spearphishing Attachment"}}
        thr33{{"Malicious container image<br>deployed"}}
    end
    subgraph lane3["Persistence"]
        thr14{{"Azure - App registration<br>persistence"}}
        thr21{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr22{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr18{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr13{{"Azure AD Connect abuse"}}
        thr23{{"Azure app registration -<br>privilege escalation"}}
        thr24{{"Azure - Principal<br>Impersonation"}}
        thr29{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr1{{"Azure - Virtual Machine<br>Scripting"}}
        thr15{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr28{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr5{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr7{{"MFA Bypass Techniques"}}
        thr9{{"Azure - Valid Credentials"}}
        thr16{{"Ghost logins attempts"}}
    end
    subgraph lane8["Lateral Movement"]
        thr6{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr12{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr17{{"Azure - Hijack Entra ID<br>Applications"}}
        thr20{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane10["Impact"]
        thr2{{"Azure - SAS URI Generation"}}
    end
    thr8{{"Azure - Storage account<br>reconnaissance"}}
    thr19{{"MS 365 admin compromised<br>account"}}
    thr32{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr2 -.->|"enabled"| thr1
    thr2 ==>|"implemented"| thr3
    thr2 ==>|"implemented"| thr4
    thr5 -->|"precedes"| thr3
    thr6 -->|"precedes"| thr3
    thr7 ==>|"implemented"| thr5
    thr4 -.->|"enabled"| thr8
    thr4 -.->|"enabled"| thr9
    thr4 -.->|"enabled"| thr3
    thr4 -.->|"enabled"| thr10
    thr8 -.->|"enabled"| thr11
    thr8 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr3
    thr8 -.->|"enabled"| thr10
    thr11 -.->|"enabled"| thr8
    thr11 -.->|"enabled"| thr9
    thr11 -.->|"enabled"| thr3
    thr11 -.->|"enabled"| thr10
    thr9 -->|"precedes"| thr12
    thr9 -->|"precedes"| thr5
    thr9 -->|"precedes"| thr13
    thr9 -->|"precedes"| thr14
    thr9 -->|"precedes"| thr15
    thr9 -->|"precedes"| thr16
    thr9 -->|"precedes"| thr17
    thr9 -->|"precedes"| thr18
    thr9 -->|"precedes"| thr19
    thr9 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr21
    thr9 -->|"precedes"| thr22
    thr13 -.->|"enabled"| thr9
    thr23 -->|"precedes"| thr14
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr9
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr9
    thr24 -->|"precedes"| thr25
    thr7 ==>|"implemented"| thr16
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr10
    thr27 -.->|"enabled"| thr25
    thr26 -->|"precedes"| thr12
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr28 -.->|"enabled"| thr26
    thr28 -.->|"enabled"| thr9
    thr30 -->|"precedes"| thr10
    thr31 -->|"precedes"| thr10
    thr26 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr28
    thr1 -->|"precedes"| thr22
    thr1 -->|"precedes"| thr32
    thr1 -->|"precedes"| thr33
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33 threat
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
    style lane10 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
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
| `precedes` | [Collecting sensitive information via custom script extensions](collecting-sensitive-information-via-custom-script-extensions.md) | sequence | Attackers need to gain access to an Azure account with the Virtual Machine Contributor role (or equivalent) can use custom script extensions to execute arbitrary code as SYSTEM or root on VMs. |
| `precedes` | [Malicious container image deployed](malicious-container-image-deployed.md) | sequence | The adversary need to be able to inject malicious code into container image which will be deployed in target environment. This can be achieved by putting malicious image into public registry and tricking developer into using it, getting access into internal CI/CD pipeline, uploading modified image into internal registry or running the image directly on compromised host. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Execution/AZT301/AZT301/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Execution/AZT301/AZT301/) |
| Public | 2 | [https://stratus-red-team.cloud/attack-techniques/azure/azure.execution.vm-custom-script-extension/](https://stratus-red-team.cloud/attack-techniques/azure/azure.execution.vm-custom-script-extension/) |
| Public | 3 | [https://soroganoth.com/post/research/azure_vm_security/](https://soroganoth.com/post/research/azure_vm_security/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `3435c5fd-1069-40ee-ae79-54c672ce454d` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-09-03` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
