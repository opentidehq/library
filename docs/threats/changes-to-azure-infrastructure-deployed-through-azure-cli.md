[Catalogue](../README.md) / [Threat vectors](README.md)

# Changes to Azure infrastructure deployed through Azure CLI

*Threat vector · `threat::1.0` · version 1 · modified 2022-12-22 · TLP:CLEAR*

A threat actor in control of the prerequisites may attempt to use the Azure
CLI to perform changes either to the endpoint from which the CLI is 
accessed or on remote infrastructure, user accounts, service principals, 
or configurations. 

A threat actor can only perform changes that are allowed in the scopes of
credentials, temporary credentials, or service principals that the threat 
actor has control of, barring usage of a vulnerability in Azure to allow
more than that.

| Property | Value |
| --- | --- |
| Criticality | Baseline - Negligible |
| Severity | Localised incident |
| Kill chain | Execution |
| Surface | Azure, Remote Access, AWS::Storage, Orchestration::Kubernetes, Domain Name System::DNS, Firewalls, Serverless, Entra ID, Windows::Server, Azure::Security::Key Vault, Switches, Web Servers, Database Management::MongoDB, Database Management::PostgreSQL, Routers, Azure::Compute::Virtual Machines, Windows::Desktop |
| ATT&CK | [`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Baseline - Negligible**. A Baseline–Negligible priority incident is an incident that is highly unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence. The potential for impact, however, exists and warrants additional scrutiny.

**Terrain:** A threat actor controls either privileged credentials or a service 
principal (SPN) and an endpoint from which Azure CLI can be run.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Application<br>Information +2"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +1"])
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
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>Identity Theft<br>Impairement<br>Lose Capabilities<br>Nuisance<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Increased operating costs |
| Leverage | Modify configuration | Modify configuration or services |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Remote Access | Remote access solutions (non-VPN) |
| AWS::Storage | AWS storage services |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Domain Name System::DNS | Domain Name System resolution protocol |
| Firewalls | Network firewall appliances and software |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Windows::Server | Microsoft Windows Server editions |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Switches | Network switches |
| Web Servers | HTTP servers and reverse proxies |
| Database Management::MongoDB | MongoDB NoSQL document database |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Routers | Network routers |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Changes to Azure infrastructure deployed through Azure CLI
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr20{{"Azure - Gather Application<br>Information"}}
        thr21{{"Azure - Gather Role<br>Information"}}
        thr22{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr26{{"Spearphishing Link"}}
        thr27{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Azure - App registration<br>persistence"}}
        thr12{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr13{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr16{{"Scheduled tasks to<br>maintain persistence in<br>registry"}}
    end
    subgraph lane4["Command & Control"]
        thr9{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr5{{"Azure AD Connect abuse"}}
        thr18{{"Azure app registration -<br>privilege escalation"}}
        thr19{{"Azure - Principal<br>Impersonation"}}
        thr25{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr1{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr14{{"Scheduled task<br>manipulation using Azure<br>CLI"}}
        thr15{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr24{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr2{{"Azure - Valid Credentials"}}
        thr4{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr7{{"Ghost logins attempts"}}
        thr17{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr23{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr8{{"Azure - Hijack Entra ID<br>Applications"}}
        thr11{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr10{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr7
    thr2 -->|"precedes"| thr8
    thr2 -->|"precedes"| thr9
    thr2 -->|"precedes"| thr10
    thr2 -->|"precedes"| thr11
    thr2 -->|"precedes"| thr12
    thr2 -->|"precedes"| thr13
    thr14 -->|"precedes"| thr1
    thr14 -.->|"enabled"| thr15
    thr14 <-.->|"synergize"| thr16
    thr17 ==>|"implemented"| thr4
    thr5 -.->|"enabled"| thr2
    thr18 -->|"precedes"| thr6
    thr18 -.->|"enabled"| thr19
    thr18 -.->|"enabled"| thr2
    thr18 -.->|"enabled"| thr20
    thr19 -->|"precedes"| thr2
    thr19 -->|"precedes"| thr20
    thr17 ==>|"implemented"| thr7
    thr20 -.->|"enabled"| thr21
    thr20 -.->|"enabled"| thr22
    thr23 -.->|"enabled"| thr20
    thr21 -->|"precedes"| thr3
    thr21 -->|"precedes"| thr24
    thr21 -->|"precedes"| thr25
    thr24 -.->|"enabled"| thr21
    thr24 -.->|"enabled"| thr2
    thr26 -->|"precedes"| thr22
    thr27 -->|"precedes"| thr22
    thr27 -->|"precedes"| thr16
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/cli/azure/vm/extension?view=azure-cli-latest](https://learn.microsoft.com/en-us/cli/azure/vm/extension?view=azure-cli-latest) |
| Public | 2 | [https://learn.microsoft.com/en-us/cli/azure/sentinel?view=azure-cli-latest](https://learn.microsoft.com/en-us/cli/azure/sentinel?view=azure-cli-latest) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `60c5b065-7d06-4697-850f-c2f80765f10b` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-12-22` |
| Modified | `2022-12-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
