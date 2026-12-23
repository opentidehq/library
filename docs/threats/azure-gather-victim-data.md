[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Gather Victim Data

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

The "Gather Victim Data" is a reconnaissance threat vector within the 
Azure Threat Research Matrix (ATRM). It involves an adversary accessing a user's 
personal data after compromising their account. This data may include sensitive 
information stored in Microsoft cloud services such as email, OneDrive, Teams, and 
other personal content linked to the user's Azure Active Directory account.

#### Example Attack Scenario  

- An attacker creates a malicious Azure application that requests access permissions 
to victim data like emails, OneDrive files, or Teams messages. 
- The attacker then sends a phishing email to a target user within an organization, 
tricking them to grant consent to this malicious app.
- Once the user grants access, the app obtains delegated permissions to access the 
victim's data across Microsoft 365 services.
- The attacker uses the obtained tokens or permissions to programmatically extract 
emails, files, conversations, and other personal or organizational data.
- The attacker may use this data for further phishing, reconnaissance, or lateral 
movement attacks within the Azure tenant.

#### Attack Goals and Impact  

- **Goals**: Steal sensitive business or personal information, emails, files, and 
communications to gain insights into victims, plan secondary attacks, or conduct espionage.
- Gain privileged information for later stages of attacks (e.g., lateral movement, 
credential theft, privilege escalation).
- Use stolen data for spear phishing campaigns or to impersonate trusted users internally 
or externally.
- Maintain persistence by harvesting tokens and credentials for prolonged access.
- Impact includes data breaches, intellectual property theft, regulatory compliance 
violations, reputational damage, and financial loss.

#### Attack Flow and Methodology

1. **Token Theft**: Using OAuth tokens or API calls, attacker programmatically accesses 
victim data such as emails, OneDrive files, Teams conversations.
2. **Data Collection and Exfiltration**: Captured data is collected, filtered, and 
exfiltrated for further use. This can be automated via scripts or tools like 365-Stealer.
3. **Lateral Movement / Escalation**: Using gathered intelligence, the attacker 
identifies high-value targets, escalates privileges, or moves laterally across the enterprise.
4. **Persistence and Cover-Up**: The adversary maintains presence, possibly by registering 
additional apps or accounts and attempts to remain undetected by throttling activity 
or delaying requests.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Microsoft::Microsoft 365, AWS::Storage, Email, Web Servers, Application Layer::HTTP, Entra ID |
| Actors | APT32, FIN13, [Enterprise] HEXANE, LAPSUS, [Enterprise] Magic Hound, Operation Wocao, [Enterprise] Star Blizzard, Volt Typhoon |
| ATT&CK | [`T1589`](https://attack.mitre.org/techniques/T1589) Gather Victim Identity Information<br>[`T1590`](https://attack.mitre.org/techniques/T1590) Gather Victim Network Information<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary successfully compromises a user's Azure Active Directory account credentials 
or session token through phishing, credential theft, or token theft.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - External Entity<br>Access +4"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+6"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Soft-Delete<br>Recovery +1"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc4,kc6,kc8,kc11,kc12,kc13,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Elevation of privilege | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| AWS::Storage | AWS storage services |
| Email | Email infrastructure and services |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| FIN13 | `misp::60fa684d-c738-4b77-98fb-3f6605e2bb82` | misp | Since 2017, Mandiant has been tracking FIN13, an industrious and versatile financially motivated threat actor conducting long-term intrusions in Mexico with an activity timeframe stretching back as early as 2016. |
| [[Enterprise] HEXANE](https://attack.mitre.org/groups/G1001)<br>*also Lyceum, Siamesekitten, Spirlin* | `att&ck::G1001` | att&ck | [HEXANE](https://attack.mitre.org/groups/G1001) is a cyber espionage threat group that has targeted oil & gas, telecommunications, aviation, and internet service provider organizations since at least 2017. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| [[Enterprise] Magic Hound](https://attack.mitre.org/groups/G0059)<br>*also TA453, COBALT ILLUSION, Charming Kitten, ITG18 and 4 more* | `att&ck::G0059` | att&ck | [Magic Hound](https://attack.mitre.org/groups/G0059) is an Iranian-sponsored threat group that conducts long term, resource-intensive cyber espionage operations, likely on behalf of the Islamic Revolutionary Guard Corps. |
| Operation Wocao | `misp::c432d032-ce2b-4eb8-ba87-312b2a43fb7a` | misp | Operation Wocao (我操, “Wǒ cāo”, used as “shit” or “damn”) is the name that Fox-IT uses to describe the hacking activities of a Chinese based hacking group. |
| [[Enterprise] Star Blizzard](https://attack.mitre.org/groups/G1033)<br>*also SEABORGIUM, Callisto Group, TA446, COLDRIVER* | `att&ck::G1033` | att&ck | [Star Blizzard](https://attack.mitre.org/groups/G1033) is a cyber espionage and influence group originating in Russia that has been active since at least 2019. |
| Volt Typhoon | `misp::f02679fa-5e85-4050-8eb5-c2677d93306f` | misp | [Microsoft] Volt Typhoon, a state-sponsored actor based in China that typically focuses on espionage and information gathering. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1589`](https://attack.mitre.org/techniques/T1589) | Gather Victim Identity Information | Reconnaissance | *No rule* | Adversaries may gather information about the victim's identity that can be used during targeting. |
| [`T1590`](https://attack.mitre.org/techniques/T1590) | Gather Victim Network Information | Reconnaissance | *No rule* | Adversaries may gather information about the victim's networks that can be used during targeting. |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Gather Victim Data
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Gather Victim Data"}}
        thr3{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr5{{"Azure - Gather User<br>Information"}}
        thr9{{"Azure - Port Mapping"}}
        thr10{{"Azure - Gather Resource<br>Data"}}
        thr12{{"Azure - Gather Application<br>Information"}}
        thr17{{"Azure - Key Vault<br>reconnaissance"}}
        thr18{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr19{{"Azure - Storage container<br>reconnaissance"}}
        thr40{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr22{{"Spearphishing Link"}}
        thr23{{"Spearphishing Attachment"}}
        thr25{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr27{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr26{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr2{{"Azure - External Entity<br>Access"}}
        thr14{{"Azure - App registration<br>persistence"}}
        thr24{{"Azure - Key Vault<br>persistence"}}
        thr38{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr39{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr7{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr4{{"Azure - Elevated Access<br>Toggle"}}
        thr13{{"Azure - Principal<br>Impersonation"}}
        thr15{{"Azure app registration -<br>privilege escalation"}}
        thr32{{"Azure AD Connect abuse"}}
        thr43{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr33{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr42{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr6{{"Azure - Valid Credentials"}}
        thr11{{"Azure - Service Principal<br>Secret Reveal"}}
        thr21{{"Resource Secret Reveal in<br>Azure"}}
        thr28{{"SIM-card swapping"}}
        thr29{{"MFA Bypass Techniques"}}
        thr31{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr34{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr8{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr30{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr41{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr35{{"Azure - Hijack Entra ID<br>Applications"}}
        thr37{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr16{{"Azure - Soft-Delete<br>Recovery"}}
        thr20{{"Azure - Backup Delete"}}
    end
    thr36{{"MS 365 admin compromised<br>account"}}
    thr44{{"Azure - Storage account<br>reconnaissance"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 ==>|"implemented"| thr1
    thr2 ==>|"implemented"| thr6
    thr2 <-.->|"synergize"| thr7
    thr2 <-.->|"synergize"| thr8
    thr9 -.->|"enabled"| thr1
    thr9 -.->|"enabled"| thr10
    thr9 -.->|"enabled"| thr3
    thr11 -.->|"enabled"| thr1
    thr11 -.->|"enabled"| thr3
    thr11 -.->|"enabled"| thr12
    thr11 -.->|"enabled"| thr13
    thr14 -.->|"enabled"| thr11
    thr15 -.->|"enabled"| thr11
    thr11 ==>|"implemented"| thr6
    thr16 -.->|"enabled"| thr1
    thr16 -.->|"enabled"| thr3
    thr16 -.->|"enabled"| thr10
    thr16 -.->|"enabled"| thr17
    thr16 -.->|"enabled"| thr18
    thr16 -.->|"enabled"| thr19
    thr16 ==>|"implemented"| thr6
    thr16 <-.->|"synergize"| thr20
    thr21 -.->|"enabled"| thr16
    thr22 -->|"precedes"| thr3
    thr23 -->|"precedes"| thr3
    thr5 -->|"precedes"| thr4
    thr6 -->|"precedes"| thr4
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr24
    thr25 -->|"precedes"| thr5
    thr26 -->|"precedes"| thr5
    thr27 -->|"precedes"| thr5
    thr23 ==>|"implemented"| thr25
    thr26 -->|"precedes"| thr22
    thr26 -->|"precedes"| thr23
    thr26 -->|"precedes"| thr28
    thr29 ==>|"implemented"| thr28
    thr6 -->|"precedes"| thr30
    thr6 -->|"precedes"| thr31
    thr6 -->|"precedes"| thr32
    thr6 -->|"precedes"| thr14
    thr6 -->|"precedes"| thr33
    thr6 -->|"precedes"| thr34
    thr6 -->|"precedes"| thr35
    thr6 -->|"precedes"| thr7
    thr6 -->|"precedes"| thr36
    thr6 -->|"precedes"| thr37
    thr6 -->|"precedes"| thr38
    thr6 -->|"precedes"| thr39
    thr29 ==>|"implemented"| thr31
    thr32 -.->|"enabled"| thr6
    thr15 -->|"precedes"| thr14
    thr15 -.->|"enabled"| thr13
    thr15 -.->|"enabled"| thr6
    thr15 -.->|"enabled"| thr12
    thr13 -->|"precedes"| thr6
    thr13 -->|"precedes"| thr12
    thr29 ==>|"implemented"| thr34
    thr12 -.->|"enabled"| thr40
    thr12 -.->|"enabled"| thr3
    thr41 -.->|"enabled"| thr12
    thr40 -->|"precedes"| thr30
    thr40 -->|"precedes"| thr42
    thr40 -->|"precedes"| thr43
    thr42 -.->|"enabled"| thr40
    thr42 -.->|"enabled"| thr6
    thr31 -->|"precedes"| thr10
    thr8 -->|"precedes"| thr10
    thr24 ==>|"implemented"| thr17
    thr17 -.->|"enabled"| thr6
    thr17 -.->|"enabled"| thr10
    thr18 -.->|"enabled"| thr44
    thr18 -.->|"enabled"| thr6
    thr18 -.->|"enabled"| thr10
    thr18 -.->|"enabled"| thr3
    thr44 -.->|"enabled"| thr18
    thr44 -.->|"enabled"| thr6
    thr44 -.->|"enabled"| thr10
    thr44 -.->|"enabled"| thr3
    thr19 -.->|"enabled"| thr44
    thr19 -.->|"enabled"| thr6
    thr19 -.->|"enabled"| thr10
    thr19 -.->|"enabled"| thr3
    thr20 -.->|"enabled"| thr10
    thr20 -.->|"enabled"| thr40
    thr20 -.->|"enabled"| thr5
    thr20 -.->|"enabled"| thr4
    thr21 ==>|"implemented"| thr10
    thr21 ==>|"implemented"| thr44
    thr21 ==>|"implemented"| thr17
    thr21 -.->|"enabled"| thr6
    thr21 <-.->|"synergize"| thr24
    thr1 -->|"precedes"| thr23
    thr1 -->|"precedes"| thr22
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43,thr44 threat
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
    style lane11 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `precedes` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | An adversary may access a user's personal data if their account is compromised. This includes data such as email, OneDrive, Teams, etc. |
| `precedes` | [Spearphishing Link](spearphishing-link.md) | sequence | An adversary may access a user's personal data if their account is compromised. This includes data such as email, OneDrive, Teams, etc. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/Reconnaissance/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/Reconnaissance/) |
| Public | 2 | [https://www.alteredsecurity.com/post/initial-access-attack-in-azure-understanding-and-executing-the-illicit-consent-grant-attack-in-202](https://www.alteredsecurity.com/post/initial-access-attack-in-azure-understanding-and-executing-the-illicit-consent-grant-attack-in-202) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4e7eae8e-6615-41f2-bfe1-21a04f7a6088` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-08-04` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
