[Catalogue](../README.md) / [Threat vectors](README.md)

# Addition of credentials to OAuth applications and service principals

*Threat vector · `threat::1.0` · version 4 · modified 2025-01-01 · TLP:CLEAR*

The actor has been observed adding credentials (x509 keys or password
credentials) to one or more legitimate OAuth Applications or Service
Principals, usually with existing Mail.Read or Mail.ReadWrite permissions,
which grants the ability to read mail content from Exchange Online via
Microsoft Graph or Outlook REST. Examples include mail archiving
applications. Permissions are usually, but not always, AppOnly.

The actor may use their administrator privileges to grant additional
permissions to the target Application or Service Principal (e.g.  Mail.Read,
Mail.ReadWrite).

| Property | Value |
| --- | --- |
| Criticality | Emergency |
| Severity | Highly significant incident |
| Kill chain | Lateral Movement |
| Surface | Azure::Security::Entra ID, Entra ID |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Emergency**. An Emergency priority incident poses an imminent threat to the provision of wide-scale critical infrastructure services, national government stability, or human lives.

**Terrain:** Adversaries need to have gained a sufficient foothold in the  on-premises environment before starting to modify Azure  Active Directory.

**Kill chain** (phase 14 of 18, stage Network Propagation): … Execution → Credential Access → **Lateral Movement** → Collection → Exfiltration …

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
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>Azure - Steal Service<br>Principal Certificate +4"])
        kc14(["Lateral Movement<br>this threat"])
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
    class kc14 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc14 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc13,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Identity Theft<br>Data Breach<br>Impairement<br>IP Loss | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Dwelling<br>Denial of Service | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Lateral Movement | Techniques that enable an adversary to horizontally access and control other remote systems. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Addition of credentials to OAuth applications and service principals
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr7{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr8{{"Azure - Gather Resource<br>Data"}}
        thr23{{"Azure - Gather Application<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr25{{"Spearphishing Link"}}
        thr26{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr10{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr13{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr4{{"Cloud IAM role assumption"}}
        thr6{{"Azure - Principal<br>Impersonation"}}
        thr12{{"Azure AD Connect abuse"}}
        thr22{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane6["Execution"]
        thr3{{"Code execution via custom<br>script extensions in Azure"}}
        thr14{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr5{{"Azure - Steal Service<br>Principal Certificate"}}
        thr9{{"Azure - Valid Credentials"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr1{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr24{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr27{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr5 -.->|"enabled"| thr1
    thr5 -.->|"enabled"| thr6
    thr5 -.->|"enabled"| thr7
    thr2 -->|"precedes"| thr5
    thr8 -->|"precedes"| thr5
    thr9 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr3
    thr5 -->|"precedes"| thr10
    thr9 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr11
    thr9 -->|"precedes"| thr12
    thr9 -->|"precedes"| thr13
    thr9 -->|"precedes"| thr14
    thr9 -->|"precedes"| thr15
    thr9 -->|"precedes"| thr16
    thr9 -->|"precedes"| thr17
    thr9 -->|"precedes"| thr18
    thr9 -->|"precedes"| thr19
    thr9 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr10
    thr3 -.->|"enabled"| thr2
    thr3 -.->|"enabled"| thr9
    thr21 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr9
    thr22 -->|"precedes"| thr13
    thr22 -.->|"enabled"| thr6
    thr22 -.->|"enabled"| thr9
    thr22 -.->|"enabled"| thr23
    thr6 -->|"precedes"| thr9
    thr6 -->|"precedes"| thr23
    thr21 ==>|"implemented"| thr15
    thr23 -.->|"enabled"| thr2
    thr23 -.->|"enabled"| thr7
    thr24 -.->|"enabled"| thr23
    thr25 -->|"precedes"| thr7
    thr26 -->|"precedes"| thr7
    thr11 -->|"precedes"| thr8
    thr27 -->|"precedes"| thr8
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
| Public | 1 | [https://msrc-blog.microsoft.com/2020/12/13/customer-guidance-on-recent-nation-state-cyber-attacks/](https://msrc-blog.microsoft.com/2020/12/13/customer-guidance-on-recent-nation-state-cyber-attacks/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `a8c7b250-a2d4-4a0d-82f8-23dc99c77d7b` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-02-21` |
| Modified | `2025-01-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
