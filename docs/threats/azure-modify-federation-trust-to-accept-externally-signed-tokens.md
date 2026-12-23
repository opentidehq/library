[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Modify federation trust to accept externally signed tokens

*Threat vector · `threat::1.0` · version 4 · modified 2025-01-01 · TLP:CLEAR*

Once they acquired sufficient priviledges,attackers add their own certificate as 
a trusted entity in the domain either by adding a new federation trust to 
an existing tenant or modifying the properties of an existing federation 
trust. As a result, any SAML token they create and sign will be valid for 
the identity of their choosing. This attack may be performed as an alternative
to the Golden SAML attack to gain persistent access without having to sign 
the SAML response at each access request, while needing the same amount of control 
over the ADFS server.

| Property | Value |
| --- | --- |
| Criticality | Emergency |
| Severity | National cyber emergency |
| Kill chain | Lateral Movement |
| Surface | Azure::Security::Entra ID, Active Directory::Federation Services, AWS::Security::IAM, Entra ID, Security::SAML |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1484.002`](https://attack.mitre.org/techniques/T1484/002) Domain or Tenant Policy Modification: Trust Modification |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Emergency**. An Emergency priority incident poses an imminent threat to the provision of wide-scale critical infrastructure services, national government stability, or human lives.

**Terrain:** Attackers need to have gained administrative Azure Active Directory
(Azure AD) privileges using compromised credentials

**Kill chain** (phase 14 of 18, stage Network Propagation): … Execution → Credential Access → **Lateral Movement** → Collection → Exfiltration …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound<br>+5"])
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
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+4"])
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
    class kc1,kc3,kc4,kc6,kc8,kc11,kc12,kc13,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | National cyber emergency | A cyber attack which causes sustained disruption of (inter)national essential services or affects (inter)national national security, leading to severe economic or social consequences or to loss of life. |
| Impact | Data Breach | Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Elevation of privilege<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Lateral Movement | Techniques that enable an adversary to horizontally access and control other remote systems. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Active Directory::Federation Services | Active Directory Federation Services (AD FS) |
| AWS::Security::IAM | AWS Identity and Access Management |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Security::SAML | Security Assertion Markup Language protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1484.002`](https://attack.mitre.org/techniques/T1484/002) | Domain or Tenant Policy Modification: Trust Modification | Privilege Escalation, Defense Impairment | *No rule* | Adversaries may add new domain trusts, modify the properties of existing domain trusts, or otherwise change the configuration of trust relationships between domains and tenants to evade defenses and/or elevate privileges.Trust details… |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Modify federation trust to accept externally signed tokens
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr6{{"Azure - Gather Victim Data"}}
        thr7{{"Azure - Gather User<br>Information"}}
        thr9{{"Azure - Gather Resource<br>Data"}}
        thr31{{"Azure - Gather Application<br>Information"}}
        thr32{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr11{{"Spearphishing Link"}}
        thr12{{"Spearphishing Attachment"}}
        thr15{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr17{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr16{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr2{{"Azure - External Entity<br>Access"}}
        thr13{{"Azure - App registration<br>persistence"}}
        thr14{{"Azure - Key Vault<br>persistence"}}
        thr27{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr28{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr3{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr5{{"Azure - Elevated Access<br>Toggle"}}
        thr21{{"Azure AD Connect abuse"}}
        thr29{{"Azure app registration -<br>privilege escalation"}}
        thr30{{"Azure - Principal<br>Impersonation"}}
        thr35{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr22{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr34{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr18{{"SIM-card swapping"}}
        thr19{{"MFA Bypass Techniques"}}
        thr23{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr1{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr20{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr33{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr24{{"Azure - Hijack Entra ID<br>Applications"}}
        thr26{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr25{{"MS 365 admin compromised<br>account"}}
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 ==>|"implemented"| thr8
    thr2 ==>|"implemented"| thr6
    thr1 -->|"precedes"| thr9
    thr10 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr4
    thr12 -->|"precedes"| thr4
    thr7 -->|"precedes"| thr5
    thr8 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr13
    thr5 -->|"precedes"| thr14
    thr15 -->|"precedes"| thr7
    thr16 -->|"precedes"| thr7
    thr17 -->|"precedes"| thr7
    thr12 ==>|"implemented"| thr15
    thr16 -->|"precedes"| thr11
    thr16 -->|"precedes"| thr12
    thr16 -->|"precedes"| thr18
    thr19 ==>|"implemented"| thr18
    thr8 -->|"precedes"| thr20
    thr8 -->|"precedes"| thr10
    thr8 -->|"precedes"| thr21
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr22
    thr8 -->|"precedes"| thr23
    thr8 -->|"precedes"| thr24
    thr8 -->|"precedes"| thr3
    thr8 -->|"precedes"| thr25
    thr8 -->|"precedes"| thr26
    thr8 -->|"precedes"| thr27
    thr8 -->|"precedes"| thr28
    thr19 ==>|"implemented"| thr10
    thr21 -.->|"enabled"| thr8
    thr29 -->|"precedes"| thr13
    thr29 -.->|"enabled"| thr30
    thr29 -.->|"enabled"| thr8
    thr29 -.->|"enabled"| thr31
    thr30 -->|"precedes"| thr8
    thr30 -->|"precedes"| thr31
    thr19 ==>|"implemented"| thr23
    thr31 -.->|"enabled"| thr32
    thr31 -.->|"enabled"| thr4
    thr33 -.->|"enabled"| thr31
    thr32 -->|"precedes"| thr20
    thr32 -->|"precedes"| thr34
    thr32 -->|"precedes"| thr35
    thr34 -.->|"enabled"| thr32
    thr34 -.->|"enabled"| thr8
    thr6 -->|"precedes"| thr12
    thr6 -->|"precedes"| thr11
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35 threat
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/security/blog/2020/12/28/using-microsoft-365-defender-to-coordinate-protection-against-solorigate/](https://www.microsoft.com/security/blog/2020/12/28/using-microsoft-365-defender-to-coordinate-protection-against-solorigate/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9bb31c65-8abd-48fc-afe3-8aca76109737` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-03-06` |
| Modified | `2025-01-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
