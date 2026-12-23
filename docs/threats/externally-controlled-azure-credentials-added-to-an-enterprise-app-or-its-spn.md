[Catalogue](../README.md) / [Threat vectors](README.md)

# Externally controlled Azure credentials added to an Enterprise app or its SPN

*Threat vector · `threat::1.0` · version 1 · modified 2022-11-28 · TLP:CLEAR*

Threat actors may assign valid azure credentials to an Azure Enterprise App or its SPN (service
principal). NSA writes in its advisory that the app was seen leveraged
to access emails from the Enterprise app, but the attack vector could be
used for many other types of leverage.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Lateral Movement |
| Surface | Azure::Security::Entra ID, Application Layer::HTTP, OAuth / OIDC, Development::CI/CD, Azure, Entra ID |
| ATT&CK | [`T1098.003`](https://attack.mitre.org/techniques/T1098/003) Account Manipulation: Additional Cloud Roles |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs to control highly privileged Azure credentials in
order to be able to assign Azure credentials to an Azure Enterprise app or
it's service principal

**Kill chain** (phase 14 of 18, stage Network Propagation): … Execution → Credential Access → **Lateral Movement** → Collection → Exfiltration …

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
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure app registration -<br>privilege escalation +3"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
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
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>Identity Theft<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Information Disclosure<br>Modify configuration<br>Modify data<br>Modify privileges<br>Infrastructure Compromise<br>Dwelling | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify stored data or content<br>Modify privileges or permissions<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Lateral Movement | Techniques that enable an adversary to horizontally access and control other remote systems. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Azure | Microsoft Azure cloud platform |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.003`](https://attack.mitre.org/techniques/T1098/003) | Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation | *No rule* | An adversary may add additional roles or permissions to an adversary-controlled cloud account to maintain persistent access to a tenant. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Externally controlled Azure credentials added to an Enterprise app or its SPN
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Application<br>Information"}}
        thr4{{"Azure - Gather Role<br>Information"}}
        thr5{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr23{{"Spearphishing Link"}}
        thr24{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr12{{"Azure - App registration<br>persistence"}}
        thr19{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr20{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr16{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr3{{"Azure app registration -<br>privilege escalation"}}
        thr8{{"Cloud IAM role assumption"}}
        thr11{{"Azure AD Connect abuse"}}
        thr22{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr7{{"Code execution via custom<br>script extensions in Azure"}}
        thr13{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr9{{"Azure - Valid Credentials"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr1{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr6{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
    end
    subgraph lane9["Collection"]
        thr15{{"Azure - Hijack Entra ID<br>Applications"}}
        thr18{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr17{{"MS 365 admin compromised<br>account"}}
    thr1 -.->|"enabled"| thr2
    thr3 -.->|"enabled"| thr2
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr4 -->|"precedes"| thr6
    thr4 -->|"precedes"| thr7
    thr4 -->|"precedes"| thr8
    thr7 -.->|"enabled"| thr4
    thr7 -.->|"enabled"| thr9
    thr9 -->|"precedes"| thr6
    thr9 -->|"precedes"| thr10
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
    thr21 ==>|"implemented"| thr10
    thr11 -.->|"enabled"| thr9
    thr3 -->|"precedes"| thr12
    thr3 -.->|"enabled"| thr22
    thr3 -.->|"enabled"| thr9
    thr22 -->|"precedes"| thr9
    thr22 -->|"precedes"| thr2
    thr21 ==>|"implemented"| thr14
    thr23 -->|"precedes"| thr5
    thr24 -->|"precedes"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24 threat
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
| Public | 1 | [https://www.secureworks.com/research/abusing-azure-application-credentials-to-attack-supply-chains](https://www.secureworks.com/research/abusing-azure-application-credentials-to-attack-supply-chains) |
| Public | 2 | [https://media.defense.gov/2020/Dec/17/2002554125/-1/-1/0/AUTHENTICATION_MECHANISMS_CSA_U_OO_198854_20.PDF](https://media.defense.gov/2020/Dec/17/2002554125/-1/-1/0/AUTHENTICATION_MECHANISMS_CSA_U_OO_198854_20.PDF) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `ca2751c7-8641-4fb0-a90b-30c5987015dc` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-11-28` |
| Modified | `2022-11-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
