[Catalogue](../README.md) / [Threat vectors](README.md)

# Adversary in the Middle phishing sites to bypass MFA

*Threat vector · `threat::1.0` · version 5 · modified 2024-11-11 · TLP:CLEAR*

Threat actors use malicious attachments to send the users 
to redirection site, which hosts a fake MFA login page.
The MitM page completes the authentication flow by interfacing
with the legitimate IdP, and captures valid accounts

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Microsoft::Microsoft 365, Windows::Desktop |
| Actors | Storm-0829 |
| ATT&CK | [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link<br>[`T1557`](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle<br>[`T1539`](https://attack.mitre.org/techniques/T1539) Steal Web Session Cookie<br>[`T1556`](https://attack.mitre.org/techniques/T1556) Modify Authentication Process<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary needs to target companies and contacts 
to distribute the malware, it's used a massive distrigution 
technique on a random principle.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Attachment<br>+1"])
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
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>Business disruption<br>Impairement<br>Monetary Loss | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Dwelling<br>Information Disclosure<br>Elevation of privilege<br>Spoofing | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Storm-0829 | `misp::3e595289-05b8-43fc-bd88-f8650436447f` | misp | Nwgen is a group that focuses on data exfiltration and ransomware activities. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| [`T1556`](https://attack.mitre.org/techniques/T1556) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | *No rule* | Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. |
| [`T1539`](https://attack.mitre.org/techniques/T1539) | Steal Web Session Cookie | Credential Access | *No rule* | An adversary may steal web application or service session cookies and use them to gain access to web applications or Internet services as an authenticated user without needing credentials. |
| [`T1557`](https://attack.mitre.org/techniques/T1557) | Adversary-in-the-Middle | Credential Access, Collection | *No rule* | Adversaries may attempt to position themselves between two or more networked devices using an adversary-in-the-middle (AiTM) technique to support follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040)… |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Adversary in the Middle phishing sites to bypass MFA
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Resource<br>Data"}}
        thr22{{"Azure - Gather Application<br>Information"}}
        thr23{{"Azure - Gather Role<br>Information"}}
        thr24{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr19{{"Spearphishing Attachment"}}
        thr28{{"Spearphishing Link"}}
    end
    subgraph lane3["Persistence"]
        thr7{{"Azure - App registration<br>persistence"}}
        thr14{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr15{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr11{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr6{{"Azure AD Connect abuse"}}
        thr20{{"Azure app registration -<br>privilege escalation"}}
        thr21{{"Azure - Principal<br>Impersonation"}}
        thr27{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr8{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr26{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr4{{"Azure - Valid Credentials"}}
        thr9{{"Ghost logins attempts"}}
        thr16{{"Pass-the-cookie Attack"}}
        thr17{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr5{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr25{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr10{{"Azure - Hijack Entra ID<br>Applications"}}
        thr13{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr12{{"MS 365 admin compromised<br>account"}}
    thr18{{"Pass the Primary Refresh<br>Token (PRT)"}}
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr1
    thr4 -->|"precedes"| thr5
    thr4 -->|"precedes"| thr6
    thr4 -->|"precedes"| thr7
    thr4 -->|"precedes"| thr8
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr10
    thr4 -->|"precedes"| thr11
    thr4 -->|"precedes"| thr12
    thr4 -->|"precedes"| thr13
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr15
    thr1 -->|"precedes"| thr16
    thr17 ==>|"implemented"| thr16
    thr18 -->|"precedes"| thr1
    thr18 -->|"precedes"| thr19
    thr6 -.->|"enabled"| thr4
    thr20 -->|"precedes"| thr7
    thr20 -.->|"enabled"| thr21
    thr20 -.->|"enabled"| thr4
    thr20 -.->|"enabled"| thr22
    thr21 -->|"precedes"| thr4
    thr21 -->|"precedes"| thr22
    thr17 ==>|"implemented"| thr9
    thr22 -.->|"enabled"| thr23
    thr22 -.->|"enabled"| thr24
    thr25 -.->|"enabled"| thr22
    thr23 -->|"precedes"| thr5
    thr23 -->|"precedes"| thr26
    thr23 -->|"precedes"| thr27
    thr26 -.->|"enabled"| thr23
    thr26 -.->|"enabled"| thr4
    thr28 -->|"precedes"| thr24
    thr19 -->|"precedes"| thr24
    thr17 ==>|"implemented"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28 threat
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
| `implements` | [MFA Bypass Techniques](mfa-bypass-techniques.md) | atomicity | MFA bypass technique |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/](https://www.microsoft.com/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `66aafb61-9a46-4287-8b40-4785b42b77a3` |
| Schema | `threat::1.0` |
| Version | `5` |
| Created | `2022-07-13` |
| Modified | `2024-11-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
