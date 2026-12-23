[Catalogue](../README.md) / [Threat vectors](README.md)

# Ghost logins attempts

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-11 · TLP:CLEAR*

Ghost logins is a technique that exploits the fact that SaaS user accounts
often enable multiple simultaneous logins using different sign-in methods. 

Ghost logins can be used for both the initial access and persistence stages of
a cyber attack, doubling up as a defense evasion technique because of low login
method visibility.

For initial access, the technique exploits the fact that local and SSO logins
can exist simultaneously. Given that many apps are self-adopted by users, it is
likely that many users will default to a local username and password login at 
this stage. If the app is later adopted companywide and brought into SSO,
the original local login will continue to exist unless explicitly disabled or deleted.

Because MFA is applied at the app and IdP level independently, it is possible to
end up with an SSO login that requires MFA (via the IdP login), but a local
login that does not. This creates an easy target identity for attackers to look for.

When combined with other identity vulnerabilities such as weak, breached, and/or
reused passwords, attackers can easily automate ghost login discovery and
exploitation at scale.  

Ghost logins can also be created after an attacker has established access to an app.
For example, if a social login is used to access an account, an adversary may be 
able to configure a separate username/password login, or even connect a second
social account that the adversary controls.

If the account has sufficient privileges, it may also be possible to set up or
change the SAML login settings to inject a malicious URL, for example to an
attacker controlled tenant.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Azure, Microsoft::Microsoft 365, Security::SAML, Kerberos |
| ATT&CK | [`T1556`](https://attack.mitre.org/techniques/T1556) Modify Authentication Process<br>[`T1078.003`](https://attack.mitre.org/techniques/T1078/003) Valid Accounts: Local Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Application with SSO login requiring MFA, with legacy authentication (local login) not disabled.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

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
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>this threat"])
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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Elevation of privilege<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Environment dependent | Depends |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Security::SAML | Security Assertion Markup Language protocol |
| Kerberos | Kerberos network authentication protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.003`](https://attack.mitre.org/techniques/T1078/003) | Valid Accounts: Local Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Adversaries may obtain and abuse credentials of a local account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1556`](https://attack.mitre.org/techniques/T1556) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | *No rule* | Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Ghost logins attempts
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr17{{"Azure - Gather Application<br>Information"}}
        thr18{{"Azure - Gather Role<br>Information"}}
        thr19{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr23{{"Spearphishing Link"}}
        thr24{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Azure - App registration<br>persistence"}}
        thr12{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr13{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr9{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr5{{"Azure AD Connect abuse"}}
        thr15{{"Azure app registration -<br>privilege escalation"}}
        thr16{{"Azure - Principal<br>Impersonation"}}
        thr22{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr7{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr21{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Ghost logins attempts"}}
        thr2{{"Azure - Valid Credentials"}}
        thr4{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr20{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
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
    thr14 ==>|"implemented"| thr4
    thr5 -.->|"enabled"| thr2
    thr15 -->|"precedes"| thr6
    thr15 -.->|"enabled"| thr16
    thr15 -.->|"enabled"| thr2
    thr15 -.->|"enabled"| thr17
    thr16 -->|"precedes"| thr2
    thr16 -->|"precedes"| thr17
    thr17 -.->|"enabled"| thr18
    thr17 -.->|"enabled"| thr19
    thr20 -.->|"enabled"| thr17
    thr18 -->|"precedes"| thr3
    thr18 -->|"precedes"| thr21
    thr18 -->|"precedes"| thr22
    thr21 -.->|"enabled"| thr18
    thr21 -.->|"enabled"| thr2
    thr23 -->|"precedes"| thr19
    thr24 -->|"precedes"| thr19
    thr14 ==>|"implemented"| thr1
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

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [MFA Bypass Techniques](mfa-bypass-techniques.md) | atomicity | MFA bypass technique |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.savvy.security/saas-security-glossary/what-are-ghost-logins/](https://www.savvy.security/saas-security-glossary/what-are-ghost-logins/) |
| Public | 2 | [https://pushsecurity.com/blog/identity-attacks-in-the-wild/#id-snowflake-june-2024](https://pushsecurity.com/blog/identity-attacks-in-the-wild/#id-snowflake-june-2024) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `6e988fa7-69c9-4aef-897c-a34fa5066dac` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-11-06` |
| Modified | `2024-11-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
