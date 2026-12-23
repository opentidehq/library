[Catalogue](../README.md) / [Threat vectors](README.md)

# Consent phishing attack

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-05 · TLP:CLEAR*

In consent phishing, attackers create a phishing scheme, such as emailing a user with a
link to a required password update. If the user clicks the link, they are redirected to
a Microsoft 365 permission request. It may include this language:

“This app would like to
  Read your contacts
  Read and write access to your mail
  Send mail as you
  Sign you in and read your profile”

If the user consents to the permission request, the third-party app, controlled by the
attacker, will have high-level access to their account. The attacker can then use the 
account without actually having credential access or MFA codes.


## How the attack works

There are two components for a successful consent phishing attack, the OAuth 2.0
authorization protocol and social engineering.

OAuth 2.0 providers are used to allow applications to access a user's resources 
without needing passwords. If a user wants to use a new application, they may be 
presented with an option to sign up using their Google account, for example.
If they choose this option, Google will send an authorization code which will 
share the information needed to create an account.

Attackers exploit this permission step. They can register a malicious app with
an OAuth 2.0 provider to trick users into thinking it is a legitimate and trusted
source. Below are the steps typically seen while deploying a malicious OAuth app:

- Register a new single tenant application with the naming convention of
  [domain name]_([a-zA-Z]){3} (for example: Contoso_GhY)
- Add the legacy permission Exchange.ManageAsApp which can be used for app-only
  authentication of Exchange Online PowerShell module
- Grant admin consent to the above permission
- Give global admin and Exchange Online admin roles to the previously 
  registered application
- Add application credentials (key/certificate/both)  


Social engineering is also an important part of a consent phishing attack. 
Consent phishing emails are typically well crafted: the email is branded with a
spoof but legitimate-sounding business company, and the malicious link looks real
because the app had been properly registered with an OAuth 2.0 provider.

The legitimate components within a consent phishing campaign make it more dangerous.
Even the use of security measures such as MFA is no match for consent phishing.
The attack happens after the credentials have been entered and then acts
post-authentication to carry out persistent access to user data.

The consent phishing email also tricked users by playing on a sense of urgency 
and concern to review and sign an important business document. Here is what a
consent phishing attempt usually looks like:

- The attacker registers a malicious app with an OAuth 2.0 provider (eg. Azure AD).
- The app carries a reliable name and structure not to raise suspicion.
- The attacker sends a phishing email with a link to a user, asking to grant
  permission to the malicious app.
- The user clicks on the OAuth 2.0 URL which generates an authentic permission request.
- The user grants access to a malicious app, and an authorization code is sent
  to the attacker.
- The authorization code is redeemed for access tokens which an attacker uses
  to gain access to user data.

Once the user accepts the message, their data becomes accessible to the attacker.
This can include email, contacts, forwarding rules, files, notes, profile, etc.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Azure, Microsoft::Microsoft 365, Azure::Security::Entra ID, Microsoft::Exchange, Application Layer::HTTP, Windows::Desktop, OAuth / OIDC |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** User must click on a malicious link sent via email by attackers

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +5"])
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
        kc11(["Privilege Escalation<br>Azure - Local Resource<br>Hijack +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - File Share<br>Mounting +1"])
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
    class kc1,kc3,kc6,kc8,kc11,kc12,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement<br>Reputational Damages | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Elevation of privilege<br>Spoofing<br>Modify privileges<br>Infrastructure Compromise | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Modify privileges or permissions<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Exchange | Microsoft Exchange email and calendaring platform |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Windows::Desktop | Microsoft Windows desktop editions |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Consent phishing attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr9{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Azure - Gather Role<br>Information"}}
        thr33{{"Azure - Storage container<br>reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr30{{"Spearphishing Link"}}
        thr31{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr13{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr21{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr7{{"Azure - Local Resource<br>Hijack"}}
        thr12{{"Azure AD Connect abuse"}}
        thr23{{"Azure app registration -<br>privilege escalation"}}
        thr24{{"Azure - Principal<br>Impersonation"}}
        thr29{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr14{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr28{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Consent phishing attack"}}
        thr5{{"Azure - Valid Credentials"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr22{{"MFA Bypass Techniques"}}
        thr34{{"Pass-the-cookie Attack"}}
    end
    subgraph lane8["Lateral Movement"]
        thr10{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr32{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane10["Impact"]
        thr2{{"Azure - File Share<br>Mounting"}}
        thr6{{"Azure - Storage Account<br>Replication"}}
    end
    thr3{{"Azure - Storage account<br>reconnaissance"}}
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 <-.->|"synergize"| thr6
    thr2 <-.->|"synergize"| thr7
    thr3 -.->|"enabled"| thr8
    thr3 -.->|"enabled"| thr5
    thr3 -.->|"enabled"| thr4
    thr3 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr3
    thr8 -.->|"enabled"| thr5
    thr8 -.->|"enabled"| thr4
    thr8 -.->|"enabled"| thr9
    thr5 -->|"precedes"| thr10
    thr5 -->|"precedes"| thr11
    thr5 -->|"precedes"| thr12
    thr5 -->|"precedes"| thr13
    thr5 -->|"precedes"| thr14
    thr5 -->|"precedes"| thr15
    thr5 -->|"precedes"| thr16
    thr5 -->|"precedes"| thr17
    thr5 -->|"precedes"| thr18
    thr5 -->|"precedes"| thr19
    thr5 -->|"precedes"| thr20
    thr5 -->|"precedes"| thr21
    thr22 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr5
    thr23 -->|"precedes"| thr13
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr5
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr5
    thr24 -->|"precedes"| thr25
    thr22 ==>|"implemented"| thr15
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr9
    thr27 -.->|"enabled"| thr25
    thr26 -->|"precedes"| thr10
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr28 -.->|"enabled"| thr26
    thr28 -.->|"enabled"| thr5
    thr30 -->|"precedes"| thr9
    thr31 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr4
    thr32 -->|"precedes"| thr4
    thr6 -.->|"enabled"| thr3
    thr6 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr33
    thr6 -->|"precedes"| thr5
    thr33 -.->|"enabled"| thr3
    thr33 -.->|"enabled"| thr5
    thr33 -.->|"enabled"| thr4
    thr33 -.->|"enabled"| thr9
    thr7 -->|"precedes"| thr4
    thr30 -->|"precedes"| thr1
    thr34 ==>|"implemented"| thr1
    thr11 -->|"precedes"| thr34
    thr22 ==>|"implemented"| thr34
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34 threat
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
| `succeeds` | [Spearphishing Link](spearphishing-link.md) | sequence | targeted user must click on a link |
| `implements` | [Pass-the-cookie Attack](pass-the-cookie-attack.md) | atomicity | technique used to steal browser cookies |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.infosecinstitute.com/resources/phishing/consent-phishing-how-attackers-abuse-oauth-2-0-permissions-to-dupe-users/](https://www.infosecinstitute.com/resources/phishing/consent-phishing-how-attackers-abuse-oauth-2-0-permissions-to-dupe-users/) |
| Public | 2 | [https://www.trendmicro.com/en_us/research/17/d/pawn-storm-abuses-open-authentication-advanced-social-engineering-attacks.html](https://www.trendmicro.com/en_us/research/17/d/pawn-storm-abuses-open-authentication-advanced-social-engineering-attacks.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `518ff777-f10d-4201-9e54-2779c31c512e` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-10-23` |
| Modified | `2024-11-05` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
