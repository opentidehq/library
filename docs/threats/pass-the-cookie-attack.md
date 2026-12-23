[Catalogue](../README.md) / [Threat vectors](README.md)

# Pass-the-cookie Attack

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-11 · TLP:CLEAR*

Pass-The-Cookie (PTC), also known as token compromise, is a common attack technique
employed by threat actors in SaaS environments. 

A PTC is a type of attack where an attacker can bypass authentication controls by 
compromising browser cookies. At a high level, browser cookies allow web applications
to store user authentication information. 

Specifically, an authentication cookie allows a website to keep the user signed in
and not constantly prompt for credentials every time user clicks a new page.
The server uses the token to recognize the user and confirm they are authenticated 
without requiring the user to re-enter their credentials. Session tokens maintain the
state of the user, allowing them to interact with web services in a stateful manner 
despite the stateless nature of the web.

After authentication to Azure AD via a browser, a cookie is created and stored for
that session. If attackers can compromise a device and extract the browser cookies,
they could pass that cookie into a separate web browser on another system, to be
injected into a new web session to trick the browser into thinking the authenticated
user is present and does not need to prove their identity, bypassing security 
checkpoints along the way.

Because such cookie is also created and stored on a web browser when MFA is in play,
the same technique can handily be used to bypass it.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Microsoft::Microsoft 365, OAuth / OIDC, Azure, Windows::Desktop, Entra ID, Mobile |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Sandworm Team, GreyEnergy |
| ATT&CK | [`T1111`](https://attack.mitre.org/techniques/T1111) Multi-Factor Authentication Interception |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attacker must compromise a user endpoint and exfiltrate the browser cookies.
Cookies can be found on disk, in the process memory of the browser, and in network
traffic to remote systems.

Additionally, other applications on the user endpoint machine might store sensitive
authentication cookies in memory (e.g. apps which authenticate to cloud services).

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link"])
        kc4(["Social Engineering"])
        kc5(["Exploitation<br>Client-controlled session<br>state authentication<br>bypass +1"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +2"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Late access control<br>enforcement via redirect<br>body leakage"])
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
    class kc3,kc5,kc7,kc11,kc12,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Elevation of privilege<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Azure | Microsoft Azure cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Mobile | Mobile operating systems (Android, iOS) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1111`](https://attack.mitre.org/techniques/T1111) | Multi-Factor Authentication Interception | Credential Access | *No rule* | Adversaries may target multi-factor authentication (MFA) mechanisms, (i.e., smart cards, token generators, etc.) to gain access to credentials that can be used to access systems, services, and network resources. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Pass-the-cookie Attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr5{{"Spearphishing Link"}}
    end
    subgraph lane2["Exploitation"]
        thr2{{"Client-controlled session<br>state authentication<br>bypass"}}
        thr20{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane3["Defense Evasion"]
        thr13{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane4["Privilege Escalation"]
        thr14{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr15{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane5["Execution"]
        thr16{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr17{{"PowerShell usage for<br>credential manipulation"}}
        thr18{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane6["Credential Access"]
        thr1{{"Pass-the-cookie Attack"}}
        thr4{{"Consent phishing attack"}}
        thr6{{"HackBrowserData browser<br>data export"}}
        thr7{{"Mimikatz browser cookie<br>extraction"}}
        thr8{{"Mimikatz execution on<br>compromised endpoint"}}
        thr9{{"ProcDump cookie<br>exfiltration"}}
        thr10{{"Credential manipulation on<br>local Windows endpoint"}}
        thr11{{"Retrieve browser cookie<br>with Python"}}
        thr19{{"Manipulation of<br>credentials stored in<br>LSASS"}}
        thr21{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr22{{"MFA Bypass Techniques"}}
    end
    subgraph lane7["Lateral Movement"]
        thr12{{"Pass-the-hash on SMB<br>network shares"}}
    end
    subgraph lane8["Collection"]
        thr3{{"Late access control<br>enforcement via redirect<br>body leakage"}}
    end
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr1 ==>|"implemented"| thr4
    thr5 -->|"precedes"| thr4
    thr1 ==>|"implemented"| thr6
    thr1 ==>|"implemented"| thr7
    thr8 -->|"precedes"| thr7
    thr1 ==>|"implemented"| thr9
    thr10 -->|"precedes"| thr9
    thr1 ==>|"implemented"| thr11
    thr10 -->|"precedes"| thr11
    thr12 -->|"precedes"| thr10
    thr13 -->|"precedes"| thr10
    thr14 -->|"precedes"| thr10
    thr15 -->|"precedes"| thr10
    thr8 ==>|"implemented"| thr10
    thr16 ==>|"implemented"| thr10
    thr17 ==>|"implemented"| thr10
    thr18 ==>|"implemented"| thr10
    thr10 -->|"precedes"| thr19
    thr20 -->|"precedes"| thr12
    thr21 -->|"precedes"| thr1
    thr22 ==>|"implemented"| thr1
    thr22 ==>|"implemented"| thr21
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Adversary in the Middle phishing sites to bypass MFA](adversary-in-the-middle-phishing-sites-to-bypass-mfa.md) | sequence | The fake MFA login page captures credentials of valid accounts, later the session cookies can be stolen |
| `implements` | [MFA Bypass Techniques](mfa-bypass-techniques.md) | atomicity | MFA bypass technique |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.theverge.com/2023/3/24/23654996/linus-tech-tips-channel-hack-session-token-elon-musk-crypto-scam](https://www.theverge.com/2023/3/24/23654996/linus-tech-tips-channel-hack-session-token-elon-musk-crypto-scam) |
| Public | 2 | [https://blog.netwrix.com/2022/11/29/bypassing-mfa-with-pass-the-cookie-attack/](https://blog.netwrix.com/2022/11/29/bypassing-mfa-with-pass-the-cookie-attack/) |
| Public | 3 | [https://news.sophos.com/en-us/2022/08/18/cookie-stealing-the-new-perimeter-bypass/](https://news.sophos.com/en-us/2022/08/18/cookie-stealing-the-new-perimeter-bypass/) |
| Public | 4 | [https://embracethered.com/blog/posts/passthecookie/](https://embracethered.com/blog/posts/passthecookie/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b0d6bf74-b204-4a48-9509-4499ed795771` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-10-22` |
| Modified | `2024-11-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
