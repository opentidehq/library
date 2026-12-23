[Catalogue](../README.md) / [Threat vectors](README.md)

# MFA Bypass Techniques

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-05 · TLP:CLEAR*

MFA is a technique that requires more than one piece of evidence to authorize the user to 
access a resource. If two pieces of evidence are needed to verify, this approach is called 2FA.
The difference between 2FA and MFA is that 2FA requires only two factors; on the other hand,
MFA can add more layers until the login attempts do not seem suspicious anymore.

A MFA bypass is a broad term referring to an attack method where a cybercriminal 
navigates around MFA requirements to gain unauthorized access to an account.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Mobile, Mobile::Android, Mobile::iOS, Azure::Security::Entra ID, Microsoft::Microsoft 365, OAuth / OIDC, Application Layer::HTTP, Azure, Windows::Desktop, Customer Support, Entra ID |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] Chimera, [Enterprise] Kimsuky, TA406, [Enterprise] LAPSUS$, LAPSUS |
| ATT&CK | [`T1111`](https://attack.mitre.org/techniques/T1111) Multi-Factor Authentication Interception<br>[`T1621`](https://attack.mitre.org/techniques/T1621) Multi-Factor Authentication Request Generation<br>[`T1566.001`](https://attack.mitre.org/techniques/T1566/001) Phishing: Spearphishing Attachment<br>[`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link<br>[`T1566.004`](https://attack.mitre.org/techniques/T1566/004) Phishing: Spearphishing Voice |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Sufficient reconnaissance to identify a target account and MFA technologies being used.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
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
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Elevation of privilege<br>Modify configuration<br>Modify privileges<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify privileges or permissions<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Environment dependent | Depends |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Azure | Microsoft Azure cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] Kimsuky](https://attack.mitre.org/groups/G0094)<br>*also Black Banshee, Velvet Chollima, Emerald Sleet, THALLIUM and 5 more* | `att&ck::G0094` | att&ck | [Kimsuky](https://attack.mitre.org/groups/G0094) is a Democratic People's Republic of Korea (DPRK)-based cyber espionage group that has been active since at least 2012. |
| TA406 | `misp::89f005f9-22e9-4c50-9b48-e94c521266e5` | misp | TA406 is engaging in malware distribution, phishing, intelligence collection, and cryptocurrency theft, resulting in a wide range of criminal activities. |
| [[Enterprise] LAPSUS$](https://attack.mitre.org/groups/G1004)<br>*also DEV-0537, Strawberry Tempest* | `att&ck::G1004` | att&ck | [LAPSUS$](https://attack.mitre.org/groups/G1004) is cyber criminal threat group that has been active since at least mid-2021. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.001`](https://attack.mitre.org/techniques/T1566/001) | Phishing: Spearphishing Attachment | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems. |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| [`T1566.004`](https://attack.mitre.org/techniques/T1566/004) | Phishing: Spearphishing Voice | Initial Access | *No rule* | Adversaries may use voice communications to ultimately gain access to victim systems. |
| [`T1111`](https://attack.mitre.org/techniques/T1111) | Multi-Factor Authentication Interception | Credential Access | *No rule* | Adversaries may target multi-factor authentication (MFA) mechanisms, (i.e., smart cards, token generators, etc.) to gain access to credentials that can be used to access systems, services, and network resources. |
| [`T1621`](https://attack.mitre.org/techniques/T1621) | Multi-Factor Authentication Request Generation | Credential Access | *No rule* | Adversaries may attempt to bypass multi-factor authentication (MFA) mechanisms and gain access to accounts by generating MFA requests sent to users. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of MFA Bypass Techniques
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr5{{"Spearphishing Link"}}
        thr6{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Credential Access"]
        thr1{{"MFA Bypass Techniques"}}
        thr2{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr3{{"Ghost logins attempts"}}
        thr4{{"MFA fatigue"}}
        thr7{{"Pass-the-cookie Attack"}}
        thr8{{"Self-Service Password<br>Reset (SSPR) abuse in<br>Azure AD"}}
        thr9{{"SIM-card swapping"}}
    end
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr1 ==>|"implemented"| thr4
    thr5 -->|"precedes"| thr4
    thr6 -->|"precedes"| thr4
    thr1 ==>|"implemented"| thr7
    thr2 -->|"precedes"| thr7
    thr1 ==>|"implemented"| thr8
    thr9 -->|"precedes"| thr8
    thr1 ==>|"implemented"| thr9
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.obsidiansecurity.com/blog/behind-the-breach-self-service-password-reset-azure-ad/](https://www.obsidiansecurity.com/blog/behind-the-breach-self-service-password-reset-azure-ad/) |
| Public | 2 | [https://www.infosecinstitute.com/resources/phishing/consent-phishing-how-attackers-abuse-oauth-2-0-permissions-to-dupe-users/](https://www.infosecinstitute.com/resources/phishing/consent-phishing-how-attackers-abuse-oauth-2-0-permissions-to-dupe-users/) |
| Public | 3 | [https://www.csoonline.com/article/656249/the-mgm-resorts-attack-initial-analysis.html](https://www.csoonline.com/article/656249/the-mgm-resorts-attack-initial-analysis.html) |
| Public | 4 | [https://krebsonsecurity.com/2018/05/t-mobile-employee-made-unauthorized-sim-swap-to-steal-instagram-account/](https://krebsonsecurity.com/2018/05/t-mobile-employee-made-unauthorized-sim-swap-to-steal-instagram-account/) |
| Public | 5 | [https://blog.netwrix.com/2022/11/29/bypassing-mfa-with-pass-the-cookie-attack/](https://blog.netwrix.com/2022/11/29/bypassing-mfa-with-pass-the-cookie-attack/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4a807ac4-f764-41b1-ae6f-94239041d349` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-11-04` |
| Modified | `2024-11-05` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
