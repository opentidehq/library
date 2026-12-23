[Catalogue](../README.md) / [Threat vectors](README.md)

# Password spraying attack

*Threat vector · `threat::1.0` · version 3 · modified 2025-10-01 · TLP:CLEAR*

Password spraying is a technique that attackers use to try a small list
of common or expected passwords against a set of usernames. This technique
is used to avoid account lockouts that would normally occur when brute
forcing a single account with many passwords1. Password spraying is a
sub-technique of credential spraying, which is just credential guessing
but "sprayed" (i.e. against multiple accounts). (ref [1], [2])  

Adversaries have been observed using password spray attacks to exploit
logins of network services or credential harvesting, typically used
to obtain initial foothold.

They attempt username and password combinations in a slow manner,
researching the pattern for valid accounts (e.g. email address or username
length). Organizations targeted typically see a few authentication attempts
per account; with nearly every attempt originating from constantly rotating
IP addresses, many associated with the Tor anonymizing service.  

Some strategies conducted by adversaries are:  

- Credential stuffing towards Microsoft Office 365 accounts, there are
tools that identify valid credentials for Office 365 and Azure AD accounts,
as Spray365.  

- Abuse of Exchange servers. There are tools for searching through email
in an Exchange environment for specific terms (passwords, insider intel,
network architecture information, etc.) as for example MailSniper; which
includes modules for password spraying, enumerating users and domains or
gathering the Global Address List (GAL) from OWA and EWS.  

- Password spray against exposed Active Directory Federation Services
(ADFS) infrastructure. The organizations not using MFA have a higher risk
of having accounts compromised through password spray. If attack is
successful, adversaries may look for additional contacts, sensitive
information, privileged information, or send phishing links to
others in the organization.  


- Password spraying attack against Microsoft Entra ID applications
Password spray attacks involve trying a few common passwords against
specific or many accounts. This may include and attack against the
cloud-based Microsoft application solution: Microsoft Entra ID. The
goal is to bypass traditional protections like password lockout and
malicious IP blocking. They can include low number of login attempts
or lack of consistency which makes them difficult to detect.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Windows, Linux, AWS, Azure, Active Directory::Federation Services, Active Directory, Windows::Desktop |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT28, APT28, [Enterprise] APT38, Lazarus Group, [Enterprise] Chimera, [Enterprise] Ke3chang, APT15, [Enterprise] MuddyWater, MuddyWater, [Enterprise] Leafminer, RASPITE, [Enterprise] APT33, APT33 |
| ATT&CK | [`T1110.003`](https://attack.mitre.org/techniques/T1110/003) Brute Force: Password Spraying |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must look for different accounts to test a list of different
frequently used weak passwords. To have success, the attacker need to 
research what are the valid account patterns used for the Internet-facing
applications used by the organisation such as VPN service or O365.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>Nuisance | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Modify privileges | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify privileges or permissions |
| Viability | Roughly even chance | Roughly even odds - 45-55% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| AWS | Amazon Web Services cloud platform |
| Azure | Microsoft Azure cloud platform |
| Active Directory::Federation Services | Active Directory Federation Services (AD FS) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] Leafminer](https://attack.mitre.org/groups/G0077)<br>*also Raspite* | `att&ck::G0077` | att&ck | [Leafminer](https://attack.mitre.org/groups/G0077) is an Iranian threat group that has targeted government organizations and business entities in the Middle East since at least early 2017. |
| RASPITE | `misp::2c8994ba-367c-46f6-bfb0-390c8760dd9e` | misp | Dragos has identified a new activity group targeting access operations in the electric utility sector. |
| [[Enterprise] APT33](https://attack.mitre.org/groups/G0064)<br>*also HOLMIUM, Elfin, Peach Sandstorm* | `att&ck::G0064` | att&ck | [APT33](https://attack.mitre.org/groups/G0064) is a suspected Iranian threat group that has carried out operations since at least 2013. |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1110.003`](https://attack.mitre.org/techniques/T1110/003) | Brute Force: Password Spraying | Credential Access | *No rule* | Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Password spraying attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Credential Access"]
        thr1{{"Password spraying attack"}}
        thr2{{"SMB login brute force"}}
    end
    thr1 ==>|"implemented"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://depthsecurity.com/blog/spray-365-a-new-twist-on-office-365-password-spraying](https://depthsecurity.com/blog/spray-365-a-new-twist-on-office-365-password-spraying) |
| Public | 2 | [https://capec.mitre.org/data/definitions/565.html](https://capec.mitre.org/data/definitions/565.html) |
| Public | 3 | [https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray](https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-password-spray) |
| Public | 4 | [https://www.microsoft.com/en-us/security/blog/2021/10/26/protect-your-business-from-password-sprays-with-microsoft-dart-recommendations/](https://www.microsoft.com/en-us/security/blog/2021/10/26/protect-your-business-from-password-sprays-with-microsoft-dart-recommendations/) |
| Public | 5 | [https://learn.microsoft.com/en-us/defender-xdr/alert-classification-password-spray-attack?view=o365-worldwide](https://learn.microsoft.com/en-us/defender-xdr/alert-classification-password-spray-attack?view=o365-worldwide) |
| Public | 6 | [https://en.wikipedia.org/wiki/Microsoft_Entra_ID](https://en.wikipedia.org/wiki/Microsoft_Entra_ID) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cc546bbc-f71c-4538-934c-415d6adc293b` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2024-03-27` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
