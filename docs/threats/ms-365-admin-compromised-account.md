[Catalogue](../README.md) / [Threat vectors](README.md)

# MS 365 admin compromised account

*Threat vector · `threat::1.0` · version 2 · modified 2025-10-01 · TLP:CLEAR*

Compromised credentials may be used to bypass access controls placed on various resources on systems
within the network and may even be used for persistent access to remote systems and externally
available services, such as VPNs, Outlook Web Access, network devices, and remote desktop.

Compromised credentials may also grant an adversary increased privilege to specific systems or access
to restricted areas of the network. Adversaries may choose not to use malware or tools in conjunction
with the legitimate access those credentials provide to make it harder to detect their presence.

There are several methods used by adversaries to compromise valid accounts, such as:  

- Phishing attacks (Spear Phishing, Whaling, BEC).  
- Password guessing and cracking (Credential stuffing, Bruteforce, Password spraying, exploiting weak passwords).
- OAuth and API Abuse.
- Exploiting vulnerabilities in third-party software.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Microsoft::Microsoft 365, Microsoft::System Center |
| Actors | [Enterprise] APT18, APT18, [Enterprise] Akira, APT29, [Enterprise] APT29, APT39, [Enterprise] APT39, GALLIUM, [Enterprise] Axiom, [Enterprise] Carbanak, [Enterprise] Chimera, [Enterprise] Cinnamon Tempest, [Enterprise] FIN10, [Enterprise] FIN4, [Enterprise] FIN8, [Enterprise] Fox Kitten, [Enterprise] GALLIUM, [Enterprise] Indrik Spider, APT15, [Enterprise] Ke3chang, LAPSUS, [Enterprise] LAPSUS$, APT40, [Enterprise] Leviathan |
| ATT&CK | [`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1566`](https://attack.mitre.org/techniques/T1566) Phishing |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attackers got valid credentials from MS 365 admin, and they manage to bypass 2FA mechanism.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>Lose Capabilities | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Elevation of privilege<br>Modify privileges<br>New Accounts<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify privileges or permissions<br>Ability to create new arbitrary user accounts.<br>Software installation or code modification |
| Viability | Roughly even chance | Roughly even odds - 45-55% |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT18](https://attack.mitre.org/groups/G0026)<br>*also TG-0416, Dynamite Panda, Threat Group-0416* | `att&ck::G0026` | att&ck | [APT18](https://attack.mitre.org/groups/G0026) is a threat group that has operated since at least 2009 and has targeted a range of industries, including technology, manufacturing, human rights groups, government, and medical. |
| APT18 | `misp::9a683d9c-8f7d-43df-bba2-ad0ca71e277c` | misp | Wekby was described by Palo Alto Networks in a 2015 report as: 'Wekby is a group that has been active for a number of years, targeting various industries such as healthcare, telecommunications, aerospace, defense, and high tech. |
| [[Enterprise] Akira](https://attack.mitre.org/groups/G1024)<br>*also GOLD SAHARA, PUNK SPIDER, Howling Scorpius* | `att&ck::G1024` | att&ck | [Akira](https://attack.mitre.org/groups/G1024) is a ransomware variant and ransomware deployment entity active since at least March 2023. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| [[Enterprise] APT39](https://attack.mitre.org/groups/G0087)<br>*also ITG07, Chafer, Remix Kitten* | `att&ck::G0087` | att&ck | [APT39](https://attack.mitre.org/groups/G0087) is one of several names for cyber espionage activity conducted by the Iranian Ministry of Intelligence and Security (MOIS) through the front company Rana Intelligence Computing since at least… |
| GALLIUM | `misp::e400b6c5-77cf-453d-ba0f-44575583ac6c` | misp | GALLIUM, is a threat actor believed to be targeting telecommunication providers over the world, mostly South-East Asia, Europe and Africa. |
| [[Enterprise] Axiom](https://attack.mitre.org/groups/G0001)<br>*also Group 72* | `att&ck::G0001` | att&ck | [Axiom](https://attack.mitre.org/groups/G0001) is a suspected Chinese cyber espionage group that has targeted the aerospace, defense, government, manufacturing, and media sectors since at least 2008. |
| [[Enterprise] Carbanak](https://attack.mitre.org/groups/G0008)<br>*also Anunak* | `att&ck::G0008` | att&ck | [Carbanak](https://attack.mitre.org/groups/G0008) is a cybercriminal group that has used [Carbanak](https://attack.mitre.org/software/S0030) malware to target financial institutions since at least 2013. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] Cinnamon Tempest](https://attack.mitre.org/groups/G1021)<br>*also DEV-0401, Emperor Dragonfly, BRONZE STARLIGHT* | `att&ck::G1021` | att&ck | [Cinnamon Tempest](https://attack.mitre.org/groups/G1021) is a China-based threat group that has been active since at least 2021 deploying multiple strains of ransomware based on the leaked [Babuk](https://attack.mitre.org/software/S0638)… |
| [[Enterprise] FIN10](https://attack.mitre.org/groups/G0051) | `att&ck::G0051` | att&ck | [FIN10](https://attack.mitre.org/groups/G0051) is a financially motivated threat group that has targeted organizations in North America since at least 2013 through 2016. |
| [[Enterprise] FIN4](https://attack.mitre.org/groups/G0085) | `att&ck::G0085` | att&ck | [FIN4](https://attack.mitre.org/groups/G0085) is a financially-motivated threat group that has targeted confidential information related to the public financial market, particularly regarding healthcare and pharmaceutical companies, since… |
| [[Enterprise] FIN8](https://attack.mitre.org/groups/G0061)<br>*also Syssphinx* | `att&ck::G0061` | att&ck | [FIN8](https://attack.mitre.org/groups/G0061) is a financially motivated threat group that has been active since at least January 2016, and known for targeting organizations in the hospitality, retail, entertainment, insurance… |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| [[Enterprise] GALLIUM](https://attack.mitre.org/groups/G0093)<br>*also Granite Typhoon* | `att&ck::G0093` | att&ck | [GALLIUM](https://attack.mitre.org/groups/G0093) is a cyberespionage group that has been active since at least 2012, primarily targeting telecommunications companies, financial institutions, and government entities in Afghanistan… |
| [[Enterprise] Indrik Spider](https://attack.mitre.org/groups/G0119)<br>*also Evil Corp, Manatee Tempest, DEV-0243, UNC2165* | `att&ck::G0119` | att&ck | [Indrik Spider](https://attack.mitre.org/groups/G0119) is a Russia-based cybercriminal group that has been active since at least 2014. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| [[Enterprise] LAPSUS$](https://attack.mitre.org/groups/G1004)<br>*also DEV-0537, Strawberry Tempest* | `att&ck::G1004` | att&ck | [LAPSUS$](https://attack.mitre.org/groups/G1004) is cyber criminal threat group that has been active since at least mid-2021. |
| APT40 | `misp::5b4b6980-3bc7-11e8-84d6-879aaac37dd9` | misp | Leviathan is an espionage actor targeting organizations and high-value targets in defense and government. |
| [[Enterprise] Leviathan](https://attack.mitre.org/groups/G0065)<br>*also MUDCARP, Kryptonite Panda, Gadolinium, BRONZE MOHAWK and 4 more* | `att&ck::G0065` | att&ck | [Leviathan](https://attack.mitre.org/groups/G0065) is a Chinese state-sponsored cyber espionage group that has been attributed to the Ministry of State Security's (MSS) Hainan State Security Department and an affiliated front company. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1566`](https://attack.mitre.org/techniques/T1566) | Phishing | Initial Access | *No rule* | Adversaries may send phishing messages to gain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of MS 365 admin compromised account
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
        thr10{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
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
        thr2{{"Azure - Valid Credentials"}}
        thr4{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr8{{"Ghost logins attempts"}}
        thr14{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr20{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr9{{"Azure - Hijack Entra ID<br>Applications"}}
        thr11{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr1{{"MS 365 admin compromised<br>account"}}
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
    thr14 ==>|"implemented"| thr8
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
| Public | 1 | [https://blog.talosintelligence.com/how-are-user-credentials-stolen-and-used-by-threat-actors](https://blog.talosintelligence.com/how-are-user-credentials-stolen-and-used-by-threat-actors) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `20bd3620-b13b-4895-b291-b1a26bd9aef3` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-01-28` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
