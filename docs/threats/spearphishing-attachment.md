[Catalogue](../README.md) / [Threat vectors](README.md)

# Spearphishing Attachment

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-23 · TLP:CLEAR*

Spearphishing messages are often crafted using pernicious social engineering
techniques.

In Spearphishing Attachment attacks, recipients receive emails that contain
malicious attachments. The email message entices users to open the
attachment(s) using the knowlege gained.

- displayed sender name is known by the recipient
- topic/subject is in the field of activity of the recipient
- urgency of user action (less relevant TTP for spearphishing emails)

These attachments look like valid files. In some cases, they are disguised
as MS Office, PDF files or CV files ref [5]. It could be that the attacker
manage to capture a legit document, weaponise it and send it to (new)
recipients (it has been observed that such attack can occur within tens of
minutes after the original legit document was released). In addition, there
have also been reports of TAMs sending malicious PowerPoint (PPSX) files
that exploit vulnerabilities and emails with Word document attachments that
do not require macros to be enabled in order to execute.  

Attachments may:

- contain links leading to a page for credential harvesting.
- be weaponized to install malicious software on the computer of the user or
run some actions on the device;
- or open a decoy document. This is quite frequent in attack conducted by TA
when the malware within the attachment makes some check and assess that the
was not opened on the targeted organisation. Decoy document are meant to
evade detection and avoid raising alert or recipient report to cyber
security team, such as emails with attached Word documents that do not
require enabling macros to execute.

## Common techniques to evade detection

Attackers may use several way to try to hide visually the true nature of
the file.

### Double extensions

Attackers may use double extensions to masquerade the true file type to 
trick users into opening files that might seem safe. But this TTP is quite
well addressed at front email gateway (blocking by default file with several
extension, usually also when within a compressed file). 

### Password-protected attachment

Malicious password-protected archive files are designed to deceive users
and bypass commonly deployed inspection engines to deliver malware and 
ransomware down to a user endpoint. If the Email Security tool detects a
password-protected attachment, it will scan the metadata of the file;
not the content.

### Right-to-Left Override (RLTO)

Another technique is to hide the real file extension is Right-to-Left 
Override (RLTO). Windows supports languages that are written from right 
to left using a Unicode character that causes the text that follows it 
to be displayed in reverse, this method is used to blend the real file 
extension with the file name.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Delivery |
| Surface | Mobile, Windows, Microsoft::Microsoft 365, Mobile::Android, Mobile::iOS, Email, Windows::Desktop, Customer Support, File Sharing |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Wizard Spider, UNC1878, [Enterprise] Gamaredon Group, Gamaredon Group, [Enterprise] APT28, APT28, [Enterprise] Mustang Panda, RedDelta, [Enterprise] TA505, TA505, RomCom |
| ATT&CK | [`T1566.001`](https://attack.mitre.org/techniques/T1566/001) Phishing: Spearphishing Attachment |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Spear phishing requires more preparation and time to achieve success 
than a phishing attack. That is because spear-phishing attackers
attempt to obtain vast amounts of personal information about their
victims.  
Attackers can get the personal information they need using different
ways:  
- to compromise an email or messaging system trough other means,
- to use OSINT, sourcing Social Media or glean personal information
from the user's online presence.
They want to craft emails that look as legitimate and attractive as possible 
to increase the chances of fooling their targets, for instance sending a malicious 
attachment where the filename references a topic the recipient is interested in.
The highly personalized nature of spear-phishing attacks makes it more 
difficult to identity than widescale phishing attacks.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Victim Data<br>+1"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Scheduled tasks to<br>maintain persistence in<br>registry +2"])
        kc7(["Defense Evasion<br>Android attack using app<br>running on emulator +1"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Abuse of Microsoft Office<br>Applications +3"])
        kc13(["Credential Access<br>MFA fatigue +3"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact"])
        kc18(["Objectives<br>Mobile malware attacks<br>targeting iOS"])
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
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc4,kc6,kc7,kc12,kc13,kc18 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Reputational Damages<br>Data Breach<br>Identity Theft<br>Business disruption | Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Spoofing<br>Software installation<br>Elevation of privilege<br>Information Disclosure<br>Infrastructure Compromise | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Software installation or code modification<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Email | Email infrastructure and services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |
| File Sharing | Cloud file sharing and storage services |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] Gamaredon Group](https://attack.mitre.org/groups/G0047)<br>*also IRON TILDEN, Primitive Bear, ACTINIUM, Armageddon and 4 more* | `att&ck::G0047` | att&ck | [Gamaredon Group](https://attack.mitre.org/groups/G0047) is a suspected Russian cyber espionage group that has targeted military, law enforcement, judiciary, non-profit, and non-governmental organizations in Ukraine since at least 2013. |
| Gamaredon Group | `misp::1a77e156-76bc-43f5-bdd7-bd67f30fbbbb` | misp | Unit 42 threat researchers have recently observed a threat group distributing new, custom developed malware. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |
| [[Enterprise] TA505](https://attack.mitre.org/groups/G0092)<br>*also Hive0065, Spandex Tempest, CHIMBORAZO* | `att&ck::G0092` | att&ck | [TA505](https://attack.mitre.org/groups/G0092) is a cyber criminal group that has been active since at least 2014. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| RomCom | `misp::ba9e1ed2-e142-48d0-a593-f73ac6d59ccd` | misp | ROMCOM is an evolving and sophisticated threat actor group that has been using the malware tool ROMCOM for espionage and financially motivated attacks. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.001`](https://attack.mitre.org/techniques/T1566/001) | Phishing: Spearphishing Attachment | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Spearphishing Attachment
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Victim Data"}}
        thr5{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr1{{"Spearphishing Attachment"}}
        thr4{{"Spearphishing Link"}}
        thr6{{"GodFather Banking Trojan"}}
        thr8{{"Mobile device compromised<br>by spyware app"}}
        thr18{{"Spearphishing with an<br>attachment extension .rdp"}}
    end
    subgraph lane3["Social Engineering"]
        thr16{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr15{{"Scheduled tasks to<br>maintain persistence in<br>registry"}}
        thr20{{"VBS script creates a<br>scheduled task"}}
        thr21{{"Windows startup folder<br>abused by malware"}}
    end
    subgraph lane5["Defense Evasion"]
        thr7{{"Android attack using app<br>running on emulator"}}
        thr9{{"HTML smuggling technique"}}
    end
    subgraph lane6["Execution"]
        thr2{{"Abuse of Microsoft Office<br>Applications"}}
        thr19{{"Suspicious Disk Image<br>Files extracted via File<br>Archiver from Email or<br>Download directory"}}
        thr22{{"Abuse Windows Utilities to<br>Side-Load Malicious DLLs"}}
        thr23{{"Abuse of Windows Utilities"}}
    end
    subgraph lane7["Credential Access"]
        thr10{{"MFA fatigue"}}
        thr11{{"MFA Bypass Techniques"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"SIM-card swapping"}}
    end
    subgraph lane8["Objectives"]
        thr12{{"Mobile malware attacks<br>targeting iOS"}}
    end
    thr13{{"Pass the Primary Refresh<br>Token (PRT)"}}
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr4
    thr1 -->|"precedes"| thr5
    thr4 -->|"precedes"| thr5
    thr1 -->|"precedes"| thr6
    thr4 -->|"precedes"| thr6
    thr6 <-.->|"synergize"| thr7
    thr6 -.->|"enabled"| thr8
    thr1 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr9
    thr1 -->|"precedes"| thr10
    thr4 -->|"precedes"| thr10
    thr11 ==>|"implemented"| thr10
    thr12 -->|"precedes"| thr1
    thr12 -->|"precedes"| thr4
    thr12 -->|"precedes"| thr8
    thr13 -->|"precedes"| thr1
    thr13 -->|"precedes"| thr14
    thr1 -->|"precedes"| thr15
    thr16 -->|"precedes"| thr1
    thr16 -->|"precedes"| thr4
    thr16 -->|"precedes"| thr17
    thr1 ==>|"implemented"| thr18
    thr1 -.->|"enabled"| thr19
    thr1 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr20
    thr1 -->|"precedes"| thr21
    thr22 ==>|"implemented"| thr21
    thr11 ==>|"implemented"| thr14
    thr11 ==>|"implemented"| thr17
    thr23 ==>|"implemented"| thr22
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23 threat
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.greathorn.com/blog/what-are-the-3-phases-of-the-phishing-attack-kill-chain/](https://www.greathorn.com/blog/what-are-the-3-phases-of-the-phishing-attack-kill-chain/) |
| Public | 2 | [https://www.zerofox.com/blog/anatomy-of-a-phishing-attack/](https://www.zerofox.com/blog/anatomy-of-a-phishing-attack/) |
| Public | 3 | [https://www.aura.com/learn/phishing-email-examples](https://www.aura.com/learn/phishing-email-examples) |
| Public | 4 | [https://fileinfo.com/extension/xlsm](https://fileinfo.com/extension/xlsm) |
| Public | 5 | [https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `dd5d942c-bac4-4000-b9a6-ca4fef6cfb84` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2022-03-14` |
| Modified | `2025-09-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
