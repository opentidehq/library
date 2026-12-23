[Catalogue](../README.md) / [Threat vectors](README.md)

# Impersonate IT support via a spoofed phone call to deceive a victim and gain a remote access

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-02 · TLP:CLEAR*

IT support impersonation via spoofed phone calls is a common social
engineering technique used by attackers to gain initial access to an
organisation's network. This tactic is often combined with other
techniques, such as email flooding or phishing, to create a sense
of urgency and legitimacy. To deceive victims, attackers may use
one of the following methids:

- Use spoofed phone numbers: The threat actors can use spoofed phone
numbers that appear to be from the organisation's IT department or a
legitimate company.  
- Create a sense of urgency: Attackers may claim that there is a critical
issue with the victim's computer or account that requires immediate
attention.
- Use technical jargon: Some threat actor groups are observed to use
technical terms and acronyms to sound legitimate and knowledgeable.
- Request remote access: Attackers may ask the victim to grant remote
access to their computer or network, often through tools like Zoom,
Anydesk, Any Connect, TeamViewer or Microsoft Quick Assist.    

### Possible scenario

Threat actor groups are targeting an organisation by gathering variety of
user's data, for example, employee email addresses and the IT department's
phone number. They can flood an employee with unsolicited emails and then
impersonate IT support via a spoofed phone call, tricking the employee
into granting remote access through `Microsoft Quick Assist` ref [1].   

Because `Quick Assist` uses the RDP stack (T1021.001), the attacker gains
an RDP session under the user's context. If the targeted users has extended
rights, the attacker can sidesteps perimeter ACLs, and disables input
monitoring. A hidden admin account is added ref [1], [3]:  

```
*net user svc_updater P@ss123! /add*,
*net localgroup administrators svc_updater /add*)
```

and a signed Hyper-V VHDX (`*windows_storage.vhdx*`) containing Cobalt
Strike and the 3AM encryptor is transferred over SMB. Credential dumping
from *lsass.exe* and *net group "domain admins" /DOMAIN* follow, before
the payload encrypts mapped drives and drops *README_3AM.txt*.  

By performing such attack, the threat actor maintains persistence and
can exfiltrates available data towards any server he controls.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Social Engineering |
| Surface | Mobile, Windows, Microsoft::Teams, Mobile::iOS, Mobile::Android, Customer Support, Windows::Desktop, Email, Remote Access |
| ATT&CK | [`T1624`](https://attack.mitre.org/techniques/T1624) Mobile : Event Triggered Execution<br>[`T1566`](https://attack.mitre.org/techniques/T1566) Phishing<br>[`T1566.004`](https://attack.mitre.org/techniques/T1566/004) Phishing: Spearphishing Voice<br>[`T1210`](https://attack.mitre.org/techniques/T1210) Exploitation of Remote Services<br>[`T1033`](https://attack.mitre.org/techniques/T1033) System Owner/User Discovery<br>[`T1016`](https://attack.mitre.org/techniques/T1016) System Network Configuration Discovery<br>[`T1219`](https://attack.mitre.org/techniques/T1219) Remote Access Tools<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1105`](https://attack.mitre.org/techniques/T1105) Ingress Tool Transfer |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs initial user's interaction to gain access
to the platform. For example assistance, accept invitation to
a fake technical support or other "assistance".

**Kill chain** (phase 4 of 18, stage Initial Foothold): … Weaponization → Delivery → **Social Engineering** → Exploitation → Persistence …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Social engineering attack<br>using Microsoft Teams +2"])
        kc4(["Social Engineering<br>this threat"])
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Virtual machine deployment<br>detection evasion<br>technique"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access"])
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
    class kc4 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc4 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Data Breach<br>Impairement<br>Reputational Damages<br>Business disruption | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Spoofing<br>Elevation of privilege | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Social Engineering | Techniques aimed at the manipulation of people to perform unsafe actions. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Teams | Microsoft Teams communication and collaboration platform |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |
| Email | Email infrastructure and services |
| Remote Access | Remote access solutions (non-VPN) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1566`](https://attack.mitre.org/techniques/T1566) | Phishing | Initial Access | *No rule* | Adversaries may send phishing messages to gain access to victim systems. |
| [`T1566.004`](https://attack.mitre.org/techniques/T1566/004) | Phishing: Spearphishing Voice | Initial Access | *No rule* | Adversaries may use voice communications to ultimately gain access to victim systems. |
| [`T1624`](https://attack.mitre.org/techniques/T1624) | Mobile : Event Triggered Execution | Persistence | *No rule* | Adversaries may establish persistence using system mechanisms that trigger execution based on specific events. |
| [`T1016`](https://attack.mitre.org/techniques/T1016) | System Network Configuration Discovery | Discovery | *No rule* | Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. |
| [`T1033`](https://attack.mitre.org/techniques/T1033) | System Owner/User Discovery | Discovery | *No rule* | Adversaries may attempt to identify the primary user, currently logged in user, set of users that commonly uses a system, or whether a user is actively using the system. |
| [`T1210`](https://attack.mitre.org/techniques/T1210) | Exploitation of Remote Services | Lateral Movement | *No rule* | Adversaries may exploit remote services to gain unauthorized access to internal systems once inside of a network. |
| [`T1105`](https://attack.mitre.org/techniques/T1105) | Ingress Tool Transfer | Command and Control | *No rule* | Adversaries may transfer tools or other files from an external system into a compromised environment. |
| [`T1219`](https://attack.mitre.org/techniques/T1219) | Remote Access Tools | Command and Control | *No rule* | An adversary may use legitimate remote access tools to establish an interactive command and control channel within a network. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Impersonate IT support via a spoofed phone call to deceive a victim and gain a remote access
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr3{{"Social engineering attack<br>using Microsoft Teams"}}
        thr4{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr5{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Social Engineering"]
        thr1{{"Impersonate IT support via<br>a spoofed phone call to<br>deceive a victim and gain<br>a remote access"}}
    end
    subgraph lane3["Defense Evasion"]
        thr2{{"Virtual machine deployment<br>detection evasion<br>technique"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 ==>|"implemented"| thr1
    thr4 -->|"precedes"| thr1
    thr5 ==>|"implemented"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Social engineering attack using Microsoft Teams](social-engineering-attack-using-microsoft-teams.md) | atomicity | In one of the ransomware campaigns is observed that the threat actors are purchasing intentionally Teams accounts which are used further for impersonation purposes. Example: 3AM Ransomware activities. Further the threat actor groups use these accounts for Teams-vishing, which means using “email bombing” to overload a targeted organisation's employees with unwanted emails, and then making a voice or video call over Microsoft Teams posing as a tech support team member to deceive that employee into allowing remote access to their computer ref [1]. |
| `succeeds` | [Spearphishing with an attachment extension .rdp](spearphishing-with-an-attachment-extension-rdp.md) | sequence | A threat actor may send emails with a .rdp attachment to entice the victim to establish a remote destop session with a server under attacker control. The RDP session might have broad device mapping configured granting the attacker some access back to local drives. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://news.sophos.com/en-us/2025/05/20/a-familiar-playbook-with-a-twist-3am-ransomware-actors-dropped-virtual-machine-with-vishing-and-quick-assist](https://news.sophos.com/en-us/2025/05/20/a-familiar-playbook-with-a-twist-3am-ransomware-actors-dropped-virtual-machine-with-vishing-and-quick-assist) |
| Public | 2 | [https://www.bleepingcomputer.com/news/security/3am-ransomware-uses-spoofed-it-calls-email-bombing-to-breach-networks/](https://www.bleepingcomputer.com/news/security/3am-ransomware-uses-spoofed-it-calls-email-bombing-to-breach-networks/) |
| Public | 3 | [https://www.intrinsec.com/wp-content/uploads/2024/01/TLP-CLEAR-2024-01-09-ThreeAM-EN-Information-report.pdf](https://www.intrinsec.com/wp-content/uploads/2024/01/TLP-CLEAR-2024-01-09-ThreeAM-EN-Information-report.pdf) |
| Public | 4 | [https://www.security.com/threat-intelligence/3am-ransomware-lockbit](https://www.security.com/threat-intelligence/3am-ransomware-lockbit) |
| Public | 5 | [https://www.ransomlook.io/group/3am](https://www.ransomlook.io/group/3am) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `c4456134-df7b-4969-b5ff-a24794996890` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-02` |
| Modified | `2025-06-02` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
