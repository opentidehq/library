[Catalogue](../README.md) / [Threat vectors](README.md)

# NTLM credentials dumping via SMB connection

*Threat vector · `threat::1.0` · version 3 · modified 2025-02-24 · TLP:CLEAR*

### Attack vector related to Outlook vulnerability CVE-2023-23397

**key point: no user interaction**  

An attacker sends an email message with an extended MAPI property with a 
UNC path pointing to an SMB network share on a threat actor-controlled 
server.  

When a vulnerable Microsoft Outlook client (CVE-2023-23397) 
receives in the inbox, it processes that email.  

Without any user interaction, a connection to the remote SMB server is 
established and the user's NTLM negotiation message are passed in the 
hearders.  

The attacker can capture this message tp replay for authentication 
against other systems that support NTLM authentication.  

The attacker may also try to crack the original password if not too 
complex.  

The outbound NTLM negotiation message is passed with SMB and WebDav 
protocols (see Didier Steven's blog).

### Attack vector using a link a user will be enticed to click on

**key point: the user needs to click on the link**  

This attack is a subset of attackers objectives when using spear 
phishing emails with a link in message body or in an attachment.

#### Attack vector using Outlook vulnerability

A vulnerability like CVE-2024-21413, also known as the MonikerLink bug, 
allows remote code execution and the leakage of local NTLM information.  

Moniker-based links exploit a logic flaw in how vulnerable versions
of Outlook process certain file types, causing files to open in
editing mode instead of the sandboxed `Protected View`.  

If the malicious link points to SMB shares controlled by the attacker,
Windows automatically attempts to authenticate using NTLM credentials
enabling threat actors to steal NTLMv2 hashes for initial access.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Exploitation |
| Surface | Windows, Microsoft::Microsoft 365, Windows::Desktop, Email, Customer Support |
| Actors | [Enterprise] APT28, APT28, TA577 |
| ATT&CK | [`T1187`](https://attack.mitre.org/techniques/T1187) Forced Authentication<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation<br>[`T1212`](https://attack.mitre.org/techniques/T1212) Exploitation for Credential Access |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** - vulnerable Outlook clients CVE-2023-23397  
- spearphising with a link to a SMB network share  
- SMB or Webdav protocols are allowed to connect to external network shares
directly or via a proxy

**Kill chain** (phase 5 of 18, stage Initial Foothold): … Delivery → Social Engineering → **Exploitation** → Persistence → Defense Evasion …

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
        kc5(["Exploitation<br>this threat"])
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
        kc13(["Credential Access"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Information Disclosure<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Email | Email infrastructure and services |
| Customer Support | Customer support and helpdesk platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| TA577 | `misp::e405b7d0-3eed-4f9d-9b68-728e9793974c` | misp | TA577 is a prolific cybercrime threat actor tracked by Proofpoint since mid-2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | Privilege Escalation | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |
| [`T1187`](https://attack.mitre.org/techniques/T1187) | Forced Authentication | Credential Access | *No rule* | Adversaries may gather credential material by invoking or forcing a user to automatically provide authentication information through a mechanism in which they can intercept that information. |
| [`T1212`](https://attack.mitre.org/techniques/T1212) | Exploitation for Credential Access | Credential Access | *No rule* | Adversaries may exploit software vulnerabilities in an attempt to collect credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of NTLM credentials dumping via SMB connection
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Lateral Movement"]
        thr2{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://msrc.microsoft.com/blog/2023/03/microsoft-mitigates-outlook-elevation-of-privilege-vulnerability/](https://msrc.microsoft.com/blog/2023/03/microsoft-mitigates-outlook-elevation-of-privilege-vulnerability/) |
| Public | 2 | [https://www.mdsec.co.uk/2023/03/exploiting-cve-2023-23397-microsoft-outlook-elevation-of-privilege-vulnerability/](https://www.mdsec.co.uk/2023/03/exploiting-cve-2023-23397-microsoft-outlook-elevation-of-privilege-vulnerability/) |
| Public | 3 | [https://community.fireeye.com/s/question/0D53x00009EiMFOCA3/outlook-0day-cve202323397-protection](https://community.fireeye.com/s/question/0D53x00009EiMFOCA3/outlook-0day-cve202323397-protection) |
| Public | 4 | [https://blog.didierstevens.com/2019/05/20/webdav-ntlm-responder/](https://blog.didierstevens.com/2019/05/20/webdav-ntlm-responder/) |
| Public | 5 | [https://blog.didierstevens.com/2017/11/13/webdav-traffic-to-malicious-sites/](https://blog.didierstevens.com/2017/11/13/webdav-traffic-to-malicious-sites/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `02311e3e-b7b8-4369-9e1e-74c0a844ae0f` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2023-03-17` |
| Modified | `2025-02-24` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
