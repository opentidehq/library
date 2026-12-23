[Catalogue](../README.md) / [Threat vectors](README.md)

# authentication bypass on Ivanti Connect Secure appliances

*Threat vector · `threat::1.0` · version 1 · modified 2024-01-29 · TLP:CLEAR*

### chained exploitation of CVE-2023-46805 or CVE-2024-21893 together with CVE-2024-21887.

Attackers may chain exploits on vulnerabilities CVE-2023-46805 and 
CVE-2024-21893 on Ivanti Connect Secure (ICS) appliances (that provide 
remote VPN access to corporate infrastructures) to fully compromise the 
vulnerale appliance.  

The code on the appliance checks whether access to the requested uri_path 
requires authentication or not. For endpoint `/api/v1/totp/user-backup-code` 
the check is done only on the start of the string.  

So an attacker can append additional characters that are passed to the 
webserver without additional checks. Using path traversal technique, it is 
then possible to access API endpoints that would require authentication 
when accessed directly. For example, successful request to 
`/api/v1/totp/user-backup-code/../../system/system-information` will return
the system information.  

CVE-2023-46805 allows then to access any other uri_path without 
authentication and enables exploitation of CVE-2024-21887.

Later it was reported that initial mitigations for CVE-2023-46805 could be 
by passed by exploiting CVE-2024-21893 to bypass authentication and 
enabling CVE-2024-21887 without using vulnerable uri paths or to drop 
custom webshells ([BUSHWALK](https://advantage.mandiant.com/malware/malware--96732cf0-d99a-501b-9646-c49f2b30dd5a) 
[LIGHTWIRE](https://advantage.mandiant.com/malware/malware--089bf6cc-9b67-5bd5-8fd3-3330e7cedf7e) 
[CHAINLINE](https://advantage.mandiant.com/malware/malware--4a3560fd-5ec5-5581-a8f7-1c888d28186b) 
and others have been observed.  

Exploitation of the SSRF generates up to 2 log events:
- AUT31556 on `/dana-ws/saml.ws`
- ERR31093: Program saml-server recently failed. 

Likewise, exploition of CVE-2024-21893 or CVE-2024-22024 enables 
exploitation of CVE-2024-21887.

### Other TTPs

- *Configuration and data theft* Exfiltration of configuration or cache 
data either in the response to the request (so on apparently legit activity)
or by replacing or creating a new file under unauthenticated uri path.
- CAV Web Server Log Exfiltration 
- Internal Check tool tampering
- System log clearing: In some instances, logs have been cleared using the legitimate system 
utility therefore generating event ID ADM20599.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Exploitation |
| Surface | Embedded, Remote Access, VPN |
| Actors | Gelsemium |
| ATT&CK | [`T1011`](https://attack.mitre.org/techniques/T1011) Exfiltration Over Other Network Medium<br>[`T1041`](https://attack.mitre.org/techniques/T1041) Exfiltration Over C2 Channel<br>[`T1070`](https://attack.mitre.org/techniques/T1070) Indicator Removal<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Ivanti Connect Secure appliance vulnerable to authentication bypass (CVE-2023-46805)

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
        kc6(["Persistence<br>Web Shell Attacks"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Business disruption<br>Operating costs<br>Reputational Damages<br>Data Breach | Business disruption<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Infrastructure Compromise<br>Elevation of privilege<br>Log tampering<br>Modify configuration<br>Tampering<br>New Accounts | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Log tampering or modification<br>Modify configuration or services<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Ability to create new arbitrary user accounts. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Remote Access | Remote access solutions (non-VPN) |
| VPN | Virtual Private Network solutions and tunnelling protocols |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Gelsemium | `misp::2dd31182-bae1-48ed-8bb3-805a3df89783` | misp | The Gelsemium group has been active since at least 2014 and was described in the past by a few security companies. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1070`](https://attack.mitre.org/techniques/T1070) | Indicator Removal | Stealth | *No rule* | Adversaries may selectively delete or modify artifacts generated to reduce indications of their presence and blend in with legitimate activity. |
| [`T1011`](https://attack.mitre.org/techniques/T1011) | Exfiltration Over Other Network Medium | Exfiltration | *No rule* | Adversaries may attempt to exfiltrate data over a different network medium than the command and control channel. |
| [`T1041`](https://attack.mitre.org/techniques/T1041) | Exfiltration Over C2 Channel | Exfiltration | *No rule* | Adversaries may steal data by exfiltrating it over an existing command and control channel. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of authentication bypass on Ivanti Connect Secure appliances
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"authentication bypass on<br>Ivanti Connect Secure<br>appliances"}}
        thr2{{"Command injection on web<br>components of Ivanti<br>Connect Secure appliances"}}
    end
    subgraph lane2["Persistence"]
        thr3{{"Web Shell Attacks"}}
    end
    thr2 <-.->|"synergize"| thr1
    thr3 -.->|"enabled"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/](https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/) |
| Public | 2 | [https://attackerkb.com/topics/AdUh6by52K/cve-2023-46805/rapid7-analysis?referrer=etrblog](https://attackerkb.com/topics/AdUh6by52K/cve-2023-46805/rapid7-analysis?referrer=etrblog) |
| Public | 3 | [https://www.mandiant.com/resources/blog/investigating-ivanti-zero-day-exploitation](https://www.mandiant.com/resources/blog/investigating-ivanti-zero-day-exploitation) |
| Public | 4 | [https://www.mandiant.com/resources/blog/investigating-ivanti-exploitation-persistence](https://www.mandiant.com/resources/blog/investigating-ivanti-exploitation-persistence) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `810057c6-cb84-41e4-add4-ae56b52c8ab7` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-01-15` |
| Modified | `2024-01-29` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
