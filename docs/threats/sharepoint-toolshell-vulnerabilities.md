[Catalogue](../README.md) / [Threat vectors](README.md)

# SharePoint ToolShell vulnerabilities

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-16 · TLP:CLEAR*

SharePoint zero-day vulnerabilities, known also as `ToolShell` are affecting
on-premise Microsoft SharePoint servers, which enable the attackers to
execute code on SharePoint servers without authentication, bypassing
security mechanisms. This vulnerabilities are considered with a high
security risk because they may lead to a remote code execution (RCE)
and a fully compromise of a SharePoint environment. 

What is known until now for these vulnerabilities is that a threat actor
deploys initially a malicious ASPX file `spinstall0.aspx`, also knows as
`SharpyShell`. The malicious file purpose is to extract and leak
cryptographic secrets from the SharePoint server using a simple GET request.
The goal of the threat actor is to obtain the server's MachineKey
configuration, including the critical ValidationKey , which are essential
for generating valid payloads ref [1].    

With these keys, the attackers can effectively turn any authenticated
SharePoint request into a remote code execution opportunity, bypassing the
need for credentials and gaining full control of the server.  

The attacker then uses a tool called `ysoserial` to craft their own valid
SharePoint token for remote code execution with full persistence and no
authentication ref [2].

It was identified successful zero-day exploitation in the SharePoint systems
of at least seven Union entities. But those incidents were not considered
as severe incident because the Defender EDR blocked post-compromise attempts.
Based on the current analysis and investigation there was not detected any
leak of credentials used for post-exploitation activities.

At this moment Microsoft released new SharePoint patches to fix these
vulnerabilities. Microsoft has released security updates that fully protect
customers using all supported versions of SharePoint affected by these two
vulnerabilities. For more information about patching review the customer
guidance for SharePoint vulnerability ref [3],[4].

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Highly significant incident |
| Kill chain | Defense Evasion |
| Surface | Microsoft::SharePoint, Windows, Web Servers, Customer Support, Windows::Desktop, Remote Access, Microsoft::System Center |
| Actors | [Enterprise] Threat Group-3390, APT27, [Enterprise] ZIRCONIUM, APT31, [Enterprise] MoustachedBouncer, Storm-2603 |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1212`](https://attack.mitre.org/techniques/T1212) Exploitation for Credential Access<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Vulnerable SharePoint server allowing unauthenticated requests leading to
remote code execution.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc7(["Defense Evasion<br>this threat"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Data Breach<br>Identity Theft<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Infrastructure Compromise<br>Information Disclosure<br>Spoofing<br>Tampering | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::SharePoint | Microsoft SharePoint document management and collaboration |
| Windows | Microsoft Windows operating systems (all versions) |
| Web Servers | HTTP servers and reverse proxies |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Threat Group-3390](https://attack.mitre.org/groups/G0027)<br>*also Earth Smilodon, TG-3390, Emissary Panda, BRONZE UNION and 4 more* | `att&ck::G0027` | att&ck | [Threat Group-3390](https://attack.mitre.org/groups/G0027) is a Chinese threat group that has extensively used strategic Web compromises to target victims. |
| APT27 | `misp::834e0acd-d92a-4e38-bb14-dc4159d7cb32` | misp | A China-based actor that targets foreign embassies to collect data on government, defence, and technology sectors. |
| [[Enterprise] ZIRCONIUM](https://attack.mitre.org/groups/G0128)<br>*also APT31, Violet Typhoon* | `att&ck::G0128` | att&ck | [ZIRCONIUM](https://attack.mitre.org/groups/G0128) is a threat group operating out of China, active since at least 2017, that has targeted individuals associated with the 2020 US presidential election and prominent leaders in the… |
| APT31 | `misp::6bf7e6b6-5917-45a6-9567-f0baba79768c` | misp | FireEye characterizes APT31 as an actor specialized on intellectual property theft, focusing on data and projects that make a particular organization competetive in its field. |
| [[Enterprise] MoustachedBouncer](https://attack.mitre.org/groups/G1019) | `att&ck::G1019` | att&ck | [MoustachedBouncer](https://attack.mitre.org/groups/G1019) is a cyberespionage group that has been active since at least 2014 targeting foreign embassies in Belarus. |
| Storm-2603 | `misp::981402be-3b2d-4310-a7c6-c773aec869c1` | misp | The group Microsoft tracks as Storm-2603 is assessed with medium confidence to be a China-based threat actor. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1212`](https://attack.mitre.org/techniques/T1212) | Exploitation for Credential Access | Credential Access | *No rule* | Adversaries may exploit software vulnerabilities in an attempt to collect credentials. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.trendmicro.com/en_us/research/25/g/cve-2025-53770-and-cve-2025-53771-sharepoint-attacks.html](https://www.trendmicro.com/en_us/research/25/g/cve-2025-53770-and-cve-2025-53771-sharepoint-attacks.html) |
| Public | 2 | [https://research.eye.security/sharepoint-under-siege](https://research.eye.security/sharepoint-under-siege) |
| Public | 3 | [https://msrc.microsoft.com/blog/2025/07/customer-guidance-for-sharepoint-vulnerability-cve-2025-53770](https://msrc.microsoft.com/blog/2025/07/customer-guidance-for-sharepoint-vulnerability-cve-2025-53770) |
| Public | 4 | [https://thehackernews.com/2025/07/microsoft-releases-urgent-patch-for.html](https://thehackernews.com/2025/07/microsoft-releases-urgent-patch-for.html) |
| Public | 5 | [https://support.microsoft.com/en-us/topic/description-of-the-security-update-for-sharepoint-enterprise-server-2016-july-8-2025-kb5002744-9196e240-c76d-4bb0-b16c-6f7d6645a1f0](https://support.microsoft.com/en-us/topic/description-of-the-security-update-for-sharepoint-enterprise-server-2016-july-8-2025-kb5002744-9196e240-c76d-4bb0-b16c-6f7d6645a1f0) |
| Public | 6 | [https://securityaffairs.com/180267/apt/microsoft-linked-attacks-on-sharepoint-flaws-to-china-nexus-actors.html](https://securityaffairs.com/180267/apt/microsoft-linked-attacks-on-sharepoint-flaws-to-china-nexus-actors.html) |
| Public | 7 | [https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities](https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities) |
| Public | 8 | [https://thehackernews.com/2025/07/storm-2603-exploits-sharepoint-flaws-to.html](https://thehackernews.com/2025/07/storm-2603-exploits-sharepoint-flaws-to.html) |
| Public | 9 | [https://thehackernews.com/2025/07/microsoft-links-ongoing-sharepoint.html](https://thehackernews.com/2025/07/microsoft-links-ongoing-sharepoint.html) |
| Public | 10 | [https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities](https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `55227203-38dc-406b-943a-9c1c6023d1cd` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-28` |
| Modified | `2025-08-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
