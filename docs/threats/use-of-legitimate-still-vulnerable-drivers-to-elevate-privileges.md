[Catalogue](../README.md) / [Threat vectors](README.md)

# Use of legitimate still vulnerable drivers to elevate privileges

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-22 · TLP:CLEAR*

Threat actors can use legitimate and code-signed, but vulnerable drivers to 
execute kernel-level code in order to elevate privileges or disable security 
products. Such drivers can allow malicious actors to manipulate system 
components, processes, maintain persistence on a system and evade security 
products ref [1].

Microsoft and other vendors have created and maintain vulnerable driver 
lists ref [2], [6], [7], for example to thwart and isolate drivers which are 
vulnerable or with a high risk for explaoitation. The drivers with a 
previously discovered vulnerabilites can also be considered for review and
as good candidates for a block list or monitoring.  

The vulnerable signed drivers can come from a variety of vendors such as,
but not limited to, ASROCK, ASUSTeK, IBM.  

### List of some vulnerable signed drivers, which have been exploited in 
the past

- `win32k.sys` - it's a kernel-mode driver that has been exploited in
   various ways, including elevation of privilege (EoP) vulnerabilities.
- `splwow64.sys` - this is a vulnerable driver which lets local code
  escalation by abusing the print stack broker.
- `dxgkrnl.sys` - this driver is responsible for graphics rendering and has
  been vulnerable to exploits. It's related to a validation flaw enabling
  local EoP in the DirectX graphics kernel driver.
- `tdx.sys`: The TDx driver has been exploited in the past, including a
  vulnerability that allows remote code execution (RCE). Other vulnerability
  buffer over-read allows local EoP on multiple Windows versions; patched
  July 2025.
- `splwow64.sys` - this driver is responsible for print spooling and has
   been vulnerable to exploits.
- `cng.sys` - the Cryptography Next Generation (CNG) driver has been
  exploited, including a vulnerability (CVE-2020-1145) that allowed EoP.
- `msrpc.sys` - it's Microsoft Remote Procedure Call (MSRPC) driver has been
  vulnerable to exploits. 
- `ucx01000.sys` - this driver is part of the USB driver stack and has been
  exploited. 
- `ndis.sys` - the Network Driver Interface Specification (NDIS) driver has
  been vulnerable to exploits. Example for an exploit: EoP precedent where
  buffer length checks were insufficient.  
- `wdf01000.sys` - this is Windows Driver Framework (WDF) driver which can
   be exploited by the threat actors for privilege escalation and other
   purposes.
- `storport.sys` - the Storage Port driver can be vulnerable to exploits.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Windows, Windows::Desktop, Customer Support, Azure::Compute::Virtual Machines |
| Actors | Turla, [Enterprise] Turla, Caramel Tsunami |
| ATT&CK | [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) Boot or Logon Autostart Execution: Kernel Modules and Extensions<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation<br>[`T1547`](https://attack.mitre.org/techniques/T1547) Boot or Logon Autostart Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor uses software vulnerabilities in legitimate Windows or other 
driver. The adversary already has local code execution (e.g., user context),
can trigger the vulnerable IOCTL/syscall surface, and the system is not yet
patched.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc11(["Privilege Escalation<br>this threat"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Impairement | Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Tampering<br>Modify configuration<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Modify configuration or services<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |
| [[Enterprise] Turla](https://attack.mitre.org/groups/G0010)<br>*also IRON HUNTER, Group 88, Waterbug, WhiteBear and 5 more* | `att&ck::G0010` | att&ck | [Turla](https://attack.mitre.org/groups/G0010) is a cyber espionage threat group that has been attributed to Russia's Federal Security Service (FSB). |
| Caramel Tsunami | `misp::062938a2-6fa1-4217-ad73-f5e0b5186966` | misp | Caramel Tsunami is a threat actor that specializes in spyware attacks. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1547`](https://attack.mitre.org/techniques/T1547) | Boot or Logon Autostart Execution | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may configure system settings to automatically execute a program during system boot or logon to maintain persistence or gain higher-level privileges on compromised systems. |
| [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) | Boot or Logon Autostart Execution: Kernel Modules and Extensions | Persistence, Privilege Escalation | *No rule* | Adversaries may modify the kernel to automatically execute programs on system boot. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | Privilege Escalation | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.securityweek.com/dozens-of-kernel-drivers-allow-attackers-to-alter-firmware-escalate-privileges](https://www.securityweek.com/dozens-of-kernel-drivers-allow-attackers-to-alter-firmware-escalate-privileges) |
| Public | 2 | [https://www.polimetro.com/en/What-is-Microsoft-Vulnerable-Driver-Blocklist](https://www.polimetro.com/en/What-is-Microsoft-Vulnerable-Driver-Blocklist) |
| Public | 3 | [https://www.eset.com/us/about/newsroom/corporate-blog/taking-down-turla-balancing-act-between-visibility-usability-with-eset](https://www.eset.com/us/about/newsroom/corporate-blog/taking-down-turla-balancing-act-between-visibility-usability-with-eset) |
| Public | 4 | [https://securityaffairs.com/133546/intelligence/candiru-chrome-zero-day.html](https://securityaffairs.com/133546/intelligence/candiru-chrome-zero-day.html) |
| Public | 5 | [https://www.csoonline.com/article/4034988/akira-affiliates-abuse-legitimate-windows-drivers-to-evade-detection-in-sonicwall-attacks.html](https://www.csoonline.com/article/4034988/akira-affiliates-abuse-legitimate-windows-drivers-to-evade-detection-in-sonicwall-attacks.html) |
| Public | 6 | [https://www.loldrivers.io/](https://www.loldrivers.io/) |
| Public | 7 | [https://github.com/splunk/security_content/blob/develop/lookups/loldrivers.csv](https://github.com/splunk/security_content/blob/develop/lookups/loldrivers.csv) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `a5761988-391d-4cd3-8ade-690bd3315943` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-08-18` |
| Modified | `2025-08-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
