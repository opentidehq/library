[Catalogue](../README.md) / [Threat vectors](README.md)

# Passing SeDebugPrivilege to AdjustTokenPrivilege API elevating privileges of a running process

*Threat vector · `threat::1.0` · version 1 · modified 2022-11-17 · TLP:CLEAR*

A threat actor can attempt to escalate privileges from a user or 
administrator context to NT SYSTEM by using the SeDebugPrivilege to adjust 
the memory of running process with a call to the AdjustTokenPrivilege API. 
This method uses built-in Windows APIs and commands to escalate privileges 
by changing the privileges of the running process in-memory. See Palantir 
reference. 

The intention of access token impersonation/theft is to grant a process the 
same permissions as another running process with a specific context, often 
NT SYSTEM. This may increase the capabilities of the now-elevated process 
or reduce its probability of detection.

For access token impersonation an adversary can use standard command-line 
shell to initiate 'runas' commands or to use payloads that call Windows 
token APIs directly. The changes in Windows API calls can manipulate 
access tokens for further account access and malicious purposes.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Privilege Escalation |
| Surface | Windows, OAuth / OIDC, Windows::Desktop, Application Layer::WMI, Remote Access, Web Servers |
| ATT&CK | [`T1134.001`](https://attack.mitre.org/techniques/T1134/001) Access Token Manipulation: Token Impersonation/Theft |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** On an already compromised Windows endpoint in a user or administrator 
context that has SeDebugPrivilege assigned (rarely on user context). 
Windows servers and windows workstations/laptops - anything 
Windows.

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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement<br>Data Breach | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Elevation of privilege<br>Modify privileges<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify privileges or permissions<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Windows::Desktop | Microsoft Windows desktop editions |
| Application Layer::WMI | Windows Management Instrumentation remote management protocol |
| Remote Access | Remote access solutions (non-VPN) |
| Web Servers | HTTP servers and reverse proxies |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134.001`](https://attack.mitre.org/techniques/T1134/001) | Access Token Manipulation: Token Impersonation/Theft | Privilege Escalation, Stealth | *No rule* | Adversaries may duplicate then impersonate another user's existing token to escalate privileges and bypass access controls. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://blog.malwarebytes.com/threat-analysis/2021/06/kimsuky-apt-continues-to-target-south-korean-government-using-appleseed-backdoor/](https://blog.malwarebytes.com/threat-analysis/2021/06/kimsuky-apt-continues-to-target-south-korean-government-using-appleseed-backdoor/) |
| Public | 2 | [https://attack.mitre.org/techniques/T1134/](https://attack.mitre.org/techniques/T1134/) |
| Public | 3 | [https://pentestlab.blog/2017/04/03/token-manipulation/](https://pentestlab.blog/2017/04/03/token-manipulation/) |
| Public | 4 | [https://adsecurity.org/?page_id=1821#TOKENElevate](https://adsecurity.org/?page_id=1821#TOKENElevate) |
| Public | 5 | [https://juggernaut-sec.com/dumping-credentials-mimikatz-lsa-dump/](https://juggernaut-sec.com/dumping-credentials-mimikatz-lsa-dump/) |
| Public | 6 | [https://attack.mitre.org/techniques/T1134/001/](https://attack.mitre.org/techniques/T1134/001/) |
| Public | 7 | [https://docs.rapid7.com/metasploit/meterpreter-getsystem/](https://docs.rapid7.com/metasploit/meterpreter-getsystem/) |
| Public | 8 | [https://www.mcafee.com/enterprise/en-us/assets/reports/rp-cuba-ransomware.pdf](https://www.mcafee.com/enterprise/en-us/assets/reports/rp-cuba-ransomware.pdf) |
| Public | 9 | [https://blog.palantir.com/windows-privilege-abuse-auditing-detection-and-defense-3078a403d74e](https://blog.palantir.com/windows-privilege-abuse-auditing-detection-and-defense-3078a403d74e) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `5d373113-18f9-41bb-bdde-3abbfa53cb86` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-11-16` |
| Modified | `2022-11-17` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
