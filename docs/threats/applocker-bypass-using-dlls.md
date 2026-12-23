[Catalogue](../README.md) / [Threat vectors](README.md)

# AppLocker bypass using DLLs

*Threat vector · `threat::1.0` · version 1 · modified 2025-07-10 · TLP:CLEAR*

AppLocker bypass using DLLs involves exploiting the way Windows loads DLLs
into processes. An attacker can create a malicious DLL that mimics a
legitimate one, which is allowed to run by AppLocker. When a legitimate
application loads the malicious DLL, it can execute arbitrary code,
effectively bypassing AppLocker restrictions.

A threat actor can bypass AppLocker application whitelisting using DLL
libraries. The reason is that there is no a mechanism for blocking out some
of the default DLLs. 

Additionally, DLLs are not executed directly by the operating system;
instead, they are loaded into the memory space of a process. This makes
it challenging for AppLocker to detect and block malicious DLLs activities.

There are several techniques that can be used to bypass AppLocker
using DLLs:

- DLL Hijacking - a threat actor can create a malicious DLL with the same
  name as a legitimate DLL that is already allowed by AppLocker. When the
  legitimate application loads the DLL, it will load the malicious one
  instead, allowing the attacker to execute arbitrary code.
- DLL Preloading - a threat actor can create a malicious DLL that is loaded
  before the legitimate DLL. This can be done by placing the malicious DLL in
  a directory that is searched before the directory containing the legitimate
  DLL.
- DLL Side-Loading: An attacker can create a malicious DLL that is loaded by
  a legitimate application that is allowed by AppLocker. The malicious DLL can
  then execute arbitrary code.

### DLL hijacking mimics a legitimate DLL name in AppLocker

An attacker can create a malicious DLL with the same name as a legitimate
one, which is allowed to run by AppLocker. The malicious DLL is placed in a
directory that is searched before the legitimate DLL's location.

### Loading a malicious DLL

When a legitimate application loads the malicious DLL, Windows will load the
malicious DLL instead of the legitimate one. This allows the attacker to
execute arbitrary code, bypassing AppLocker restrictions.

### REGSRV32 binary can bypass AppLocker restrictions by executing malicious DLL

Regsvr32.exe is a trusted Windows binary which can be used to bypass
AppLocker restrictions by executing a malicious DLL (e.g., cmd.dll).
Since regsvr32.exe is typically allowed by AppLocker policies and doesn't
rely on cmd.exe or powershell.exe, it can be used to load and run arbitrary
code through exported functions like `DllRegisterServer`. This allows
attackers to execute commands or scripts while avoiding detection and
bypassing common application whitelisting controls ref [1].

### An example of AppLocker bypass using DLLs

As an example to bypass Windows AppLocker a threat actor can create a
malicious DLL named `search.dll` and place it in the `C:\Windows` directory.
When the Windows Search service loads the `search.dll` DLL, it will load the
malicious one instead of the legitimate one.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Windows::Desktop, Customer Support |
| Actors | [Enterprise] APT29, APT29, [Enterprise] Lazarus Group, Lazarus Group |
| ATT&CK | [`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The target must be a Windows environment with AppLocker enabled in
whitelisting mode. The attacker requires initial code execution on the
system (e.g., via phishing or exploit) and the ability to drop or register
a DLL alongside a permitted LOLbin.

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
        kc11(["Privilege Escalation<br>AppLocker bypass"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc11 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Impairement<br>Legal and regulatory<br>Data Breach<br>Lose Capabilities | Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Legal and regulatory costs<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Information Disclosure<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of AppLocker bypass using DLLs
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr1{{"AppLocker bypass using<br>DLLs"}}
        thr3{{"AppLocker enumerating<br>policy bypass"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"AppLocker bypass"}}
    end
    thr4{{"AppLocker bypass using<br>writable folders"}}
    thr2 ==>|"implemented"| thr1
    thr2 ==>|"implemented"| thr3
    thr2 ==>|"implemented"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://umsundu.co.uk/posts/Breaking-Windows-Bypassing-AppLocker-When-PowerShell-and-CMD-Are-Locked-Down](https://umsundu.co.uk/posts/Breaking-Windows-Bypassing-AppLocker-When-PowerShell-and-CMD-Are-Locked-Down) |
| Public | 2 | [https://security.stackexchange.com/questions/183021/how-does-this-applocker-bypass-work-exactly-squibblydoo](https://security.stackexchange.com/questions/183021/how-does-this-applocker-bypass-work-exactly-squibblydoo) |
| Public | 3 | [https://insights.sei.cmu.edu/blog/bypassing-application-whitelisting](https://insights.sei.cmu.edu/blog/bypassing-application-whitelisting) |
| Public | 4 | [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/dll-rules-in-applocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/dll-rules-in-applocker) |
| Public | 5 | [https://www.cyberis.com/article/cve-2021-20047-dll-search-order-hijacking-vulnerability](https://www.cyberis.com/article/cve-2021-20047-dll-search-order-hijacking-vulnerability) |
| Public | 6 | [https://medium.com/@Idabian/abusing-applocker-misconfigurations-powershell-without-powershell-part-2-24d61ce3202f](https://medium.com/@Idabian/abusing-applocker-misconfigurations-powershell-without-powershell-part-2-24d61ce3202f) |
| Public | 7 | [https://www.csoonline.com/article/1311082/north-koreas-lazarus-deploys-rootkit-via-applocker-zero-day-flaw.html](https://www.csoonline.com/article/1311082/north-koreas-lazarus-deploys-rootkit-via-applocker-zero-day-flaw.html) |
| Public | 8 | [https://www.securityweek.com/windows-zero-day-exploited-by-north-korean-hackers-in-rootkit-attack](https://www.securityweek.com/windows-zero-day-exploited-by-north-korean-hackers-in-rootkit-attack) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `a73c2506-8584-4c0b-bfdc-52e33c8bd229` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-10` |
| Modified | `2025-07-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
