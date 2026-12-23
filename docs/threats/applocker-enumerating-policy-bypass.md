[Catalogue](../README.md) / [Threat vectors](README.md)

# AppLocker enumerating policy bypass

*Threat vector · `threat::1.0` · version 1 · modified 2025-07-11 · TLP:CLEAR*

Enumerating policy bypass in AppLocker refers to the process of identifying
and exploiting weaknesses or vulnerabilities in AppLocker policies to run
unauthorised applications.    

A threat actor can use various methods and tools to enumerate AppLocker
policies with the goal to find weaknesses in this protection mechanism and
to exploit its whitelisting. Some of them are listed below.

### Bypass AppLocker policies

- Renaming executables method - renaming malicious executables to match the
name of an allowed application. In this way a threat actor can hide their
real malicious executables and intend in order to bypass AppLocker policies. 
- Using alternative executable extensions - using alternative executable
extensions, such as .scr or .pif, to bypass AppLocker rules.
- Enumeration of AppLocker policies tools - a threat actor can use different
enumeration tools to check if AppLocker policies are on place and what they
are blocking.

### Enumerating AppLocker policies

AppLocker policies can be enumerated using the registry query functionality,
as show below ref [5],[6]:  

'reg query HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\SrpV2\'

### Known tools for AppLocker policy enumeration

AppLocker is a Windows feature that allows administrators to control which
applications can run on a device. Threat actors often try to bypass or
enumerate AppLocker policies to execute malicious code.

- PowerShell: PowerShell is a powerful tool that can be used to enumerate
AppLocker policies. Threat actors can use PowerShell cmdlets like
`Get-AppLockerPolicy` to retrieve AppLocker policies and
`Test-AppLockerPolicy` to test whether a specific application is allowed
to run.
- AppLocker Bypass Tools: There are several tools available online that can
bypass AppLocker policies. For example, the tool named `AppLockerBypass` is
a tool that uses various techniques to bypass AppLocker policies. Another
tool used for this purpose is `BypassAppLocker`. This tool uses PowerShell
to bypass AppLocker policies.
- MSBuild: MSBuild is a legitimate Windows utility that can be used to build
and execute code. Threat actors can use MSBuild to bypass AppLocker policies
by executing malicious code.
- Rundll32 : RunDLL is a legitimate Windows utility that can be used to execute
dll. Threat actors can use RunDLL to bypass AppLocker policies.
- Regasm/Regsvr32: Regasm and Regsvr32 are legitimate Windows utilities that
can be used to register and execute DLLs. Threat actors can use these tools
to bypass AppLocker policies by executing malicious DLLs.
- Certutil: Certutil is a legitimate Windows utility that can be used to
manage certificates. Threat actors can use Certutil to bypass AppLocker
policies by executing malicious code.
- Wscript/Cscript: Wscript and Cscript are legitimate Windows utilities that
can be used to execute scripts. Threat actors can use these tools to bypass
AppLocker policies by executing malicious scripts.
- Invoke-AppLockerBypass: This is a PowerShell script that uses various
techniques to bypass AppLocker policies.
- SharpAppLocker: This is a C# tool that can be used to bypass AppLocker
policies.
- WinPEAS - WinPEAS is a powerful tool that can be used to audit and bypass
Windows security features, including AppLocker policies. For more details
related to WinPEAS Applocker enumeration usage check ref [2].

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Windows::Desktop, Customer Support |
| Actors | [Enterprise] APT29, APT29 |
| ATT&CK | [`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs to have sufficient privileges to enumerate AppLocker
policies and initial access to the targeted system. 

Required level of privileges to enumerate SharpAppLocker could be one of
the listed below:

- Local Administrator or elevated privileges
- Access to the Windows Management Instrumentation (WMI) or Windows Registry
- Ability to execute PowerShell scripts or commands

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
| Impact | Impairement<br>Data Breach<br>Lose Capabilities | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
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

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of AppLocker enumerating policy bypass
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr1{{"AppLocker enumerating<br>policy bypass"}}
        thr4{{"AppLocker bypass using<br>DLLs"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"AppLocker bypass"}}
    end
    thr3{{"AppLocker bypass using<br>writable folders"}}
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
| Public | 1 | [https://oddvar.moe/2019/02/01/bypassing-applocker-as-an-admin](https://oddvar.moe/2019/02/01/bypassing-applocker-as-an-admin) |
| Public | 2 | [https://techyrick.com/applocker-bypass-windows-privilege-escalation](https://techyrick.com/applocker-bypass-windows-privilege-escalation) |
| Public | 3 | [https://learn.microsoft.com/en-us/visualstudio/msbuild/walkthrough-using-msbuild?view=vs-2022](https://learn.microsoft.com/en-us/visualstudio/msbuild/walkthrough-using-msbuild?view=vs-2022) |
| Public | 4 | [https://deepwiki.com/peass-ng/PEASS-ng/3-winpeas](https://deepwiki.com/peass-ng/PEASS-ng/3-winpeas) |
| Public | 5 | [https://securitycafe.ro/2023/05/02/bypassing-application-whitelisting](https://securitycafe.ro/2023/05/02/bypassing-application-whitelisting) |
| Public | 6 | [https://mycloudnet.wordpress.com/2015/08/20/verify-applocker-settings-in-the-registry](https://mycloudnet.wordpress.com/2015/08/20/verify-applocker-settings-in-the-registry) |
| Public | 7 | [https://medium.com/@Idabian/abusing-applocker-misconfigurations-powershell-without-powershell-part-2-24d61ce3202f](https://medium.com/@Idabian/abusing-applocker-misconfigurations-powershell-without-powershell-part-2-24d61ce3202f) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9a1aeae5-912e-492c-b5d4-8bce91a95dae` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-11` |
| Modified | `2025-07-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
