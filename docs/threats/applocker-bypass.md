[Catalogue](../README.md) / [Threat vectors](README.md)

# AppLocker bypass

*Threat vector · `threat::1.0` · version 2 · modified 2025-07-23 · TLP:CLEAR*

### AppLocker rules types 

AppLocker can be found from within the Group Policy Management at _Local Computer Policy ->
Computer Configuration -> Windows Settings -> Security Settings -> Application Control Policies_.
Four rule types are available:  
- Executable rules: enforces the rules for executable files (`.exe`).
- Windows Installer rules: enforces the rules for windows installer files (`.msi`).
- Script rules: enforces the rules for PowerShell, JScript, VB and older file formats (`.cmd`, `.bat`).
- Package app rules: enforces the rules for packages that can be installed through Microsoft Store.

### Enumerating AppLocker policies

AppLocker policies can be enumerated using the registry query functionality, as show below:
`reg query HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\SrpV2\`

## Several strategies are available:


### Bypassing leveraging trusted folders

There are several writable folders within `C:\WINDOWS` where standard users have write permissions by default.
`accesschk.exe` from Sysinternals Suite can be used to find folders that are writable and can be leveraged.
Furthermore, `icacls.exe` can be used to determine if we also have execute rights within the targeted folder.
By moving a binaryfile (for example) to the folder with execute rights, it is possible to execute the binary.

### Bypassing using DLLs

From the initial setup there was no option of blocking out DLLs by default, resulting in another way of bypassing
the application whitelisting. Note that AppLocker configuration can be further tweaked to restrict the usage of
DLLs by enabling DLL rule collection from within the AppLocker properties.

### Bypassing using Alternate Data Stream

Another method to bypass AppLocker involves embedding an executable into another file, known as an 
alternate data stream (ADS), and then executing the EXE from the ADS. AppLocker rules do not prevent executables
from running within an ADS.

### Bypassing using third parties

Third party tools or software can be used to bypass the AppLocker policy. However, this is conditional, as it
requires the system to have installed these tools on it. An example would be using Python or Perl.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Localised incident |
| Kill chain | Privilege Escalation |
| Surface | Active Directory, Windows, Windows::Desktop |
| Actors | Lazarus Group, Volt Typhoon |
| ATT&CK | [`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have administrative privileges on Windows systems within 
the enterprise network.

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
        kc7(["Defense Evasion<br>AppLocker enumerating<br>policy bypass +1"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>Business disruption<br>Reputational Damages<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Increased operating costs |
| Leverage | Modify configuration<br>Modify privileges<br>Software installation | Modify configuration or services<br>Modify privileges or permissions<br>Software installation or code modification |
| Viability | Environment dependent | Depends |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| Volt Typhoon | `misp::f02679fa-5e85-4050-8eb5-c2677d93306f` | misp | [Microsoft] Volt Typhoon, a state-sponsored actor based in China that typically focuses on espionage and information gathering. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of AppLocker bypass
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr2{{"AppLocker enumerating<br>policy bypass"}}
        thr4{{"AppLocker bypass using<br>DLLs"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr1{{"AppLocker bypass"}}
    end
    thr3{{"AppLocker bypass using<br>writable folders"}}
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr1 ==>|"implemented"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implemented` | [AppLocker enumerating policy bypass](applocker-enumerating-policy-bypass.md) | atomicity | One of the methods to bypass an Applocker is to enumerate AppLocker policies. A vulnerability in these policies can lead to compromise AppLocker defence mechanisms and unauthorised applications access. |
| `implemented` | [AppLocker bypass using writable folders](applocker-bypass-using-writable-folders.md) | atomicity | A threat actor can place a malicious executable in a writable folder that is not restricted by AppLocker. This technique is used to bypass AppLocker controls. |
| `implemented` | [AppLocker bypass using DLLs](applocker-bypass-using-dlls.md) | atomicity | A malicious DLL can mimic a legitimate process, which is allowed to run by AppLocker. A threat actor can use this technique to bypass AppLocker protection mechanism and functionality. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://techyrick.com/applocker-bypass-windows-privilege-escalation/](https://techyrick.com/applocker-bypass-windows-privilege-escalation/) |
| Public | 2 | [https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/Generic-AppLockerbypasses.md](https://github.com/api0cradle/UltimateAppLockerByPassList/blob/master/Generic-AppLockerbypasses.md) |
| Public | 3 | [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-technical-reference](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-technical-reference) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `197c06c8-7959-4e28-9ede-b3e7b6f13442` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-02-04` |
| Modified | `2025-07-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
