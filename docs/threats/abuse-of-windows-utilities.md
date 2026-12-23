[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of Windows Utilities

*Threat vector · `threat::1.0` · version 1 · modified 2024-10-30 · TLP:CLEAR*

Advanced threat actors frequently abuse legitimate Windows utilities to execute 
malicious code, evade detection, and maintain persistence. This technique, known 
as Living off the Land Binaries (LoLBins), leverages trusted applications to 
carry out unauthorized actions.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Windows::Desktop |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Wizard Spider, UNC1878, [Enterprise] APT38, Lazarus Group |
| ATT&CK | [`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution<br>[`T1197`](https://attack.mitre.org/techniques/T1197) BITS Jobs<br>[`T1218.004`](https://attack.mitre.org/techniques/T1218/004) System Binary Proxy Execution: InstallUtil<br>[`T1563`](https://attack.mitre.org/techniques/T1563) Remote Service Session Hijacking<br>[`T1140`](https://attack.mitre.org/techniques/T1140) Deobfuscate/Decode Files or Information<br>[`T1218.010`](https://attack.mitre.org/techniques/T1218/010) System Binary Proxy Execution: Regsvr32<br>[`T1218.005`](https://attack.mitre.org/techniques/T1218/005) System Binary Proxy Execution: Mshta |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must have access to a Windows environment where they can execute 
built-in utilities. Limited user privileges may suffice, 
but administrative privileges enhance the potential impact.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc6(["Persistence<br>Abuse Windows Utilities to<br>Enable Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Network service discovery<br>+1"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>FileFix technique abuses<br>Windows Explorer to<br>execute commands +2"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6,kc7,kc10,kc13 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>Reputational Damages<br>Business disruption<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Modify configuration<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1197`](https://attack.mitre.org/techniques/T1197) | BITS Jobs | Execution, Persistence, Stealth | *No rule* | Adversaries may abuse BITS jobs to persistently execute code and perform various background tasks. |
| [`T1140`](https://attack.mitre.org/techniques/T1140) | Deobfuscate/Decode Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may use [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) to hide artifacts of an intrusion from analysis. |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |
| [`T1218.004`](https://attack.mitre.org/techniques/T1218/004) | System Binary Proxy Execution: InstallUtil | Stealth | *No rule* | Adversaries may use InstallUtil to proxy execution of code through a trusted Windows utility. |
| [`T1218.005`](https://attack.mitre.org/techniques/T1218/005) | System Binary Proxy Execution: Mshta | Stealth | *No rule* | Adversaries may abuse mshta.exe to proxy execution of malicious .hta files and Javascript or VBScript through a trusted Windows utility. |
| [`T1218.010`](https://attack.mitre.org/techniques/T1218/010) | System Binary Proxy Execution: Regsvr32 | Stealth | *No rule* | Adversaries may abuse Regsvr32.exe to proxy execution of malicious code. |
| [`T1563`](https://attack.mitre.org/techniques/T1563) | Remote Service Session Hijacking | Lateral Movement | *No rule* | Adversaries may take control of preexisting sessions with remote services to move laterally in an environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Abuse of Windows Utilities
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr3{{"Abuse Windows Utilities to<br>Enable Persistence"}}
    end
    subgraph lane2["Defense Evasion"]
        thr15{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Discovery"]
        thr9{{"Network service discovery"}}
        thr16{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane4["Execution"]
        thr1{{"Abuse of Windows Utilities"}}
        thr2{{"Abuse of mshta"}}
        thr4{{"Abuse Windows Utilities to<br>Side-Load Malicious DLLs"}}
        thr5{{"Download and Execute<br>Payloads with Windows<br>Utilities"}}
        thr7{{"Leverage Windows Utilities<br>for Proxy Execution of<br>Malicious Code"}}
        thr8{{"Malicious Code Execution<br>with Windows Utilities"}}
        thr10{{"Use Windows utilities to<br>manipulate a local account<br>or group"}}
        thr11{{"PowerShell usage for<br>credential manipulation"}}
        thr12{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr6{{"FileFix technique abuses<br>Windows Explorer to<br>execute commands"}}
        thr13{{"Windows credential access<br>attempt"}}
        thr14{{"Password hash cracking on<br>Windows"}}
    end
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr1 ==>|"implemented"| thr4
    thr1 ==>|"implemented"| thr5
    thr1 ==>|"implemented"| thr6
    thr1 ==>|"implemented"| thr7
    thr1 ==>|"implemented"| thr8
    thr1 ==>|"implemented"| thr9
    thr1 ==>|"implemented"| thr10
    thr10 -->|"precedes"| thr11
    thr10 -->|"precedes"| thr12
    thr10 -->|"precedes"| thr3
    thr13 -->|"precedes"| thr1
    thr13 -->|"precedes"| thr14
    thr13 -->|"precedes"| thr15
    thr13 -->|"precedes"| thr16
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview](https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview) |
| Public | 2 | [https://redcanary.com/threat-detection-report/techniques/dll-search-order-hijacking/](https://redcanary.com/threat-detection-report/techniques/dll-search-order-hijacking/) |
| Public | 3 | [https://lolbas-project.github.io/](https://lolbas-project.github.io/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d5039f2c-9fcc-4ba3-ad6a-da8c891ba745` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-10-30` |
| Modified | `2024-10-30` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
