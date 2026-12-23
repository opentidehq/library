[Catalogue](../README.md) / [Threat vectors](README.md)

# Disabling of Windows event logging through registry entries

*Threat vector · `threat::1.0` · version 3 · modified 2023-01-05 · TLP:CLEAR*

Threat actors can disable Windows event logs by adding, deleting or modifying
registry entries manually or with commands in a command-line prompt. 

The threat actor may disable the Windows Event log events manually via
Event Viewer properties or with CLI commands to disable a specific event or
all of them. Threat actors may also use script files or PowerShell to change
the registry.

If the threat actors want to disable event logging manually via registry
entries, they have to find the associated GUID to the event that will delete. The
GUID can be taken for example from Event Viewer > Select specific event log
> Event Properties > in Details select "XML view". (example for GUID id:
Giud="{BD12F3B8-4DE1-TR31-DE39RET84L12}") After this the threat actor
navigates to the registry with the GUID that needs to delete and change
the value of the dword in the registry key "Enabled" to 0.

Example: 

1. Example for disabling the logging of all event logs via registry entry:

reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog" /v Start /t REG_DWORD /d 4 /f

2. Example for disabling the logging of a specific event log via registry entry:

reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog[Log Name]" /v TypesSupported /t REG_DWORD /d 0 /f

3. Manual change in the registry of the registry key "Enable" (dword value) to 0. 
  
  Registry: 
  HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\WMI\Autologger\EventLog-System

  Dword value change in the registry key "Enable":

  "Enabled"=dword:0
  "EnableProperty"=dword:0

Example for change of Audit policies in the registries:

psexec -s -i regedit (the command needs system-level access to run)
After that in HKLM\SECURITY\Policy\PolAdtEv registry hive in the registry
editor "Edit Binary Value", 16-bit (two-byte) values can be changed to
00 00 which means no audit. For example replace the data started with 
01 00 01 00 to 00 00 00 00

- 00 00 means no auditing
- 01 00 means success auditing
- 02 00 means failure auditing
- 03 00 means all auditing

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Windows::Desktop, Remote Access, Windows::Server, Log Management, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Sandworm Team, GreyEnergy |
| ATT&CK | [`T1562.002`](https://attack.mitre.org/techniques/T1562/002) Impair Defenses: Disable Windows Event Logging |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor has gained control over a Windows endpoint and has
privileges to disable event logging (in bulk or specific entries)
through registry entries.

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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Log tampering | Log tampering or modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Server | Microsoft Windows Server editions |
| Log Management | Dedicated log management and log aggregation solutions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1562.002`](https://attack.mitre.org/techniques/T1562/002) | Impair Defenses: Disable Windows Event Logging | Defense Evasion | *No rule* | Adversaries may disable Windows event logging to limit data that can be leveraged for detections and audits. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.thewindowsclub.com/enable-or-disable-protected-event-logging-in-windows](https://www.thewindowsclub.com/enable-or-disable-protected-event-logging-in-windows) |
| Public | 2 | [https://superuser.com/questions/1516725/how-to-disable-windows-10-system-log](https://superuser.com/questions/1516725/how-to-disable-windows-10-system-log) |
| Public | 3 | [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-add](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-add) |
| Public | 4 | [https://stackoverflow.com/questions/41047761/how-to-change-dword-registry-entry-with-bat-file](https://stackoverflow.com/questions/41047761/how-to-change-dword-registry-entry-with-bat-file) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `dbbeb66b-cb18-4055-8af4-808a8efdc748` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2022-12-22` |
| Modified | `2023-01-05` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
