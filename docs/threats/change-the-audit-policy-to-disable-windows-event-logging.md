[Catalogue](../README.md) / [Threat vectors](README.md)

# Change the audit policy to disable Windows event logging

*Threat vector · `threat::1.0` · version 3 · modified 2023-01-06 · TLP:CLEAR*

A threat actor may change an audit policy setting with the purpose of
disabling Event logging for specific entries. Usually the threat actor will
disable specific audit policy entries, but other scenarios can be imagined.

For example, they can change the audit policy settings manually, with
PowerShell or other scripts, through the registries or by using
Command-line interface.

Examples: 

Command-prompt (cmd) interface:

auditpol /set /category:"Account Logon" /success:disable /failure:disable

Where /success or /failure are parameters used for disabling of successful
or failed events.

auditpol /Set /Category:* /success:disable

Where the parameter /Category is used to delete only specific category, set of
categories or all of them as shown in the example with wildcard (*) character.

auditpol /clear /y
auditpol /remove /allusers

The both commands are used to clear the audit policy settings

PowerShell commands to modify Audit policies:

auditpol /get /category:*
or auditpol /list/category
PS ~> $AuditPolicyReader::GetClassicAuditPolicy()

Example for a PowerShell script that change the audit policy to audit
successful logon events on the local computer. A threat actor can modify
the $GPO and $SecuritySettingsPath variables to target a different GPO or
security setting, also can modify $AuditSettingName and $AuditSettingValue
variables to change the audit policy to a different setting or value.

Import-Module GroupPolicy
$GPO = "LocalGPO"
$SecuritySettingsPath = "Computer Configuration\Windows Settings\Security Settings"
$AuditSettingName = "Audit Logon Events"

# Set the value for the security setting.
# The values are:
# 0 = Success and Failure
# 1 = Success
# 2 = Failure

$AuditSettingValue = 1
$SecuritySettings = Get-GPRegistryValue -Name $GPO -Key $SecuritySettingsPath | Select-Object -ExpandProperty Values
$AuditSetting = $SecuritySettings | Where-Object { $_.Name -eq $AuditSettingName }
$AuditSetting.Value = $AuditSettingValue
Set-GPRegistryValue -Name $GPO -Key $SecuritySettingsPath -Value $SecuritySettings
gpupdate /force


For advanced policies, threat actors can use /r to get a csv-formatted table:

auditpol /get /category:'Account Logon' /r | ConvertFrom-Csv | 
Format-Table 'Policy Target',Subcategory,'Inclusion Setting'

Manual change: 

If the service secpol.msc is running, then a threat actor can navigate to
Security Settings\Local Policies\Audit Policy to modify the basic policy
settings or navigate to Security Settings\Advanced Audit Policy
Configuration to modify advanced policy settings.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Windows::Desktop, Windows::Server, Web Servers, Log Management, Remote Access |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] Threat Group-3390, APT27 |
| ATT&CK | [`T1562.002`](https://attack.mitre.org/techniques/T1562/002) Impair Defenses: Disable Windows Event Logging |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor has gained control over a Windows endpoint and has
privileges to disable event logging by making changes to the Windows audit
policy.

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
| Windows::Server | Microsoft Windows Server editions |
| Web Servers | HTTP servers and reverse proxies |
| Log Management | Dedicated log management and log aggregation solutions |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] Threat Group-3390](https://attack.mitre.org/groups/G0027)<br>*also Earth Smilodon, TG-3390, Emissary Panda, BRONZE UNION and 4 more* | `att&ck::G0027` | att&ck | [Threat Group-3390](https://attack.mitre.org/groups/G0027) is a Chinese threat group that has extensively used strategic Web compromises to target victims. |
| APT27 | `misp::834e0acd-d92a-4e38-bb14-dc4159d7cb32` | misp | A China-based actor that targets foreign embassies to collect data on government, defence, and technology sectors. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1562.002`](https://attack.mitre.org/techniques/T1562/002) | Impair Defenses: Disable Windows Event Logging | Defense Evasion | *No rule* | Adversaries may disable Windows event logging to limit data that can be leveraged for detections and audits. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://superuser.com/questions/1516725/how-to-disable-windows-10-system-log](https://superuser.com/questions/1516725/how-to-disable-windows-10-system-log) |
| Public | 2 | [https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-audit-policy-change](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-audit-policy-change) |
| Public | 3 | [https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-policy-change](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-policy-change) |
| Public | 4 | [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set) |
| Public | 5 | [https://www.tenforums.com/performance-maintenance/170885-disable-auditing-successful-events.html](https://www.tenforums.com/performance-maintenance/170885-disable-auditing-successful-events.html) |
| Public | 6 | [https://morgantechspace.com/2013/10/auditpol-command-examples-to-change.html](https://morgantechspace.com/2013/10/auditpol-command-examples-to-change.html) |
| Public | 7 | [https://social.technet.microsoft.com/Forums/en-US/6268624d-b424-42b1-b5ff-b6261a18eade/how-to-permanently-disable-auditing-in-windows-10](https://social.technet.microsoft.com/Forums/en-US/6268624d-b424-42b1-b5ff-b6261a18eade/how-to-permanently-disable-auditing-in-windows-10) |
| Public | 8 | [https://superuser.com/questions/1059822/change-audit-policy-through-the-registry](https://superuser.com/questions/1059822/change-audit-policy-through-the-registry) |
| Public | 9 | [https://stackoverflow.com/questions/67974297/using-powershell-to-get-the-audit-policy-security-setting-value](https://stackoverflow.com/questions/67974297/using-powershell-to-get-the-audit-policy-security-setting-value) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `36694031-a3d8-474e-b0e6-f44ba94c2a22` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2023-01-05` |
| Modified | `2023-01-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
