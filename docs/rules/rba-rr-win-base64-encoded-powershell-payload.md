[Catalogue](../README.md) / [Detection rules](README.md)

# RBA_RR - WIN base64 encoded powershell payload

*Detection rule · `rule::1.0` · version 6 · modified 2026-06-22 · TLP:CLEAR*

Detect base64 encoded PowerShell payload that could be used to launch 
a process or a script.
The detection applies up to 2 levels of encoded payload (a first payload 
containing a PowerShell command with a second base64 payload).  

### Splunk(Sentinel) investigation guidelines ###

The alert notification contains
- host(src_host): the host on which the process was launched.
- src_user: the account used.
- ParentProcessName(parent_process): the process launching the PS with base64 payload.
- NewProcessName(process): PS.
- CommandLine(command_line): the original command line as seen in logs.
- payload_b64_ascii [and payload_b64]: the first level of encoded payload. 
They are always present.
- payload_level2_b64_ascii [and payload_level2_b64] may also be provided 
if the first level was containing another base64 encoded payload.
For Sentinel Alert, you have to decode the base64 string present in command_line field,
using CyberChef or any base64 decoding tool.  

### SENTINEL alerts triage ###
CATCH uses TIDE_LD_005_CSIRC_WL_Win_Base64_Encoded_PS_Payload.csv
to filter legitimate or benign base64 encoded payloads used by PowerShell 
on EC Windows devices running on our Azure IaaS & PaaS tenant.

### ES-SPLUNK alerts triage ###
CATCH uses SOC_LT_289_WIN_reviewed_base64_encoded_payload-exclude.csv
to filter legitimate or benign base64 encoded payloads used by PowerShell 
on EC Windows devices.

| Property | Value |
| --- | --- |
| Severity | High |
| Detection model | [Powershell encoded payload to start new process](../objectives/powershell-encoded-payload-to-start-new-process.md) |
| ATT&CK | [`T1027.010`](https://attack.mitre.org/techniques/T1027/010) Obfuscated Files or Information: Command Obfuscation (inherited)<br>[`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter (inherited)<br>[`T1059.001`](https://attack.mitre.org/techniques/T1059/001) Command and Scripting Interpreter: PowerShell (inherited)<br>[`T1140`](https://attack.mitre.org/techniques/T1140) Deobfuscate/Decode Files or Information (inherited)<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation (inherited) |
| Platforms | Microsoft Sentinel: `PRODUCTION` (never deployed: platform not enabled)<br>Splunk Enterprise Security: `PRODUCTION` (never deployed: platform not enabled) |

**On this page:** [Deployment](#deployment) · [Platform configuration](#platform-configuration) · [Response](#response) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Deployment

What `opentide deploy` does with this rule: each platform block's status, the runs that act on it, and the tenants they reach.

| Platform | Status | Deployed by | Tenants | Block enabled |
| --- | --- | --- | --- | --- |
| Microsoft Sentinel | `PRODUCTION` | never deployed: platform not enabled | no tenant configured | yes |
| Splunk Enterprise Security | `PRODUCTION` | never deployed: platform not enabled | no tenant configured | yes |

- `PRODUCTION` (strategy `RELEASE`): Deployed in active production environment, potentially raising alerts

> [!WARNING]
> Microsoft Sentinel is not enabled in this workspace: no run deploys this block.

> [!WARNING]
> Splunk Enterprise Security is not enabled in this workspace: no run deploys this block.

```mermaid
flowchart LR
    accTitle: Deployment map of RBA_RR - WIN base64 encoded powershell payload
    accDescr: The platforms the rule deploys to, at their status, and the tenants each run reaches.
    subgraph lane1["Detection rule"]
        rul1["RBA_RR - WIN base64<br>encoded powershell payload"]
    end
    subgraph lane2["Platforms"]
        plt1[("Microsoft Sentinel<br>PRODUCTION")]
        plt2[("Splunk Enterprise Security<br>PRODUCTION")]
    end
    rul1 -.-> plt1
    rul1 -.-> plt2
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef platform fill:#f2f4f7,stroke:#475467,color:#101828
    classDef focus stroke-width:3px
    class rul1 rule
    class plt1,plt2 platform
    class rul1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* rectangle = detection rule; cylinder = platform; bold outline = this page. *Lines:* dotted line = not deployed: no run takes this status or tenant.

## Platform configuration

### Microsoft Sentinel

Status `PRODUCTION` · never deployed: platform not enabled · tenants: no tenant configured

**`query`** (KQL)

```kql
let Base64EncodedPS = (
_GetWatchlist('CSIRC_WL_005')
| project command_line);
SecurityEvent
//we look for process creation
| where EventID==4688 
| where isnotempty(CommandLine)
//field renaming
    | extend command_line = CommandLine
    | extend src_host = tostring(split(Computer, '.', 0)[0])
    | extend src_user = SubjectUserName
    | extend src_nt_domain = tostring(strcat_array(array_slice(split(Computer, '.'), 1, -1), '.'))
    | extend user_type = AccountType
    | extend event_source = EventSourceName
    | extend signature = Activity
    | extend process = NewProcessName
    | extend parent_process = ParentProcessName
    | extend subscription_temp = split(_ResourceId, "/subscriptions/")[1]
    | extend subscription_id = split(subscription_temp, "/")[0]
//^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)?$
| where (command_line has "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" or command_line has "C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe") and (command_line has "-e" or command_line has "-enc" or command_line has "-EncodedCommand")
| where parent_process !contains "C:\\Packages\\Plugins\\Microsoft.GuestConfiguration.ConfigurationforWindows\\"
| where command_line <> "\"C:\\windows\\System32\\WindowsPowershell\\v1.0\\powershell.exe\" -noninteractive -outputFormat xml -NonInteractive -encodedCommand IABbAEUAbgB2AGkAcgBvAG4AbQBlAG4AdABdADoAOgBPAFMAVgBlAHIAcwBpAG8AbgAuAFYAZQByAHMAaQBvAG4AIAA= -inputFormat xml"
| where command_line !in~ (Base64EncodedPS)
| project
    TimeGenerated,
    src_host,
    command_line,
    src_user,
    src_nt_domain,
    user_type,
    signature,
    process,
    parent_process,
    subscription_id
| extend description = strcat("command_line=\"",command_line,"\" src_host=\"",src_host,"\" src_user=\"",src_user,"\" user_type=\"",user_type,"\" signature=\"",signature,"\" src_nt_domain=\"",src_nt_domain,"\" process=\"",process,"\" parent_process=\"",parent_process,"\" alert_description=\" suspicious bases64 encoded PowerShell Payload launched by ",src_user," from ",src_host,"\"")
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | RBA_RR - WIN base64 encoded powershell payload | Platform-specific rule name. |
| `scheduling.frequency` | `1h` | Duration: ISO 8601, or shorthand converted to ISO 8601. |
| `scheduling.lookback` | `1h` | Duration: ISO 8601, or shorthand converted to ISO 8601. |
| `alert.description` | `{{description}}` | Alert description format. |
| `alert.suppression` | `false` | `false` disables suppression and sends a one-hour duration. |
| `alert.create_incident` | `true` | Whether a firing alert opens an incident. |
| `trigger.operator` | `GreaterThan` | Sentinel trigger operator. |
| `trigger.threshold` | `1` | Sentinel trigger threshold. |
| `grouping.event` | `AlertPerResult` | Sentinel `aggregationKind`. `SingleAlert` groups events into one alert. `AlertPerResult` emits one alert per row. |
| `grouping.alert.enabled` | `false` | Group alerts into one incident. |
| `entities[0].entity` | `Process` | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |
| `entities[1].entity` | `Host` | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |
| `entities[2].entity` | `Account` | Sentinel entity type (`Account`, `Host`, `IP`, `URL`, …). |

**`entities[0].mappings`**: Column bindings for that entity.

| `identifier` | `column` |
| --- | --- |
| `CommandLine` | `command_line` |

**`entities[1].mappings`**: Column bindings for that entity.

| `identifier` | `column` |
| --- | --- |
| `HostName` | `src_host` |
| `DnsDomain` | `src_nt_domain` |

**`entities[2].mappings`**: Column bindings for that entity.

| `identifier` | `column` |
| --- | --- |
| `Name` | `src_user` |

### Splunk Enterprise Security

Status `PRODUCTION` · never deployed: platform not enabled · tenants: no tenant configured

**`query`** (SPL): The search the rule runs, in SPL.

```spl
`win_security_logs` 
    AND TERM(EventID=4688)
    AND NewProcessName IN ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe")
    AND ( TERM(C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\PowerShell.exe) OR TERM(C:\\WINDOWS\\sysWOW64\\WindowsPowerShell\\v1.0\\PowerShell.exe) )
    AND (TERM(-e) OR TERM(-enc) OR TERM(-EncodedCommand)) 
    NOT TERM(C:\\Windows\\CCM\\CcmExec.exe) 
| rex field=CommandLine "(?i)\s+(-e|-enc|-EncodedCommand)\s+(?<payload_b64>(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)" 
| where isnotnull(payload_b64) 
| search `exclude(SOC_LT_289_WIN_reviewed_base64_encoded_payload)` 
| `soc_macro_decode_b64(payload_b64)` 
| fields host, ParentProcessName, src_user, payload_b64_ascii, payload_b64, NewProcessName, CommandLine, _time 
| stats count min(_time) as et, max(_time) as lt, values(ParentProcessName) as ParentProcessName, values(payload_b64_ascii) as payload_b64_ascii, values(payload_b64) as payload_b64 by host src_user NewProcessName CommandLine 
| fields host, count, et, lt, ParentProcessName, src_user, payload_b64_ascii, payload_b64, NewProcessName, CommandLine 
| rename payload_* as payloadlevel1_* 
| rex field=payloadlevel1_b64_ascii "(?i)\s?(-e|-enc|-EncodedCommand)\s?(?<payload_b64>(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)$" 
| search `exclude(SOC_LT_289_WIN_reviewed_base64_encoded_payload)` 
| `soc_macro_decode_b64(payload_b64)` 
| rename payload_* as payload_level2_*, payloadlevel1_* as payload_* 
| rex field=payload_level2_b64_ascii "(?i)\s?(-e|-enc|-EncodedCommand)\s?(?<payload_level3_b64>(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)$" 
| eval payload_b64_ascii_sanitized=replace(payload_b64_ascii,"\s+\\\"[^\\\"]+\\\"\s+"," ") 
| lookup SOC_LD_339_RBA_powershell_watch_list_risk_score risk_object_command as payload_b64_ascii_sanitized output comment_description as matching_pattern, risk_confidence, trigger_notable 
| eval payload_level2_b64_ascii_sanitized=replace(payload_level2_b64_ascii,"\s+\\\"[^\\\"]+\\\"\s+"," ") 
| lookup SOC_LD_339_RBA_powershell_watch_list_risk_score risk_object_command as payload_level2_b64_ascii_sanitized outputnew comment_description as matching_pattern, risk_confidence, trigger_notable 
| eval RBA_RR_trigger_notable=if(isnotnull(payload_level3_b64) OR trigger_notable==1, 1, null()) 
| eval risk_score_default=10 
| eval risk_score=if(isnotnull(risk_confidence),max(risk_confidence),risk_score_default) 
| eval matching_pattern=if(isnotnull(matching_pattern),matching_pattern,"UNLISTED") 
| fields host, count, RBA_RR_trigger_notable, risk_score, matching_pattern, et, lt, ParentProcessName, src_user, payload_b64_ascii, payload_b64, payload_level2_b64_ascii, payload_level2_b64, NewProcessName, CommandLine, _time 
| `soc_macro_ctime_utc(et)` 
| `soc_macro_ctime_utc(lt)`
```

| Setting | Value | Description |
| --- | --- | --- |
| `name` | RBA_RR - WIN base64 encoded powershell payload | Platform-specific rule name. |
| `scheduling.schedule.frequency` | `15m` | `Nm`, `Nh`, or `Nd` (`5m`, `1h`, `1d`), at most `60m`, `24h` or `30d`. |
| `scheduling.timerange.lookback` | `15m` | `Nm`, `Nh`, or `Nd`. |
| `trigger.throttling.fields` | `host`, `src_user`, `CommandLine` | `alert.suppress.fields`, joined with commas. |
| `trigger.throttling.duration` | `2h` | `alert.suppress.period`. |
| `actions.risk.message` | `Suspicious PowerShell Encoded Payload ($matching_pattern$) launched by $src_user$ on $orig_host$` | `action.risk.param._risk_message`. |

**`actions.risk.risk_objects`**: Each item requires `field` (string), `type` (string), and `score` (int).

| `field` | `type` | `score` |
| --- | --- | --- |
| `src_user` | `user` | `10` |
| `host` | `system` | `10` |

**`actions.risk.threat_objects`**: Each item requires `field` (string) and `type` (string).

| `field` | `type` |
| --- | --- |
| `CommandLine` | `command` |

## Response

| Property | Value |
| --- | --- |
| Alert severity | High |

## ATT&CK techniques

| Technique | Name | Tactics | Summary |
| --- | --- | --- | --- |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter *(inherited)* | Execution | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1059.001`](https://attack.mitre.org/techniques/T1059/001) | Command and Scripting Interpreter: PowerShell *(inherited)* | Execution | Adversaries may abuse PowerShell commands and scripts for execution. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation *(inherited)* | Privilege Escalation | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |
| [`T1027.010`](https://attack.mitre.org/techniques/T1027/010) | Obfuscated Files or Information: Command Obfuscation *(inherited)* | Stealth | Adversaries may obfuscate content during command execution to impede detection. |
| [`T1140`](https://attack.mitre.org/techniques/T1140) | Deobfuscate/Decode Files or Information *(inherited)* | Stealth | Adversaries may use [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) to hide artifacts of an intrusion from analysis. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of RBA_RR - WIN base64 encoded powershell payload
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Powershell with encoded<br>payload passed to cmdline"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Powershell encoded payload<br>to start new process"])
    end
    subgraph lane3["Signals"]
        sig1(("Powershell encoded payload<br>to start new process"))
    end
    subgraph lane4["Detection rules"]
        rul1["RBA_RR - WIN base64<br>encoded powershell payload"]
    end
    thr1 --> obj1
    obj1 --> sig1
    sig1 --> rul1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef rule fill:#e9f7ef,stroke:#067647,color:#053321
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1 signal
    class rul1 rule
    class rul1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; rectangle = detection rule; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [Powershell with encoded payload passed to cmdline](../threats/powershell-with-encoded-payload-passed-to-cmdline.md) | Upstream |
| Objective | [Powershell encoded payload to start new process](../objectives/powershell-encoded-payload-to-start-new-process.md) | Upstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/blob/main/Defender%20For%20Endpoint/PowerShellEncodedReconActivities.md](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules/blob/main/Defender%20For%20Endpoint/PowerShellEncodedReconActivities.md) |
| Public | 2 | [https://kqlquery.com/posts/hunting-encoded-powershell/](https://kqlquery.com/posts/hunting-encoded-powershell/) |
| Public | 3 | [https://github.com/Javelinblog/PowerShell-Encoded-Commands-Tool/tree/main?tab=readme-ov-file](https://github.com/Javelinblog/PowerShell-Encoded-Commands-Tool/tree/main?tab=readme-ov-file) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `0be66eea-4ae4-4544-811b-52651e20d744` |
| Schema | `rule::1.0` |
| Version | `6` |
| Created | `2024-05-16` |
| Modified | `2026-06-22` |
| TLP | clear (`TLP:CLEAR`) |
| Author | ec-digit-catch@ec.europa.eu |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
