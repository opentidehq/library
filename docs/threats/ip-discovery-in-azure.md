[Catalogue](../README.md) / [Threat vectors](README.md)

# IP Discovery in Azure

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-04 · TLP:CLEAR*

IP Discovery in the context of Azure refers to an adversary’s technique for identifying 
the public IP addresses associated with Azure resources. This activity is classified 
in the Azure Threat Research Matrix (ATRM) under **reconnaissance** tactics, because 
it is often one of the first steps attackers perform to understand the accessible 
surface of a target Azure environment.

#### Attack Flow and Methodology

1. **Initial Reconnaissance**  (see terrain)
  The attacker needs valid credentials or otherwise access to an Azure environment 
  
2. **Enumerating Resources**  
  Using the Azure Portal, the Azure CLI, PowerShell, or Azure REST APIs, they enumerate 
  resources—especially focusing on Virtual Machines (VMs) and Network Interfaces (NICs).

3. **Querying for IP Information**  
  The attacker issues read requests (such as `az network nic list`, `Get-AzNetworkInterface`, 
  or relevant API calls) to retrieve detailed information about NICs. Each NIC 
  object includes properties for associated public and private IP addresses.

4. **Mapping IPs to VMs**  
  From the NIC information, the adversary can link public IPs back to specific 
  VMs or other endpoints, thereby building a map of accessible resources and potential 
  entry points.

#### Attack Goals and Impact

- **Surface Mapping:** Generate a list of exposed public IP addresses and their 
associated Azure resources.
- **Prioritizing Targets:** Identify potentially vulnerable endpoints for direct 
attack (RDP, SSH, web services) or for scanning later.
- **Avoiding Detection:** Reconnaissance is “low and slow”—often blends in with 
administrative activity, making detection challenging unless closely monitored.

#### Example Attack Scenario

1. **Enumeration:**  
  ```
  az network nic list --query "[].{Name:name, IP:ipConfigurations[].publicIpAddress.id}"
  ```
  Or use the Azure REST API to enumerate all NICs and their attached public IPs.

2. **Data Correlation:**  
  Map discovered IPs to VMs using the relationships expressed in the Azure resource objects.

3. **Follow-Up:**  
  The attacker now has a list of direct IPs to probe for vulnerabilities 
  (e.g., open RDP or SSH ports, misconfigured firewalls).

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Windows, Azure::Compute::Virtual Machines, Web Servers, AWS::Storage |
| ATT&CK | [`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1526`](https://attack.mitre.org/techniques/T1526) Cloud Service Discovery<br>[`T1528`](https://attack.mitre.org/techniques/T1528) Steal Application Access Token |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have access to an Azure environment, either through compromised
credentials, exposed keys, or abused privileges, and be able to use Azure Portal,
Azure CLI, PowerShell, or Azure REST APIs.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Information Disclosure<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Web Servers | HTTP servers and reverse proxies |
| AWS::Storage | AWS storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1528`](https://attack.mitre.org/techniques/T1528) | Steal Application Access Token | Credential Access | *No rule* | Adversaries can steal application access tokens as a means of acquiring credentials to access remote systems and resources. |
| [`T1526`](https://attack.mitre.org/techniques/T1526) | Cloud Service Discovery | Discovery | *No rule* | An adversary may attempt to enumerate the cloud services running on a system after gaining access. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT102/AZT102/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT102/AZT102/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `777e22c5-e47d-42a2-a803-42a101dee575` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-07-30` |
| Modified | `2025-08-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
