[Catalogue](../README.md) / [Threat vectors](README.md)

# OneDrive API abuse to exfiltrate sensitive data

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-25 · TLP:CLEAR*

OneDrive API abuse to exfiltrate sensitive data occurs when attackers misuse legitimate 
Microsoft Graph API endpoints and OneDrive’s cloud storage features to steal confidential 
or sensitive information from an organization.

### How Does It Work?

1. **API Exploitation via Microsoft Graph**
  - Attackers use the Microsoft Graph API to access users’ OneDrive storage.
  - Common endpoints include:
    - `https://graph.microsoft.com/v1.0/users/{id}/drive` (to list drives)
    - `https://graph.microsoft.com/v1.0/drive/items/{item-id}/content` (to download files)
  - These APIs are normally used for legitimate cloud storage operations.

2. **OAuth and Application Permissions**
  - Attackers may compromise existing OAuth applications or create new ones.
  - By granting these applications broad permissions (like “Files.Read.All” or 
  “Files.ReadWrite.All”), attackers gain access to OneDrive files without direct 
  user interaction.

3. **Use of Trusted Cloud Services**
  - Data exfiltration is carried out through OneDrive, a trusted and widely used 
  cloud service.
  - This makes malicious activity harder to distinguish from normal business operations.

4. **Automated Exfiltration**
  - Attackers often use scripts or malware to automate the process of accessing 
  and transferring files via OneDrive.
  - This allows for large-scale, stealthy data theft.

### Attack Scenarios

- **Compromised Credentials:** An attacker gains access to an account with OneDrive 
API permissions.
- **Malicious OAuth App:** An attacker registers an OAuth app with excessive permissions 
and uses it to access OneDrive files.
- **Automated Scripts:** Attackers use PowerShell or other scripting tools to interact 
with the OneDrive API, extracting sensitive files at scale.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Microsoft::Microsoft 365, Azure::Security::Entra ID, AWS::Storage, Database Management, Entra ID, Web Servers, Application Layer::HTTP, Azure |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1534`](https://attack.mitre.org/techniques/T1534) Internal Spearphishing |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need an authenticated user or application identity (such as a compromised 
user account or a maliciously registered OAuth application) with the necessary permissions 
to access OneDrive files. And also, API permissions (like “Files.Read.All” or “Files.ReadWrite.All”) 
that allow reading or downloading files from OneDrive via the Microsoft Graph API.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Information Disclosure<br>Tampering<br>Spoofing<br>Elevation of privilege | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Database Management | Database management systems |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Azure | Microsoft Azure cloud platform |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1534`](https://attack.mitre.org/techniques/T1534) | Internal Spearphishing | Lateral Movement | *No rule* | After they already have access to accounts or systems within the environment, adversaries may use internal spearphishing to gain access to additional information or compromise other users within the same organization. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.paloaltonetworks.com/blog/security-operations/detecting-threats-with-microsoft-graph-activity-logs/](https://www.paloaltonetworks.com/blog/security-operations/detecting-threats-with-microsoft-graph-activity-logs/) |
| Public | 2 | [https://www.scworld.com/news/embargo-lifts-6-am-eastern-august-7-symantec-points-to-rise-in-attacks-on-cloud-infrastructure](https://www.scworld.com/news/embargo-lifts-6-am-eastern-august-7-symantec-points-to-rise-in-attacks-on-cloud-infrastructure) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `10663f4a-6432-4c8f-bd3a-eaa599bb474e` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-25` |
| Modified | `2025-06-25` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
