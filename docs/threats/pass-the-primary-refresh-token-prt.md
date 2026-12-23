[Catalogue](../README.md) / [Threat vectors](README.md)

# Pass the Primary Refresh Token (PRT)

*Threat vector · `threat::1.1` · version 1 · modified 2025-06-30 · TLP:CLEAR*

Pass-the-PRT (Primary Refresh Token) is an advanced cyberattack technique targeting 
cloud environments, particularly Microsoft Entra ID (formerly Azure AD). It enables 
attackers to bypass MFA and move laterally within cloud infrastructures by stealing
and exploiting valid authentication tokens.

### What is a Primary Refresh Token (PRT)?
A PRT is a persistent authentication token issued when a user logs into an Azure-joined 
or hybrid Azure-joined Windows 10+ device. It enables single sign-on (SSO) to Azure 
AD resources without reauthentication. Key characteristics:
- **Validity**: 14–90 days, depending on usage.
- **Storage**: Securely stored in the device’s LSASS memory and protected by the 
Trusted Platform Module (TPM).
- **Function**: Contains user identity, session keys, and MFA claims, allowing seamless 
access to cloud resources like Microsoft 365.

### How Pass-the-PRT Works
Attackers execute this attack in three stages:

1. **Initial Compromise**:  
  Gain access to a victim’s device via phishing, malware, or exploits. Local admin 
  privileges are typically required.

2. **PRT Extraction**:  
  Extract the PRT and associated session key using tools like:
  - **Mimikatz** (`sekurlsa::cloudap` module).
  - **AADInternals PowerShell** (e.g., `Get-AADIntUserPRTToken`).
  - **BrowserCore.exe** (to steal the `x-ms-RefreshTokenCredential` cookie).

3. **Lateral Movement**:  
  Use the stolen PRT to:
  - Generate valid PRT cookies for browsers (Chrome/Edge).
  - Request access tokens for Azure AD resources without triggering MFA.
  - Move laterally across cloud applications and data as the compromised user.

### Key Risks and Challenges
- **MFA Bypass**: PRTs embed MFA claims, allowing attackers to bypass conditional 
access policies.
- **Stealth**: Attacks mimic legitimate user activity, evading traditional security 
tools.
- **Persistence**: PRTs remain valid for weeks, enabling prolonged access even if 
passwords change.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Azure, Windows, Azure::Security::Entra ID, Microsoft::Microsoft 365, AWS::Storage, Entra ID, Application Layer::HTTP, Serverless, Azure::Compute::Virtual Machines, Kerberos |
| ATT&CK | [`T1134`](https://attack.mitre.org/techniques/T1134) Access Token Manipulation<br>[`T1539`](https://attack.mitre.org/techniques/T1539) Steal Web Session Cookie<br>[`T1550.004`](https://attack.mitre.org/techniques/T1550/004) Use Alternate Authentication Material: Web Session Cookie |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need initial access to a device that has a Primary Refresh Token (PRT) 
issued to a legitimate user. Specifically, this means compromising a Windows 10 
or newer device that is Azure AD-joined or hybrid Azure AD-joined and on which the 
user has logged in, thus generating a PRT.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Lose Capabilities<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure<br>Modify configuration<br>Modify privileges | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Kerberos | Kerberos network authentication protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134`](https://attack.mitre.org/techniques/T1134) | Access Token Manipulation | Privilege Escalation, Stealth | *No rule* | Adversaries may modify access tokens to operate under a different user or system security context to perform actions and bypass access controls. |
| [`T1539`](https://attack.mitre.org/techniques/T1539) | Steal Web Session Cookie | Credential Access | *No rule* | An adversary may steal web application or service session cookies and use them to gain access to web applications or Internet services as an authenticated user without needing credentials. |
| [`T1550.004`](https://attack.mitre.org/techniques/T1550/004) | Use Alternate Authentication Material: Web Session Cookie | Lateral Movement | *No rule* | Adversaries can use stolen session cookies to authenticate to web applications and services. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Pass the Primary Refresh Token (PRT)
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr3{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Credential Access"]
        thr2{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr4{{"MFA Bypass Techniques"}}
    end
    thr1{{"Pass the Primary Refresh<br>Token (PRT)"}}
    thr1 -->|"precedes"| thr2
    thr1 -->|"precedes"| thr3
    thr4 ==>|"implemented"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `precedes` | [Adversary in the Middle phishing sites to bypass MFA](adversary-in-the-middle-phishing-sites-to-bypass-mfa.md) | sequence | Gain access to user's device via phishing link. |
| `precedes` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | Gain access to user's device via malware distributed on email attachment. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://blog.netwrix.com/2023/05/13/pass-the-prt-overview/](https://blog.netwrix.com/2023/05/13/pass-the-prt-overview/) |
| Public | 2 | [https://informationsecuritybuzz.com/azure-lateral-movement-pass-the-prt/](https://informationsecuritybuzz.com/azure-lateral-movement-pass-the-prt/) |
| Public | 3 | [https://www.netwrix.com/pass-the-primary-refresh-token-attack.html](https://www.netwrix.com/pass-the-primary-refresh-token-attack.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b1b6d2d7-0832-46fc-a3e5-6e6411179c45` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-06-30` |
| Modified | `2025-06-30` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
