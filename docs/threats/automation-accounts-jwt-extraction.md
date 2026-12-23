[Catalogue](../README.md) / [Threat vectors](README.md)

# Automation accounts JWT extraction

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-18 · TLP:CLEAR*

The threat vector refers to attacks where attackers exploit Azure Automation Accounts 
to steal JSON Web Tokens (JWTs) associated with Managed Identities, enabling privilege 
escalation and lateral movement in cloud environments. Here's a detailed breakdown:

## Attack Methodology
**JWT Extraction via Runbook Modification**  
Attackers modify Automation Account runbooks to execute PowerShell scripts that 
access the Managed Identity endpoint:  
```powershell
$tokenAuthURI = $env:MSI_ENDPOINT + "?resource=https://graph.microsoft.com/&api-version=2017-09-01"
$tokenResponse = Invive-RestMethod -Method Get -Headers @{"Secret"="$env:MSI_SECRET"} -Uri $tokenAuthURI
$tokenResponse.access_token
```
This script retrieves a JWT for the Automation Account's Service Principal, which 
attackers then exfiltrate.

## Abuse Potential
- **Privilege Escalation**: Stolen JWTs grant the same permissions as the Automation 
Account's Managed Identity, enabling access to Azure Graph API, Key Vaults, and 
other services.
- **Token Replay**: Attackers use extracted JWTs to authenticate as the Service 
Principal outside Azure Automation's context.
- **Algorithm Confusion**: Weak JWT validation could allow attackers to modify token 
claims while maintaining valid signatures (e.g., switching from RS256 to HS256).

## Tooling
- **JWTXposer**: Scans archives for leaked JWTs and analyzes claims for privilege 
escalation opportunities.
- **jwt_tool**: Performs dictionary attacks against JWT secrets and exploits algorithm 
confusion vulnerabilities.
- **Azure APIs**: Native tools like Az PowerShell modules can abuse valid JWTs for 
resource enumeration.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Azure, Azure::Security::Entra ID, Windows, AWS::Storage, Azure::Security::Key Vault, Entra ID, Orchestration::Kubernetes, Web Servers, Application Layer::HTTP |
| ATT&CK | [`T1134`](https://attack.mitre.org/techniques/T1134) Access Token Manipulation<br>[`T1528`](https://attack.mitre.org/techniques/T1528) Steal Application Access Token<br>[`T1550.001`](https://attack.mitre.org/techniques/T1550/001) Use Alternate Authentication Material: Application Access Token<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to gain access to a valid JWT (JSON Web Token) associated with 
the automation account’s managed identity. This access is typically achieved by 
modifying automation runbooks or exploiting misconfigured permissions to execute 
code that retrieves the JWT from the managed identity endpoint.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1134`](https://attack.mitre.org/techniques/T1134) | Access Token Manipulation | Privilege Escalation, Stealth | *No rule* | Adversaries may modify access tokens to operate under a different user or system security context to perform actions and bypass access controls. |
| [`T1528`](https://attack.mitre.org/techniques/T1528) | Steal Application Access Token | Credential Access | *No rule* | Adversaries can steal application access tokens as a means of acquiring credentials to access remote systems and resources. |
| [`T1550.001`](https://attack.mitre.org/techniques/T1550/001) | Use Alternate Authentication Material: Application Access Token | Lateral Movement | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use stolen application access tokens to bypass the typical authentication process and access restricted accounts, information, or services on remote systems. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://posts.specterops.io/managed-identity-attack-paths-part-1-automation-accounts-82667d17187a](https://posts.specterops.io/managed-identity-attack-paths-part-1-automation-accounts-82667d17187a) |
| Public | 2 | [https://em360tech.com/tech-articles/jwt-just-wait-til-it-breaks-common-token-mistakes-and-how-avoid-them](https://em360tech.com/tech-articles/jwt-just-wait-til-it-breaks-common-token-mistakes-and-how-avoid-them) |
| Public | 3 | [https://github.com/nearform/fast-jwt/security/advisories/GHSA-c2ff-88x2-x9pg](https://github.com/nearform/fast-jwt/security/advisories/GHSA-c2ff-88x2-x9pg) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `841e2a63-c95f-43f8-aef0-7ab96456445a` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-18` |
| Modified | `2025-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
