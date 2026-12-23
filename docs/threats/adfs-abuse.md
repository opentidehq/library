[Catalogue](../README.md) / [Threat vectors](README.md)

# ADFS abuse

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-24 · TLP:CLEAR*

AD FS (Active Directory Federation Services) is a critical identity provider solution 
for secure SSO authentication, but it presents a significant attack surface for 
threat actors. Below is a comprehensive overview of ADFS abuse threat vectors, attack 
techniques, and real-world exploitation patterns based on current research and incident data.

### Memory Adapter Manipulation

Attackers with local administrative privileges on an AD FS server can modify AD 
FS-related .NET assemblies or configuration files (such as those in the Global Assembly Cache). 
By injecting malicious code or altering authentication logic in memory or on disk, 
they can compromise the authentication process, potentially allowing unauthorised access.

### Golden SAML Attacks

Attackers can steal or forge SAML tokens by accessing the AD FS token signing certificates. 
With these certificates, they can create valid SAML tokens impersonating any user, 
granting themselves unauthorised access to federated applications (such as Microsoft 365).

### Phishing & MFA Bypass

Phishing campaigns specifically target AD FS users, tricking them into entering 
credentials on fake login pages. Once credentials are harvested, attackers may intercept 
Multi-Factor Authentication (MFA) codes or session cookies in real time, bypassing 
MFA protections.

### Information Disclosure via Vulnerabilities
  
Historical vulnerabilities (like CVE-2017-0043) have allowed authenticated attackers 
to read sensitive information from AD FS servers via crafted XML requests. While 
many such vulnerabilities are patched, they highlight the risk of information leakage.

### Credential Reuse and Lateral Movement

Attackers who obtain AD FS credentials often find that these credentials are reused 
across other systems or SSO platforms. This allows them to move laterally within 
the victim’s environment, accessing multiple services.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Active Directory::Federation Services, Active Directory, Azure::Security::Entra ID, Microsoft::Microsoft 365, Windows, Entra ID, Security::SAML, AWS::Storage, Kerberos |
| ATT&CK | [`T1556`](https://attack.mitre.org/techniques/T1556) Modify Authentication Process<br>[`T1133`](https://attack.mitre.org/techniques/T1133) External Remote Services<br>[`T1606.002`](https://attack.mitre.org/techniques/T1606/002) Forge Web Credentials: SAML Tokens |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actors can obtain the token signing certificate and private key by abusing 
the Policy Store Transfer Service to extract the encrypted certificate, then decrypting 
it using the DKM key from Active Directory. This can be done remotely if the attacker 
has the right privileges, and once they have the private key, they can forge SAML 
tokens for any user, bypassing authentication controls.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>Reputational Damages<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Repudiation<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Active Directory::Federation Services | Active Directory Federation Services (AD FS) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Windows | Microsoft Windows operating systems (all versions) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Security::SAML | Security Assertion Markup Language protocol |
| AWS::Storage | AWS storage services |
| Kerberos | Kerberos network authentication protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1133`](https://attack.mitre.org/techniques/T1133) | External Remote Services | Initial Access, Persistence | *No rule* | Adversaries may leverage external-facing remote services to initially access and/or persist within a network. |
| [`T1556`](https://attack.mitre.org/techniques/T1556) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | *No rule* | Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. |
| [`T1606.002`](https://attack.mitre.org/techniques/T1606/002) | Forge Web Credentials: SAML Tokens | Credential Access | *No rule* | An adversary may forge SAML tokens with any permissions claims and lifetimes if they possess a valid SAML token-signing certificate. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.hunters.security/en/blog/adfs-threat-hunting](https://www.hunters.security/en/blog/adfs-threat-hunting) |
| Public | 2 | [https://www.beyondidentity.com/resource/active-microsoft-adfs-phishing-campaign-bypasses-mfa](https://www.beyondidentity.com/resource/active-microsoft-adfs-phishing-campaign-bypasses-mfa) |
| Public | 3 | [https://www.itpro.com/operating-systems/microsoft-windows/359365/hackers-could-abuse-legitimate-windows-ad-fs-to-steal](https://www.itpro.com/operating-systems/microsoft-windows/359365/hackers-could-abuse-legitimate-windows-ad-fs-to-steal) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `19a7a12e-1c7a-4885-9359-56abd63c85c9` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-24` |
| Modified | `2025-06-24` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
