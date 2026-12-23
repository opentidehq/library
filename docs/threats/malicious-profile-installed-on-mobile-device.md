[Catalogue](../README.md) / [Threat vectors](README.md)

# Malicious profile installed on mobile device

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-14 · TLP:CLEAR*

A "malicious profile" refers to a configuration file installed on a mobile device 
that compromises its security and privacy. These profiles exploit the device's settings 
to grant attackers unauthorized control or access to sensitive data, making them 
a serious threat vector for mobile devices.

### How Malicious Profiles Are Installed

Attackers use various techniques to deploy malicious profiles on devices:

1. **Phishing Attacks**: Victims are tricked into clicking links or downloading 
files via phishing emails or websites. These links often promise to fix security 
issues or provide valuable services, convincing users to install the malicious profile.

2. **Social Engineering**: Attackers manipulate users into believing the profile 
is legitimate, often using fake security alerts or enticing offers.

3. **Man-in-the-Middle (MitM) Attacks**: Over unsecured Wi-Fi networks, attackers 
intercept communications and install malicious profiles by redirecting traffic through 
spoofed hotspots.

4. **Third-Party App Stores**: Android users may unknowingly install malicious apps 
containing configuration profiles from unverified sources.

### Implications of Malicious Profiles

Malicious profiles can severely compromise a device's security, privacy, and functionality:

1. **Persistent Control**: Once installed, these profiles often cannot be removed 
manually, allowing attackers long-term control over the device settings.

2. **Data Interception**:
  - Profiles may configure devices to route traffic through malicious VPNs or proxy 
  servers, enabling attackers to intercept and decrypt sensitive information such 
  as emails, banking credentials, and social media passwords.
  - Installation of untrusted root certificates allows attackers to bypass TLS/SSL 
  encryption and impersonate secure websites.

3. **Surveillance Capabilities**:
  - Attackers can record conversations, monitor messages, and even capture audio 
  from the environment using malicious profiles.
  - Corporate devices are particularly vulnerable as attackers may redirect email 
  traffic or manipulate enterprise configurations.

4. **Device Misconfiguration**:
  - Malicious profiles can alter Wi-Fi settings, enforce insecure passcodes, or 
  disable security apps, weakening the device’s overall security posture.

5. **Persistence for Future Attacks**:
  - By tampering with trust settings (e.g., certificates), attackers ensure that 
  the device implicitly trusts them for future actions without user intervention.

### Examples of Exploits

- **iOS Devices**:
  Attackers exploit configuration vulnerabilities by installing untrusted profiles 
  that intercept secure connections and manipulate user sessions. For example, phishing 
  campaigns may trick users into downloading profiles that hijack email traffic 
  or steal credentials.

- **Android Devices**:
  Malware such as "Godless" exploits older Android versions by embedding malicious 
  configuration files within apps downloaded from third-party stores. These files 
  gain root access and install spyware for complete device takeover.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Mobile, Mobile::Android, Mobile::iOS, Mobile::iPadOS, File Sharing |
| ATT&CK | [`T1456`](https://attack.mitre.org/techniques/T1456) Mobile : Drive-By Compromise<br>[`T1624`](https://attack.mitre.org/techniques/T1624) Mobile : Event Triggered Execution<br>[`T1631.001`](https://attack.mitre.org/techniques/T1631/001) Mobile : Ptrace System Calls<br>[`T1407`](https://attack.mitre.org/techniques/T1407) Mobile : Download New Code at Runtime<br>[`T1417`](https://attack.mitre.org/techniques/T1417) Mobile : Input Capture |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries rely on social engineering (e.g., phishing emails/SMS with fake security alerts), 
and infrastructure such as spoofed domains, third-party app stores, or MitM tools 
to distribute payloads or force installations.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Asset and fraud<br>Data Breach<br>Identity Theft<br>IP Loss<br>Nuisance | Asset and fraud-related losses<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Information Disclosure<br>Modify configuration<br>Modify privileges<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify privileges or permissions<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |
| File Sharing | Cloud file sharing and storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1456`](https://attack.mitre.org/techniques/T1456) | Mobile : Drive-By Compromise | Initial Access | *No rule* | Adversaries may gain access to a system through a user visiting a website over the normal course of browsing. |
| [`T1624`](https://attack.mitre.org/techniques/T1624) | Mobile : Event Triggered Execution | Persistence | *No rule* | Adversaries may establish persistence using system mechanisms that trigger execution based on specific events. |
| [`T1631.001`](https://attack.mitre.org/techniques/T1631/001) | Mobile : Ptrace System Calls | Privilege Escalation, Defense Evasion | *No rule* | Adversaries may inject malicious code into processes via ptrace (process trace) system calls in order to evade process-based defenses as well as possibly elevate privileges. |
| [`T1417`](https://attack.mitre.org/techniques/T1417) | Mobile : Input Capture | Credential Access, Collection | *No rule* | Adversaries may use methods of capturing user input to obtain credentials or collect information. |
| [`T1407`](https://attack.mitre.org/techniques/T1407) | Mobile : Download New Code at Runtime | Defense Evasion | *No rule* | Adversaries may download and execute dynamic code not included in the original application package after installation. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://my-last-and-only.blogspot.com/2013/04/malicious-profiles-sleeping-giant-of.html](https://my-last-and-only.blogspot.com/2013/04/malicious-profiles-sleeping-giant-of.html) |
| Public | 2 | [https://www.ifsecglobal.com/cyber-security/apple-ios-vulnerable-hidden-profile-attacks/](https://www.ifsecglobal.com/cyber-security/apple-ios-vulnerable-hidden-profile-attacks/) |
| Public | 3 | [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b8740296-9d34-453b-8127-b5d8659a6138` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-14` |
| Modified | `2025-04-14` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
