[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of 'Always-on VPN' feature on mobile device

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-23 · TLP:CLEAR*

The "Always-on VPN" feature on mobile devices is designed to ensure that all network 
traffic is routed through a VPN tunnel, providing continuous privacy and security. 
However, this feature can introduce specific threat vectors if abused or improperly implemented.

### Key Threat Vectors and Risks

- **Malicious VPN Apps and Abuse of Permissions**  
  Many VPN apps, especially on Android, have been found to abuse the permissions 
  granted by the VPN service. Malicious or poorly designed VPN apps can:
  - Harvest sensitive user data (such as SMS history and contact lists).
  - Inject code or malware into network traffic.
  - Route user traffic through untrusted third-party servers.
  - Intercept sensitive information, including banking and social network credentials.
  
The "Always-on VPN" feature, if enabled with a malicious app, ensures that *all* 
device traffic is exposed to the app, amplifying the potential for abuse and data exfiltration.

- **Traffic Leakage Despite 'Always-on VPN'**  
  On Android, even with "Always-on VPN" and the "Block connections without VPN" 
  (VPN Lockdown) feature enabled, some traffic can leak outside the VPN tunnel. 
  This leakage occurs particularly when:
  - The device connects to a new WiFi network and performs connectivity checks 
  (such as checking for captive portals).
  - The leaked data can include source IP addresses, DNS lookups, HTTPS, and NTP traffic.
  
This is a design choice in Android, and such leaks may expose user information or 
device identifiers to local networks or attackers, undermining the privacy guarantees 
of the VPN.

- **Split Tunneling and Unintended Bypasses**  
  Some VPN apps or device configurations allow for split tunneling, where only certain 
  traffic goes through the VPN. If misconfigured, sensitive data may bypass the VPN, 
  exposing it to interception on insecure networks.

- **Device Compromise and Credential Theft**  
  If a device with Always-on VPN is compromised (e.g., stolen or infected with malware), 
  attackers could potentially exploit the persistent VPN connection to maintain 
  access to internal networks or exfiltrate data. While certificate revocation and 
  account disabling can mitigate this, there is a window of risk before such actions are taken.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Mobile, Mobile::iOS, Mobile::Android, Mobile::iPadOS, VPN |
| ATT&CK | [`T1133`](https://attack.mitre.org/techniques/T1133) External Remote Services<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1195`](https://attack.mitre.org/techniques/T1195) Supply Chain Compromise<br>[`T1199`](https://attack.mitre.org/techniques/T1199) Trusted Relationship |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must obtain valid user or device credentials, or compromise authentication 
certificates used for VPN access. This could be achieved through phishing, credential 
theft, or exploiting weak authentication practices.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
        kc6(["Persistence<br>this threat"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Competitive disadvantage<br>Data Breach<br>Identity Theft<br>IP Loss | Loss of competitive advantage<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Dwelling<br>Information Disclosure<br>Spoofing | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |
| VPN | Virtual Private Network solutions and tunnelling protocols |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1133`](https://attack.mitre.org/techniques/T1133) | External Remote Services | Initial Access, Persistence | *No rule* | Adversaries may leverage external-facing remote services to initially access and/or persist within a network. |
| [`T1195`](https://attack.mitre.org/techniques/T1195) | Supply Chain Compromise | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1199`](https://attack.mitre.org/techniques/T1199) | Trusted Relationship | Initial Access | *No rule* | Adversaries may breach or otherwise leverage organizations who have access to intended victims. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://media.defcon.org/DEF%20CON%2031/DEF%20CON%2031%20presentations/Maxime%20Clementz%20-%20Defeating%20VPN%20Always-On.pdf](https://media.defcon.org/DEF%20CON%2031/DEF%20CON%2031%20presentations/Maxime%20Clementz%20-%20Defeating%20VPN%20Always-On.pdf) |
| Public | 2 | [https://celestix.com/docs/security-considerations-for-always-on-vpn-deployments/](https://celestix.com/docs/security-considerations-for-always-on-vpn-deployments/) |
| Public | 3 | [https://www.bleepingcomputer.com/news/google/android-leaks-some-traffic-even-when-always-on-vpn-is-enabled/](https://www.bleepingcomputer.com/news/google/android-leaks-some-traffic-even-when-always-on-vpn-is-enabled/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `80329dfd-eb12-49da-9f20-565758b55eab` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-23` |
| Modified | `2025-04-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
