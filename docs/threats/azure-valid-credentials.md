[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Valid Credentials

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

This threat vector within the Initial Access phase represents a significant risk 
in Azure environments. This attack technique—formally designated around adversaries 
acquiring and abusing legitimate authentication credentials to gain access to Azure 
resources or Azure Active Directory (AzureAD).

### Example Attack Scenario

- The attacker logs in directly to the Azure Portal or via CLI (e.g., `az login`) 
using valid credentials.
- Once inside, the attacker can enumerate resources, exfiltrate data, manipulate 
configurations, or leverage the account for further attacks, depending on the permissions 
granted to the compromised account.
- If privileged service principal credentials are obtained, the attacker can use 
secrets or certificates to automate access and escalate privileges.

### Attack Goals and Impact

- **Primary Goals:**
  - Establish initial access to Azure environments in a stealthy, low-noise manner 
  by using valid, non-malicious authentication flows.
  - Access sensitive data, manipulate cloud resources, and potentially escalate 
  privileges or persist within the target environment.

- **Impact:**
  - Complete compromise of Azure resources accessible by the stolen account (files, 
  databases, VMs, identity services, etc.).
  - Potential for privilege escalation if the account is eligible for higher roles 
  or Privileged Identity Management (PIM).
  - Ability to create backdoors, perform lateral movement, and evade detection (since 
  all actions appear legitimate).
  - Depending on account privileges, ransomware deployment, data exfiltration, and 
  broad access to organizational assets may occur.

### Attack Flow and Methodology

1. **Reconnaissance**
  - Attackers gather information on users or service principals, identifying potential 
  targets through open-source intelligence, misconfigurations, or enumeration of 
  publicly accessible resources.

2. **Credential Acquisition**
  - Common methods: phishing (email/SMS/voice), brute-force/password spraying, 
  harvesting credentials from previous breaches, or exploiting cloud API/application 
  misconfigurations.
  - Service principal secrets/certificates may be obtained from publicly accessible 
  repositories, misconfigured code, or automation scripts.

3. **Authentication**
  - Adversary logs into Azure Portal or invokes cloud APIs using the acquired credentials.
  - For service principals: authentication occurs via CLI or programmatic access 
  using certificates/secrets.

4. **Enumeration and Expansion**
  - Mapping out resources, roles, permissions; searching for sensitive data or 
  additional high-value targets.
  - Assessing role activation and privilege escalation opportunities (e.g., via 
  PIM or RBAC misconfigurations).

5. **Execution of Attack Objectives**
  - Data exfiltration, sabotage, account persistence (creating additional user 
  accounts or credentials), lateral movement to other resources, or exploitation 
  for financial gain.
  - Actions are typically performed under the guise of the legitimate account to 
  avoid detection.

6. **Persistence and Defense Evasion**
  - Adversaries may create new accounts, modify access policies, or abuse automation 
  to ensure continued access.
  - Use of valid credentials enables attackers to blend with legitimate user activity, 
  thus evading many traditional security detection systems.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Azure, Azure::Security::Entra ID, Microsoft::Microsoft 365, AWS::Storage, Entra ID |
| Actors | APT28, APT29, APT33, APT5, Scattered Spider, HAFNIUM, [Enterprise] Ke3chang, LAPSUS |
| ATT&CK | [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1110`](https://attack.mitre.org/techniques/T1110) Brute Force<br>[`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries obtain the username and password of an AzureAD user either through phishing, 
password spraying, brute-force attacks, or credentials leaked online.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Application<br>Information +8"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Malicious container image<br>deployed +4"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +5"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +5"])
        kc12(["Execution<br>Azure DevOps pipelines +5"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Storage blobs data<br>collection +2"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - File Share<br>Mounting +3"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc8,kc11,kc12,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Lose Capabilities<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Repudiation<br>Information Disclosure<br>Elevation of privilege<br>Modify configuration<br>Modify privileges<br>Modify data | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |
| APT5 | `misp::a47b79ae-7a0c-4308-9efc-294af19cc795` | misp | We have observed one APT group, which we call APT5, particularly focused on telecommunications and technology companies. |
| Scattered Spider | `misp::3b238f3a-c67a-4a9e-b474-dc3897e00129` | misp | Scattered Spider, a highly active hacking group, has made headlines by targeting more than 130 organizations, with the number of victims steadily increasing. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1110`](https://attack.mitre.org/techniques/T1110) | Brute Force | Credential Access | *No rule* | Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Valid Credentials
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr5{{"Azure - Gather Application<br>Information"}}
        thr7{{"Azure - Gather User<br>Information"}}
        thr12{{"Azure - Gather Victim Data"}}
        thr13{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr18{{"Azure - Gather Resource<br>Data"}}
        thr22{{"Azure - Key Vault<br>reconnaissance"}}
        thr27{{"Azure - Gather Role<br>Information"}}
        thr34{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr35{{"Azure - Storage container<br>reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr42{{"Malicious container image<br>deployed"}}
        thr45{{"Spearphishing Link"}}
        thr46{{"Spearphishing Attachment"}}
        thr47{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr49{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr48{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr9{{"Azure - App registration<br>persistence"}}
        thr10{{"Azure - Key Vault<br>persistence"}}
        thr11{{"Azure - External Entity<br>Access"}}
        thr29{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr30{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr59{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane5["Command & Control"]
        thr14{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr2{{"Azure AD Connect abuse"}}
        thr3{{"Azure app registration -<br>privilege escalation"}}
        thr4{{"Azure - Principal<br>Impersonation"}}
        thr8{{"Azure - Elevated Access<br>Toggle"}}
        thr20{{"Azure - Local Resource<br>Hijack"}}
        thr44{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr6{{"Azure DevOps pipelines"}}
        thr26{{"Azure - Managed Device<br>Scripting"}}
        thr28{{"Code execution via custom<br>script extensions in Azure"}}
        thr40{{"Azure - Unmanaged<br>Scripting"}}
        thr41{{"Azure - Virtual Machine<br>Scripting"}}
        thr54{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr1{{"Azure - Valid Credentials"}}
        thr21{{"Consent phishing attack"}}
        thr23{{"Azure - KeyVault Dumping"}}
        thr24{{"Secrets stored in<br>repository"}}
        thr25{{"Resource Secret Reveal in<br>Azure"}}
        thr32{{"Azure - Service Principal<br>Secret Reveal"}}
        thr37{{"Azure - Steal Service<br>Principal Certificate"}}
        thr50{{"SIM-card swapping"}}
        thr51{{"MFA Bypass Techniques"}}
        thr52{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr53{{"Pass-the-cookie Attack"}}
        thr55{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr15{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr38{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr43{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr39{{"Azure - Storage blobs data<br>collection"}}
        thr56{{"Azure - Hijack Entra ID<br>Applications"}}
        thr58{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr16{{"Azure - File Share<br>Mounting"}}
        thr19{{"Azure - Storage Account<br>Replication"}}
        thr33{{"Azure - Soft-Delete<br>Recovery"}}
        thr36{{"Azure - Backup Delete"}}
    end
    thr17{{"Azure - Storage account<br>reconnaissance"}}
    thr31{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr57{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr3 -.->|"enabled"| thr1
    thr3 -.->|"enabled"| thr4
    thr3 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr6 -.->|"enabled"| thr7
    thr6 -.->|"enabled"| thr4
    thr1 -->|"precedes"| thr8
    thr7 -->|"precedes"| thr8
    thr8 -->|"precedes"| thr9
    thr8 -->|"precedes"| thr10
    thr11 ==>|"implemented"| thr1
    thr11 ==>|"implemented"| thr12
    thr11 -.->|"enabled"| thr13
    thr11 -.->|"enabled"| thr8
    thr11 -.->|"enabled"| thr12
    thr11 -.->|"enabled"| thr7
    thr11 <-.->|"synergize"| thr14
    thr11 <-.->|"synergize"| thr15
    thr16 -.->|"enabled"| thr1
    thr16 -.->|"enabled"| thr17
    thr16 -.->|"enabled"| thr18
    thr16 <-.->|"synergize"| thr19
    thr16 <-.->|"synergize"| thr20
    thr16 -->|"precedes"| thr21
    thr22 -.->|"enabled"| thr1
    thr22 -.->|"enabled"| thr18
    thr10 ==>|"implemented"| thr22
    thr23 -.->|"enabled"| thr1
    thr23 -.->|"enabled"| thr22
    thr23 -.->|"enabled"| thr18
    thr23 -.->|"enabled"| thr13
    thr23 <-.->|"synergize"| thr10
    thr23 <-.->|"synergize"| thr24
    thr23 <-.->|"synergize"| thr25
    thr1 -->|"precedes"| thr26
    thr27 -->|"precedes"| thr26
    thr18 -->|"precedes"| thr26
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr30 -->|"precedes"| thr1
    thr30 -->|"precedes"| thr28
    thr30 -->|"precedes"| thr29
    thr30 -->|"precedes"| thr31
    thr30 -.->|"enabled"| thr5
    thr30 -.->|"enabled"| thr18
    thr30 -.->|"enabled"| thr13
    thr4 -->|"precedes"| thr1
    thr4 -->|"precedes"| thr5
    thr32 ==>|"implemented"| thr1
    thr32 -.->|"enabled"| thr13
    thr32 -.->|"enabled"| thr12
    thr32 -.->|"enabled"| thr5
    thr32 -.->|"enabled"| thr4
    thr9 -.->|"enabled"| thr32
    thr3 -.->|"enabled"| thr32
    thr33 ==>|"implemented"| thr1
    thr33 -.->|"enabled"| thr13
    thr33 -.->|"enabled"| thr18
    thr33 -.->|"enabled"| thr12
    thr33 -.->|"enabled"| thr22
    thr33 -.->|"enabled"| thr34
    thr33 -.->|"enabled"| thr35
    thr33 <-.->|"synergize"| thr36
    thr25 -.->|"enabled"| thr33
    thr1 -->|"precedes"| thr37
    thr27 -->|"precedes"| thr37
    thr18 -->|"precedes"| thr37
    thr37 -->|"precedes"| thr28
    thr37 -->|"precedes"| thr29
    thr37 -.->|"enabled"| thr4
    thr37 -.->|"enabled"| thr13
    thr37 -.->|"enabled"| thr38
    thr17 -.->|"enabled"| thr1
    thr17 -.->|"enabled"| thr34
    thr17 -.->|"enabled"| thr18
    thr17 -.->|"enabled"| thr13
    thr19 -->|"precedes"| thr1
    thr19 -.->|"enabled"| thr17
    thr19 -.->|"enabled"| thr34
    thr19 -.->|"enabled"| thr35
    thr39 -.->|"enabled"| thr1
    thr39 -.->|"enabled"| thr18
    thr39 -.->|"enabled"| thr13
    thr34 -.->|"enabled"| thr1
    thr34 -.->|"enabled"| thr17
    thr34 -.->|"enabled"| thr18
    thr34 -.->|"enabled"| thr13
    thr35 -.->|"enabled"| thr1
    thr35 -.->|"enabled"| thr17
    thr35 -.->|"enabled"| thr18
    thr35 -.->|"enabled"| thr13
    thr1 -->|"precedes"| thr40
    thr27 -->|"precedes"| thr40
    thr18 -->|"precedes"| thr40
    thr40 -->|"precedes"| thr28
    thr40 -->|"precedes"| thr29
    thr40 -->|"precedes"| thr31
    thr1 -->|"precedes"| thr41
    thr27 -->|"precedes"| thr41
    thr18 -->|"precedes"| thr41
    thr41 -->|"precedes"| thr28
    thr41 -->|"precedes"| thr29
    thr41 -->|"precedes"| thr31
    thr41 -->|"precedes"| thr42
    thr28 -.->|"enabled"| thr1
    thr28 -.->|"enabled"| thr27
    thr25 -.->|"enabled"| thr1
    thr25 ==>|"implemented"| thr18
    thr25 ==>|"implemented"| thr17
    thr25 ==>|"implemented"| thr22
    thr25 <-.->|"synergize"| thr10
    thr5 -.->|"enabled"| thr27
    thr5 -.->|"enabled"| thr13
    thr43 -.->|"enabled"| thr5
    thr27 -->|"precedes"| thr38
    thr27 -->|"precedes"| thr28
    thr27 -->|"precedes"| thr44
    thr45 -->|"precedes"| thr13
    thr46 -->|"precedes"| thr13
    thr47 -->|"precedes"| thr7
    thr48 -->|"precedes"| thr7
    thr49 -->|"precedes"| thr7
    thr46 ==>|"implemented"| thr47
    thr48 -->|"precedes"| thr45
    thr48 -->|"precedes"| thr46
    thr48 -->|"precedes"| thr50
    thr51 ==>|"implemented"| thr50
    thr3 -->|"precedes"| thr9
    thr12 -->|"precedes"| thr46
    thr12 -->|"precedes"| thr45
    thr52 -->|"precedes"| thr18
    thr15 -->|"precedes"| thr18
    thr51 ==>|"implemented"| thr52
    thr20 -->|"precedes"| thr18
    thr45 -->|"precedes"| thr21
    thr53 ==>|"implemented"| thr21
    thr52 -->|"precedes"| thr53
    thr51 ==>|"implemented"| thr53
    thr36 -.->|"enabled"| thr18
    thr36 -.->|"enabled"| thr27
    thr36 -.->|"enabled"| thr7
    thr36 -.->|"enabled"| thr8
    thr1 -->|"precedes"| thr38
    thr1 -->|"precedes"| thr52
    thr1 -->|"precedes"| thr2
    thr1 -->|"precedes"| thr9
    thr1 -->|"precedes"| thr54
    thr1 -->|"precedes"| thr55
    thr1 -->|"precedes"| thr56
    thr1 -->|"precedes"| thr14
    thr1 -->|"precedes"| thr57
    thr1 -->|"precedes"| thr58
    thr1 -->|"precedes"| thr59
    thr1 -->|"precedes"| thr29
    thr51 ==>|"implemented"| thr55
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43,thr44,thr45,thr46,thr47,thr48,thr49,thr50,thr51,thr52,thr53,thr54,thr55,thr56,thr57,thr58,thr59 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane9 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane10 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane11 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `precedes` | [Addition of credentials to OAuth applications and service principals](addition-of-credentials-to-oauth-applications-and-service-principals.md) | sequence | Adversaries need to have gained a sufficient foothold in the on-premises environment before starting to modify Azure Active Directory. |
| `precedes` | [Adversary in the Middle phishing sites to bypass MFA](adversary-in-the-middle-phishing-sites-to-bypass-mfa.md) | sequence | An adversary needs to target companies and contacts to distribute the malware, it's used a massive distrigution technique on a random principle. |
| `precedes` | [Azure AD Connect abuse](azure-ad-connect-abuse.md) | sequence | Adversaries need local administrative access to the Azure AD Connect server. |
| `precedes` | [Azure - App registration persistence](azure-app-registration-persistence.md) | sequence | Adversaries need to compromise user or administrator credentials that have permissions to register or modify applications within Microsoft Entra ID. |
| `precedes` | [Changes to Azure infrastructure deployed through Azure CLI](changes-to-azure-infrastructure-deployed-through-azure-cli.md) | sequence | A threat actor controls either privileged credentials or a service principal (SPN) and an endpoint from which Azure CLI can be run. |
| `precedes` | [Ghost logins attempts](ghost-logins-attempts.md) | sequence | Application with SSO login requiring MFA, with legacy authentication (local login) not disabled. |
| `precedes` | [Azure - Hijack Entra ID Applications](azure-hijack-entra-id-applications.md) | sequence | The threat actor first needs to compromise an account with a privileged directory role that was granted the ability to modify Enterprise Applications or Application Registrations. |
| `precedes` | [Azure - Lateral movement abusing Cross-Tenant Synchronization](azure-lateral-movement-abusing-cross-tenant-synchronization.md) | sequence | Attackers must have compromised a tenant and gained elevated privileges. |
| `precedes` | [MS 365 admin compromised account](ms-365-admin-compromised-account.md) | sequence | Attackers got valid credentials from MS 365 admin, and they manage to bypass 2FA mechanism. |
| `precedes` | [Perform Microsoft Entra ID connectors MITM attack](perform-microsoft-entra-id-connectors-mitm-attack.md) | sequence | The threat actors would need to access the credentials of the users or administrators interacting with the connectors. |
| `precedes` | [Persistence through automation runbooks in Azure](persistence-through-automation-runbooks-in-azure.md) | sequence | Adversaries must have compromised credentials or accounts with sufficient permissions to create or modify Automation Accounts and runbooks. |
| `precedes` | [Persistence with Azure Automanage Machine Configuration](persistence-with-azure-automanage-machine-configuration.md) | sequence | The adversary needs the owner access role on the targeted Azure Subscription to apply the Azure Policy and grant permissions for the system-managed identities. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Azure - Valid Credentials
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Azure - Valid Credentials"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect Abuse of Valid<br>Azure Credentials"])
    end
    subgraph lane3["Signals"]
        sig1(("Anomalous Azure AD Sign-In<br>Patterns"))
        sig2(("Service Principal<br>Credential Abuse"))
        sig3(("Privilege Escalation After<br>Initial Access"))
        sig4(("Suspicious Resource<br>Enumeration and Access<br>Patterns"))
    end
    thr1 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    obj1 --> sig4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1,sig2,sig3,sig4 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect Abuse of Valid Azure Credentials](../objectives/detect-abuse-of-valid-azure-credentials.md) | Downstream |
| Signal | [Anomalous Azure AD Sign-In Patterns](../objectives/detect-abuse-of-valid-azure-credentials.md#anomalous-azure-ad-sign-in-patterns) | Downstream |
| Signal | [Privilege Escalation After Initial Access](../objectives/detect-abuse-of-valid-azure-credentials.md#privilege-escalation-after-initial-access) | Downstream |
| Signal | [Service Principal Credential Abuse](../objectives/detect-abuse-of-valid-azure-credentials.md#service-principal-credential-abuse) | Downstream |
| Signal | [Suspicious Resource Enumeration and Access Patterns](../objectives/detect-abuse-of-valid-azure-credentials.md#suspicious-resource-enumeration-and-access-patterns) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cthfm-azure.gitbook.io/azure/mitre-att-and-ck/azure-mitre-frameworks/identity-provider-matrix-entra-id/initial-access-ta0001](https://cthfm-azure.gitbook.io/azure/mitre-att-and-ck/azure-mitre-frameworks/identity-provider-matrix-entra-id/initial-access-ta0001) |
| Public | 2 | [https://attack.mitre.org/techniques/T1078/](https://attack.mitre.org/techniques/T1078/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2743bf18-3b86-4721-bf3e-153dcda0b149` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-08-14` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
