[Catalogue](../README.md) / [Threat vectors](README.md)

# Secrets stored in repository

*Threat vector · `threat::1.0` · version 1 · modified 2024-04-12 · TLP:CLEAR*

Secrets are digital authentication credentials such as encryption keys,
passwords, private keys, AWS secrets, Oauth tokens, JWT tokens, Slack
tokens, API secrets and others. Many of the organizations still keep
these secrets in plain-text hardcoded into source code, configuration
files or some of the configuration tools. (ref [1])    

Many developers use GitHub for personal projects and can happen to
leak by mistake corporate credentials even without rrealizing this.
Threat actors usually look first at the public repositories on GitHub,
and then at the ones owned by its employees. They use the collected data
to access company resources and databases and to compromise further the
infrastructure. They may use the collected data also for extortion
purposes threaten to publish it in public. (ref [2])  

This may pose a risk because the secrets could be stolen or leaked
without the knowledge of the internal staff. For example, they may be
accidentally or inadvertently committed in to the source code repository.
Once the secret is saved in history it is accessible and exposed to any 
malicious actor with read access.  

As a good practice make sure secrets are never stored in source code
and Software Control Management (SCM) or other configuration tools.
(ref [3])

Examples for secretes stored in repositories are:  

- Application Programming Interface (API) keys
- Database credentials
- Identity and Access Management (IAM) permissions
- Secure Shell (SSH) keys
- Certificates    

There is a growing need for organizations to centralize the storage,
provisioning, auditing, rotation and management of secrets to control
access to secrets and prevent them from leaking and compromising the
organization. Often, services share the same secrets, which makes
identifying the source of compromise or leak challenging. (ref [1])

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Localised incident |
| Kill chain | Credential Access |
| Surface | Code Repositories::GitHub, Code Repositories::GitLab, Atlassian::Bitbucket, Code Repositories |
| Actors | [Enterprise] LAPSUS$, LAPSUS |
| ATT&CK | [`T1213.003`](https://attack.mitre.org/techniques/T1213/003) Data from Information Repositories: Code Repositories |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actors are scanning for stored secrets in developer's source code
repositories leaked by design or by mistake from the engineering teams.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Key Vault<br>reconnaissance +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - Key Vault<br>persistence +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Dwelling<br>Elevation of privilege | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Environment dependent | Depends |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Code Repositories::GitHub | GitHub source code hosting and collaboration |
| Code Repositories::GitLab | GitLab DevOps lifecycle tool |
| Atlassian::Bitbucket | Atlassian Bitbucket (see also Code Repositories::Bitbucket for repository-focused context) |
| Code Repositories | Source code hosting and version control platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] LAPSUS$](https://attack.mitre.org/groups/G1004)<br>*also DEV-0537, Strawberry Tempest* | `att&ck::G1004` | att&ck | [LAPSUS$](https://attack.mitre.org/groups/G1004) is cyber criminal threat group that has been active since at least mid-2021. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1213.003`](https://attack.mitre.org/techniques/T1213/003) | Data from Information Repositories: Code Repositories | Collection | *No rule* | Adversaries may leverage code repositories to collect valuable information. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Secrets stored in repository
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr5{{"Azure - Key Vault<br>reconnaissance"}}
        thr6{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr24{{"Azure - Gather Application<br>Information"}}
        thr25{{"Azure - Gather Role<br>Information"}}
        thr33{{"Azure - Storage Blobs<br>Reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr29{{"Spearphishing Link"}}
        thr30{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr3{{"Azure - Key Vault<br>persistence"}}
        thr12{{"Azure - App registration<br>persistence"}}
        thr19{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr20{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr16{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr11{{"Azure AD Connect abuse"}}
        thr22{{"Azure app registration -<br>privilege escalation"}}
        thr23{{"Azure - Principal<br>Impersonation"}}
        thr28{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr13{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr27{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Secrets stored in<br>repository"}}
        thr2{{"Azure - KeyVault Dumping"}}
        thr4{{"Resource Secret Reveal in<br>Azure"}}
        thr7{{"Azure - Valid Credentials"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr26{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr31{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr15{{"Azure - Hijack Entra ID<br>Applications"}}
        thr18{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr17{{"MS 365 admin compromised<br>account"}}
    thr32{{"Azure - Storage account<br>reconnaissance"}}
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr2 <-.->|"synergize"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr8
    thr3 ==>|"implemented"| thr5
    thr5 -.->|"enabled"| thr7
    thr5 -.->|"enabled"| thr6
    thr7 -->|"precedes"| thr9
    thr7 -->|"precedes"| thr10
    thr7 -->|"precedes"| thr11
    thr7 -->|"precedes"| thr12
    thr7 -->|"precedes"| thr13
    thr7 -->|"precedes"| thr14
    thr7 -->|"precedes"| thr15
    thr7 -->|"precedes"| thr16
    thr7 -->|"precedes"| thr17
    thr7 -->|"precedes"| thr18
    thr7 -->|"precedes"| thr19
    thr7 -->|"precedes"| thr20
    thr21 ==>|"implemented"| thr10
    thr11 -.->|"enabled"| thr7
    thr22 -->|"precedes"| thr12
    thr22 -.->|"enabled"| thr23
    thr22 -.->|"enabled"| thr7
    thr22 -.->|"enabled"| thr24
    thr23 -->|"precedes"| thr7
    thr23 -->|"precedes"| thr24
    thr21 ==>|"implemented"| thr14
    thr24 -.->|"enabled"| thr25
    thr24 -.->|"enabled"| thr8
    thr26 -.->|"enabled"| thr24
    thr25 -->|"precedes"| thr9
    thr25 -->|"precedes"| thr27
    thr25 -->|"precedes"| thr28
    thr27 -.->|"enabled"| thr25
    thr27 -.->|"enabled"| thr7
    thr29 -->|"precedes"| thr8
    thr30 -->|"precedes"| thr8
    thr10 -->|"precedes"| thr6
    thr31 -->|"precedes"| thr6
    thr4 ==>|"implemented"| thr6
    thr4 ==>|"implemented"| thr32
    thr4 ==>|"implemented"| thr5
    thr4 -.->|"enabled"| thr7
    thr4 <-.->|"synergize"| thr3
    thr32 -.->|"enabled"| thr33
    thr32 -.->|"enabled"| thr7
    thr32 -.->|"enabled"| thr6
    thr32 -.->|"enabled"| thr8
    thr33 -.->|"enabled"| thr32
    thr33 -.->|"enabled"| thr7
    thr33 -.->|"enabled"| thr6
    thr33 -.->|"enabled"| thr8
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33 threat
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
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) |
| Public | 2 | [https://thehackernews.com/2022/05/how-secrets-lurking-in-source-code-lead.html](https://thehackernews.com/2022/05/how-secrets-lurking-in-source-code-lead.html) |
| Public | 3 | [https://blog.developer.adobe.com/getting-secrets-out-of-source-code-f24fd7b7a41f](https://blog.developer.adobe.com/getting-secrets-out-of-source-code-f24fd7b7a41f) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `ce7194f8-2398-4e79-b964-162ca5ee175b` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2023-04-13` |
| Modified | `2024-04-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
