[Catalogue](../README.md) / [Threat vectors](README.md)

# Cloning private repositories

*Threat vector · `threat::1.0` · version 1 · modified 2025-03-06 · TLP:CLEAR*

A threat actor can clone legit repositories, embed malicious code
but make them looks like legit. Their purpose is to entice a developer
to download and use the decoy repositories.    

Unauthorized cloning of private repositories is a form of IP theft.
Adversaries from external hackers to insiders aim to steal source code,
configuration details and secrets. The stolen information can be used
in multiple ways such as competitive advantage, discover vulnerabilities,
compromise other systems or mimic the original repositories to trick
developers into their rogue repository.  

After cloning of the repository, as a next step, the threat actor
spreads public available links from where a developer downloads its
malicious content.  

The threat actors employ various techniques to clone public or private
repositories, often with malicious intent. Some of the methods for
repository cloning include:  

### Misconfigured GitHub repositories

Threat actors exploit misconfigurations in GitHub, Gitlab or similar
repositories. They search for repositories with sensitive information
(such as API keys, credentials, or proprietary code) that have been
accidentally exposed. Once they find such repositories, they clone
them to their own accounts or local systems. By doing so, they gain
access to the codebase and any sensitive data within it ref [4].          

### Automated cloning and credential harvesting

In some cases, threat actors use automated tools to clone public
repositories. They specifically target repositories containing
Identity and Access Management (IAM) credentials. By cloning these
repositories, they harvest sensitive credentials, which can later
be used for unauthorized access, example in ref [5].            

### Repo confusion scheme

This scheme involves cloning existing repositories, Trojanizing them
(adding malicious code), and re-uploading them. The attackers hope that
the developers will mistakenly download the infected version.      

Once a threat actor has access to a CI pipeline, they obtain access key
or tokens to the SCM-Manager (ref [6]) and can perform action or operation
allowed for those credentials such as cloning private repository. This may
lead to unauthorized access to sensitive information and/or intellectual
property theft. Threat actors may identify weaknesses in the code and later
exploit them.      

A common command used for repositories cloning is:

git clone git://github.com/username/reponame.git

### Injection of a malicious code directly into exposed libraries

Some of the threat actor groups are observed to inject malicious code
directly into exposed libraries or submit fraudulent pull requests.
This technique can be used in a combination with repository cloning
to convey a malicious payload and infect developer systems and pilfer
sensitive files further ref [7].

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Exfiltration |
| Surface | Code Repositories::GitHub, Code Repositories::GitLab, Atlassian::Bitbucket, Development::CI/CD, Code Repositories, Development, Windows::Desktop |
| Actors | [Enterprise] Lazarus Group, Lazarus Group, [Enterprise] APT29, APT29 |
| ATT&CK | [`T1567.001`](https://attack.mitre.org/techniques/T1567/001) Exfiltration Over Web Service: Exfiltration to Code Repository |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The attacker needs to obtain access to the CI pipeline.

**Kill chain** (phase 16 of 18, stage Action on Objectives): … Lateral Movement → Collection → **Exfiltration** → Impact → Objectives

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
        kc16(["Exfiltration<br>this threat"])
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
    class kc16 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc16 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>Reputational Damages<br>Impairement | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Information Disclosure<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Environment dependent | Depends |
| Kill chain | Exfiltration | Techniques that result or aid in an attacker removing data from a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Code Repositories::GitHub | GitHub source code hosting and collaboration |
| Code Repositories::GitLab | GitLab DevOps lifecycle tool |
| Atlassian::Bitbucket | Atlassian Bitbucket (see also Code Repositories::Bitbucket for repository-focused context) |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Code Repositories | Source code hosting and version control platforms |
| Development | Software development tools and platforms |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1567.001`](https://attack.mitre.org/techniques/T1567/001) | Exfiltration Over Web Service: Exfiltration to Code Repository | Exfiltration | *No rule* | Adversaries may exfiltrate data to a code repository rather than over their primary command and control channel. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://stackoverflow.com/questions/2505096/clone-a-private-repository-github](https://stackoverflow.com/questions/2505096/clone-a-private-repository-github) |
| Public | 2 | [https://www.educative.io/answers/how-to-clone-a-private-repository-from-github](https://www.educative.io/answers/how-to-clone-a-private-repository-from-github) |
| Public | 3 | [https://www.wwwinsights.com/webinfra/git/clone-a-github-private-repository/](https://www.wwwinsights.com/webinfra/git/clone-a-github-private-repository/) |
| Public | 4 | [https://cyberhoot.com/blog/github-config-breach-exposes-cloud-service-credentials](https://cyberhoot.com/blog/github-config-breach-exposes-cloud-service-credentials) |
| Public | 5 | [https://github.com/0xjesus/git-cloner](https://github.com/0xjesus/git-cloner) |
| Public | 6 | [https://github.com/scm-manager/scm-manager](https://github.com/scm-manager/scm-manager) |
| Public | 7 | [https://www.sentinelone.com/blog/exploiting-repos-6-ways-threat-actors-abuse-github-other-devops-platforms/](https://www.sentinelone.com/blog/exploiting-repos-6-ways-threat-actors-abuse-github-other-devops-platforms/) |
| Public | 8 | [https://sysdig.com/blog/emeraldwhale/](https://sysdig.com/blog/emeraldwhale/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4ac2b666-736a-42c5-9548-50393ea6bc46` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-03-05` |
| Modified | `2025-03-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
