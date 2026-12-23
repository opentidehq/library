[Catalogue](../README.md) / [Threat vectors](README.md)

# Typosquatting domain attack for disinformation

*Threat vector · `threat::1.1` · version 1 · modified 2025-01-09 · TLP:CLEAR*

Typosquatting, also known as URL hijacking, is a form of cyber attack
where an attacker registers a domain name that is very similar to a
legitimate and popular website, often by exploiting common typing
errors or misspellings. This is done to deceive users into visiting
the fake domain, usually with the intention of spreading disinformation,
stealing personal information, or installing malware ref [1].  

In the context of disinformation, typosquatting can be used to create
a fake version of a trusted news source or government website in order
to spread false or misleading information. By exploiting users' trust
in familiar domain names, attackers can manipulate public opinion,
confusion, and undermine the credibility of legitimate sources.  

Threat actors can impersonate domains in different ways.

Some of them are:

- A common misspelling of the target domain (example: CSOnline.com rather than CSOOnline.com)
- A different top-level domain (example: using .uk rather than .co.uk)
- Combining related words into the domain (CSOOnline-Cybersecurity.com)
- Adding periods to the URL (CSO.Online.com)
- Using similar looking letters to hide the false domain (ÇSÓOnliné.com)

Typosquatting is a lookalike domain with one or two wrong or different
characters with the aim of trying to trick people onto the wrong webpage.

The threat actors can buy and use a domain only with a little change
compared to the legitimate and official site of some service.
It can be difficult for the end user to recognise the difference, for
example between goggle.com and google.com or google.com written with
similar character for the character "o" but actually from different
UTF encoding system. It can looks like a well known and legit
domain but to be actually a malicious one with a very close name.

In some of the cases regarding the security reports typosquatting
domain attack is used in malicious campaigns for disinformation.
For example, Doppelganger is a pro-Russian misleading information
operation targeting the European Union (EU) and other geopolitical
actors. This campaign exploits political, economic, and social
divisions within the EU and its member states.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Surface | Mobile, Industrial IoT::IoT Gateways, Windows, Linux, Customer Support, Windows::Desktop, Email, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT28, APT28, [Enterprise] APT38, Lazarus Group, [Enterprise] FIN7, FIN7 |
| ATT&CK | [`T1583.001`](https://attack.mitre.org/techniques/T1583/001) Acquire Infrastructure: Domains |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor use vulnerabilities in domain providers to buy similar
to a legit domain and to use them for malicious purposes.

Usually the threat actors are buying as much as possible domains
on a bulk with impersonation goal, social engineering or just spreading
disinformation.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement<br>Asset and fraud<br>Identity Theft | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Asset and fraud-related losses<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Infrastructure Compromise | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Industrial IoT::IoT Gateways | Industrial IoT edge gateways |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |
| Email | Email infrastructure and services |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1583.001`](https://attack.mitre.org/techniques/T1583/001) | Acquire Infrastructure: Domains | Resource Development | *No rule* | Adversaries may acquire domains that can be used during targeting. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Typosquatting domain attack for disinformation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Spearphishing Link"}}
    end
    thr1{{"Typosquatting domain<br>attack for disinformation"}}
    thr1 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `precedes` | [Spearphishing Link](spearphishing-link.md) | sequence | Malicious spearphishing campaign can use a typosquatting domain technique - a threat actor may embed fraudulent web pages / domains in the links in a customized and initially prepared emails. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.csoonline.com/article/570173/what-is-typosquatting-a-simple-but-effective-attack-technique.html](https://www.csoonline.com/article/570173/what-is-typosquatting-a-simple-but-effective-attack-technique.html) |
| Public | 2 | [https://www.comparitech.com/blog/information-security/typosquatting-cybersquatting-combosquatting/](https://www.comparitech.com/blog/information-security/typosquatting-cybersquatting-combosquatting/) |
| Public | 3 | [https://www.proofpoint.com/us/threat-reference/typosquatting](https://www.proofpoint.com/us/threat-reference/typosquatting) |
| Public | 4 | [https://www.authentic8.com/blog/what-is-typosquatting](https://www.authentic8.com/blog/what-is-typosquatting) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `db3cae2f-3e6b-4aed-b346-43686bbb382e` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-01-09` |
| Modified | `2025-01-09` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
