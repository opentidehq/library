[Catalogue](../README.md) / [Threat vectors](README.md)

# Windows User and Group Enumeration with specific tools

*Threat vector · `threat::1.0` · version 1 · modified 2024-02-06 · TLP:CLEAR*

Adversaries may attempt to enumerate the environment and list all local system 
and domain accounts or groups.To achieve this purpose, they can use variety of 
tools and techniques. Their goal is reconnaissance, gathering of user's account 
information on the system or in the domain and further usage of accounts with higher 
privilege access.

There are several tools that can be used by adversaries, such as the following:
  
- Kali Tool like enum4linux 
- Bloodhound can also 
- smbmap, smbclient, etc..
- nmap
- Use of any developped tools or scripts like this one: - windapsearch

Some cases in which adversaries have used such tools include the following:

## Wizard Spider using Bloodhound after Ryuk ransomware compromise:

Ryuk actors quickly map the network to understand the infection scope. They use native 
tools like net view, net computers, and ping to locate network shares and domain controllers. 
For lateral movement, they rely on PowerShell, WMI, Remote Management, RDP, and third-party 
tool Bloodhound.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Discovery |
| Surface | Windows, Active Directory |
| Actors | [Enterprise] Wizard Spider, UNC1878, [Enterprise] APT38, Lazarus Group, [Enterprise] Dragonfly, ENERGETIC BEAR, [Enterprise] menuPass, APT10, [Enterprise] Chimera, APT20, [Enterprise] FIN6, FIN6, [Enterprise] Ke3chang, APT15, [Enterprise] MuddyWater, MuddyWater, [Enterprise] Turla, Turla, [Enterprise] OilRig, OilRig, [Enterprise] BRONZE BUTLER, Tick, [Enterprise] Fox Kitten, Fox Kitten |
| ATT&CK | [`T1087.002`](https://attack.mitre.org/techniques/T1087/002) Account Discovery: Domain Account |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries can take advantage of already compromised system (Windows or 
Linux OS or OSX) to run commands.

**Kill chain** (phase 10 of 18, stage Network Propagation): … Command & Control → Pivoting → **Discovery** → Privilege Escalation → Execution …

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
        kc10(["Discovery<br>this threat"])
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
    class kc10 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc10 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Discovery | Techniques that allow an attacker to gain knowledge about a system and its network environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| ENERGETIC BEAR | `misp::64d6559c-6d5c-4585-bbf9-c17868f763ee` | misp | A Russian group that collects intelligence on the energy industry. |
| [[Enterprise] menuPass](https://attack.mitre.org/groups/G0045)<br>*also Cicada, POTASSIUM, Stone Panda, APT10 and 4 more* | `att&ck::G0045` | att&ck | [menuPass](https://attack.mitre.org/groups/G0045) is a threat group that has been active since at least 2006. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| APT20 | `misp::8bcd855f-a4c1-453a-bede-ff36582f4f40` | misp | We’ve uncovered some new data and likely attribution regarding a series of APT watering hole attacks this past summer. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] Turla](https://attack.mitre.org/groups/G0010)<br>*also IRON HUNTER, Group 88, Waterbug, WhiteBear and 5 more* | `att&ck::G0010` | att&ck | [Turla](https://attack.mitre.org/groups/G0010) is a cyber espionage threat group that has been attributed to Russia's Federal Security Service (FSB). |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |
| [[Enterprise] OilRig](https://attack.mitre.org/groups/G0049)<br>*also COBALT GYPSY, IRN2, APT34, Helix Kitten and 7 more* | `att&ck::G0049` | att&ck | [OilRig](https://attack.mitre.org/groups/G0049) is a suspected Iranian threat group that has targeted Middle Eastern and international victims since at least 2014. |
| OilRig | `misp::42be2a84-5a5c-4c6d-9864-3f09d75bb0ba` | misp | OilRig is an Iranian threat group operating primarily in the Middle East by targeting organizations in this region that are in a variety of different industries; however, this group has occasionally targeted organizations outside of the… |
| [[Enterprise] BRONZE BUTLER](https://attack.mitre.org/groups/G0060)<br>*also REDBALDKNIGHT, Tick* | `att&ck::G0060` | att&ck | [BRONZE BUTLER](https://attack.mitre.org/groups/G0060) is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| Tick | `misp::add6554a-815a-4ac3-9b22-9337b9661ab8` | misp | Tick is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| Fox Kitten | `misp::bfb0bc20-5bdf-47ff-b07f-dbd9a3cb9772` | misp | PIONEER KITTEN is an Iran-based adversary that has been active since at least 2017 and has a suspected nexus to the Iranian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1087.002`](https://attack.mitre.org/techniques/T1087/002) | Account Discovery: Domain Account | Discovery | *No rule* | Adversaries may attempt to get a listing of domain accounts. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Windows User and Group Enumeration with specific tools
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Discovery"]
        thr1{{"Windows User and Group<br>Enumeration with specific<br>tools"}}
        thr2{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    thr1 <-.->|"synergize"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `synergize` | [Abusing Lolbins to Enumerate Local and Domain Accounts and Groups](abusing-lolbins-to-enumerate-local-and-domain-accounts-and-groups.md) | support | Several LOLBins tools are used by adversaries to enumerate groups and users. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://book.hacktricks.xyz/windows-hardening/active-directory-methodology](https://book.hacktricks.xyz/windows-hardening/active-directory-methodology) |
| Public | 2 | [https://github.com/Samsar4/Ethical-Hacking-Labs/blob/master/3-Enumeration/3-Enum4linux-Win-and-Samba-Enumeration.md](https://github.com/Samsar4/Ethical-Hacking-Labs/blob/master/3-Enumeration/3-Enum4linux-Win-and-Samba-Enumeration.md) |
| Public | 3 | [https://stridergearhead.medium.com/domain-enumeration-using-bloodhound-f2894d5f0da8](https://stridergearhead.medium.com/domain-enumeration-using-bloodhound-f2894d5f0da8) |
| Public | 4 | [https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/bloodhound](https://book.hacktricks.xyz/windows-hardening/active-directory-methodology/bloodhound) |
| Public | 5 | [https://github.com/ropnop/windapsearch](https://github.com/ropnop/windapsearch) |
| Public | 6 | [https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-302a](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-302a) |
| Public | 7 | [https://nmap.org/nsedoc/scripts/smb-enum-users.html](https://nmap.org/nsedoc/scripts/smb-enum-users.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fe243f7f-ffc5-49c0-94e6-293ae2411ad6` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-01-29` |
| Modified | `2024-02-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
