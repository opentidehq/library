[Catalogue](../README.md) / [Threat vectors](README.md)

# Named pipe creation using a predictable naming convention

*Threat vector · `threat::1.0` · version 2 · modified 2023-01-17 · TLP:CLEAR*

A threat actor may deploy named pipes are part of an automation process to achieve a goal.
As example, this could be the Cobalt Strike keylogger deployment, where the cobalt Strike
operator merely clicks a button in the UI to deploy the keylogger, and behind the scenes 
this runs an automation on the compromised endpoint, which includes the creation of a named 
pipe, which in this case will have a predictable name, unless the CS operator changes this 
during the deployment (manual config in CS possible to deploy with custom named pipe name)

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Credential Access |
| Surface | Windows, Remote Access, Windows::Server, Web Servers, Windows::Desktop |
| Actors | [Enterprise] Mustang Panda, RedDelta, [Enterprise] TEMP.Veles, TEMP.Veles, [Enterprise] APT37, APT37, [Enterprise] Wizard Spider, UNC1878, [Enterprise] Chimera, [Enterprise] APT29, UNC2452, [Enterprise] FIN7, FIN7, [Enterprise] menuPass, APT10, [Enterprise] APT41, APT41, [Enterprise] FIN6, FIN6, [Enterprise] TA505, TA505, [Enterprise] APT32, APT32, [Enterprise] Aquatic Panda, Tonto Team, [Enterprise] Leviathan, APT40, [Enterprise] Deep Panda, APT19 |
| ATT&CK | [`T1056.001`](https://attack.mitre.org/techniques/T1056/001) Input Capture: Keylogging |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs to control a Windows endpoint and sufficient credentials to execute software.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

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
        kc13(["Credential Access<br>this threat"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Modify configuration | Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Server | Microsoft Windows Server editions |
| Web Servers | HTTP servers and reverse proxies |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |
| [[Enterprise] TEMP.Veles](https://attack.mitre.org/groups/G0088)<br>*also XENOTIME* | `att&ck::G0088` | att&ck | [TEMP.Veles](https://attack.mitre.org/groups/G0088) is a Russia-based threat group that has targeted critical infrastructure. |
| TEMP.Veles | `misp::90abfc42-91c6-11e9-89b1-af58de8f7ec2` | misp | TEMP.Veles is a Russia-based threat group that has targeted critical infrastructure. |
| [[Enterprise] APT37](https://attack.mitre.org/groups/G0067)<br>*also InkySquid, ScarCruft, Reaper, Group123 and 2 more* | `att&ck::G0067` | att&ck | [APT37](https://attack.mitre.org/groups/G0067) is a North Korean state-sponsored cyber espionage group that has been active since at least 2012. |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] menuPass](https://attack.mitre.org/groups/G0045)<br>*also Cicada, POTASSIUM, Stone Panda, APT10 and 4 more* | `att&ck::G0045` | att&ck | [menuPass](https://attack.mitre.org/groups/G0045) is a threat group that has been active since at least 2006. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| [[Enterprise] APT41](https://attack.mitre.org/groups/G0096)<br>*also Wicked Panda, Brass Typhoon, BARIUM* | `att&ck::G0096` | att&ck | [APT41](https://attack.mitre.org/groups/G0096) is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] TA505](https://attack.mitre.org/groups/G0092)<br>*also Hive0065, Spandex Tempest, CHIMBORAZO* | `att&ck::G0092` | att&ck | [TA505](https://attack.mitre.org/groups/G0092) is a cyber criminal group that has been active since at least 2014. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] Aquatic Panda](https://attack.mitre.org/groups/G0143) | `att&ck::G0143` | att&ck | [Aquatic Panda](https://attack.mitre.org/groups/G0143) is a suspected China-based threat group with a dual mission of intelligence collection and industrial espionage. |
| Tonto Team | `misp::0ab7c8de-fc23-4793-99aa-7ee336199e26` | misp | Tonto Team is a Chinese-speaking APT group that has been active since at least 2013. |
| [[Enterprise] Leviathan](https://attack.mitre.org/groups/G0065)<br>*also MUDCARP, Kryptonite Panda, Gadolinium, BRONZE MOHAWK and 4 more* | `att&ck::G0065` | att&ck | [Leviathan](https://attack.mitre.org/groups/G0065) is a Chinese state-sponsored cyber espionage group that has been attributed to the Ministry of State Security's (MSS) Hainan State Security Department and an affiliated front company. |
| APT40 | `misp::5b4b6980-3bc7-11e8-84d6-879aaac37dd9` | misp | Leviathan is an espionage actor targeting organizations and high-value targets in defense and government. |
| [[Enterprise] Deep Panda](https://attack.mitre.org/groups/G0009)<br>*also Shell Crew, WebMasters, KungFu Kittens, PinkPanther and 1 more* | `att&ck::G0009` | att&ck | [Deep Panda](https://attack.mitre.org/groups/G0009) is a suspected Chinese threat group known to target many industries, including government, defense, financial, and telecommunications. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1056.001`](https://attack.mitre.org/techniques/T1056/001) | Input Capture: Keylogging | Credential Access, Collection | *No rule* | Adversaries may log user keystrokes to intercept credentials as the user types them. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://labs.withsecure.com/publications/detecting-cobalt-strike-default-modules-via-named-pipe-analysis](https://labs.withsecure.com/publications/detecting-cobalt-strike-default-modules-via-named-pipe-analysis) |
| Public | 2 | [https://svch0st.medium.com/guide-to-named-pipes-and-hunting-for-cobalt-strike-pipes-dc46b2c5f575](https://svch0st.medium.com/guide-to-named-pipes-and-hunting-for-cobalt-strike-pipes-dc46b2c5f575) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `db749144-8044-4479-ab34-bff22251a1d7` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-01-06` |
| Modified | `2023-01-17` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
