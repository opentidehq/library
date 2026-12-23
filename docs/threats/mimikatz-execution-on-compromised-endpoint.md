[Catalogue](../README.md) / [Threat vectors](README.md)

# Mimikatz execution on compromised endpoint

*Threat vector · `threat::1.0` · version 2 · modified 2022-11-11 · TLP:CLEAR*

Mimikatz is a very versatile tool that comes with a lot of 
options and capabilities. Detection of known Atomic IOCs of 
the mimikatz tool itself or the atomic IOCs of invoke-mimikatz 
powershell scripts, is very important, as it both signals a 
compromised endpoint, plus shows a noisy threat actor trying 
to EoP and move laterally.

| Property | Value |
| --- | --- |
| Criticality | Emergency |
| Severity | Highly significant incident |
| Kill chain | Credential Access |
| Surface | Active Directory, Azure, Windows, Application Layer::HTTP, Remote Access, Windows::Desktop, Entra ID, Azure::Security::Key Vault |
| Actors | [Enterprise] Wizard Spider, UNC1878, [Enterprise] APT41, APT41, [Enterprise] Kimsuky, TA406, [Enterprise] Threat Group-3390, APT27, [Enterprise] Cobalt Group, Cobalt, [Enterprise] menuPass, APT10, [Enterprise] Dragonfly, ENERGETIC BEAR, [Enterprise] Whitefly, Whitefly, [Enterprise] Tonto Team, Tonto Team, [Enterprise] Chimera, [Enterprise] CopyKittens, CopyKittens, [Enterprise] Magic Hound, TA453, [Enterprise] APT38, Lazarus Group, [Enterprise] GALLIUM, GALLIUM, [Enterprise] APT39, APT39, [Enterprise] APT30, APT30, [Enterprise] Blue Mockingbird, [Enterprise] BackdoorDiplomacy, BackdoorDiplomacy, [Enterprise] APT1, APT1, APT20, [Enterprise] APT32, APT32, [Enterprise] FIN6, FIN6, [Enterprise] Ke3chang, APT15, [Enterprise] MuddyWater, MuddyWater, [Enterprise] TA505, TA505, [Enterprise] Turla, Turla, [Enterprise] TEMP.Veles, TEMP.Veles, [Enterprise] FIN7, FIN7, [Enterprise] APT28, APT28, [Enterprise] OilRig, OilRig, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] APT29, UNC2452, [Enterprise] BRONZE BUTLER, Tick, [Enterprise] PittyTiger, APT24, Cutting Kitten, [Enterprise] Leafminer, RASPITE, [Enterprise] APT33, APT33 |
| ATT&CK | [`T1134.005`](https://attack.mitre.org/techniques/T1134/005) Access Token Manipulation: SID-History Injection<br>[`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1547.005`](https://attack.mitre.org/techniques/T1547/005) Boot or Logon Autostart Execution: Security Support Provider<br>[`T1555.003`](https://attack.mitre.org/techniques/T1555/003) Credentials from Password Stores: Credentials from Web Browsers<br>[`T1555.004`](https://attack.mitre.org/techniques/T1555/004) Credentials from Password Stores: Windows Credential Manager<br>[`T1003.001`](https://attack.mitre.org/techniques/T1003/001) OS Credential Dumping: LSASS Memory<br>[`T1003.002`](https://attack.mitre.org/techniques/T1003/002) OS Credential Dumping: Security Account Manager<br>[`T1003.004`](https://attack.mitre.org/techniques/T1003/004) OS Credential Dumping: LSA Secrets<br>[`T1003.006`](https://attack.mitre.org/techniques/T1003/006) OS Credential Dumping: DCSync<br>[`T1207`](https://attack.mitre.org/techniques/T1207) Rogue Domain Controller<br>[`T1558.001`](https://attack.mitre.org/techniques/T1558/001) Steal or Forge Kerberos Tickets: Golden Ticket<br>[`T1558.002`](https://attack.mitre.org/techniques/T1558/002) Steal or Forge Kerberos Tickets: Silver Ticket<br>[`T1552.004`](https://attack.mitre.org/techniques/T1552/004) Unsecured Credentials: Private Keys<br>[`T1550.002`](https://attack.mitre.org/techniques/T1550/002) Use Alternate Authentication Material: Pass the Hash<br>[`T1550.003`](https://attack.mitre.org/techniques/T1550/003) Use Alternate Authentication Material: Pass the Ticket |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Emergency**. An Emergency priority incident poses an imminent threat to the provision of wide-scale critical infrastructure services, national government stability, or human lives.

**Terrain:** Mimikatz is used on a Windows endpoint where a threat actor has 
gained a foothold to elevate privileges and move laterally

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
        kc5(["Exploitation<br>NTLM credentials dumping<br>via SMB connection"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +2"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc7,kc11,kc12,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Data Breach<br>Identity Theft<br>Operating costs<br>Reputational Damages<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Elevation of privilege<br>Dwelling<br>Information Disclosure<br>Infrastructure Compromise<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Software installation or code modification |
| Viability | Unlikely | Improbable (improbably) - 20-45% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] APT41](https://attack.mitre.org/groups/G0096)<br>*also Wicked Panda, Brass Typhoon, BARIUM* | `att&ck::G0096` | att&ck | [APT41](https://attack.mitre.org/groups/G0096) is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| [[Enterprise] Kimsuky](https://attack.mitre.org/groups/G0094)<br>*also Black Banshee, Velvet Chollima, Emerald Sleet, THALLIUM and 5 more* | `att&ck::G0094` | att&ck | [Kimsuky](https://attack.mitre.org/groups/G0094) is a Democratic People's Republic of Korea (DPRK)-based cyber espionage group that has been active since at least 2012. |
| TA406 | `misp::89f005f9-22e9-4c50-9b48-e94c521266e5` | misp | TA406 is engaging in malware distribution, phishing, intelligence collection, and cryptocurrency theft, resulting in a wide range of criminal activities. |
| [[Enterprise] Threat Group-3390](https://attack.mitre.org/groups/G0027)<br>*also Earth Smilodon, TG-3390, Emissary Panda, BRONZE UNION and 4 more* | `att&ck::G0027` | att&ck | [Threat Group-3390](https://attack.mitre.org/groups/G0027) is a Chinese threat group that has extensively used strategic Web compromises to target victims. |
| APT27 | `misp::834e0acd-d92a-4e38-bb14-dc4159d7cb32` | misp | A China-based actor that targets foreign embassies to collect data on government, defence, and technology sectors. |
| [[Enterprise] Cobalt Group](https://attack.mitre.org/groups/G0080)<br>*also GOLD KINGSWOOD, Cobalt Gang, Cobalt Spider* | `att&ck::G0080` | att&ck | [Cobalt Group](https://attack.mitre.org/groups/G0080) is a financially motivated threat group that has primarily targeted financial institutions since at least 2016. |
| Cobalt | `misp::01967480-c49b-4d4a-a7fa-aef0eaf535fe` | misp | A criminal group dubbed Cobalt is behind synchronized ATM heists that saw machines across Europe, CIS countries (including Russia), and Malaysia being raided simultaneously, in the span of a few hours. |
| [[Enterprise] menuPass](https://attack.mitre.org/groups/G0045)<br>*also Cicada, POTASSIUM, Stone Panda, APT10 and 4 more* | `att&ck::G0045` | att&ck | [menuPass](https://attack.mitre.org/groups/G0045) is a threat group that has been active since at least 2006. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| ENERGETIC BEAR | `misp::64d6559c-6d5c-4585-bbf9-c17868f763ee` | misp | A Russian group that collects intelligence on the energy industry. |
| [[Enterprise] Whitefly](https://attack.mitre.org/groups/G0107) | `att&ck::G0107` | att&ck | [Whitefly](https://attack.mitre.org/groups/G0107) is a cyber espionage group that has been operating since at least 2017. |
| Whitefly | `misp::943f490e-ac7f-40fe-b6f3-33e2623649d2` | misp | In July 2018, an attack on Singapore’s largest public health organization, SingHealth, resulted in a reported 1.5 million patient records being stolen. |
| [[Enterprise] Tonto Team](https://attack.mitre.org/groups/G0131)<br>*also Earth Akhlut, BRONZE HUNTLEY, CactusPete, Karma Panda* | `att&ck::G0131` | att&ck | [Tonto Team](https://attack.mitre.org/groups/G0131) is a suspected Chinese state-sponsored cyber espionage threat group that has primarily targeted South Korea, Japan, Taiwan, and the United States since at least 2009; by 2020 they… |
| Tonto Team | `misp::0ab7c8de-fc23-4793-99aa-7ee336199e26` | misp | Tonto Team is a Chinese-speaking APT group that has been active since at least 2013. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] CopyKittens](https://attack.mitre.org/groups/G0052) | `att&ck::G0052` | att&ck | [CopyKittens](https://attack.mitre.org/groups/G0052) is an Iranian cyber espionage group that has been operating since at least 2013. |
| CopyKittens | `misp::8cca9a1d-66e4-4bc4-ad49-95f759f4c1ae` | misp | - |
| [[Enterprise] Magic Hound](https://attack.mitre.org/groups/G0059)<br>*also TA453, COBALT ILLUSION, Charming Kitten, ITG18 and 4 more* | `att&ck::G0059` | att&ck | [Magic Hound](https://attack.mitre.org/groups/G0059) is an Iranian-sponsored threat group that conducts long term, resource-intensive cyber espionage operations, likely on behalf of the Islamic Revolutionary Guard Corps. |
| TA453 | `misp::c1d44f44-425e-48fd-b78b-84b988da8bc3` | misp | TA453 has employed the use of compromised accounts, malware, and confrontational lures to go after targets with a range of backgrounds from medical researchers to realtors to travel agencies. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] GALLIUM](https://attack.mitre.org/groups/G0093)<br>*also Granite Typhoon* | `att&ck::G0093` | att&ck | [GALLIUM](https://attack.mitre.org/groups/G0093) is a cyberespionage group that has been active since at least 2012, primarily targeting telecommunications companies, financial institutions, and government entities in Afghanistan… |
| GALLIUM | `misp::e400b6c5-77cf-453d-ba0f-44575583ac6c` | misp | GALLIUM, is a threat actor believed to be targeting telecommunication providers over the world, mostly South-East Asia, Europe and Africa. |
| [[Enterprise] APT39](https://attack.mitre.org/groups/G0087)<br>*also ITG07, Chafer, Remix Kitten* | `att&ck::G0087` | att&ck | [APT39](https://attack.mitre.org/groups/G0087) is one of several names for cyber espionage activity conducted by the Iranian Ministry of Intelligence and Security (MOIS) through the front company Rana Intelligence Computing since at least… |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| [[Enterprise] APT30](https://attack.mitre.org/groups/G0013) | `att&ck::G0013` | att&ck | [APT30](https://attack.mitre.org/groups/G0013) is a threat group suspected to be associated with the Chinese government. |
| APT30 | `misp::d3881afe-f781-4c53-9f68-33487a119a59` | misp | APT30 is a threat group suspected to be associated with the Chinese government. |
| [[Enterprise] Blue Mockingbird](https://attack.mitre.org/groups/G0108) | `att&ck::G0108` | att&ck | [Blue Mockingbird](https://attack.mitre.org/groups/G0108) is a cluster of observed activity involving Monero cryptocurrency-mining payloads in dynamic-link library (DLL) form on Windows systems. |
| [[Enterprise] BackdoorDiplomacy](https://attack.mitre.org/groups/G0135) | `att&ck::G0135` | att&ck | [BackdoorDiplomacy](https://attack.mitre.org/groups/G0135) is a cyber espionage threat group that has been active since at least 2017. |
| BackdoorDiplomacy | `misp::6472be4d-c186-4c86-b3b7-7dc1b4d3a3d8` | misp | An APT group that we are calling BackdoorDiplomacy, due to the main vertical of its victims, has been targeting Ministries of Foreign Affairs and telecommunication companies in Africa and the Middle East since at least 2017. |
| [[Enterprise] APT1](https://attack.mitre.org/groups/G0006)<br>*also Comment Crew, Comment Group, Comment Panda* | `att&ck::G0006` | att&ck | [APT1](https://attack.mitre.org/groups/G0006) is a Chinese threat group that has been attributed to the 2nd Bureau of the People’s Liberation Army (PLA) General Staff Department’s (GSD) 3rd Department, commonly known by its Military Unit… |
| APT1 | `misp::1cb7e1cc-d695-42b1-92f4-fd0112a3c9be` | misp | PLA Unit 61398 (Chinese: 61398部队, Pinyin: 61398 bùduì) is the Military Unit Cover Designator (MUCD)[1] of a People's Liberation Army advanced persistent threat unit that has been alleged to be a source of Chinese computer hacking attacks |
| APT20 | `misp::8bcd855f-a4c1-453a-bede-ff36582f4f40` | misp | We’ve uncovered some new data and likely attribution regarding a series of APT watering hole attacks this past summer. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] TA505](https://attack.mitre.org/groups/G0092)<br>*also Hive0065, Spandex Tempest, CHIMBORAZO* | `att&ck::G0092` | att&ck | [TA505](https://attack.mitre.org/groups/G0092) is a cyber criminal group that has been active since at least 2014. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| [[Enterprise] Turla](https://attack.mitre.org/groups/G0010)<br>*also IRON HUNTER, Group 88, Waterbug, WhiteBear and 5 more* | `att&ck::G0010` | att&ck | [Turla](https://attack.mitre.org/groups/G0010) is a cyber espionage threat group that has been attributed to Russia's Federal Security Service (FSB). |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |
| [[Enterprise] TEMP.Veles](https://attack.mitre.org/groups/G0088)<br>*also XENOTIME* | `att&ck::G0088` | att&ck | [TEMP.Veles](https://attack.mitre.org/groups/G0088) is a Russia-based threat group that has targeted critical infrastructure. |
| TEMP.Veles | `misp::90abfc42-91c6-11e9-89b1-af58de8f7ec2` | misp | TEMP.Veles is a Russia-based threat group that has targeted critical infrastructure. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] OilRig](https://attack.mitre.org/groups/G0049)<br>*also COBALT GYPSY, IRN2, APT34, Helix Kitten and 7 more* | `att&ck::G0049` | att&ck | [OilRig](https://attack.mitre.org/groups/G0049) is a suspected Iranian threat group that has targeted Middle Eastern and international victims since at least 2014. |
| OilRig | `misp::42be2a84-5a5c-4c6d-9864-3f09d75bb0ba` | misp | OilRig is an Iranian threat group operating primarily in the Middle East by targeting organizations in this region that are in a variety of different industries; however, this group has occasionally targeted organizations outside of the… |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] BRONZE BUTLER](https://attack.mitre.org/groups/G0060)<br>*also REDBALDKNIGHT, Tick* | `att&ck::G0060` | att&ck | [BRONZE BUTLER](https://attack.mitre.org/groups/G0060) is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| Tick | `misp::add6554a-815a-4ac3-9b22-9337b9661ab8` | misp | Tick is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| [[Enterprise] PittyTiger](https://attack.mitre.org/groups/G0011) | `att&ck::G0011` | att&ck | [PittyTiger](https://attack.mitre.org/groups/G0011) is a threat group believed to operate out of China that uses multiple different types of malware to maintain command and control. |
| APT24 | `misp::4d37813c-b8e9-4e58-a758-03168d8aa189` | misp | The Pitty Tiger group has been active since at least 2011. |
| Cutting Kitten | `misp::11e17436-6ede-4733-8547-4ce0254ea19e` | misp | One of the threat actors responsible for the denial of service attacks against U.S in 2012–2013. |
| [[Enterprise] Leafminer](https://attack.mitre.org/groups/G0077)<br>*also Raspite* | `att&ck::G0077` | att&ck | [Leafminer](https://attack.mitre.org/groups/G0077) is an Iranian threat group that has targeted government organizations and business entities in the Middle East since at least early 2017. |
| RASPITE | `misp::2c8994ba-367c-46f6-bfb0-390c8760dd9e` | misp | Dragos has identified a new activity group targeting access operations in the electric utility sector. |
| [[Enterprise] APT33](https://attack.mitre.org/groups/G0064)<br>*also HOLMIUM, Elfin, Peach Sandstorm* | `att&ck::G0064` | att&ck | [APT33](https://attack.mitre.org/groups/G0064) is a suspected Iranian threat group that has carried out operations since at least 2013. |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1547.005`](https://attack.mitre.org/techniques/T1547/005) | Boot or Logon Autostart Execution: Security Support Provider | Persistence, Privilege Escalation | *No rule* | Adversaries may abuse security support providers (SSPs) to execute DLLs when the system boots. |
| [`T1134.005`](https://attack.mitre.org/techniques/T1134/005) | Access Token Manipulation: SID-History Injection | Privilege Escalation, Stealth | *No rule* | Adversaries may use SID-History Injection to escalate privileges and bypass access controls. |
| [`T1207`](https://attack.mitre.org/techniques/T1207) | Rogue Domain Controller | Defense Impairment | *No rule* | Adversaries may register a rogue Domain Controller to enable manipulation of Active Directory data. |
| [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) | OS Credential Dumping: LSASS Memory | Credential Access | *No rule* | Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). |
| [`T1003.002`](https://attack.mitre.org/techniques/T1003/002) | OS Credential Dumping: Security Account Manager | Credential Access | *No rule* | Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database either through in-memory techniques or through the Windows Registry where the SAM database is stored. |
| [`T1003.004`](https://attack.mitre.org/techniques/T1003/004) | OS Credential Dumping: LSA Secrets | Credential Access | *No rule* | Adversaries with SYSTEM access to a host may attempt to access Local Security Authority (LSA) secrets, which can contain a variety of different credential materials, such as credentials for service accounts. |
| [`T1003.006`](https://attack.mitre.org/techniques/T1003/006) | OS Credential Dumping: DCSync | Credential Access | *No rule* | Adversaries may attempt to access credentials and other sensitive information by abusing a Windows Domain Controller's application programming interface (API) to simulate the replication process from a remote domain controller using a… |
| [`T1552.004`](https://attack.mitre.org/techniques/T1552/004) | Unsecured Credentials: Private Keys | Credential Access | *No rule* | Adversaries may search for private key certificate files on compromised systems for insecurely stored credentials. |
| [`T1555.003`](https://attack.mitre.org/techniques/T1555/003) | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | *No rule* | Adversaries may acquire credentials from web browsers by reading files specific to the target browser. |
| [`T1555.004`](https://attack.mitre.org/techniques/T1555/004) | Credentials from Password Stores: Windows Credential Manager | Credential Access | *No rule* | Adversaries may acquire credentials from the Windows Credential Manager. |
| [`T1558.001`](https://attack.mitre.org/techniques/T1558/001) | Steal or Forge Kerberos Tickets: Golden Ticket | Credential Access | *No rule* | Adversaries who have the KRBTGT account password hash may forge Kerberos ticket-granting tickets (TGT), also known as a golden ticket. |
| [`T1558.002`](https://attack.mitre.org/techniques/T1558/002) | Steal or Forge Kerberos Tickets: Silver Ticket | Credential Access | *No rule* | Adversaries who have the password hash of a target service account (e.g. SharePoint, MSSQL) may forge Kerberos ticket granting service (TGS) tickets, also known as silver tickets. |
| [`T1550.002`](https://attack.mitre.org/techniques/T1550/002) | Use Alternate Authentication Material: Pass the Hash | Lateral Movement | *No rule* | Adversaries may “pass the hash” using stolen password hashes to move laterally within an environment, bypassing normal system access controls. |
| [`T1550.003`](https://attack.mitre.org/techniques/T1550/003) | Use Alternate Authentication Material: Pass the Ticket | Lateral Movement | *No rule* | Adversaries may “pass the ticket” using stolen Kerberos tickets to move laterally within an environment, bypassing normal system access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Mimikatz execution on compromised endpoint
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr13{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr7{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr8{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr9{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr3{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr4{{"PowerShell usage for<br>credential manipulation"}}
        thr5{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr1{{"Mimikatz execution on<br>compromised endpoint"}}
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr10{{"Manipulation of<br>credentials stored in<br>LSASS"}}
        thr11{{"Mimikatz browser cookie<br>extraction"}}
        thr12{{"Pass-the-cookie Attack"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"MFA Bypass Techniques"}}
    end
    subgraph lane6["Lateral Movement"]
        thr6{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 ==>|"implemented"| thr2
    thr3 ==>|"implemented"| thr2
    thr4 ==>|"implemented"| thr2
    thr5 ==>|"implemented"| thr2
    thr6 -->|"precedes"| thr2
    thr7 -->|"precedes"| thr2
    thr8 -->|"precedes"| thr2
    thr9 -->|"precedes"| thr2
    thr2 -->|"precedes"| thr10
    thr1 -->|"precedes"| thr11
    thr12 ==>|"implemented"| thr11
    thr13 -->|"precedes"| thr6
    thr14 -->|"precedes"| thr12
    thr15 ==>|"implemented"| thr12
    thr15 ==>|"implemented"| thr14
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://posts.specterops.io/on-detection-tactical-to-functional-37ddcd75234b](https://posts.specterops.io/on-detection-tactical-to-functional-37ddcd75234b) |
| Public | 2 | [https://www.sentinelone.com/cybersecurity-101/mimikatz/](https://www.sentinelone.com/cybersecurity-101/mimikatz/) |
| Public | 3 | [https://github.com/gentilkiwi/mimikatz](https://github.com/gentilkiwi/mimikatz) |
| Public | 4 | [https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-Mimikatz.ps1](https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-Mimikatz.ps1) |
| Public | 5 | [https://adsecurity.org/?tag=detect-invoke-mimikatz](https://adsecurity.org/?tag=detect-invoke-mimikatz) |
| Public | 6 | [https://www.digitalforensics.com/blog/articles/detecting-mimikatz/](https://www.digitalforensics.com/blog/articles/detecting-mimikatz/) |
| Public | 7 | [https://www.sans.org/white-papers/36780/](https://www.sans.org/white-papers/36780/) |
| Public | 8 | [https://medium.com/@levurge/detecting-mimikatz-with-sysmon-f6a96669747e](https://medium.com/@levurge/detecting-mimikatz-with-sysmon-f6a96669747e) |
| Public | 9 | [https://adsecurity.org/?p=1729](https://adsecurity.org/?p=1729) |
| Public | 10 | [https://sra.io/blog/detecting-in-memory-mimikatz/](https://sra.io/blog/detecting-in-memory-mimikatz/) |
| Public | 11 | [https://github.com/Th1ru-M/Threat-Hunting/blob/master/Mimikatz%20Detection](https://github.com/Th1ru-M/Threat-Hunting/blob/master/Mimikatz%20Detection) |
| Public | 12 | [https://blog.didierstevens.com/2017/10/08/quickpost-mimikatz-dcsync-detection/](https://blog.didierstevens.com/2017/10/08/quickpost-mimikatz-dcsync-detection/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `7351e2ca-e198-427c-9cfa-202df36f6e2a` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-08-05` |
| Modified | `2022-11-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
