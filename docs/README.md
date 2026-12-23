# Detection catalogue

246 threat vectors, 11 detection objectives and 8 detection rules, documented by opentide from the catalogue's YAML.

| Section | Objects | Holds |
| --- | --- | --- |
| [Detection rules](rules/README.md) | 8 | Deployable queries, where they run and at which status |
| [Detection objectives](objectives/README.md) | 11 | What to detect about a threat, as signals rules implement |
| [Threat vectors](threats/README.md) | 246 | Adversary behaviours, assessed, chained and covered |

## Deployment status

```mermaid
%%{init: {"themeVariables":{"pie1":"#fedf89","pie2":"#039855","pieStrokeColor":"#ffffff","pieOuterStrokeWidth":"0px"},"pie":{"useWidth":640}}}%%
pie showData title Platform blocks by status
    "DEVELOPMENT" : 9
    "PRODUCTION" : 2
```

| Platform | `DEVELOPMENT` | `PRODUCTION` | Total |
| --- | --- | --- | --- |
| Microsoft Defender | 5 | - | 5 |
| Microsoft Sentinel | 4 | 1 | 5 |
| Splunk Enterprise Security | - | 1 | 1 |

## Coverage

| Measure | Value |
| --- | --- |
| Threat vectors addressed by an objective | 21 of 246 (9%) |
| Objectives implemented by a rule | 2 of 11 (18%) |
| Signals implemented by a rule | 0 of 40 (0%) |
| ATT&CK techniques detected by rules | 18 |

### Kill-chain coverage

```mermaid
flowchart TB
    accTitle: Kill-chain coverage
    accDescr: The Unified Kill Chain stage by stage; each phase is coloured by how many of its threat vectors a detection objective addresses.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>1 of 15 covered"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>3 of 12 covered"])
        kc4(["Social Engineering<br>0 of 4 covered"])
        kc5(["Exploitation<br>4 of 15 covered"])
        kc6(["Persistence<br>2 of 25 covered"])
        kc7(["Defense Evasion<br>2 of 29 covered"])
        kc8(["Command & Control<br>5 of 8 covered"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>0 of 7 covered"])
        kc11(["Privilege Escalation<br>0 of 20 covered"])
        kc12(["Execution<br>2 of 33 covered"])
        kc13(["Credential Access<br>1 of 36 covered"])
        kc14(["Lateral Movement<br>0 of 6 covered"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>1 of 8 covered"])
        kc16(["Exfiltration<br>0 of 4 covered"])
        kc17(["Impact<br>0 of 9 covered"])
        kc18(["Objectives<br>0 of 1 covered"])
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
    class kc1,kc2,kc3,kc4,kc5,kc6,kc7,kc8,kc9,kc10,kc11,kc12,kc13,kc14,kc15,kc16,kc17,kc18 phase
    classDef partial fill:#fffaeb,stroke:#dc6803,color:#4e1d09
    class kc1,kc3,kc5,kc6,kc7,kc8,kc12,kc13,kc15 partial
    classDef uncovered fill:#fef3f2,stroke:#d92d20,color:#55160c
    class kc4,kc10,kc11,kc14,kc16,kc17,kc18 uncovered
    classDef idle fill:#f9fafb,stroke:#d0d5dd,color:#667085
    class kc2,kc9 idle
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase. *Colours:* amber = some addressed; red = none addressed; grey = no threat vector.

| Kill-chain phase | Stage | Threat vectors | Addressed by an objective | Coverage |
| --- | --- | --- | --- | --- |
| Reconnaissance | Initial Foothold | 15 | 1 | 7% |
| Delivery | Initial Foothold | 12 | 3 | 25% |
| Social Engineering | Initial Foothold | 4 | 0 | 0% |
| Exploitation | Initial Foothold | 15 | 4 | 27% |
| Persistence | Initial Foothold | 25 | 2 | 8% |
| Defense Evasion | Initial Foothold | 29 | 2 | 7% |
| Command & Control | Initial Foothold | 8 | 5 | 63% |
| Discovery | Network Propagation | 7 | 0 | 0% |
| Privilege Escalation | Network Propagation | 20 | 0 | 0% |
| Execution | Network Propagation | 33 | 2 | 6% |
| Credential Access | Network Propagation | 36 | 1 | 3% |
| Lateral Movement | Network Propagation | 6 | 0 | 0% |
| Collection | Action on Objectives | 8 | 1 | 13% |
| Exfiltration | Action on Objectives | 4 | 0 | 0% |
| Impact | Action on Objectives | 9 | 0 | 0% |
| Objectives | Action on Objectives | 1 | 0 | 0% |
| *No phase* | - | 14 | 0 | 0% |

### ATT&CK coverage

| Tactic | Techniques in threat vectors | Detected by a rule | Coverage | Not detected |
| --- | --- | --- | --- | --- |
| Reconnaissance | 4 | 0 | 0% | `T1589`, `T1589.001`, `T1590`, `T1591.004` |
| Resource Development | 4 | 0 | 0% | `T1583.001`, `T1588`, `T1588.005`, `T1588.006` |
| Initial Access | 18 | 4 | 22% | `T0860`, `T0865`, `T1078.003`, `T1078.004`, `T1133`, `T1189`, `T1190`, `T1199`, `T1456`, `T1566`, `T1566.001`, `T1566.002`, `T1566.003`, `T1566.004` |
| Execution | 29 | 4 | 14% | `T1047`, `T1053`, `T1053.002`, `T1053.003`, `T1053.005`, `T1059.003`, `T1059.004`, `T1059.005`, `T1059.008`, `T1059.010`, `T1106`, `T1197`, `T1203`, `T1204`, `T1204.002`, `T1204.003`, `T1204.004`, `T1559.002`, `T1569.002`, `T1574`, `T1574.001`, `T1574.006`, `T1610`, `T1648`, `T1651` |
| Persistence | 37 | 4 | 11% | `T1053`, `T1053.002`, `T1053.003`, `T1053.005`, `T1078.003`, `T1078.004`, `T1098`, `T1098.001`, `T1098.003`, `T1098.004`, `T1098.007`, `T1112`, `T1133`, `T1136`, `T1136.001`, `T1137`, `T1197`, `T1205`, `T1398`, `T1505.003`, `T1525`, `T1541`, `T1542.001`, `T1542.003`, `T1543`, `T1543.003`, `T1546.004`, `T1547.001`, `T1547.005`, `T1547.006`, `T1556`, `T1556.007`, `T1624` |
| Privilege Escalation | 39 | 5 | 13% | `T1053`, `T1053.002`, `T1053.003`, `T1053.005`, `T1055`, `T1055.001`, `T1078.003`, `T1078.004`, `T1098`, `T1098.001`, `T1098.003`, `T1098.004`, `T1098.007`, `T1134`, `T1134.001`, `T1134.002`, `T1134.003`, `T1134.005`, `T1404`, `T1484.001`, `T1484.002`, `T1543`, `T1543.003`, `T1546.004`, `T1547.001`, `T1547.005`, `T1547.006`, `T1548`, `T1548.001`, `T1548.002`, `T1548.005`, `T1611`, `T1626`, `T1631.001` |
| Stealth | 44 | 4 | 9% | `T1014`, `T1027.002`, `T1027.006`, `T1027.012`, `T1027.013`, `T1027.014`, `T1036`, `T1036.003`, `T1036.005`, `T1055`, `T1055.001`, `T1070`, `T1070.003`, `T1070.004`, `T1070.006`, `T1078.003`, `T1078.004`, `T1134`, `T1134.001`, `T1134.002`, `T1134.003`, `T1134.005`, `T1197`, `T1202`, `T1205`, `T1218`, `T1218.004`, `T1218.005`, `T1218.010`, `T1218.011`, `T1480.001`, `T1497`, `T1497.001`, `T1542.001`, `T1542.003`, `T1564`, `T1564.004`, `T1574`, `T1574.001`, `T1574.006` |
| Defense Impairment | 10 | 0 | 0% | `T1112`, `T1207`, `T1222`, `T1484.001`, `T1484.002`, `T1556`, `T1556.007`, `T1578`, `T1599`, `T1601.001` |
| Credential Access | 40 | 2 | 5% | `T1003`, `T1003.001`, `T1003.002`, `T1003.003`, `T1003.004`, `T1003.006`, `T1003.007`, `T1040`, `T1056.001`, `T1110`, `T1110.001`, `T1110.002`, `T1110.003`, `T1111`, `T1187`, `T1212`, `T1417`, `T1517`, `T1528`, `T1539`, `T1552.002`, `T1552.004`, `T1552.005`, `T1555`, `T1555.003`, `T1555.004`, `T1555.005`, `T1555.006`, `T1556`, `T1556.007`, `T1557`, `T1557.004`, `T1558.001`, `T1558.002`, `T1606.002`, `T1621`, `T1635`, `T1649` |
| Discovery | 27 | 0 | 0% | `T1016`, `T1018`, `T1033`, `T1040`, `T1046`, `T1049`, `T1057`, `T1069`, `T1069.001`, `T1069.002`, `T1082`, `T1083`, `T1087`, `T1087.001`, `T1087.002`, `T1087.004`, `T1135`, `T1201`, `T1422.002`, `T1426`, `T1430`, `T1482`, `T1497`, `T1497.001`, `T1526`, `T1580`, `T1619` |
| Lateral Movement | 12 | 2 | 17% | `T1021`, `T1021.002`, `T1021.007`, `T1210`, `T1534`, `T1550.002`, `T1550.003`, `T1550.004`, `T1563`, `T1570` |
| Collection | 18 | 0 | 0% | `T1005`, `T1039`, `T1056.001`, `T1114`, `T1114.002`, `T1119`, `T1213.003`, `T1417`, `T1429`, `T1430`, `T1512`, `T1513`, `T1517`, `T1530`, `T1557`, `T1557.004`, `T1636.003`, `T1638` |
| Command and Control | 16 | 2 | 13% | `T0869`, `T1090`, `T1095`, `T1102.002`, `T1105`, `T1205`, `T1219`, `T1568`, `T1571`, `T1572`, `T1573`, `T1573.001`, `T1573.002`, `T1663` |
| Exfiltration | 7 | 2 | 29% | `T1011`, `T1029`, `T1041`, `T1537`, `T1567.001` |
| Impact | 14 | 1 | 7% | `T1485.001`, `T1490`, `T1496`, `T1498`, `T1498.001`, `T1499`, `T1561`, `T1561.001`, `T1561.002`, `T1565`, `T1582`, `T1641`, `T1643` |
| Defense Evasion | 12 | 0 | 0% | `T1407`, `T1541`, `T1562`, `T1562.001`, `T1562.002`, `T1562.004`, `T1562.008`, `T1630.003`, `T1631.001`, `T1633`, `T1655`, `T1656` |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
