[Catalogue](../README.md) / [Threat vectors](README.md)

# Retrieve browser cookie with Python

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-05 · TLP:CLEAR*

Cookies contain information stored in a user browser, such as session state and
user preferences. There are multiple ways to retrieve browser cookies using Python.

Here are several commonly used methods in Python to obtain browser cookies
along with example code:

1. Use the Selenium library to retrieve browser cookies.

  from selenium import webdriver

  Initialize the browser driver
  driver = webdriver.Chrome()

  Open the webpage
  driver.get("http://www.example.com")

  Retrieve browser cookies
  cookies = driver.get_cookies()

  Print the cookies
  for cookie in cookies:
      print(cookie)

  Close the browser
  driver.quit()
  
2. Using the browser developer tools to retrieve browser cookies

  import requests

  send HTTP requests
  response = requests.get("http://www.example.com")

  get response about Cookies
  cookies = response.cookies

  print out Cookies
  for cookie in cookies:
      print(cookie.name, cookie.value)   
      
3. Saving cookies from the browser developer tools as a HAR (HTTP Archive) file

  In the Network panel of the browser developer tools, select a request, right-click,
  and choose “Save All as HAR with Content” to save the request and response as a
  HAR file. Then, use Python to parse the HAR file and extract the cookie information.

  The following is an example code demonstrating how to parse browser cookies using a HAR file:

  import json

  read HAR file
  with open("example.har", "r") as file:
      har_data = json.load(file)

  extract Cookies information
  cookies = har_data["log"]["entries"][0]["response"]["cookies"]

  print out Cookies
  for cookie in cookies:
      print(cookie["name"], cookie["value"])
    
    
4. Use the browsercookie Python module that loads cookies used by the web browser into a
   cookiejar object. This can be useful to download the same content seen in the
   web browser without needing to login.
    
  import urllib.request
  public\_html = urllib.request.urlopen(url).read()
  opener = urllib.request.build\_opener(urllib.request.HTTPCookieProcessor(cj))

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Microsoft::Microsoft 365, Azure::Security::Entra ID, OAuth / OIDC, Azure, Windows::Desktop, Entra ID |
| ATT&CK | [`T1111`](https://attack.mitre.org/techniques/T1111) Multi-Factor Authentication Interception |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attacker must compromise a user endpoint and exfiltrate the browser cookies.
Cookies can be found on disk, in the process memory of the browser, and in
network traffic to remote systems.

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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Elevation of privilege<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Environment dependent | Depends |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Azure | Microsoft Azure cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1111`](https://attack.mitre.org/techniques/T1111) | Multi-Factor Authentication Interception | Credential Access | *No rule* | Adversaries may target multi-factor authentication (MFA) mechanisms, (i.e., smart cards, token generators, etc.) to gain access to credentials that can be used to access systems, services, and network resources. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Retrieve browser cookie with Python
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr13{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr5{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr6{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr7{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr9{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr10{{"PowerShell usage for<br>credential manipulation"}}
        thr11{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr1{{"Retrieve browser cookie<br>with Python"}}
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr3{{"Pass-the-cookie Attack"}}
        thr8{{"Mimikatz execution on<br>compromised endpoint"}}
        thr12{{"Manipulation of<br>credentials stored in<br>LSASS"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"MFA Bypass Techniques"}}
    end
    subgraph lane6["Lateral Movement"]
        thr4{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 ==>|"implemented"| thr1
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 -->|"precedes"| thr2
    thr7 -->|"precedes"| thr2
    thr8 ==>|"implemented"| thr2
    thr9 ==>|"implemented"| thr2
    thr10 ==>|"implemented"| thr2
    thr11 ==>|"implemented"| thr2
    thr2 -->|"precedes"| thr12
    thr13 -->|"precedes"| thr4
    thr14 -->|"precedes"| thr3
    thr15 ==>|"implemented"| thr3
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

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Credential manipulation on local Windows endpoint](credential-manipulation-on-local-windows-endpoint.md) | sequence | Attacker must have a foot on the Windows enpoint to execute Python. |
| `implements` | [Pass-the-cookie Attack](pass-the-cookie-attack.md) | atomicity | Technique used to steal browser cookies |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://pypi.org/project/browsercookie/](https://pypi.org/project/browsercookie/) |
| Public | 2 | [https://bobbyhadz.com/blog/how-to-use-cookies-in-python-requests](https://bobbyhadz.com/blog/how-to-use-cookies-in-python-requests) |
| Public | 3 | [https://www.geeksforgeeks.org/retrieving-cookies-in-python/](https://www.geeksforgeeks.org/retrieving-cookies-in-python/) |
| Public | 4 | [https://medium.com/@morgan2000/extracting-cookies-using-python-3-c61b3a3ac356](https://medium.com/@morgan2000/extracting-cookies-using-python-3-c61b3a3ac356) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b5e8300c-6887-48c2-a18d-e3d910478fe8` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-11-05` |
| Modified | `2024-11-05` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
