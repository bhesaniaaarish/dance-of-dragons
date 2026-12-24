# 11 — Kali toolset catalogue

Every Kali tool that matters for an assessment: **120 entries across 16 categories**. Nothing is removed from this list. Each row says what the tool does and what its use looks like inside an authorised engagement; how you are covered for that use is a matter for your authorisation, your contract and your legal advice, not for a flag in this file.

| Label | Count | What it means here |
|---|---|---|
| `assess` | 68 | reads or checks without changing state — the normal case |
| `assess-poc` | 27 | proves something, so its use is usually one validated demonstration per finding rather than a campaign |
| `usage-restricted` | 25 | capability that most engagements restrict by contract or law — credential cracking or capture, MITM, DoS, persistence, evasion, or exploitation beyond a PoC. Listed in full, with the note that applies |

Machine-readable: [`assets/kali/catalogue.csv`](../assets/toolchain/kali/catalogue.csv) — category, tool, kali_package, purpose, label, reason, verification.

**Verification.** The `verification` column records whether the package name was confirmed on the Kali package tracker, matched in Kali's tool index, or is unverified. Four names are unverified (`libnfc-bin`, `aflplusplus`, and two upstream-only repos) — confirm with `apt-cache policy` on the release you target.

**Metapackages.** `kali-linux-large` is the best single install, `kali-linux-everything` is all of it. Per domain: `kali-tools-information-gathering`, `-vulnerability`, `-web`, `-database`, `-passwords`, `-wireless`, `-hardware`, `-reverse-engineering`, `-exploitation`, `-sniffing-spoofing`, `-post-exploitation`, `-forensics`, `-reporting`, `-social-engineering`.

**How to read a row.** The label describes the tool, not a permission this skill grants. `tool-run.sh` checks your scope file, your licence and the ledger — it does not second-guess which of these you are allowed to use.

## Information gathering - DNS

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| dnsrecon | `dnsrecon` | DNS enumeration, zone transfer, record brute force | `assess` | — |
| dnsenum | `dnsenum` | DNS records, zone transfer and subdomain enumeration | `assess` | — |
| dnsmap | `dnsmap` | Subdomain brute forcing via DNS | `assess` | — |
| fierce | `fierce` | DNS recon across non-contiguous IP space | `assess` | — |
| dnstwist | `dnstwist` | Domain permutation and typosquat detection | `assess` | — |

## Information gathering - OSINT

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| theHarvester | `theharvester` | Emails, hosts and names from public sources | `assess` | — |
| amass | `amass` | Attack-surface mapping and asset discovery | `assess` | — |
| subfinder | `subfinder` | Passive subdomain enumeration | `assess` | — |
| recon-ng | `recon-ng` | Modular OSINT framework with workspaces | `assess` | — |
| spiderfoot | `spiderfoot` | Automated OSINT and attack-surface collection | `assess` | — |
| metagoofil | `metagoofil` | Extract metadata from public documents | `assess` | — |
| sherlock | `sherlock` | Username hunting across social networks | `assess` | — |

## Information gathering - network/host discovery

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| nmap | `nmap` | Port scan, service/OS detection, NSE scripts | `assess` | — |
| masscan | `masscan` | Asynchronous high-rate port scanner | `assess-poc` | Unthrottled scanning can saturate links and trip IDS; rate-limit and cap scope |
| netdiscover | `netdiscover` | ARP-based local subnet host discovery | `assess` | — |
| hping3 | `hping3` | Hand-crafted TCP/IP packet generation | `assess-poc` | Spoofed/crafted packets and flood modes; one demonstrated probe only |
| p0f | `p0f` | Passive OS and service fingerprinting | `assess` | — |
| enum4linux-ng | `enum4linux-ng` | SMB and AD enumeration, rewritten in Python | `assess` | — |
| smbmap | `smbmap` | SMB share and permission enumeration | `assess` | — |
| sslscan | `sslscan` | TLS/SSL configuration and cipher scanner | `assess` | — |
| testssl.sh | `testssl.sh` | TLS/SSL cipher, protocol and flaw checks | `assess` | — |
| whatweb | `whatweb` | Web technology, CMS and version fingerprinting | `assess` | — |

## Vulnerability analysis

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| nikto | `nikto` | Web server misconfiguration and known-issue scanner | `assess` | — |
| nuclei | `nuclei` | Template-driven vulnerability scanner | `assess` | — |
| gvm | `gvm` | Greenbone/OpenVAS vulnerability management stack | `assess` | — |
| searchsploit | `exploitdb` | Local Exploit-DB search (read-only lookup) | `assess` | — |
| wapiti | `wapiti` | Black-box web application vulnerability scanner | `assess` | — |
| zaproxy | `zaproxy` | OWASP ZAP intercepting proxy and scanner | `assess` | — |
| burpsuite | `burpsuite` | Web proxy and scanner (Community edition shipped) | `assess` | — |
| wpscan | `wpscan` | WordPress vulnerability scanner and enumerator | `assess` | — |
| subjack | `subjack` | Subdomain takeover detection | `assess` | — |

## Web application analysis

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| ffuf | `ffuf` | Fast web fuzzer for paths, vhosts and parameters | `assess` | — |
| gobuster | `gobuster` | Directory, DNS and vhost brute forcing | `assess` | — |
| feroxbuster | `feroxbuster` | Recursive content discovery written in Rust | `assess` | — |
| wfuzz | `wfuzz` | General-purpose web fuzzer | `assess-poc` | High request volume can degrade or down a service; throttle and cap |
| sqlmap | `sqlmap` | SQL injection detection and exploitation | `assess-poc` | Exploitation class: one validated injection proof, no bulk data extraction |
| commix | `commix` | OS command injection detection and exploitation | `assess-poc` | Exploitation class: stop at one validated command-injection proof |
| xsstrike | `xsstrike` | XSS fuzzing and detection | `assess-poc` | Exploitation class: one validated XSS proof, no payload delivery at scale |
| beef-xss | `beef-xss` | Browser exploitation and hooking framework | `usage-restricted` | Keeps persistent control of victim browsers: beyond single-PoC scope |

## Database assessment

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| oscanner | `oscanner` | Oracle database enumeration and audit | `assess` | — |
| sidguesser | `sidguesser` | Oracle SID guessing | `assess` | — |
| tnscmd10g | `tnscmd10g` | Oracle TNS listener command interface | `assess` | — |
| sqlitebrowser | `sqlitebrowser` | SQLite database browser and editor | `assess` | — |

## Password attacks

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| hashid | `hashid` | Identify hash types from their format | `assess` | — |
| seclists | `seclists` | Security assessment wordlist collection | `assess` | Inert data package, no attack capability by itself |
| crunch | `crunch` | Custom wordlist generator | `assess-poc` | Exists to feed brute-force cracking; generate one sample list only |
| cewl | `cewl` | Scrape site words into a custom wordlist | `assess-poc` | Password-profiling aid; keep to one demonstration run |
| hashcat | `hashcat` | GPU-accelerated offline hash cracking | `usage-restricted` | Primary purpose is credential cracking |
| john | `john` | CPU offline password cracking | `usage-restricted` | Primary purpose is credential cracking |
| hydra | `hydra` | Online credential brute forcing | `usage-restricted` | Credential attack: account lockout and availability risk |
| ncrack | `ncrack` | Network authentication cracking | `usage-restricted` | Credential attack: account lockout and availability risk |
| mimikatz | `mimikatz` | Windows credential and ticket extraction | `usage-restricted` | Credential dumping: primary purpose is credential access |

## Wireless (802.11)

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| airmon-ng | `aircrack-ng` | Create and manage monitor-mode interfaces | `assess` | — |
| airodump-ng | `aircrack-ng` | 802.11 discovery and packet capture | `assess` | — |
| aircrack-ng | `aircrack-ng` | WEP/WPA key recovery from captured handshakes | `assess-poc` | Cracking step of the suite: capture one handshake as evidence, do not recover keys |
| aireplay-ng | `aircrack-ng` | 802.11 frame injection and replay | `assess-poc` | Injection disrupts the cell; one validated PoC on your own test AP |
| kismet | `kismet` | Wireless, Bluetooth and RF detection/sniffing | `assess` | — |
| hcxdumptool | `hcxdumptool` | Capture PMKID and handshake material | `assess-poc` | Active request/association disruption; one capture on an authorised AP |
| reaver | `reaver` | WPS PIN brute forcing against access points | `assess-poc` | Brute force against a live AP; one PIN-recovery PoC, no rollout |
| wifite | `wifite` | Automated wireless attack orchestration | `usage-restricted` | Runs the full capture-attack-crack chain unattended |
| mdk4 | `mdk4` | 802.11 denial-of-service and beacon flooding | `usage-restricted` | Primary purpose is DoS of wireless clients and access points |
| wifiphisher | `wifiphisher` | Rogue access point with credential phishing | `usage-restricted` | MITM plus phishing against real users |
| airgeddon | `airgeddon` | Wireless attack automation suite | `usage-restricted` | Automates rogue AP, handshake capture and cracking chains |

## Hardware, RFID, SDR and Bluetooth

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| bluelog | `bluelog` | Bluetooth device scanner and logger | `assess` | — |
| bluesnarfer | `bluesnarfer` | Bluetooth OBEX data extraction | `usage-restricted` | Exfiltrates data from paired devices |
| nfc-list | `libnfc-bin` | List NFC devices in the field | `assess` | — |
| mfoc | `mfoc` | MIFARE Classic key recovery (nested attack) | `assess-poc` | Card key recovery; one PoC on a card you are licensed to test |
| proxmark3 | `proxmark3` | RFID/NFC research, emulation and cloning | `assess-poc` | Capable of credential cloning; restrict to reading one tag as evidence |
| hackrf | `hackrf` | HackRF software-defined radio utilities | `assess-poc` | Transmit is regulated; receive-only unless explicitly licensed |
| gnuradio | `gnuradio` | SDR signal-processing framework | `assess` | — |

## Reverse engineering

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| ghidra | `ghidra` | Decompiler and disassembler suite | `assess` | — |
| radare2 | `radare2` | RE framework: disassemble, debug, patch | `assess` | — |
| rizin | `rizin` | Fork of radare2 with extra analysis | `assess` | — |
| cutter | `cutter` | Qt GUI front-end for rizin | `assess` | — |
| gdb | `gdb` | GNU debugger for binaries and crashes | `assess` | — |
| apktool | `apktool` | Decode and rebuild Android APK resources | `assess` | — |
| jadx | `jadx` | Dex to Java decompiler (CLI and GUI) | `assess` | — |
| binwalk | `binwalk` | Firmware image analysis and extraction | `assess` | — |
| afl-fuzz | `aflplusplus` | Coverage-guided fuzzing of parsers and binaries | `assess-poc` | Fuzzing can crash targets and fill storage; time-box on a copy |

## Exploitation and the Metasploit family

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| metasploit-framework | `metasploit-framework` | Exploitation framework with module library | `assess-poc` | Exploitation class: one validated module PoC per finding, no post-exploitation chain |
| msfconsole | `metasploit-framework` | Metasploit interactive console (binary in the package) | `assess-poc` | Same scope as the framework: a single validated PoC |
| msfvenom | `metasploit-framework` | Payload and encoder generator (binary in the package) | `usage-restricted` | Produces delivery payloads and encoded artefacts for evasion |
| armitage | `armitage` | Metasploit GUI with team collaboration | `assess-poc` | Drives the same exploitation engine; single validated PoC |
| msfpc | `msfpc` | Metasploit payload wrapper generator | `usage-restricted` | Payload generation and delivery wrapping |
| evil-winrm | `evil-winrm` | WinRM shell using valid credentials | `assess-poc` | Interactive access; one validated authenticated-session PoC |

## Sniffing and spoofing

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| wireshark | `wireshark` | GUI protocol analyser for packet captures | `assess` | — |
| tshark | `tshark` | Command-line packet analyser | `assess` | — |
| tcpdump | `tcpdump` | Command-line packet capture | `assess` | — |
| mitmproxy | `mitmproxy` | Interactive HTTPS interception proxy | `assess-poc` | Interception of live traffic; only on traffic you own or are scoped to |
| macchanger | `macchanger` | Change the MAC address of an interface | `assess-poc` | Identity spoofing/evasion; only where the RoE permits it |
| dsniff | `dsniff` | ARP/DNS spoofing and traffic sniffing suite | `usage-restricted` | Credential capture and MITM on the local segment |
| ettercap | `ettercap-text-only` | MITM suite with ARP/ND spoofing and filters | `usage-restricted` | Credential capture via MITM; GUI build is ettercap-graphical |
| bettercap | `bettercap` | MITM, Wi-Fi and BLE attack framework | `usage-restricted` | Designed for sustained MITM and credential capture |
| responder | `responder` | LLMNR/NBT-NS/mDNS poisoning and hash capture | `usage-restricted` | Credential capture via MITM on the local segment |

## Post-exploitation

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| lynis | `lynis` | Host hardening and configuration audit | `assess` | — |
| unix-privesc-check | `unix-privesc-check` | Local privilege-escalation audit of Unix hosts | `assess` | — |
| pspy | `pspy` | Snoop processes without root privileges | `assess-poc` | Local discovery on a host you already hold; time-boxed |
| linpeas | `linpeas` | Linux privilege-escalation enumeration | `assess-poc` | Enumeration for escalation; run read-only, no escalation attempts |
| bloodhound | `bloodhound` | Active Directory attack-path mapping | `assess-poc` | Collector reads AD with supplied credentials; one scoped collection |
| impacket-scripts | `impacket-scripts` | Python implementations of AD network protocols | `assess-poc` | Includes credential and lateral-movement tooling; one validated PoC |
| chisel | `chisel` | TCP/UDP tunnelling over HTTP | `assess-poc` | Pivoting/covert channel; single validated tunnel for scope |
| xfreerdp3 | `xfreerdp3` | RDP client for authorised remote sessions | `assess` | — |
| netexec | `netexec` | SMB/WinRM/LDAP swiss-army knife | `usage-restricted` | Built for credential spraying and lateral movement at scale |
| weevely | `weevely` | PHP webshell generator and manager | `usage-restricted` | Generates and maintains webshell persistence |
| powersploit | `powersploit` | PowerShell post-exploitation framework | `usage-restricted` | Persistence, evasion and credential theft |

## Forensics

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| autopsy | `autopsy` | GUI forensic browser over Sleuth Kit | `assess` | — |
| sleuthkit | `sleuthkit` | Command-line forensic analysis of disk images | `assess` | — |
| foremost | `foremost` | File carving from disk images | `assess` | — |
| bulk-extractor | `bulk-extractor` | Bulk extraction of features and artefacts | `assess` | — |
| ewf-tools | `ewf-tools` | Read and write E01/EWF forensic images | `assess` | — |
| regripper | `regripper` | Parse Windows registry hive files | `assess` | — |
| exiftool | `libimage-exiftool-perl` | Read and write file metadata | `assess` | — |

## Reporting

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| cherrytree | `cherrytree` | Hierarchical notes for report drafting | `assess` | — |
| cutycapt | `cutycapt` | Capture web page screenshots for evidence | `assess` | — |
| faraday | `python-faraday` | Collaborative pentest and finding management | `assess` | — |
| pipal | `pipal` | Statistical analysis of password dumps | `usage-restricted` | Operates on cracked credentials; credential-analysis tooling |

## Social engineering

| Tool | Kali package | What it does | Label | Note |
|---|---|---|---|---|
| set | `set` | Social-Engineer Toolkit (setoolkit binary) | `usage-restricted` | Credential harvesting and malicious-media campaigns |
| gophish | `gophish` | Phishing campaign platform | `usage-restricted` | Runs live phishing campaigns against people |
| king-phisher | `github.com/rsmusllp/king-phisher` | Phishing and smishing campaign toolkit | `usage-restricted` | Live phishing campaigns; not packaged in Kali |
| evilginx2 | `github.com/kgretzky/evilginx2` | Adversary-in-the-middle phishing proxy | `usage-restricted` | Captures live sessions and credentials; not packaged in Kali |
