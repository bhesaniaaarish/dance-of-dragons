# Kali toolset

Every Kali tool from the catalogue, as first-class registry rows.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/toolchain/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 901 | [dnsrecon](../assets/toolchain/tools/kali.md#dnsrecon) | `cli` | `core` | `G1` | `distro` |
| 902 | [dnsenum](../assets/toolchain/tools/kali.md#dnsenum) | `cli` | `core` | `G1` | `distro` |
| 903 | [dnsmap](../assets/toolchain/tools/kali.md#dnsmap) | `cli` | `core` | `G1` | `distro` |
| 904 | [fierce](../assets/toolchain/tools/kali.md#fierce) | `cli` | `core` | `G1` | `distro` |
| 905 | [dnstwist](../assets/toolchain/tools/kali.md#dnstwist) | `cli` | `core` | `G1` | `Apache-2.0` |
| 906 | [theHarvester](../assets/toolchain/tools/kali.md#theharvester) | `cli` | `core` | `G1` | `GPL-2.0` |
| 907 | [amass](../assets/toolchain/tools/kali.md#amass) | `cli` | `core` | `G1` | `NOASSERTION` |
| 908 | [subfinder](../assets/toolchain/tools/kali.md#subfinder) | `cli` | `core` | `G1` | `distro` |
| 909 | [recon-ng](../assets/toolchain/tools/kali.md#recon-ng) | `cli` | `core` | `G1` | `distro` |
| 910 | [spiderfoot](../assets/toolchain/tools/kali.md#spiderfoot) | `cli` | `core` | `G1` | `distro` |
| 911 | [metagoofil](../assets/toolchain/tools/kali.md#metagoofil) | `cli` | `core` | `G1` | `distro` |
| 912 | [sherlock](../assets/toolchain/tools/kali.md#sherlock) | `cli` | `core` | `G1` | `distro` |
| 913 | [nmap](../assets/toolchain/tools/kali.md#nmap) | `cli` | `core` | `G1` | `NOASSERTION` |
| 914 | [masscan](../assets/toolchain/tools/kali.md#masscan) | `cli` | `core` | `G2` | `distro` |
| 915 | [netdiscover](../assets/toolchain/tools/kali.md#netdiscover) | `cli` | `core` | `G1` | `distro` |
| 916 | [hping3](../assets/toolchain/tools/kali.md#hping3) | `cli` | `core` | `G2` | `distro` |
| 917 | [p0f](../assets/toolchain/tools/kali.md#p0f) | `cli` | `core` | `G1` | `distro` |
| 918 | [enum4linux-ng](../assets/toolchain/tools/kali.md#enum4linux-ng) | `cli` | `core` | `G1` | `distro` |
| 919 | [smbmap](../assets/toolchain/tools/kali.md#smbmap) | `cli` | `core` | `G1` | `distro` |
| 920 | [sslscan](../assets/toolchain/tools/kali.md#sslscan) | `cli` | `core` | `G1` | `distro` |
| 921 | [testssl.sh](../assets/toolchain/tools/kali.md#testssl-sh) | `cli` | `core` | `G1` | `distro` |
| 922 | [whatweb](../assets/toolchain/tools/kali.md#whatweb) | `cli` | `core` | `G1` | `distro` |
| 923 | [nikto](../assets/toolchain/tools/kali.md#nikto) | `cli` | `core` | `G1` | `NOASSERTION` |
| 924 | [nuclei](../assets/toolchain/tools/kali.md#nuclei) | `cli` | `core` | `G1` | `MIT` |
| 925 | [gvm](../assets/toolchain/tools/kali.md#gvm) | `cli` | `core` | `G1` | `distro` |
| 926 | [searchsploit](../assets/toolchain/tools/kali.md#searchsploit) | `cli` | `core` | `G1` | `distro` |
| 927 | [wapiti](../assets/toolchain/tools/kali.md#wapiti) | `cli` | `core` | `G1` | `distro` |
| 928 | [zaproxy](../assets/toolchain/tools/kali.md#zaproxy) | `cli` | `core` | `G1` | `distro` |
| 929 | [burpsuite](../assets/toolchain/tools/kali.md#burpsuite) | `cli` | `core` | `G1` | `distro` |
| 930 | [wpscan](../assets/toolchain/tools/kali.md#wpscan) | `cli` | `core` | `G1` | `distro` |
| 931 | [subjack](../assets/toolchain/tools/kali.md#subjack) | `cli` | `core` | `G1` | `distro` |
| 932 | [ffuf](../assets/toolchain/tools/kali.md#ffuf) | `cli` | `core` | `G1` | `distro` |
| 933 | [gobuster](../assets/toolchain/tools/kali.md#gobuster) | `cli` | `core` | `G1` | `distro` |
| 934 | [feroxbuster](../assets/toolchain/tools/kali.md#feroxbuster) | `cli` | `core` | `G1` | `distro` |
| 935 | [wfuzz](../assets/toolchain/tools/kali.md#wfuzz) | `cli` | `core` | `G2` | `distro` |
| 936 | [sqlmap](../assets/toolchain/tools/kali.md#sqlmap) | `cli` | `core` | `G2` | `distro` |
| 937 | [commix](../assets/toolchain/tools/kali.md#commix) | `cli` | `core` | `G2` | `distro` |
| 938 | [xsstrike](../assets/toolchain/tools/kali.md#xsstrike) | `cli` | `core` | `G2` | `distro` |
| 939 | [beef-xss](../assets/toolchain/tools/kali.md#beef-xss) | `cli` | `core` | `G2` | `distro` |
| 940 | [oscanner](../assets/toolchain/tools/kali.md#oscanner) | `cli` | `core` | `G1` | `distro` |
| 941 | [sidguesser](../assets/toolchain/tools/kali.md#sidguesser) | `cli` | `core` | `G1` | `distro` |
| 942 | [tnscmd10g](../assets/toolchain/tools/kali.md#tnscmd10g) | `cli` | `core` | `G1` | `distro` |
| 943 | [sqlitebrowser](../assets/toolchain/tools/kali.md#sqlitebrowser) | `cli` | `core` | `G1` | `distro` |
| 944 | [hashid](../assets/toolchain/tools/kali.md#hashid) | `cli` | `core` | `G1` | `distro` |
| 945 | [seclists](../assets/toolchain/tools/kali.md#seclists) | `cli` | `core` | `G1` | `MIT` |
| 946 | [crunch](../assets/toolchain/tools/kali.md#crunch) | `cli` | `core` | `G2` | `distro` |
| 947 | [cewl](../assets/toolchain/tools/kali.md#cewl) | `cli` | `core` | `G2` | `distro` |
| 948 | [hashcat](../assets/toolchain/tools/kali.md#hashcat) | `cli` | `core` | `G2` | `distro` |
| 949 | [john](../assets/toolchain/tools/kali.md#john) | `cli` | `core` | `G2` | `distro` |
| 950 | [hydra](../assets/toolchain/tools/kali.md#hydra) | `cli` | `core` | `G2` | `distro` |
| 951 | [ncrack](../assets/toolchain/tools/kali.md#ncrack) | `cli` | `core` | `G2` | `distro` |
| 952 | [mimikatz](../assets/toolchain/tools/kali.md#mimikatz) | `cli` | `core` | `G2` | `distro` |
| 953 | [airmon-ng](../assets/toolchain/tools/kali.md#airmon-ng) | `cli` | `core` | `G1` | `distro` |
| 954 | [airodump-ng](../assets/toolchain/tools/kali.md#airodump-ng) | `cli` | `core` | `G1` | `distro` |
| 955 | [aircrack-ng](../assets/toolchain/tools/kali.md#aircrack-ng) | `cli` | `core` | `G2` | `distro` |
| 956 | [aireplay-ng](../assets/toolchain/tools/kali.md#aireplay-ng) | `cli` | `core` | `G2` | `distro` |
| 957 | [kismet](../assets/toolchain/tools/kali.md#kismet) | `cli` | `core` | `G1` | `distro` |
| 958 | [hcxdumptool](../assets/toolchain/tools/kali.md#hcxdumptool) | `cli` | `core` | `G2` | `distro` |
| 959 | [reaver](../assets/toolchain/tools/kali.md#reaver) | `cli` | `core` | `G2` | `distro` |
| 960 | [wifite](../assets/toolchain/tools/kali.md#wifite) | `cli` | `core` | `G2` | `distro` |
| 961 | [mdk4](../assets/toolchain/tools/kali.md#mdk4) | `cli` | `core` | `G2` | `distro` |
| 962 | [wifiphisher](../assets/toolchain/tools/kali.md#wifiphisher) | `cli` | `core` | `G2` | `distro` |
| 963 | [airgeddon](../assets/toolchain/tools/kali.md#airgeddon) | `cli` | `core` | `G2` | `distro` |
| 964 | [bluelog](../assets/toolchain/tools/kali.md#bluelog) | `cli` | `core` | `G1` | `distro` |
| 965 | [bluesnarfer](../assets/toolchain/tools/kali.md#bluesnarfer) | `cli` | `core` | `G2` | `distro` |
| 966 | [nfc-list](../assets/toolchain/tools/kali.md#nfc-list) | `cli` | `core` | `G1` | `distro` |
| 967 | [mfoc](../assets/toolchain/tools/kali.md#mfoc) | `cli` | `core` | `G2` | `distro` |
| 968 | [proxmark3](../assets/toolchain/tools/kali.md#proxmark3) | `cli` | `core` | `G2` | `distro` |
| 969 | [hackrf](../assets/toolchain/tools/kali.md#hackrf) | `cli` | `core` | `G2` | `distro` |
| 970 | [gnuradio](../assets/toolchain/tools/kali.md#gnuradio) | `cli` | `core` | `G1` | `distro` |
| 971 | [ghidra](../assets/toolchain/tools/kali.md#ghidra) | `cli` | `core` | `G1` | `distro` |
| 972 | [radare2](../assets/toolchain/tools/kali.md#radare2) | `cli` | `core` | `G1` | `distro` |
| 973 | [rizin](../assets/toolchain/tools/kali.md#rizin) | `cli` | `core` | `G1` | `distro` |
| 974 | [cutter](../assets/toolchain/tools/kali.md#cutter) | `cli` | `core` | `G1` | `distro` |
| 975 | [gdb](../assets/toolchain/tools/kali.md#gdb) | `cli` | `core` | `G1` | `distro` |
| 976 | [apktool](../assets/toolchain/tools/kali.md#apktool) | `cli` | `core` | `G1` | `distro` |
| 977 | [jadx](../assets/toolchain/tools/kali.md#jadx) | `cli` | `core` | `G1` | `distro` |
| 978 | [binwalk](../assets/toolchain/tools/kali.md#binwalk) | `cli` | `core` | `G1` | `distro` |
| 979 | [afl-fuzz](../assets/toolchain/tools/kali.md#afl-fuzz) | `cli` | `core` | `G2` | `distro` |
| 980 | [metasploit-framework](../assets/toolchain/tools/kali.md#metasploit-framework) | `cli` | `core` | `G2` | `distro` |
| 981 | [msfconsole](../assets/toolchain/tools/kali.md#msfconsole) | `cli` | `core` | `G2` | `distro` |
| 982 | [msfvenom](../assets/toolchain/tools/kali.md#msfvenom) | `cli` | `core` | `G2` | `distro` |
| 983 | [armitage](../assets/toolchain/tools/kali.md#armitage) | `cli` | `core` | `G2` | `distro` |
| 984 | [msfpc](../assets/toolchain/tools/kali.md#msfpc) | `cli` | `core` | `G2` | `distro` |
| 985 | [evil-winrm](../assets/toolchain/tools/kali.md#evil-winrm) | `cli` | `core` | `G2` | `distro` |
| 986 | [wireshark](../assets/toolchain/tools/kali.md#wireshark) | `cli` | `core` | `G1` | `distro` |
| 987 | [tshark](../assets/toolchain/tools/kali.md#tshark) | `cli` | `core` | `G1` | `distro` |
| 988 | [tcpdump](../assets/toolchain/tools/kali.md#tcpdump) | `cli` | `core` | `G1` | `distro` |
| 989 | [mitmproxy](../assets/toolchain/tools/kali.md#mitmproxy) | `cli` | `core` | `G2` | `distro` |
| 990 | [macchanger](../assets/toolchain/tools/kali.md#macchanger) | `cli` | `core` | `G2` | `distro` |
| 991 | [dsniff](../assets/toolchain/tools/kali.md#dsniff) | `cli` | `core` | `G2` | `distro` |
| 992 | [ettercap](../assets/toolchain/tools/kali.md#ettercap) | `cli` | `core` | `G2` | `distro` |
| 993 | [bettercap](../assets/toolchain/tools/kali.md#bettercap) | `cli` | `core` | `G2` | `distro` |
| 994 | [responder](../assets/toolchain/tools/kali.md#responder) | `cli` | `core` | `G2` | `distro` |
| 995 | [lynis](../assets/toolchain/tools/kali.md#lynis) | `cli` | `core` | `G1` | `distro` |
| 996 | [unix-privesc-check](../assets/toolchain/tools/kali.md#unix-privesc-check) | `cli` | `core` | `G1` | `distro` |
| 997 | [pspy](../assets/toolchain/tools/kali.md#pspy) | `cli` | `core` | `G2` | `distro` |
| 998 | [linpeas](../assets/toolchain/tools/kali.md#linpeas) | `cli` | `core` | `G2` | `distro` |
| 999 | [bloodhound](../assets/toolchain/tools/kali.md#bloodhound) | `cli` | `core` | `G2` | `distro` |
| 1000 | [impacket-scripts](../assets/toolchain/tools/kali.md#impacket-scripts) | `cli` | `core` | `G2` | `distro` |
| 1001 | [chisel](../assets/toolchain/tools/kali.md#chisel) | `cli` | `core` | `G2` | `distro` |
| 1002 | [xfreerdp3](../assets/toolchain/tools/kali.md#xfreerdp3) | `cli` | `core` | `G1` | `distro` |
| 1003 | [netexec](../assets/toolchain/tools/kali.md#netexec) | `cli` | `core` | `G2` | `distro` |
| 1004 | [weevely](../assets/toolchain/tools/kali.md#weevely) | `cli` | `core` | `G2` | `distro` |
| 1005 | [powersploit](../assets/toolchain/tools/kali.md#powersploit) | `cli` | `core` | `G2` | `distro` |
| 1006 | [autopsy](../assets/toolchain/tools/kali.md#autopsy) | `cli` | `core` | `G1` | `distro` |
| 1007 | [sleuthkit](../assets/toolchain/tools/kali.md#sleuthkit) | `cli` | `core` | `G1` | `distro` |
| 1008 | [foremost](../assets/toolchain/tools/kali.md#foremost) | `cli` | `core` | `G1` | `distro` |
| 1009 | [bulk-extractor](../assets/toolchain/tools/kali.md#bulk-extractor) | `cli` | `core` | `G1` | `distro` |
| 1010 | [ewf-tools](../assets/toolchain/tools/kali.md#ewf-tools) | `cli` | `core` | `G1` | `distro` |
| 1011 | [regripper](../assets/toolchain/tools/kali.md#regripper) | `cli` | `core` | `G1` | `distro` |
| 1012 | [exiftool](../assets/toolchain/tools/kali.md#exiftool) | `cli` | `core` | `G1` | `distro` |
| 1013 | [cherrytree](../assets/toolchain/tools/kali.md#cherrytree) | `cli` | `core` | `G1` | `distro` |
| 1014 | [cutycapt](../assets/toolchain/tools/kali.md#cutycapt) | `cli` | `core` | `G1` | `distro` |
| 1015 | [faraday](../assets/toolchain/tools/kali.md#faraday) | `cli` | `core` | `G1` | `distro` |
| 1016 | [pipal](../assets/toolchain/tools/kali.md#pipal) | `cli` | `core` | `G2` | `distro` |
| 1017 | [set](../assets/toolchain/tools/kali.md#set) | `cli` | `core` | `G2` | `distro` |
| 1018 | [gophish](../assets/toolchain/tools/kali.md#gophish) | `cli` | `core` | `G2` | `distro` |
| 1019 | [king-phisher](../assets/toolchain/tools/kali.md#king-phisher) | `cli` | `core` | `G2` | `distro` |
| 1020 | [evilginx2](../assets/toolchain/tools/kali.md#evilginx2) | `cli` | `core` | `G2` | `distro` |

## 901 — dnsrecon

DNS enumeration, zone transfer, record brute force.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#dnsrecon](../assets/toolchain/tools/kali.md#dnsrecon)

## 902 — dnsenum

DNS records, zone transfer and subdomain enumeration.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#dnsenum](../assets/toolchain/tools/kali.md#dnsenum)

## 903 — dnsmap

Subdomain brute forcing via DNS.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#dnsmap](../assets/toolchain/tools/kali.md#dnsmap)

## 904 — fierce

DNS recon across non-contiguous IP space.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#fierce](../assets/toolchain/tools/kali.md#fierce)

## 905 — dnstwist

Domain permutation and typosquat detection.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#dnstwist](../assets/toolchain/tools/kali.md#dnstwist)

## 906 — theHarvester

Emails, hosts and names from public sources.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-2.0`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#theharvester](../assets/toolchain/tools/kali.md#theharvester)

## 907 — amass

Attack-surface mapping and asset discovery.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#amass](../assets/toolchain/tools/kali.md#amass)

## 908 — subfinder

Passive subdomain enumeration.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#subfinder](../assets/toolchain/tools/kali.md#subfinder)

## 909 — recon-ng

Modular OSINT framework with workspaces.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#recon-ng](../assets/toolchain/tools/kali.md#recon-ng)

## 910 — spiderfoot

Automated OSINT and attack-surface collection.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#spiderfoot](../assets/toolchain/tools/kali.md#spiderfoot)

## 911 — metagoofil

Extract metadata from public documents.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#metagoofil](../assets/toolchain/tools/kali.md#metagoofil)

## 912 — sherlock

Username hunting across social networks.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#sherlock](../assets/toolchain/tools/kali.md#sherlock)

## 913 — nmap

Port scan, service/OS detection, NSE scripts.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#nmap](../assets/toolchain/tools/kali.md#nmap)

## 914 — masscan

Asynchronous high-rate port scanner.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Unthrottled scanning can saturate links and trip IDS; rate-limit and cap scope
- **Detail:** [../assets/toolchain/tools/kali.md#masscan](../assets/toolchain/tools/kali.md#masscan)

## 915 — netdiscover

ARP-based local subnet host discovery.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#netdiscover](../assets/toolchain/tools/kali.md#netdiscover)

## 916 — hping3

Hand-crafted TCP/IP packet generation.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Spoofed/crafted packets and flood modes; one demonstrated probe only
- **Detail:** [../assets/toolchain/tools/kali.md#hping3](../assets/toolchain/tools/kali.md#hping3)

## 917 — p0f

Passive OS and service fingerprinting.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#p0f](../assets/toolchain/tools/kali.md#p0f)

## 918 — enum4linux-ng

SMB and AD enumeration, rewritten in Python.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#enum4linux-ng](../assets/toolchain/tools/kali.md#enum4linux-ng)

## 919 — smbmap

SMB share and permission enumeration.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#smbmap](../assets/toolchain/tools/kali.md#smbmap)

## 920 — sslscan

TLS/SSL configuration and cipher scanner.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#sslscan](../assets/toolchain/tools/kali.md#sslscan)

## 921 — testssl.sh

TLS/SSL cipher, protocol and flaw checks.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#testssl-sh](../assets/toolchain/tools/kali.md#testssl-sh)

## 922 — whatweb

Web technology, CMS and version fingerprinting.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#whatweb](../assets/toolchain/tools/kali.md#whatweb)

## 923 — nikto

Web server misconfiguration and known-issue scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#nikto](../assets/toolchain/tools/kali.md#nikto)

## 924 — nuclei

Template-driven vulnerability scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#nuclei](../assets/toolchain/tools/kali.md#nuclei)

## 925 — gvm

Greenbone/OpenVAS vulnerability management stack.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#gvm](../assets/toolchain/tools/kali.md#gvm)

## 926 — searchsploit

Local Exploit-DB search (read-only lookup).

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#searchsploit](../assets/toolchain/tools/kali.md#searchsploit)

## 927 — wapiti

Black-box web application vulnerability scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#wapiti](../assets/toolchain/tools/kali.md#wapiti)

## 928 — zaproxy

OWASP ZAP intercepting proxy and scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#zaproxy](../assets/toolchain/tools/kali.md#zaproxy)

## 929 — burpsuite

Web proxy and scanner (Community edition shipped).

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#burpsuite](../assets/toolchain/tools/kali.md#burpsuite)

## 930 — wpscan

WordPress vulnerability scanner and enumerator.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#wpscan](../assets/toolchain/tools/kali.md#wpscan)

## 931 — subjack

Subdomain takeover detection.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#subjack](../assets/toolchain/tools/kali.md#subjack)

## 932 — ffuf

Fast web fuzzer for paths, vhosts and parameters.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#ffuf](../assets/toolchain/tools/kali.md#ffuf)

## 933 — gobuster

Directory, DNS and vhost brute forcing.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#gobuster](../assets/toolchain/tools/kali.md#gobuster)

## 934 — feroxbuster

Recursive content discovery written in Rust.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#feroxbuster](../assets/toolchain/tools/kali.md#feroxbuster)

## 935 — wfuzz

General-purpose web fuzzer.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. High request volume can degrade or down a service; throttle and cap
- **Detail:** [../assets/toolchain/tools/kali.md#wfuzz](../assets/toolchain/tools/kali.md#wfuzz)

## 936 — sqlmap

SQL injection detection and exploitation.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated injection proof, no bulk data extraction
- **Detail:** [../assets/toolchain/tools/kali.md#sqlmap](../assets/toolchain/tools/kali.md#sqlmap)

## 937 — commix

OS command injection detection and exploitation.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: stop at one validated command-injection proof
- **Detail:** [../assets/toolchain/tools/kali.md#commix](../assets/toolchain/tools/kali.md#commix)

## 938 — xsstrike

XSS fuzzing and detection.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated XSS proof, no payload delivery at scale
- **Detail:** [../assets/toolchain/tools/kali.md#xsstrike](../assets/toolchain/tools/kali.md#xsstrike)

## 939 — beef-xss

Browser exploitation and hooking framework.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Keeps persistent control of victim browsers: beyond single-PoC scope
- **Detail:** [../assets/toolchain/tools/kali.md#beef-xss](../assets/toolchain/tools/kali.md#beef-xss)

## 940 — oscanner

Oracle database enumeration and audit.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#oscanner](../assets/toolchain/tools/kali.md#oscanner)

## 941 — sidguesser

Oracle SID guessing.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#sidguesser](../assets/toolchain/tools/kali.md#sidguesser)

## 942 — tnscmd10g

Oracle TNS listener command interface.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#tnscmd10g](../assets/toolchain/tools/kali.md#tnscmd10g)

## 943 — sqlitebrowser

SQLite database browser and editor.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#sqlitebrowser](../assets/toolchain/tools/kali.md#sqlitebrowser)

## 944 — hashid

Identify hash types from their format.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#hashid](../assets/toolchain/tools/kali.md#hashid)

## 945 — seclists

Security assessment wordlist collection.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Inert data package, no attack capability by itself
- **Detail:** [../assets/toolchain/tools/kali.md#seclists](../assets/toolchain/tools/kali.md#seclists)

## 946 — crunch

Custom wordlist generator.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exists to feed brute-force cracking; generate one sample list only
- **Detail:** [../assets/toolchain/tools/kali.md#crunch](../assets/toolchain/tools/kali.md#crunch)

## 947 — cewl

Scrape site words into a custom wordlist.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Password-profiling aid; keep to one demonstration run
- **Detail:** [../assets/toolchain/tools/kali.md#cewl](../assets/toolchain/tools/kali.md#cewl)

## 948 — hashcat

GPU-accelerated offline hash cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is credential cracking
- **Detail:** [../assets/toolchain/tools/kali.md#hashcat](../assets/toolchain/tools/kali.md#hashcat)

## 949 — john

CPU offline password cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is credential cracking
- **Detail:** [../assets/toolchain/tools/kali.md#john](../assets/toolchain/tools/kali.md#john)

## 950 — hydra

Online credential brute forcing.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential attack: account lockout and availability risk
- **Detail:** [../assets/toolchain/tools/kali.md#hydra](../assets/toolchain/tools/kali.md#hydra)

## 951 — ncrack

Network authentication cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential attack: account lockout and availability risk
- **Detail:** [../assets/toolchain/tools/kali.md#ncrack](../assets/toolchain/tools/kali.md#ncrack)

## 952 — mimikatz

Windows credential and ticket extraction.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential dumping: primary purpose is credential access
- **Detail:** [../assets/toolchain/tools/kali.md#mimikatz](../assets/toolchain/tools/kali.md#mimikatz)

## 953 — airmon-ng

Create and manage monitor-mode interfaces.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#airmon-ng](../assets/toolchain/tools/kali.md#airmon-ng)

## 954 — airodump-ng

802.11 discovery and packet capture.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#airodump-ng](../assets/toolchain/tools/kali.md#airodump-ng)

## 955 — aircrack-ng

WEP/WPA key recovery from captured handshakes.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Cracking step of the suite: capture one handshake as evidence, do not recover keys
- **Detail:** [../assets/toolchain/tools/kali.md#aircrack-ng](../assets/toolchain/tools/kali.md#aircrack-ng)

## 956 — aireplay-ng

802.11 frame injection and replay.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Injection disrupts the cell; one validated PoC on your own test AP
- **Detail:** [../assets/toolchain/tools/kali.md#aireplay-ng](../assets/toolchain/tools/kali.md#aireplay-ng)

## 957 — kismet

Wireless, Bluetooth and RF detection/sniffing.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#kismet](../assets/toolchain/tools/kali.md#kismet)

## 958 — hcxdumptool

Capture PMKID and handshake material.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Active request/association disruption; one capture on an authorised AP
- **Detail:** [../assets/toolchain/tools/kali.md#hcxdumptool](../assets/toolchain/tools/kali.md#hcxdumptool)

## 959 — reaver

WPS PIN brute forcing against access points.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Brute force against a live AP; one PIN-recovery PoC, no rollout
- **Detail:** [../assets/toolchain/tools/kali.md#reaver](../assets/toolchain/tools/kali.md#reaver)

## 960 — wifite

Automated wireless attack orchestration.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Runs the full capture-attack-crack chain unattended
- **Detail:** [../assets/toolchain/tools/kali.md#wifite](../assets/toolchain/tools/kali.md#wifite)

## 961 — mdk4

802.11 denial-of-service and beacon flooding.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is DoS of wireless clients and access points
- **Detail:** [../assets/toolchain/tools/kali.md#mdk4](../assets/toolchain/tools/kali.md#mdk4)

## 962 — wifiphisher

Rogue access point with credential phishing.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. MITM plus phishing against real users
- **Detail:** [../assets/toolchain/tools/kali.md#wifiphisher](../assets/toolchain/tools/kali.md#wifiphisher)

## 963 — airgeddon

Wireless attack automation suite.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Automates rogue AP, handshake capture and cracking chains
- **Detail:** [../assets/toolchain/tools/kali.md#airgeddon](../assets/toolchain/tools/kali.md#airgeddon)

## 964 — bluelog

Bluetooth device scanner and logger.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#bluelog](../assets/toolchain/tools/kali.md#bluelog)

## 965 — bluesnarfer

Bluetooth OBEX data extraction.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exfiltrates data from paired devices
- **Detail:** [../assets/toolchain/tools/kali.md#bluesnarfer](../assets/toolchain/tools/kali.md#bluesnarfer)

## 966 — nfc-list

List NFC devices in the field.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#nfc-list](../assets/toolchain/tools/kali.md#nfc-list)

## 967 — mfoc

MIFARE Classic key recovery (nested attack).

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Card key recovery; one PoC on a card you are licensed to test
- **Detail:** [../assets/toolchain/tools/kali.md#mfoc](../assets/toolchain/tools/kali.md#mfoc)

## 968 — proxmark3

RFID/NFC research, emulation and cloning.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Capable of credential cloning; restrict to reading one tag as evidence
- **Detail:** [../assets/toolchain/tools/kali.md#proxmark3](../assets/toolchain/tools/kali.md#proxmark3)

## 969 — hackrf

HackRF software-defined radio utilities.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Transmit is regulated; receive-only unless explicitly licensed
- **Detail:** [../assets/toolchain/tools/kali.md#hackrf](../assets/toolchain/tools/kali.md#hackrf)

## 970 — gnuradio

SDR signal-processing framework.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#gnuradio](../assets/toolchain/tools/kali.md#gnuradio)

## 971 — ghidra

Decompiler and disassembler suite.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#ghidra](../assets/toolchain/tools/kali.md#ghidra)

## 972 — radare2

RE framework: disassemble, debug, patch.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#radare2](../assets/toolchain/tools/kali.md#radare2)

## 973 — rizin

Fork of radare2 with extra analysis.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#rizin](../assets/toolchain/tools/kali.md#rizin)

## 974 — cutter

Qt GUI front-end for rizin.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#cutter](../assets/toolchain/tools/kali.md#cutter)

## 975 — gdb

GNU debugger for binaries and crashes.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#gdb](../assets/toolchain/tools/kali.md#gdb)

## 976 — apktool

Decode and rebuild Android APK resources.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#apktool](../assets/toolchain/tools/kali.md#apktool)

## 977 — jadx

Dex to Java decompiler (CLI and GUI).

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#jadx](../assets/toolchain/tools/kali.md#jadx)

## 978 — binwalk

Firmware image analysis and extraction.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#binwalk](../assets/toolchain/tools/kali.md#binwalk)

## 979 — afl-fuzz

Coverage-guided fuzzing of parsers and binaries.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Fuzzing can crash targets and fill storage; time-box on a copy
- **Detail:** [../assets/toolchain/tools/kali.md#afl-fuzz](../assets/toolchain/tools/kali.md#afl-fuzz)

## 980 — metasploit-framework

Exploitation framework with module library.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated module PoC per finding, no post-exploitation chain
- **Detail:** [../assets/toolchain/tools/kali.md#metasploit-framework](../assets/toolchain/tools/kali.md#metasploit-framework)

## 981 — msfconsole

Metasploit interactive console (binary in the package).

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Same scope as the framework: a single validated PoC
- **Detail:** [../assets/toolchain/tools/kali.md#msfconsole](../assets/toolchain/tools/kali.md#msfconsole)

## 982 — msfvenom

Payload and encoder generator (binary in the package).

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Produces delivery payloads and encoded artefacts for evasion
- **Detail:** [../assets/toolchain/tools/kali.md#msfvenom](../assets/toolchain/tools/kali.md#msfvenom)

## 983 — armitage

Metasploit GUI with team collaboration.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Drives the same exploitation engine; single validated PoC
- **Detail:** [../assets/toolchain/tools/kali.md#armitage](../assets/toolchain/tools/kali.md#armitage)

## 984 — msfpc

Metasploit payload wrapper generator.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Payload generation and delivery wrapping
- **Detail:** [../assets/toolchain/tools/kali.md#msfpc](../assets/toolchain/tools/kali.md#msfpc)

## 985 — evil-winrm

WinRM shell using valid credentials.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Interactive access; one validated authenticated-session PoC
- **Detail:** [../assets/toolchain/tools/kali.md#evil-winrm](../assets/toolchain/tools/kali.md#evil-winrm)

## 986 — wireshark

GUI protocol analyser for packet captures.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#wireshark](../assets/toolchain/tools/kali.md#wireshark)

## 987 — tshark

Command-line packet analyser.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#tshark](../assets/toolchain/tools/kali.md#tshark)

## 988 — tcpdump

Command-line packet capture.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#tcpdump](../assets/toolchain/tools/kali.md#tcpdump)

## 989 — mitmproxy

Interactive HTTPS interception proxy.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Interception of live traffic; only on traffic you own or are scoped to
- **Detail:** [../assets/toolchain/tools/kali.md#mitmproxy](../assets/toolchain/tools/kali.md#mitmproxy)

## 990 — macchanger

Change the MAC address of an interface.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Identity spoofing/evasion; only where the RoE permits it
- **Detail:** [../assets/toolchain/tools/kali.md#macchanger](../assets/toolchain/tools/kali.md#macchanger)

## 991 — dsniff

ARP/DNS spoofing and traffic sniffing suite.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture and MITM on the local segment
- **Detail:** [../assets/toolchain/tools/kali.md#dsniff](../assets/toolchain/tools/kali.md#dsniff)

## 992 — ettercap

MITM suite with ARP/ND spoofing and filters.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture via MITM; GUI build is ettercap-graphical
- **Detail:** [../assets/toolchain/tools/kali.md#ettercap](../assets/toolchain/tools/kali.md#ettercap)

## 993 — bettercap

MITM, Wi-Fi and BLE attack framework.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Designed for sustained MITM and credential capture
- **Detail:** [../assets/toolchain/tools/kali.md#bettercap](../assets/toolchain/tools/kali.md#bettercap)

## 994 — responder

LLMNR/NBT-NS/mDNS poisoning and hash capture.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture via MITM on the local segment
- **Detail:** [../assets/toolchain/tools/kali.md#responder](../assets/toolchain/tools/kali.md#responder)

## 995 — lynis

Host hardening and configuration audit.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#lynis](../assets/toolchain/tools/kali.md#lynis)

## 996 — unix-privesc-check

Local privilege-escalation audit of Unix hosts.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#unix-privesc-check](../assets/toolchain/tools/kali.md#unix-privesc-check)

## 997 — pspy

Snoop processes without root privileges.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Local discovery on a host you already hold; time-boxed
- **Detail:** [../assets/toolchain/tools/kali.md#pspy](../assets/toolchain/tools/kali.md#pspy)

## 998 — linpeas

Linux privilege-escalation enumeration.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Enumeration for escalation; run read-only, no escalation attempts
- **Detail:** [../assets/toolchain/tools/kali.md#linpeas](../assets/toolchain/tools/kali.md#linpeas)

## 999 — bloodhound

Active Directory attack-path mapping.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Collector reads AD with supplied credentials; one scoped collection
- **Detail:** [../assets/toolchain/tools/kali.md#bloodhound](../assets/toolchain/tools/kali.md#bloodhound)

## 1000 — impacket-scripts

Python implementations of AD network protocols.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Includes credential and lateral-movement tooling; one validated PoC
- **Detail:** [../assets/toolchain/tools/kali.md#impacket-scripts](../assets/toolchain/tools/kali.md#impacket-scripts)

## 1001 — chisel

TCP/UDP tunnelling over HTTP.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Pivoting/covert channel; single validated tunnel for scope
- **Detail:** [../assets/toolchain/tools/kali.md#chisel](../assets/toolchain/tools/kali.md#chisel)

## 1002 — xfreerdp3

RDP client for authorised remote sessions.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#xfreerdp3](../assets/toolchain/tools/kali.md#xfreerdp3)

## 1003 — netexec

SMB/WinRM/LDAP swiss-army knife.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Built for credential spraying and lateral movement at scale
- **Detail:** [../assets/toolchain/tools/kali.md#netexec](../assets/toolchain/tools/kali.md#netexec)

## 1004 — weevely

PHP webshell generator and manager.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Generates and maintains webshell persistence
- **Detail:** [../assets/toolchain/tools/kali.md#weevely](../assets/toolchain/tools/kali.md#weevely)

## 1005 — powersploit

PowerShell post-exploitation framework.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Persistence, evasion and credential theft
- **Detail:** [../assets/toolchain/tools/kali.md#powersploit](../assets/toolchain/tools/kali.md#powersploit)

## 1006 — autopsy

GUI forensic browser over Sleuth Kit.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#autopsy](../assets/toolchain/tools/kali.md#autopsy)

## 1007 — sleuthkit

Command-line forensic analysis of disk images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#sleuthkit](../assets/toolchain/tools/kali.md#sleuthkit)

## 1008 — foremost

File carving from disk images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#foremost](../assets/toolchain/tools/kali.md#foremost)

## 1009 — bulk-extractor

Bulk extraction of features and artefacts.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#bulk-extractor](../assets/toolchain/tools/kali.md#bulk-extractor)

## 1010 — ewf-tools

Read and write E01/EWF forensic images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#ewf-tools](../assets/toolchain/tools/kali.md#ewf-tools)

## 1011 — regripper

Parse Windows registry hive files.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#regripper](../assets/toolchain/tools/kali.md#regripper)

## 1012 — exiftool

Read and write file metadata.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#exiftool](../assets/toolchain/tools/kali.md#exiftool)

## 1013 — cherrytree

Hierarchical notes for report drafting.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#cherrytree](../assets/toolchain/tools/kali.md#cherrytree)

## 1014 — cutycapt

Capture web page screenshots for evidence.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#cutycapt](../assets/toolchain/tools/kali.md#cutycapt)

## 1015 — faraday

Collaborative pentest and finding management.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kali.md#faraday](../assets/toolchain/tools/kali.md#faraday)

## 1016 — pipal

Statistical analysis of password dumps.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Operates on cracked credentials; credential-analysis tooling
- **Detail:** [../assets/toolchain/tools/kali.md#pipal](../assets/toolchain/tools/kali.md#pipal)

## 1017 — set

Social-Engineer Toolkit (setoolkit binary).

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential harvesting and malicious-media campaigns
- **Detail:** [../assets/toolchain/tools/kali.md#set](../assets/toolchain/tools/kali.md#set)

## 1018 — gophish

Phishing campaign platform.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Runs live phishing campaigns against people
- **Detail:** [../assets/toolchain/tools/kali.md#gophish](../assets/toolchain/tools/kali.md#gophish)

## 1019 — king-phisher

Phishing and smishing campaign toolkit.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Live phishing campaigns; not packaged in Kali
- **Detail:** [../assets/toolchain/tools/kali.md#king-phisher](../assets/toolchain/tools/kali.md#king-phisher)

## 1020 — evilginx2

Adversary-in-the-middle phishing proxy.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Captures live sessions and credentials; not packaged in Kali
- **Detail:** [../assets/toolchain/tools/kali.md#evilginx2](../assets/toolchain/tools/kali.md#evilginx2)
