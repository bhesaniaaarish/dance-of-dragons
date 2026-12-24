# Kali toolset

Every Kali tool from the catalogue, as first-class registry rows.

Every tool below is mandatory for this skill. A missing tool is a hard failure in
`scripts/tool-doctor.sh` unless a signed waiver is recorded in `toolchain.yaml`.

| # | Tool | Transport | Tier | Gate | Licence |
|---|---|---|---|---|---|
| 901 | [dnsrecon](../assets/toolchain/tools/dnsrecon/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 902 | [dnsenum](../assets/toolchain/tools/dnsenum/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 903 | [dnsmap](../assets/toolchain/tools/dnsmap/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 904 | [fierce](../assets/toolchain/tools/fierce/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 905 | [dnstwist](../assets/toolchain/tools/dnstwist/REFERENCE.md) | `cli` | `core` | `G1` | `Apache-2.0` |
| 906 | [theHarvester](../assets/toolchain/tools/theharvester/REFERENCE.md) | `cli` | `core` | `G1` | `GPL-2.0` |
| 907 | [amass](../assets/toolchain/tools/amass/REFERENCE.md) | `cli` | `core` | `G1` | `NOASSERTION` |
| 908 | [subfinder](../assets/toolchain/tools/subfinder/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 909 | [recon-ng](../assets/toolchain/tools/recon-ng/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 910 | [spiderfoot](../assets/toolchain/tools/spiderfoot/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 911 | [metagoofil](../assets/toolchain/tools/metagoofil/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 912 | [sherlock](../assets/toolchain/tools/sherlock/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 913 | [nmap](../assets/toolchain/tools/nmap/REFERENCE.md) | `cli` | `core` | `G1` | `NOASSERTION` |
| 914 | [masscan](../assets/toolchain/tools/masscan/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 915 | [netdiscover](../assets/toolchain/tools/netdiscover/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 916 | [hping3](../assets/toolchain/tools/hping3/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 917 | [p0f](../assets/toolchain/tools/p0f/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 918 | [enum4linux-ng](../assets/toolchain/tools/enum4linux-ng/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 919 | [smbmap](../assets/toolchain/tools/smbmap/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 920 | [sslscan](../assets/toolchain/tools/sslscan/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 921 | [testssl.sh](../assets/toolchain/tools/testssl-sh/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 922 | [whatweb](../assets/toolchain/tools/whatweb/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 923 | [nikto](../assets/toolchain/tools/nikto/REFERENCE.md) | `cli` | `core` | `G1` | `NOASSERTION` |
| 924 | [nuclei](../assets/toolchain/tools/nuclei/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 925 | [gvm](../assets/toolchain/tools/gvm/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 926 | [searchsploit](../assets/toolchain/tools/searchsploit/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 927 | [wapiti](../assets/toolchain/tools/wapiti/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 928 | [zaproxy](../assets/toolchain/tools/zaproxy/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 929 | [burpsuite](../assets/toolchain/tools/burpsuite/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 930 | [wpscan](../assets/toolchain/tools/wpscan/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 931 | [subjack](../assets/toolchain/tools/subjack/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 932 | [ffuf](../assets/toolchain/tools/ffuf/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 933 | [gobuster](../assets/toolchain/tools/gobuster/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 934 | [feroxbuster](../assets/toolchain/tools/feroxbuster/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 935 | [wfuzz](../assets/toolchain/tools/wfuzz/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 936 | [sqlmap](../assets/toolchain/tools/sqlmap/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 937 | [commix](../assets/toolchain/tools/commix/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 938 | [xsstrike](../assets/toolchain/tools/xsstrike/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 939 | [beef-xss](../assets/toolchain/tools/beef-xss/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 940 | [oscanner](../assets/toolchain/tools/oscanner/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 941 | [sidguesser](../assets/toolchain/tools/sidguesser/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 942 | [tnscmd10g](../assets/toolchain/tools/tnscmd10g/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 943 | [sqlitebrowser](../assets/toolchain/tools/sqlitebrowser/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 944 | [hashid](../assets/toolchain/tools/hashid/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 945 | [seclists](../assets/toolchain/tools/seclists/REFERENCE.md) | `cli` | `core` | `G1` | `MIT` |
| 946 | [crunch](../assets/toolchain/tools/crunch/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 947 | [cewl](../assets/toolchain/tools/cewl/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 948 | [hashcat](../assets/toolchain/tools/hashcat/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 949 | [john](../assets/toolchain/tools/john/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 950 | [hydra](../assets/toolchain/tools/hydra/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 951 | [ncrack](../assets/toolchain/tools/ncrack/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 952 | [mimikatz](../assets/toolchain/tools/mimikatz/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 953 | [airmon-ng](../assets/toolchain/tools/airmon-ng/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 954 | [airodump-ng](../assets/toolchain/tools/airodump-ng/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 955 | [aircrack-ng](../assets/toolchain/tools/aircrack-ng/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 956 | [aireplay-ng](../assets/toolchain/tools/aireplay-ng/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 957 | [kismet](../assets/toolchain/tools/kismet/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 958 | [hcxdumptool](../assets/toolchain/tools/hcxdumptool/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 959 | [reaver](../assets/toolchain/tools/reaver/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 960 | [wifite](../assets/toolchain/tools/wifite/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 961 | [mdk4](../assets/toolchain/tools/mdk4/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 962 | [wifiphisher](../assets/toolchain/tools/wifiphisher/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 963 | [airgeddon](../assets/toolchain/tools/airgeddon/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 964 | [bluelog](../assets/toolchain/tools/bluelog/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 965 | [bluesnarfer](../assets/toolchain/tools/bluesnarfer/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 966 | [nfc-list](../assets/toolchain/tools/nfc-list/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 967 | [mfoc](../assets/toolchain/tools/mfoc/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 968 | [proxmark3](../assets/toolchain/tools/proxmark3/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 969 | [hackrf](../assets/toolchain/tools/hackrf/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 970 | [gnuradio](../assets/toolchain/tools/gnuradio/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 971 | [ghidra](../assets/toolchain/tools/ghidra/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 972 | [radare2](../assets/toolchain/tools/radare2/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 973 | [rizin](../assets/toolchain/tools/rizin/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 974 | [cutter](../assets/toolchain/tools/cutter/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 975 | [gdb](../assets/toolchain/tools/gdb/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 976 | [apktool](../assets/toolchain/tools/apktool/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 977 | [jadx](../assets/toolchain/tools/jadx/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 978 | [binwalk](../assets/toolchain/tools/binwalk/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 979 | [afl-fuzz](../assets/toolchain/tools/afl-fuzz/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 980 | [metasploit-framework](../assets/toolchain/tools/metasploit-framework/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 981 | [msfconsole](../assets/toolchain/tools/msfconsole/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 982 | [msfvenom](../assets/toolchain/tools/msfvenom/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 983 | [armitage](../assets/toolchain/tools/armitage/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 984 | [msfpc](../assets/toolchain/tools/msfpc/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 985 | [evil-winrm](../assets/toolchain/tools/evil-winrm/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 986 | [wireshark](../assets/toolchain/tools/wireshark/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 987 | [tshark](../assets/toolchain/tools/tshark/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 988 | [tcpdump](../assets/toolchain/tools/tcpdump/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 989 | [mitmproxy](../assets/toolchain/tools/mitmproxy/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 990 | [macchanger](../assets/toolchain/tools/macchanger/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 991 | [dsniff](../assets/toolchain/tools/dsniff/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 992 | [ettercap](../assets/toolchain/tools/ettercap/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 993 | [bettercap](../assets/toolchain/tools/bettercap/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 994 | [responder](../assets/toolchain/tools/responder/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 995 | [lynis](../assets/toolchain/tools/lynis/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 996 | [unix-privesc-check](../assets/toolchain/tools/unix-privesc-check/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 997 | [pspy](../assets/toolchain/tools/pspy/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 998 | [linpeas](../assets/toolchain/tools/linpeas/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 999 | [bloodhound](../assets/toolchain/tools/bloodhound/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1000 | [impacket-scripts](../assets/toolchain/tools/impacket-scripts/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1001 | [chisel](../assets/toolchain/tools/chisel/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1002 | [xfreerdp3](../assets/toolchain/tools/xfreerdp3/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1003 | [netexec](../assets/toolchain/tools/netexec/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1004 | [weevely](../assets/toolchain/tools/weevely/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1005 | [powersploit](../assets/toolchain/tools/powersploit/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1006 | [autopsy](../assets/toolchain/tools/autopsy/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1007 | [sleuthkit](../assets/toolchain/tools/sleuthkit/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1008 | [foremost](../assets/toolchain/tools/foremost/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1009 | [bulk-extractor](../assets/toolchain/tools/bulk-extractor/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1010 | [ewf-tools](../assets/toolchain/tools/ewf-tools/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1011 | [regripper](../assets/toolchain/tools/regripper/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1012 | [exiftool](../assets/toolchain/tools/exiftool/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1013 | [cherrytree](../assets/toolchain/tools/cherrytree/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1014 | [cutycapt](../assets/toolchain/tools/cutycapt/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1015 | [faraday](../assets/toolchain/tools/faraday/REFERENCE.md) | `cli` | `core` | `G1` | `distro` |
| 1016 | [pipal](../assets/toolchain/tools/pipal/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1017 | [set](../assets/toolchain/tools/set/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1018 | [gophish](../assets/toolchain/tools/gophish/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1019 | [king-phisher](../assets/toolchain/tools/king-phisher/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |
| 1020 | [evilginx2](../assets/toolchain/tools/evilginx2/REFERENCE.md) | `cli` | `core` | `G2` | `distro` |

## 901 — dnsrecon

DNS enumeration, zone transfer, record brute force.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/dnsrecon/REFERENCE.md](../assets/toolchain/tools/dnsrecon/REFERENCE.md)

## 902 — dnsenum

DNS records, zone transfer and subdomain enumeration.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/dnsenum/REFERENCE.md](../assets/toolchain/tools/dnsenum/REFERENCE.md)

## 903 — dnsmap

Subdomain brute forcing via DNS.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/dnsmap/REFERENCE.md](../assets/toolchain/tools/dnsmap/REFERENCE.md)

## 904 — fierce

DNS recon across non-contiguous IP space.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/fierce/REFERENCE.md](../assets/toolchain/tools/fierce/REFERENCE.md)

## 905 — dnstwist

Domain permutation and typosquat detection.

- **Use when:** Information gathering - DNS is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `Apache-2.0`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/dnstwist/REFERENCE.md](../assets/toolchain/tools/dnstwist/REFERENCE.md)

## 906 — theHarvester

Emails, hosts and names from public sources.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `GPL-2.0`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/theharvester/REFERENCE.md](../assets/toolchain/tools/theharvester/REFERENCE.md)

## 907 — amass

Attack-surface mapping and asset discovery.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/amass/REFERENCE.md](../assets/toolchain/tools/amass/REFERENCE.md)

## 908 — subfinder

Passive subdomain enumeration.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/subfinder/REFERENCE.md](../assets/toolchain/tools/subfinder/REFERENCE.md)

## 909 — recon-ng

Modular OSINT framework with workspaces.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/recon-ng/REFERENCE.md](../assets/toolchain/tools/recon-ng/REFERENCE.md)

## 910 — spiderfoot

Automated OSINT and attack-surface collection.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/spiderfoot/REFERENCE.md](../assets/toolchain/tools/spiderfoot/REFERENCE.md)

## 911 — metagoofil

Extract metadata from public documents.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/metagoofil/REFERENCE.md](../assets/toolchain/tools/metagoofil/REFERENCE.md)

## 912 — sherlock

Username hunting across social networks.

- **Use when:** Information gathering - OSINT is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/sherlock/REFERENCE.md](../assets/toolchain/tools/sherlock/REFERENCE.md)

## 913 — nmap

Port scan, service/OS detection, NSE scripts.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/nmap/REFERENCE.md](../assets/toolchain/tools/nmap/REFERENCE.md)

## 914 — masscan

Asynchronous high-rate port scanner.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Unthrottled scanning can saturate links and trip IDS; rate-limit and cap scope
- **Detail:** [../assets/toolchain/tools/masscan/REFERENCE.md](../assets/toolchain/tools/masscan/REFERENCE.md)

## 915 — netdiscover

ARP-based local subnet host discovery.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/netdiscover/REFERENCE.md](../assets/toolchain/tools/netdiscover/REFERENCE.md)

## 916 — hping3

Hand-crafted TCP/IP packet generation.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Spoofed/crafted packets and flood modes; one demonstrated probe only
- **Detail:** [../assets/toolchain/tools/hping3/REFERENCE.md](../assets/toolchain/tools/hping3/REFERENCE.md)

## 917 — p0f

Passive OS and service fingerprinting.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/p0f/REFERENCE.md](../assets/toolchain/tools/p0f/REFERENCE.md)

## 918 — enum4linux-ng

SMB and AD enumeration, rewritten in Python.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/enum4linux-ng/REFERENCE.md](../assets/toolchain/tools/enum4linux-ng/REFERENCE.md)

## 919 — smbmap

SMB share and permission enumeration.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/smbmap/REFERENCE.md](../assets/toolchain/tools/smbmap/REFERENCE.md)

## 920 — sslscan

TLS/SSL configuration and cipher scanner.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/sslscan/REFERENCE.md](../assets/toolchain/tools/sslscan/REFERENCE.md)

## 921 — testssl.sh

TLS/SSL cipher, protocol and flaw checks.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/testssl-sh/REFERENCE.md](../assets/toolchain/tools/testssl-sh/REFERENCE.md)

## 922 — whatweb

Web technology, CMS and version fingerprinting.

- **Use when:** Information gathering - network/host discovery is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/whatweb/REFERENCE.md](../assets/toolchain/tools/whatweb/REFERENCE.md)

## 923 — nikto

Web server misconfiguration and known-issue scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `NOASSERTION`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/nikto/REFERENCE.md](../assets/toolchain/tools/nikto/REFERENCE.md)

## 924 — nuclei

Template-driven vulnerability scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/nuclei/REFERENCE.md](../assets/toolchain/tools/nuclei/REFERENCE.md)

## 925 — gvm

Greenbone/OpenVAS vulnerability management stack.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/gvm/REFERENCE.md](../assets/toolchain/tools/gvm/REFERENCE.md)

## 926 — searchsploit

Local Exploit-DB search (read-only lookup).

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/searchsploit/REFERENCE.md](../assets/toolchain/tools/searchsploit/REFERENCE.md)

## 927 — wapiti

Black-box web application vulnerability scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/wapiti/REFERENCE.md](../assets/toolchain/tools/wapiti/REFERENCE.md)

## 928 — zaproxy

OWASP ZAP intercepting proxy and scanner.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/zaproxy/REFERENCE.md](../assets/toolchain/tools/zaproxy/REFERENCE.md)

## 929 — burpsuite

Web proxy and scanner (Community edition shipped).

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/burpsuite/REFERENCE.md](../assets/toolchain/tools/burpsuite/REFERENCE.md)

## 930 — wpscan

WordPress vulnerability scanner and enumerator.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/wpscan/REFERENCE.md](../assets/toolchain/tools/wpscan/REFERENCE.md)

## 931 — subjack

Subdomain takeover detection.

- **Use when:** Vulnerability analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/subjack/REFERENCE.md](../assets/toolchain/tools/subjack/REFERENCE.md)

## 932 — ffuf

Fast web fuzzer for paths, vhosts and parameters.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/ffuf/REFERENCE.md](../assets/toolchain/tools/ffuf/REFERENCE.md)

## 933 — gobuster

Directory, DNS and vhost brute forcing.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/gobuster/REFERENCE.md](../assets/toolchain/tools/gobuster/REFERENCE.md)

## 934 — feroxbuster

Recursive content discovery written in Rust.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/feroxbuster/REFERENCE.md](../assets/toolchain/tools/feroxbuster/REFERENCE.md)

## 935 — wfuzz

General-purpose web fuzzer.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. High request volume can degrade or down a service; throttle and cap
- **Detail:** [../assets/toolchain/tools/wfuzz/REFERENCE.md](../assets/toolchain/tools/wfuzz/REFERENCE.md)

## 936 — sqlmap

SQL injection detection and exploitation.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated injection proof, no bulk data extraction
- **Detail:** [../assets/toolchain/tools/sqlmap/REFERENCE.md](../assets/toolchain/tools/sqlmap/REFERENCE.md)

## 937 — commix

OS command injection detection and exploitation.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: stop at one validated command-injection proof
- **Detail:** [../assets/toolchain/tools/commix/REFERENCE.md](../assets/toolchain/tools/commix/REFERENCE.md)

## 938 — xsstrike

XSS fuzzing and detection.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated XSS proof, no payload delivery at scale
- **Detail:** [../assets/toolchain/tools/xsstrike/REFERENCE.md](../assets/toolchain/tools/xsstrike/REFERENCE.md)

## 939 — beef-xss

Browser exploitation and hooking framework.

- **Use when:** Web application analysis is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Keeps persistent control of victim browsers: beyond single-PoC scope
- **Detail:** [../assets/toolchain/tools/beef-xss/REFERENCE.md](../assets/toolchain/tools/beef-xss/REFERENCE.md)

## 940 — oscanner

Oracle database enumeration and audit.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/oscanner/REFERENCE.md](../assets/toolchain/tools/oscanner/REFERENCE.md)

## 941 — sidguesser

Oracle SID guessing.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/sidguesser/REFERENCE.md](../assets/toolchain/tools/sidguesser/REFERENCE.md)

## 942 — tnscmd10g

Oracle TNS listener command interface.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/tnscmd10g/REFERENCE.md](../assets/toolchain/tools/tnscmd10g/REFERENCE.md)

## 943 — sqlitebrowser

SQLite database browser and editor.

- **Use when:** Database assessment is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/sqlitebrowser/REFERENCE.md](../assets/toolchain/tools/sqlitebrowser/REFERENCE.md)

## 944 — hashid

Identify hash types from their format.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/hashid/REFERENCE.md](../assets/toolchain/tools/hashid/REFERENCE.md)

## 945 — seclists

Security assessment wordlist collection.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `MIT`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Inert data package, no attack capability by itself
- **Detail:** [../assets/toolchain/tools/seclists/REFERENCE.md](../assets/toolchain/tools/seclists/REFERENCE.md)

## 946 — crunch

Custom wordlist generator.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exists to feed brute-force cracking; generate one sample list only
- **Detail:** [../assets/toolchain/tools/crunch/REFERENCE.md](../assets/toolchain/tools/crunch/REFERENCE.md)

## 947 — cewl

Scrape site words into a custom wordlist.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Password-profiling aid; keep to one demonstration run
- **Detail:** [../assets/toolchain/tools/cewl/REFERENCE.md](../assets/toolchain/tools/cewl/REFERENCE.md)

## 948 — hashcat

GPU-accelerated offline hash cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is credential cracking
- **Detail:** [../assets/toolchain/tools/hashcat/REFERENCE.md](../assets/toolchain/tools/hashcat/REFERENCE.md)

## 949 — john

CPU offline password cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is credential cracking
- **Detail:** [../assets/toolchain/tools/john/REFERENCE.md](../assets/toolchain/tools/john/REFERENCE.md)

## 950 — hydra

Online credential brute forcing.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential attack: account lockout and availability risk
- **Detail:** [../assets/toolchain/tools/hydra/REFERENCE.md](../assets/toolchain/tools/hydra/REFERENCE.md)

## 951 — ncrack

Network authentication cracking.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential attack: account lockout and availability risk
- **Detail:** [../assets/toolchain/tools/ncrack/REFERENCE.md](../assets/toolchain/tools/ncrack/REFERENCE.md)

## 952 — mimikatz

Windows credential and ticket extraction.

- **Use when:** Password attacks is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential dumping: primary purpose is credential access
- **Detail:** [../assets/toolchain/tools/mimikatz/REFERENCE.md](../assets/toolchain/tools/mimikatz/REFERENCE.md)

## 953 — airmon-ng

Create and manage monitor-mode interfaces.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/airmon-ng/REFERENCE.md](../assets/toolchain/tools/airmon-ng/REFERENCE.md)

## 954 — airodump-ng

802.11 discovery and packet capture.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/airodump-ng/REFERENCE.md](../assets/toolchain/tools/airodump-ng/REFERENCE.md)

## 955 — aircrack-ng

WEP/WPA key recovery from captured handshakes.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Cracking step of the suite: capture one handshake as evidence, do not recover keys
- **Detail:** [../assets/toolchain/tools/aircrack-ng/REFERENCE.md](../assets/toolchain/tools/aircrack-ng/REFERENCE.md)

## 956 — aireplay-ng

802.11 frame injection and replay.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Injection disrupts the cell; one validated PoC on your own test AP
- **Detail:** [../assets/toolchain/tools/aireplay-ng/REFERENCE.md](../assets/toolchain/tools/aireplay-ng/REFERENCE.md)

## 957 — kismet

Wireless, Bluetooth and RF detection/sniffing.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/kismet/REFERENCE.md](../assets/toolchain/tools/kismet/REFERENCE.md)

## 958 — hcxdumptool

Capture PMKID and handshake material.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Active request/association disruption; one capture on an authorised AP
- **Detail:** [../assets/toolchain/tools/hcxdumptool/REFERENCE.md](../assets/toolchain/tools/hcxdumptool/REFERENCE.md)

## 959 — reaver

WPS PIN brute forcing against access points.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Brute force against a live AP; one PIN-recovery PoC, no rollout
- **Detail:** [../assets/toolchain/tools/reaver/REFERENCE.md](../assets/toolchain/tools/reaver/REFERENCE.md)

## 960 — wifite

Automated wireless attack orchestration.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Runs the full capture-attack-crack chain unattended
- **Detail:** [../assets/toolchain/tools/wifite/REFERENCE.md](../assets/toolchain/tools/wifite/REFERENCE.md)

## 961 — mdk4

802.11 denial-of-service and beacon flooding.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Primary purpose is DoS of wireless clients and access points
- **Detail:** [../assets/toolchain/tools/mdk4/REFERENCE.md](../assets/toolchain/tools/mdk4/REFERENCE.md)

## 962 — wifiphisher

Rogue access point with credential phishing.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. MITM plus phishing against real users
- **Detail:** [../assets/toolchain/tools/wifiphisher/REFERENCE.md](../assets/toolchain/tools/wifiphisher/REFERENCE.md)

## 963 — airgeddon

Wireless attack automation suite.

- **Use when:** Wireless (802.11) is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Automates rogue AP, handshake capture and cracking chains
- **Detail:** [../assets/toolchain/tools/airgeddon/REFERENCE.md](../assets/toolchain/tools/airgeddon/REFERENCE.md)

## 964 — bluelog

Bluetooth device scanner and logger.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/bluelog/REFERENCE.md](../assets/toolchain/tools/bluelog/REFERENCE.md)

## 965 — bluesnarfer

Bluetooth OBEX data extraction.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exfiltrates data from paired devices
- **Detail:** [../assets/toolchain/tools/bluesnarfer/REFERENCE.md](../assets/toolchain/tools/bluesnarfer/REFERENCE.md)

## 966 — nfc-list

List NFC devices in the field.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/nfc-list/REFERENCE.md](../assets/toolchain/tools/nfc-list/REFERENCE.md)

## 967 — mfoc

MIFARE Classic key recovery (nested attack).

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Card key recovery; one PoC on a card you are licensed to test
- **Detail:** [../assets/toolchain/tools/mfoc/REFERENCE.md](../assets/toolchain/tools/mfoc/REFERENCE.md)

## 968 — proxmark3

RFID/NFC research, emulation and cloning.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Capable of credential cloning; restrict to reading one tag as evidence
- **Detail:** [../assets/toolchain/tools/proxmark3/REFERENCE.md](../assets/toolchain/tools/proxmark3/REFERENCE.md)

## 969 — hackrf

HackRF software-defined radio utilities.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Transmit is regulated; receive-only unless explicitly licensed
- **Detail:** [../assets/toolchain/tools/hackrf/REFERENCE.md](../assets/toolchain/tools/hackrf/REFERENCE.md)

## 970 — gnuradio

SDR signal-processing framework.

- **Use when:** Hardware, RFID, SDR and Bluetooth is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/gnuradio/REFERENCE.md](../assets/toolchain/tools/gnuradio/REFERENCE.md)

## 971 — ghidra

Decompiler and disassembler suite.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/ghidra/REFERENCE.md](../assets/toolchain/tools/ghidra/REFERENCE.md)

## 972 — radare2

RE framework: disassemble, debug, patch.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/radare2/REFERENCE.md](../assets/toolchain/tools/radare2/REFERENCE.md)

## 973 — rizin

Fork of radare2 with extra analysis.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/rizin/REFERENCE.md](../assets/toolchain/tools/rizin/REFERENCE.md)

## 974 — cutter

Qt GUI front-end for rizin.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/cutter/REFERENCE.md](../assets/toolchain/tools/cutter/REFERENCE.md)

## 975 — gdb

GNU debugger for binaries and crashes.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/gdb/REFERENCE.md](../assets/toolchain/tools/gdb/REFERENCE.md)

## 976 — apktool

Decode and rebuild Android APK resources.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/apktool/REFERENCE.md](../assets/toolchain/tools/apktool/REFERENCE.md)

## 977 — jadx

Dex to Java decompiler (CLI and GUI).

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/jadx/REFERENCE.md](../assets/toolchain/tools/jadx/REFERENCE.md)

## 978 — binwalk

Firmware image analysis and extraction.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/binwalk/REFERENCE.md](../assets/toolchain/tools/binwalk/REFERENCE.md)

## 979 — afl-fuzz

Coverage-guided fuzzing of parsers and binaries.

- **Use when:** Reverse engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Fuzzing can crash targets and fill storage; time-box on a copy
- **Detail:** [../assets/toolchain/tools/afl-fuzz/REFERENCE.md](../assets/toolchain/tools/afl-fuzz/REFERENCE.md)

## 980 — metasploit-framework

Exploitation framework with module library.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Exploitation class: one validated module PoC per finding, no post-exploitation chain
- **Detail:** [../assets/toolchain/tools/metasploit-framework/REFERENCE.md](../assets/toolchain/tools/metasploit-framework/REFERENCE.md)

## 981 — msfconsole

Metasploit interactive console (binary in the package).

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Same scope as the framework: a single validated PoC
- **Detail:** [../assets/toolchain/tools/msfconsole/REFERENCE.md](../assets/toolchain/tools/msfconsole/REFERENCE.md)

## 982 — msfvenom

Payload and encoder generator (binary in the package).

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Produces delivery payloads and encoded artefacts for evasion
- **Detail:** [../assets/toolchain/tools/msfvenom/REFERENCE.md](../assets/toolchain/tools/msfvenom/REFERENCE.md)

## 983 — armitage

Metasploit GUI with team collaboration.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Drives the same exploitation engine; single validated PoC
- **Detail:** [../assets/toolchain/tools/armitage/REFERENCE.md](../assets/toolchain/tools/armitage/REFERENCE.md)

## 984 — msfpc

Metasploit payload wrapper generator.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Payload generation and delivery wrapping
- **Detail:** [../assets/toolchain/tools/msfpc/REFERENCE.md](../assets/toolchain/tools/msfpc/REFERENCE.md)

## 985 — evil-winrm

WinRM shell using valid credentials.

- **Use when:** Exploitation and the Metasploit family is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Interactive access; one validated authenticated-session PoC
- **Detail:** [../assets/toolchain/tools/evil-winrm/REFERENCE.md](../assets/toolchain/tools/evil-winrm/REFERENCE.md)

## 986 — wireshark

GUI protocol analyser for packet captures.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/wireshark/REFERENCE.md](../assets/toolchain/tools/wireshark/REFERENCE.md)

## 987 — tshark

Command-line packet analyser.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/tshark/REFERENCE.md](../assets/toolchain/tools/tshark/REFERENCE.md)

## 988 — tcpdump

Command-line packet capture.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/tcpdump/REFERENCE.md](../assets/toolchain/tools/tcpdump/REFERENCE.md)

## 989 — mitmproxy

Interactive HTTPS interception proxy.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Interception of live traffic; only on traffic you own or are scoped to
- **Detail:** [../assets/toolchain/tools/mitmproxy/REFERENCE.md](../assets/toolchain/tools/mitmproxy/REFERENCE.md)

## 990 — macchanger

Change the MAC address of an interface.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Identity spoofing/evasion; only where the RoE permits it
- **Detail:** [../assets/toolchain/tools/macchanger/REFERENCE.md](../assets/toolchain/tools/macchanger/REFERENCE.md)

## 991 — dsniff

ARP/DNS spoofing and traffic sniffing suite.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture and MITM on the local segment
- **Detail:** [../assets/toolchain/tools/dsniff/REFERENCE.md](../assets/toolchain/tools/dsniff/REFERENCE.md)

## 992 — ettercap

MITM suite with ARP/ND spoofing and filters.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture via MITM; GUI build is ettercap-graphical
- **Detail:** [../assets/toolchain/tools/ettercap/REFERENCE.md](../assets/toolchain/tools/ettercap/REFERENCE.md)

## 993 — bettercap

MITM, Wi-Fi and BLE attack framework.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Designed for sustained MITM and credential capture
- **Detail:** [../assets/toolchain/tools/bettercap/REFERENCE.md](../assets/toolchain/tools/bettercap/REFERENCE.md)

## 994 — responder

LLMNR/NBT-NS/mDNS poisoning and hash capture.

- **Use when:** Sniffing and spoofing is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential capture via MITM on the local segment
- **Detail:** [../assets/toolchain/tools/responder/REFERENCE.md](../assets/toolchain/tools/responder/REFERENCE.md)

## 995 — lynis

Host hardening and configuration audit.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/lynis/REFERENCE.md](../assets/toolchain/tools/lynis/REFERENCE.md)

## 996 — unix-privesc-check

Local privilege-escalation audit of Unix hosts.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/unix-privesc-check/REFERENCE.md](../assets/toolchain/tools/unix-privesc-check/REFERENCE.md)

## 997 — pspy

Snoop processes without root privileges.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Local discovery on a host you already hold; time-boxed
- **Detail:** [../assets/toolchain/tools/pspy/REFERENCE.md](../assets/toolchain/tools/pspy/REFERENCE.md)

## 998 — linpeas

Linux privilege-escalation enumeration.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Enumeration for escalation; run read-only, no escalation attempts
- **Detail:** [../assets/toolchain/tools/linpeas/REFERENCE.md](../assets/toolchain/tools/linpeas/REFERENCE.md)

## 999 — bloodhound

Active Directory attack-path mapping.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Collector reads AD with supplied credentials; one scoped collection
- **Detail:** [../assets/toolchain/tools/bloodhound/REFERENCE.md](../assets/toolchain/tools/bloodhound/REFERENCE.md)

## 1000 — impacket-scripts

Python implementations of AD network protocols.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Includes credential and lateral-movement tooling; one validated PoC
- **Detail:** [../assets/toolchain/tools/impacket-scripts/REFERENCE.md](../assets/toolchain/tools/impacket-scripts/REFERENCE.md)

## 1001 — chisel

TCP/UDP tunnelling over HTTP.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Pivoting/covert channel; single validated tunnel for scope
- **Detail:** [../assets/toolchain/tools/chisel/REFERENCE.md](../assets/toolchain/tools/chisel/REFERENCE.md)

## 1002 — xfreerdp3

RDP client for authorised remote sessions.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/xfreerdp3/REFERENCE.md](../assets/toolchain/tools/xfreerdp3/REFERENCE.md)

## 1003 — netexec

SMB/WinRM/LDAP swiss-army knife.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Built for credential spraying and lateral movement at scale
- **Detail:** [../assets/toolchain/tools/netexec/REFERENCE.md](../assets/toolchain/tools/netexec/REFERENCE.md)

## 1004 — weevely

PHP webshell generator and manager.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Generates and maintains webshell persistence
- **Detail:** [../assets/toolchain/tools/weevely/REFERENCE.md](../assets/toolchain/tools/weevely/REFERENCE.md)

## 1005 — powersploit

PowerShell post-exploitation framework.

- **Use when:** Post-exploitation is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Persistence, evasion and credential theft
- **Detail:** [../assets/toolchain/tools/powersploit/REFERENCE.md](../assets/toolchain/tools/powersploit/REFERENCE.md)

## 1006 — autopsy

GUI forensic browser over Sleuth Kit.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/autopsy/REFERENCE.md](../assets/toolchain/tools/autopsy/REFERENCE.md)

## 1007 — sleuthkit

Command-line forensic analysis of disk images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/sleuthkit/REFERENCE.md](../assets/toolchain/tools/sleuthkit/REFERENCE.md)

## 1008 — foremost

File carving from disk images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/foremost/REFERENCE.md](../assets/toolchain/tools/foremost/REFERENCE.md)

## 1009 — bulk-extractor

Bulk extraction of features and artefacts.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/bulk-extractor/REFERENCE.md](../assets/toolchain/tools/bulk-extractor/REFERENCE.md)

## 1010 — ewf-tools

Read and write E01/EWF forensic images.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/ewf-tools/REFERENCE.md](../assets/toolchain/tools/ewf-tools/REFERENCE.md)

## 1011 — regripper

Parse Windows registry hive files.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/regripper/REFERENCE.md](../assets/toolchain/tools/regripper/REFERENCE.md)

## 1012 — exiftool

Read and write file metadata.

- **Use when:** Forensics is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/exiftool/REFERENCE.md](../assets/toolchain/tools/exiftool/REFERENCE.md)

## 1013 — cherrytree

Hierarchical notes for report drafting.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/cherrytree/REFERENCE.md](../assets/toolchain/tools/cherrytree/REFERENCE.md)

## 1014 — cutycapt

Capture web page screenshots for evidence.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/cutycapt/REFERENCE.md](../assets/toolchain/tools/cutycapt/REFERENCE.md)

## 1015 — faraday

Collaborative pentest and finding management.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G1` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. No destructive use outside the agreed impact ceiling.
- **Detail:** [../assets/toolchain/tools/faraday/REFERENCE.md](../assets/toolchain/tools/faraday/REFERENCE.md)

## 1016 — pipal

Statistical analysis of password dumps.

- **Use when:** Reporting is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Operates on cracked credentials; credential-analysis tooling
- **Detail:** [../assets/toolchain/tools/pipal/REFERENCE.md](../assets/toolchain/tools/pipal/REFERENCE.md)

## 1017 — set

Social-Engineer Toolkit (setoolkit binary).

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Credential harvesting and malicious-media campaigns
- **Detail:** [../assets/toolchain/tools/set/REFERENCE.md](../assets/toolchain/tools/set/REFERENCE.md)

## 1018 — gophish

Phishing campaign platform.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Runs live phishing campaigns against people
- **Detail:** [../assets/toolchain/tools/gophish/REFERENCE.md](../assets/toolchain/tools/gophish/REFERENCE.md)

## 1019 — king-phisher

Phishing and smishing campaign toolkit.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Live phishing campaigns; not packaged in Kali
- **Detail:** [../assets/toolchain/tools/king-phisher/REFERENCE.md](../assets/toolchain/tools/king-phisher/REFERENCE.md)

## 1020 — evilginx2

Adversary-in-the-middle phishing proxy.

- **Use when:** Social engineering is in scope and the tool's own gate is open.
- **Not when:** The target is outside the scope file, or the run would exceed the agreed windows.
- **Gate:** `G2` · **Tier:** `core` · **Licence:** `distro`
- **Forbidden:** Contract, law and the engagement's authorisation govern this tool. Captures live sessions and credentials; not packaged in Kali
- **Detail:** [../assets/toolchain/tools/evilginx2/REFERENCE.md](../assets/toolchain/tools/evilginx2/REFERENCE.md)
