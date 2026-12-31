# Network Assessment
Finds open TCP ports on a lab machine and writes `report.md` with hardening notes.

    python scan.py 127.0.0.1

Extend it: compare results with `nmap -sV <lab-ip>`, capture the scan in Wireshark (filter `tcp.flags.syn==1`), and add screenshots and your findings here.
Scan only machines you own or have written permission to test.
