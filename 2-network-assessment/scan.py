"""TCP connect scanner for your own lab. Refuses public addresses."""
import argparse, ipaddress, socket

RISKS = {21: "FTP sends passwords in clear text", 22: "SSH: use keys, limit access",
         23: "Telnet is unencrypted: disable", 80: "HTTP: move to HTTPS",
         445: "SMB: do not expose outside the LAN", 3306: "MySQL: bind to localhost",
         3389: "RDP: require VPN and MFA", 8080: "Alternate HTTP: check admin panels"}

def is_open(ip, port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((ip, port)) == 0

def main():
    p = argparse.ArgumentParser()
    p.add_argument("host", help="private or loopback IPv4 address")
    p.add_argument("--ports", type=int, nargs="+", default=sorted(RISKS))
    a = p.parse_args()
    ip = ipaddress.IPv4Address(a.host)
    if not ip.is_private:
        p.error("only private/loopback addresses are allowed")
    lines = [f"# Assessment of {ip}", "", "| Port | Note |", "|---|---|"]
    lines += [f"| {port} | {RISKS.get(port, 'Verify this service is needed')} |"
              for port in a.ports if is_open(str(ip), port)]
    report = "\n".join(lines) + "\n"
    with open("report.md", "w") as f:
        f.write(report)
    print(report)

if __name__ == "__main__":
    main()
