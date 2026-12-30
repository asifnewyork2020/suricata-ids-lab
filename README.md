# Screenshots

Drop your captured screenshots here using these exact filenames so the links in
the main README and incident report resolve:

| Filename | What it shows |
|---|---|
| `stageA-cleartext-password.png` | The `POST /login.php` with username/password in cleartext (HTML Form URL Encoded view) |
| `stageB-portscan-open-ports.png` | SYN-ACK filter revealing open ports 22 & 80 |
| `stageB-ssh-bruteforce-conversations.png` | Statistics → Conversations (TCP) showing the repeated port-22 connections / the `libssh` client banner |
| `stageC-victim-dhcp.png` | DHCP filter showing the victim host (10.2.28.88 / DESKTOP-TEYQ2NR) |
| `stageC-netsupport-c2.png` | The repeating `POST /fakeurl.htm` beacons + `NetSupport Manager/1.3` User-Agent + Expert Info warning |

You can rename them, but update the `📷` links in `README.md` / `incident-report.md` to match.
