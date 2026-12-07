# Changes made to /etc/suricata/suricata.yaml

Only the lines below differ from the Ubuntu 24.04 package defaults (Suricata 7.0.3).
Backups were taken before each change (`suricata.yaml.bak`, `suricata.yaml.bak2`).

| Setting | Default | Lab value | Why |
|---|---|---|---|
| `af-packet` / `pcap` interface | `eth0` | `enp0s8` | `eth0` does not exist on this VM; `enp0s8` is the host-only lab adapter |
| `HOME_NET` | `[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]` | `[192.168.56.102/32]` | The default treated the attacker (Kali) as internal, so `$EXTERNAL_NET` scan rules never fired (Exercise 2, Finding 1) |
| `rule-files` | `suricata.rules` | `suricata.rules` + `/etc/suricata/rules/local.rules` | Loads my custom rules alongside the Emerging Threats Open ruleset |

Every change was validated with `sudo suricata -T -c /etc/suricata/suricata.yaml -v` before restarting the service.
