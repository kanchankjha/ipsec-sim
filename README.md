# ipsec-sim

Run multiple strongSwan IPsec peers on one Linux host. Each peer gets an IKE address and a dedicated `/32` target you can ping from behind the router.

## Quick start

**1. Clone and install on Debian, Ubuntu, or Kali.** Run from a regular account with Git installed and sudo access.

```bash
git clone https://github.com/kanchankjha/ipsec-sim.git
cd ipsec-sim
./install.sh
```

The installer creates `.venv`, installs the Python and Linux packages, and starts strongSwan on a fresh systemd host. On a host without systemd, start strongSwan with VICI using the host's service manager.

**2. Edit `fleet.yaml`.** Reserve the IKE addresses on the interface's subnet and put the matching lab PSK in `lab.psk` beside the YAML with permissions `0600`.

```bash
test -e fleet.yaml || cp examples/managed.yaml fleet.yaml
test -e lab.psk || install -m 600 examples/lab.psk.example lab.psk
```

The [PSK sample](examples/lab.psk.example) is one line of plain text. Replace the sample with the router's lab PSK. Enter the key without quotes or a `PSK` prefix.

```yaml
interface: eth0
peer_ips: 192.168.1.10-192.168.1.109
ping_ips: 10.1.1.10-10.1.1.109
router_ip: 192.168.1.2
router_lan: 172.16.50.0/24
psk_file: ./lab.psk
```

This creates 100 IKEv2 listeners. On the router, configure each tunnel to reach its matching ping target. For the first tunnel, use peer `192.168.1.10`, remote selector `10.1.1.10/32`, and local selector `172.16.50.0/24`.

**3. Bring up the fleet and test from the router's LAN.**

```bash
.venv/bin/ipsec-sim up fleet.yaml --dry-run
sudo .venv/bin/ipsec-sim up fleet.yaml
sudo .venv/bin/ipsec-sim status fleet.yaml
```

From a host behind the router, run `ping 10.1.1.10`. Use `status fleet.yaml 10.1.1.10` to check that the peer has an installed CHILD SA and traffic in both directions.

## Peer commands

Run these with `sudo .venv/bin/ipsec-sim`. Use `all`, a peer index, an IKE or ping IP, or the generated peer name.

| Command | What it does |
| --- | --- |
| `start fleet.yaml all` | Start all peers |
| `status fleet.yaml 10.1.1.10` | Show one peer's state and packet counters |
| `monitor fleet.yaml all` | Watch state changes across the fleet |
| `stop fleet.yaml 10.1.1.10` | Stop one peer and keep its addresses reserved |
| `restart fleet.yaml 10.1.1.10` | Restart one peer |
| `events fleet.yaml` | Read the state-change log |
| `down fleet.yaml` | Remove the fleet and release its addresses |

Keep `monitor` running during a test to log changes as it observes them. Logs remain available until reboot.

## Common settings

- Set `count: 2` to try the first two peers. The IP ranges are inclusive.
- Set `router_lan: any` or `router_lan: 0.0.0.0/0` to allow any IPv4 source in the tunnel. The router's peer IP stays fixed, and its remote selector is still the matching ping `/32`. The simulator uses its existing return routes.
- Set `ike_version: ikev1` if your strongSwan build supports IKEv1. Use `both` to accept either version as a listener.
- Set `mode: initiator` to have the simulator start the tunnels. Set `router_id` if the router uses an IKE identity different from its IP.
- Use `validate fleet.yaml --csv` to export the peer mapping.

To match the router's Phase 1 and Phase 2 settings, copy [ipsec-parameters.yaml](examples/ipsec-parameters.yaml) beside `fleet.yaml` and add `ipsec_file: ./ipsec-parameters.yaml` to `fleet.yaml`.

```yaml
ike_version: ikev2
phase1:
  encryption: aes256
  authentication: sha256
  prf: prfsha256
  key_exchange: modp2048
  # additional_key_exchange: modp3072  # IKEv2 with strongSwan 6.0+
  lifetime: 28800

phase2:
  encryption: aes256
  authentication: sha256
  pfs_group: none
  lifetime: 3600
```

Use strongSwan algorithm names such as `modp2048` for DH group 14. Use `authentication: none` for AEAD ciphers such as AES-GCM and `pfs_group: none` to disable PFS. Lifetimes are hard limits in seconds and also accept units such as `8h`. strongSwan starts renewal before those limits.

Fields in `fleet.yaml` take precedence. For multiple proposals, use `ike_proposals` or `esp_proposals` in place of the corresponding phase block.

<details>
<summary>Native strongSwan profiles and legacy YAML</summary>

For certificates or other native strongSwan options, replace `psk_file` with the following settings and use an empty, dedicated strongSwan instance.

```yaml
profile_file: ./native-profile.conf
dedicated: true
vici_socket: /run/ipsec-sim-charon.vici
```

The [certificate template](examples/native-profile.conf) uses `sim.example.test` and `router.example.test` as IKE identities. Keep its directory writable for staging. Put the simulator certificate in `x509/`, its key in `private/`, and the trust anchor in `x509ca/` beside the template. Set up the dedicated instance's firewall and any custom routes or XFRM interfaces.

The original [listener](examples/listener.yaml) and [initiator](examples/initiator.yaml) YAML still use the original CLI path. Their `up` command writes to `/etc`, so use it on a dedicated lab host.

</details>
