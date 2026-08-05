# ipsec-sim

`ipsec-sim` is a Linux IPsec scale simulator built around strongSwan. It generates many listener or initiator tunnel profiles from one YAML file, configures local interface addresses, and loads strongSwan using either the modern `swanctl` backend or a legacy `ipsec.conf` backend for older Linux distributions.

The default mode is listener/responder and the default IKE version is IKEv2.

## Supported Platforms

Primary targets:

- Ubuntu
- Kali Linux

Compatibility strategy:

- Prefer `swanctl` and VICI where available.
- Fall back to legacy `ipsec.conf`/starter on older strongSwan installs.
- Use policy-based IPsec by default for broad Linux compatibility.
- Use XFRM interfaces only when explicitly enabled and supported by the kernel/iproute2.

## Install

Development install:

```bash
cd ipsec-sim
python3 -m pip install -e .
```

Install system dependencies:

```bash
sudo ipsec-sim install
```

Preview install commands without changing the system:

```bash
ipsec-sim install --dry-run
```

Check local host capability:

```bash
ipsec-sim doctor
```

## Quick Start

Validate a config:

```bash
ipsec-sim validate examples/listener.yaml
```

Generate strongSwan config into a local directory:

```bash
ipsec-sim generate examples/listener.yaml --output-dir ./rendered
```

Show commands that would configure Linux addresses and load strongSwan:

```bash
ipsec-sim up examples/listener.yaml --dry-run
```

Apply on a Linux host:

```bash
sudo ipsec-sim up examples/listener.yaml
```

Cleanup:

```bash
sudo ipsec-sim down examples/listener.yaml
```

Status:

```bash
ipsec-sim status
```

## Configuration Options

### simulator

```yaml
simulator:
  mode: listener
  count: 100
  backend: auto
  config_output_dir: /etc/swanctl
  cleanup_on_exit: true
  batch_size: 50
  startup_delay_ms: 100
```

- `mode`: `listener`, `initiator`, or `mixed`. Default: `listener`.
- `count`: Number of tunnel profiles/local IPs to generate. Default: `1`.
- `backend`: `auto`, `swanctl`, or `ipsecconf`. Default: `auto`.
- `config_output_dir`: Target config directory. For `swanctl`, default is `/etc/swanctl`; for `ipsecconf`, generated files are written under the selected output directory before being copied or referenced.
- `cleanup_on_exit`: Whether cleanup should remove generated local addresses/interfaces. Default: `true`.
- `batch_size`: Number of tunnels to initiate per batch in initiator/mixed mode. Default: `50`.
- `startup_delay_ms`: Delay between initiation batches. Default: `100`.

### linux

```yaml
linux:
  interface: eth1
  local_ip_range: 10.10.10.1-10.10.10.100
  bind_addresses: true
  route_based: false
  xfrm_interface_prefix: ipsec
  namespace_mode: false
```

- `interface`: Linux interface used for IKE/ESP/NAT-T traffic. Required.
- `local_ip_range`: Local simulator IP range. Required.
- `bind_addresses`: Add generated `/32` addresses to the interface. Default: `true`.
- `route_based`: Enable XFRM route-based mode. Default: `false`.
- `xfrm_interface_prefix`: Prefix for generated XFRM interfaces. Default: `ipsec`.
- `namespace_mode`: Reserved for future namespace isolation. Default: `false`.

### remote

```yaml
remote:
  peer_ip: 203.0.113.10
  ike_port: 500
  natt_port: 4500
  nat_t: true
```

- `peer_ip`: Single remote peer IP. Optional in listener mode; required in initiator and mixed mode. If omitted in listener mode, `%any` is used and a validation warning is emitted.
- `ike_port`: UDP IKE port. Default: `500`.
- `natt_port`: UDP NAT-T port. Default: `4500`.
- `nat_t`: Enable NAT traversal. Default: `true`.

### ike

```yaml
ike:
  version: ikev2
  local_id: "%local_ip%"
  remote_id: "%any"
  auth_method: psk
  psk: "change-me"
  certificates:
    ca_cert: null
    local_cert: null
    private_key: null
```

- `version`: `ikev2` or `ikev1`. Default: `ikev2`.
- `local_id`: Local IKE identity. `%local_ip%` expands to the generated local IP. Default: `%local_ip%`.
- `remote_id`: Remote identity. Default: `%any`.
- `auth_method`: `psk` or `cert`. Default: `psk`.
- `psk`: Pre-shared key when `auth_method` is `psk`.
- `certificates.ca_cert`: CA certificate path for certificate authentication.
- `certificates.local_cert`: Local certificate path.
- `certificates.private_key`: Local private key path.

### phase1

```yaml
phase1:
  encryption: aes256
  authentication: sha256
  prf: prfsha256
  dhgroup: modp2048
  lifetime: 86400s
```

- `encryption`: IKE encryption algorithm, for example `aes128`, `aes256`, `aes256gcm16`, `3des`.
- `authentication`: IKE integrity algorithm, for example `sha1`, `sha256`, `sha384`, `sha512`.
- `prf`: IKE PRF, for example `prfsha1`, `prfsha256`, `prfsha384`, `prfsha512`.
- `dhgroup`: DH group, for example `modp1024`, `modp2048`, `modp3072`, `ecp256`, `ecp384`.
- `lifetime`: IKE SA lifetime/rekey time. Default: `86400s`.

The generated IKE proposal format is:

```text
<encryption>-<authentication>-<prf>-<dhgroup>
```

### phase2

```yaml
phase2:
  encryption: aes256
  authentication: sha256
  pfs: modp2048
  lifetime: 3600s
  local_ts: 0.0.0.0/0
  remote_ts: 0.0.0.0/0
  mode: tunnel
```

- `encryption`: ESP encryption algorithm.
- `authentication`: ESP integrity algorithm.
- `pfs`: PFS group. Use `none` to disable PFS.
- `lifetime`: CHILD SA lifetime/rekey time. Default: `3600s`.
- `local_ts`: Local traffic selector. Default: `0.0.0.0/0`.
- `remote_ts`: Remote traffic selector. Default: `0.0.0.0/0`.
- `mode`: `tunnel` or `transport`. Default: `tunnel`.

The generated ESP proposal format is:

```text
<encryption>-<authentication>-<pfs>
```

If `pfs: none`, the DH/PFS suffix is omitted.

### responder

```yaml
responder:
  accept_dynamic_peers: false
  uniqueids: false
  dpd_delay: 30s
  dpd_timeout: 120s
  close_action: none
```

- `accept_dynamic_peers`: Allow `%any` remote peer when `remote.peer_ip` is unset. Default: `false`.
- `uniqueids`: strongSwan unique ID behavior. Default: `false`.
- `dpd_delay`: DPD delay. Default: `30s`.
- `dpd_timeout`: DPD timeout. Default: `120s`.
- `close_action`: CHILD SA close action. Default: `none`.

### initiator

```yaml
initiator:
  enabled: false
  initiate_on_start: false
  retry_count: 3
  retry_interval: 5s
```

- `enabled`: Enable initiator behavior. Automatically true when `simulator.mode` is `initiator` or `mixed`.
- `initiate_on_start`: Initiate generated children after loading config. Default: `false` for listener, `true` for initiator/mixed.
- `retry_count`: Reserved for future retry loops. Default: `3`.
- `retry_interval`: Reserved for future retry loops. Default: `5s`.

### logging

```yaml
logging:
  level: info
  strongswan_log_level: 1
  json_status: true
```

### system

```yaml
system:
  install_packages: true
  manage_strongswan_service: true
  sysctl_tuning: true
```

## Security Notes

Listener mode with `remote.peer_ip` unset uses `%any`. That is useful in a lab, but it allows any peer that can authenticate with the configured credential. For realistic simulation, set `remote.peer_ip`.

Do not use production PSKs in test configs.
