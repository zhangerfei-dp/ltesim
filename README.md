# ltesim

**A PHY-less 4G/LTE UE simulator — 100+ UEs on a single core.**

> Status: **early development, but both halves work.** Signalling is proven on a
> production rig (1198 bearers, 160k attach/detach cycles, 0 failures). The
> IPv4 user plane (GTP-U + tun) is implemented, unit-tested, integration-tested
> and has run against a live SGW-U. IPv6 inner packets are **not** implemented —
> see the status table at the bottom.

---

## Why this exists

Testing an EPC (MME / SGW / PGW / PCRF) needs UEs. Every open-source option today
runs a **full LTE physical layer**:

| Project | Stars | PHY | Notes |
|---|---|---|---|
| srsRAN_4G (`srsue`) | 4.1k | full OFDM + turbo + HARQ | ~70% of one core **per UE** |
| OpenAirInterface | — | full PHY | `--rfsim` replaces the RF *device*, PHY still runs |
| OpenLTE | — | full PHY | needs a USRP |
| Amarisoft / Keysight | — | full PHY | commercial |
| **MMLite** (`vasu018/LTE-UE`) | 2 | **none** | control plane only, UDP not SCTP, **no licence**, last commit 2022 |
| **ltesim** (this) | — | **none** | S1AP + NAS + **S1-U**, SCTP, AGPL-3.0 |

That last point is the whole pitch: **for core-network testing the radio is dead
weight.** A 100-UE test on srsUE costs ~70 cores; on ltesim it costs about one.

We built this because we ran our own rig into that wall: 250 concurrent VoLTE
calls needed real UEs, and the 4 srsLTE processes for **two** UEs cost 132% CPU
before any traffic flowed — for an OFDM stack whose output nobody was measuring.

## Relationship to UERANSIM

[UERANSIM](https://github.com/aligungr/UERANSIM) (1.1k★, AGPL-3.0) solved this
exactly for 5G: it implements NAS-5GS / RRC / SDAP / GTP-U and replaces the
radio with **RLS**, a UDP link to its gNB. ltesim is the same idea for 4G.

It is *not* a UERANSIM extension: 4G uses a different NAS (EMM/ESM vs 5GMM/5GSM)
and a different RAN protocol (S1AP vs NGAP). Sharing the codebase would mean
carrying both stacks with no reuse.

## Protocol stack

```
        real LTE                        ltesim
  ┌───────────────────┐          ┌───────────────────┐
  │  NAS (EMM / ESM)  │          │  NAS (EMM / ESM)  │  same
  ├───────────────────┤          ├───────────────────┤
  │  RRC              │          │        —          │  skipped
  ├───────────────────┤          ├───────────────────┤
  │  PDCP / RLC / MAC │          │        —          │  skipped
  ├───────────────────┤          ├───────────────────┤
  │  PHY (OFDM/turbo) │          │        —          │  skipped
  ├───────────────────┤          ├───────────────────┤
  │  S1AP  /  S1-U    │          │  S1AP  /  S1-U    │  same
  └───────────────────┘          └───────────────────┘
          │                              │
          ▼                              ▼
        MME / SGW  ◄─────────────────  MME / SGW
```

Skipping RRC/PDCP/RLC/MAC/PHY is what makes 100 UEs cheap. **It also changes
what you are testing**, and the trade-offs are listed honestly below.

## Architecture

One process plays both roles that a real deployment splits across eNB and UE:

```
   ┌──────────────────── ltesim process ────────────────────┐
   │                                                        │
   │  per-UE:  NAS state machine                            │
   │           ├── EMM (attach / auth / security / TAU)     │
   │           └── ESM (PDN connectivity, default bearer)   │
   │                                                        │
   │  eNB stub (shared):                                    │
   │           ├── SCTP → MME :36412   (S1AP)               │
   │           └── UDP  :2152          (S1-U, one TEID/UE)  │
   │                                                        │
   │  per-UE:  tun device  ◄──►  GTP-U encap/decap          │
   └────────────────────────────────────────────────────────┘
```

There is no RLS-style internal link because there is no separate gNB to talk to:
the same process terminates S1AP and S1-U, exactly as an eNB would.

## What it does

- **S1 Setup** and S1AP connection management
- **NAS attach**: identity, authentication (AKA), security mode, attach accept/complete
- **PDN connectivity**: default bearer establishment, E-RAB setup
- **S1-U**: GTP-U encapsulation/decapsulation, one TEID and one tun per PDN
- Multiple UEs per process (`-n 100`), each with its own IMSI and tun
- **IPv4 inner packets, both directions**, over a real GTP-U tunnel to the SGW-U
- Uplink GTP-U source port is bound to `--local-ip`, so the address you advertise
  to the MME is the address you actually receive on

## What it does **not** do — read this before using it in a report

| Not implemented | Consequence |
|---|---|
| RRC | No measurement reports, no handover, no RRC reconfiguration. **Cannot test X2/S1 handover.** |
| PDCP | No ciphering/integrity at the access stratum. NAS security still runs. |
| IPv6 inner | The tun has no IPv6 address (`tun_set_ipv6` returns `ENOSYS`). A v6-only PAA disables the UE's user plane; a v4v6 PAA runs v4 only. |
| QoS classification | Uplink traffic all rides the default bearer's TEID. The SGW-U still classifies by five-tuple, so FAR/QER selection is exercised; what is missing is the radio-side bearer split, which does not exist here anyway. |
| RLC / MAC / HARQ | **No radio-level loss, delay, or retransmission.** Your core-network KPIs are measured on a lossless link. |
| PHY | No channel models, no MIMO, no RF. |
| Paging | Idle-mode UE cannot be paged (no RRC to receive it). |

So: **ltesim tests the core network, not the RAN.** If your question is about
scheduler behaviour, radio conditions, or handover, use srsUE.

## Quick start

### Library (no open5gs needed)

`make check` builds and tests GTP-U, tun, the bearer table and the data path
without any core-network dependency — that is deliberate: those are the parts
that fail *silently*, so they must be verifiable on any machine with a compiler.

```bash
make            # libltesim.a
make check      # 3 unit-test binaries + the loopback integration test
```

### The simulator (needs open5gs)

```bash
docker build -t docker_ue_sim .        # see the Dockerfile header for BUILDER

docker run -d --name 4g-sim --network host --privileged \
    docker_ue_sim -n 100 --rate 60 \
    --imsi-base 001010000085000 --mme 172.22.0.9 \
    --local-ip 10.20.0.241 --apn internet

# signalling only — no tun, no GTP-U (this is what the old rig ran)
docker run -d --name 4g-sig --network host \
    docker_ue_sim -n 1100 --rate 60 --imsi-base 001010000080100 \
    --local-ip 10.20.0.240 --no-uplane
```

Key flags:

| Flag | Meaning |
|---|---|
| `--local-ip IP` | Source address for SCTP **and** the address advertised as the eNB S1-U endpoint. The S1-U socket binds to it, so this is also where downlink GTP-U must arrive. **Required for a working user plane** — without it the advertised S1-U address is a placeholder nobody answers. |
| `--s1u-port P` | Local UDP port for S1-U. Default 2152. **Must** match what the SGW-U sends to; changing it loses all downlink. |
| `--no-uplane` | Signalling only. No tun, no GTP-U. |
| `--churn-rate R` | Detach R UEs per second and re-attach them (steady-state churn). |

## Licence

**AGPL-3.0.** It links `libs1ap` / `libnas` from
[Open5GS](https://github.com/open5gs/open5gs), which is AGPL-3.0, so this follows.
(MMLite above has no licence at all, which is why it cannot be reused — that is
one of the reasons this project exists.)

## Status

| Piece | State |
|---|---|
| S1AP / S1 Setup | working (proven on a 3-day soak) |
| NAS EMM/ESM attach, auth, security | working |
| PDN connectivity, E-RAB setup | working |
| S1-U uplink (tun → GTP-U → SGW-U) | working, verified on a live SGW-U |
| S1-U downlink (GTP-U → TEID lookup → tun) | working, verified end to end |
| TEID / bearer table | working (5000-bearer unit test) |
| tun management (create, IPv4, MTU, up, IPv6 off) | working |
| per-UE policy routing (netlink, no `ip` dependency) | working — **required**, see below |
| multiple E-RABs sharing one tun (IMS: QCI 5 + QCI 1) | working — uplink uses the primary (lowest E-RAB id) bearer |
| IPv6 inner | **not implemented** — `ENOSYS`, documented in `src/tun.h` |

### Routing is not optional

Creating a tun and giving it an address is **not enough** to make a UE's traffic
use it. The kernel picks routes by *destination*: a packet to `10.20.0.1` matches
the on-link subnet of the physical NIC and leaves through it, never touching the
tun. Measured: `ping -I ltesim0` was 100 % loss while eUPF's counters did not
move a single packet.

ltesim therefore installs a **policy route per UE** (`ip rule add from <ue_ip>`,
netlink, no `ip` binary needed):

```
10000:  from 10.66.4.112 lookup 15935248
table 15935248: default dev ltesim0 scope link
```

**The rule priority must be below 32766.** That is not a detail: a rule placed
after the `main` table is never consulted. Measured — with the priority set to
the table number (15869712), `ip rule show` listed the rule, `ip route show
table` listed the default, and yet `ip route get` still returned the physical
NIC. Ping worked (the packet went out on-link, straight to the gateway) while
`STATS-UP` reported `tx=0 rx=0`: not one packet entered the tun. That is the
worst kind of green — the check passes and nothing is being tested.

Why policy routing rather than a global default route: with `--network host` the
global table is shared with the whole machine. A global default via the tun would
also capture uplane's own `sendto(SGW-U:2152)` — the GTP-U packets would be read
back off the tun and re-encapsulated. Measured: 2.58 M packets / 1.58 GB through
the tun in under a minute before the qdisc started dropping.

Rules left behind by a `SIGKILL` are swept at startup, scoped by the table-number
prefix derived from `--local-ip`.

### What is verified, and how

| Layer | Evidence |
|---|---|
| GTP-U encoding | 19 byte-level assertions (`tests/test_gtpu.c`) |
| S1-U parameter parsing | 20 assertions incl. `bits_unused` and rejection cases (`tests/test_bearer.c`) |
| Bearer table | 5000 bearers, TEID reuse ban, delete-then-lookup (`tests/test_session.c`) |
| Data path | Real tun + fake SGW-U through the kernel stack, both directions, plus an unknown-TEID drop test (`tests/test_uplane.c`) |
| Live core network | Attach against a real MME; uplink GTP-U captured leaving for the SGW-U; downlink injected and observed landing on the tun |
| End-to-end ping | 10/10 UEs ping the gateway with **zero manual configuration**, `tx`/`rx` byte counts symmetric |
| Routing cleanliness | after 49 churn cycles the set of installed rules equals the set of tun addresses — no leak, no mismatch |
