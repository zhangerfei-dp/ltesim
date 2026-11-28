# ltesim design notes

Why the code looks the way it does. Every choice here has a cost; the costs are
listed next to the choice, not in a footnote.

---

## 1. Where to cut the stack

The simulator must speak to an MME and an SGW. Everything above that is radio.
The question is *how much* of the radio to keep.

```
                  ┌─────────────┐
   keep ──────────┤ NAS EMM/ESM │  ← the thing under test's peer
                  ├─────────────┤
   cut here ──────┤ RRC         │  ← access stratum
                  ├─────────────┤
                  │ PDCP/RLC/MAC│
                  ├─────────────┤
                  │ PHY         │
                  ├─────────────┤
   keep ──────────┤ S1AP / S1-U │  ← the thing under test
                  └─────────────┘
```

**Why cutting RRC is safe for core testing.** The MME never sees RRC. It sees
S1AP with a NAS-PDU inside. RRC exists to get NAS across the radio, and there is
no radio here, so the S1AP `InitialUEMessage` carries the NAS-PDU directly. This
is not a shortcut around a protocol — it is the same message flow an eNB produces
after terminating RRC, just without the RRC.

**What it costs.** Anything that requires RRC is unreachable:

- no handover (X2 or S1) — there is no measurement report to trigger it
- no RRC reconfiguration — cannot test bearer modification at the AS level
- no paging — an idle UE cannot be woken
- no AS security — NAS security still runs (that is what the MME checks)

If a test needs any of those, it needs srsUE. That is fine; the two tools answer
different questions.

## 2. One process, not two

UERANSIM splits gNB and UE into two processes and links them with RLS (a UDP
protocol carrying RRC PDUs). That split exists because 5G testing often needs a
real gNB with simulated UEs.

4G here does not need that split, and merging the two roles buys a lot:

| | two processes | one process (chosen) |
|---|---|---|
| NAS ⇄ S1AP boundary | needs an RLS-like protocol + its own framing | a function call |
| per-UE state | duplicated in two places | one table |
| failure modes | link down / one side stuck | single process, single log |
| cost for 100 UEs | 200 sets of buffers | 100 |

A real eNB-to-UE link is where loss, delay and reordering live — and all three
are precisely what we are *not* modelling (§1). So there is nothing for a link
layer to do.

## 3. User plane

Per PDN connection the SGW gives us, in `E-RABSetupRequest`, two things we need:

```
E-RABToBeSetupItemBearerSUReq
  ├── e-RAB-ID                       (5 = QCI 5 signalling, 1 = QCI 1 voice)
  ├── transportLayerAddress          ← SGW-U IP, as a BIT STRING
  └── gTP-TEID                       ← SGW-U's downlink TEID, 4 bytes, big endian
```

The current `sim4g/ue_sim.c` parses only the first one. Both need to be read:

- `transportLayerAddress` is an ASN.1 `BIT STRING` holding 4 bytes (IPv4) or
  16 bytes (IPv6).
- `gTP-TEID` is 4 bytes, network byte order.

> **Correction (2026-11-28).** An earlier revision of this document said the
> first byte of the address holds the length in *bits* (`0x20` for IPv4).
> That is true of the **wire encoding** only. `asn1c` strips that octet while
> decoding and hands you `{ buf = <address bytes>, size, bits_unused }`. Code
> that follows the old sentence — skipping one byte of `buf` — ends up with a
> 3-byte "4-byte" address and a one-byte offset, so every uplink GTP-U packet
> goes to a nonexistent peer while the downlink silently vanishes.
> `src/bearer.c` takes the `(buf, size, bits_unused)` triple so both spellings
> map onto the same validated path; `src/ue.c` calls open5gs's
> `ogs_asn_BIT_STRING_to_ip()` rather than open-coding the conversion.

Data path, uplink:

```
  app in tun (inner IP, src = UE address)
        │  read()
        ▼
  prepend GTP-U:  flags=0x30 (v1, PT=1, no ext)
                  type=0xFF (T-PDU)
                  length = inner_len + 4
                  TEID   = <SGW-U TEID from E-RAB Setup>
        │  sendto(sgw_u_ip:2152)
        ▼
  SGW-U
```

Downlink is the mirror, except the **TEID is ours**: we pick it (one per PDN
connection), tell the SGW-U in `E-RABSetupResponse`, and demultiplex incoming
GTP-U by that TEID.

```
  SGW-U ──GTP-U(teid = ours)──► our UDP socket
                                   │  decap
                                   ▼
                          tun for that TEID
```

One UDP socket for all UEs (demux by TEID), not one socket per UE: 1000 UEs
would otherwise burn 1000 file descriptors and 1000 hash-table entries in the
kernel for no benefit — the TEID already identifies the tunnel.

## 4. TEID assignment

TEIDs must be unique among *our* tunnels. The SGW-U only requires that the
downlink TEID we advertise is unique per SGW-U peer; using a process-wide counter
satisfies that and makes the mapping obvious in `logs`.

We deliberately do **not** reuse TEIDs after a bearer is released, within a
process lifetime. A stale packet arriving on a reused TEID would be delivered to
the wrong UE's tun — a silent cross-UE leak that looks like a routing bug. The
cost is a 32-bit counter that wraps after 4 billion bearer creations.

## 5. tun devices

One tun per PDN connection, named `<prefix><n>` (e.g. `ltesim0`), holding the
address the SMF assigns in `PDN Connectivity Accept`.

Why per-PDN rather than one tun with many addresses: with a shared tun, the
kernel picks the source address by route, and two UEs in the same IMS pool can
end up sourcing from each other's address. That produces SIP/RTP that the
P-CSCF rejects as coming from the wrong UE — a failure that looks like an IMS
bug. A dedicated tun per UE makes the source address unambiguous.

## 6. What this changes about your measurements — read before quoting numbers

| KPI | Is it valid? |
|---|---|
| Attach success rate, attach latency | **Yes** — real S1AP/NAS against a real MME |
| Bearer setup success, PFCP session count | **Yes** — real S1-U toward a real SGW-U |
| User-plane throughput, loss, reordering | **Only above S1-U.** The tunnel is lossless UDP on a LAN; radio loss is not modelled. |
| Handover, paging, RRC-level behaviour | **No** — not implemented, see §1 |
| Radio scheduler / PRB utilisation | **No** — there is no scheduler |

If a number needs a radio underneath it, this tool cannot produce it. Saying
otherwise would be the exact kind of "measured on the wrong stack" mistake the
`--rfsim` reports are full of.

## 7. Verification plan

Three layers, because a simulator that is wrong in the same way as the code
under test proves nothing:

1. **Against the real MME.** Attach 1 UE, compare the S1AP exchange with a
   capture from srsUE on the same MME. Byte-level where possible.
2. **Against the real SGW-U.** Ping from the tun to a host behind the DN. If the
   GTP-U header is malformed, the SGW-U drops it and the ping fails — the SGW's
   counters say which.
3. **Cross-check with the existing rig.** The current VoLTE rig (srsUE) and
   ltesim must produce the *same* MME/PCRF/P-CSCF view for the same IMSI:
   same bearers, same QoS, same Rx registration. If they differ, one of them is
   wrong, and it is worth knowing which.
