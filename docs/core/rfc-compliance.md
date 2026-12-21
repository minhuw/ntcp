# RFC Compliance Coverage

- **Source:** Duvet 0.4.3 via [`check_rfc_coverage.py`](../../duvet/check_rfc_coverage.py) at commit `63d05de587eff751c329693865e5ad39c7d09522` (`0` errors, `0` untracked, `0` TODOs).
- **Registry & Texts:** Canonical order, `Status`, and `Scope Kind` from [`rfc-scopes.toml`](../../duvet/rfc-scopes.toml); verbatim titles from SHA-256-pinned RFC texts and legacy RFC Editor metadata in [`rfc-texts.json`](../../duvet/rfc-texts.json).
- **Legend:** `Covered = Requirements - Uncovered` (includes `Excepted` and mixed-closure spans: `1669` source+test + `433` excepted + `1` mixed = `2103`). `Scope Kind` denotes the registered audit boundary in [`rfc-scopes.toml`](../../duvet/rfc-scopes.toml), not full protocol conformance.

## Summary by Scope Kind

| Scope Kind | RFCs | Requirements | Covered | Excepted | Uncovered | TODOs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `full-operative` | 3 | 665 | 665 | 94 | 0 | 0 |
| `scoped-operative` | 9 | 491 | 491 | 168 | 0 | 0 |
| `extracted-requirements` | 19 | 850 | 850 | 166 | 0 | 0 |
| `selected-requirements` | 30 | 97 | 97 | 5 | 0 | 0 |
| **Total** | **61** | **2103** | **2103** | **433** | **0** | **0** |

## Coverage by RFC

| RFC | Title | Status | Scope Kind | Requirements | Covered | Excepted | Uncovered | TODOs |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) | Transmission Control Protocol (TCP) | Standards Track | `full-operative` | 550 | 550 | 60 | 0 | 0 |
| [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018) | TCP Selective Acknowledgment Options | Standards Track | `extracted-requirements` | 33 | 33 | 2 | 0 | 0 |
| [RFC 6675](https://www.rfc-editor.org/rfc/rfc6675) | A Conservative Loss Recovery Algorithm Based on Selective Acknowledgment (SACK) for TCP | Standards Track | `extracted-requirements` | 67 | 67 | 0 | 0 | 0 |
| [RFC 8985](https://www.rfc-editor.org/rfc/rfc8985) | The RACK-TLP Loss Detection Algorithm for TCP | Standards Track | `extracted-requirements` | 52 | 52 | 1 | 0 | 0 |
| [RFC 9937](https://www.rfc-editor.org/rfc/rfc9937) | Proportional Rate Reduction (PRR) | Standards Track | `extracted-requirements` | 30 | 30 | 6 | 0 | 0 |
| [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298) | Computing TCP's Retransmission Timer | Standards Track | `extracted-requirements` | 35 | 35 | 8 | 0 | 0 |
| [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681) | TCP Congestion Control | Standards Track | `extracted-requirements` | 74 | 74 | 16 | 0 | 0 |
| [RFC 6582](https://www.rfc-editor.org/rfc/rfc6582) | The NewReno Modification to TCP's Fast Recovery Algorithm | Standards Track | `extracted-requirements` | 34 | 34 | 6 | 0 | 0 |
| [RFC 6928](https://www.rfc-editor.org/rfc/rfc6928) | Increasing TCP's Initial Window | Experimental | `extracted-requirements` | 31 | 31 | 19 | 0 | 0 |
| [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323) | TCP Extensions for High Performance | Standards Track | `extracted-requirements` | 79 | 79 | 6 | 0 | 0 |
| [RFC 2883](https://www.rfc-editor.org/rfc/rfc2883) | An Extension to the Selective Acknowledgement (SACK) Option for TCP | Standards Track | `extracted-requirements` | 16 | 16 | 3 | 0 | 0 |
| [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168) | The Addition of Explicit Congestion Notification (ECN) to IP | Standards Track | `extracted-requirements` | 107 | 107 | 57 | 0 | 0 |
| [RFC 5961](https://www.rfc-editor.org/rfc/rfc5961) | Improving TCP's Robustness to Blind In-Window Attacks | Standards Track | `extracted-requirements` | 36 | 36 | 10 | 0 | 0 |
| [RFC 3042](https://www.rfc-editor.org/rfc/rfc3042) | Enhancing TCP's Loss Recovery Using Limited Transmit | Standards Track | `extracted-requirements` | 5 | 5 | 0 | 0 | 0 |
| [RFC 9406](https://www.rfc-editor.org/rfc/rfc9406) | HyStart++: Modified Slow Start for TCP | Standards Track | `extracted-requirements` | 24 | 24 | 3 | 0 | 0 |
| [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438) | CUBIC for Fast and Long-Distance Networks | Standards Track | `extracted-requirements` | 59 | 59 | 9 | 0 | 0 |
| [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191) | Path MTU Discovery | Standards Track | `scoped-operative` | 95 | 95 | 33 | 0 | 0 |
| [RFC 8201](https://www.rfc-editor.org/rfc/rfc8201) | Path MTU Discovery for IP version 6 | Standards Track | `scoped-operative` | 54 | 54 | 15 | 0 | 0 |
| [RFC 4821](https://www.rfc-editor.org/rfc/rfc4821) | Packetization Layer Path MTU Discovery | Standards Track | `scoped-operative` | 188 | 188 | 60 | 0 | 0 |
| [RFC 5927](https://www.rfc-editor.org/rfc/rfc5927) | ICMP Attacks against TCP | Informational | `scoped-operative` | 67 | 67 | 56 | 0 | 0 |
| [RFC 7413](https://www.rfc-editor.org/rfc/rfc7413) | TCP Fast Open | Experimental | `full-operative` | 102 | 102 | 31 | 0 | 0 |
| [RFC 6191](https://www.rfc-editor.org/rfc/rfc6191) | Reducing the TIME-WAIT State Using TCP Timestamps | Best Current Practice | `full-operative` | 13 | 13 | 3 | 0 | 0 |
| [RFC 791](https://www.rfc-editor.org/rfc/rfc791) | Internet Protocol | Internet Standard | `scoped-operative` | 23 | 23 | 0 | 0 | 0 |
| [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122) | Requirements for Internet Hosts - Communication Layers | Internet Standard | `scoped-operative` | 25 | 25 | 1 | 0 | 0 |
| [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864) | Updated Specification of the IPv4 ID Field | Standards Track | `scoped-operative` | 7 | 7 | 0 | 0 | 0 |
| [RFC 826](https://www.rfc-editor.org/rfc/rfc826) | An Ethernet Address Resolution Protocol: Or Converting Network Protocol Addresses to 48.bit Ethernet Address for Transmission on Ethernet Hardware | Internet Standard | `selected-requirements` | 13 | 13 | 2 | 0 | 0 |
| [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) | Internet Protocol, Version 6 (IPv6) Specification | Standards Track | `scoped-operative` | 21 | 21 | 2 | 0 | 0 |
| [RFC 3542](https://www.rfc-editor.org/rfc/rfc3542) | Advanced Sockets Application Program Interface (API) for IPv6 | Informational | `scoped-operative` | 11 | 11 | 1 | 0 | 0 |
| [RFC 6056](https://www.rfc-editor.org/rfc/rfc6056) | Recommendations for Transport-Protocol Port Randomization | Best Current Practice | `selected-requirements` | 4 | 4 | 0 | 0 | 0 |
| [RFC 894](https://www.rfc-editor.org/rfc/rfc894) | A Standard for the Transmission of IP Datagrams over Ethernet Networks | Internet Standard | `selected-requirements` | 3 | 3 | 1 | 0 | 0 |
| [RFC 2464](https://www.rfc-editor.org/rfc/rfc2464) | Transmission of IPv6 Packets over Ethernet Networks | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071) | Computing the Internet checksum | Informational | `selected-requirements` | 3 | 3 | 0 | 0 | 0 |
| [RFC 2474](https://www.rfc-editor.org/rfc/rfc2474) | Definition of the Differentiated Services Field (DS Field) in the IPv4 and IPv6 Headers | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 3021](https://www.rfc-editor.org/rfc/rfc3021) | Using 31-Bit Prefixes on IPv4 Point-to-Point Links | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 4007](https://www.rfc-editor.org/rfc/rfc4007) | IPv6 Scoped Address Architecture | Standards Track | `selected-requirements` | 1 | 1 | 0 | 0 | 0 |
| [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291) | IP Version 6 Addressing Architecture | Standards Track | `selected-requirements` | 3 | 3 | 0 | 0 | 0 |
| [RFC 792](https://www.rfc-editor.org/rfc/rfc792) | Internet Control Message Protocol | Internet Standard | `selected-requirements` | 6 | 6 | 1 | 0 | 0 |
| [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443) | Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification | Standards Track | `selected-requirements` | 7 | 7 | 0 | 0 | 0 |
| [RFC 6633](https://www.rfc-editor.org/rfc/rfc6633) | Deprecation of ICMP Source Quench Messages | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 6918](https://www.rfc-editor.org/rfc/rfc6918) | Formally Deprecating Some ICMPv4 Message Types | Standards Track | `selected-requirements` | 1 | 1 | 0 | 0 | 0 |
| [RFC 768](https://www.rfc-editor.org/rfc/rfc768) | User Datagram Protocol | Internet Standard | `selected-requirements` | 4 | 4 | 0 | 0 | 0 |
| [RFC 8085](https://www.rfc-editor.org/rfc/rfc8085) | UDP Usage Guidelines | Best Current Practice | `selected-requirements` | 4 | 4 | 0 | 0 | 0 |
| [RFC 5095](https://www.rfc-editor.org/rfc/rfc5095) | Deprecation of Type 0 Routing Headers in IPv6 | Standards Track | `selected-requirements` | 1 | 1 | 0 | 0 | 0 |
| [RFC 5722](https://www.rfc-editor.org/rfc/rfc5722) | Handling of Overlapping IPv6 Fragments | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 6946](https://www.rfc-editor.org/rfc/rfc6946) | Processing of IPv6 "Atomic" Fragments | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 6980](https://www.rfc-editor.org/rfc/rfc6980) | Security Implications of IPv6 Fragmentation with IPv6 Neighbor Discovery | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 7112](https://www.rfc-editor.org/rfc/rfc7112) | Implications of Oversized IPv6 Header Chains | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 7739](https://www.rfc-editor.org/rfc/rfc7739) | Security Implications of Predictable Fragment Identification Values | Informational | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 8754](https://www.rfc-editor.org/rfc/rfc8754) | IPv6 Segment Routing Header (SRH) | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861) | Neighbor Discovery for IP version 6 (IPv6) | Standards Track | `selected-requirements` | 4 | 4 | 0 | 0 | 0 |
| [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862) | IPv6 Stateless Address Autoconfiguration | Standards Track | `selected-requirements` | 3 | 3 | 0 | 0 | 0 |
| [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227) | IPv4 Address Conflict Detection | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 3493](https://www.rfc-editor.org/rfc/rfc3493) | Basic Socket Interface Extensions for IPv6 | Informational | `selected-requirements` | 4 | 4 | 1 | 0 | 0 |
| [RFC 9768](https://www.rfc-editor.org/rfc/rfc9768) | More Accurate Explicit Congestion Notification (AccECN) Feedback in TCP | Standards Track | `extracted-requirements` | 131 | 131 | 17 | 0 | 0 |
| [RFC 6437](https://www.rfc-editor.org/rfc/rfc6437) | IPv6 Flow Label Specification | Standards Track | `selected-requirements` | 4 | 4 | 0 | 0 | 0 |
| [RFC 5682](https://www.rfc-editor.org/rfc/rfc5682) | Forward RTO-Recovery (F-RTO): An Algorithm for Detecting Spurious Retransmission Timeouts with TCP | Standards Track | `extracted-requirements` | 16 | 16 | 1 | 0 | 0 |
| [RFC 3708](https://www.rfc-editor.org/rfc/rfc3708) | Using TCP Duplicate Selective Acknowledgement (DSACKs) and Stream Control Transmission Protocol (SCTP) Duplicate Transmission Sequence Numbers (TSNs) to Detect Spurious Retransmissions | Experimental | `extracted-requirements` | 7 | 7 | 0 | 0 | 0 |
| [RFC 4015](https://www.rfc-editor.org/rfc/rfc4015) | The Eifel Response Algorithm for TCP | Standards Track | `selected-requirements` | 2 | 2 | 0 | 0 | 0 |
| [RFC 8511](https://www.rfc-editor.org/rfc/rfc8511) | TCP Alternative Backoff with ECN (ABE) | Experimental | `selected-requirements` | 3 | 3 | 0 | 0 | 0 |
| [RFC 4987](https://www.rfc-editor.org/rfc/rfc4987) | TCP SYN Flooding Attacks and Common Mitigations | Informational | `selected-requirements` | 5 | 5 | 0 | 0 | 0 |
| [RFC 8961](https://www.rfc-editor.org/rfc/rfc8961) | Requirements for Time-Based Loss Detection | Best Current Practice | `extracted-requirements` | 14 | 14 | 2 | 0 | 0 |
| **Total** | **61 RFCs** | — | — | **2103** | **2103** | **433** | **0** | **0** |
