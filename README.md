# Network Segmentation Review -- a matrix is a hypothesis until something probes it

Segmentation review is the discipline of replacing architecture documents with measurements. Every client hands me a segmentation matrix; the assessment answers whether the matrix is true, from the only perspective that matters -- a foothold on the inside trying to reach somewhere it should not. My thesis is blunt: segmentation is the most universally claimed and least universally measured control in enterprise security, and the gap between the matrix and the routing table is where every lateral-movement story of the last decade happened.

## The drift clock as a mental model

Segmentation truth decays, and I call the decay mechanism the drift clock: from the moment a matrix is validated, every change request, every new exception, and every decommissioned enforcement point restarts a clock on how true it remains. The clock explains the empirical pattern that shapes my whole methodology -- retests after remediation windows almost always find one of the fixed holes reopened via a new exception -- because the remediation and the reopening are the same organizational process working at cross purposes. It explains why one-time reviews lose their value on a half-life: a matrix measured in January describes the network of January, and by the fourth quarter it is historical fiction with a professional cover page. And it converts the client conversation from "is our segmentation good" to "how fast does our segmentation drift, and who owns the clock" -- a question with a budget answer: recurring retesting, rulebase reviews wired into the change process, and an exception register with expiry dates that someone actually reads.

## Building the matrix before touching the network

The document review is not busywork; it defines the test. Extract every claimed boundary -- user VLAN to server VLAN, DMZ to internal, OT to IT, partner interconnects, management networks, the OSS/BSS boundary on telco estates -- and for each claim record source zone, destination zone, allowed services as documented, and the enforcement point claimed. Then convert each into a probe specification: source vantage, destination target, port set, expected result. The signed matrix is what protects the engagement later -- "we tested what you wrote down" is a defensible position, "we poked around" is not. Two design rules shape the matrix itself. Test both directions, because rulebases enforce asymmetrically and an unexpected return path is as much a finding as a forward path. And test from realistic footholds: a domain-joined workstation, a server in each tier, a guest segment, a VPN pool -- reachability from a reception kiosk differs from reachability from a developer VLAN in ways no matrix captures. Asking clients to enumerate their claimed boundaries usually surfaces disputes between teams before a single packet is sent, and those disputes are the architecture's honest map.

## Probing without becoming the incident

The probing phase is low-volume by design. A handful of targeted sweeps per boundary in agreed time windows, with protocol-appropriate probes: TCP connects to 445 and 3389, LDAP to the domain controllers, 5985/5986 for WinRM -- the ports that matter are the ones lateral movement uses, not the ones a scanner enumerates fastest:

```bash
# from the simulated foothold -- the lateral-movement port set, low rate, logged
nmap -sT -Pn -T2 --open -p 445,3389,5985,389 -iL server-tiers.txt -oA seg-probe-user-vlan
```

Every probe is logged with source vantage, timestamp, and result so the client's network team can correlate with flow records; unexplained flows during the window are findings in themselves (either the matrix is wrong about enforcement points or the monitoring is blind to internal traffic). The discipline question clients always ask: can this break anything? The real risks are protocol-specific services on fragile equipment (OT segments, legacy appliances), which is why OT boundaries get port-scan-only treatment, slower rates, and change-window coordination. I also probe the things the matrix usually forgets: IPv6 (a v6 rulebase default-permit next to a v4 default-deny is the cleanest segmentation finding in existence and I check it first), non-TCP protocols, and DNS reachability, because the resolver is the one internal service every segment can reach by design.

## Where decisions happen

Segmentation testing forks at the probe design, and each fork has a tempting wrong turn. Fork one: which ports to probe? The tempting option is the top-1000 scan, because it is one command and feels comprehensive. Wrong turn -- the finding that matters is never "port 1433 open" in the abstract, it is the specific lateral-movement set (445, 3389, 5985, 389, plus the management ports on Tier-0 ranges), and a top-1000 scan dilutes both the evidence and the client's attention across nine hundred ports nobody exploits. Probe the movement set first, exhaustively; everything else is context. Fork two: how loud is the probe? Tempting option: full-rate scanning to finish in an afternoon. Wrong turn twice over -- rate triggers their internal IDS and gets the source vantage quarantined mid-test, and on OT or legacy segments it is a genuine availability risk. The right rate is -T2-style timing with the flow-correlation agreement in place. Fork three, the one that decides the report's honesty: vantage selection. Tempting option: test from the one foothold you already have, because standing up a second vantage takes coordination. Wrong turn -- reachability is vantage-specific, and "user VLAN cannot reach management" is worthless if the attacker's actual foothold is the VPN pool or the guest network, which your one vantage never tested. I insist on the two or three vantages the threat model names, even when it costs a day of logistics, because a matrix verified from one corner is a matrix unverifiable in the corners that matter.

## Micro-segmentation and the flatness test

Where clients claim micro-segmentation, the honest test is the east-west enumeration test: from a single foothold, how many hosts and services can I discover and reach within my own zone, and does the answer match the claim of workload-level policy? True micro-segmentation (host firewalls centrally managed, or a service-mesh policy layer) produces small, purposeful reach sets; the common pseudo-version produces a VLAN per department with any-to-any inside it, which is flatness with extra subnets. I measure flatness quantitatively -- reachable-service counts per vantage -- because the number makes the finding undeniable to architecture teams: "from a standard workstation I could reach 4,100 services, 300 of them on management ports" ends the debate a paragraph of prose never does. The point: segmentation's value is not containment of the initial foothold but degradation of the attacker's enumeration and movement speed. Measured flatness tells you exactly how much time the defender buys, and that number is the actual deliverable.

## The management plane and the exceptions that eat the matrix

Two recurring patterns produce most segmentation failures. First, the management plane: out-of-band management VLANs reachable from user segments, KVM-over-IP appliances on the wrong zone, and the firewall management interfaces themselves reachable from the networks they police -- which converts a segmentation finding into a full compromise path, because whoever reaches the firewall's admin interface owns the matrix. Second, the exception register: every matrix has one, and every exception has a justification written at provisioning time, but nobody measures whether it still matches. A temporary partner rule from 2019, a vendor support tunnel, an ETL path between zones -- each is a sanctioned hole, and the review should enumerate them from the rulebase and test each against its stated purpose:

```
# rulebase audit pattern -- extract every rule crossing a claimed boundary,
# with owner/justification fields -- then count what has neither
show config | grep -E "^set rule|comment"    # legacy screenos style, adapt per vendor
```

On one telco estate, the exception list was longer than the intended policy, which is the finding: the architecture had inverted, and the exceptions were the network. Both patterns share a root cause -- segmentation is treated as a provisioning artifact, not a living control with owners and reviews.

## The results table that ends the debate

The deliverable table I build for every boundary, with the two directions separated, is what makes the assessment defensible:

| Boundary (claimed) | Direction | Expected | Observed | Enforcement point verified | Delta |
|---|---|---|---|---|---|
| user VLAN -> server VLAN | forward | 80,443 only | 445,3389,5985 also open | firewall pair A | rule drift 2021 |
| server VLAN -> user VLAN | return | deny | open on 445 | none found | asymmetric policy |
| DMZ -> internal | forward | app ports only | DNS, SMTP, SMB | firewall pair B | undocumented flows |
| guest -> internal | forward | deny | proxy path reaches server range | firewall pair C | rule written too wide |
| user VLAN -> mgmt VLAN | forward | deny | reachable on 22,443 | none | management plane breach |
| IPv6 equivalents of all above | both | mirror v4 | default-permit | vendor default | unreviewed rulebase |

## Read the delta

Read the table this way: the "expected" column is the client's own signature, the "observed" column is my measurement, and the delta column is the only part of the architecture that was real enough to break.

## The arithmetic of drift and flatness

The numbers that carry this review are the ones clients can act on. Flatness arithmetic makes the containment claim numeric: a server segment with 820 hosts averaging 5 reachable services each is a 4,100-service reach set; if the same estate's true micro-segmented zone yields 12 services from the same vantage, the ratio -- 340 to 1 -- is the headline number, because the defender's purchased time scales with the reach set an attacker must triage. Drift arithmetic sets the retest cadence: on estates where I have run consecutive reviews, the observed hole count grew from 3 to 11 over roughly 14 months of ordinary change activity -- half a new unreviewed path per month at a 5,000-host estate -- the empirical basis for recommending quarterly boundary retests rather than annual ones. And the exception ledger math that lands hardest: when the cross-boundary rules with no named owner outnumber the ones with owners, the segmentation's real governance is the unowned half.

## Noise pricing

Segmentation probing is among the quietest offensive work there is, and the accounting is mostly about staying that way. The movement-set probes at low rate: each target sees a handful of connection attempts, indistinguishable from misconfigured applications; artifact cost is near zero, and the flow-correlation agreement means their network team can match every probe to a signed test plan. The loud steps, ranked: the wide nmap sweep (a scan event on any SOC watching internal traffic -- windowed and whitelisted), any probing of OT or BSS/legacy segments (availability risk dominates noise risk there; port-scan-only, change window, engineering on the bridge), and rulebase reads on the firewalls (audit-visible events, so I use read-only access through accounts the client provisioned). The step with the longest artifact life is not a probe at all: the test vantage itself. A domain-joined test workstation or a VM in the server tier persists after the engagement, and every one is an unmanaged host if nobody decommissions it -- my closing checklist includes a named handoff for vantage teardown. What I refuse: any probe designed to trigger failover, authentication lockouts, or state-table pressure on the enforcement points -- a segmentation review that wedges the firewall has proven nothing about segmentation and something unflattering about the tester.

## Failure modes and how the probes mislead

The classic failure is the DROP-versus-REJECT misread: a filtered port that silently drops shows as "filtered" and a rejecting one as "closed," and operators who treat both as "blocked" write findings the client's firewall team instantly refutes -- drop may be the firewall doing its job, but it may also be a host firewall, an ACL on the path, or a routing black hole, and the enforcement point is exactly what the review claims to verify -- the recovery is tracing the path (TTL behavior, the enforcement point's own session table) rather than trusting the scan state alone. The vantage failure is the single-foothold trap from the decision path: findings stated as estate-wide truths when they describe one corner. The stale-route failure is the quietest and the most instructive: probes succeed against a boundary whose enforcement point was decommissioned months ago, and the traffic is flowing on static routes nobody re-pointed after a data-center migration -- the paper review passes, the probe fails the paper, and the right recovery is "find out who owns the route table," not "fix the rule." My rule after that estate: every unexpected allow gets a follow-up question -- which device actually permitted this? -- because the answer is a finding even when the allow is not. 
## Detection and the maintenance model that keeps it true

The defender side of segmentation is underdeveloped almost everywhere, and it should not be. Denied east-west flows are lateral-movement telemetry -- logging them (firewall deny logs to SIEM, host firewall block events) and alerting on cross-tier connection attempts from user segments to management ports gives the SOC the exact signal segmentation exists to produce. Windows-side identifiers I build on: 4625 authentication failures crossing tier boundaries, 5140/5145 network share access with unusual source subnets, and 4688 process creation where the parent crossed a network boundary unexpectedly. 
## What the other side would say of the strongest segmentation, argued honestly

The strongest implementation I have measured: default-deny both directions at every tier boundary; the management plane on a true out-of-band network reachable only from a bastion tier; host firewalls centrally managed so a routing mistake is survivable; IPv4 and IPv6 rulebases maintained as one policy; an exception register with named owners and expiry dates; quarterly reachability retests. From my standard vantages it produces the numbers the concept promises: a dozen reachable services from a workstation, management ports unreachable. I have lost arguments against networks built like this. The bypass evolution runs against the seams. First, the exception pipeline: every legitimate business need arrives as a ticket, and tickets get approved by people who have never seen the matrix; the strongest segmentation I have tested decayed entirely through its own exception register. Second, identity transit: segmentation controls network paths, and a phishing mail or a SaaS integration moves data between zones the network never sees. Third, enforcement-point capture: the design concentrates trust in firewalls and bastions, and whoever takes the management plane owns every zone at once. Where it genuinely holds: blast radius. The measured reach set bounds what one foothold can enumerate, and that bound makes the intrusion slow enough to detect. Segmentation does not stop the intrusion; it prices the attacker's time, and a priced attacker is a visible attacker.

## One run, start to finish of one TCP connect from user VLAN to management subnet

One artifact: a single TCP SYN from a standard workstation, 10.20.30.45, toward 10.99.0.10:22.

1. Claim. The matrix says user VLAN to management VLAN: deny, enforced at firewall pair A. Transition: the architecture makes a testable promise.
2. Routing. The default gateway forwards toward the core; no ACL intervenes. Transition: the packet becomes the network's problem.
3. Enforcement. Firewall pair A holds rule 1140, added in 2021 for a "temporary" monitoring rollout, permitting 10.20.0.0/16 to 10.99.0.0/24 on 22. Transition: the guarantee becomes the breaker.
4. Session. The firewall builds state and forwards the SYN. Transition: a policy violation becomes an established session.
5. Answer. SYN-ACK returns; the handshake completes. Transition: "deny" is measurably false, with evidence.
6. Correlation. My probe log, the flow record, and rule 1140's comment -- "temp - remove after pilot" -- align. Transition: a reachability result becomes a governance finding with an owner who left in 2022.

The chain took one packet each way. The expensive part was steps 1 and 6: getting the promise written down, and finding the human who broke it.

## Actor tiers -- three budgets, one flat boundary

Script kiddie: a wide internal scan from the one foothold they have, tripping internal IDS, getting quarantined. Telemetry: a scan event -- real but partial.

Organized intrusion set: enumerates only the ports that move laterally, from the vantage the threat model starts at, and maps quiet paths across weeks. The tell is new source-subnet patterns toward Tier-0 ranges in the deny logs, predating the ransomware by a month.

Advanced / resourced actor: does not probe the matrix; they read it. A compromised management workstation yields the rulebase, and lateral movement runs exclusively along sanctioned rules. Telemetry: nothing anomalous, because every packet follows a policy. That is what makes the exception register a security artifact rather than an administrative one.

## Detection engineering -- one rule, honest false positives

```yaml
title: East-west connection to management port from user segment
id: b47d2c08-6f31-4a5e-92d0-7c8e5a1f3b66
status: stable
logsource:
  category: firewall
  product: panos
detection:
  selection:
    action: 'deny'
    src_zone|startswith: 'USER-'
    dst_port:
      - 22
      - 3389
      - 445
      - 5985
  condition: selection
tags:
  - attack.t1046
```

False-positive budget: vulnerability scanners and asset pollers sweeping management ports from user segments on schedule -- known sources, known windows; 20-40 reviewed events per week before tuning, near-zero after. I accept it because each residual event is a scanner the SOC did not know about or a host that should not exist.

## What I would hunt next

The IPv6 rulebase everywhere -- v4 default-deny beside v6 default-permit remains the cleanest finding in the field. East-west flows inside cloud VPCs, where security groups are provisioned and never retested. The DNS path: the one internal service every segment reaches by design is also the one channel segmentation can never inspect. And identity flows -- Kerberos and NTLM cross every tier boundary by design, and an attacker riding those flows inherits whatever the identity plane permits. Each is the same drift clock wearing a different protocol.

## One estate

The segmentation matrix I was handed had been "validated" by the network team the previous year -- by reviewing the firewall rulebase, not by sending a packet. The rulebase and the routing table disagreed in six places because two enforcement points had been decommissioned during a data-center migration and nobody re-pointed the static routes. Every claim passed the paper review; every claim failed the probe.

**The takeaway I will attach my name to: a segmentation matrix is not a control -- it is a hypothesis, and the only evidence it will ever have is a probe from a foothold you simulated honestly.**

## Proof of concept

`v5-poc/network-segmentation-review-poc.py` is the matrix-versus-wire diff as code: it reads the claimed boundary matrix and a probe-result export and reports every claim the wire refutes, the flatness ratio that ends architecture debates, and the IPv6 rulebase split. On the selftest fixture it exits 1 with:

```
[MISMATCH] claim: user-vlan -> mgmt (22) DENY -- probe: OPEN (enforcement missing or stale route)
[MISMATCH] claim: user-vlan -> server-vlan (3389) DENY -- probe: OPEN (rulebase drift)
[FLATNESS] user-vlan reach set: 4100 services -- claimed micro-segmented zone: 12 (ratio 341:1)
[IPV6] v4 rulebase default-deny, v6 default-permit -- cleanest finding in the field
verdict: 3 boundary claims false; the matrix is a hypothesis
```

Point it at the client's matrix plus your movement-set probe export and the review's evidence is a table, not an argument.

## The lab

`v5-lab/network-segmentation-review-lab.yml` is a four-zone lab under docker -- user foothold, server VLAN, management subnet -- with one deliberate rulebase drift planted. The probe run from the user vantage feeds the POC; fix the drift, re-probe, re-run: the same diff is the quarterly retest the drift clock demands.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior view

### What stops working at scale
Testing one path per policy pair is a sample; the senior surface is *policy-space coverage* — a segmentation claim is a matrix (source zone × destination zone × port × direction) and every untested cell is an assumption. At scale you generate the matrix from the firewall rulebase and the client's own architecture documents, then sample it adversarially: the cells the client marked "impossible" are where testing budget goes.

### The advanced variant
Three lines past connectivity tests: *return-path* testing (the egress filter that lets a zone reach out, and what that egress buys an attacker who owns the zone — DNS exfil, callback to staging), *implicit trust* testing (the backup network, the management VLAN, the replication path — segments that carry trust but no policy review), and temporal testing (rules that change with maintenance windows; test inside the window the change manager books). The advanced deliverable is the corrected matrix, not the pass/fail list.

### The hand-off
The rulebase source data is `firewall-rules-audit`; the architectural review that predicted the matrix is `dmz-architecture-review`; the pivot consequences of a successful path are `pivoting-labs`.
