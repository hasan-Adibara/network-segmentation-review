# Network Segmentation Review: a matrix is a hypothesis until something probes it

Segmentation review is the discipline of replacing architecture documents with measurements. Every client hands me a segmentation matrix; the assessment answers whether the matrix is true, from the only perspective that matters -- a foothold on the inside trying to reach somewhere it should not. My thesis is blunt: segmentation is the most universally claimed and least universally measured control in enterprise security, and the gap between the matrix and the routing table is where every lateral-movement story in the last decade actually happened. The review's job is to convert that gap into a signed, probeable, defensible test plan.

## Building the matrix before touching the network

The document review is not busywork; it defines the test. Extract every claimed boundary -- user VLAN to server VLAN, DMZ to internal, OT to IT, partner interconnects, management networks, the OSS/BSS boundary on telco estates -- and for each claim record source zone, destination zone, allowed services as documented, and the enforcement point claimed (firewall pair, ACL, host firewall, cloud security group). Then convert each into a probe specification: source vantage, destination target, port set, expected result. The signed matrix is what protects the engagement later -- "we tested what you wrote down" is a defensible position, "we poked around" is not. Two design rules shape the matrix itself. Test both directions, because rulebases enforce asymmetrically and an unexpected return path is as much a finding as a forward path. And test from realistic footholds: a domain-joined workstation, a server in each tier, a guest segment, a VPN pool -- reachability from a reception kiosk differs from reachability from a developer VLAN in ways no matrix captures. The matrix phase itself has a second value: the act of asking clients to enumerate their claimed boundaries usually surfaces disputes between teams before a single packet is sent, and those disputes are the architecture's honest map.

## Probing without becoming the incident

The probing phase is low-volume by design. A handful of targeted sweeps per boundary in agreed time windows, with protocol-appropriate probes: TCP connects to 445 and 3389 for SMB and RDP reachability, LDAP to the domain controllers, 5985/5986 for WinRM -- the ports that matter are the ones lateral movement uses, not the ones a scanner enumerates fastest:

```bash
# from the simulated foothold: the lateral-movement port set, low rate, logged
nmap -sT -Pn -T2 --open -p 445,3389,5985,389 -iL server-tiers.txt -oA seg-probe-user-vlan
```

Every probe is logged with source vantage, timestamp, and result so the client's network team can correlate with flow records; unexplained flows during the window are findings in themselves (they mean either the matrix is wrong about enforcement points or the monitoring is blind to internal traffic). The discipline question clients always ask: can this break anything? A TCP connect scan against a modern host is inert; the real risks are protocol-specific services on fragile equipment (OT segments, legacy appliances), which is why OT boundaries get port-scan-only treatment, slower rates, and change-window coordination. I also probe the things the matrix usually forgets: IPv6 (a v6 rulebase default-permit next to a v4 default-deny is the cleanest segmentation finding in existence and I check it first), non-TCP protocols, and DNS reachability, because the resolver is the one internal service every segment can reach by design and its reachability defines the enumeration baseline for any attacker.

## Micro-segmentation and the flatness test

Where clients claim micro-segmentation, the honest test is the east-west enumeration test: from a single foothold, how many hosts and services can I discover and reach within my own zone, and does the answer match the claim of workload-level policy? True micro-segmentation (host firewalls centrally managed, or a service-mesh policy layer) produces small, purposeful reach sets; the common pseudo-version produces a VLAN per department with any-to-any inside it, which is flatness with extra subnets. I measure flatness quantitatively -- reachable-service counts per vantage -- because the number is what makes the finding undeniable to architecture teams: "from a standard workstation I could reach 4,100 services, 300 of them on management ports" ends the debate that a paragraph of prose never does. The point: segmentation's value is not containment of the initial foothold (that is endpoint security's job) but degradation of the attacker's enumeration and movement speed. Measured flatness tells you exactly how much time the defender buys, and that number is the actual deliverable.

## The management plane and the exceptions that eat the matrix

Two recurring patterns produce most segmentation failures. First, the management plane: out-of-band management VLANs that turn out to be reachable from user segments, KVM-over-IP appliances on the wrong zone, and the firewall management interfaces themselves reachable from the networks they police -- which converts a segmentation finding into a full compromise path, because whoever reaches the firewall's admin interface owns the matrix. Second, the exception register: every matrix has one, and every exception has a justification written at provisioning time, but nobody measures whether the exception still matches its justification. A temporary partner rule from 2019, a vendor support tunnel, an ETL path between zones -- each is a sanctioned hole, and the review should enumerate them from the rulebase and test each against its stated purpose:

```
# rulebase audit pattern: extract every rule crossing a claimed boundary,
# with owner/justification fields -- then count what has neither
show config | grep -E "^set rule|comment"    # legacy screenos style, adapt per vendor
```

On one telco estate, the exception list was longer than the intended policy, which is the finding: the architecture had inverted, and the exceptions were the network. Both patterns share a root cause -- segmentation is treated as a provisioning artifact, not a living control with owners and reviews -- and the report should say so structurally, not just list the holes.

## The results table that ends the debate

The deliverable table I build for every boundary, with the two directions separated, is what makes the assessment defensible and actionable:

| Boundary (claimed) | Direction | Expected | Observed | Enforcement point verified | Delta |
|---|---|---|---|---|---|
| user VLAN -> server VLAN | forward | 80,443 only | 445,3389,5985 also open | firewall pair A | rule drift 2021 |
| server VLAN -> user VLAN | return | deny | open on 445 | none found | asymmetric policy |
| DMZ -> internal | forward | app ports only | DNS, SMTP, SMB | firewall pair B | undocumented flows |
| guest -> internal | forward | deny | proxy path reaches server range | firewall pair C | rule written too wide |
| user VLAN -> mgmt VLAN | forward | deny | reachable on 22,443 | none | management plane breach |
| IPv6 equivalents of all above | both | mirror v4 | default-permit | vendor default | unreviewed rulebase |

Read the table this way: the "expected" column is the client's own signature, the "observed" column is my measurement, and the delta column is the only part of the architecture that was ever real enough to break.

## Detection and the maintenance model that keeps it true

The defender side of segmentation is underdeveloped almost everywhere, and it should not be. Denied east-west flows are lateral-movement telemetry -- logging them (firewall deny logs to SIEM, host firewall block events) and alerting on cross-tier connection attempts from user segments to management ports gives the SOC the exact signal segmentation exists to produce. Windows-side identifiers I build on: 4625 authentication failures crossing tier boundaries, 5140/5145 network share access with unusual source subnets, and 4688 process creation where the parent crossed a network boundary unexpectedly. The recommendations I stand behind: enforcement-point parity (firewall rulebases mirrored with documented drift processes, IPv4 and IPv6 both), host firewalls as the last line on server segments so a routing mistake is survivable, logging of denied east-west flows, and -- the one that matters most -- a periodic retest program, because segmentation decays through change requests the same way every control does. I re-test boundaries after remediation windows on every engagement, and the retest almost always finds that one of the fixed holes reopened via a new exception; that observation, stated plainly, is what convinces clients to buy recurring validation rather than a one-time review.

One estate frames the whole exercise: the segmentation matrix I was handed had been "validated" by the network team the previous year -- by reviewing the firewall rulebase, not by sending a packet. The rulebase and the routing table disagreed in six places because two of the enforcement points had been decommissioned during a data-center migration and nobody had re-pointed the static routes. Every claim passed the paper review; every claim failed the probe. A matrix validated by reading is a matrix the next change request will silently falsify.

The takeaway I will attach my name to: a segmentation matrix is not a control -- it is a hypothesis, and the only evidence it will ever have is a probe from a foothold you simulated honestly.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
