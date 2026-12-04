# Network Segmentation Review

Segmentation review is the discipline of replacing architecture documents with
measurements. Every client hands you a segmentation matrix; the assessment answers whether
the matrix is true, from the only perspective that matters - a foothold on the inside
trying to get somewhere it should not reach. This is the methodology we use, built around
a test matrix the client and the tester sign off on before a single probe is sent.

## Building the matrix before touching the network

The document review phase is not busywork; it defines the test. Extract every claimed
boundary from the matrix (user VLAN to server VLAN, DMZ to internal, OT to IT, partner
interconnects, management networks, the OSS/BSS boundary on telco estates), and for each
claim record: source zone, destination zone, allowed services as documented, and the
enforcement point claimed (firewall pair, ACL, host firewall, cloud SG). Then convert each
into a probe specification: source vantage, destination target, port set, expected result.
The signed matrix is what protects you later when a probe touches something sensitive -
"we tested what you wrote down" is a defensible position, "we poked around" is not.

Two design rules for the matrix itself. Test from both directions, because firewall
rulebases asymmetrically enforce and a return path that works when you did not expect it
is as much a finding as a forward path. And test from realistic foothold positions: a
domain-joined workstation, a server in each tier, a guest segment, and a VPN pool -
reachability from a kiosk in reception differs from reachability from a developer VLAN in
ways the matrix never captures.

## Probing without becoming the incident

The probing phase is low volume by design. A handful of targeted nmap sweeps per boundary
in agreed time windows, protocol-appropriate probes (a TCP connect to 445 and 3389 for
SMB/RDP reachability, LDAP to the DCs, 5985/5986 for WinRM - the ports that map to actual
lateral movement), and routing probes such as a traceroute and a source-routed attempt for
the paths that should not exist. The OC/SOC gets a heads-up with your source IPs and the
schedule; if their monitoring fires anyway, that detection is a positive finding for their
side and I put it in the report as such.

What separates a good review from a ping sweep is the east-west analysis. Ask for (or
infer from mirrored traffic) what actually flows between zones: live paths that the matrix
does not list are either undocumented design or drift, and both are findings. A DB server
talking Kerberos to a DC is expected; a "segmented" OT segment making daily SMB calls into
the ERP network is the engagement's headline finding, and no amount of port scanning
proves it - you need the traffic view or at least a honest conversation with the network
team about what the flow collectors show.

## The rulebase review half

Roughly half the segmentation findings come from configuration, not probing. Review the
enforcement point rulebases for the classics: rules shadowed by broader earlier rules (any
firewall management UI shows them; a parser makes them countable), any-any remnants from
migrations, object groups wider than their name implies (an "app_servers" group containing
a /16), rules with no last-hit counters in a year (dead rules that conceal intent), and
NAT rules that quietly expose internal services to less-trusted zones. On telco estates I
add a specific pass on the OSS/BSS and signaling boundaries, because those rulebases
accrete vendor-integration exceptions for years and each exception was urgent once and
forgotten since.

## Judging what you find

Frame every finding against the client's own matrix, not against zero trust or any model
they did not adopt. A documented, approved, still-listed exception is not a finding; an
undocumented hole is; a hole that contradicts a finding from last year's report is the
finding of the engagement, because it means remediation tracking is broken. Quantify
lateral-movement blast radius in ATT&CK terms (T1021 family: which remote services and
credentials the reachability enables), because that is what makes a "we can reach X from
Y" line into a risk statement a CISO prioritizes. The best segmentation reports I have
signed ended with a retest matrix: same probes, next quarter, delta table. Segmentation
rots as networks grow, and the retest cadence is the control that actually holds.

Scope and authorization. All probing is against in-scope ranges only, per the signed
matrix, in agreed windows, with SOC coordination for source IPs and schedule; any test
that could affect OT or signaling segments requires explicit written approval and on-site
coordination with the network operations team.
