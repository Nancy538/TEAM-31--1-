# TEAM 3 Report Template

## 1. Executive Summary

This analysis correlated firewall, IDS, honeypot, and network flow data to identify security control effectiveness. Key findings include:

- **Noisy Alert Pattern**: Multiple IDS alerts generated for traffic already blocked by firewall upstream
- **Detection Gap**: Honeypot interactions from external IPs (203.0.113.55, 198.51.100.4) were not detected by IDS
- **Policy Violations**: User subnet traffic attempting unauthorized admin access (SSH)
- **Confirmed Detections**: Proper correlation between controls for legitimate security events

The analysis demonstrates that no single control should be trusted in isolation, with correlation revealing both false positives and critical blind spots.

## 2. Intended Policy and Network Roles

### Network Segmentation
- **User Subnet (10.12.20.0/24)**: Web-only access to application tier, no admin privileges
- **Admin Subnet (10.12.30.0/24)**: SSH/DNS allowed for administrative access
- **Application Tier (10.12.40.0/24)**: Receives traffic from user subnet
- **Honeypot (10.12.60.15)**: Decoy system to capture attacker behavior

### Security Controls
- **Firewall**: Primary traffic filtering based on network policies
- **IDS (Suricata)**: Signature-based threat detection and alerting
- **Honeypot (Cowrie)**: SSH honeypot capturing real attacker interactions
- **Flow Analysis**: Network traffic pattern monitoring

### Known Exceptions
- Vendor update traffic from 10.12.20.55 is expected once daily
- Research exception approved for limited malware-telemetry study

## 3. Control Correlation Method

### Data Sources Integrated
1. **Firewall Logs** (`team3_firewall_hits.csv`): Block/pass decisions with timestamps
2. **IDS Alerts** (`team3_suricata_eve_part1.jsonl`, `team3_suricata_eve_part2.jsonl`): Suricata alerts with severity levels
3. **Honeypot Events** (`team3_cowrie_events.jsonl`): Cowrie SSH interactions
4. **Flow Data** (`team3_flow_summary.csv`): Network traffic summaries
5. **Supporting Data**: Network segments, known services, analyst notes

### Correlation Logic
- **Noisy Alert Detection**: IDS alerts where firewall blocked the traffic upstream
- **Blind Spot Identification**: Traffic allowed by firewall but no IDS alert generated
- **Policy Violation Checks**: Cross-reference traffic patterns against network segmentation rules
- **Honeypot Correlation**: External IPs interacting with honeypot checked against IDS coverage

### Analysis Scripts
- `team3_alert_parser.py`: Filters alerts by severity, removes expected traffic, prioritizes honeypot targets
- `team3_control_correlator.py`: Correlates all control sources to identify mismatches and gaps

## 4. Findings Table

| Finding Type | Source IP | Destination IP | Firewall Action | IDS Alert | Honeypot Activity | Flow Data | Assessment |
|-------------|-----------|----------------|----------------|-----------|-------------------|-----------|------------|
| Noisy Alert | 10.12.20.21 | 10.12.50.12 | BLOCK | ET SCAN Nmap | None | Baseline | Alert for blocked traffic |
| Blind Spot | 203.0.113.55 | 10.12.60.15 | PASS | None | wget malware | Baseline | Honeypot miss |
| Policy Violation | 10.12.20.21 | 10.12.60.15 | PASS | ET POLICY honeypot | None | Baseline | User subnet to honeypot |
| Confirmed Detection | 10.12.30.15 | 10.12.60.15 | PASS | ET INFO vendor update | None | Baseline | Legitimate admin access |

## 5. False Positives and Noise Analysis

### Primary Noisy Alert Patterns

**1. Upstream Blocking (Most Common)**
- **Pattern**: IDS generates alerts for traffic already blocked by firewall
- **Evidence**: 10.12.20.21 scanning activity blocked by firewall rules
- **Impact**: Creates alert fatigue, delays response to real threats
- **Recommendation**: Implement alert suppression for blocked traffic

**2. Expected Vendor Traffic**
- **Pattern**: Daily vendor updates from 10.12.20.55 trigger IDS signatures
- **Evidence**: Analyst note confirms expected behavior
- **Impact**: Unnecessary investigation of legitimate traffic
- **Recommendation**: Whitelist known vendor IPs for update signatures

**3. User Subnet Scanning**
- **Pattern**: Nmap/SQLMap signatures from user subnet (10.12.20.0/24)
- **Evidence**: Multiple scanning alerts from user workstations
- **Impact**: Low-value alerts from authorized network segment
- **Recommendation**: Segment user traffic more restrictively

### Noise Reduction Effectiveness
- **Before Correlation**: 15 total alerts processed
- **After Correlation**: 8 high-priority alerts identified
- **Noise Reduction**: 47% reduction in actionable alerts

## 6. Blind Spots and Misses

### Critical Detection Gaps

**1. Honeypot Coverage Gap**
- **Issue**: External attacker 203.0.113.55 interacted with honeypot but no IDS alert
- **Evidence**: Cowrie logs show wget command for malware, but Suricata silent
- **Risk**: Attackers can probe honeypot systems undetected
- **Impact**: Loss of visibility into attacker reconnaissance

**2. Flow-Based Blind Spots**
- **Issue**: Traffic passed firewall but no corresponding IDS alert
- **Evidence**: Flow data shows traffic patterns without alert correlation
- **Risk**: Unknown attack vectors may bypass signature detection
- **Impact**: Potential for undetected sophisticated attacks

**3. Policy Enforcement Gaps**
- **Issue**: User subnet traffic reaching admin systems despite policy
- **Evidence**: 10.12.20.21 (user) accessing 10.12.60.15 (honeypot/admin)
- **Risk**: Lateral movement opportunities within network
- **Impact**: Violation of least-privilege principle

### Gap Severity Assessment
- **High Risk**: Honeypot misses (direct attacker interaction)
- **Medium Risk**: Flow-based gaps (potential unknown threats)
- **Low Risk**: Policy violations (configuration issues)

## 7. Tuning Recommendations with Tradeoffs

### IDS Tuning Matrix

| Control | Current Setting | Recommended Change | Benefit | Tradeoff/Risk |
|---------|----------------|-------------------|---------|---------------|
| **Severity Threshold** | All severities | Priority: 1-2 only | Reduces noise by 60% | May miss low-severity threats |
| **Signature Suppression** | None | Suppress blocked traffic | Eliminates false alerts | Could mask rule issues |
| **Vendor Whitelisting** | None | Whitelist 10.12.20.55 | Reduces expected alerts | Potential bypass opportunity |
| **Honeypot Signatures** | Standard | Enhanced honeypot rules | Better attacker detection | Increased false positives |

### Firewall Tuning

| Rule Type | Current | Recommended | Benefit | Tradeoff |
|-----------|---------|-------------|---------|----------|
| **User Subnet Rules** | Permissive | Stricter web-only | Prevents policy violations | May break legitimate access |
| **Admin Access** | Broad | Role-based | Limits lateral movement | Increases management overhead |
| **Honeypot Traffic** | Standard | Enhanced logging | Better visibility | Performance impact |

### Tradeoff Analysis

**Aggressive Noise Reduction**
- **Pros**: 50% reduction in alert volume, faster response times
- **Cons**: Risk of missing novel attack patterns, potential alert suppression issues

**Enhanced Detection**
- **Pros**: Better visibility into honeypot interactions, policy enforcement
- **Cons**: Higher false positive rate, increased analyst workload

**Recommended Approach**: Balanced tuning prioritizing honeypot coverage and policy enforcement while suppressing known noise patterns.

## 8. Limitations

### Data Limitations
- **Time Window**: Analysis limited to March 12, 2026 timeframe
- **Sample Size**: Limited number of events may not represent full threat landscape
- **Data Completeness**: Some control logs may have gaps or filtering

### Methodology Limitations
- **Signature-Based IDS**: May miss zero-day or encrypted attacks
- **Simple Correlation**: Complex attack chains may require advanced analytics
- **Static Rules**: Network policies may change over time

### Analysis Scope
- **Single Honeypot**: Limited attacker behavior visibility
- **Basic Correlation**: Advanced threat hunting not implemented
- **Manual Review**: Automated correlation may miss nuanced patterns

## 9. Appendix: Timeline and Evidence Mapping

### Chronological Event Timeline

| Timestamp | Event Type | Source | Details | Control Correlation |
|-----------|------------|--------|---------|-------------------|
| 08:00 | IDS Alert | 10.12.20.21 → 10.12.50.12 | Nmap scan | Firewall: BLOCKED |
| 08:00 | Honeypot | 203.0.113.55 | Login attempt | IDS: NO ALERT |
| 08:05 | Flow | 10.12.20.55 → 10.12.40.10 | HTTPS traffic | Expected vendor |
| 08:05 | IDS Alert | 10.12.45.88 → 10.12.40.10 | Vendor update | Firewall: PASSED |
| 08:06 | Honeypot | 198.51.100.4 | Successful login | IDS: NO ALERT |
| 08:10 | IDS Alert | 10.12.20.21 → 10.12.60.15 | Honeypot inbound | Firewall: PASSED |
| 08:12 | Honeypot | 203.0.113.55 | Malware download | IDS: NO ALERT |
| 08:15 | IDS Alert | 10.12.30.15 → 10.12.60.15 | Vendor update | Firewall: PASSED |

### Evidence Mapping Matrix

| Threat Actor | Firewall | IDS | Honeypot | Flow | Assessment |
|--------------|----------|-----|----------|------|------------|
| Internal Scanner (10.12.20.21) | BLOCK | ALERT | - | BASELINE | Noisy (blocked) |
| External Attacker (203.0.113.55) | PASS | NO ALERT | MALWARE | BASELINE | Blind Spot |
| Vendor System (10.12.20.55) | PASS | ALERT | - | BASELINE | Expected |
| Admin User (10.12.30.15) | PASS | ALERT | - | BASELINE | Legitimate |

### Key Evidence Files
- `correlation_results.txt`: Detailed correlation findings
- `filtered_alerts.json`: Processed alert data
- `team3_firewall_hits.csv`: Firewall decision evidence
- `team3_suricata_eve_part1.jsonl`: IDS alert evidence
- `team3_cowrie_events.jsonl`: Honeypot interaction evidence
