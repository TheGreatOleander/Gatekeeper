# GATEKEEPER v2.0

> **Autonomous Security Response System**  
> *"Who watches the watchers? We do."*

An advanced security monitoring and response system that combines multiple security tools into a unified threat detection and mitigation framework. Gatekeeper autonomously observes system activity, analyzes threats, and executes defensive actions with full audit trails.

## 🎯 Overview

Gatekeeper is a three-component autonomous security system that integrates industry-standard security tools (osquery, Falco, Suricata) with binary forensics (libelfmaster) to provide real-time threat detection and automated response capabilities.

### Key Features

- 🔍 **Multi-source threat detection** via osquery, Falco, and Suricata
- 🧬 **Binary forensics** using libelfmaster for ELF analysis
- ⚡ **Automated response** with kill, quarantine, and blocking capabilities
- 📊 **Complete audit trail** with evidence logging and confidence scoring
- 🔄 **Reversible judgments** with built-in rollback mechanisms
- 🔐 **Cryptographic authority tokens** for secure command execution

## 🏗️ Architecture

Gatekeeper operates as three independent components that communicate via JSON log files:

```
┌─────────────┐
│  SENTINEL   │  Multi-source observation layer
│             │  • osquery: OS instrumentation
│             │  • Falco: Runtime syscall monitoring  
│             │  • Suricata: Network IDS/IPS
└──────┬──────┘
       │ observations.log
       ▼
┌─────────────┐
│   ARBITER   │  Threat analysis engine
│             │  • Pattern matching
│             │  • libelfmaster binary forensics
│             │  • Confidence scoring
└──────┬──────┘
       │ judgments.log
       ▼
┌─────────────┐
│  ENFORCER   │  Response execution
│             │  • Validates authority tokens
│             │  • Executes defensive actions
│             │  • Maintains audit trail
└─────────────┘
```

### 1. SENTINEL - Multi-Source Observer

Monitors system activity through multiple security tools and emits observations.

**Capabilities:**
- Process execution tracking (osquery)
- File system changes in sensitive directories
- Network connections and listening ports
- Runtime security events (Falco)
- Network traffic patterns (Suricata)

**Output:** Timestamped observations with actor, resource, action, and metadata

### 2. ARBITER - Threat Analysis Engine

Analyzes observations to identify threats and issue judgments.

**Detection Capabilities:**
- Privilege escalation attempts (sudo/su usage)
- Suspicious file creation in temp directories
- Binary forensics analysis (reconstructed/stripped/packed ELF files)
- Network-based intrusions (Falco/Suricata alerts)
- Pattern-based threat identification

**Advanced Analysis:**
- libelfmaster integration for deep binary inspection
- Confidence scoring (0.0 - 1.0)
- Evidence collection and reasoning
- Automatic reversal plans for rollback

### 3. ENFORCER - Response Executor

Validates and executes judgments with full audit logging.

**Actions:**
- `kill_process` - Terminate malicious processes
- `quarantine_file` - Isolate suspicious files
- `block_ip` - Add iptables rules to block IPs

**Safety Features:**
- HMAC-based authority token validation
- Judgment expiration (5-minute default TTL)
- Complete audit trail with evidence
- Idempotent execution (won't re-execute same judgment)

## 📋 Prerequisites

### Required Dependencies

```bash
# Core system tools
- Go 1.16 or higher
- Linux kernel 4.14+ (for eBPF/Falco)
- Root privileges (for enforcement actions)

# Security tools
- osquery (https://osquery.io)
- Falco (https://falco.org) 
- Suricata (https://suricata.io)
- libelfmaster (https://github.com/elfmaster/libelfmaster)
```

### Installing Dependencies

**Ubuntu/Debian:**
```bash
# osquery
export OSQUERY_KEY=1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys $OSQUERY_KEY
sudo add-apt-repository 'deb [arch=amd64] https://pkg.osquery.io/deb deb main'
sudo apt-get update
sudo apt-get install osquery

# Falco
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | \
  sudo gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] \
  https://download.falco.org/packages/deb stable main" | \
  sudo tee /etc/apt/sources.list.d/falcosecurity.list
sudo apt-get update
sudo apt-get install falco

# Suricata
sudo add-apt-repository ppa:oisf/suricata-stable
sudo apt-get update
sudo apt-get install suricata

# libelfmaster
git clone https://github.com/elfmaster/libelfmaster
cd libelfmaster
make
sudo make install
sudo ldconfig
```

**RHEL/CentOS/Fedora:**
```bash
# osquery
curl -L https://pkg.osquery.io/rpm/GPG | sudo tee /etc/pki/rpm-gpg/RPM-GPG-KEY-osquery
sudo yum-config-manager --add-repo https://pkg.osquery.io/rpm/osquery-s3-rpm.repo
sudo yum install osquery

# Falco
rpm --import https://falco.org/repo/falcosecurity-packages.asc
curl -s -o /etc/yum.repos.d/falcosecurity.repo \
  https://falco.org/repo/falcosecurity-rpm.repo
sudo yum install falco

# Suricata
sudo yum install epel-release
sudo yum install suricata

# libelfmaster (build from source as above)
```

## 🚀 Installation

### Build from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/gatekeeper
cd gatekeeper

# Build with CGO for libelfmaster support
CGO_ENABLED=1 go build -o gatekeeper gatekeeper.go

# Install to system path
sudo cp gatekeeper /usr/local/bin/
sudo chmod +x /usr/local/bin/gatekeeper

# Create data directory
sudo mkdir -p /var/lib/gatekeeper/{quarantine,logs}
sudo chmod 700 /var/lib/gatekeeper
```

### Verify Installation

```bash
gatekeeper
# Should display help message with component options
```

## 🎮 Usage

Gatekeeper runs as three separate processes. Each should be started in its own terminal or as a background service.

### Quick Start (3-Terminal Setup)

**Terminal 1 - Sentinel:**
```bash
# Run with all monitoring sources enabled
sudo ./gatekeeper sentinel --osquery --falco --suricata
```

**Terminal 2 - Arbiter:**
```bash
./gatekeeper arbiter
```

**Terminal 3 - Enforcer:**
```bash
sudo ./gatekeeper enforcer
```

### Production Deployment (systemd)

Create service files in `/etc/systemd/system/`:

**`/etc/systemd/system/gatekeeper-sentinel.service`:**
```ini
[Unit]
Description=Gatekeeper Sentinel (Observer)
After=network.target osqueryd.service falco.service suricata.service
Requires=osqueryd.service

[Service]
Type=simple
ExecStart=/usr/local/bin/gatekeeper sentinel --osquery --falco --suricata
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/gatekeeper-arbiter.service`:**
```ini
[Unit]
Description=Gatekeeper Arbiter (Analyzer)
After=gatekeeper-sentinel.service
Requires=gatekeeper-sentinel.service

[Service]
Type=simple
ExecStart=/usr/local/bin/gatekeeper arbiter
Restart=always
RestartSec=10
User=gatekeeper

[Install]
WantedBy=multi-user.target
```

**`/etc/systemd/system/gatekeeper-enforcer.service`:**
```ini
[Unit]
Description=Gatekeeper Enforcer (Executor)
After=gatekeeper-arbiter.service
Requires=gatekeeper-arbiter.service

[Service]
Type=simple
ExecStart=/usr/local/bin/gatekeeper enforcer
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
```

**Enable and start services:**
```bash
sudo systemctl daemon-reload
sudo systemctl enable gatekeeper-sentinel gatekeeper-arbiter gatekeeper-enforcer
sudo systemctl start gatekeeper-sentinel gatekeeper-arbiter gatekeeper-enforcer

# Check status
sudo systemctl status gatekeeper-*
```

## 📊 Monitoring and Logs

### Log Files

All logs are stored in `/var/lib/gatekeeper/`:

```
/var/lib/gatekeeper/
├── observations.log   # Raw observations from Sentinel
├── judgments.log      # Threat judgments from Arbiter  
├── audit.log          # Enforcement actions and results
└── quarantine/        # Quarantined files with timestamps
```

### Viewing Real-Time Activity

**Watch observations:**
```bash
tail -f /var/lib/gatekeeper/observations.log | jq .
```

**Watch judgments:**
```bash
tail -f /var/lib/gatekeeper/judgments.log | jq .
```

**Watch enforcement actions:**
```bash
tail -f /var/lib/gatekeeper/audit.log | jq .
```

### Example Log Entries

**Observation:**
```json
{
  "timestamp": "2024-02-14T10:15:30Z",
  "actor": "1234",
  "resource": "process",
  "action": "exec",
  "target": "/tmp/suspicious_binary",
  "source": "osquery",
  "persistence": false,
  "metadata": {
    "name": "suspicious_binary",
    "cmdline": "/tmp/suspicious_binary --attack",
    "uid": "0"
  }
}
```

**Judgment:**
```json
{
  "id": "judgment-1707905730123456789",
  "verdict": "quarantine_file",
  "target": "/tmp/suspicious_binary",
  "issued_at": "2024-02-14T10:15:35Z",
  "expires_at": "2024-02-14T10:20:35Z",
  "confidence": 0.85,
  "reasoning": "Suspicious binary created in temp directory",
  "evidence": [
    "Suspicious file created: /tmp/suspicious_binary",
    "libelfmaster score: 70.0",
    "Binary was stripped and reconstructed"
  ],
  "elf_forensics": {
    "path": "/tmp/suspicious_binary",
    "reconstructed": true,
    "stripped": true,
    "threat_score": 70.0
  }
}
```

## 🔒 Security Considerations

### Authority Tokens

Judgments are protected by HMAC-SHA256 signatures. The signing key is currently hardcoded:

```go
signingKey: []byte("gatekeeper-production-signing-key-change-this")
```

**⚠️ CRITICAL:** Change this key in production!

Update both the Arbiter and Enforcer signing keys:
```go
// In NewArbiter and NewEnforcer
signingKey: []byte("your-unique-production-key-here")
```

### Permissions

- **Sentinel:** Requires root for osquery, Falco, Suricata access
- **Arbiter:** Can run as unprivileged user
- **Enforcer:** Requires root for kill, iptables, file operations

### Judgment Expiration

Judgments expire after 5 minutes by default. Adjust in the Arbiter:

```go
ExpiresAt: time.Now().Add(5 * time.Minute)  // Change duration here
```

### Reversal Plans

All judgments include reversal plans for rollback:

```json
"reversal": {
  "undo_verdict": "restore_file",
  "target": "/tmp/suspicious_binary",
  "deadline": "2024-02-21T10:15:35Z"
}
```

## 🛠️ Configuration

### Sentinel Monitoring Options

Enable/disable monitoring sources via command-line flags:

```bash
# All sources
sudo ./gatekeeper sentinel --osquery --falco --suricata

# osquery only
sudo ./gatekeeper sentinel --osquery

# Falco and Suricata
sudo ./gatekeeper sentinel --falco --suricata
```

### Polling Intervals

Adjust monitoring frequency by modifying ticker durations:

**Sentinel (osquery):**
```go
ticker := time.NewTicker(10 * time.Second)  // Line 214
```

**Arbiter (analysis):**
```go
ticker := time.NewTicker(15 * time.Second)  // Line 854
```

**Enforcer (execution):**
```go
ticker := time.NewTicker(30 * time.Second)  // Line 1067
```

### Threat Scoring Thresholds

Adjust ELF forensics threat detection threshold:

```go
// In Arbiter's pattern matching (line 983)
if elfAnalysis.ThreatScore >= 40.0 {  // Adjust threshold here
    // Issue judgment
}
```

**Scoring breakdown:**
- Reconstructed binary: +40 points
- Stripped symbols: +20 points
- Few sections (<5): +10 points
- Maximum: 100 points

## 🔧 Customization

### Adding New Verdicts

1. **Define the verdict** in Arbiter's pattern matching:

```go
judgment := Judgment{
    Verdict: "custom_action",
    Target:  target,
    // ... other fields
}
```

2. **Implement the action** in Enforcer:

```go
func (e *Enforcer) enforceJudgment(judgment Judgment) error {
    switch judgment.Verdict {
    case "custom_action":
        err = e.executeCustomAction(judgment.Target)
    // ... other cases
    }
}

func (e *Enforcer) executeCustomAction(target string) error {
    // Implementation here
    return nil
}
```

### Adding Custom Threat Patterns

Add detection logic to `Arbiter.analyzeObservations()`:

```go
func (a *Arbiter) analyzeObservations(observations []Observation) []Judgment {
    var judgments []Judgment
    
    for _, obs := range observations {
        // Your custom pattern
        if obs.Action == "custom_threat_indicator" {
            judgment := Judgment{
                Verdict:    "custom_response",
                Target:     obs.Target,
                Confidence: 0.75,
                Evidence:   []string{"Custom threat detected"},
                // ... other fields
            }
            judgments = append(judgments, judgment)
        }
    }
    
    return judgments
}
```

## 📈 Performance Tuning

### Resource Usage

**Sentinel:**
- CPU: Low-moderate (depends on osquery queries)
- Memory: ~50-100MB
- Disk I/O: Moderate (log writes)

**Arbiter:**
- CPU: Moderate (libelfmaster analysis)
- Memory: ~30-50MB
- Disk I/O: Light

**Enforcer:**
- CPU: Light
- Memory: ~20-30MB  
- Disk I/O: Light

### Optimization Tips

1. **Reduce osquery query frequency** for lower CPU usage
2. **Filter observations early** to reduce Arbiter load
3. **Increase judgment expiration** to reduce Enforcer overhead
4. **Use log rotation** to prevent disk filling:

```bash
# Add to /etc/logrotate.d/gatekeeper
/var/lib/gatekeeper/*.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0600 root root
}
```

## 🐛 Troubleshooting

### Common Issues

**"osquery error: executable file not found"**
- Install osquery: `sudo apt-get install osquery`
- Verify with: `which osqueryi`

**"Failed to open Falco stream"**
- Ensure Falco is running: `sudo systemctl status falco`
- Check permissions on `/var/run/falco/falco.sock`

**"Permission denied" on enforcement**
- Run Enforcer as root: `sudo ./gatekeeper enforcer`
- Check iptables capabilities: `sudo iptables -L`

**Binary forensics not working**
- Verify libelfmaster installation: `ldconfig -p | grep libelfmaster`
- Rebuild with CGO: `CGO_ENABLED=1 go build gatekeeper.go`

### Debug Mode

Add verbose logging to components:

```go
// At the start of each component's Run() method
log.SetFlags(log.LstdFlags | log.Lshortfile)
```

### Testing Without Root

For development/testing without root:

1. Run Sentinel without osquery/Falco/Suricata
2. Manually create test observations in `observations.log`
3. Comment out enforcement actions in Enforcer

## 🤝 Contributing

Contributions are welcome! Areas for improvement:

- [ ] Additional detection patterns (cryptominers, ransomware)
- [ ] Machine learning threat scoring
- [ ] Web dashboard for monitoring
- [ ] Alert notifications (email, Slack, PagerDuty)
- [ ] Cloud-native deployment (Kubernetes)
- [ ] Windows support
- [ ] SIEM integration (Splunk, ELK)

## 📄 License

[Your chosen license here]

## 🙏 Acknowledgments

Built with these excellent security tools:
- [osquery](https://osquery.io) - SQL-powered OS instrumentation
- [Falco](https://falco.org) - Runtime security and threat detection
- [Suricata](https://suricata.io) - Network IDS/IPS
- [libelfmaster](https://github.com/elfmaster/libelfmaster) - ELF binary forensics

## 📞 Support

- Issues: [GitHub Issues](https://github.com/yourusername/gatekeeper/issues)
- Discussions: [GitHub Discussions](https://github.com/yourusername/gatekeeper/discussions)
- Security: security@example.com

---

**⚠️ Warning:** This is an autonomous security system that will actively modify your system (kill processes, block IPs, quarantine files). Always test in a non-production environment first and review all judgments before deploying.

**Version:** 2.0.0  
**Last Updated:** February 2024
