/*
 * GATEKEEPER - Autonomous Security Response System
 * "Who watches the watchers? We do."
 * 
 * Enhanced with:
 * - osquery: OS instrumentation via SQL
 * - Falco: Runtime security (eBPF syscall monitoring)
 * - Suricata: Network IDS/IPS
 * - libelfmaster: Binary forensics
 * 
 * Three-component architecture:
 * 1. SENTINEL  - Multi-source observation (osquery, Falco, Suricata)
 * 2. ARBITER   - Threat analysis (libelfmaster, pattern matching)
 * 3. ENFORCER  - Response execution with audit trail
 */

package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

/*
#cgo LDFLAGS: -lelfmaster
#include <libelfmaster.h>
#include <stdlib.h>

// Wrapper for libelfmaster binary analysis
typedef struct {
    char path[256];
    int reconstructed;
    int stripped;
    int packed;
    int suspicious_perms;
    int section_count;
    float threat_score;
} elf_analysis_result;

int analyze_elf_binary(const char *path, elf_analysis_result *result) {
    elfobj_t obj;
    
    strncpy(result->path, path, sizeof(result->path) - 1);
    result->reconstructed = 0;
    result->stripped = 0;
    result->packed = 0;
    result->suspicious_perms = 0;
    result->section_count = 0;
    result->threat_score = 0.0;
    
    if (elf_open_object(path, &obj, 
        ELF_LOAD_F_FORENSICS | ELF_LOAD_F_STRICT, ELF_ARCH_ALL) != ELF_ERROR_OK) {
        return -1;
    }
    
    // Check if forensic reconstruction was needed
    if (obj.flags & ELF_FORENSICS_F_USED) {
        result->reconstructed = 1;
        result->threat_score += 40.0;
    }
    
    // Check if stripped
    if (obj.flags & ELF_SYMTAB_F_STRIPPED) {
        result->stripped = 1;
        result->threat_score += 20.0;
    }
    
    // Get section count
    if (obj.shdr != NULL) {
        result->section_count = obj.ehdr64.e_shnum;
        if (result->section_count < 5) {
            result->threat_score += 10.0;
        }
    }
    
    // TODO: Check for packed/encrypted sections (entropy analysis)
    // TODO: Check for RWX segments
    
    if (result->threat_score > 100.0) {
        result->threat_score = 100.0;
    }
    
    elf_close_object(&obj);
    return 0;
}
*/
import "C"
import "unsafe"

const (
	VERSION = "2.0.0"
	BANNER  = `
╔════════════════════════════════════════╗
║          GATEKEEPER v%s           ║
║   Autonomous Security Response         ║
║   "Who watches the watchers? We do."   ║
║                                        ║
║   Enhanced with:                       ║
║   • osquery (OS instrumentation)       ║
║   • Falco (Runtime security)           ║
║   • Suricata (Network IDS/IPS)         ║
║   • libelfmaster (Binary forensics)    ║
╚════════════════════════════════════════╝
`
)

// ============================================================================
// SHARED: DATA STRUCTURES
// ============================================================================

// Observation: What Sentinel emits
type Observation struct {
	Timestamp   time.Time         `json:"timestamp"`
	Actor       string            `json:"actor"`
	Resource    string            `json:"resource"`
	Action      string            `json:"action"`
	Target      string            `json:"target"`
	Scope       string            `json:"scope"`
	Persistence bool              `json:"persistence"`
	Source      string            `json:"source"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Judgment: What Arbiter emits
type Judgment struct {
	ID           string                 `json:"id"`
	Verdict      string                 `json:"verdict"`
	Target       string                 `json:"target"`
	Params       map[string]string      `json:"params"`
	IssuedAt     time.Time              `json:"issued_at"`
	ExpiresAt    time.Time              `json:"expires_at"`
	Authority    AuthorityToken         `json:"authority"`
	Reversal     *ReversalPlan          `json:"reversal"`
	Evidence     []string               `json:"evidence"`
	Confidence   float64                `json:"confidence"`
	Reasoning    string                 `json:"reasoning"`
	ELFForensics *ELFForensicResult     `json:"elf_forensics,omitempty"`
}

type AuthorityToken struct {
	Permits   []string `json:"permits"`
	Scope     string   `json:"scope"`
	Issuer    string   `json:"issuer"`
	Nonce     string   `json:"nonce"`
	Signature string   `json:"signature"`
}

type ReversalPlan struct {
	UndoVerdict string            `json:"undo_verdict"`
	Target      string            `json:"target"`
	Deadline    time.Time         `json:"deadline"`
	Params      map[string]string `json:"params"`
}

type ELFForensicResult struct {
	Path            string  `json:"path"`
	Reconstructed   bool    `json:"reconstructed"`
	Stripped        bool    `json:"stripped"`
	Packed          bool    `json:"packed"`
	SuspiciousPerms bool    `json:"suspicious_perms"`
	SectionCount    int     `json:"section_count"`
	ThreatScore     float64 `json:"threat_score"`
	Reasoning       string  `json:"reasoning"`
}

// ============================================================================
// COMPONENT 1: SENTINEL (Multi-Source Observer)
// ============================================================================

type Sentinel struct {
	observationLog string
	hostname       string
	osqueryEnabled bool
	falcoEnabled   bool
	suricataEnabled bool
}

func NewSentinel(logPath string, osquery, falco, suricata bool) *Sentinel {
	hostname, _ := os.Hostname()
	return &Sentinel{
		observationLog:  logPath,
		hostname:        hostname,
		osqueryEnabled:  osquery,
		falcoEnabled:    falco,
		suricataEnabled: suricata,
	}
}

// ============================================================================
// OSQUERY INTEGRATION
// ============================================================================

type OsqueryProcess struct {
	PID     string `json:"pid"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Cmdline string `json:"cmdline"`
	UID     string `json:"uid"`
}

func (s *Sentinel) MonitorOsquery() error {
	log.Println("📊 Sentinel: Starting osquery monitoring...")
	
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	
	seenPIDs := make(map[string]bool)
	
	for range ticker.C {
		// Query osquery for processes
		cmd := exec.Command("osqueryi", "--json",
			"SELECT pid, name, path, cmdline, uid FROM processes WHERE start_time > (strftime('%s', 'now') - 600)")
		
		output, err := cmd.Output()
		if err != nil {
			log.Printf("osquery error: %v", err)
			continue
		}
		
		var processes []OsqueryProcess
		if err := json.Unmarshal(output, &processes); err != nil {
			continue
		}
		
		for _, proc := range processes {
			if !seenPIDs[proc.PID] {
				seenPIDs[proc.PID] = true
				
				obs := Observation{
					Timestamp: time.Now(),
					Actor:     proc.PID,
					Resource:  "process",
					Action:    "exec",
					Target:    proc.Path,
					Source:    "osquery",
					Metadata: map[string]string{
						"name":    proc.Name,
						"cmdline": proc.Cmdline,
						"uid":     proc.UID,
					},
				}
				
				s.emitObservation(obs)
			}
		}
		
		// Also query for suspicious file activity
		s.queryOsquerySuspiciousFiles()
		
		// Query for network connections
		s.queryOsqueryNetworkConnections()
	}
	
	return nil
}

func (s *Sentinel) queryOsquerySuspiciousFiles() {
	// Look for newly created files in sensitive directories
	cmd := exec.Command("osqueryi", "--json",
		"SELECT path, size, uid, ctime FROM file WHERE directory IN ('/tmp', '/var/tmp', '/dev/shm') AND ctime > (strftime('%s', 'now') - 600)")
	
	output, err := cmd.Output()
	if err != nil {
		return
	}
	
	var files []map[string]interface{}
	if err := json.Unmarshal(output, &files); err != nil {
		return
	}
	
	for _, file := range files {
		obs := Observation{
			Timestamp: time.Now(),
			Actor:     fmt.Sprintf("%v", file["uid"]),
			Resource:  "file",
			Action:    "created",
			Target:    fmt.Sprintf("%v", file["path"]),
			Source:    "osquery",
			Metadata: map[string]string{
				"size":  fmt.Sprintf("%v", file["size"]),
				"ctime": fmt.Sprintf("%v", file["ctime"]),
			},
		}
		
		s.emitObservation(obs)
	}
}

func (s *Sentinel) queryOsqueryNetworkConnections() {
	// Monitor for suspicious network connections
	cmd := exec.Command("osqueryi", "--json",
		"SELECT pid, remote_address, remote_port, state FROM process_open_sockets WHERE remote_address != '' AND remote_address NOT LIKE '127.%'")
	
	output, err := cmd.Output()
	if err != nil {
		return
	}
	
	var connections []map[string]interface{}
	if err := json.Unmarshal(output, &connections); err != nil {
		return
	}
	
	for _, conn := range connections {
		obs := Observation{
			Timestamp: time.Now(),
			Actor:     fmt.Sprintf("%v", conn["pid"]),
			Resource:  "network",
			Action:    "connect",
			Target:    fmt.Sprintf("%v:%v", conn["remote_address"], conn["remote_port"]),
			Source:    "osquery",
			Metadata: map[string]string{
				"state": fmt.Sprintf("%v", conn["state"]),
			},
		}
		
		s.emitObservation(obs)
	}
}

// ============================================================================
// FALCO INTEGRATION
// ============================================================================

type FalcoAlert struct {
	Time     time.Time         `json:"time"`
	Rule     string            `json:"rule"`
	Output   string            `json:"output"`
	Priority string            `json:"priority"`
	Source   string            `json:"source"`
	Fields   map[string]string `json:"output_fields"`
}

func (s *Sentinel) MonitorFalco() error {
	log.Println("🛡️  Sentinel: Starting Falco monitoring...")
	
	// Tail Falco's JSON log output
	falcoLog := "/var/log/falco/events.json"
	
	cmd := exec.Command("tail", "-f", "-n", "0", falcoLog)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	
	if err := cmd.Start(); err != nil {
		return err
	}
	
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		var alert FalcoAlert
		if err := json.Unmarshal(scanner.Bytes(), &alert); err != nil {
			continue
		}
		
		// Convert Falco alert to Observation
		obs := Observation{
			Timestamp: alert.Time,
			Actor:     alert.Fields["proc.name"],
			Resource:  "syscall",
			Action:    alert.Rule,
			Target:    alert.Output,
			Source:    "falco",
			Metadata: map[string]string{
				"priority":  alert.Priority,
				"container": alert.Fields["container.id"],
				"user":      alert.Fields["user.name"],
			},
		}
		
		s.emitObservation(obs)
	}
	
	return cmd.Wait()
}

// ============================================================================
// SURICATA INTEGRATION
// ============================================================================

type SuricataAlert struct {
	Timestamp   string `json:"timestamp"`
	AlertAction string `json:"alert.action"`
	AlertSignature string `json:"alert.signature"`
	AlertCategory string `json:"alert.category"`
	SrcIP       string `json:"src_ip"`
	SrcPort     int    `json:"src_port"`
	DestIP      string `json:"dest_ip"`
	DestPort    int    `json:"dest_port"`
	Proto       string `json:"proto"`
}

func (s *Sentinel) MonitorSuricata() error {
	log.Println("🌐 Sentinel: Starting Suricata monitoring...")
	
	// Tail Suricata's EVE.json log
	suricataLog := "/var/log/suricata/eve.json"
	
	cmd := exec.Command("tail", "-f", "-n", "0", suricataLog)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	
	if err := cmd.Start(); err != nil {
		return err
	}
	
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		
		// Suricata EVE JSON has an "event_type" field
		var event map[string]interface{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			continue
		}
		
		// Only process alerts
		if event["event_type"] != "alert" {
			continue
		}
		
		var alert SuricataAlert
		if err := json.Unmarshal([]byte(line), &alert); err != nil {
			continue
		}
		
		obs := Observation{
			Timestamp: time.Now(),
			Actor:     alert.SrcIP,
			Resource:  "network",
			Action:    "alert",
			Target:    fmt.Sprintf("%s:%d", alert.DestIP, alert.DestPort),
			Source:    "suricata",
			Metadata: map[string]string{
				"signature": alert.AlertSignature,
				"category":  alert.AlertCategory,
				"proto":     alert.Proto,
				"src_port":  fmt.Sprintf("%d", alert.SrcPort),
			},
		}
		
		s.emitObservation(obs)
	}
	
	return cmd.Wait()
}

// ============================================================================
// FALLBACK: Basic Monitoring (when tools aren't available)
// ============================================================================

func (s *Sentinel) MonitorBasic() error {
	log.Println("👁️  Sentinel: Starting basic monitoring (ps/ls polling)...")
	log.Println("⚠️  Consider installing osquery/Falco/Suricata for better coverage")
	
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	
	seenPIDs := make(map[string]bool)
	
	for range ticker.C {
		// Basic process monitoring
		cmd := exec.Command("ps", "aux")
		output, err := cmd.Output()
		if err != nil {
			continue
		}
		
		lines := strings.Split(string(output), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 11 {
				continue
			}
			
			pid := fields[1]
			cmdline := strings.Join(fields[10:], " ")
			
			if !seenPIDs[pid] {
				seenPIDs[pid] = true
				
				obs := Observation{
					Timestamp: time.Now(),
					Actor:     pid,
					Resource:  "process",
					Action:    "exists",
					Target:    cmdline,
					Source:    "basic_ps",
				}
				
				s.emitObservation(obs)
			}
		}
	}
	
	return nil
}

func (s *Sentinel) emitObservation(obs Observation) error {
	f, err := os.OpenFile(s.observationLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	
	enc := json.NewEncoder(f)
	return enc.Encode(obs)
}

func (s *Sentinel) Run() error {
	fmt.Printf(BANNER, VERSION)
	log.Println("║       SENTINEL MODE: Multi-Source Watch    ║")
	log.Println("╚════════════════════════════════════════════╝")
	
	errChan := make(chan error, 4)
	
	// Start enabled monitors
	if s.osqueryEnabled {
		if s.checkToolAvailable("osqueryi") {
			go func() { errChan <- s.MonitorOsquery() }()
		} else {
			log.Println("⚠️  osquery not found, skipping osquery monitoring")
		}
	}
	
	if s.falcoEnabled {
		if s.checkToolAvailable("falco") {
			go func() { errChan <- s.MonitorFalco() }()
		} else {
			log.Println("⚠️  Falco not found, skipping Falco monitoring")
		}
	}
	
	if s.suricataEnabled {
		suricataLog := "/var/log/suricata/eve.json"
		if _, err := os.Stat(suricataLog); err == nil {
			go func() { errChan <- s.MonitorSuricata() }()
		} else {
			log.Println("⚠️  Suricata log not found, skipping Suricata monitoring")
		}
	}
	
	// Always run basic monitoring as fallback
	go func() { errChan <- s.MonitorBasic() }()
	
	return <-errChan
}

func (s *Sentinel) checkToolAvailable(tool string) bool {
	_, err := exec.LookPath(tool)
	return err == nil
}

// ============================================================================
// COMPONENT 2: ARBITER (Enhanced Analyzer with libelfmaster)
// ============================================================================

type Arbiter struct {
	observationLog string
	judgmentLog    string
	windowSize     time.Duration
	signingKey     []byte
}

func NewArbiter(observationLog, judgmentLog string) *Arbiter {
	return &Arbiter{
		observationLog: observationLog,
		judgmentLog:    judgmentLog,
		windowSize:     5 * time.Minute,
		signingKey:     []byte("gatekeeper-production-signing-key-change-this"),
	}
}

// ============================================================================
// LIBELFMASTER INTEGRATION
// ============================================================================

func (a *Arbiter) analyzeBinaryWithLibElfMaster(path string) (*ELFForensicResult, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	
	var result C.elf_analysis_result
	
	ret := C.analyze_elf_binary(cPath, &result)
	if ret != 0 {
		return nil, fmt.Errorf("libelfmaster analysis failed for %s", path)
	}
	
	forensics := &ELFForensicResult{
		Path:            C.GoString(&result.path[0]),
		Reconstructed:   result.reconstructed != 0,
		Stripped:        result.stripped != 0,
		Packed:          result.packed != 0,
		SuspiciousPerms: result.suspicious_perms != 0,
		SectionCount:    int(result.section_count),
		ThreatScore:     float64(result.threat_score),
	}
	
	// Build reasoning
	var reasons []string
	if forensics.Reconstructed {
		reasons = append(reasons, "libelfmaster reconstructed corrupted headers (evasion attempt)")
	}
	if forensics.Stripped {
		reasons = append(reasons, "symbol table stripped (common malware technique)")
	}
	if forensics.Packed {
		reasons = append(reasons, "high entropy sections (packed/encrypted)")
	}
	if forensics.SuspiciousPerms {
		reasons = append(reasons, "RWX memory segments (code injection risk)")
	}
	if forensics.SectionCount < 5 {
		reasons = append(reasons, fmt.Sprintf("minimal section count (%d sections)", forensics.SectionCount))
	}
	
	if len(reasons) > 0 {
		forensics.Reasoning = strings.Join(reasons, "; ")
	} else {
		forensics.Reasoning = "Binary appears legitimate"
	}
	
	return forensics, nil
}

func (a *Arbiter) Run() error {
	fmt.Printf(BANNER, VERSION)
	log.Println("║       ARBITER MODE: Enhanced Analysis      ║")
	log.Println("╚════════════════════════════════════════════╝")
	
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	
	for range ticker.C {
		observations, err := a.readRecentObservations()
		if err != nil {
			log.Printf("Error reading observations: %v", err)
			continue
		}
		
		if len(observations) == 0 {
			continue
		}
		
		log.Printf("🔍 Arbiter analyzing %d observations...", len(observations))
		
		judgments := a.detectThreats(observations)
		
		if len(judgments) > 0 {
			log.Printf("⚖️  Arbiter issued %d judgments", len(judgments))
			
			for _, judgment := range judgments {
				if err := a.emitJudgment(judgment); err != nil {
					log.Printf("Error emitting judgment: %v", err)
				} else {
					log.Printf("  → %s: %s (confidence: %.0f%%)", 
						judgment.Verdict, judgment.Target, judgment.Confidence*100)
				}
			}
		}
	}
	
	return nil
}

func (a *Arbiter) readRecentObservations() ([]Observation, error) {
	file, err := os.Open(a.observationLog)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	
	cutoff := time.Now().Add(-a.windowSize)
	var observations []Observation
	
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var obs Observation
		if err := json.Unmarshal(scanner.Bytes(), &obs); err != nil {
			continue
		}
		
		if obs.Timestamp.After(cutoff) {
			observations = append(observations, obs)
		}
	}
	
	return observations, nil
}

func (a *Arbiter) detectThreats(observations []Observation) []Judgment {
	var judgments []Judgment
	
	// Pattern 1: Known cryptominers (from any source)
	judgments = append(judgments, a.detectCryptominers(observations)...)
	
	// Pattern 2: Malicious binaries via libelfmaster
	judgments = append(judgments, a.detectMaliciousBinaries(observations)...)
	
	// Pattern 3: Falco runtime alerts
	judgments = append(judgments, a.detectFalcoThreats(observations)...)
	
	// Pattern 4: Suricata network threats
	judgments = append(judgments, a.detectNetworkThreats(observations)...)
	
	// Pattern 5: Suspicious file creation
	judgments = append(judgments, a.detectSuspiciousFiles(observations)...)
	
	return judgments
}

func (a *Arbiter) detectCryptominers(observations []Observation) []Judgment {
	var judgments []Judgment
	
	maliciousNames := []string{
		"xmrig", "minerd", "cryptominer", "cpuminer",
		"ethminer", "ccminer", "claymore", "t-rex",
	}
	
	for _, obs := range observations {
		if obs.Resource != "process" {
			continue
		}
		
		target := strings.ToLower(obs.Target)
		cmdline := strings.ToLower(obs.Metadata["cmdline"])
		
		for _, name := range maliciousNames {
			if strings.Contains(target, name) || strings.Contains(cmdline, name) {
				judgment := Judgment{
					ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()),
					Verdict:  "kill_process",
					Target:   obs.Actor,
					Params:   map[string]string{"pid": obs.Actor, "cmdline": obs.Target},
					IssuedAt: time.Now(),
					ExpiresAt: time.Now().Add(5 * time.Minute),
					Evidence: []string{
						fmt.Sprintf("Process matches cryptominer pattern: %s", name),
						fmt.Sprintf("Detected by: %s", obs.Source),
						fmt.Sprintf("Command: %s", obs.Target),
					},
					Confidence: 0.95,
					Reasoning:  fmt.Sprintf("Known cryptomining software detected: %s", name),
					Authority:  a.issueAuthority("kill_process"),
					Reversal: &ReversalPlan{
						UndoVerdict: "restart_process",
						Target:      obs.Actor,
						Deadline:    time.Now().Add(1 * time.Hour),
					},
				}
				
				judgments = append(judgments, judgment)
				break
			}
		}
	}
	
	return judgments
}

func (a *Arbiter) detectMaliciousBinaries(observations []Observation) []Judgment {
	var judgments []Judgment
	
	for _, obs := range observations {
		if obs.Resource != "process" || obs.Action != "exec" {
			continue
		}
		
		binaryPath := obs.Target
		if binaryPath == "" || !strings.HasPrefix(binaryPath, "/") {
			continue
		}
		
		// Analyze with libelfmaster
		elfAnalysis, err := a.analyzeBinaryWithLibElfMaster(binaryPath)
		if err != nil {
			continue
		}
		
		// High threat score = malicious
		if elfAnalysis.ThreatScore >= 60.0 {
			judgment := Judgment{
				ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()),
				Verdict:  "quarantine_file",
				Target:   binaryPath,
				Params:   map[string]string{"pid": obs.Actor, "path": binaryPath},
				IssuedAt: time.Now(),
				ExpiresAt: time.Now().Add(5 * time.Minute),
				Evidence: []string{
					fmt.Sprintf("libelfmaster threat score: %.1f/100", elfAnalysis.ThreatScore),
					elfAnalysis.Reasoning,
					fmt.Sprintf("Detected by: %s", obs.Source),
				},
				Confidence:   elfAnalysis.ThreatScore / 100.0,
				Reasoning:    fmt.Sprintf("Binary forensics indicate malicious characteristics: %s", elfAnalysis.Reasoning),
				Authority:    a.issueAuthority("quarantine_file"),
				ELFForensics: elfAnalysis,
				Reversal: &ReversalPlan{
					UndoVerdict: "restore_file",
					Target:      binaryPath,
					Deadline:    time.Now().Add(7 * 24 * time.Hour),
				},
			}
			
			// Also kill the process
			killJudgment := Judgment{
				ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()+1),
				Verdict:  "kill_process",
				Target:   obs.Actor,
				Params:   map[string]string{"pid": obs.Actor},
				IssuedAt: time.Now(),
				ExpiresAt: time.Now().Add(5 * time.Minute),
				Evidence: []string{
					fmt.Sprintf("Process executing malicious binary: %s", binaryPath),
					fmt.Sprintf("libelfmaster score: %.1f", elfAnalysis.ThreatScore),
				},
				Confidence: elfAnalysis.ThreatScore / 100.0,
				Reasoning:  "Terminating process executing malicious binary",
				Authority:  a.issueAuthority("kill_process"),
				Reversal: &ReversalPlan{
					UndoVerdict: "restart_process",
					Target:      obs.Actor,
					Deadline:    time.Now().Add(1 * time.Hour),
				},
			}
			
			judgments = append(judgments, judgment, killJudgment)
		}
	}
	
	return judgments
}

func (a *Arbiter) detectFalcoThreats(observations []Observation) []Judgment {
	var judgments []Judgment
	
	for _, obs := range observations {
		if obs.Source != "falco" {
			continue
		}
		
		// Falco already did the heavy lifting - trust its rules
		priority := obs.Metadata["priority"]
		
		var confidence float64
		var verdict string
		
		switch strings.ToLower(priority) {
		case "emergency", "alert", "critical":
			confidence = 0.95
			verdict = "kill_process"
		case "error", "warning":
			confidence = 0.75
			verdict = "kill_process"
		default:
			continue // Ignore low-priority Falco alerts
		}
		
		judgment := Judgment{
			ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()),
			Verdict:  verdict,
			Target:   obs.Actor,
			Params:   map[string]string{"process": obs.Actor},
			IssuedAt: time.Now(),
			ExpiresAt: time.Now().Add(5 * time.Minute),
			Evidence: []string{
				fmt.Sprintf("Falco runtime alert: %s", obs.Action),
				fmt.Sprintf("Priority: %s", priority),
				fmt.Sprintf("Details: %s", obs.Target),
			},
			Confidence: confidence,
			Reasoning:  fmt.Sprintf("Falco detected runtime threat: %s", obs.Action),
			Authority:  a.issueAuthority(verdict),
			Reversal: &ReversalPlan{
				UndoVerdict: "restart_process",
				Target:      obs.Actor,
				Deadline:    time.Now().Add(30 * time.Minute),
			},
		}
		
		judgments = append(judgments, judgment)
	}
	
	return judgments
}

func (a *Arbiter) detectNetworkThreats(observations []Observation) []Judgment {
	var judgments []Judgment
	
	for _, obs := range observations {
		if obs.Source != "suricata" {
			continue
		}
		
		// Extract IP from actor (Suricata puts source IP here)
		srcIP := obs.Actor
		signature := obs.Metadata["signature"]
		category := obs.Metadata["category"]
		
		// Determine verdict based on category
		var verdict string
		var confidence float64
		
		categoryLower := strings.ToLower(category)
		if strings.Contains(categoryLower, "scan") || 
		   strings.Contains(categoryLower, "brute") ||
		   strings.Contains(categoryLower, "exploit") {
			verdict = "block_ip"
			confidence = 0.85
		} else {
			continue // Don't act on informational alerts
		}
		
		judgment := Judgment{
			ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()),
			Verdict:  verdict,
			Target:   srcIP,
			Params:   map[string]string{"ip": srcIP},
			IssuedAt: time.Now(),
			ExpiresAt: time.Now().Add(5 * time.Minute),
			Evidence: []string{
				fmt.Sprintf("Suricata detected: %s", signature),
				fmt.Sprintf("Category: %s", category),
				fmt.Sprintf("Source IP: %s", srcIP),
			},
			Confidence: confidence,
			Reasoning:  fmt.Sprintf("Network threat detected: %s", signature),
			Authority:  a.issueAuthority(verdict),
			Reversal: &ReversalPlan{
				UndoVerdict: "unblock_ip",
				Target:      srcIP,
				Deadline:    time.Now().Add(24 * time.Hour),
			},
		}
		
		judgments = append(judgments, judgment)
	}
	
	return judgments
}

func (a *Arbiter) detectSuspiciousFiles(observations []Observation) []Judgment {
	var judgments []Judgment
	
	suspiciousDirs := []string{"/tmp", "/var/tmp", "/dev/shm"}
	
	for _, obs := range observations {
		if obs.Resource != "file" || obs.Action != "created" {
			continue
		}
		
		path := obs.Target
		isSuspicious := false
		
		for _, dir := range suspiciousDirs {
			if strings.HasPrefix(path, dir) && filepath.Ext(path) == "" {
				isSuspicious = true
				break
			}
		}
		
		if !isSuspicious {
			continue
		}
		
		// Check if it's an ELF binary
		if _, err := os.Stat(path); err == nil {
			elfAnalysis, err := a.analyzeBinaryWithLibElfMaster(path)
			if err == nil && elfAnalysis.ThreatScore >= 40.0 {
				judgment := Judgment{
					ID:       fmt.Sprintf("judgment-%d", time.Now().UnixNano()),
					Verdict:  "quarantine_file",
					Target:   path,
					Params:   map[string]string{"path": path},
					IssuedAt: time.Now(),
					ExpiresAt: time.Now().Add(5 * time.Minute),
					Evidence: []string{
						fmt.Sprintf("Suspicious file created: %s", path),
						fmt.Sprintf("libelfmaster score: %.1f", elfAnalysis.ThreatScore),
						elfAnalysis.Reasoning,
					},
					Confidence:   elfAnalysis.ThreatScore / 100.0,
					Reasoning:    "Suspicious binary created in temp directory",
					Authority:    a.issueAuthority("quarantine_file"),
					ELFForensics: elfAnalysis,
					Reversal: &ReversalPlan{
						UndoVerdict: "restore_file",
						Target:      path,
						Deadline:    time.Now().Add(7 * 24 * time.Hour),
					},
				}
				
				judgments = append(judgments, judgment)
			}
		}
	}
	
	return judgments
}

func (a *Arbiter) issueAuthority(verdict string) AuthorityToken {
	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	
	token := AuthorityToken{
		Permits: []string{verdict},
		Scope:   "local",
		Issuer:  "gatekeeper-arbiter",
		Nonce:   nonce,
	}
	
	data := fmt.Sprintf("%s:%s:%s:%s", verdict, token.Scope, token.Issuer, nonce)
	h := hmac.New(sha256.New, a.signingKey)
	h.Write([]byte(data))
	token.Signature = hex.EncodeToString(h.Sum(nil))
	
	return token
}

func (a *Arbiter) emitJudgment(judgment Judgment) error {
	f, err := os.OpenFile(a.judgmentLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	
	enc := json.NewEncoder(f)
	return enc.Encode(judgment)
}

// ============================================================================
// COMPONENT 3: ENFORCER (Unchanged - validates & executes)
// ============================================================================

type Enforcer struct {
	judgmentLog string
	auditLog    string
	signingKey  []byte
}

func NewEnforcer(judgmentLog, auditLog string) *Enforcer {
	return &Enforcer{
		judgmentLog: judgmentLog,
		auditLog:    auditLog,
		signingKey:  []byte("gatekeeper-production-signing-key-change-this"),
	}
}

func (e *Enforcer) Run() error {
	fmt.Printf(BANNER, VERSION)
	log.Println("║       ENFORCER MODE: Executing             ║")
	log.Println("╚════════════════════════════════════════════╝")
	
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	
	enforcedJudgments := make(map[string]bool)
	
	for range ticker.C {
		judgments, err := e.readPendingJudgments()
		if err != nil {
			log.Printf("Error reading judgments: %v", err)
			continue
		}
		
		for _, judgment := range judgments {
			if enforcedJudgments[judgment.ID] {
				continue
			}
			
			log.Printf("⚡ Enforcing: %s on %s (confidence: %.0f%%)", 
				judgment.Verdict, judgment.Target, judgment.Confidence*100)
			
			if err := e.enforceJudgment(judgment); err != nil {
				log.Printf("❌ Failed: %v", err)
			} else {
				log.Printf("✅ Success")
				enforcedJudgments[judgment.ID] = true
			}
		}
	}
	
	return nil
}

func (e *Enforcer) readPendingJudgments() ([]Judgment, error) {
	file, err := os.Open(e.judgmentLog)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	
	var judgments []Judgment
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var j Judgment
		if err := json.Unmarshal(scanner.Bytes(), &j); err != nil {
			continue
		}
		
		if time.Now().Before(j.ExpiresAt) {
			judgments = append(judgments, j)
		}
	}
	
	return judgments, nil
}

func (e *Enforcer) enforceJudgment(judgment Judgment) error {
	if !e.validateAuthority(judgment) {
		return fmt.Errorf("invalid authority token")
	}
	
	if time.Now().After(judgment.ExpiresAt) {
		return fmt.Errorf("judgment expired")
	}
	
	var err error
	switch judgment.Verdict {
	case "kill_process":
		err = e.killProcess(judgment.Target)
	case "quarantine_file":
		err = e.quarantineFile(judgment.Target)
	case "block_ip":
		err = e.blockIP(judgment.Target)
	default:
		err = fmt.Errorf("unknown verdict: %s", judgment.Verdict)
	}
	
	e.audit(judgment, err)
	return err
}

func (e *Enforcer) validateAuthority(judgment Judgment) bool {
	data := fmt.Sprintf("%s:%s:%s:%s",
		judgment.Authority.Permits[0],
		judgment.Authority.Scope,
		judgment.Authority.Issuer,
		judgment.Authority.Nonce)
	
	h := hmac.New(sha256.New, e.signingKey)
	h.Write([]byte(data))
	expectedSig := hex.EncodeToString(h.Sum(nil))
	
	return expectedSig == judgment.Authority.Signature
}

func (e *Enforcer) killProcess(pid string) error {
	cmd := exec.Command("kill", "-9", pid)
	return cmd.Run()
}

func (e *Enforcer) quarantineFile(path string) error {
	quarantineDir := "/var/lib/gatekeeper/quarantine"
	os.MkdirAll(quarantineDir, 0700)
	
	timestamp := time.Now().Format("20060102-150405")
	dest := filepath.Join(quarantineDir, fmt.Sprintf("%s-%s", timestamp, filepath.Base(path)))
	
	return os.Rename(path, dest)
}

func (e *Enforcer) blockIP(ip string) error {
	cmd := exec.Command("iptables", "-A", "INPUT", "-s", ip, "-j", "DROP")
	return cmd.Run()
}

func (e *Enforcer) audit(judgment Judgment, execErr error) error {
	f, err := os.OpenFile(e.auditLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	
	result := "success"
	if execErr != nil {
		result = execErr.Error()
	}
	
	entry := map[string]interface{}{
		"timestamp":   time.Now(),
		"judgment_id": judgment.ID,
		"verdict":     judgment.Verdict,
		"target":      judgment.Target,
		"result":      result,
		"evidence":    judgment.Evidence,
		"confidence":  judgment.Confidence,
	}
	
	if judgment.ELFForensics != nil {
		entry["elf_forensics"] = judgment.ELFForensics
	}
	
	enc := json.NewEncoder(f)
	return enc.Encode(entry)
}

// ============================================================================
// MAIN
// ============================================================================

func main() {
	if len(os.Args) < 2 {
		fmt.Println("GATEKEEPER v2.0 - Autonomous Security Response System")
		fmt.Println("\nComponents:")
		fmt.Println("  sentinel   - Multi-source observation (osquery/Falco/Suricata)")
		fmt.Println("  arbiter    - Threat analysis (libelfmaster integration)")
		fmt.Println("  enforcer   - Response execution with audit")
		fmt.Println("\nUsage:")
		fmt.Println("  gatekeeper sentinel [--osquery] [--falco] [--suricata]")
		fmt.Println("  gatekeeper arbiter")
		fmt.Println("  gatekeeper enforcer")
		fmt.Println("\nExample:")
		fmt.Println("  sudo ./gatekeeper sentinel --osquery --falco --suricata &")
		fmt.Println("  ./gatekeeper arbiter &")
		fmt.Println("  sudo ./gatekeeper enforcer &")
		os.Exit(1)
	}
	
	baseDir := "/var/lib/gatekeeper"
	os.MkdirAll(baseDir, 0700)
	
	observationLog := filepath.Join(baseDir, "observations.log")
	judgmentLog := filepath.Join(baseDir, "judgments.log")
	auditLog := filepath.Join(baseDir, "audit.log")
	
	component := os.Args[1]
	
	var err error
	switch component {
	case "sentinel":
		// Parse flags
		osquery := false
		falco := false
		suricata := false
		
		for _, arg := range os.Args[2:] {
			switch arg {
			case "--osquery":
				osquery = true
			case "--falco":
				falco = true
			case "--suricata":
				suricata = true
			}
		}
		
		sentinel := NewSentinel(observationLog, osquery, falco, suricata)
		err = sentinel.Run()
		
	case "arbiter":
		arbiter := NewArbiter(observationLog, judgmentLog)
		err = arbiter.Run()
		
	case "enforcer":
		enforcer := NewEnforcer(judgmentLog, auditLog)
		err = enforcer.Run()
		
	default:
		fmt.Printf("Unknown component: %s\n", component)
		os.Exit(1)
	}
	
	if err != nil {
		log.Fatal(err)
	}
}
