package com.ids.detector;

import com.ids.model.Alert;
import com.ids.model.Alert.Severity;
import com.ids.model.NetworkPacket;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Core threat detection / packet analysis engine.
 * 
 * Implements rule-based detection for:
 *  - Port scans (SYN flood patterns)
 *  - SQL Injection via HTTP payload inspection
 *  - Brute force / credential stuffing
 *  - DDoS/flood detection
 *  - XSS patterns
 *  - Directory traversal
 *  - Command injection
 *  - ARP spoofing heuristics
 *  - Malformed packets
 *  - Data exfiltration (large outbound)
 */
public class PacketAnalyzer {

    // ── Regex patterns for payload inspection ──────────────────────────────
    private static final Pattern SQL_PATTERN = Pattern.compile(
        "(?i)(union\\s+select|select\\s+\\*|drop\\s+table|insert\\s+into|" +
        "or\\s+1=1|'\\s*or\\s*'|xp_cmdshell|exec\\s*\\(|benchmark\\(|sleep\\()",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern XSS_PATTERN = Pattern.compile(
        "(?i)(<script[^>]*>|javascript:|on(load|click|mouseover|error)\\s*=|" +
        "eval\\(|document\\.cookie|alert\\(|<iframe)",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern PATH_TRAVERSAL = Pattern.compile(
        "(\\.\\./|\\.\\.\\\\ |%2e%2e%2f|%252e%252e|/etc/passwd|/etc/shadow|/proc/)",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern CMD_INJECT = Pattern.compile(
        "(?i)(;\\s*(ls|cat|id|whoami|wget|curl|bash|sh)\\b|\\|\\s*(nc|netcat)|" +
        "`.*`|\\$\\(|/bin/sh|/bin/bash)",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern RANSOMWARE_C2 = Pattern.compile(
        "(?i)(\\.onion|tor2web|ransom|decrypt_files|your_files|locked|payment_btc)",
        Pattern.CASE_INSENSITIVE);

    // ── Connection tracking (IP → scan data) ──────────────────────────────
    private final Map<String, PortScanTracker>  portScanMap  = new ConcurrentHashMap<>();
    private final Map<String, Integer>          bruteForceMap = new ConcurrentHashMap<>();
    private final Map<String, Long>             floodMap      = new ConcurrentHashMap<>();
    private final Map<String, Integer>          sshFailMap    = new ConcurrentHashMap<>();

    private static final int PORT_SCAN_THRESHOLD  = 15;  // distinct ports in window
    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final long FLOOD_THRESHOLD_PPS  = 1000; // packets/sec indicator
    private static final int SSH_FAIL_THRESHOLD    = 4;

    // ── Known malicious IP ranges (stub) ──────────────────────────────────
    private static final Set<String> KNOWN_BAD_PREFIXES = Set.of(
        "185.220.", "193.32.", "45.142.", "91.108.", "198.54."
    );

    /**
     * Analyze a packet and return a list of alerts (may be empty).
     */
    public List<Alert> analyze(NetworkPacket pkt) {
        List<Alert> alerts = new ArrayList<>();

        checkPortScan(pkt, alerts);
        checkFlood(pkt, alerts);
        checkPayload(pkt, alerts);
        checkBruteForce(pkt, alerts);
        checkSshBrute(pkt, alerts);
        checkMalformed(pkt, alerts);
        checkKnownBadIp(pkt, alerts);
        checkDataExfil(pkt, alerts);
        checkArpSpoof(pkt, alerts);
        checkDnsQuery(pkt, alerts);
        checkIcmpFlood(pkt, alerts);
        checkRansomwareC2(pkt, alerts);

        return alerts;
    }

    // ── Detectors ──────────────────────────────────────────────────────────

    private void checkPortScan(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getProtocol() != NetworkPacket.Protocol.TCP) return;
        if (!"SYN".contains(pkt.getFlags() != null ? pkt.getFlags() : "")) return;

        String src = pkt.getSourceIp();
        PortScanTracker tracker = portScanMap.computeIfAbsent(src, k -> new PortScanTracker());
        tracker.addPort(pkt.getDestPort());

        if (tracker.getDistinctPorts() >= PORT_SCAN_THRESHOLD) {
            Alert a = buildAlert(pkt, "PORT_SCAN", Severity.HIGH, 78,
                "Reconnaissance", "Rapid SYN port scan detected — " + tracker.getDistinctPorts() +
                " distinct ports targeted from " + src,
                "SYN flags to multiple ports");
            tracker.reset();
            out.add(a);
        }
    }

    private void checkFlood(NetworkPacket pkt, List<Alert> out) {
        String src = pkt.getSourceIp();
        long count = floodMap.merge(src, 1L, Long::sum);
        if (count >= FLOOD_THRESHOLD_PPS) {
            floodMap.put(src, 0L);
            Alert a = buildAlert(pkt, "DDOS_FLOOD", Severity.CRITICAL, 95,
                "DoS/DDoS", "Packet flood detected: " + count + " packets from " + src,
                "High-rate packet stream");
            out.add(a);
        }
    }

    private void checkPayload(NetworkPacket pkt, List<Alert> out) {
        String payload = pkt.getPayloadAsString();
        if (payload == null || payload.isBlank()) return;

        if (SQL_PATTERN.matcher(payload).find()) {
            out.add(buildAlert(pkt, "SQL_INJECT", Severity.CRITICAL, 92,
                "Web Attack", "SQL injection pattern detected in HTTP payload",
                truncate(payload, 100)));
        }
        if (XSS_PATTERN.matcher(payload).find()) {
            out.add(buildAlert(pkt, "XSS_ATTACK", Severity.MEDIUM, 65,
                "Web Attack", "Cross-site scripting (XSS) payload detected",
                truncate(payload, 100)));
        }
        if (PATH_TRAVERSAL.matcher(payload).find()) {
            out.add(buildAlert(pkt, "PATH_TRAVERSAL", Severity.HIGH, 75,
                "Web Attack", "Directory/path traversal attempt detected",
                truncate(payload, 100)));
        }
        if (CMD_INJECT.matcher(payload).find()) {
            out.add(buildAlert(pkt, "CMD_INJECT", Severity.CRITICAL, 97,
                "Remote Code Execution", "OS command injection detected in payload",
                truncate(payload, 100)));
        }
        if (RANSOMWARE_C2.matcher(payload).find()) {
            out.add(buildAlert(pkt, "RANSOMWARE_C2", Severity.CRITICAL, 99,
                "Malware C2", "Suspected ransomware C2 communication detected",
                truncate(payload, 100)));
        }
    }

    private void checkBruteForce(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getDestPort() != 80 && pkt.getDestPort() != 443 &&
            pkt.getDestPort() != 8080) return;

        String payload = pkt.getPayloadAsString();
        if (payload != null && (payload.contains("POST /login") || payload.contains("POST /admin")
            || payload.contains("wp-login") || payload.contains("password="))) {
            String src = pkt.getSourceIp();
            int count = bruteForceMap.merge(src, 1, Integer::sum);
            if (count >= BRUTE_FORCE_THRESHOLD) {
                bruteForceMap.put(src, 0);
                out.add(buildAlert(pkt, "BRUTE_FORCE", Severity.HIGH, 80,
                    "Credential Attack", "HTTP login brute force: " + count + " attempts from " + src,
                    "Repeated POST to login endpoint"));
            }
        }
    }

    private void checkSshBrute(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getDestPort() != 22) return;
        String src = pkt.getSourceIp();
        int count = sshFailMap.merge(src, 1, Integer::sum);
        if (count >= SSH_FAIL_THRESHOLD) {
            sshFailMap.put(src, 0);
            out.add(buildAlert(pkt, "SSH_BRUTE", Severity.HIGH, 82,
                "Credential Attack", "SSH brute force: " + count + " auth attempts from " + src,
                "SSH port 22 repeated connections"));
        }
    }

    private void checkMalformed(NetworkPacket pkt, List<Alert> out) {
        // Detect impossible TCP flag combos (SYN+FIN, NULL scan, XMAS scan)
        String flags = pkt.getFlags() != null ? pkt.getFlags() : "";
        if (flags.contains("SYN") && flags.contains("FIN")) {
            out.add(buildAlert(pkt, "MALFORMED_PKT", Severity.LOW, 35,
                "Evasion", "Invalid TCP SYN+FIN flag combination detected (possible evasion scan)",
                "Malformed TCP flags: " + flags));
        }
        if (flags.equals("NULL") || flags.equals("XMAS")) {
            out.add(buildAlert(pkt, "MALFORMED_PKT", Severity.MEDIUM, 50,
                "Evasion", "Unusual TCP scan type: " + flags + " scan detected",
                "TCP " + flags + " scan"));
        }
        // Oversized TTL (OS fingerprinting)
        if (pkt.getTtl() > 255 || pkt.getTtl() < 1) {
            out.add(buildAlert(pkt, "MALFORMED_PKT", Severity.LOW, 25,
                "Reconnaissance", "Packet with invalid TTL=" + pkt.getTtl() + " detected",
                "Invalid TTL value"));
        }
    }

    private void checkKnownBadIp(NetworkPacket pkt, List<Alert> out) {
        String src = pkt.getSourceIp();
        for (String prefix : KNOWN_BAD_PREFIXES) {
            if (src.startsWith(prefix)) {
                out.add(buildAlert(pkt, "KNOWN_BAD_IP", Severity.HIGH, 85,
                    "Threat Intel", "Traffic from known malicious IP range: " + src,
                    "IP matches threat intelligence feed prefix " + prefix));
                break;
            }
        }
    }

    private void checkDataExfil(NetworkPacket pkt, List<Alert> out) {
        // Flag large outbound packets to unusual destinations
        if (pkt.getSize() > 50_000 && pkt.getDestPort() > 1024 &&
            !pkt.getDestIp().startsWith("10.") && !pkt.getDestIp().startsWith("192.168.")) {
            out.add(buildAlert(pkt, "DATA_EXFIL", Severity.CRITICAL, 90,
                "Exfiltration", "Possible data exfiltration: " + pkt.getSize() +
                " bytes to external host " + pkt.getDestIp() + ":" + pkt.getDestPort(),
                "Large outbound transfer"));
        }
    }

    private void checkArpSpoof(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getProtocol() != NetworkPacket.Protocol.ARP) return;
        // Unsolicited ARP reply heuristic
        String flags = pkt.getFlags() != null ? pkt.getFlags() : "";
        if (flags.contains("REPLY")) {
            out.add(buildAlert(pkt, "ARP_SPOOF", Severity.HIGH, 72,
                "Man-in-the-Middle", "Unsolicited ARP reply detected — possible ARP poisoning/spoofing",
                "ARP REPLY without prior request"));
        }
    }

    private void checkDnsQuery(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getDestPort() != 53) return;
        String payload = pkt.getPayloadAsString();
        if (payload != null && (payload.contains(".ru") || payload.contains(".cn") ||
            payload.contains("darkweb") || payload.contains(".onion"))) {
            out.add(buildAlert(pkt, "DNS_MALICIOUS", Severity.MEDIUM, 60,
                "Threat Intel", "DNS query to suspicious/blacklisted domain from " + pkt.getSourceIp(),
                truncate(payload, 80)));
        }
    }

    private void checkIcmpFlood(NetworkPacket pkt, List<Alert> out) {
        if (pkt.getProtocol() != NetworkPacket.Protocol.ICMP) return;
        String src = pkt.getSourceIp();
        long count = floodMap.merge("ICMP:" + src, 1L, Long::sum);
        if (count >= 200) {
            floodMap.put("ICMP:" + src, 0L);
            out.add(buildAlert(pkt, "ICMP_FLOOD", Severity.MEDIUM, 55,
                "DoS", "ICMP flood (ping flood): " + count + " ICMP packets from " + src,
                "Excessive ICMP echo requests"));
        }
    }

    private void checkRansomwareC2(NetworkPacket pkt, List<Alert> out) {
        // Already handled in checkPayload — also check port patterns
        if ((pkt.getDestPort() == 4444 || pkt.getDestPort() == 1337 ||
             pkt.getDestPort() == 31337) && !pkt.getSourceIp().startsWith("10.")) {
            out.add(buildAlert(pkt, "REVERSE_SHELL", Severity.CRITICAL, 98,
                "Malware", "Suspicious connection to known backdoor port " + pkt.getDestPort(),
                "Potential reverse shell / C2 channel"));
        }
    }

    // ── Utility ────────────────────────────────────────────────────────────

    private Alert buildAlert(NetworkPacket pkt, String type, Severity sev,
                              int risk, String category, String desc, String payload) {
        Alert a = new Alert();
        a.setType(type);
        a.setSourceIp(pkt.getSourceIp());
        a.setDestIp(pkt.getDestIp());
        a.setSourcePort(pkt.getSourcePort());
        a.setDestPort(pkt.getDestPort());
        a.setProtocol(pkt.getProtocol().name());
        a.setSeverity(sev);
        a.setRiskScore(risk);
        a.setAttackCategory(category);
        a.setDescription(desc);
        a.setPayload(payload);
        a.setPacketCount(1);
        a.setCountryCode(geoStub(pkt.getSourceIp()));
        return a;
    }

    private String geoStub(String ip) {
        // Stub geo-IP lookup
        if (ip.startsWith("185.220")) return "RU";
        if (ip.startsWith("193.32"))  return "CN";
        if (ip.startsWith("45.142"))  return "UA";
        if (ip.startsWith("10.")   || ip.startsWith("192.168.")) return "LAN";
        int h = Math.abs(ip.hashCode()) % 5;
        return new String[]{"US","DE","BR","IN","NL"}[h];
    }

    private String truncate(String s, int max) {
        if (s == null || s.length() <= max) return s;
        return s.substring(0, max) + "...";
    }

    // ── Inner classes ──────────────────────────────────────────────────────

    private static class PortScanTracker {
        private final Set<Integer> ports = new HashSet<>();
        void addPort(int p)      { ports.add(p); }
        int  getDistinctPorts()  { return ports.size(); }
        void reset()             { ports.clear(); }
    }
}
