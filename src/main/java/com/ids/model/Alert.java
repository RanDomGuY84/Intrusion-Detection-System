package com.ids.model;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Represents a security alert/threat detected by the IDS.
 */
public class Alert {

    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }
    public enum Status    { ACTIVE, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE }

    private int    id;
    private String type;          // e.g., PORT_SCAN, SQL_INJECTION, BRUTE_FORCE
    private String sourceIp;
    private String destIp;
    private int    sourcePort;
    private int    destPort;
    private String protocol;      // TCP, UDP, ICMP, HTTP, etc.
    private Severity severity;
    private Status   status;
    private String   description;
    private String   payload;     // raw snippet (truncated)
    private int      riskScore;   // 0-100
    private LocalDateTime timestamp;
    private int    packetCount;
    private String countryCode;   // geo-IP stub
    private String attackCategory; // Reconnaissance, Exploitation, etc.

    public Alert() {
        this.timestamp = LocalDateTime.now();
        this.status = Status.ACTIVE;
    }

    // ── Getters & Setters ──────────────────────────────────────────────────

    public int getId() { return id; }
    public void setId(int id) { this.id = id; }

    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }

    public int getSourcePort() { return sourcePort; }
    public void setSourcePort(int sourcePort) { this.sourcePort = sourcePort; }

    public int getDestPort() { return destPort; }
    public void setDestPort(int destPort) { this.destPort = destPort; }

    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }

    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    public Status getStatus() { return status; }
    public void setStatus(Status status) { this.status = status; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getPayload() { return payload; }
    public void setPayload(String payload) { this.payload = payload; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }

    public int getPacketCount() { return packetCount; }
    public void setPacketCount(int packetCount) { this.packetCount = packetCount; }

    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }

    public String getAttackCategory() { return attackCategory; }
    public void setAttackCategory(String attackCategory) { this.attackCategory = attackCategory; }

    public String getTimestampFormatted() {
        return timestamp.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
    }

    /** Serialize to JSON string manually (no external lib needed). */
    public String toJson() {
        return String.format(
            "{\"id\":%d,\"type\":\"%s\",\"sourceIp\":\"%s\",\"destIp\":\"%s\"," +
            "\"sourcePort\":%d,\"destPort\":%d,\"protocol\":\"%s\"," +
            "\"severity\":\"%s\",\"status\":\"%s\",\"description\":\"%s\"," +
            "\"payload\":\"%s\",\"riskScore\":%d,\"timestamp\":\"%s\"," +
            "\"packetCount\":%d,\"countryCode\":\"%s\",\"attackCategory\":\"%s\"}",
            id, escJson(type), escJson(sourceIp), escJson(destIp),
            sourcePort, destPort, escJson(protocol),
            severity, status, escJson(description),
            escJson(payload != null ? payload : ""), riskScore, getTimestampFormatted(),
            packetCount, escJson(countryCode != null ? countryCode : ""),
            escJson(attackCategory != null ? attackCategory : "")
        );
    }

    private static String escJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    @Override
    public String toString() {
        return String.format("[Alert#%d] %s from %s -> %s (%s) | Risk:%d | %s",
            id, type, sourceIp, destIp, severity, riskScore, getTimestampFormatted());
    }
}
