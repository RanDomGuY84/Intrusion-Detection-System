package com.ids.model;

import java.time.LocalDateTime;

/**
 * Represents a captured/simulated network packet.
 */
public class NetworkPacket {

    public enum Protocol { TCP, UDP, ICMP, HTTP, HTTPS, DNS, FTP, SSH, SMTP, ARP, UNKNOWN }

    private String   sourceIp;
    private String   destIp;
    private int      sourcePort;
    private int      destPort;
    private Protocol protocol;
    private byte[]   payload;
    private int      size;          // bytes
    private LocalDateTime capturedAt;
    private String   flags;         // TCP flags: SYN, ACK, FIN, RST, PSH, URG
    private int      ttl;
    private String   httpMethod;    // GET, POST, PUT, DELETE, etc. (HTTP only)
    private String   httpUri;       // URI path (HTTP only)
    private String   userAgent;

    public NetworkPacket() {
        this.capturedAt = LocalDateTime.now();
    }

    // ── Getters & Setters ──────────────────────────────────────────────────

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }

    public int getSourcePort() { return sourcePort; }
    public void setSourcePort(int sourcePort) { this.sourcePort = sourcePort; }

    public int getDestPort() { return destPort; }
    public void setDestPort(int destPort) { this.destPort = destPort; }

    public Protocol getProtocol() { return protocol; }
    public void setProtocol(Protocol protocol) { this.protocol = protocol; }

    public byte[] getPayload() { return payload; }
    public void setPayload(byte[] payload) { this.payload = payload; }

    public int getSize() { return size; }
    public void setSize(int size) { this.size = size; }

    public LocalDateTime getCapturedAt() { return capturedAt; }
    public void setCapturedAt(LocalDateTime capturedAt) { this.capturedAt = capturedAt; }

    public String getFlags() { return flags; }
    public void setFlags(String flags) { this.flags = flags; }

    public int getTtl() { return ttl; }
    public void setTtl(int ttl) { this.ttl = ttl; }

    public String getHttpMethod() { return httpMethod; }
    public void setHttpMethod(String httpMethod) { this.httpMethod = httpMethod; }

    public String getHttpUri() { return httpUri; }
    public void setHttpUri(String httpUri) { this.httpUri = httpUri; }

    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }

    public String getPayloadAsString() {
        if (payload == null) return "";
        return new String(payload).substring(0, Math.min(200, payload.length));
    }

    @Override
    public String toString() {
        return String.format("[Packet] %s:%d -> %s:%d (%s) size=%db flags=%s",
            sourceIp, sourcePort, destIp, destPort, protocol, size, flags);
    }
}
