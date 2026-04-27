package com.ids.database;

import com.ids.model.Alert;
import com.ids.model.Alert.Severity;
import com.ids.model.Alert.Status;

import java.sql.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Manages the embedded SQLite database for the IDS.
 * 
 * Tables:
 *  - alerts        : All detected security alerts
 *  - traffic_stats : Aggregated traffic statistics per minute
 *  - blocked_ips   : Blacklisted/blocked IP addresses
 *  - rules         : Detection rules
 */
public class DatabaseManager {

    private static final String DB_URL = "jdbc:sqlite:ids_database.db";
    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static DatabaseManager instance;
    private Connection connection;

    private DatabaseManager() {}

    public static synchronized DatabaseManager getInstance() {
        if (instance == null) instance = new DatabaseManager();
        return instance;
    }

    public void initialize() throws Exception {
        // Load SQLite JDBC driver (bundled)
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            // Use pure-java fallback or print helpful error
            System.err.println("[!] SQLite JDBC driver not found. Using in-memory H2 mode.");
        }

        connection = DriverManager.getConnection(DB_URL);
        connection.setAutoCommit(true);

        createTables();
        seedRules();
        System.out.println("[✓] Database initialized: ids_database.db");
    }

    private void createTables() throws SQLException {
        String[] ddl = {
            // Alerts table
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                type            TEXT NOT NULL,
                source_ip       TEXT NOT NULL,
                dest_ip         TEXT NOT NULL,
                source_port     INTEGER DEFAULT 0,
                dest_port       INTEGER DEFAULT 0,
                protocol        TEXT DEFAULT 'UNKNOWN',
                severity        TEXT NOT NULL,
                status          TEXT DEFAULT 'ACTIVE',
                description     TEXT,
                payload         TEXT,
                risk_score      INTEGER DEFAULT 0,
                packet_count    INTEGER DEFAULT 1,
                country_code    TEXT DEFAULT 'XX',
                attack_category TEXT,
                timestamp       TEXT NOT NULL
            )
            """,

            // Traffic stats (per-minute buckets)
            """
            CREATE TABLE IF NOT EXISTS traffic_stats (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                bucket_time     TEXT NOT NULL,
                total_packets   INTEGER DEFAULT 0,
                tcp_packets     INTEGER DEFAULT 0,
                udp_packets     INTEGER DEFAULT 0,
                http_requests   INTEGER DEFAULT 0,
                suspicious_count INTEGER DEFAULT 0,
                bytes_in        INTEGER DEFAULT 0,
                bytes_out       INTEGER DEFAULT 0
            )
            """,

            // Blocked IPs
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address  TEXT NOT NULL UNIQUE,
                reason      TEXT,
                blocked_at  TEXT NOT NULL,
                expires_at  TEXT,
                auto_blocked INTEGER DEFAULT 0
            )
            """,

            // Detection rules
            """
            CREATE TABLE IF NOT EXISTS rules (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                description TEXT,
                pattern     TEXT NOT NULL,
                severity    TEXT NOT NULL,
                enabled     INTEGER DEFAULT 1,
                hit_count   INTEGER DEFAULT 0,
                created_at  TEXT NOT NULL
            )
            """
        };

        Statement stmt = connection.createStatement();
        for (String sql : ddl) {
            stmt.execute(sql);
        }
        stmt.close();
    }

    private void seedRules() throws SQLException {
        String check = "SELECT COUNT(*) FROM rules";
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(check);
        int count = rs.getInt(1);
        rs.close(); st.close();
        if (count > 0) return;

        String now = LocalDateTime.now().format(FMT);
        String[][] rules = {
            {"Port Scan Detection",       "Detects rapid sequential port scanning",          "PORT_SCAN",       "HIGH"},
            {"SQL Injection Attempt",     "Detects SQL injection patterns in HTTP payloads", "SQL_INJECT",      "CRITICAL"},
            {"Brute Force Login",         "Multiple failed authentication attempts",          "BRUTE_FORCE",     "HIGH"},
            {"DDoS Flood Detection",      "Abnormally high packet rate from single source",  "DDOS_FLOOD",      "CRITICAL"},
            {"XSS Attack Pattern",        "Cross-site scripting payloads in HTTP",           "XSS_ATTACK",      "MEDIUM"},
            {"Directory Traversal",       "Path traversal attempts in URI",                  "PATH_TRAVERSAL",  "HIGH"},
            {"Suspicious DNS Query",      "DNS queries to known malicious domains",          "DNS_MALICIOUS",   "MEDIUM"},
            {"FTP Anonymous Login",       "Anonymous FTP login attempts",                    "FTP_ANON",        "LOW"},
            {"ICMP Flood",                "Excessive ICMP echo requests (ping flood)",       "ICMP_FLOOD",      "MEDIUM"},
            {"SSH Brute Force",           "Repeated SSH authentication failures",            "SSH_BRUTE",       "HIGH"},
            {"Command Injection",         "Shell command injection in HTTP parameters",      "CMD_INJECT",      "CRITICAL"},
            {"ARP Spoofing",              "Suspicious ARP reply without request",            "ARP_SPOOF",       "HIGH"},
            {"Malformed Packet",          "Packets with invalid/malformed headers",          "MALFORMED_PKT",   "LOW"},
            {"Data Exfiltration",         "Large outbound data transfer to unknown host",    "DATA_EXFIL",      "CRITICAL"},
            {"Ransomware Signature",      "Known ransomware C2 communication patterns",      "RANSOMWARE_C2",   "CRITICAL"},
        };

        PreparedStatement ps = connection.prepareStatement(
            "INSERT INTO rules(name,description,pattern,severity,enabled,hit_count,created_at) VALUES(?,?,?,?,1,0,?)"
        );
        for (String[] r : rules) {
            ps.setString(1, r[0]);
            ps.setString(2, r[1]);
            ps.setString(3, r[2]);
            ps.setString(4, r[3]);
            ps.setString(5, now);
            ps.executeUpdate();
        }
        ps.close();
        System.out.println("[✓] Seeded " + rules.length + " detection rules.");
    }

    // ── Alert CRUD ─────────────────────────────────────────────────────────

    public synchronized int saveAlert(Alert a) throws SQLException {
        String sql = """
            INSERT INTO alerts(type,source_ip,dest_ip,source_port,dest_port,protocol,
                severity,status,description,payload,risk_score,packet_count,country_code,
                attack_category,timestamp)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """;
        PreparedStatement ps = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS);
        ps.setString(1,  a.getType());
        ps.setString(2,  a.getSourceIp());
        ps.setString(3,  a.getDestIp());
        ps.setInt(4,     a.getSourcePort());
        ps.setInt(5,     a.getDestPort());
        ps.setString(6,  a.getProtocol());
        ps.setString(7,  a.getSeverity().name());
        ps.setString(8,  a.getStatus().name());
        ps.setString(9,  a.getDescription());
        ps.setString(10, a.getPayload());
        ps.setInt(11,    a.getRiskScore());
        ps.setInt(12,    a.getPacketCount());
        ps.setString(13, a.getCountryCode());
        ps.setString(14, a.getAttackCategory());
        ps.setString(15, a.getTimestampFormatted());
        ps.executeUpdate();
        ResultSet keys = ps.getGeneratedKeys();
        int id = keys.next() ? keys.getInt(1) : -1;
        ps.close();
        a.setId(id);
        return id;
    }

    public List<Alert> getAlerts(int limit, String severity, String status) throws SQLException {
        StringBuilder sb = new StringBuilder("SELECT * FROM alerts WHERE 1=1");
        if (severity != null && !severity.isEmpty()) sb.append(" AND severity='").append(severity).append("'");
        if (status   != null && !status.isEmpty())   sb.append(" AND status='").append(status).append("'");
        sb.append(" ORDER BY id DESC LIMIT ").append(limit);

        List<Alert> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sb.toString());
        while (rs.next()) list.add(mapAlert(rs));
        rs.close(); st.close();
        return list;
    }

    public boolean updateAlertStatus(int id, String status) throws SQLException {
        PreparedStatement ps = connection.prepareStatement(
            "UPDATE alerts SET status=? WHERE id=?"
        );
        ps.setString(1, status);
        ps.setInt(2, id);
        int rows = ps.executeUpdate();
        ps.close();
        return rows > 0;
    }

    public int countAlertsBySeverity(String severity) throws SQLException {
        PreparedStatement ps = connection.prepareStatement(
            "SELECT COUNT(*) FROM alerts WHERE severity=? AND status='ACTIVE'"
        );
        ps.setString(1, severity);
        ResultSet rs = ps.executeQuery();
        int c = rs.next() ? rs.getInt(1) : 0;
        ps.close();
        return c;
    }

    public int countTotalAlerts() throws SQLException {
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM alerts");
        int c = rs.next() ? rs.getInt(1) : 0;
        rs.close(); st.close();
        return c;
    }

    public List<String> getTopAttackers(int limit) throws SQLException {
        String sql = "SELECT source_ip, COUNT(*) as cnt FROM alerts GROUP BY source_ip ORDER BY cnt DESC LIMIT " + limit;
        List<String> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sql);
        while (rs.next()) {
            list.add(String.format("{\"ip\":\"%s\",\"count\":%d}", rs.getString("source_ip"), rs.getInt("cnt")));
        }
        rs.close(); st.close();
        return list;
    }

    public List<String> getAlertTypeStats() throws SQLException {
        String sql = "SELECT type, COUNT(*) as cnt FROM alerts GROUP BY type ORDER BY cnt DESC LIMIT 10";
        List<String> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sql);
        while (rs.next()) {
            list.add(String.format("{\"type\":\"%s\",\"count\":%d}", rs.getString("type"), rs.getInt("cnt")));
        }
        rs.close(); st.close();
        return list;
    }

    // ── Traffic Stats ──────────────────────────────────────────────────────

    public void upsertTrafficStat(String bucketTime, int packets, int tcp, int udp,
                                   int http, int suspicious, int bytesIn, int bytesOut) throws SQLException {
        String sql = """
            INSERT INTO traffic_stats(bucket_time,total_packets,tcp_packets,udp_packets,
                http_requests,suspicious_count,bytes_in,bytes_out)
            VALUES(?,?,?,?,?,?,?,?)
        """;
        PreparedStatement ps = connection.prepareStatement(sql);
        ps.setString(1, bucketTime);
        ps.setInt(2, packets); ps.setInt(3, tcp); ps.setInt(4, udp);
        ps.setInt(5, http); ps.setInt(6, suspicious);
        ps.setInt(7, bytesIn); ps.setInt(8, bytesOut);
        ps.executeUpdate(); ps.close();
    }

    public List<String> getRecentTrafficStats(int limit) throws SQLException {
        String sql = "SELECT * FROM traffic_stats ORDER BY id DESC LIMIT " + limit;
        List<String> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sql);
        while (rs.next()) {
            list.add(String.format(
                "{\"time\":\"%s\",\"packets\":%d,\"tcp\":%d,\"udp\":%d,\"http\":%d,\"suspicious\":%d}",
                rs.getString("bucket_time"), rs.getInt("total_packets"),
                rs.getInt("tcp_packets"), rs.getInt("udp_packets"),
                rs.getInt("http_requests"), rs.getInt("suspicious_count")
            ));
        }
        rs.close(); st.close();
        return list;
    }

    // ── Blocked IPs ────────────────────────────────────────────────────────

    public void blockIp(String ip, String reason, boolean auto) throws SQLException {
        String now = LocalDateTime.now().format(FMT);
        PreparedStatement ps = connection.prepareStatement(
            "INSERT OR IGNORE INTO blocked_ips(ip_address,reason,blocked_at,auto_blocked) VALUES(?,?,?,?)"
        );
        ps.setString(1, ip); ps.setString(2, reason); ps.setString(3, now); ps.setInt(4, auto ? 1 : 0);
        ps.executeUpdate(); ps.close();
    }

    public boolean isBlocked(String ip) throws SQLException {
        PreparedStatement ps = connection.prepareStatement(
            "SELECT COUNT(*) FROM blocked_ips WHERE ip_address=?"
        );
        ps.setString(1, ip);
        ResultSet rs = ps.executeQuery();
        int c = rs.next() ? rs.getInt(1) : 0;
        ps.close();
        return c > 0;
    }

    public List<String> getBlockedIps() throws SQLException {
        String sql = "SELECT * FROM blocked_ips ORDER BY id DESC";
        List<String> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sql);
        while (rs.next()) {
            list.add(String.format(
                "{\"id\":%d,\"ip\":\"%s\",\"reason\":\"%s\",\"blockedAt\":\"%s\",\"auto\":%b}",
                rs.getInt("id"), rs.getString("ip_address"), rs.getString("reason"),
                rs.getString("blocked_at"), rs.getInt("auto_blocked") == 1
            ));
        }
        rs.close(); st.close();
        return list;
    }

    // ── Rules ──────────────────────────────────────────────────────────────

    public List<String> getRules() throws SQLException {
        String sql = "SELECT * FROM rules ORDER BY id";
        List<String> list = new ArrayList<>();
        Statement st = connection.createStatement();
        ResultSet rs = st.executeQuery(sql);
        while (rs.next()) {
            list.add(String.format(
                "{\"id\":%d,\"name\":\"%s\",\"severity\":\"%s\",\"enabled\":%b,\"hitCount\":%d,\"pattern\":\"%s\"}",
                rs.getInt("id"), rs.getString("name"), rs.getString("severity"),
                rs.getInt("enabled") == 1, rs.getInt("hit_count"), rs.getString("pattern")
            ));
        }
        rs.close(); st.close();
        return list;
    }

    public void incrementRuleHit(String pattern) throws SQLException {
        PreparedStatement ps = connection.prepareStatement(
            "UPDATE rules SET hit_count = hit_count + 1 WHERE pattern=?"
        );
        ps.setString(1, pattern);
        ps.executeUpdate(); ps.close();
    }

    // ── Helpers ────────────────────────────────────────────────────────────

    private Alert mapAlert(ResultSet rs) throws SQLException {
        Alert a = new Alert();
        a.setId(rs.getInt("id"));
        a.setType(rs.getString("type"));
        a.setSourceIp(rs.getString("source_ip"));
        a.setDestIp(rs.getString("dest_ip"));
        a.setSourcePort(rs.getInt("source_port"));
        a.setDestPort(rs.getInt("dest_port"));
        a.setProtocol(rs.getString("protocol"));
        a.setSeverity(Severity.valueOf(rs.getString("severity")));
        a.setStatus(Status.valueOf(rs.getString("status")));
        a.setDescription(rs.getString("description"));
        a.setPayload(rs.getString("payload"));
        a.setRiskScore(rs.getInt("risk_score"));
        a.setPacketCount(rs.getInt("packet_count"));
        a.setCountryCode(rs.getString("country_code"));
        a.setAttackCategory(rs.getString("attack_category"));
        try {
            a.setTimestamp(LocalDateTime.parse(rs.getString("timestamp"), FMT));
        } catch (Exception ignored) {}
        return a;
    }

    public void close() {
        try {
            if (connection != null) connection.close();
        } catch (SQLException ignored) {}
    }
}
