package com.ids.service;

import com.ids.database.DatabaseManager;
import com.ids.model.Alert;

import java.sql.SQLException;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

/**
 * Service layer for alert management.
 */
public class AlertService {

    private static final Logger log = Logger.getLogger(AlertService.class.getName());
    private final DatabaseManager db;
    private final AtomicInteger alertsThisSession = new AtomicInteger(0);

    // Auto-block threshold: if an IP triggers N critical alerts, auto-block it
    private static final int AUTO_BLOCK_THRESHOLD = 3;

    public AlertService(DatabaseManager db) {
        this.db = db;
    }

    public void processAlert(Alert alert) {
        try {
            db.saveAlert(alert);
            alertsThisSession.incrementAndGet();

            System.out.printf("[ALERT] %s | %s | Risk:%d | %s -> %s%n",
                alert.getSeverity(), alert.getType(), alert.getRiskScore(),
                alert.getSourceIp(), alert.getDestIp());

            // Auto-block IPs with critical repeated alerts
            if (alert.getSeverity() == Alert.Severity.CRITICAL) {
                autoBlockCheck(alert.getSourceIp());
            }
        } catch (SQLException e) {
            log.severe("Failed to save alert: " + e.getMessage());
        }
    }

    private void autoBlockCheck(String ip) {
        try {
            if (db.isBlocked(ip)) return;
            List<Alert> recentCritical = db.getAlerts(50, "CRITICAL", "ACTIVE");
            long count = recentCritical.stream()
                .filter(a -> a.getSourceIp().equals(ip))
                .count();
            if (count >= AUTO_BLOCK_THRESHOLD) {
                db.blockIp(ip, "Auto-blocked: " + count + " critical alerts", true);
                System.out.println("[!] AUTO-BLOCKED IP: " + ip);
            }
        } catch (SQLException e) {
            log.warning("Auto-block check failed: " + e.getMessage());
        }
    }

    public List<Alert> getAlerts(int limit, String severity, String status) throws SQLException {
        return db.getAlerts(limit, severity, status);
    }

    public boolean acknowledgeAlert(int id) throws SQLException {
        return db.updateAlertStatus(id, "ACKNOWLEDGED");
    }

    public boolean resolveAlert(int id) throws SQLException {
        return db.updateAlertStatus(id, "RESOLVED");
    }

    public int getSessionAlertCount() {
        return alertsThisSession.get();
    }
}
