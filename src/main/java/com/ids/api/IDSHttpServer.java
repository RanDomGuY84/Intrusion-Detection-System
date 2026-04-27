package com.ids.api;

import com.ids.database.DatabaseManager;
import com.ids.model.Alert;
import com.ids.service.AlertService;
import com.ids.service.TrafficMonitor;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Embedded HTTP server — serves:
 *  GET  /              → dashboard HTML
 *  GET  /api/alerts    → JSON list of alerts
 *  GET  /api/stats     → JSON traffic stats
 *  GET  /api/live      → live packet counters
 *  GET  /api/rules     → detection rules
 *  GET  /api/blocked   → blocked IPs
 *  GET  /api/attackers → top attacker IPs
 *  GET  /api/types     → alert type breakdown
 *  POST /api/alerts/{id}/acknowledge
 *  POST /api/alerts/{id}/resolve
 */
public class IDSHttpServer {

    private final DatabaseManager db;
    private final AlertService    alertService;
    private final TrafficMonitor  monitor;
    private HttpServer            httpServer;

    public IDSHttpServer(DatabaseManager db, AlertService alertService, TrafficMonitor monitor) {
        this.db           = db;
        this.alertService = alertService;
        this.monitor      = monitor;
    }

    public void start(int port) throws IOException {
        httpServer = HttpServer.create(new InetSocketAddress(port), 0);
        httpServer.createContext("/",             this::serveDashboard);
        httpServer.createContext("/api/alerts",   this::handleAlerts);
        httpServer.createContext("/api/stats",    this::handleStats);
        httpServer.createContext("/api/live",     this::handleLive);
        httpServer.createContext("/api/rules",    this::handleRules);
        httpServer.createContext("/api/blocked",  this::handleBlocked);
        httpServer.createContext("/api/attackers",this::handleAttackers);
        httpServer.createContext("/api/types",    this::handleTypes);
        httpServer.setExecutor(null);
        httpServer.start();
    }

    public void stop() {
        if (httpServer != null) httpServer.stop(0);
    }

    // ── Route handlers ─────────────────────────────────────────────────────

    private void serveDashboard(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("GET")) { send405(ex); return; }
        InputStream is = getClass().getResourceAsStream("/dashboard.html");
        if (is == null) {
            // Fallback: inline minimal HTML
            String html = "<html><body><h1>IDS Dashboard loading...</h1></body></html>";
            sendResponse(ex, 200, "text/html", html);
            return;
        }
        byte[] bytes = is.readAllBytes();
        is.close();
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.getResponseBody().close();
    }

    private void handleAlerts(HttpExchange ex) throws IOException {
        addCors(ex);
        if (ex.getRequestMethod().equals("OPTIONS")) { ex.sendResponseHeaders(204, -1); return; }

        String path = ex.getRequestURI().getPath();

        // POST /api/alerts/{id}/acknowledge or /resolve
        if (ex.getRequestMethod().equals("POST")) {
            String[] parts = path.split("/");
            if (parts.length >= 4) {
                int id = Integer.parseInt(parts[3]);
                String action = parts.length >= 5 ? parts[4] : "";
                try {
                    boolean ok = action.equals("acknowledge")
                        ? alertService.acknowledgeAlert(id)
                        : alertService.resolveAlert(id);
                    sendJson(ex, 200, ok ? "{\"success\":true}" : "{\"success\":false}");
                } catch (SQLException e) {
                    sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
                }
            }
            return;
        }

        // GET /api/alerts
        Map<String, String> params = parseQuery(ex.getRequestURI().getQuery());
        int    limit    = Integer.parseInt(params.getOrDefault("limit", "100"));
        String severity = params.getOrDefault("severity", "");
        String status   = params.getOrDefault("status", "");

        try {
            List<Alert> alerts = alertService.getAlerts(limit, severity, status);
            String json = "[" + alerts.stream().map(Alert::toJson).collect(Collectors.joining(",")) + "]";
            sendJson(ex, 200, json);
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private void handleStats(HttpExchange ex) throws IOException {
        addCors(ex);
        try {
            int critical = db.countAlertsBySeverity("CRITICAL");
            int high     = db.countAlertsBySeverity("HIGH");
            int medium   = db.countAlertsBySeverity("MEDIUM");
            int low      = db.countAlertsBySeverity("LOW");
            int total    = db.countTotalAlerts();

            String json = String.format(
                "{\"total\":%d,\"critical\":%d,\"high\":%d,\"medium\":%d,\"low\":%d," +
                "\"sessionAlerts\":%d}",
                total, critical, high, medium, low, alertService.getSessionAlertCount()
            );
            sendJson(ex, 200, json);
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private void handleLive(HttpExchange ex) throws IOException {
        addCors(ex);
        sendJson(ex, 200, monitor.getLiveStatsJson());
    }

    private void handleRules(HttpExchange ex) throws IOException {
        addCors(ex);
        try {
            List<String> rules = db.getRules();
            sendJson(ex, 200, "[" + String.join(",", rules) + "]");
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private void handleBlocked(HttpExchange ex) throws IOException {
        addCors(ex);
        try {
            List<String> blocked = db.getBlockedIps();
            sendJson(ex, 200, "[" + String.join(",", blocked) + "]");
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private void handleAttackers(HttpExchange ex) throws IOException {
        addCors(ex);
        try {
            List<String> attackers = db.getTopAttackers(10);
            sendJson(ex, 200, "[" + String.join(",", attackers) + "]");
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    private void handleTypes(HttpExchange ex) throws IOException {
        addCors(ex);
        try {
            List<String> types = db.getAlertTypeStats();
            sendJson(ex, 200, "[" + String.join(",", types) + "]");
        } catch (SQLException e) {
            sendJson(ex, 500, "{\"error\":\"" + e.getMessage() + "\"}");
        }
    }

    // ── Utilities ──────────────────────────────────────────────────────────

    private void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(code, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.getResponseBody().close();
    }

    private void sendResponse(HttpExchange ex, int code, String ct, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", ct + "; charset=utf-8");
        ex.sendResponseHeaders(code, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.getResponseBody().close();
    }

    private void send405(HttpExchange ex) throws IOException {
        ex.sendResponseHeaders(405, -1);
    }

    private void addCors(HttpExchange ex) {
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
    }

    private Map<String, String> parseQuery(String query) {
        Map<String, String> map = new HashMap<>();
        if (query == null || query.isBlank()) return map;
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) {
                try {
                    map.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                            URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
                } catch (Exception ignored) {}
            }
        }
        return map;
    }
}
