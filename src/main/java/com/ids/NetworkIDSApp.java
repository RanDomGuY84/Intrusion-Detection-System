package com.ids;

import com.ids.api.IDSHttpServer;
import com.ids.database.DatabaseManager;
import com.ids.detector.PacketAnalyzer;
import com.ids.service.AlertService;
import com.ids.service.TrafficMonitor;

/**
 * Network Intrusion Detection System (NIDS)
 * Main Application Entry Point
 * 
 * Features:
 * - Real-time packet analysis (simulated)
 * - SQLite embedded database
 * - HTTP REST API for dashboard
 * - Threat classification & risk scoring
 * - Alert management
 */
public class NetworkIDSApp {

    public static void main(String[] args) throws Exception {
        System.out.println("╔══════════════════════════════════════════╗");
        System.out.println("║      Network Intrusion Detection System  ║");
        System.out.println("║              v1.0.0  -  NIDS             ║");
        System.out.println("╚══════════════════════════════════════════╝");

        // 1. Initialize Database
        System.out.println("[*] Initializing embedded database...");
        DatabaseManager dbManager = DatabaseManager.getInstance();
        dbManager.initialize();

        // 2. Initialize Services
        System.out.println("[*] Starting Alert Service...");
        AlertService alertService = new AlertService(dbManager);

        // 3. Start Traffic Monitor (simulates packet capture)
        System.out.println("[*] Starting Traffic Monitor...");
        TrafficMonitor monitor = new TrafficMonitor(alertService);
        monitor.start();

        // 4. Start HTTP API Server for Dashboard
        System.out.println("[*] Starting HTTP API Server on port 8080...");
        IDSHttpServer server = new IDSHttpServer(dbManager, alertService, monitor);
        server.start(8080);

        System.out.println("[✓] NIDS is running! Dashboard: http://localhost:8080");
        System.out.println("[*] Press Ctrl+C to stop.");

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("\n[*] Shutting down NIDS...");
            monitor.stop();
            server.stop();
            dbManager.close();
            System.out.println("[✓] NIDS stopped.");
        }));
    }
}
