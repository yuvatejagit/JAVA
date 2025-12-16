package javaproject;

import java.io.*;

public class NetworkLogAnalyzer {

    // =============== 1. SIMPLE DATA CLASS (LogEntry) ==================
    static class LogEntry {
        String ip;
        String endpoint;
        int status;
        int minute;
        boolean isError;

        LogEntry(String ip, String endpoint, int status, int minute) {
            this.ip = ip;
            this.endpoint = endpoint;
            this.status = status;
            this.minute = minute;
            this.isError = (status >= 400);
        }
    }

    // =============== 2. CUSTOM EXCEPTIONS ==================
    static class MalformedLogException extends Exception {
        MalformedLogException(String message) { super(message); }
    }

    static class FileEmptyException extends Exception {
        FileEmptyException(String fileName) { super("File " + fileName + " is empty"); }
    }

    // =============== 3. ABSTRACT LOG PARSER CLASS ==================
    static abstract class LogParser {
        abstract int parse(String fileName, LogEntry[] entries) throws Exception;
    }

    // =============== 4. SIMPLE LOG PARSER IMPLEMENTATION ==================
    static class SimpleLogParser extends LogParser {
        int parse(String fileName, LogEntry[] entries) throws Exception {
            BufferedReader br = new BufferedReader(new FileReader(fileName));
            String line;
            int count = 0;
            int minute = 0;
            boolean hasLine = false;

            while ((line = br.readLine()) != null && count < entries.length) {
                line = line.trim();
                if (line.length() == 0) continue;
                hasLine = true;

                String[] parts = line.split(" ");
                if (parts.length < 9) {
                    br.close();
                    throw new MalformedLogException("Bad log line: " + line);
                }

                String ip = parts[0];
                String endpoint = parts[6];
                int status = Integer.parseInt(parts[8]);

                entries[count] = new LogEntry(ip, endpoint, status, minute);
                count++;
                minute++;
            }

            br.close();

            if (!hasLine) throw new FileEmptyException(fileName);
            return count;
        }
    }

    // =============== 5. ANOMALY RULE INTERFACE ==================
    interface AnomalyRule {
        boolean isAnomalous(LogEntry e, String[] ips, int[] hits, int size);
        String name();
    }

    static class HighTrafficRule implements AnomalyRule {
        int limit;
        HighTrafficRule(int limit) { this.limit = limit; }
        public boolean isAnomalous(LogEntry e, String[] ips, int[] hits, int size) {
            int h = 0;
            for (int i = 0; i < size; i++) {
                if (ips[i].equals(e.ip)) { h = hits[i]; break; }
            }
            return h > limit;
        }
        public String name() { return "High Traffic"; }
    }

    static class ErrorRule implements AnomalyRule {
        public boolean isAnomalous(LogEntry e, String[] ips, int[] hits, int size) {
            return e.isError;
        }
        public String name() { return "Error Response"; }
    }

    // =============== 6. SIMPLE MAP USING ARRAYS ==================
    static int buildIpStats(LogEntry[] logs, int n, String[] ips, int[] hits) {
        int size = 0;
        for (int i = 0; i < n; i++) {
            String ip = logs[i].ip;
            int j;
            for (j = 0; j < size; j++) {
                if (ips[j].equals(ip)) { hits[j]++; break; }
            }
            if (j == size) {
                ips[size] = ip;
                hits[size] = 1;
                size++;
            }
        }
        return size;
    }

    // =============== 7. SIMPLE QUEUE (SLIDING WINDOW) ==================
    static void showSlidingWindow(LogEntry[] logs, int n, int windowSize) {
        System.out.println("Recent " + windowSize + " requests:");
        int start = n - windowSize;
        if (start < 0) start = 0;
        for (int i = start; i < n; i++) {
            LogEntry e = logs[i];
            System.out.println(e.ip + " " + e.endpoint + " status=" + e.status);
        }
    }

    // =============== 8. ERROR TRENDS AND REQUESTS PER MINUTE ==================
    static void showErrorTrends(LogEntry[] logs, int n) {
        if (n == 0) {
            System.out.println("No logs. Please parse first.");
            return;
        }

        int errors = 0;
        for (int i = 0; i < n; i++) if (logs[i].isError) errors++;

        double errPct = (n == 0) ? 0.0 : (errors * 100.0 / n);
        System.out.println("Total requests: " + n);
        System.out.println("Total errors: " + errors);
        System.out.println("Error percentage: " + errPct + " %");

        System.out.println("Requests per minute:");
        for (int m = 0; m < n; m++) {
            int count = 0;
            for (int i = 0; i < n; i++) if (logs[i].minute == m) count++;
            if (count > 0) System.out.println("Minute " + m + ": " + count + " requests");
        }
    }

    // custom base path for all output files
    static final String BASE_PATH =
        "C:\\Users\\yuva teja\\eclipse-workspace\\javaproject\\src\\javaproject\\";

    // =============== 9. EXPORT IP STATS TO CSV FILE ==================
    static void exportIpStats(LogEntry[] logs, int n) {
        if (n == 0) {
            System.out.println("No logs. Please parse first.");
            return;
        }

        String[] ips = new String[1000];
        int[] hits = new int[1000];
        int[] errs = new int[1000];
        int size = 0;

        for (int i = 0; i < n; i++) {
            String ip = logs[i].ip;
            int j;
            for (j = 0; j < size; j++) {
                if (ips[j].equals(ip)) {
                    hits[j]++;
                    if (logs[i].isError) errs[j]++;
                    break;
                }
            }
            if (j == size) {
                ips[size] = ip;
                hits[size] = 1;
                errs[size] = logs[i].isError ? 1 : 0;
                size++;
            }
        }

        try {
            String path = BASE_PATH + "ip_stats.csv";
            PrintWriter pw = new PrintWriter(new FileWriter(path));
            pw.println("IP,Hits,ErrorPercent");
            for (int i = 0; i < size; i++) {
                double ep = hits[i] == 0 ? 0.0 : (errs[i] * 100.0 / hits[i]);
                pw.println(ips[i] + "," + hits[i] + "," + ep);
            }
            pw.close();
            System.out.println("Exported ip_stats.csv to: " + path);
        } catch (Exception e) {
            System.out.println("Cannot write ip_stats.csv: " + e.getMessage());
        }
    }

    // =============== 10. EXPORT ERROR LINES TO errors.txt ==================
    static void exportErrors(LogEntry[] logs, int n) {
        if (n == 0) {
            System.out.println("No logs. Please parse first.");
            return;
        }
        try {
            String path = BASE_PATH + "errors.txt";
            PrintWriter pw = new PrintWriter(new FileWriter(path));
            for (int i = 0; i < n; i++) {
                if (logs[i].isError) {
                    pw.println(logs[i].ip + " " + logs[i].endpoint + " " + logs[i].status);
                }
            }
            pw.close();
            System.out.println("Exported errors.txt to: " + path);
        } catch (Exception e) {
            System.out.println("Cannot write errors.txt: " + e.getMessage());
        }
    }

    // =============== 11. RUN ANOMALY RULES (CHAIN) ==================
    static void runRules(LogEntry[] logs, int n) {
        if (n == 0) {
            System.out.println("No logs. Please parse first.");
            return;
        }

        String[] ips = new String[1000];
        int[] hits = new int[1000];
        int size = buildIpStats(logs, n, ips, hits);

        AnomalyRule[] rules = new AnomalyRule[2];
        rules[0] = new HighTrafficRule(3);
        rules[1] = new ErrorRule();

        System.out.println("Anomalies:");
        for (int i = 0; i < n; i++) {
            for (int r = 0; r < rules.length; r++) {
                if (rules[r].isAnomalous(logs[i], ips, hits, size)) {
                    System.out.println(rules[r].name() + " -> " +
                            logs[i].ip + " " + logs[i].endpoint + " " + logs[i].status);
                }
            }
        }
    }

    // =============== 12. MAIN MENU (CLI) ==================
    public static void main(String[] args) {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        LogEntry[] logs = new LogEntry[1000];
        int logCount = 0;

        while (true) {
            try {
                System.out.println("\n=== NETWORK LOG ANALYZER ===");
                System.out.println("1. Parse logs (access.log)");
                System.out.println("2. Report IPs");
                System.out.println("3. Error trends");
                System.out.println("4. Export ip_stats.csv");
                System.out.println("5. Export errors.txt");
                System.out.println("6. Run anomaly rules");
                System.out.println("7. Exit");
                System.out.print("Choice: ");

                String s = in.readLine();
                int ch = Integer.parseInt(s);

                if (ch == 1) {
                    LogParser p = new SimpleLogParser();
                    logCount = p.parse("access.log", logs);
                    System.out.println("Parsed " + logCount + " lines.");
                } else if (ch == 2) {
                    if (logCount == 0) {
                        System.out.println("No logs. Parse first.");
                    } else {
                        String[] ips = new String[1000];
                        int[] hits = new int[1000];
                        int size = buildIpStats(logs, logCount, ips, hits);
                        System.out.println("IP hit counts:");
                        for (int i = 0; i < size; i++) {
                            System.out.println(ips[i] + " -> " + hits[i]);
                        }
                        showSlidingWindow(logs, logCount, 5);
                    }
                } else if (ch == 3) {
                    showErrorTrends(logs, logCount);
                } else if (ch == 4) {
                    exportIpStats(logs, logCount);
                } else if (ch == 5) {
                    exportErrors(logs, logCount);
                } else if (ch == 6) {
                    runRules(logs, logCount);
                } else if (ch == 7) {
                    System.out.println("Bye.");
                    break;
                } else {
                    System.out.println("Wrong choice. Please enter a number 1-7.");
                }
            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }
    }
}
