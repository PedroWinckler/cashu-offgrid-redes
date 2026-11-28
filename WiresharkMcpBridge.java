import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cliente MCP (Model Context Protocol - JSON-RPC 2.0 sobre stdio) em Java puro
 * para integracao com o servidor Wireshark MCP (https://github.com/bx33661/Wireshark-MCP).
 *
 * - Auto-detecta binarios do Wireshark no Windows (C:\Program Files\Wireshark)
 * - Define WIRESHARK_MCP_ALLOWED_DIRS apontando exclusivamente para data/captures/
 * - Degrada de forma segura caso wireshark-mcp nao esteja instalado na maquina
 *
 * Autores: Julio Cesar e Pedro Winckler (#PAINEL_WSHARK + Tema 5)
 */
public class WiresharkMcpBridge {

    private final Path allowedCapturesDir;
    private Process process;
    private BufferedWriter stdin;
    private BufferedReader stdout;
    private final AtomicInteger nextId = new AtomicInteger(1);
    private final List<String> advertisedTools = new ArrayList<>();
    private String lastError = null;
    private boolean tsharkDetected = false;

    public WiresharkMcpBridge(Path allowedCapturesDir) {
        this.allowedCapturesDir = allowedCapturesDir.toAbsolutePath().normalize();
        this.tsharkDetected = detectTsharkAvailable();
    }

    public synchronized boolean isConnected() {
        return process != null && process.isAlive() && !advertisedTools.isEmpty();
    }

    public synchronized boolean isTsharkDetected() {
        return tsharkDetected;
    }

    public synchronized int getToolCount() {
        return advertisedTools.size();
    }

    public synchronized boolean hasTool(String toolName) {
        return advertisedTools.contains(toolName);
    }

    public synchronized String getLastError() {
        return lastError;
    }

    public synchronized boolean tryConnect() {
        if (isConnected()) return true;
        close();

        String cmd = System.getenv("WIRESHARK_MCP_COMMAND");
        if (cmd == null || cmd.isBlank()) cmd = "wireshark-mcp";
        String argsEnv = System.getenv("WIRESHARK_MCP_ARGS");
        List<String> command = new ArrayList<>();
        command.add(cmd);
        if (argsEnv == null || argsEnv.isBlank()) {
            command.addAll(Arrays.asList("serve", "--profile", "full"));
        } else {
            command.addAll(Arrays.asList(argsEnv.trim().split("\\s+")));
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            Map<String, String> env = pb.environment();
            env.put("WIRESHARK_MCP_ALLOWED_DIRS", allowedCapturesDir.toString());
            injectWindowsWiresharkEnv(env);

            process = pb.start();
            stdin = new BufferedWriter(new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8));
            stdout = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));

            // 1. Handshake MCP: initialize
            String initResp = sendRequest("initialize",
                    "{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"painel-wshark-tema5\",\"version\":\"1.0.0\"}}");
            if (initResp == null) {
                lastError = "wireshark-mcp nao respondeu ao handshake MCP.";
                close();
                return false;
            }

            // 2. Notification: notifications/initialized
            sendNotification("notifications/initialized", "{}");

            // 3. Descobrir ferramentas disponiveis (tools/list)
            String toolsResp = sendRequest("tools/list", "{}");
            advertisedTools.clear();
            if (toolsResp != null) {
                Matcher m = Pattern.compile("\"name\"\\s*:\\s*\"(wireshark_[a-z0-9_]+)\"").matcher(toolsResp);
                while (m.find()) {
                    String name = m.group(1);
                    if (!advertisedTools.contains(name)) advertisedTools.add(name);
                }
            }
            lastError = null;
            return !advertisedTools.isEmpty();
        } catch (Exception e) {
            lastError = "Wireshark MCP nao encontrado no ambiente (" + e.getMessage() + ").";
            close();
            return false;
        }
    }

    public synchronized String callToolRaw(String toolName, String argumentsJson) {
        if (!isConnected() && !tryConnect()) return null;
        if (!hasTool(toolName)) return null;
        try {
            String params = "{\"name\":\"" + PcapEngine.esc(toolName) + "\",\"arguments\":" + argumentsJson + "}";
            return sendRequest("tools/call", params);
        } catch (Exception e) {
            lastError = "Erro ao executar " + toolName + ": " + e.getMessage();
            return null;
        }
    }

    public synchronized String captureLiveViaMcp(String iface, Path outputFile, int durationSeconds, String captureFilter) {
        String args = "{\"interface\":\"" + PcapEngine.esc(iface) + "\","
                + "\"output_file\":\"" + PcapEngine.esc(outputFile.toAbsolutePath().toString()) + "\","
                + "\"duration_seconds\":" + durationSeconds + ","
                + "\"packet_count\":0,"
                + "\"capture_filter\":\"" + PcapEngine.esc(captureFilter == null ? "" : captureFilter) + "\","
                + "\"ring_buffer\":\"\"}";
        return callToolRaw("wireshark_capture", args);
    }

    public synchronized Map<String, Boolean> runSecurityDetectorsViaMcp(Path pcapFile) {
        Map<String, Boolean> coverage = new LinkedHashMap<>();
        String[] detectors = new String[]{
                "wireshark_extract_credentials",
                "wireshark_detect_port_scan",
                "wireshark_detect_dns_tunnel",
                "wireshark_detect_arp_spoofing",
                "wireshark_detect_protocol_anomalies",
                "wireshark_detect_beaconing",
                "wireshark_detect_exfiltration"
        };
        String args = "{\"pcap_file\":\"" + PcapEngine.esc(pcapFile.toAbsolutePath().toString()) + "\"}";
        for (String tool : detectors) {
            String res = callToolRaw(tool, args);
            coverage.put(tool, res != null && !res.contains("\"isError\":true"));
        }
        return coverage;
    }

    private String sendRequest(String method, String paramsJson) throws IOException {
        int id = nextId.getAndIncrement();
        String line = "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"" + method + "\",\"params\":" + paramsJson + "}";
        stdin.write(line);
        stdin.newLine();
        stdin.flush();

        // Aguarda resposta JSON-RPC correspondente ao id
        long deadline = System.currentTimeMillis() + 12_000L;
        while (System.currentTimeMillis() < deadline) {
            if (!process.isAlive()) return null;
            if (stdout.ready()) {
                String resp = stdout.readLine();
                if (resp == null) return null;
                if (resp.contains("\"id\":" + id) || resp.contains("\"id\": " + id)) {
                    return resp;
                }
            } else {
                try { Thread.sleep(30); } catch (InterruptedException ignored) { break; }
            }
        }
        return null;
    }

    private void sendNotification(String method, String paramsJson) throws IOException {
        String line = "{\"jsonrpc\":\"2.0\",\"method\":\"" + method + "\",\"params\":" + paramsJson + "}";
        stdin.write(line);
        stdin.newLine();
        stdin.flush();
    }

    private static void injectWindowsWiresharkEnv(Map<String, String> env) {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (!os.contains("win")) return;
        String progFiles = System.getenv("ProgramFiles");
        if (progFiles == null || progFiles.isBlank()) progFiles = "C:\\Program Files";
        Path suiteDir = Paths.get(progFiles, "Wireshark");
        Map<String, String> tools = new LinkedHashMap<>();
        tools.put("WIRESHARK_MCP_TSHARK_PATH", "tshark.exe");
        tools.put("WIRESHARK_MCP_DUMPCAP_PATH", "dumpcap.exe");
        tools.put("WIRESHARK_MCP_CAPINFOS_PATH", "capinfos.exe");
        tools.put("WIRESHARK_MCP_MERGECAP_PATH", "mergecap.exe");
        tools.put("WIRESHARK_MCP_EDITCAP_PATH", "editcap.exe");
        tools.put("WIRESHARK_MCP_TEXT2PCAP_PATH", "text2pcap.exe");
        for (Map.Entry<String, String> entry : tools.entrySet()) {
            Path exe = suiteDir.resolve(entry.getValue());
            if (!env.containsKey(entry.getKey()) && Files.exists(exe)) {
                env.put(entry.getKey(), exe.toString());
            }
        }
    }

    private static boolean detectTsharkAvailable() {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win")) {
            Path defaultExe = Paths.get("C:\\Program Files\\Wireshark\\tshark.exe");
            if (Files.exists(defaultExe)) return true;
        }
        try {
            Process p = new ProcessBuilder("tshark", "--version").start();
            return p.waitFor(3, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    public synchronized void close() {
        try { if (stdin != null) stdin.close(); } catch (Exception ignored) {}
        try { if (stdout != null) stdout.close(); } catch (Exception ignored) {}
        if (process != null) {
            process.destroyForcibly();
            process = null;
        }
        advertisedTools.clear();
    }
}
