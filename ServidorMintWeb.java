import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

/**
 * Trabalho de Redes de Computadores - Turma 02 (Faculdade FANS)
 * Prof. Jhones Sena | Autores: Julio Cesar e Pedro Winckler
 *
 * Servidor unificado em Java puro (zero dependencias externas):
 *  - Modulo 1 (Tema 5 - A Economia): Servidor Local Mint (Cashu Off-Grid)
 *  - Modulo 2 (#PAINEL_WSHARK): Gateway local-first para Wireshark MCP + motor PCAP real
 *
 * Como rodar:
 *   javac ServidorMintWeb.java PcapEngine.java WiresharkMcpBridge.java
 *   java ServidorMintWeb
 * Depois abra no navegador: http://127.0.0.1:8080
 */
public class ServidorMintWeb {

    // Classe que representa o Token (ficha digital) — mesma logica do artigo
    static class Token {
        String codigo;
        int valor;

        public Token(String codigo, int valor) {
            this.codigo = codigo;
            this.valor = valor;
        }

        // Transforma em texto simples para enviar por QR Code ou Bluetooth
        public String gerarTextoToken() {
            return "cashuA_" + valor + "BRL_" + codigo;
        }

        // Reconstroi um Token a partir da string recebida via rede/QR Code
        public static Token deTexto(String texto) {
            if (texto == null) return null;
            String limpo = texto.trim();
            if (!limpo.startsWith("cashuA_")) return null;
            String[] partes = limpo.split("_");
            if (partes.length != 3 || !partes[1].endsWith("BRL")) return null;
            try {
                int val = Integer.parseInt(partes[1].replace("BRL", ""));
                String cod = partes[2].trim();
                if (val <= 0 || cod.isEmpty()) return null;
                return new Token(cod, val);
            } catch (NumberFormatException e) {
                return null;
            }
        }
    }

    // Classe que representa o Servidor Local (Mint) rodando na rede local
    static class ServidorMint {
        ArrayList<String> tokensUsados = new ArrayList<>();
        int totalEmitidos = 0;
        int totalConciliados = 0;
        int totalBloqueados = 0;

        public synchronized Token emitirToken(int valor) {
            String codigoUnico = UUID.randomUUID().toString().substring(0, 8);
            totalEmitidos++;
            return new Token(codigoUnico, valor);
        }

        public synchronized Token conciliarToken(Token tokenRecebido) {
            if (tokensUsados.contains(tokenRecebido.codigo)) {
                totalBloqueados++;
                System.out.println("[MINT] BLOQUEADO (409): Token " + tokenRecebido.gerarTextoToken() + " ja foi gasto antes!");
                return null;
            }
            tokensUsados.add(tokenRecebido.codigo);
            totalConciliados++;
            Token novo = emitirToken(tokenRecebido.valor);
            System.out.println("[MINT] CONCILIADO (200): " + tokenRecebido.gerarTextoToken() + " -> Novo: " + novo.gerarTextoToken());
            return novo;
        }

        public synchronized void resetar() {
            tokensUsados.clear();
            totalEmitidos = 0;
            totalConciliados = 0;
            totalBloqueados = 0;
            System.out.println("[MINT] Estado reiniciado para nova demonstracao.");
        }
    }

    private static final int MAX_UPLOAD_BYTES = 50 * 1024 * 1024; // 50 MiB
    private static final DateTimeFormatter FILE_TS = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneId.systemDefault());

    private static final ServidorMint servidor = new ServidorMint();
    private static final List<PcapEngine.MintPacketRecord> mintTrafficLog = Collections.synchronizedList(new ArrayList<>());
    private static Path capturesDir;
    private static WiresharkMcpBridge mcpBridge;

    public static void main(String[] args) throws IOException {
        int porta = parsePort(System.getenv("PORT"), 8080);
        String host = System.getenv("HOST");
        if (host == null || host.isBlank()) host = "127.0.0.1";

        Path baseDir = localizarPastaProjeto();
        capturesDir = baseDir.resolve("data").resolve("captures").toAbsolutePath().normalize();
        Files.createDirectories(capturesDir);
        mcpBridge = new WiresharkMcpBridge(capturesDir);

        HttpServer http = HttpServer.create(new InetSocketAddress(host, porta), 0);

        // =====================================================================
        // ROTA PRINCIPAL (HTML UNIFICADO: TEMA 5 + #PAINEL_WSHARK)
        // =====================================================================
        http.createContext("/", exchange -> {
            String caminho = exchange.getRequestURI().getPath();
            if (!"/".equals(caminho) && !"/index.html".equals(caminho)) {
                enviarTexto(exchange, 404, "text/plain; charset=utf-8", "Nao encontrado");
                return;
            }
            Path arquivoHtml = baseDir.resolve("index.html");
            if (!Files.exists(arquivoHtml)) {
                enviarTexto(exchange, 500, "text/plain; charset=utf-8",
                        "Erro: coloque o arquivo index.html na mesma pasta do ServidorMintWeb.java");
                return;
            }
            byte[] conteudo = Files.readAllBytes(arquivoHtml);
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, conteudo.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(conteudo);
            }
        });

        // =====================================================================
        // ROTAS DO TEMA 5: SERVIDOR LOCAL MINT (CASHU OFF-GRID)
        // =====================================================================
        http.createContext("/api/emitir", exchange -> {
            long inicio = System.nanoTime();
            int valor = 50;
            String valorParam = obterParametro(exchange, "valor");
            if (valorParam != null) {
                try {
                    int v = Integer.parseInt(valorParam);
                    if (v > 0 && v <= 100000) valor = v;
                } catch (NumberFormatException ignored) {}
            }

            Token token = servidor.emitirToken(valor);
            String texto = token.gerarTextoToken();
            int tamanhoBytes = texto.getBytes(StandardCharsets.UTF_8).length;
            double tempoMs = (System.nanoTime() - inicio) / 1_000_000.0;

            System.out.println("[MINT] EMISSAO (200): " + texto + " (" + tamanhoBytes + " bytes)");

            String json = String.format(Locale.US,
                    "{\"ok\":true,\"token\":\"%s\",\"codigo\":\"%s\",\"valor\":%d,\"bytes\":%d,\"tempoMs\":%.2f}",
                    escapeJson(texto), escapeJson(token.codigo), token.valor, tamanhoBytes, tempoMs);

            registrarPacoteMint(exchange, 200, "OK", json);
            enviarJson(exchange, 200, json);
        });

        http.createContext("/api/conciliar", exchange -> {
            long inicio = System.nanoTime();
            String tokenParam = obterParametro(exchange, "token");
            Token recebido = Token.deTexto(tokenParam);

            if (recebido == null) {
                double tempoMs = (System.nanoTime() - inicio) / 1_000_000.0;
                String json = String.format(Locale.US,
                        "{\"ok\":false,\"erro\":\"INVALIDO\",\"mensagem\":\"Formato invalido. Use: cashuA_50BRL_xxxxxxxx\",\"tempoMs\":%.2f}",
                        tempoMs);
                registrarPacoteMint(exchange, 400, "Bad Request", json);
                enviarJson(exchange, 400, json);
                return;
            }

            Token novoToken = servidor.conciliarToken(recebido);
            double tempoMs = (System.nanoTime() - inicio) / 1_000_000.0;

            if (novoToken == null) {
                String msg = "ERRO: Esse token ja foi usado antes (Gasto Duplo bloqueado)!";
                int tamanhoErro = msg.getBytes(StandardCharsets.UTF_8).length;
                String json = String.format(Locale.US,
                        "{\"ok\":false,\"erro\":\"GASTO_DUPLO\",\"tokenAntigo\":\"%s\",\"bytes\":%d,\"mensagem\":\"%s\",\"tempoMs\":%.2f}",
                        escapeJson(recebido.gerarTextoToken()), tamanhoErro, escapeJson(msg), tempoMs);
                registrarPacoteMint(exchange, 409, "Conflict", json);
                enviarJson(exchange, 409, json);
                return;
            }

            String novoTexto = novoToken.gerarTextoToken();
            int tamanhoBytes = novoTexto.getBytes(StandardCharsets.UTF_8).length;
            String json = String.format(Locale.US,
                    "{\"ok\":true,\"tokenAntigo\":\"%s\",\"novoToken\":\"%s\",\"codigo\":\"%s\",\"valor\":%d,\"bytes\":%d,\"tempoMs\":%.2f,\"mensagem\":\"Token validado! Codigo antigo invalidado e novo token emitido.\"}",
                    escapeJson(recebido.gerarTextoToken()), escapeJson(novoTexto),
                    escapeJson(novoToken.codigo), novoToken.valor, tamanhoBytes, tempoMs);
            registrarPacoteMint(exchange, 200, "OK", json);
            enviarJson(exchange, 200, json);
        });

        http.createContext("/api/status", exchange -> {
            StringBuilder lista = new StringBuilder("[");
            synchronized (servidor) {
                for (int i = 0; i < servidor.tokensUsados.size(); i++) {
                    if (i > 0) lista.append(",");
                    lista.append("\"").append(escapeJson(servidor.tokensUsados.get(i))).append("\"");
                }
                lista.append("]");
                String json = String.format(Locale.US,
                        "{\"emitidos\":%d,\"conciliados\":%d,\"bloqueados\":%d,\"tokensUsados\":%s,\"mintTrafficCount\":%d}",
                        servidor.totalEmitidos, servidor.totalConciliados, servidor.totalBloqueados,
                        lista.toString(), mintTrafficLog.size());
                enviarJson(exchange, 200, json);
            }
        });

        http.createContext("/api/reset", exchange -> {
            servidor.resetar();
            mintTrafficLog.clear();
            enviarJson(exchange, 200, "{\"ok\":true}");
        });

        // =====================================================================
        // ROTAS DO #PAINEL_WSHARK (OBSERVATORIO DE REDE + WIRESHARK MCP)
        // =====================================================================

        // 1. Diagnostico de saude do Wireshark MCP e motor PCAP
        http.createContext("/api/wshark/health", exchange -> {
            boolean connected = mcpBridge.tryConnect();
            boolean canLiveCapture = connected && mcpBridge.hasTool("wireshark_capture");
            String mode = connected ? "wireshark-mcp" : "java-pcap-native";
            String detail = connected
                    ? "Wireshark MCP conectado (perfil full, " + mcpBridge.getToolCount() + " ferramentas)."
                    : "Wireshark MCP ausente no PATH; operando com motor PCAP nativo Java (upload .pcap, PCAP real do Mint e ARP local ativos).";
            String json = "{"
                    + "\"ok\":true,"
                    + "\"mode\":\"" + mode + "\","
                    + "\"mcpConnected\":" + connected + ","
                    + "\"toolCount\":" + mcpBridge.getToolCount() + ","
                    + "\"tsharkDetected\":" + mcpBridge.isTsharkDetected() + ","
                    + "\"canLiveCapture\":" + canLiveCapture + ","
                    + "\"mintRecordedRequests\":" + mintTrafficLog.size() + ","
                    + "\"detail\":\"" + escapeJson(detail) + "\""
                    + "}";
            enviarJson(exchange, 200, json);
        });

        // 2. Interfaces de rede do sistema + MCP
        http.createContext("/api/wshark/interfaces", exchange -> {
            List<PcapEngine.HostInterface> osIfaces = PcapEngine.listSystemInterfaces();
            String mcpRaw = null;
            if (mcpBridge.isConnected() && mcpBridge.hasTool("wireshark_list_interfaces")) {
                mcpRaw = mcpBridge.callToolRaw("wireshark_list_interfaces", "{}");
            }
            String json = "{"
                    + "\"ok\":true,"
                    + "\"interfaces\":" + PcapEngine.hostInterfacesToJson(osIfaces) + ","
                    + "\"mcpAvailable\":" + (mcpRaw != null)
                    + "}";
            enviarJson(exchange, 200, json);
        });

        // 3. Listar capturas ja salvas em data/captures/
        http.createContext("/api/wshark/captures", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("/api/wshark/captures/download".equals(path)) {
                handleDownloadCapture(exchange);
                return;
            }
            List<Path> files = new ArrayList<>();
            try (Stream<Path> stream = Files.list(capturesDir)) {
                stream.filter(Files::isRegularFile)
                      .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).matches(".*\\.(pcap|pcapng|cap)$"))
                      .sorted(Comparator.comparingLong(ServidorMintWeb::lastModifiedSafe).reversed())
                      .forEach(files::add);
            }
            StringBuilder sb = new StringBuilder("{\"ok\":true,\"captures\":[");
            for (int i = 0; i < files.size(); i++) {
                if (i > 0) sb.append(",");
                Path f = files.get(i);
                sb.append("{\"name\":\"").append(escapeJson(f.getFileName().toString()))
                  .append("\",\"bytes\":").append(Files.size(f))
                  .append(",\"modifiedAt\":\"").append(Instant.ofEpochMilli(lastModifiedSafe(f))).append("\"}");
            }
            sb.append("]}");
            enviarJson(exchange, 200, sb.toString());
        });

        // 4. Exportar o trafego real do Mint Cashu em .pcap e analisar no painel
        http.createContext("/api/wshark/capture-mint", exchange -> {
            List<PcapEngine.MintPacketRecord> snapshot;
            synchronized (mintTrafficLog) {
                snapshot = new ArrayList<>(mintTrafficLog);
            }
            if (snapshot.isEmpty()) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Ainda nao ha requisicoes HTTP registradas no Mint. Faca primeiro uma Emissao ou Conciliacao na aba Cashu Off-Grid!\"}");
                return;
            }
            String fileName = "mint-cashu-" + FILE_TS.format(Instant.now()) + ".pcap";
            Path outFile = capturesDir.resolve(fileName);
            PcapEngine.writeMintRecordsToPcap(snapshot, outFile);

            String sourceLabel = mcpBridge.isConnected()
                    ? "Wireshark MCP + PCAP real do Mint"
                    : "PCAP real do Mint (libpcap v2.4 · Motor Java)";
            if (mcpBridge.isConnected()) {
                mcpBridge.runSecurityDetectorsViaMcp(outFile);
            }
            String analysisJson = PcapEngine.analyzePcapToJson(outFile, sourceLabel);
            enviarJson(exchange, 200, analysisJson);
        });

        // 5. Upload de arquivo .pcap / .pcapng / .cap para analise
        http.createContext("/api/wshark/upload", exchange -> {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                enviarJson(exchange, 405, "{\"ok\":false,\"error\":\"Use POST para enviar uma captura.\"}");
                return;
            }
            String origName = obterParametro(exchange, "filename");
            if (origName == null || origName.isBlank()) origName = "upload.pcap";
            String cleanName = Paths.get(origName).getFileName().toString().replaceAll("[^a-zA-Z0-9._-]", "_");
            if (!cleanName.toLowerCase(Locale.ROOT).matches(".*\\.(pcap|pcapng|cap)$")) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Envie um arquivo .pcap, .pcapng ou .cap valido.\"}");
                return;
            }
            byte[] body = readBoundedBody(exchange.getRequestBody(), MAX_UPLOAD_BYTES);
            if (body == null) {
                enviarJson(exchange, 413, "{\"ok\":false,\"error\":\"Arquivo ultrapassa o limite local de 50 MiB.\"}");
                return;
            }
            if (body.length < 24) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Arquivo muito pequeno para ser uma captura PCAP valida.\"}");
                return;
            }

            String savedName = FILE_TS.format(Instant.now()) + "-" + cleanName;
            Path target = resolveSafeCapture(savedName);
            Files.write(target, body);

            try {
                if (mcpBridge.isConnected()) {
                    mcpBridge.runSecurityDetectorsViaMcp(target);
                }
                String sourceLabel = mcpBridge.isConnected() ? "wireshark-mcp (upload)" : "Upload PCAP (Motor Java)";
                String analysisJson = PcapEngine.analyzePcapToJson(target, sourceLabel);
                enviarJson(exchange, 200, analysisJson);
            } catch (IOException e) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        });

        // 6. Analisar uma captura ja salva em data/captures/
        http.createContext("/api/wshark/analyze-existing", exchange -> {
            String file = obterParametro(exchange, "file");
            Path target = resolveSafeCapture(file);
            if (target == null || !Files.exists(target)) {
                enviarJson(exchange, 404, "{\"ok\":false,\"error\":\"Captura nao encontrada em data/captures/.\"}");
                return;
            }
            try {
                String sourceLabel = mcpBridge.isConnected() ? "wireshark-mcp (local)" : "Captura local (Motor Java)";
                String analysisJson = PcapEngine.analyzePcapToJson(target, sourceLabel);
                enviarJson(exchange, 200, analysisJson);
            } catch (IOException e) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        });

        // 7. Observar dispositivos na LAN via tabela ARP do SO (exige consent=true)
        http.createContext("/api/wshark/lan-devices", exchange -> {
            String consent = obterParametro(exchange, "consent");
            if (!"true".equalsIgnoreCase(consent)) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Confirme que voce tem autorizacao para observar esta rede local (consent=true).\"}");
                return;
            }
            List<PcapEngine.LanDevice> devices = PcapEngine.discoverLanDevicesFromArp();
            String savePcap = obterParametro(exchange, "savePcap");
            String analysisJson = null;

            if ("true".equalsIgnoreCase(savePcap) && !devices.isEmpty()) {
                List<PcapEngine.HostInterface> ifaces = PcapEngine.listSystemInterfaces();
                String myIp = ifaces.stream().filter(i -> !i.loopback).map(i -> i.ipv4).findFirst().orElse("192.168.1.10");
                String fileName = "lan-arp-" + FILE_TS.format(Instant.now()) + ".pcap";
                Path pcapPath = capturesDir.resolve(fileName);
                PcapEngine.writeLanDevicesToPcap(devices, myIp, pcapPath);
                analysisJson = PcapEngine.analyzePcapToJson(pcapPath, "Snapshot ARP LAN (libpcap v2.4)");
            }

            StringBuilder sb = new StringBuilder();
            sb.append("{\"ok\":true,\"observedAt\":\"").append(Instant.now()).append("\",");
            sb.append("\"devices\":").append(PcapEngine.lanDevicesToJson(devices));
            if (analysisJson != null) {
                sb.append(",\"analysis\":").append(analysisJson);
            }
            sb.append("}");
            enviarJson(exchange, 200, sb.toString());
        });

        // 8. Captura ao vivo real via Wireshark MCP (wireshark_capture)
        http.createContext("/api/wshark/live-capture", exchange -> {
            String consent = obterParametro(exchange, "consent");
            if (!"true".equalsIgnoreCase(consent)) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Consentimento obrigatorio: confirme autorizacao antes de capturar trafego ao vivo.\"}");
                return;
            }
            String iface = obterParametro(exchange, "interface");
            String durParam = obterParametro(exchange, "duration");
            String filter = obterParametro(exchange, "filter");
            if (filter == null) filter = "";
            int duration = 15;
            try { duration = Integer.parseInt(durParam); } catch (Exception ignored) {}
            if (duration < 5 || duration > 300) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"A duracao deve estar entre 5 e 300 segundos.\"}");
                return;
            }
            if (filter.length() > 512) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"O filtro BPF deve ter no maximo 512 caracteres.\"}");
                return;
            }
            if (!mcpBridge.tryConnect() || !mcpBridge.hasTool("wireshark_capture")) {
                enviarJson(exchange, 503, "{\"ok\":false,\"error\":\"Captura ao vivo via dumpcap requer Wireshark + wireshark-mcp instalado (pip install \\\"wireshark-mcp[index]\\\"). Voce ainda pode usar o PCAP real do Mint, Upload de .pcap e Dispositivos LAN!\"}");
                return;
            }
            if (iface == null || iface.isBlank()) {
                enviarJson(exchange, 400, "{\"ok\":false,\"error\":\"Selecione uma interface de rede valida.\"}");
                return;
            }
            String fileName = "live-" + FILE_TS.format(Instant.now()) + ".pcap";
            Path outFile = capturesDir.resolve(fileName);
            String mcpResp = mcpBridge.captureLiveViaMcp(iface.trim(), outFile, duration, filter.trim());
            if (mcpResp == null || !Files.exists(outFile)) {
                enviarJson(exchange, 500, "{\"ok\":false,\"error\":\"Falha ao capturar trafego via wireshark_capture.\"}");
                return;
            }
            try {
                String analysisJson = PcapEngine.analyzePcapToJson(outFile, "Wireshark MCP (captura ao vivo)");
                enviarJson(exchange, 200, analysisJson);
            } catch (IOException e) {
                enviarJson(exchange, 200, "{\"ok\":true,\"fileName\":\"" + escapeJson(fileName) + "\",\"note\":\"" + escapeJson(e.getMessage()) + "\"}");
            }
        });

        http.setExecutor(Executors.newCachedThreadPool());
        http.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> mcpBridge.close()));

        System.out.println("==================================================================");
        System.out.println("  TEMA 5 (CASHU OFF-GRID) + #PAINEL_WSHARK (WIRESHARK MCP)");
        System.out.println("  Faculdade FANS | Autores: Julio Cesar e Pedro Winckler");
        System.out.println("==================================================================");
        System.out.println("  Painel web local: http://" + host + ":" + porta);
        System.out.println("  Pasta de capturas (WIRESHARK_MCP_ALLOWED_DIRS): " + capturesDir);
        System.out.println("  Pressione Ctrl+C para encerrar.");
        System.out.println("==================================================================");
    }

    private static void handleDownloadCapture(HttpExchange exchange) throws IOException {
        String file = obterParametro(exchange, "file");
        Path target = resolveSafeCapture(file);
        if (target == null || !Files.exists(target)) {
            enviarTexto(exchange, 404, "text/plain; charset=utf-8", "Captura nao encontrada.");
            return;
        }
        byte[] bytes = Files.readAllBytes(target);
        exchange.getResponseHeaders().set("Content-Type", "application/vnd.tcpdump.pcap");
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + target.getFileName().toString() + "\"");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void registrarPacoteMint(HttpExchange exchange, int statusCode, String statusText, String responseJson) {
        try {
            InetSocketAddress remote = exchange.getRemoteAddress();
            InetSocketAddress local = exchange.getLocalAddress();
            String srcIp = remote != null && remote.getAddress() != null ? remote.getAddress().getHostAddress() : "192.168.1.25";
            int srcPort = remote != null ? remote.getPort() : 54000;
            String dstIp = local != null && local.getAddress() != null ? local.getAddress().getHostAddress() : "192.168.1.10";
            int dstPort = local != null ? local.getPort() : 8080;

            // Mapeia loopback para IPs didaticos da LAN apenas se necessario? Mantemos o IP real observado!
            if ("0:0:0:0:0:0:0:1".equals(srcIp) || "::1".equals(srcIp)) srcIp = "127.0.0.1";
            if ("0:0:0:0:0:0:0:1".equals(dstIp) || "::1".equals(dstIp)) dstIp = "127.0.0.1";

            String method = exchange.getRequestMethod();
            String uri = exchange.getRequestURI().toString();
            String reqText = method + " " + uri + " HTTP/1.1\r\nHost: " + dstIp + ":" + dstPort + "\r\nUser-Agent: CashuOffGrid-Client\r\n\r\n";
            String respText = "HTTP/1.1 " + statusCode + " " + statusText + "\r\nContent-Type: application/json\r\nContent-Length: "
                    + responseJson.getBytes(StandardCharsets.UTF_8).length + "\r\n\r\n" + responseJson;

            mintTrafficLog.add(new PcapEngine.MintPacketRecord(
                    System.currentTimeMillis(), srcIp, srcPort, dstIp, dstPort,
                    method, uri, statusCode, reqText, respText));
            if (mintTrafficLog.size() > 500) {
                mintTrafficLog.remove(0);
            }
        } catch (Exception ignored) {}
    }

    private static Path resolveSafeCapture(String fileName) {
        if (fileName == null || fileName.isBlank()) return null;
        String clean = Paths.get(fileName).getFileName().toString();
        Path resolved = capturesDir.resolve(clean).normalize();
        if (!resolved.startsWith(capturesDir)) return null;
        return resolved;
    }

    private static byte[] readBoundedBody(InputStream is, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) return null;
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static long lastModifiedSafe(Path p) {
        try { return Files.getLastModifiedTime(p).toMillis(); } catch (IOException e) { return 0L; }
    }

    private static int parsePort(String raw, int fallback) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            int p = Integer.parseInt(raw.trim());
            return (p >= 1024 && p <= 65535) ? p : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static Path localizarPastaProjeto() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.exists(cwd.resolve("index.html"))) return cwd;
        try {
            Path dirClasse = Paths.get(ServidorMintWeb.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (!Files.isDirectory(dirClasse)) dirClasse = dirClasse.getParent();
            if (dirClasse != null && Files.exists(dirClasse.resolve("index.html"))) return dirClasse;
        } catch (Exception ignored) {}
        return cwd;
    }

    private static String obterParametro(HttpExchange exchange, String chave) {
        String query = exchange.getRequestURI().getRawQuery();
        if (query == null || query.isEmpty()) return null;
        for (String par : query.split("&")) {
            String[] kv = par.split("=", 2);
            if (kv.length == 2 && kv[0].equals(chave)) {
                try {
                    return URLDecoder.decode(kv[1], "UTF-8");
                } catch (Exception e) {
                    return kv[1];
                }
            }
        }
        return null;
    }

    private static void enviarJson(HttpExchange exchange, int status, String json) throws IOException {
        enviarTexto(exchange, status, "application/json; charset=utf-8", json);
    }

    private static void enviarTexto(HttpExchange exchange, int status, String contentType, String texto) throws IOException {
        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String escapeJson(String s) {
        return PcapEngine.esc(s);
    }
}
