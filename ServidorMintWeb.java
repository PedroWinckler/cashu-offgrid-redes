import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Locale;
import java.util.UUID;

/**
 * Trabalho de Redes de Computadores - Turma 02 (Faculdade FANS)
 * Grupo 5 - Tema 5: A Economia (Júlio César e Pedro Winckler)
 * Servidor Local (Mint) em Java puro com interface Web para demonstração em localhost.
 *
 * Como rodar:
 *   javac ServidorMintWeb.java
 *   java ServidorMintWeb
 * Depois abra no navegador: http://localhost:8080
 */
public class ServidorMintWeb {

    // Classe que representa o Token (ficha digital) — mesma lógica do artigo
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

        // Reconstrói um Token a partir da string recebida via rede/QR Code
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

        // 1. Emissão: cria um token novo para o usuário
        public synchronized Token emitirToken(int valor) {
            String codigoUnico = UUID.randomUUID().toString().substring(0, 8);
            totalEmitidos++;
            return new Token(codigoUnico, valor);
        }

        // 3. Conciliação (Swap): verifica se o token já foi gasto e troca por um novo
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

    private static final ServidorMint servidor = new ServidorMint();

    public static void main(String[] args) throws IOException {
        int porta = 8080;
        HttpServer http = HttpServer.create(new InetSocketAddress(porta), 0);

        // Rota principal: entrega a interface visual (index.html)
        http.createContext("/", exchange -> {
            String caminho = exchange.getRequestURI().getPath();
            if (!"/".equals(caminho) && !"/index.html".equals(caminho)) {
                enviarTexto(exchange, 404, "text/plain; charset=utf-8", "Nao encontrado");
                return;
            }
            Path arquivoHtml = localizarIndexHtml();
            if (arquivoHtml == null || !Files.exists(arquivoHtml)) {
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

        // Rota 1: Emissão de token (Fase 1 - LAN Wi-Fi)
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
            enviarJson(exchange, 200, json);
        });

        // Rota 2: Conciliação / Swap e bloqueio de gasto duplo (Fase 3 e Teste de Segurança)
        http.createContext("/api/conciliar", exchange -> {
            long inicio = System.nanoTime();
            String tokenParam = obterParametro(exchange, "token");
            Token recebido = Token.deTexto(tokenParam);

            if (recebido == null) {
                double tempoMs = (System.nanoTime() - inicio) / 1_000_000.0;
                String json = String.format(Locale.US,
                        "{\"ok\":false,\"erro\":\"INVALIDO\",\"mensagem\":\"Formato invalido. Use: cashuA_50BRL_xxxxxxxx\",\"tempoMs\":%.2f}",
                        tempoMs);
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
                enviarJson(exchange, 409, json);
                return;
            }

            String novoTexto = novoToken.gerarTextoToken();
            int tamanhoBytes = novoTexto.getBytes(StandardCharsets.UTF_8).length;
            String json = String.format(Locale.US,
                    "{\"ok\":true,\"tokenAntigo\":\"%s\",\"novoToken\":\"%s\",\"codigo\":\"%s\",\"valor\":%d,\"bytes\":%d,\"tempoMs\":%.2f,\"mensagem\":\"Token validado! Codigo antigo invalidado e novo token emitido.\"}",
                    escapeJson(recebido.gerarTextoToken()), escapeJson(novoTexto),
                    escapeJson(novoToken.codigo), novoToken.valor, tamanhoBytes, tempoMs);
            enviarJson(exchange, 200, json);
        });

        // Rota 3: Status ao vivo do Mint (lista tokensUsados + contadores)
        http.createContext("/api/status", exchange -> {
            StringBuilder lista = new StringBuilder("[");
            synchronized (servidor) {
                for (int i = 0; i < servidor.tokensUsados.size(); i++) {
                    if (i > 0) lista.append(",");
                    lista.append("\"").append(escapeJson(servidor.tokensUsados.get(i))).append("\"");
                }
                lista.append("]");
                String json = String.format(Locale.US,
                        "{\"emitidos\":%d,\"conciliados\":%d,\"bloqueados\":%d,\"tokensUsados\":%s}",
                        servidor.totalEmitidos, servidor.totalConciliados, servidor.totalBloqueados, lista.toString());
                enviarJson(exchange, 200, json);
            }
        });

        // Rota 4: Resetar simulação para nova apresentação
        http.createContext("/api/reset", exchange -> {
            servidor.resetar();
            enviarJson(exchange, 200, "{\"ok\":true}");
        });

        http.setExecutor(null);
        http.start();

        System.out.println("============================================================");
        System.out.println("  SERVIDOR LOCAL (MINT) - CASHU OFF-GRID (JAVA PURO)");
        System.out.println("  Tema 5: A Economia | Julio Cesar e Pedro Winckler");
        System.out.println("============================================================");
        System.out.println("  Acesse no navegador: http://localhost:" + porta);
        System.out.println("  Wireshark (Loopback): filtre por -> http");
        System.out.println("  Pressione Ctrl+C para encerrar.");
        System.out.println("============================================================");
    }

    private static Path localizarIndexHtml() {
        Path local = Paths.get("index.html");
        if (Files.exists(local)) return local;
        try {
            Path dirClasse = Paths.get(ServidorMintWeb.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            if (!Files.isDirectory(dirClasse)) {
                dirClasse = dirClasse.getParent();
            }
            if (dirClasse != null) {
                Path aoLado = dirClasse.resolve("index.html");
                if (Files.exists(aoLado)) return aoLado;
            }
        } catch (Exception ignored) {}
        return null;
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
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
