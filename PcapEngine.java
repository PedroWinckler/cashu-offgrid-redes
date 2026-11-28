import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Motor puro em Java para:
 * 1) Gerar arquivos .pcap validos (formato libpcap v2.4 com Ethernet/IPv4/TCP/HTTP reais)
 * 2) Ler e dissecar arquivos .pcap (gerados pelo Mint ou enviados via upload)
 * 3) Executar triagem didatica Blue Team com evidencias, filtros Wireshark e comandos tshark
 * 4) Descobrir interfaces do sistema e dispositivos observados na tabela ARP local
 *
 * Faculdade FANS - Redes de Computadores (Turma 02)
 * Autores: Julio Cesar e Pedro Winckler (#PAINEL_WSHARK + Tema 5)
 */
public class PcapEngine {

    public static class MintPacketRecord {
        public final long timestampMs;
        public final String srcIp;
        public final int srcPort;
        public final String dstIp;
        public final int dstPort;
        public final String method;
        public final String uri;
        public final int statusCode;
        public final String requestText;
        public final String responseText;

        public MintPacketRecord(long timestampMs, String srcIp, int srcPort, String dstIp, int dstPort,
                                String method, String uri, int statusCode, String requestText, String responseText) {
            this.timestampMs = timestampMs;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.method = method;
            this.uri = uri;
            this.statusCode = statusCode;
            this.requestText = requestText;
            this.responseText = responseText;
        }
    }

    public static class ParsedPacket {
        public int frameNumber;
        public double relTimeSec;
        public int length;
        public String srcIp = "";
        public String dstIp = "";
        public int srcPort = 0;
        public int dstPort = 0;
        public String protocol = "ETH";
        public String info = "";
        public String payloadPreview = "";
        public int tcpFlags = 0;
    }

    public static class Finding {
        public String id;
        public String title;
        public String category;
        public String severity;     // critical, high, medium, low
        public String confidence;   // confirmed, candidate, unresolved
        public String summary;
        public List<String> evidence = new ArrayList<>();
        public String displayFilter;
        public String tsharkCommand;
        public String mitreAttack;
        public String impact;
        public List<String> mitigation = new ArrayList<>();
    }

    public static class LanDevice {
        public String ip;
        public String mac;
        public String type;
        public boolean randomizedMac;
        public String source;
    }

    public static class HostInterface {
        public String name;
        public String displayName;
        public String ipv4;
        public boolean loopback;
        public boolean up;
    }

    // =========================================================================
    // 1. GERACAO DE ARQUIVO .PCAP REAL (LIBPCAP v2.4 - ETHERNET + IPV4 + TCP)
    // =========================================================================

    public static Path writeMintRecordsToPcap(List<MintPacketRecord> records, Path outputFile) throws IOException {
        Files.createDirectories(outputFile.getParent());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Global Header libpcap (Little Endian: 0xa1b2c3d4, v2.4, snaplen 65535, linktype 1 = Ethernet)
        writeIntLE(out, 0xa1b2c3d4);
        writeShortLE(out, 2);
        writeShortLE(out, 4);
        writeIntLE(out, 0);
        writeIntLE(out, 0);
        writeIntLE(out, 65535);
        writeIntLE(out, 1); // LINKTYPE_ETHERNET

        byte[] macClient = new byte[]{0x02, 0x00, 0x00, 0x10, 0x00, 0x01};
        byte[] macServer = new byte[]{0x02, 0x00, 0x00, 0x10, 0x00, 0x10};
        int seqClient = 1000;
        int seqServer = 5000;
        int ipId = 1;

        for (MintPacketRecord rec : records) {
            byte[] srcIp = parseIpv4OrDefault(rec.srcIp, new byte[]{(byte) 192, (byte) 168, 1, 25});
            byte[] dstIp = parseIpv4OrDefault(rec.dstIp, new byte[]{(byte) 192, (byte) 168, 1, 10});
            byte[] reqBytes = rec.requestText.getBytes(StandardCharsets.UTF_8);
            byte[] respBytes = rec.responseText.getBytes(StandardCharsets.UTF_8);

            // Frame 1: TCP SYN
            writePcapPacket(out, rec.timestampMs,
                    buildEthIpv4TcpFrame(macClient, macServer, srcIp, dstIp, rec.srcPort, rec.dstPort,
                            seqClient, 0, 0x02, new byte[0], ipId++));
            // Frame 2: TCP SYN-ACK
            writePcapPacket(out, rec.timestampMs + 2,
                    buildEthIpv4TcpFrame(macServer, macClient, dstIp, srcIp, rec.dstPort, rec.srcPort,
                            seqServer, seqClient + 1, 0x12, new byte[0], ipId++));
            // Frame 3: HTTP Request (PSH-ACK)
            writePcapPacket(out, rec.timestampMs + 4,
                    buildEthIpv4TcpFrame(macClient, macServer, srcIp, dstIp, rec.srcPort, rec.dstPort,
                            seqClient + 1, seqServer + 1, 0x18, reqBytes, ipId++));
            // Frame 4: HTTP Response (PSH-ACK)
            writePcapPacket(out, rec.timestampMs + 9,
                    buildEthIpv4TcpFrame(macServer, macClient, dstIp, srcIp, rec.dstPort, rec.srcPort,
                            seqServer + 1, seqClient + 1 + reqBytes.length, 0x18, respBytes, ipId++));

            seqClient += 1 + reqBytes.length + 100;
            seqServer += 1 + respBytes.length + 100;
        }

        Files.write(outputFile, out.toByteArray());
        return outputFile;
    }

    public static Path writeLanDevicesToPcap(List<LanDevice> devices, String localIp, Path outputFile) throws IOException {
        Files.createDirectories(outputFile.getParent());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeIntLE(out, 0xa1b2c3d4);
        writeShortLE(out, 2);
        writeShortLE(out, 4);
        writeIntLE(out, 0);
        writeIntLE(out, 0);
        writeIntLE(out, 65535);
        writeIntLE(out, 1);

        byte[] myIp = parseIpv4OrDefault(localIp, new byte[]{(byte) 192, (byte) 168, 1, 10});
        byte[] myMac = new byte[]{0x02, 0x00, 0x00, 0x20, 0x00, 0x10};
        byte[] broadcastMac = new byte[]{(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff};
        long baseTime = System.currentTimeMillis();
        int step = 0;

        for (LanDevice dev : devices) {
            byte[] targetIp = parseIpv4OrDefault(dev.ip, null);
            if (targetIp == null) continue;
            byte[] targetMac = parseMacOrDefault(dev.mac, new byte[]{0x02, 0x00, 0x00, 0x20, 0x00, (byte) (20 + step)});
            // ARP Request (Who has targetIp?)
            writePcapPacket(out, baseTime + step * 120L, buildEthArpFrame(myMac, broadcastMac, 1, myMac, myIp, new byte[6], targetIp));
            // ARP Reply (targetIp is at targetMac)
            writePcapPacket(out, baseTime + step * 120L + 15L, buildEthArpFrame(targetMac, myMac, 2, targetMac, targetIp, myMac, myIp));
            step++;
        }

        Files.write(outputFile, out.toByteArray());
        return outputFile;
    }

    private static byte[] buildEthArpFrame(byte[] ethSrc, byte[] ethDst, int opcode,
                                           byte[] senderMac, byte[] senderIp, byte[] targetMac, byte[] targetIp) throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(ethDst);
        frame.write(ethSrc);
        frame.write(0x08);
        frame.write(0x06); // EtherType ARP

        DataOutputStream dos = new DataOutputStream(frame);
        dos.writeShort(1);      // Hardware type: Ethernet
        dos.writeShort(0x0800); // Protocol type: IPv4
        dos.writeByte(6);       // HLEN
        dos.writeByte(4);       // PLEN
        dos.writeShort(opcode); // 1=Request, 2=Reply
        dos.write(senderMac);
        dos.write(senderIp);
        dos.write(targetMac);
        dos.write(targetIp);
        dos.flush();
        return frame.toByteArray();
    }

    private static byte[] buildEthIpv4TcpFrame(byte[] ethSrc, byte[] ethDst, byte[] srcIp, byte[] dstIp,
                                               int srcPort, int dstPort, int seq, int ack, int flags,
                                               byte[] payload, int ipId) throws IOException {
        int ipHeaderLen = 20;
        int tcpHeaderLen = 20;
        int totalLen = ipHeaderLen + tcpHeaderLen + payload.length;

        byte[] ip = new byte[ipHeaderLen];
        ip[0] = 0x45; // IPv4, IHL=5
        ip[1] = 0x00;
        ip[2] = (byte) ((totalLen >> 8) & 0xff);
        ip[3] = (byte) (totalLen & 0xff);
        ip[4] = (byte) ((ipId >> 8) & 0xff);
        ip[5] = (byte) (ipId & 0xff);
        ip[6] = 0x40; // Don't fragment
        ip[7] = 0x00;
        ip[8] = 64;   // TTL
        ip[9] = 6;    // TCP
        System.arraycopy(srcIp, 0, ip, 12, 4);
        System.arraycopy(dstIp, 0, ip, 16, 4);
        int ipCsum = checksum16(ip, 0, ip.length);
        ip[10] = (byte) ((ipCsum >> 8) & 0xff);
        ip[11] = (byte) (ipCsum & 0xff);

        byte[] tcp = new byte[tcpHeaderLen + payload.length];
        tcp[0] = (byte) ((srcPort >> 8) & 0xff);
        tcp[1] = (byte) (srcPort & 0xff);
        tcp[2] = (byte) ((dstPort >> 8) & 0xff);
        tcp[3] = (byte) (dstPort & 0xff);
        writeIntBE(tcp, 4, seq);
        writeIntBE(tcp, 8, ack);
        tcp[12] = 0x50; // Data offset = 5 (20 bytes)
        tcp[13] = (byte) (flags & 0xff);
        tcp[14] = (byte) 0xfa;
        tcp[15] = (byte) 0xf0; // Window 64240
        System.arraycopy(payload, 0, tcp, tcpHeaderLen, payload.length);

        // Pseudo-header + TCP checksum (RFC 1071)
        ByteArrayOutputStream pseudo = new ByteArrayOutputStream();
        pseudo.write(srcIp);
        pseudo.write(dstIp);
        pseudo.write(0);
        pseudo.write(6);
        pseudo.write((tcp.length >> 8) & 0xff);
        pseudo.write(tcp.length & 0xff);
        pseudo.write(tcp);
        byte[] pseudoBytes = pseudo.toByteArray();
        int tcpCsum = checksum16(pseudoBytes, 0, pseudoBytes.length);
        tcp[16] = (byte) ((tcpCsum >> 8) & 0xff);
        tcp[17] = (byte) (tcpCsum & 0xff);

        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(ethDst);
        frame.write(ethSrc);
        frame.write(0x08);
        frame.write(0x00); // IPv4
        frame.write(ip);
        frame.write(tcp);
        return frame.toByteArray();
    }

    private static int checksum16(byte[] buf, int offset, int length) {
        long sum = 0;
        int i = offset;
        int end = offset + length;
        while (i + 1 < end) {
            int word = ((buf[i] & 0xff) << 8) | (buf[i + 1] & 0xff);
            sum += word;
            i += 2;
        }
        if (i < end) {
            sum += (buf[i] & 0xff) << 8;
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        return (~((int) sum)) & 0xffff;
    }

    private static void writePcapPacket(ByteArrayOutputStream out, long timestampMs, byte[] frame) throws IOException {
        int tsSec = (int) (timestampMs / 1000L);
        int tsUsec = (int) ((timestampMs % 1000L) * 1000L);
        writeIntLE(out, tsSec);
        writeIntLE(out, tsUsec);
        writeIntLE(out, frame.length);
        writeIntLE(out, frame.length);
        out.write(frame);
    }

    // =========================================================================
    // 2. LEITURA E ANALISE FORENSE DE ARQUIVO .PCAP (BLUE TEAM)
    // =========================================================================

    public static String analyzePcapToJson(Path pcapFile, String sourceLabel) throws IOException {
        byte[] data = Files.readAllBytes(pcapFile);
        if (data.length < 24) {
            throw new IOException("Arquivo PCAP invalido ou vazio (menos de 24 bytes).");
        }

        ByteOrder order;
        int magicLE = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        int magicBE = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (magicLE == 0xa1b2c3d4 || magicLE == 0xa1b23c4d) {
            order = ByteOrder.LITTLE_ENDIAN;
        } else if (magicBE == 0xa1b2c3d4 || magicBE == 0xa1b23c4d) {
            order = ByteOrder.BIG_ENDIAN;
        } else if (magicLE == 0x0a0d0d0a) {
            throw new IOException("Arquivo .pcapng detectado. Para dissecar .pcapng diretamente, ative o Wireshark MCP (tshark) ou converta para .pcap classico.");
        } else {
            throw new IOException("Formato de arquivo nao reconhecido como libpcap valido.");
        }

        ByteBuffer bb = ByteBuffer.wrap(data).order(order);
        bb.position(20);
        int linkType = bb.getInt(); // 1 = Ethernet, 0 = BSD Loopback

        List<ParsedPacket> packets = new ArrayList<>();
        Map<String, Integer> protocolCounts = new LinkedHashMap<>();
        Map<String, Integer> hostPacketCounts = new LinkedHashMap<>();
        Map<String, Integer> conversationCounts = new LinkedHashMap<>();
        Map<Integer, int[]> timelineBuckets = new LinkedHashMap<>(); // sec -> [packets, bytes]
        Map<String, Set<Integer>> synTargetsBySrc = new HashMap<>();
        Map<String, Set<String>> arpIpToMacs = new HashMap<>();

        List<Integer> httpPlainFrames = new ArrayList<>();
        List<Integer> conflict409Frames = new ArrayList<>();
        List<Integer> insecurePortFrames = new ArrayList<>();
        List<Integer> credentialFrames = new ArrayList<>();
        List<Integer> dnsLongFrames = new ArrayList<>();

        long firstTsUsec = -1;
        long lastTsUsec = -1;
        long totalBytes = 0;
        int frameNo = 0;

        while (bb.remaining() >= 16 && packets.size() < 5000) {
            long tsSec = bb.getInt() & 0xffffffffL;
            long tsUsec = bb.getInt() & 0xffffffffL;
            int inclLen = bb.getInt();
            int origLen = bb.getInt();
            if (inclLen < 0 || inclLen > bb.remaining()) break;

            byte[] frame = new byte[inclLen];
            bb.get(frame);
            frameNo++;
            totalBytes += origLen;

            long absUsec = tsSec * 1_000_000L + tsUsec;
            if (firstTsUsec < 0) firstTsUsec = absUsec;
            lastTsUsec = absUsec;
            double relSec = Math.max(0.0, (absUsec - firstTsUsec) / 1_000_000.0);
            int bucketSec = (int) Math.floor(relSec);
            timelineBuckets.computeIfAbsent(bucketSec, k -> new int[2]);
            timelineBuckets.get(bucketSec)[0]++;
            timelineBuckets.get(bucketSec)[1] += origLen;

            ParsedPacket p = dissectFrame(frame, linkType, frameNo, relSec, origLen);
            packets.add(p);

            protocolCounts.merge(p.protocol, 1, Integer::sum);
            if (!p.srcIp.isEmpty()) hostPacketCounts.merge(p.srcIp, 1, Integer::sum);
            if (!p.dstIp.isEmpty()) hostPacketCounts.merge(p.dstIp, 1, Integer::sum);
            if (!p.srcIp.isEmpty() && !p.dstIp.isEmpty()) {
                String convKey = p.srcIp + " -> " + p.dstIp;
                conversationCounts.merge(convKey, 1, Integer::sum);
            }

            // Sinais para detectores Blue Team
            if ("HTTP".equals(p.protocol)) {
                httpPlainFrames.add(p.frameNumber);
                String lower = p.payloadPreview.toLowerCase(Locale.ROOT);
                if (lower.contains("409 conflict") || lower.contains("gasto_duplo")) {
                    conflict409Frames.add(p.frameNumber);
                }
                if (lower.contains("authorization: basic") || lower.contains("password=") || lower.contains("pass ")) {
                    credentialFrames.add(p.frameNumber);
                }
            }
            if ("TCP".equals(p.protocol) || "HTTP".equals(p.protocol) || "TELNET".equals(p.protocol) || "FTP".equals(p.protocol)) {
                if (p.dstPort == 21 || p.dstPort == 23 || p.dstPort == 445) {
                    insecurePortFrames.add(p.frameNumber);
                }
                if ((p.tcpFlags & 0x02) != 0 && (p.tcpFlags & 0x10) == 0 && !p.srcIp.isEmpty()) {
                    synTargetsBySrc.computeIfAbsent(p.srcIp, k -> new HashSet<>()).add(p.dstPort);
                }
            }
            if ("ARP".equals(p.protocol) && !p.srcIp.isEmpty() && !p.payloadPreview.isEmpty()) {
                arpIpToMacs.computeIfAbsent(p.srcIp, k -> new HashSet<>()).add(p.payloadPreview);
            }
            if ("DNS".equals(p.protocol) && p.length > 160) {
                dnsLongFrames.add(p.frameNumber);
            }
        }

        // Construir achados estruturados (separando observacao de hipotese)
        List<Finding> findings = new ArrayList<>();
        String fileName = pcapFile.getFileName().toString();

        if (!conflict409Frames.isEmpty()) {
            Finding f = new Finding();
            f.id = "cashu-double-spend-409";
            f.title = "Tentativa de Reuso de Token / HTTP 409 Conflict (" + conflict409Frames.size() + " ocorrencia(s))";
            f.category = "Integridade / Replay de Transacao";
            f.severity = "high";
            f.confidence = "confirmed";
            f.summary = "O servidor Mint retornou HTTP 409 Conflict indicando tentativa de reutilizar um token ja invalidado na lista tokensUsados (gasto duplo ou replay de requisicao).";
            f.evidence.add("Frames observados: " + joinFrameList(conflict409Frames));
            f.evidence.add("Protocolo: HTTP sobre TCP (porta 8080)");
            f.evidence.add("Resposta do servidor: GASTO_DUPLO bloqueado");
            f.displayFilter = "http.response.code == 409";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"http.response.code == 409\" -T fields -e frame.number -e ip.src -e ip.dst -e http.response.code";
            f.mitreAttack = "T1557 / Integridade de Sessao";
            f.impact = "Sem a validacao de estado (tokensUsados) no Mint, um usuario mal-intencionado conseguiria gastar a mesma ficha digital mais de uma vez.";
            f.mitigation.add("Manter a lista tokensUsados persistida em banco de dados (SQLite) para sobreviver a reinicios.");
            f.mitigation.add("Adotar assinatura cega BDHKE e trava P2PK (NUT-11) no Cashu de producao.");
            findings.add(f);
        }

        if (!httpPlainFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "http-cleartext-lan";
            f.title = "Trafego HTTP sem criptografia (texto claro) na LAN";
            f.category = "Credenciais / Dados em Texto Claro";
            f.severity = "medium";
            f.confidence = "confirmed";
            f.summary = "Foram observados " + httpPlainFrames.size() + " pacotes HTTP trafegando sem TLS na rede local, expondo URIs e tokens Cashu em texto aberto para qualquer sniffer na mesma LAN.";
            f.evidence.add("Frames HTTP observados: " + joinFrameList(httpPlainFrames));
            f.evidence.add("Total de frames em texto claro: " + httpPlainFrames.size());
            f.displayFilter = "http";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"http\" -T fields -e frame.number -e ip.src -e ip.dst -e http.request.uri";
            f.mitreAttack = "T1040 (Network Sniffing)";
            f.impact = "Um invasor conectado ao mesmo Wi-Fi local poderia interceptar tokens Cashu antes do resgate e tentar conciliar antes do destinatario legitimo.";
            f.mitigation.add("Habilitar HTTPS (TLS com certificado local) no servidor Mint da LAN.");
            f.mitigation.add("Travar tokens com chave publica do destinatario (P2PK) para impedir resgate por terceiros.");
            findings.add(f);
        }

        if (!credentialFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "cleartext-credentials";
            f.title = "Possiveis credenciais trafegando em texto claro";
            f.category = "Credenciais em texto claro";
            f.severity = "critical";
            f.confidence = "candidate";
            f.summary = "Foram detectados padroes de autenticacao sem criptografia (Basic Auth ou campos de senha) em pacotes da captura.";
            f.evidence.add("Frames candidatos: " + joinFrameList(credentialFrames));
            f.displayFilter = "http.authorization || ftp.request.command == \"PASS\"";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"http.authorization || ftp.request.command == \\\"PASS\\\"\"";
            f.mitreAttack = "T1552.001 / T1040";
            f.impact = "Credenciais expostas em texto claro podem ser capturadas passivamente e reutilizadas para acesso indevido.";
            f.mitigation.add("Substituir protocolos sem criptografia por HTTPS, SSH ou SFTP.");
            f.mitigation.add("Rotacionar imediatamente quaisquer credenciais expostas na captura.");
            findings.add(f);
        }

        for (Map.Entry<String, Set<Integer>> entry : synTargetsBySrc.entrySet()) {
            if (entry.getValue().size() >= 6) {
                Finding f = new Finding();
                f.id = "port-scan-" + entry.getKey().replace('.', '-');
                f.title = "Possivel varredura de portas (SYN Scan) a partir de " + entry.getKey();
                f.category = "Varredura de portas";
                f.severity = "high";
                f.confidence = "candidate";
                f.summary = "O host " + entry.getKey() + " enviou pacotes TCP SYN para " + entry.getValue().size() + " portas distintas. Pode indicar reconhecimento de rede ou auditoria autorizada.";
                f.evidence.add("IP de origem: " + entry.getKey());
                f.evidence.add("Portas distintas sondadas: " + entry.getValue().size());
                f.displayFilter = "ip.src == " + entry.getKey() + " && tcp.flags.syn == 1 && tcp.flags.ack == 0";
                f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"ip.src == " + entry.getKey() + " && tcp.flags.syn == 1 && tcp.flags.ack == 0\"";
                f.mitreAttack = "T1046 (Network Service Discovery)";
                f.impact = "Varreduras mapeiam servicos expostos para exploracao posterior.";
                f.mitigation.add("Confirmar se a varredura foi uma auditoria interna autorizada.");
                f.mitigation.add("Fechar portas desnecessarias no firewall local e segmentar a rede.");
                findings.add(f);
            }
        }

        if (!insecurePortFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "insecure-legacy-ports";
            f.title = "Trafego em portas de protocolos legados/inseguros (FTP/Telnet/SMB)";
            f.category = "Anomalias de protocolo";
            f.severity = "medium";
            f.confidence = "candidate";
            f.summary = "Foram detectados pacotes destinados a portas sensiveis (21/FTP, 23/Telnet ou 445/SMB).";
            f.evidence.add("Frames observados: " + joinFrameList(insecurePortFrames));
            f.displayFilter = "tcp.port == 21 || tcp.port == 23 || tcp.port == 445";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"tcp.port == 21 || tcp.port == 23 || tcp.port == 445\"";
            f.mitreAttack = "T1021 (Remote Services)";
            f.impact = "Servicos legados trafegam sem criptografia ou sao alvos frequentes de movimentacao lateral.";
            f.mitigation.add("Desabilitar Telnet e FTP em favor de SSH/SFTP.");
            f.mitigation.add("Restringir SMB (porta 445) apenas a sub-redes confiaveis.");
            findings.add(f);
        }

        for (Map.Entry<String, Set<String>> arp : arpIpToMacs.entrySet()) {
            if (arp.getValue().size() > 1) {
                Finding f = new Finding();
                f.id = "arp-spoof-" + arp.getKey().replace('.', '-');
                f.title = "Conflito IP-MAC em ARP para " + arp.getKey() + " (possivel ARP Spoofing)";
                f.category = "ARP spoofing";
                f.severity = "high";
                f.confidence = "candidate";
                f.summary = "O mesmo IP (" + arp.getKey() + ") foi anunciado por multiplos enderecos MAC: " + String.join(", ", arp.getValue()) + ".";
                f.evidence.add("IP em conflito: " + arp.getKey());
                f.evidence.add("MACs observados: " + String.join(", ", arp.getValue()));
                f.displayFilter = "arp.src.proto_ipv4 == " + arp.getKey();
                f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"arp.src.proto_ipv4 == " + arp.getKey() + "\"";
                f.mitreAttack = "T1557.002 (ARP Cache Poisoning)";
                f.impact = "Permite ataques Man-in-the-Middle (MitM) interceptando trafego da rede local.";
                f.mitigation.add("Habilitar Dynamic ARP Inspection (DAI) em switches gerenciaveis.");
                f.mitigation.add("Validar se o IP pertence a equipamento com failover legitimo ou a um atacante.");
                findings.add(f);
            }
        }

        if (!dnsLongFrames.isEmpty()) {
            Finding f = new Finding();
            f.id = "dns-oversized";
            f.title = "Consultas DNS com tamanho incomum (" + dnsLongFrames.size() + " frame(s))";
            f.category = "Tunelamento DNS";
            f.severity = "low";
            f.confidence = "unresolved";
            f.summary = "Pacotes DNS maiores que 160 bytes podem ser respostas DNSSEC/TXT legitimas ou sinais iniciais de tunelamento DNS.";
            f.evidence.add("Frames DNS grandes: " + joinFrameList(dnsLongFrames));
            f.displayFilter = "dns && frame.len > 160";
            f.tsharkCommand = "tshark -r \"data/captures/" + fileName + "\" -Y \"dns && frame.len > 160\"";
            f.mitreAttack = "T1071.004 (DNS Application Layer Protocol)";
            f.impact = "Tunelamento DNS pode ser usado para exfiltracao silenciosa de dados.";
            f.mitigation.add("Inspecionar os nomes de dominio consultados e a entropia dos subdominios.");
            findings.add(f);
        }

        double durationSec = (firstTsUsec >= 0 && lastTsUsec >= firstTsUsec)
                ? (lastTsUsec - firstTsUsec) / 1_000_000.0 : 0.0;

        return buildAnalysisJson(fileName, sourceLabel, packets, totalBytes, durationSec,
                protocolCounts, hostPacketCounts, conversationCounts, timelineBuckets, findings);
    }

    private static ParsedPacket dissectFrame(byte[] frame, int linkType, int frameNo, double relSec, int origLen) {
        ParsedPacket p = new ParsedPacket();
        p.frameNumber = frameNo;
        p.relTimeSec = relSec;
        p.length = origLen;

        int l3Offset = -1;
        int etherType = 0;

        if (linkType == 1 && frame.length >= 14) { // Ethernet
            etherType = ((frame[12] & 0xff) << 8) | (frame[13] & 0xff);
            l3Offset = 14;
            if (etherType == 0x8100 && frame.length >= 18) { // VLAN 802.1Q
                etherType = ((frame[16] & 0xff) << 8) | (frame[17] & 0xff);
                l3Offset = 18;
            }
        } else if (linkType == 0 && frame.length >= 4) { // BSD Loopback
            int family = ByteBuffer.wrap(frame, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if (family == 2) {
                etherType = 0x0800;
                l3Offset = 4;
            }
        }

        if (etherType == 0x0806 && l3Offset >= 0 && frame.length >= l3Offset + 28) {
            p.protocol = "ARP";
            int op = ((frame[l3Offset + 6] & 0xff) << 8) | (frame[l3Offset + 7] & 0xff);
            String senderMac = formatMac(frame, l3Offset + 8);
            p.srcIp = formatIpv4(frame, l3Offset + 14);
            p.dstIp = formatIpv4(frame, l3Offset + 24);
            p.payloadPreview = senderMac;
            p.info = (op == 1 ? "Who has " + p.dstIp + "? Tell " + p.srcIp : p.srcIp + " is at " + senderMac);
            return p;
        }

        if (etherType == 0x0800 && l3Offset >= 0 && frame.length >= l3Offset + 20) {
            int ihl = (frame[l3Offset] & 0x0f) * 4;
            int proto = frame[l3Offset + 9] & 0xff;
            p.srcIp = formatIpv4(frame, l3Offset + 12);
            p.dstIp = formatIpv4(frame, l3Offset + 16);
            int l4Offset = l3Offset + ihl;

            if (proto == 1) {
                p.protocol = "ICMP";
                p.info = "ICMP " + p.srcIp + " -> " + p.dstIp;
                return p;
            }
            if (proto == 17 && frame.length >= l4Offset + 8) {
                p.srcPort = ((frame[l4Offset] & 0xff) << 8) | (frame[l4Offset + 1] & 0xff);
                p.dstPort = ((frame[l4Offset + 2] & 0xff) << 8) | (frame[l4Offset + 3] & 0xff);
                if (p.srcPort == 53 || p.dstPort == 53) {
                    p.protocol = "DNS";
                    p.info = "DNS query/response (" + p.srcPort + " -> " + p.dstPort + ")";
                } else {
                    p.protocol = "UDP";
                    p.info = "UDP " + p.srcPort + " -> " + p.dstPort + " Len=" + (frame.length - l4Offset - 8);
                }
                return p;
            }
            if (proto == 6 && frame.length >= l4Offset + 20) {
                p.srcPort = ((frame[l4Offset] & 0xff) << 8) | (frame[l4Offset + 1] & 0xff);
                p.dstPort = ((frame[l4Offset + 2] & 0xff) << 8) | (frame[l4Offset + 3] & 0xff);
                int dataOffset = ((frame[l4Offset + 12] >> 4) & 0x0f) * 4;
                p.tcpFlags = frame[l4Offset + 13] & 0xff;
                int payloadStart = l4Offset + dataOffset;
                int payloadLen = Math.max(0, frame.length - payloadStart);

                String text = "";
                if (payloadLen > 0 && payloadStart < frame.length) {
                    int cap = Math.min(payloadLen, 320);
                    text = sanitizeAscii(frame, payloadStart, cap);
                }

                if (payloadLen > 0 && (text.startsWith("GET ") || text.startsWith("POST ") || text.startsWith("HTTP/"))) {
                    p.protocol = "HTTP";
                    String firstLine = text.split("\\r?\\n")[0];
                    p.info = firstLine.length() > 110 ? firstLine.substring(0, 110) + "..." : firstLine;
                    p.payloadPreview = text;
                } else if (p.srcPort == 443 || p.dstPort == 443) {
                    p.protocol = "TLS";
                    p.info = "TLS/HTTPS " + p.srcPort + " -> " + p.dstPort + " (" + describeTcpFlags(p.tcpFlags) + ")";
                } else if (p.srcPort == 23 || p.dstPort == 23) {
                    p.protocol = "TELNET";
                    p.info = "Telnet " + p.srcPort + " -> " + p.dstPort;
                    p.payloadPreview = text;
                } else if (p.srcPort == 21 || p.dstPort == 21) {
                    p.protocol = "FTP";
                    p.info = "FTP " + p.srcPort + " -> " + p.dstPort;
                    p.payloadPreview = text;
                } else {
                    p.protocol = "TCP";
                    p.info = p.srcPort + " -> " + p.dstPort + " [" + describeTcpFlags(p.tcpFlags) + "] Len=" + payloadLen;
                    p.payloadPreview = text;
                }
                return p;
            }
            p.protocol = "IPv4";
            p.info = "IPv4 proto=" + proto;
            return p;
        }

        if (etherType == 0x86dd) {
            p.protocol = "IPv6";
            p.info = "IPv6 packet Len=" + origLen;
            return p;
        }

        p.protocol = "ETH";
        p.info = "Ethernet frame Len=" + origLen;
        return p;
    }

    // =========================================================================
    // 3. INTERFACES DO SISTEMA E DESCOBERTA DE DISPOSITIVOS NA LAN (ARP)
    // =========================================================================

    public static List<HostInterface> listSystemInterfaces() {
        List<HostInterface> list = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> nets = NetworkInterface.getNetworkInterfaces();
            while (nets != null && nets.hasMoreElements()) {
                NetworkInterface ni = nets.nextElement();
                if (!ni.isUp()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address) {
                        HostInterface hi = new HostInterface();
                        hi.name = ni.getName();
                        hi.displayName = ni.getDisplayName();
                        hi.ipv4 = addr.getHostAddress();
                        hi.loopback = ni.isLoopback();
                        hi.up = ni.isUp();
                        list.add(hi);
                    }
                }
            }
        } catch (Exception ignored) {}
        return list;
    }

    public static List<LanDevice> discoverLanDevicesFromArp() {
        List<LanDevice> devices = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Pattern linePattern = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})\\s+(\\S+)");
        try {
            ProcessBuilder pb = new ProcessBuilder("arp", "-a");
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Matcher m = linePattern.matcher(line);
                    if (!m.find()) continue;
                    String ip = m.group(1);
                    String mac = m.group(2).replace('-', ':').toLowerCase(Locale.ROOT);
                    String type = m.group(3);
                    if (!isPrivateIpv4(ip) || "ff:ff:ff:ff:ff:ff".equals(mac) || seen.contains(ip)) continue;
                    seen.add(ip);
                    LanDevice d = new LanDevice();
                    d.ip = ip;
                    d.mac = mac;
                    d.type = type;
                    d.randomizedMac = isLocallyAdministeredMac(mac);
                    d.source = "Tabela ARP local (passivo SO)";
                    devices.add(d);
                }
            }
            proc.waitFor();
        } catch (Exception ignored) {}
        return devices;
    }

    public static boolean isPrivateIpv4(String ip) {
        if (ip == null) return false;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return false;
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            int d = Integer.parseInt(parts[3]);
            if (d == 255) return false; // broadcast
            return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public static boolean isLocallyAdministeredMac(String mac) {
        if (mac == null || mac.length() < 2) return false;
        try {
            int firstByte = Integer.parseInt(mac.substring(0, 2), 16);
            return (firstByte & 0x02) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    // =========================================================================
    // 4. SERIALIZACAO JSON DOS RESULTADOS
    // =========================================================================

    private static String buildAnalysisJson(String fileName, String sourceLabel, List<ParsedPacket> packets,
                                            long totalBytes, double durationSec,
                                            Map<String, Integer> protocolCounts,
                                            Map<String, Integer> hostPacketCounts,
                                            Map<String, Integer> conversationCounts,
                                            Map<Integer, int[]> timelineBuckets,
                                            List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"ok\":true,");
        sb.append("\"fileName\":\"").append(esc(fileName)).append("\",");
        sb.append("\"source\":\"").append(esc(sourceLabel)).append("\",");
        sb.append("\"summary\":{");
        sb.append("\"packetCount\":").append(packets.size()).append(",");
        sb.append("\"totalBytes\":").append(totalBytes).append(",");
        sb.append("\"hostCount\":").append(hostPacketCounts.size()).append(",");
        sb.append("\"protocolCount\":").append(protocolCounts.size()).append(",");
        sb.append("\"findingCount\":").append(findings.size()).append(",");
        sb.append(String.format(Locale.US, "\"durationSeconds\":%.3f", durationSec));
        sb.append("},");

        // Protocols sorted desc
        List<Map.Entry<String, Integer>> protos = new ArrayList<>(protocolCounts.entrySet());
        protos.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"protocols\":[");
        for (int i = 0; i < protos.size(); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = protos.get(i);
            double pct = packets.isEmpty() ? 0.0 : (e.getValue() * 100.0) / packets.size();
            sb.append(String.format(Locale.US, "{\"name\":\"%s\",\"count\":%d,\"percent\":%.1f}",
                    esc(e.getKey()), e.getValue(), pct));
        }
        sb.append("],");

        // Hosts sorted desc
        List<Map.Entry<String, Integer>> hosts = new ArrayList<>(hostPacketCounts.entrySet());
        hosts.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"hosts\":[");
        for (int i = 0; i < Math.min(hosts.size(), 40); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = hosts.get(i);
            sb.append("{\"ip\":\"").append(esc(e.getKey())).append("\",\"packets\":").append(e.getValue()).append("}");
        }
        sb.append("],");

        // Conversations sorted desc
        List<Map.Entry<String, Integer>> convs = new ArrayList<>(conversationCounts.entrySet());
        convs.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        sb.append("\"conversations\":[");
        for (int i = 0; i < Math.min(convs.size(), 40); i++) {
            if (i > 0) sb.append(",");
            Map.Entry<String, Integer> e = convs.get(i);
            String[] parts = e.getKey().split(" -> ");
            sb.append("{\"src\":\"").append(esc(parts[0]))
              .append("\",\"dst\":\"").append(esc(parts.length > 1 ? parts[1] : ""))
              .append("\",\"packets\":").append(e.getValue()).append("}");
        }
        sb.append("],");

        // Timeline buckets
        List<Integer> secs = new ArrayList<>(timelineBuckets.keySet());
        Collections.sort(secs);
        sb.append("\"timeline\":[");
        for (int i = 0; i < secs.size(); i++) {
            if (i > 0) sb.append(",");
            int sec = secs.get(i);
            int[] vals = timelineBuckets.get(sec);
            sb.append("{\"second\":").append(sec)
              .append(",\"label\":\"T+").append(sec).append("s\"")
              .append(",\"packets\":").append(vals[0])
              .append(",\"bytes\":").append(vals[1]).append("}");
        }
        sb.append("],");

        // Findings
        sb.append("\"findings\":[");
        for (int i = 0; i < findings.size(); i++) {
            if (i > 0) sb.append(",");
            Finding f = findings.get(i);
            sb.append("{");
            sb.append("\"id\":\"").append(esc(f.id)).append("\",");
            sb.append("\"title\":\"").append(esc(f.title)).append("\",");
            sb.append("\"category\":\"").append(esc(f.category)).append("\",");
            sb.append("\"severity\":\"").append(esc(f.severity)).append("\",");
            sb.append("\"confidence\":\"").append(esc(f.confidence)).append("\",");
            sb.append("\"summary\":\"").append(esc(f.summary)).append("\",");
            sb.append("\"displayFilter\":\"").append(esc(f.displayFilter)).append("\",");
            sb.append("\"tsharkCommand\":\"").append(esc(f.tsharkCommand)).append("\",");
            sb.append("\"mitreAttack\":\"").append(esc(f.mitreAttack)).append("\",");
            sb.append("\"impact\":\"").append(esc(f.impact)).append("\",");
            sb.append("\"evidence\":").append(toJsonStringArray(f.evidence)).append(",");
            sb.append("\"mitigation\":").append(toJsonStringArray(f.mitigation));
            sb.append("}");
        }
        sb.append("],");

        // Packets preview (ate 150 frames para inspetor no browser)
        sb.append("\"packets\":[");
        int limit = Math.min(packets.size(), 150);
        for (int i = 0; i < limit; i++) {
            if (i > 0) sb.append(",");
            ParsedPacket p = packets.get(i);
            sb.append("{");
            sb.append("\"frame\":").append(p.frameNumber).append(",");
            sb.append(String.format(Locale.US, "\"time\":%.4f,", p.relTimeSec));
            sb.append("\"src\":\"").append(esc(p.srcIp)).append("\",");
            sb.append("\"dst\":\"").append(esc(p.dstIp)).append("\",");
            sb.append("\"srcPort\":").append(p.srcPort).append(",");
            sb.append("\"dstPort\":").append(p.dstPort).append(",");
            sb.append("\"protocol\":\"").append(esc(p.protocol)).append("\",");
            sb.append("\"length\":").append(p.length).append(",");
            sb.append("\"info\":\"").append(esc(p.info)).append("\",");
            sb.append("\"payload\":\"").append(esc(p.payloadPreview)).append("\"");
            sb.append("}");
        }
        sb.append("]");
        sb.append("}");
        return sb.toString();
    }

    public static String lanDevicesToJson(List<LanDevice> devices) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < devices.size(); i++) {
            if (i > 0) sb.append(",");
            LanDevice d = devices.get(i);
            sb.append("{");
            sb.append("\"ip\":\"").append(esc(d.ip)).append("\",");
            sb.append("\"mac\":\"").append(esc(d.mac)).append("\",");
            sb.append("\"type\":\"").append(esc(d.type)).append("\",");
            sb.append("\"randomizedMac\":").append(d.randomizedMac).append(",");
            sb.append("\"source\":\"").append(esc(d.source)).append("\"");
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    public static String hostInterfacesToJson(List<HostInterface> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(",");
            HostInterface hi = list.get(i);
            sb.append("{");
            sb.append("\"name\":\"").append(esc(hi.name)).append("\",");
            sb.append("\"displayName\":\"").append(esc(hi.displayName)).append("\",");
            sb.append("\"ipv4\":\"").append(esc(hi.ipv4)).append("\",");
            sb.append("\"loopback\":").append(hi.loopback);
            sb.append("}");
        }
        sb.append("]");
        return sb.toString();
    }

    // =========================================================================
    // UTILITARIOS DE BYTES E STRINGS
    // =========================================================================

    private static void writeIntLE(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
        out.write((v >> 16) & 0xff);
        out.write((v >> 24) & 0xff);
    }

    private static void writeShortLE(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
    }

    private static void writeIntBE(byte[] buf, int offset, int v) {
        buf[offset] = (byte) ((v >> 24) & 0xff);
        buf[offset + 1] = (byte) ((v >> 16) & 0xff);
        buf[offset + 2] = (byte) ((v >> 8) & 0xff);
        buf[offset + 3] = (byte) (v & 0xff);
    }

    private static byte[] parseIpv4OrDefault(String ip, byte[] fallback) {
        if (ip == null) return fallback;
        String clean = ip.trim();
        if ("0:0:0:0:0:0:0:1".equals(clean) || "::1".equals(clean)) clean = "127.0.0.1";
        String[] parts = clean.split("\\.");
        if (parts.length != 4) return fallback;
        byte[] out = new byte[4];
        try {
            for (int i = 0; i < 4; i++) {
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) return fallback;
                out[i] = (byte) v;
            }
            return out;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static byte[] parseMacOrDefault(String mac, byte[] fallback) {
        if (mac == null) return fallback;
        String[] parts = mac.trim().replace('-', ':').split(":");
        if (parts.length != 6) return fallback;
        byte[] out = new byte[6];
        try {
            for (int i = 0; i < 6; i++) {
                out[i] = (byte) Integer.parseInt(parts[i], 16);
            }
            return out;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String formatIpv4(byte[] buf, int offset) {
        return (buf[offset] & 0xff) + "." + (buf[offset + 1] & 0xff) + "." +
               (buf[offset + 2] & 0xff) + "." + (buf[offset + 3] & 0xff);
    }

    private static String formatMac(byte[] buf, int offset) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", buf[offset + i] & 0xff));
        }
        return sb.toString();
    }

    private static String describeTcpFlags(int flags) {
        List<String> names = new ArrayList<>();
        if ((flags & 0x02) != 0) names.add("SYN");
        if ((flags & 0x10) != 0) names.add("ACK");
        if ((flags & 0x08) != 0) names.add("PSH");
        if ((flags & 0x01) != 0) names.add("FIN");
        if ((flags & 0x04) != 0) names.add("RST");
        return names.isEmpty() ? "NONE" : String.join(",", names);
    }

    private static String sanitizeAscii(byte[] buf, int offset, int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len && (offset + i) < buf.length; i++) {
            int c = buf[offset + i] & 0xff;
            if (c == '\r' || c == '\n' || c == '\t' || (c >= 32 && c <= 126)) {
                sb.append((char) c);
            } else {
                sb.append('.');
            }
        }
        return sb.toString();
    }

    private static String joinFrameList(List<Integer> frames) {
        StringBuilder sb = new StringBuilder();
        int max = Math.min(frames.size(), 12);
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(", ");
            sb.append("#").append(frames.get(i));
        }
        if (frames.size() > max) sb.append(" (+").append(frames.size() - max).append(")");
        return sb.toString();
    }

    private static String toJsonStringArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(esc(items.get(i))).append("\"");
        }
        sb.append("]");
        return sb.toString();
    }

    public static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 32) sb.append(' ');
                    else sb.append(c);
            }
        }
        return sb.toString();
    }
}
