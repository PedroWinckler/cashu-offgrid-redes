# Cashu Off-Grid (Tema 5) + `#PAINEL_WSHARK` (Wireshark MCP)

Projeto unificado desenvolvido para a disciplina de **Redes de Computadores (Turma 02)** — 4º período de Engenharia de Software da **Faculdade FANS (Faculdade de Nova Serrana)** sob orientação do **Prof. Jhones Sena**.

- **Autores (Grupo 5):** **Júlio César** e **Pedro Winckler**

---

## Visão Geral

O repositório reúne em um único servidor **local-first em Java puro (zero dependências externas)** as duas entregas práticas da disciplina, conectando-as de ponta a ponta:

1. **Módulo 1 — Tema 5: A Economia (Pagamentos Offline com eCash / Cashu):**
   - Simula uma microeconomia digital resiliente em redes Wi-Fi locais sem acesso à internet (*off-grid*), demonstrando **Emissão no Mint (LAN)**, **Troca Offline P2P (QR Code / Bluetooth)**, **Conciliação / Swap** e **Bloqueio de Gasto Duplo (`HTTP 409 Conflict`)**.
2. **Módulo 2 — `#PAINEL_WSHARK` (Observatório de Rede & Wireshark MCP):**
   - Painel web didático de **Blue Team / Forense de Redes** integrado ao [Wireshark MCP](https://github.com/bx33661/Wireshark-MCP) via JSON-RPC 2.0 sobre `stdio` (`WiresharkMcpBridge.java`) **e** equipado com um **motor `.pcap` nativo em Java** (`PcapEngine.java`).
   - Cada transação HTTP real realizada no servidor Mint Cashu é gravada em um arquivo **`.pcap` padrão Wireshark (libpcap v2.4 com frames Ethernet + IPv4 + TCP + checksums RFC 1071 + payload HTTP)** em `data/captures/`, permitindo auditar o tráfego da própria solução (ou qualquer `.pcap` externo enviado por upload) com gráficos, topologia, inspetor de pacotes e evidências verificáveis.

---

## Arquitetura

```text
Navegador (index.html - 2 Abas)
   │
   ├── HTTP local (127.0.0.1:8080)
   v
ServidorMintWeb.java (Java JDK 21 - HttpServer nativo)
   ├── Módulo Cashu Mint (/api/emitir, /api/conciliar, /api/status, /api/reset)
   ├── PcapEngine.java (Escritor/Leitor libpcap v2.4 + Triagem Blue Team + ARP local)
   ├── WiresharkMcpBridge.java ──JSON-RPC/stdio──> wireshark-mcp (serve --profile full) ──> tshark/dumpcap
   └── data/captures/ (WIRESHARK_MCP_ALLOWED_DIRS - ignorado pelo Git)
```

### Princípios Didáticos e Forenses (`#PAINEL_WSHARK`)
- **Zero Alucinação:** o painel abre em estado limpo (*"AGUARDANDO CAPTURA"*); nenhuma métrica ou alerta fictício é exibido antes de analisar pacotes reais.
- **Observação ≠ Hipótese:** cada achado separa fato observado nos pacotes de interpretação, usando os estados **Confirmado nos pacotes**, **Candidato — requer validação** e **Não resolvido**.
- **Verificabilidade em Sala de Aula:** ao clicar em qualquer alerta, a **Gaveta Forense de Evidências** exibe:
  1. Frames e evidências observadas;
  2. **Filtro de exibição do Wireshark** pronto para copiar (ex.: `http.response.code == 409` ou `http`);
  3. **Comando `tshark`** equivalente para reprodução em terminal;
  4. Mapeamento **MITRE ATT&CK**, impacto e recomendações de mitigação.

---

## Estrutura dos Arquivos

| Arquivo | Função |
| :--- | :--- |
| `ServidorMintWeb.java` | Servidor HTTP local (`127.0.0.1:8080`) com as APIs do **Cashu Mint** e do **`#PAINEL_WSHARK`**. |
| `PcapEngine.java` | Motor em Java puro para gerar `.pcap` (libpcap v2.4), dissecar frames Ethernet/ARP/IPv4/TCP/UDP/DNS/HTTP, rodar triagem Blue Team e consultar dispositivos na tabela ARP local. |
| `WiresharkMcpBridge.java` | Cliente MCP (JSON-RPC 2.0 sobre `stdio`) em Java puro para se conectar ao `wireshark-mcp serve --profile full` com auto-detecção de `C:\Program Files\Wireshark` no Windows. |
| `index.html` | Interface web unificada em duas abas (**Tema 5 — Cashu Off-Grid** e **`#PAINEL_WSHARK`**), com gráficos SVG dinâmicos (I/O Graph `T+Ns`, Donut de protocolos, Topologia), Inspetor de Pacotes e Gaveta de Evidências. |
| `CashuOffGridSimulacao.java` | Simulador didático original em linha de comando (CLI) descrito no Short Paper. |
| `data/captures/.gitkeep` | Diretório confinado para capturas `.pcap` locais (conteúdo ignorado pelo `.gitignore`). |
| `.env.example` | Variáveis opcionais (`PORT`, `HOST`, `WIRESHARK_MCP_COMMAND`, `WIRESHARK_MCP_ARGS`). |

---

## Como Executar

### Pré-requisitos
- **Java JDK 11+** (testado no OpenJDK 21 — **zero bibliotecas externas**).
- *(Opcional, para captura promíscua ao vivo e 7 detectores externos do Wireshark MCP)*: Python 3.10+, Wireshark (`tshark`/`dumpcap`) e `pip install "wireshark-mcp[index]"`.
  - Mesmo sem `wireshark-mcp` instalado, o painel funciona integralmente usando o **motor PCAP nativo Java** (gerando `.pcap` reais do tráfego do Mint, analisando uploads `.pcap` e observando dispositivos na tabela ARP local).

### Compilar e rodar

```powershell
javac ServidorMintWeb.java PcapEngine.java WiresharkMcpBridge.java
java ServidorMintWeb
```

Abra no navegador:

```text
http://127.0.0.1:8080
```

### Roteiro rápido de demonstração
1. Na aba **Tema 5 — Economia Off-Grid**, clique em **Emitir Token (Mint)** para a Alice, desligue o Wi-Fi (Modo Offline), transfira o token via QR Code para o Bob, religue o Wi-Fi do Bob para **Conciliar**, e teste o **Gasto Duplo** na Alice (`HTTP 409 Conflict`).
2. Clique em **Auditar tráfego do Mint no `#PAINEL_WSHARK` →** (ou abra a segunda aba e clique em **Capturar & Analisar PCAP do Mint**).
3. Observe no painel:
   - O arquivo `.pcap` real gerado em `data/captures/` (disponível para download no botão **Baixar .pcap** e abertura direta no Wireshark gráfico);
   - O gráfico temporal (`T+Ns`), a hierarquia de protocolos (TCP/HTTP) e a topologia observada;
   - Os achados Blue Team (ex.: **HTTP sem criptografia na LAN** e **Tentativa de Reuso de Token / HTTP 409 Conflict**), cada um com filtro Wireshark e comando `tshark`;
   - O **Inspetor de Pacotes** mostrando o handshake TCP e o payload HTTP real de cada frame.
4. *(Opcional)* Teste também **Enviar `.pcap`** com qualquer captura externa ou marque a caixa de consentimento para **Observar Dispositivos (ARP)** na rede local.

---

## Segurança e Privacidade

- O servidor faz bind padrão exclusivamente em **`127.0.0.1`** (local-first); nenhum pacote é enviado para serviços externos.
- Capturas `.pcap`/`.pcapng`/`.cap` ficam confinadas em `data/captures/` (`WIRESHARK_MCP_ALLOWED_DIRS`), com proteção contra *path traversal* e bloqueadas no `.gitignore`.
- Observação da LAN (`ARP`) e captura ao vivo (`wireshark_capture`) exigem **consentimento explícito (`consent=true`)** na interface.

---

## Créditos e Referências
- **Wireshark MCP:** [bx33661/Wireshark-MCP](https://github.com/bx33661/Wireshark-MCP)
- **Referência da disciplina:** `PAINEL_WSHARK` — Redes de Computadores (Prof. Jhones Sena, Faculdade FANS)
- **Protocolo Cashu (eCash):** [docs.cashu.space](https://docs.cashu.space/)
