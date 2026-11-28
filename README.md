# Tema 5 — A Economia: Sistema de Pagamentos Offline com eCash (Cashu)

Projeto desenvolvido para a disciplina de **Redes de Computadores (Turma 02)** da **Faculdade FANS** sob orientação do **Prof. Jhones Sena**.

- **Autores (Grupo 5):** Júlio César e Pedro Winckler

---

## Sobre o Projeto

Em um cenário de apagão total da internet, meios de pagamento digitais tradicionais (PIX, cartões e apps bancários) deixam de funcionar por dependerem de servidores remotos online. Este projeto propõe e simula uma arquitetura de **pagamentos locais offline** inspirada no protocolo **Cashu (eCash)** operando em uma rede Wi-Fi local (LAN) sem acesso à internet.

### Ciclo de Vida do Token (4 etapas)
1. **Emissão (Mint na LAN):** Conectada ao Wi-Fi local, Alice solicita ao servidor local (`Mint`) a emissão de fichas digitais em formato de texto curto (`cashuA_50BRL_xxxxxxxx`).
2. **Troca Offline (P2P):** Fora do alcance do Wi-Fi (sem comunicação com o servidor), Alice transfere o texto do token diretamente para Bob via **QR Code** ou **Bluetooth/BitChat**.
3. **Conciliação / Swap (Volta à LAN):** Ao retornar ao alcance do Wi-Fi local, Bob envia o token ao Mint. O servidor invalida o código antigo (registrando-o em `tokensUsados`) e emite uma ficha nova exclusiva para Bob.
4. **Bloqueio de Gasto Duplo:** Qualquer tentativa de reutilizar um token já conciliado é barrada pelo servidor Mint com erro **HTTP 409 Conflict**.

---

## Arquivos do Repositório

| Arquivo | Descrição |
| :--- | :--- |
| `ServidorMintWeb.java` | Servidor HTTP em **Java puro** (usando `com.sun.net.httpserver.HttpServer`, sem bibliotecas externas) implementando `Token` e `ServidorMint`. |
| `index.html` | Interface web 100% offline com visualização lado a lado de **Alice**, **Servidor Local (Mint)** e **Bob**, alternância de modo offline, QR Code e log HTTP em tempo real. |
| `CashuOffGridSimulacao.java` | Simulador didático original em linha de comando (CLI) descrito no artigo. |

---

## Como Executar

### Pré-requisito
- **Java JDK 11+** instalado (`javac` e `java` no PATH). Nenhuma biblioteca externa é necessária.

### 1. Versão com Interface Web e Servidor HTTP Local (recomendada)
```bash
javac ServidorMintWeb.java
java ServidorMintWeb
```
Depois abra no navegador:
```text
http://localhost:8080
```

> **Inspeção no Wireshark (opcional):** capture na interface **Loopback (`127.0.0.1`)** e aplique o filtro `http` para observar os pacotes `GET /api/emitir` (`200 OK`), `GET /api/conciliar` (`200 OK` / `409 Conflict`) e confirmar a ausência de tráfego durante a troca offline P2P.

### 2. Versão Simples em Terminal (CLI)
```bash
javac CashuOffGridSimulacao.java
java CashuOffGridSimulacao
```

---

## Escopo Didático e Trabalhos Futuros

Esta implementação é uma **simulação controlada voltada ao estudo de Redes de Computadores** (topologia off-grid, tamanho reduzido do payload, latência na LAN e detecção de gasto duplo), mantendo o código transparente e replicável sem depender de infraestrutura externa (nó Bitcoin/Lightning).

Como evoluções futuras para produção:
- Implementação de **assinaturas cegas criptográficas (BDHKE)** conforme especificação oficial do Cashu (`NUT-00`).
- Substituição do `ArrayList` em memória por persistência em banco de dados **SQLite**.
- Adoção da trava **P2PK** (*Pay-to-Public-Key*) vinculando o token à chave pública do destinatário.
