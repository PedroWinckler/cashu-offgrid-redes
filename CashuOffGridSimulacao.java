import java.util.ArrayList;
import java.util.UUID;

/**
 * Trabalho de Redes de Computadores - Turma 02 (Faculdade FANS)
 * Grupo 5 - Tema: A Economia (Júlio César e Pedro Winckler)
 * Simulação simples do ciclo de vida do token Cashu (Emissão, Troca Offline e Conciliação)
 */
public class CashuOffGridSimulacao {

    // Classe simples que representa o Token (ficha digital)
    static class Token {
        String codigo;
        int valor;

        public Token(String codigo, int valor) {
            this.codigo = codigo;
            this.valor = valor;
        }

        // Transforma em texto simples para enviar por QR Code ou Bluetooth
        public String gerarTextoToken() {
            return "cashuA_" + valor + "sats_" + codigo;
        }
    }

    // Classe que representa o Servidor Local (Mint) rodando no Wi-Fi local
    static class ServidorMint {
        // Lista para guardar os códigos já usados e evitar gasto duplo
        ArrayList<String> tokensUsados = new ArrayList<>();

        // 1. Emissão: cria um token novo para o usuário
        public Token emitirToken(int valor) {
            String codigoUnico = UUID.randomUUID().toString().substring(0, 8);
            return new Token(codigoUnico, valor);
        }

        // 3. Conciliação: verifica se o token já foi gasto e troca por um novo
        public Token conciliarToken(Token tokenRecebido) {
            if (tokensUsados.contains(tokenRecebido.codigo)) {
                System.out.println("ERRO: Esse token ja foi usado antes (Gasto Duplo bloqueado)!");
                return null;
            }
            // Marca o código antigo como usado e gera um token novo para quem recebeu
            tokensUsados.add(tokenRecebido.codigo);
            return emitirToken(tokenRecebido.valor);
        }
    }

    public static void main(String[] args) {
        ServidorMint servidor = new ServidorMint();

        // FASE 1: Emissão no Wi-Fi local
        Token tokenDaAlice = servidor.emitirToken(50);
        String textoParaEnvio = tokenDaAlice.gerarTextoToken();
        System.out.println("1. [EMISSAO] Token criado para Alice: " + textoParaEnvio);
        System.out.println("   Tamanho da mensagem: " + textoParaEnvio.length() + " bytes");

        // FASE 2: Troca Offline (Alice passa o texto para Bob sem internet)
        Token tokenComBob = tokenDaAlice;
        System.out.println("2. [TROCA OFFLINE] Alice enviou o token para Bob via Bluetooth/QR Code.");

        // FASE 3: Conciliação (Bob conecta no Wi-Fi local e valida o token)
        Token novoTokenDoBob = servidor.conciliarToken(tokenComBob);
        if (novoTokenDoBob != null) {
            System.out.println("3. [CONCILIACAO] Token validado! Novo token do Bob: " + novoTokenDoBob.gerarTextoToken());
        }

        // TESTE: Alice tenta usar o mesmo token antigo de novo
        System.out.println("4. [TESTE DE SEGURANCA] Alice tentando usar o token antigo de novo:");
        servidor.conciliarToken(tokenDaAlice);
    }
}
