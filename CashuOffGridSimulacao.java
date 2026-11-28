import java.util.ArrayList;
import java.util.UUID;

public class CashuOffGridSimulacao {

    static class Token {
        String codigo;
        int valor;

        public Token(String codigo, int valor) {
            this.codigo = codigo;
            this.valor = valor;
        }

        public String gerarTextoToken() {
            return "cashuA_" + valor + "sats_" + codigo;
        }
    }

    static class ServidorMint {
        ArrayList<String> tokensUsados = new ArrayList<>();

        public Token emitirToken(int valor) {
            String codigoUnico = UUID.randomUUID().toString().substring(0, 8);
            return new Token(codigoUnico, valor);
        }

        public Token conciliarToken(Token tokenRecebido) {
            if (tokensUsados.contains(tokenRecebido.codigo)) {
                System.out.println("ERRO: Esse token ja foi usado antes (Gasto Duplo bloqueado)!");
                return null;
            }
            tokensUsados.add(tokenRecebido.codigo);
            return emitirToken(tokenRecebido.valor);
        }
    }

    public static void main(String[] args) {
        ServidorMint servidor = new ServidorMint();

        Token tokenDaAlice = servidor.emitirToken(50);
        String textoParaEnvio = tokenDaAlice.gerarTextoToken();
        System.out.println("1. [EMISSAO] Token criado para Alice: " + textoParaEnvio);
        System.out.println("   Tamanho da mensagem: " + textoParaEnvio.length() + " bytes");

        Token tokenComBob = tokenDaAlice;
        System.out.println("2. [TROCA OFFLINE] Alice enviou o token para Bob via Bluetooth/QR Code.");

        Token novoTokenDoBob = servidor.conciliarToken(tokenComBob);
        if (novoTokenDoBob != null) {
            System.out.println("3. [CONCILIACAO] Token validado! Novo token do Bob: " + novoTokenDoBob.gerarTextoToken());
        }

        System.out.println("4. [TESTE DE SEGURANCA] Alice tentando usar o token antigo de novo:");
        servidor.conciliarToken(tokenDaAlice);
    }
}

