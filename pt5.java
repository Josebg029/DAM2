import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Scanner;

public class pt5 {

    public static class DigitalSignature {

        public static byte[] sign(String message, PrivateKey privateKey) throws Exception {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(message.getBytes(StandardCharsets.UTF_8));
            return signature.sign();
        }

        public static boolean verify(String message, byte[] signatureBytes, PublicKey publicKey) throws Exception {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(message.getBytes(StandardCharsets.UTF_8));
            return signature.verify(signatureBytes);
        }

        public static String getMessageHash(String message) throws Exception {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(message.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hash);
        }

        private static String bytesToHex(byte[] bytes) {
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes) {
                sb.append(String.format("%02X", b));
            }
            return sb.toString();
        }
    }

    public static void main(String[] args) {
        try {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(2048);
            KeyPair keyPair = keyGen.generateKeyPair();
            PrivateKey privateKey = keyPair.getPrivate();
            PublicKey publicKey = keyPair.getPublic();

            Scanner scanner = new Scanner(System.in);
            System.out.println("--- DEMOSTRACIÓN DE FIRMA DIGITAL ---");
            System.out.print("Introduce un mensaje a firmar: ");
            String message = scanner.nextLine();

            String hash = DigitalSignature.getMessageHash(message);
            byte[] signature = DigitalSignature.sign(message, privateKey);

            System.out.println("\nMensaje original: " + message);
            System.out.println("Hash (SHA-256): " + hash);
            System.out.println("Firma digital (HEX): " + DigitalSignature.bytesToHex(signature));

            boolean isValid = DigitalSignature.verify(message, signature, publicKey);
            System.out.println("\n¿Firma válida para el mensaje original?: " + isValid);

            System.out.print("\nIntroduce un mensaje alterado para probar la verificación: ");
            String alteredMessage = scanner.nextLine();
            boolean isStillValid = DigitalSignature.verify(alteredMessage, signature, publicKey);

            System.out.println("\nMensaje alterado: " + alteredMessage);
            System.out.println("¿Firma válida para el mensaje alterado?: " + isStillValid);

            if (!isStillValid) {
                System.out.println("Verificación fallida: el mensaje fue modificado o la firma no corresponde.");
            }

            scanner.close();

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
