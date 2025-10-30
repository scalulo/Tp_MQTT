package Tp_MQTT.Prueba_con_SOUTS;







import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Clase de utilidad para todas las operaciones criptográficas.
 */
public class GestorCriptografia {

    private static final String ALGORITMO_ASIMETRICO = "RSA";
    private static final String ALGORITMO_SIMETRICO = "AES";
    private static final String ALGORITMO_PADDING_SIMETRICO = "AES/CBC/PKCS5Padding";
    private static final String ALGORITMO_FIRMA = "SHA256withRSA";

    private GestorCriptografia() {}

    // --- Generación de Claves ---

    public static KeyPair generarClavesRSA() throws NoSuchAlgorithmException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(ALGORITMO_ASIMETRICO);
        gen.initialize(2048); // <-- Ojo: Para KeyPairGenerator SÍ es initialize()
        return gen.generateKeyPair();
    }

    public static SecretKey generarClaveAES() throws NoSuchAlgorithmException {
        KeyGenerator keyGen = KeyGenerator.getInstance(ALGORITMO_SIMETRICO);
        keyGen.init(256); // <--- CORREGIDO (era initialize)
        return keyGen.generateKey();
    }

    // --- Reconstrucción de Claves ---

    public static PublicKey reconstruirClavePublica(byte[] bytesClave) throws Exception {
        KeyFactory kf = KeyFactory.getInstance(ALGORITMO_ASIMETRICO);
        return kf.generatePublic(new X509EncodedKeySpec(bytesClave));
    }

    public static SecretKey reconstruirClaveAES(byte[] bytesClave) {
        return new SecretKeySpec(bytesClave, 0, bytesClave.length, ALGORITMO_SIMETRICO);
    }

    // --- Cifrado/Descifrado Asimétrico (RSA) ---

    public static byte[] cifrarRSA(byte[] datos, PublicKey clave) throws Exception {
        Cipher c = Cipher.getInstance(ALGORITMO_ASIMETRICO);
        c.init(Cipher.ENCRYPT_MODE, clave);
        return c.doFinal(datos);
    }

    public static byte[] descifrarRSA(byte[] datosCifrados, PrivateKey clave) throws Exception {
        Cipher c = Cipher.getInstance(ALGORITMO_ASIMETRICO);
        c.init(Cipher.DECRYPT_MODE, clave);
        return c.doFinal(datosCifrados);
    }

    // --- Cifrado/Descifrado Simétrico (AES) ---

    public static String cifrarAES(String textoPlano, SecretKey clave) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITMO_PADDING_SIMETRICO);
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, clave, ivSpec);
        byte[] textoCifrado = cipher.doFinal(textoPlano.getBytes("UTF-8"));
        return codificarBase64(iv) + ":" + codificarBase64(textoCifrado);
    }

    public static String descifrarAES(String textoCifradoCompleto, SecretKey clave) throws Exception {
        String[] partes = textoCifradoCompleto.split(":");
        byte[] iv = decodificarBase64(partes[0]);
        byte[] textoCifrado = decodificarBase64(partes[1]);
        Cipher cipher = Cipher.getInstance(ALGORITMO_PADDING_SIMETRICO);
        cipher.init(Cipher.DECRYPT_MODE, clave, new IvParameterSpec(iv));
        return new String(cipher.doFinal(textoCifrado), "UTF-8");
    }

    // --- Firma Digital ---

    public static String firmarDatos(String datos, PrivateKey clavePrivada) throws Exception {
        Signature rsa = Signature.getInstance(ALGORITMO_FIRMA);
        rsa.initSign(clavePrivada);
        rsa.update(datos.getBytes("UTF-8"));
        byte[] firma = rsa.sign();
        return codificarBase64(firma);
    }

    public static boolean verificarFirma(String datos, String firmaB64, PublicKey clavePublica) throws Exception {
        Signature rsa = Signature.getInstance(ALGORITMO_FIRMA);
        rsa.initVerify(clavePublica);
        rsa.update(datos.getBytes("UTF-8"));
        byte[] firmaBytes = decodificarBase64(firmaB64);
        return rsa.verify(firmaBytes);
    }

    // --- Utilidades Base64 ---

    public static String codificarBase64(byte[] datos) {
        return Base64.getEncoder().encodeToString(datos);
    }

    public static byte[] decodificarBase64(String datos) {
        return Base64.getDecoder().decode(datos);
    }
}

