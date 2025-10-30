package Tp_MQTT.Prueba_con_SOUTS;



import javax.crypto.SecretKey;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.security.*;
import java.util.Scanner;

public class Cliente {

    public static void main(String[] args) {
        try (Scanner scanner = new Scanner(System.in)) {

            System.out.print("[CLIENTE] Ingrese la IP del broker (ej: localhost): ");
            String ip = scanner.nextLine();
            Socket socket = new Socket(ip, 9090);
            PrintWriter escritor = new PrintWriter(socket.getOutputStream(), true);
            BufferedReader lector = new BufferedReader(new InputStreamReader(socket.getInputStream()));

            // 2. Generar claves del cliente
            System.out.println("[CLIENTE] 🔑 Generando par de claves RSA (2048 bits)...");
            KeyPair parCliente = GestorCriptografia.generarClavesRSA();
            PrivateKey clavePrivadaCliente = parCliente.getPrivate();
            PublicKey clavePublicaCliente = parCliente.getPublic();

            // --- 3. Handshake Criptográfico ---
            System.out.println("[CLIENTE] Iniciando handshake...");

            // Recibir clave pública del broker
            byte[] bytesBroker = GestorCriptografia.decodificarBase64(lector.readLine());
            PublicKey clavePublicaBroker = GestorCriptografia.reconstruirClavePublica(bytesBroker);
            System.out.println("[CLIENTE] 📥 Recibida clave pública del broker.");

            // Generar clave de sesión AES
            System.out.println("[CLIENTE] 🔑 Generando clave de sesión AES (256 bits)...");
            SecretKey claveSesionAES = GestorCriptografia.generarClaveAES();

            // Enviar nombre
            System.out.print("[CLIENTE] Ingrese su nombre: ");
            String nombre = scanner.nextLine();
            escritor.println(nombre);
            System.out.println("[CLIENTE] 📡 Enviando nombre: " + nombre);

            // Enviar clave pública del cliente
            escritor.println(GestorCriptografia.codificarBase64(clavePublicaCliente.getEncoded()));
            System.out.println("[CLIENTE] 📡 Enviando clave pública.");

            // Cifrar clave AES con la clave PÚBLICA del broker y enviarla
            System.out.println("[CLIENTE] 🔒 Cifrando clave AES con clave pública del broker...");
            byte[] claveSesionCifrada = GestorCriptografia.cifrarRSA(claveSesionAES.getEncoded(), clavePublicaBroker);
            escritor.println(GestorCriptografia.codificarBase64(claveSesionCifrada));
            System.out.println("[CLIENTE] 📡 Enviando clave AES cifrada.");
            System.out.println("✅ [CLIENTE] ¡Handshake completado! Comunicación segura establecida.");


            // --- 4. Iniciar Hilo Receptor ---
            Thread hiloReceptor = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        String lineaCifrada;
                        while ((lineaCifrada = lector.readLine()) != null) {
                            System.out.println("\n[CLIENTE] 📥 Mensaje cifrado (AES) recibido del broker.");
                            String mensajePlano = GestorCriptografia.descifrarAES(lineaCifrada, claveSesionAES);
                            System.out.println("[CLIENTE] 🔓 Mensaje descifrado: \n" + mensajePlano);
                            System.out.print("- ");
                        }
                    } catch (IOException e) {
                        System.out.println("\n🔌 [CLIENTE] Conexión cerrada.");
                    } catch (Exception e) {
                        System.out.println("\n❌ [CLIENTE] Error al descifrar: " + e.getMessage());
                    }
                }
            });
            hiloReceptor.start();

            // --- 5. Bucle Principal de Comandos ---
            System.out.println("\n--- Comandos ---");
            System.out.println("  SUB  <topico>  →  Suscribirse");
            System.out.println("  DSUB <topico>  →  Desuscribirse");
            System.out.println("  PUB  <topico> <mensaje>  →  Publicar");
            System.out.println("  chau  →  Salir");
            System.out.print("- ");

            String linea;
            while (!(linea = scanner.nextLine()).equalsIgnoreCase("chau")) {
                String comandoPreparado = prepararComando(linea, clavePrivadaCliente);

                if (comandoPreparado != null) {
                    System.out.println("[CLIENTE] 🔒 Cifrando comando (AES): '" + comandoPreparado + "'");
                    String cifrado = GestorCriptografia.cifrarAES(comandoPreparado, claveSesionAES);
                    escritor.println(cifrado);
                    System.out.println("[CLIENTE] 📡 Comando cifrado enviado.");
                }
                System.out.print("- ");
            }

            escritor.println(GestorCriptografia.cifrarAES("chau", claveSesionAES));
            socket.close();
            System.out.println("🔌 [CLIENTE] Desconectado.");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static String prepararComando(String linea, PrivateKey clavePrivadaCliente) throws Exception {
        if (linea.toUpperCase().startsWith("PUB ")) {
            String[] partes = linea.split(" ", 3);
            if (partes.length < 3) {
                System.out.println("Formato: PUB <topico> <mensaje>");
                return null;
            }
            String topico = partes[1];
            String mensaje = partes[2];

            System.out.println("[CLIENTE] ✍️  Firmando mensaje '" + mensaje + "' con clave privada...");
            String firma = GestorCriptografia.firmarDatos(mensaje, clavePrivadaCliente);
            return "PUB " + topico + " " + mensaje + "|" + firma;
        }
        return linea;
    }
}
