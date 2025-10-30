package Tp_MQTT.Prueba_con_SOUTS;



import javax.crypto.SecretKey;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class Broker {

    private static int PUERTO = 9090;
    private static Map<String, ClienteInfo> clientes = new ConcurrentHashMap<>();
    private static Map<String, PublicKey> clavesPublicasClientes = new ConcurrentHashMap<>();
    private static PrivateKey clavePrivadaBroker;
    private static PublicKey clavePublicaBroker;

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        KeyPair par = GestorCriptografia.generarClavesRSA();
        clavePrivadaBroker = par.getPrivate();
        clavePublicaBroker = par.getPublic();

        ServerSocket serverSocket = new ServerSocket(PUERTO);
        System.out.println("✅ [BROKER] Servidor MQTT iniciado en puerto " + PUERTO);
        System.out.println("[BROKER] Esperando conexiones de clientes...");

        while (true) {
            Socket socketCliente = serverSocket.accept();
            System.out.println("\n[BROKER] 🔌 Nueva conexión entrante de: " + socketCliente.getInetAddress());
            Thread hiloCliente = new Thread(new Runnable() {
                @Override
                public void run() {
                    manejarCliente(socketCliente);
                }
            });
            hiloCliente.start();
        }
    }

    private static void manejarCliente(Socket socket) {
        ClienteInfo clienteInfo = null;
        try (
                BufferedReader lector = new BufferedReader(new InputStreamReader(socket.getInputStream()));
                PrintWriter escritor = new PrintWriter(socket.getOutputStream(), true)
        ) {
            // --- 1. Handshake Criptográfico ---
            System.out.println("[BROKER] Iniciando handshake...");

            // Enviar clave pública del broker
            escritor.println(GestorCriptografia.codificarBase64(clavePublicaBroker.getEncoded()));
            System.out.println("[BROKER] 🔑 Enviando clave pública al cliente.");

            // Recibir nombre
            String nombre = lector.readLine();
            System.out.println("[BROKER] 📥 Recibiendo nombre: " + nombre);

            // Recibir clave pública del cliente
            byte[] bytesClaveCliente = GestorCriptografia.decodificarBase64(lector.readLine());
            PublicKey clavePublicaCliente = GestorCriptografia.reconstruirClavePublica(bytesClaveCliente);
            System.out.println("[BROKER] 🔑 Recibiendo clave pública de " + nombre);

            // Recibir clave de sesión AES
            byte[] claveSesionCifrada = GestorCriptografia.decodificarBase64(lector.readLine());
            System.out.println("[BROKER] 📥 Recibiendo clave de sesión AES cifrada...");

            // Descifrar la clave AES
            byte[] claveSesionBytes = GestorCriptografia.descifrarRSA(claveSesionCifrada, clavePrivadaBroker);
            SecretKey claveSesionAES = GestorCriptografia.reconstruirClaveAES(claveSesionBytes);
            System.out.println("[BROKER] 🔓 ¡Clave AES descifrada con éxito!");

            // Guardar cliente
            clienteInfo = new ClienteInfo(nombre, escritor, claveSesionAES);
            clientes.put(nombre, clienteInfo);
            clavesPublicasClientes.put(nombre, clavePublicaCliente);
            System.out.println("✅ [BROKER] Cliente conectado y autenticado: " + nombre + " (Sesión AES establecida)");

            // --- 2. Procesar Comandos ---
            String lineaCifrada;
            while ((lineaCifrada = lector.readLine()) != null) {
                System.out.println("\n[BROKER] 📥 Mensaje cifrado (AES) recibido de " + clienteInfo.getNombre());
                String comandoPlano = GestorCriptografia.descifrarAES(lineaCifrada, claveSesionAES);
                System.out.println("[BROKER] 🔓 Mensaje descifrado: '" + comandoPlano + "'");

                if (comandoPlano.equalsIgnoreCase("chau")) {
                    break;
                }
                procesarComando(clienteInfo, comandoPlano);
            }

        } catch (Exception e) {
            System.out.println("❌ [BROKER] Error con cliente " + (clienteInfo != null ? clienteInfo.getNombre() : "") + ": " + e.getMessage());
        } finally {
            // --- 3. Limpiar y Desconectar ---
            if (clienteInfo != null) {
                clientes.remove(clienteInfo.getNombre());
                clavesPublicasClientes.remove(clienteInfo.getNombre());
                System.out.println("🔌 [BROKER] Cliente desconectado: " + clienteInfo.getNombre());
            }
        }
    }

    private static void procesarComando(ClienteInfo cliente, String comandoPlano) throws Exception {
        String[] partes = comandoPlano.split(" ", 3);
        String accion = partes[0].toUpperCase();

        switch (accion) {
            case "SUB":
                if (partes.length < 2) return;
                String topicoSub = partes[1].trim();
                cliente.suscribir(topicoSub);
                System.out.println("[BROKER] 📌 " + cliente.getNombre() + " se suscribió a: " + topicoSub);
                break;

            case "DSUB":
                if (partes.length < 2) return;
                String topicoDsub = partes[1].trim();
                cliente.desuscribir(topicoDsub);
                System.out.println("[BROKER] 📌 " + cliente.getNombre() + " se desuscribió de: " + topicoDsub);
                break;

            case "PUB":
                if (partes.length < 3) return;
                String topicoPub = partes[1].trim();
                String[] datos = partes[2].split("\\|", 2);
                String mensaje = datos[0];
                String firmaB64 = datos[1];

                System.out.println("[BROKER] ✍️  Verificando firma digital de " + cliente.getNombre() + " para el mensaje...");
                PublicKey claveEmisor = clavesPublicasClientes.get(cliente.getNombre());

                if (!GestorCriptografia.verificarFirma(mensaje, firmaB64, claveEmisor)) {
                    System.out.println("❌ [BROKER] ¡FIRMA DIGITAL INVÁLIDA de " + cliente.getNombre() + "!");
                    return;
                }
                System.out.println("✅ [BROKER] ¡Firma digital verificada!");

                System.out.println("[BROKER] 📢 " + cliente.getNombre() + " publicó en " + topicoPub + ": " + mensaje);

                // Enviar el mensaje a todos los suscriptores
                String mensajeParaSuscriptor = "[" + topicoPub + "] " + cliente.getNombre() + ": " + mensaje;
                for (ClienteInfo suscriptor : clientes.values()) {
                    if (suscriptor.getTopicos().contains(topicoPub)) {
                        System.out.println("[BROKER] 📡 Re-cifrando (AES) y enviando a suscriptor: " + suscriptor.getNombre());
                        String msgCifrado = GestorCriptografia.cifrarAES(mensajeParaSuscriptor, suscriptor.getClaveSesionAES());
                        suscriptor.getOut().println(msgCifrado);
                    }
                }
                break;

            default:
                System.out.println("[BROKER] ❓ Comando inválido: " + comandoPlano);
        }
    }
}
