package Tp_MQTT.Prueba;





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

    // --- Estado Compartido del Broker (Concurrente) ---
    private static Map<String, ClienteInfo> clientes = new ConcurrentHashMap<>(); // <-- Corregido
    private static Map<String, PublicKey> clavesPublicasClientes = new ConcurrentHashMap<>();

    // --- Claves del propio Broker ---
    private static PrivateKey clavePrivadaBroker;
    private static PublicKey clavePublicaBroker;

    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        // Generar claves del broker
        KeyPair par = GestorCriptografia.generarClavesRSA();
        clavePrivadaBroker = par.getPrivate();
        clavePublicaBroker = par.getPublic();

        ServerSocket serverSocket = new ServerSocket(PUERTO);
        System.out.println(" Broker MQTT iniciado en puerto " + PUERTO);

        while (true) {
            Socket socketCliente = serverSocket.accept();
            // Iniciar un nuevo hilo para manejar al cliente
            Thread hiloCliente = new Thread(new Runnable() {
                @Override
                public void run() {
                    manejarCliente(socketCliente);
                }
            });
            hiloCliente.start();
        }
    }

    /**
     * Gestiona el ciclo de vida completo de UN cliente.
     */
    private static void manejarCliente(Socket socket) {
        ClienteInfo clienteInfo = null;
        try (
                BufferedReader lector = new BufferedReader(new InputStreamReader(socket.getInputStream()));
                PrintWriter escritor = new PrintWriter(socket.getOutputStream(), true)
        ) {
            // --- 1. Handshake Criptográfico ---

            escritor.println(GestorCriptografia.codificarBase64(clavePublicaBroker.getEncoded()));
            String nombre = lector.readLine();
            byte[] bytesClaveCliente = GestorCriptografia.decodificarBase64(lector.readLine());
            PublicKey clavePublicaCliente = GestorCriptografia.reconstruirClavePublica(bytesClaveCliente);
            byte[] claveSesionCifrada = GestorCriptografia.decodificarBase64(lector.readLine());
            byte[] claveSesionBytes = GestorCriptografia.descifrarRSA(claveSesionCifrada, clavePrivadaBroker);
            SecretKey claveSesionAES = GestorCriptografia.reconstruirClaveAES(claveSesionBytes);



            // Guardar la información del cliente
            clienteInfo = new ClienteInfo(nombre, escritor, claveSesionAES); // <-- Corregido
            clientes.put(nombre, clienteInfo);
            clavesPublicasClientes.put(nombre, clavePublicaCliente);
            System.out.println("Cliente conectado: " + nombre + " (Sesión AES establecida)");

            String lineaCifrada;
            while ((lineaCifrada = lector.readLine()) != null) {
                String comandoPlano = GestorCriptografia.descifrarAES(lineaCifrada, claveSesionAES);

                if (comandoPlano.equalsIgnoreCase("chau")) {
                    break;
                }
                procesarComando(clienteInfo, comandoPlano);
            }

        } catch (Exception e) {
            System.out.println("Error con cliente " + (clienteInfo != null ? clienteInfo.getNombre() : "") + ": " + e.getMessage());
        }

        if (clienteInfo != null) {
            clientes.remove(clienteInfo.getNombre());
            clavesPublicasClientes.remove(clienteInfo.getNombre());
            System.out.println("Cliente desconectado: " + clienteInfo.getNombre());
        }
        try {
            if (socket != null && !socket.isClosed()) {
                socket.close();
            }
        } catch (IOException e) {
            System.out.println("Error al cerrar socket: " + e.getMessage());
        }
    }



    private static void procesarComando(ClienteInfo cliente, String comandoPlano) throws Exception {
        String[] partes = comandoPlano.split(" ", 3);
        String accion = partes[0].toUpperCase();

        switch (accion) {
            case "SUB":
                if (partes.length < 2) {
                    enviarErrorAlCliente(cliente, "Formato incorrecto. Uso: SUB <topico>");
                    return;
                }

                String topicoSub = partes[1].trim();

                if(cliente.getTopicos().contains(topicoSub)){
                    enviarErrorAlCliente(cliente, "Ya estabas suscripto a " + topicoSub);
                    System.out.println(cliente.getNombre() +" ya esta suscripto a este topico (" +topicoSub+ ").");
                    return;
                }

                cliente.suscribir(topicoSub);
                System.out.println(cliente.getNombre() + " se suscribió a: " + topicoSub);
                break;

            case "DSUB":
                String topicoDsub = partes[1].trim();
                if (partes.length < 2){

                    enviarErrorAlCliente(cliente, "Formato incorrecto. Uso: DSUB <topico>"); return;
                }
                if(!cliente.getTopicos().contains(topicoDsub)){
                    System.out.println(cliente.getNombre() +" no esta suscripto a este topico (" + topicoDsub+").");
                    enviarErrorAlCliente(cliente, "no estabas suscripto a " + topicoDsub);
                    return;
                }
                cliente.desuscribir(topicoDsub);
                System.out.println(cliente.getNombre() + " se desuscribió de: " + topicoDsub);
                break;

            case "PUB":
                if (partes.length < 3) return;
                String topicoPub = partes[1].trim();
                String[] datos = partes[2].split("\\|", 2);
                String mensaje = datos[0];
                String firmaB64 = datos[1];

                PublicKey claveEmisor = clavesPublicasClientes.get(cliente.getNombre());
                if (!GestorCriptografia.verificarFirma(mensaje, firmaB64, claveEmisor)) {
                    System.out.println(" Firma digital inválida de " + cliente.getNombre());
                    return;
                }

                System.out.println(cliente.getNombre() + " publicó en " + topicoPub + ": " + mensaje + " (Firma Verificada ✅)");

                String mensajeParaSuscriptor = "[" + topicoPub + "] " + cliente.getNombre() + ": " + mensaje;
                for (ClienteInfo suscriptor : clientes.values()) {
                    if (suscriptor.getTopicos().contains(topicoPub)) {
                        String msgCifrado = GestorCriptografia.cifrarAES(mensajeParaSuscriptor, suscriptor.getClaveSesionAES());
                        suscriptor.getOut().println(msgCifrado);
                    }
                }
                break;

            default:
                System.out.println(" Comando inválido: " + comandoPlano);
        }
    }

    private static void enviarErrorAlCliente(ClienteInfo cliente, String mensajeError) throws Exception {
        String mensaje = "[Error] " + mensajeError;
        String msgCifrado = GestorCriptografia.cifrarAES(mensaje, cliente.getClaveSesionAES());
        cliente.getOut().println(msgCifrado);
    }
}