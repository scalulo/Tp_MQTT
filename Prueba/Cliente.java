package Tp_MQTT.Prueba;



import javax.crypto.SecretKey;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.net.UnknownHostException;
import java.security.*;
import java.util.Scanner;

public class Cliente {

    public static void main(String[] args) {
        try (Scanner scanner = new Scanner(System.in)) {

            Socket socket = null;
            PrintWriter escritor = null;
            BufferedReader lector = null;

            while (true) {
                System.out.print("Ingrese la IP del broker: ");
                String ip = scanner.nextLine();

                try {


                     socket = new Socket(ip, 9090);
                     escritor = new PrintWriter(socket.getOutputStream(), true);
                     lector = new BufferedReader(new InputStreamReader(socket.getInputStream()));

                    System.out.println("¡Conexión exitosa al broker!");
                    break;
                }catch (UnknownHostException e) {
                    System.out.println("\n[ERROR] IP o Host desconocido. Verifique la IP e intente nuevamente.\n");
                }catch (IOException e) {
                    System.out.println("\n[ERROR] No se pudo conectar a " + ip + ". Verifique que el broker esté encendido.\n");
                }
            }

            KeyPair parCliente = GestorCriptografia.generarClavesRSA(); // <-- USO
            PrivateKey clavePrivadaCliente = parCliente.getPrivate();
            PublicKey clavePublicaCliente = parCliente.getPublic();

            //  Handshake Criptográfico

            // Recibir clave pública del broker
            byte[] bytesBroker = GestorCriptografia.decodificarBase64(lector.readLine()); // <-- USO
            PublicKey clavePublicaBroker = GestorCriptografia.reconstruirClavePublica(bytesBroker); // <-- USO

            // Generar clave de sesión AES
            SecretKey claveSesionAES = GestorCriptografia.generarClaveAES(); // <-- USO

            System.out.print(" Ingrese su nombre: ");
            String nombre = scanner.nextLine();
            escritor.println(nombre);

            // Enviar clave pública del cliente
            escritor.println(GestorCriptografia.codificarBase64(clavePublicaCliente.getEncoded())); // <-- USO

            // Cifrar clave AES con la clave PÚBLICA del broker y enviarla
            byte[] claveSesionCifrada = GestorCriptografia.cifrarRSA(claveSesionAES.getEncoded(), clavePublicaBroker); // <-- USO
            escritor.println(GestorCriptografia.codificarBase64(claveSesionCifrada)); // <-- USO

            final BufferedReader lectorFinal = lector;
            final SecretKey claveFinalAES = claveSesionAES;

            // --- 4. Iniciar Hilo Receptor ---
            Thread hiloReceptor = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        String lineaCifrada;
                        // Usamos las variables finales
                        while ((lineaCifrada = lectorFinal.readLine()) != null) {
                            String mensajePlano = GestorCriptografia.descifrarAES(lineaCifrada, claveFinalAES); // <-- USO
                            System.out.println("\n" + mensajePlano);
                            System.out.print("- "); // Vuelve a mostrar el prompt
                        }
                    } catch (IOException e) {
                        System.out.println("Conexión cerrada.");
                    } catch (Exception e) {
                        System.out.println("Error al descifrar: " + e.getMessage());
                    }
                }
            });
            hiloReceptor.start();

            // --- 5. Bucle Principal de Comandos ---
            System.out.println("--- Comandos ---");
            System.out.println("  SUB  <topico>  →  Suscribirse");
            System.out.println("  DSUB <topico>  →  Desuscribirse");
            System.out.println("  PUB  <topico> <mensaje>  →  Publicar");
            System.out.println("  chau  →  Salir");
            System.out.print("- ");

            String linea;
            while (!(linea = scanner.nextLine()).equalsIgnoreCase("chau")) {
                String comandoPreparado = prepararComando(linea, clavePrivadaCliente);

                if (comandoPreparado != null) {
                    // Enviar comando cifrado con AES
                    String cifrado = GestorCriptografia.cifrarAES(comandoPreparado, claveSesionAES); // <-- USO
                    escritor.println(cifrado);
                }
                System.out.print("- ");
            }

            // Enviar "chau" cifrado para desconexión limpia
            escritor.println(GestorCriptografia.cifrarAES("chau", claveSesionAES)); // <-- USO
            socket.close();
            System.out.println("Desconectado.");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Añade la firma digital a los comandos PUB.
     */
    private static String prepararComando(String linea, PrivateKey clavePrivadaCliente) throws Exception {
        if (linea.toUpperCase().startsWith("PUB ")) {
            String[] partes = linea.split(" ", 3);
            if (partes.length < 3) {
                System.out.println("Formato: PUB <topico> <mensaje>");
                return null;
            }
            String topico = partes[1];
            String mensaje = partes[2];

            // Firmar el mensaje con nuestra clave PRIVADA
            String firma = GestorCriptografia.firmarDatos(mensaje, clavePrivadaCliente); // <-- USO
            return "PUB " + topico + " " + mensaje + "|" + firma; // Formato: PUB <topico> <mensaje>|<firma>
        }
        return linea; // Devuelve SUB o DSUB sin cambios
    }

}