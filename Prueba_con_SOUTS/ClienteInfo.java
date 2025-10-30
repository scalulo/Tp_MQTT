package Tp_MQTT.Prueba_con_SOUTS;





import javax.crypto.SecretKey;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;


import javax.crypto.SecretKey;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;

/**
 * Almacena la información de estado de un cliente conectado.
 * (Nombre, Tópicos, Clave de Sesión y cómo contactarlo).
 * * (Versión corregida usando tus nombres originales de clase y métodos)
 */
class ClienteInfo { // <-- Nombre original
    private String nombre;
    private PrintWriter out; // <-- Nombre original
    private HashSet<String> topicos;
    private SecretKey claveSesionAES; // Clave simétrica única para este cliente

    public ClienteInfo(String nombre, PrintWriter out, SecretKey claveSesionAES) { // <-- Constructor corregido
        this.nombre = nombre;
        this.out = out; // <-- Corregido
        this.claveSesionAES = claveSesionAES;
        this.topicos = new HashSet<>();
    }

    // --- Getters (Métodos para obtener datos) ---

    public String getNombre() { return nombre; } // <-- Método corregido
    public PrintWriter getOut() { return out; } // <-- Método corregido
    public Set<String> getTopicos() { return topicos; } // <-- Método corregido
    public SecretKey getClaveSesionAES() { return claveSesionAES; } // <-- Método nuevo, nombre ajustado

    // --- Métodos de Tópicos ---

    public void suscribir(String topico) {
        topicos.add(topico);
    }

    public void desuscribir (String topico) {
        topicos.remove(topico);
    }
}
