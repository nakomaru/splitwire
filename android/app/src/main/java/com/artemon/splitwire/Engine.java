package com.artemon.splitwire;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/** The engine, a program that runs beside the app and talks to it in lines of JSON. */
final class Engine {
    private static final String TAG = "SplitWire";

    interface Listener {
        /** Carries out a message of the engine, on the engine's thread. */
        void report(Engine e, JSONObject r) throws JSONException;

        /** Tells that the engine ended without close. */
        void ended(Engine e);
    }

    private final Listener listener;
    private java.lang.Process process;
    private LocalSocket socket;
    private boolean closed;

    Engine(Listener listener) {
        this.listener = listener;
    }

    static String program(Context c) {
        return new File(c.getApplicationInfo().nativeLibraryDir, "libsplitwire.so").getPath();
    }

    /** Starts the engine and waits until it is there. */
    synchronized void start(Context c) throws IOException {
        // Any app can reach an abstract address, so the name cannot be guessed and accept checks who comes.
        String name = "splitwire-" + new BigInteger(128, new SecureRandom()).toString(36);
        LocalServerSocket server = new LocalServerSocket(name);
        try {
            process = new ProcessBuilder(program(c), name).redirectErrorStream(true).start();
            java.lang.Process p = process;
            new Thread(() -> log(p, name), "engine-log").start();
            socket = accept(server);
        } finally {
            server.close();
        }
        LocalSocket s = socket;
        new Thread(() -> listen(s), "engine").start();
    }

    private static LocalSocket accept(LocalServerSocket server) throws IOException {
        for (;;) {
            LocalSocket s = server.accept();
            if (s.getPeerCredentials().getUid() != Process.myUid()) {
                s.close();
            } else if (s.getPeerCredentials().getPid() == Process.myPid()) {
                s.close();
                throw new IOException("The engine did not start.");
            } else {
                return s;
            }
        }
    }

    /** Copies the engine's messages to the system's log until it ends. */
    private static void log(java.lang.Process p, String name) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            for (String l; (l = r.readLine()) != null; ) {
                Log.i(TAG, l);
            }
        } catch (IOException e) {
            Log.i(TAG, "The engine's log ended: " + e.getMessage());
        }
        // Wakes accept, where the engine ended before it called.
        try (LocalSocket s = new LocalSocket()) {
            s.connect(new LocalSocketAddress(name));
        } catch (IOException e) {
            // Nobody waits.
        }
    }

    private void listen(LocalSocket s) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))) {
            for (String l; (l = r.readLine()) != null; ) {
                listener.report(this, new JSONObject(l));
            }
        } catch (IOException | JSONException e) {
            Log.w(TAG, "The engine's messages", e);
        }
        boolean wanted;
        synchronized (this) {
            wanted = !closed;
        }
        close();
        if (wanted) {
            listener.ended(this);
        }
    }

    /** Sends a message, with a file unless fd is null. */
    synchronized void send(JSONObject o, ParcelFileDescriptor fd) {
        if (closed || socket == null) {
            return;
        }
        try {
            if (fd != null) {
                socket.setFileDescriptorsForSend(new FileDescriptor[] {fd.getFileDescriptor()});
            }
            OutputStream out = socket.getOutputStream();
            out.write((o + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException e) {
            Log.w(TAG, "A message to the engine", e);
        } finally {
            if (fd != null) {
                socket.setFileDescriptorsForSend(null);
            }
        }
    }

    /** Ends the engine, which stops when its socket closes. */
    synchronized void close() {
        closed = true;
        try {
            if (socket != null) {
                socket.shutdownInput();
                socket.shutdownOutput();
                socket.close();
            }
        } catch (IOException e) {
            // It is closed already.
        }
        if (process != null) {
            process.destroy();
        }
    }

    /** Asks the engine's program about one configuration. It blocks. */
    static JSONObject ask(Context c, JSONObject question) throws IOException, JSONException {
        java.lang.Process p = new ProcessBuilder(program(c), "tool").start();
        try {
            try (OutputStream out = p.getOutputStream()) {
                out.write(question.toString().getBytes(StandardCharsets.UTF_8));
            }
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            InputStream in = p.getInputStream();
            byte[] part = new byte[8192];
            for (int n; (n = in.read(part)) > 0; ) {
                b.write(part, 0, n);
            }
            return new JSONObject(b.toString("UTF-8"));
        } finally {
            p.destroy();
        }
    }
}
