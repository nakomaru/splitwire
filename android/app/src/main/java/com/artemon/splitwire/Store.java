package com.artemon.splitwire;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** The tunnels and the settings, in the app's private storage. */
final class Store {
    private static final String SUFFIX = ".conf";

    private final File dir;
    private final SharedPreferences prefs;

    Store(Context c) {
        dir = new File(c.getFilesDir(), "tunnels");
        prefs = c.getSharedPreferences("settings", Context.MODE_PRIVATE);
    }

    List<String> names() {
        List<String> names = new ArrayList<>();
        String[] files = dir.list();
        if (files != null) {
            for (String f : files) {
                if (f.endsWith(SUFFIX)) {
                    names.add(f.substring(0, f.length() - SUFFIX.length()));
                }
            }
        }
        names.sort(String.CASE_INSENSITIVE_ORDER);
        return names;
    }

    String read(String name) throws IOException {
        return new String(Files.readAllBytes(file(name).toPath()), StandardCharsets.UTF_8);
    }

    /** Writes the tunnel, in place of the one named old where that is not null. */
    void write(String name, String old, String text) throws IOException {
        Files.createDirectories(dir.toPath());
        File part = new File(dir, "new");
        Files.write(part.toPath(), text.getBytes(StandardCharsets.UTF_8));
        Files.move(part.toPath(), file(name).toPath(), StandardCopyOption.REPLACE_EXISTING);
        if (old != null && !old.equals(name)) {
            Set<String> on = chosen();
            if (on.remove(old)) {
                on.add(name);
                choose(on, running());
            }
            Files.deleteIfExists(file(old).toPath());
        }
    }

    void delete(String name) throws IOException {
        Files.deleteIfExists(file(name).toPath());
        Set<String> on = chosen();
        if (on.remove(name)) {
            choose(on, running() && !on.isEmpty());
        }
    }

    private File file(String name) {
        return new File(dir, name + SUFFIX);
    }

    /** What is wrong with a tunnel's name, or null. */
    static String nameProblem(String name) {
        if (name.isEmpty()) {
            return "The tunnel needs a name.";
        }
        if (name.startsWith(".") || name.length() > 60 || !name.matches("[^/\\\\\\p{Cntrl}]+")) {
            return "A name has at most 60 characters, no slashes, and no dot at its start.";
        }
        return null;
    }

    /** The tunnels that run, or ran last. */
    Set<String> chosen() {
        return new TreeSet<>(prefs.getStringSet("on", Collections.emptySet()));
    }

    /** Whether the chosen tunnels should run now. */
    boolean running() {
        return prefs.getBoolean("running", false);
    }

    boolean on(String name) {
        return running() && chosen().contains(name);
    }

    void choose(Set<String> names, boolean running) {
        prefs.edit().putStringSet("on", names).putBoolean("running", running).apply();
    }

    /** Turns a tunnel on or off. The last one that goes off stays chosen, for the tile. */
    void set(String name, boolean on) {
        Set<String> names = running() ? chosen() : new TreeSet<>();
        if (on) {
            names.add(name);
            choose(names, true);
            return;
        }
        names.remove(name);
        if (names.isEmpty()) {
            choose(Collections.singleton(name), false);
        } else {
            choose(names, true);
        }
    }

    boolean killSwitch() {
        return prefs.getBoolean("killSwitch", true);
    }

    boolean allowLan() {
        return prefs.getBoolean("allowLan", true);
    }

    String direct() {
        return prefs.getString("direct", "");
    }

    void setOptions(boolean killSwitch, boolean allowLan, String direct) {
        prefs.edit().putBoolean("killSwitch", killSwitch).putBoolean("allowLan", allowLan).putString("direct", direct).apply();
    }

    static List<String> lines(String text) {
        List<String> out = new ArrayList<>();
        for (String l : text.split("\n")) {
            if (!l.trim().isEmpty()) {
                out.add(l.trim());
            }
        }
        return out;
    }
}
