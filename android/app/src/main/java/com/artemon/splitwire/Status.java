package com.artemon.splitwire;

import android.os.Handler;
import android.os.Looper;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** What the running tunnels do, for the app's screens. It lives on the main thread. */
final class Status {
    static final Handler MAIN = new Handler(Looper.getMainLooper());

    private static final List<Runnable> watchers = new ArrayList<>();
    private static Map<String, JSONObject> tunnels = new HashMap<>();
    /** What keeps every tunnel from running, or null. */
    private static String problem;

    private Status() {}

    static void watch(Runnable r) {
        watchers.add(r);
        r.run();
    }

    static void leave(Runnable r) {
        watchers.remove(r);
    }

    static JSONObject of(String name) {
        return tunnels.get(name);
    }

    static String problem() {
        return problem;
    }

    static void set(JSONArray states) {
        Map<String, JSONObject> now = new HashMap<>();
        for (int i = 0; i < states.length(); i++) {
            JSONObject t = states.optJSONObject(i);
            now.put(t.optString("name"), t);
        }
        MAIN.post(() -> {
            tunnels = now;
            tell();
        });
    }

    static void setProblem(String text) {
        MAIN.post(() -> {
            problem = text;
            tell();
        });
    }

    static void changed() {
        MAIN.post(Status::tell);
    }

    private static void tell() {
        for (Runnable r : new ArrayList<>(watchers)) {
            r.run();
        }
    }
}
