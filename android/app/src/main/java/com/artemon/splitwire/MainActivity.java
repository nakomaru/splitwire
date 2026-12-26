package com.artemon.splitwire;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.text.TextUtils;
import android.text.format.Formatter;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The list of tunnels. */
public final class MainActivity extends Activity {
    private static final int ALLOW = 1, FILE = 2;

    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private final Runnable draw = this::draw;
    private final Map<String, Row> rows = new HashMap<>();
    private Store store;
    private LinearLayout list;
    private TextView problem, empty;
    /** The tunnel to turn on once Android allows the VPN. */
    private String waiting;

    /** A tunnel in the list. */
    private static final class Row {
        LinearLayout view;
        TextView about, state;
        Switch on;
    }

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        store = new Store(this);
        if (saved != null) {
            waiting = saved.getString("waiting");
        }
        LinearLayout body = Ui.column(this);
        int p = Ui.dp(this, 16);
        body.setPadding(p, 0, p, p);
        problem = Ui.text(this, "", 14, true);
        problem.setTextColor(Ui.ERROR);
        problem.setPadding(Ui.dp(this, 4), 0, 0, p);
        body.addView(problem);
        empty = Ui.text(this, "Tunnels come from a file, from a vless:// link, or are written by hand. The + adds one.", 16, false);
        empty.setGravity(Gravity.CENTER);
        empty.setPadding(p, Ui.dp(this, 96), p, 0);
        body.addView(empty, Ui.wide());
        list = Ui.column(this);
        body.addView(list, Ui.wide());
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        View add = Ui.icon(this, R.drawable.add, "Add a tunnel", () -> {});
        add.setOnClickListener(this::add);
        Ui.show(this, "SplitWire", false, scroll, add,
                Ui.icon(this, R.drawable.sliders, "Settings", () -> startActivity(new Intent(this, SettingsActivity.class))));
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("waiting", waiting);
    }

    @Override
    protected void onStart() {
        super.onStart();
        load();
        Status.watch(draw);
    }

    @Override
    protected void onStop() {
        Status.leave(draw);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    /** Lists the tunnels, and then what each one is. */
    private void load() {
        list.removeAllViews();
        rows.clear();
        List<String> names = store.names();
        empty.setVisibility(names.isEmpty() ? View.VISIBLE : View.GONE);
        for (String name : names) {
            Row r = row(name);
            rows.put(name, r);
            LinearLayout.LayoutParams l = Ui.wide();
            l.bottomMargin = Ui.dp(this, 8);
            list.addView(r.view, l);
            work.execute(() -> {
                CharSequence about;
                try {
                    about = describe(Engine.ask(this, new JSONObject().put("op", "check").put("text", store.read(name))));
                } catch (IOException | JSONException e) {
                    about = "Cannot be read: " + e.getMessage();
                }
                CharSequence a = about;
                runOnUiThread(() -> r.about.setText(a));
            });
        }
    }

    private Row row(String name) {
        Row r = new Row();
        r.view = Ui.row(this);
        Ui.card(r.view);
        r.view.setOnClickListener(v -> startActivity(new Intent(this, EditActivity.class).putExtra("name", name)));
        LinearLayout words = Ui.column(this);
        TextView title = Ui.text(this, name, 18, true);
        title.setMaxLines(1);
        title.setEllipsize(TextUtils.TruncateAt.END);
        r.about = Ui.text(this, " ", 14, false);
        r.state = Ui.text(this, "", 14, false);
        words.addView(title);
        words.addView(r.about);
        words.addView(r.state);
        r.view.addView(words, Ui.rest(true));
        r.on = new Switch(this);
        r.on.setContentDescription(name);
        r.on.setMinHeight(Ui.dp(this, 48));
        r.on.setPadding(Ui.dp(this, 12), 0, 0, 0);
        r.on.setOnClickListener(v -> turn(name, r.on.isChecked()));
        r.view.addView(r.on);
        return r;
    }

    /** One line on a configuration, from the engine's answer about it. */
    static String describe(JSONObject a) {
        if (a.has("error")) {
            return a.optString("error");
        }
        JSONArray apps = a.optJSONArray("apps");
        int n = apps == null ? 0 : apps.length();
        String count = n == 1 ? "1 app" : n + " apps";
        String who = switch (a.optString("mode")) {
            case "include" -> count;
            case "exclude" -> n == 0 ? "all apps" : "all but " + count;
            default -> "all apps";
        };
        String server = a.optString("server");
        return a.optString("kind") + " for " + who + (server.isEmpty() ? "" : "\n" + server);
    }

    private void draw() {
        String p = Status.problem();
        problem.setVisibility(p == null ? View.GONE : View.VISIBLE);
        problem.setText(p);
        for (Map.Entry<String, Row> e : rows.entrySet()) {
            Row r = e.getValue();
            boolean on = store.on(e.getKey());
            r.on.setChecked(on);
            r.state.setVisibility(on ? View.VISIBLE : View.GONE);
            JSONObject s = Status.of(e.getKey());
            String state = s == null ? "connecting" : s.optString("state");
            if (state.equals("up") && !s.has("seen")) {
                state = "silent";
            }
            switch (state) {
                case "up" -> {
                    r.state.setText("Connected, " + Formatter.formatShortFileSize(this, s.optLong("rx")) + " received, "
                            + Formatter.formatShortFileSize(this, s.optLong("tx")) + " sent");
                    r.state.setTextColor(Ui.UP);
                }
                case "silent" -> {
                    r.state.setText("On, no answer from the server yet");
                    r.state.setTextColor(Ui.BUSY);
                }
                case "failed" -> {
                    r.state.setText("Not connected: " + s.optString("error"));
                    r.state.setTextColor(Ui.ERROR);
                }
                default -> {
                    r.state.setText("Connecting");
                    r.state.setTextColor(Ui.BUSY);
                }
            }
        }
    }

    private void turn(String name, boolean on) {
        if (on) {
            Intent ask = VpnService.prepare(this);
            if (ask != null) {
                waiting = name;
                startActivityForResult(ask, ALLOW);
                return;
            }
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
            }
        }
        store.set(name, on);
        Tunnel.follow(this);
    }

    private void add(View from) {
        PopupMenu m = new PopupMenu(this, from);
        m.getMenu().add("From a file").setOnMenuItemClickListener(i -> {
            startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), FILE);
            return true;
        });
        m.getMenu().add("From the clipboard").setOnMenuItemClickListener(i -> {
            ClipData d = getSystemService(ClipboardManager.class).getPrimaryClip();
            CharSequence s = d == null || d.getItemCount() == 0 ? null : d.getItemAt(0).coerceToText(this);
            if (TextUtils.isEmpty(s)) {
                Toast.makeText(this, "The clipboard has no text.", Toast.LENGTH_SHORT).show();
            } else {
                startActivity(new Intent(this, EditActivity.class).putExtra("text", s.toString()));
            }
            return true;
        });
        m.getMenu().add("Write a WireGuard tunnel").setOnMenuItemClickListener(i -> {
            startActivity(new Intent(this, EditActivity.class));
            return true;
        });
        m.show();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == ALLOW && waiting != null) {
            String name = waiting;
            waiting = null;
            if (result == RESULT_OK) {
                turn(name, true);
            } else {
                draw();
            }
        }
        if (request == FILE && result == RESULT_OK && data != null && data.getData() != null) {
            Uri file = data.getData();
            startActivity(new Intent(this, EditActivity.class).putExtra("file", file.toString()));
        }
    }
}
