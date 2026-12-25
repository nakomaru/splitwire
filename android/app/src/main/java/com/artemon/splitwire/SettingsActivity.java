package com.artemon.splitwire;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The choices that hold for every tunnel. */
public final class SettingsActivity extends Activity {
    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private Store store;
    private Switch kill, lan;
    private EditText direct;
    private TextView problem;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        store = new Store(this);
        LinearLayout body = Ui.column(this);
        int p = Ui.dp(this, 20);
        body.setPadding(p, 0, p, p);
        kill = option(body, "Kill switch", "While a tunnel is for all apps, blocks what no tunnel carries.", store.killSwitch());
        lan = option(body, "Allow the local network", "Printers, TVs and other devices nearby stay in reach.", store.allowLan());

        body.addView(Ui.heading(this, "Always direct"));
        body.addView(Ui.text(this, "Addresses, networks and domains that stay outside tunnels for all apps, one in each line.", 14, false));
        direct = new EditText(this);
        direct.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_VARIATION_URI);
        direct.setSingleLine(false);
        direct.setMinLines(3);
        direct.setGravity(Gravity.TOP | Gravity.START);
        direct.setHint("192.0.2.0/24");
        direct.setText(store.direct());
        body.addView(direct, Ui.wide());
        problem = Ui.text(this, "", 14, true);
        problem.setTextColor(Ui.ERROR);
        body.addView(problem, Ui.wide());

        body.addView(Ui.heading(this, "Android"));
        body.addView(Ui.text(this, "Android can start the tunnels with the phone and block everything outside them, with Always-on VPN.", 14, false));
        body.addView(Ui.button(this, "VPN settings of Android", () -> startActivity(new Intent(Settings.ACTION_VPN_SETTINGS))),
                new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        Ui.show(this, "Settings", true, scroll, Ui.button(this, "Save", this::save));
    }

    private Switch option(LinearLayout body, String title, String about, boolean on) {
        LinearLayout r = Ui.row(this), words = Ui.column(this);
        r.setPadding(0, Ui.dp(this, 12), 0, Ui.dp(this, 12));
        words.addView(Ui.text(this, title, 16, true));
        words.addView(Ui.text(this, about, 14, false));
        r.addView(words, Ui.rest(true));
        Switch s = new Switch(this);
        s.setContentDescription(title);
        s.setPadding(Ui.dp(this, 12), 0, 0, 0);
        s.setChecked(on);
        r.addView(s);
        r.setOnClickListener(v -> s.toggle());
        body.addView(r, Ui.wide());
        return s;
    }

    @Override
    protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    private void save() {
        String text = direct.getText().toString();
        work.execute(() -> {
            String wrong;
            try {
                JSONObject a = Engine.ask(this, new JSONObject().put("op", "direct").put("apps", new JSONArray(Store.lines(text))));
                wrong = a.optString("error");
            } catch (IOException | JSONException e) {
                wrong = "The engine did not answer: " + e.getMessage();
            }
            String w = wrong;
            runOnUiThread(() -> {
                problem.setText(w);
                if (w.isEmpty()) {
                    store.setOptions(kill.isChecked(), lan.isChecked(), text);
                    if (store.running()) {
                        Tunnel.follow(this);
                    }
                    finish();
                }
            });
        });
    }
}
