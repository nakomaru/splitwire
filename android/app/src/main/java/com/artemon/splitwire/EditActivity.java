package com.artemon.splitwire;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/** One tunnel: its name, the apps it is for, and its configuration. */
public final class EditActivity extends Activity {
    private static final int APPS = 1;
    private static final int MOST = 256 << 10;
    private static final String[] MODES = {"full", "include", "exclude"};

    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private Store store;
    /** The name of the tunnel in the store, or null for a new one. */
    private String old;
    private EditText name, text;
    private TextView about, problem;
    private RadioGroup modes;
    private Button choose;
    private ArrayList<String> apps = new ArrayList<>();
    private String mode = "full";
    private boolean filling;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        // Private keys stay out of screenshots and the list of recent apps.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        store = new Store(this);
        old = getIntent().getStringExtra("name");

        LinearLayout body = Ui.column(this);
        int p = Ui.dp(this, 20);
        body.setPadding(p, 0, p, p);
        name = new EditText(this);
        name.setHint("Name");
        name.setSingleLine();
        name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        body.addView(name, Ui.wide());
        about = Ui.text(this, "", 14, false);
        body.addView(about, Ui.wide());

        body.addView(Ui.heading(this, "Apps"));
        modes = new RadioGroup(this);
        String[] labels = {"All apps", "Only chosen apps", "All but chosen apps"};
        for (int i = 0; i < MODES.length; i++) {
            RadioButton b = new RadioButton(this);
            b.setId(i + 1);
            b.setText(labels[i]);
            b.setTextSize(16);
            b.setMinHeight(Ui.dp(this, 48));
            modes.addView(b, Ui.wide());
        }
        modes.setOnCheckedChangeListener((g, id) -> {
            if (!filling && id > 0) {
                mode = MODES[id - 1];
                split();
                if (!mode.equals("full") && apps.isEmpty()) {
                    pick();
                }
            }
        });
        body.addView(modes);
        choose = Ui.button(this, "", this::pick);
        body.addView(choose, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        body.addView(Ui.heading(this, "Configuration"));
        text = new EditText(this);
        text.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        text.setTypeface(Typeface.MONOSPACE);
        text.setTextSize(13);
        text.setHorizontallyScrolling(true);
        text.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        body.addView(text, Ui.wide());
        problem = Ui.text(this, "", 14, true);
        problem.setTextColor(Ui.ERROR);
        body.addView(problem, Ui.wide());
        if (old != null) {
            Button b = Ui.button(this, "Delete tunnel", this::delete);
            b.setTextColor(Ui.ERROR);
            LinearLayout.LayoutParams l = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            l.topMargin = p;
            body.addView(b, l);
        }
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        Ui.show(this, old == null ? "New tunnel" : "Tunnel", true, scroll, Ui.button(this, "Save", this::save));

        if (saved != null) {
            name.setText(saved.getString("name"));
            fill(new JSONObject(), saved.getString("text"));
            ask("check", this::filled);
        } else {
            load();
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putString("name", name.getText().toString());
        out.putString("text", text.getText().toString());
    }

    @Override
    protected void onDestroy() {
        work.shutdown();
        super.onDestroy();
    }

    /** Fills the form from the store, a file, a link or a text. */
    private void load() {
        Intent i = getIntent();
        Uri link = Intent.ACTION_VIEW.equals(i.getAction()) ? i.getData() : null;
        Uri file = i.hasExtra("file") ? Uri.parse(i.getStringExtra("file")) : null;
        String given = i.getStringExtra("text");
        if (link == null && file == null && given == null && old == null) {
            name.requestFocus();
            ask("new", this::filled);
            return;
        }
        work.execute(() -> {
            try {
                String t = link != null ? link.toString() : given != null ? given : file != null ? read(file) : store.read(old);
                String n = old != null ? old : file != null ? title(file) : "";
                runOnUiThread(() -> {
                    name.setText(n);
                    fill(new JSONObject(), t);
                    ask("check", this::filled);
                });
            } catch (IOException | RuntimeException e) {
                runOnUiThread(() -> problem.setText("The file cannot be read: " + e.getMessage()));
            }
        });
    }

    private String read(Uri file) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(file)) {
            if (in == null || !"content".equals(file.getScheme())) {
                throw new IOException("it is gone");
            }
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] part = new byte[8192];
            for (int n; (n = in.read(part)) > 0; ) {
                b.write(part, 0, n);
                if (b.size() > MOST) {
                    throw new IOException("it is too large for a configuration");
                }
            }
            return b.toString("UTF-8");
        }
    }

    /** The file's name without its ending. */
    private String title(Uri file) {
        try (Cursor c = getContentResolver().query(file, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && c.getString(0) != null) {
                return c.getString(0).replaceFirst("\\.[^.]*$", "").replaceAll("[/\\\\\\p{Cntrl}]", " ").trim();
            }
        }
        return "";
    }

    /** Puts a question about the form's text to the engine. */
    private void ask(String op, Consumer<JSONObject> then) {
        JSONObject q = new JSONObject();
        try {
            q.put("op", op).put("text", text.getText().toString())
                    .put("mode", mode).put("apps", new JSONArray(apps));
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        work.execute(() -> {
            JSONObject a;
            try {
                a = Engine.ask(this, q);
            } catch (IOException | JSONException e) {
                a = new JSONObject();
                try {
                    a.put("error", "The engine did not answer: " + e.getMessage());
                } catch (JSONException x) {
                    throw new IllegalStateException(x);
                }
            }
            JSONObject answer = a;
            runOnUiThread(() -> then.accept(answer));
        });
    }

    private void filled(JSONObject a) {
        fill(a, a.has("text") ? a.optString("text") : text.getText().toString());
    }

    /** Shows the engine's answer about the text t. */
    private void fill(JSONObject a, String t) {
        filling = true;
        if (!t.contentEquals(text.getText())) {
            text.setText(t);
        }
        if (name.length() == 0 && a.has("name")) {
            name.setText(a.optString("name").replaceAll("[/\\\\\\p{Cntrl}]", " ").trim());
        }
        problem.setText(a.optString("error"));
        if (a.has("kind")) {
            mode = a.optString("mode", "full");
            apps = new ArrayList<>();
            JSONArray list = a.optJSONArray("apps");
            for (int i = 0; list != null && i < list.length(); i++) {
                apps.add(list.optString(i));
            }
            String server = a.optString("server");
            about.setText(a.optString("kind") + (server.isEmpty() ? "" : ", " + server));
        }
        modes.check(List.of(MODES).indexOf(mode) + 1);
        choose.setVisibility(mode.equals("full") ? View.GONE : View.VISIBLE);
        choose.setText(apps.isEmpty() ? "Choose apps" : apps.size() == 1 ? "1 app chosen" : apps.size() + " apps chosen");
        filling = false;
    }

    /** Writes the split into the text. */
    private void split() {
        ask("edit", this::filled);
    }

    private void pick() {
        startActivityForResult(new Intent(this, AppsActivity.class).putStringArrayListExtra("apps", apps), APPS);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == APPS && result == RESULT_OK && data != null) {
            apps = data.getStringArrayListExtra("apps");
            split();
        }
    }

    private void save() {
        ask("check", a -> {
            filled(a);
            String n = name.getText().toString().trim();
            String wrong = a.has("error") ? a.optString("error") : Store.nameProblem(n);
            if (wrong == null && !n.equalsIgnoreCase(old) && store.names().stream().anyMatch(n::equalsIgnoreCase)) {
                wrong = "Another tunnel has this name.";
            }
            if (wrong == null && !mode.equals("full") && apps.isEmpty()) {
                wrong = "The tunnel needs at least one app.";
            }
            if (wrong == null) {
                try {
                    store.write(n, old, text.getText().toString());
                    if (store.on(n)) {
                        Tunnel.follow(this);
                    }
                    finish();
                    return;
                } catch (IOException e) {
                    wrong = "The tunnel cannot be kept: " + e.getMessage();
                }
            }
            problem.setText(wrong);
            problem.requestRectangleOnScreen(new android.graphics.Rect(0, 0, problem.getWidth(), problem.getHeight()));
        });
    }

    private void delete() {
        new AlertDialog.Builder(this)
                .setMessage("Delete " + old + "? Its private key goes with it.")
                .setPositiveButton("Delete", (d, w) -> {
                    boolean on = store.on(old);
                    try {
                        store.delete(old);
                    } catch (IOException e) {
                        problem.setText("The tunnel cannot be deleted: " + e.getMessage());
                        return;
                    }
                    if (on) {
                        Tunnel.follow(this);
                    }
                    finish();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }
}
