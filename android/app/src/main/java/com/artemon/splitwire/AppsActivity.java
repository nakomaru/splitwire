package com.artemon.splitwire;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Chooses the apps of a split. */
public final class AppsActivity extends Activity {
    /** An installed app, or an entry that names none of them. */
    private static final class Item {
        String label, name;
        ApplicationInfo info;
    }

    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private final Map<String, Drawable> icons = new HashMap<>();
    private final List<Item> all = new ArrayList<>(), shown = new ArrayList<>();
    private final TreeSet<String> chosen = new TreeSet<>();
    private EditText search;
    private BaseAdapter adapter;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        List<String> given = saved != null ? saved.getStringArrayList("apps") : getIntent().getStringArrayListExtra("apps");
        if (given != null) {
            chosen.addAll(given);
        }
        LinearLayout body = Ui.column(this);
        search = new EditText(this);
        search.setHint("Search");
        search.setSingleLine();
        search.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        search.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                filter();
            }
        });
        LinearLayout.LayoutParams l = Ui.wide();
        l.setMargins(Ui.dp(this, 16), 0, Ui.dp(this, 16), Ui.dp(this, 8));
        body.addView(search, l);
        ListView list = new ListView(this);
        list.setDivider(null);
        list.setFastScrollEnabled(true);
        adapter = new Rows();
        list.setAdapter(adapter);
        list.setOnItemClickListener((p, v, i, id) -> {
            String name = shown.get(i).name;
            if (!chosen.remove(name)) {
                chosen.add(name);
            }
            adapter.notifyDataSetChanged();
        });
        body.addView(list, Ui.rest(false));
        Ui.show(this, "Choose apps", true, body, Ui.button(this, "Done", () -> {
            setResult(RESULT_OK, new Intent().putStringArrayListExtra("apps", new ArrayList<>(chosen)));
            finish();
        }));
        load(new TreeSet<>(chosen));
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putStringArrayList("apps", new ArrayList<>(chosen));
    }

    @Override
    protected void onDestroy() {
        work.shutdownNow();
        super.onDestroy();
    }

    /** Lists the apps that reach the network, the chosen ones first. */
    private void load(TreeSet<String> first) {
        PackageManager m = getPackageManager();
        work.execute(() -> {
            List<Item> items = new ArrayList<>();
            TreeSet<String> left = new TreeSet<>(first);
            for (ApplicationInfo a : m.getInstalledApplications(0)) {
                boolean online = m.checkPermission(android.Manifest.permission.INTERNET, a.packageName) == PackageManager.PERMISSION_GRANTED;
                if (a.packageName.equals(getPackageName()) || !online && !first.contains(a.packageName)) {
                    continue;
                }
                Item i = new Item();
                i.info = a;
                i.name = a.packageName;
                i.label = a.loadLabel(m).toString();
                items.add(i);
                left.remove(i.name);
            }
            for (String name : left) {
                Item i = new Item();
                i.name = name;
                i.label = name;
                items.add(i);
            }
            items.sort(Comparator.comparing((Item i) -> !first.contains(i.name)).thenComparing(i -> i.label, String.CASE_INSENSITIVE_ORDER));
            runOnUiThread(() -> {
                all.addAll(items);
                filter();
            });
        });
    }

    private void filter() {
        String s = search.getText().toString().trim().toLowerCase(Locale.ROOT);
        shown.clear();
        for (Item i : all) {
            if (i.label.toLowerCase(Locale.ROOT).contains(s) || i.name.toLowerCase(Locale.ROOT).contains(s)) {
                shown.add(i);
            }
        }
        adapter.notifyDataSetChanged();
    }

    private final class Rows extends BaseAdapter {
        @Override
        public int getCount() {
            return shown.size();
        }

        @Override
        public Object getItem(int i) {
            return shown.get(i);
        }

        @Override
        public long getItemId(int i) {
            return i;
        }

        @Override
        public View getView(int at, View v, ViewGroup parent) {
            AppsActivity c = AppsActivity.this;
            if (v == null) {
                LinearLayout r = Ui.row(c);
                int side = Ui.dp(c, 16), edge = Ui.dp(c, 8);
                r.setPadding(side, edge, side, edge);
                ImageView icon = new ImageView(c);
                r.addView(icon, new LinearLayout.LayoutParams(Ui.dp(c, 40), Ui.dp(c, 40)));
                LinearLayout words = Ui.column(c);
                words.setPadding(side, 0, edge, 0);
                words.addView(Ui.text(c, "", 16, true));
                words.addView(Ui.text(c, "", 13, false));
                r.addView(words, Ui.rest(true));
                CheckBox b = new CheckBox(c);
                b.setClickable(false);
                b.setFocusable(false);
                r.addView(b);
                v = r;
            }
            Item i = shown.get(at);
            LinearLayout r = (LinearLayout) v, words = (LinearLayout) r.getChildAt(1);
            ((TextView) words.getChildAt(0)).setText(i.label);
            ((TextView) words.getChildAt(1)).setText(i.info != null ? i.name : "Matches by name, or is not installed");
            ((CheckBox) r.getChildAt(2)).setChecked(chosen.contains(i.name));
            icon((ImageView) r.getChildAt(0), i);
            return v;
        }
    }

    private void icon(ImageView v, Item i) {
        v.setTag(i.name);
        Drawable d = icons.get(i.name);
        v.setImageDrawable(d);
        if (d != null || i.info == null) {
            return;
        }
        work.execute(() -> {
            Drawable now = i.info.loadIcon(getPackageManager());
            runOnUiThread(() -> {
                icons.put(i.name, now);
                if (i.name.equals(v.getTag())) {
                    v.setImageDrawable(now);
                }
            });
        });
    }
}
