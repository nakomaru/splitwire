package com.artemon.splitwire;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.content.res.TypedArray;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

/** The parts that the app's screens are made of. */
final class Ui {
    static final int UP = 0xFF2EA043, BUSY = 0xFFD29922, ERROR = 0xFFE5534B;

    private Ui() {}

    static int dp(Context c, float v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }

    static int color(Context c, int attr) {
        TypedArray a = c.obtainStyledAttributes(new int[] {attr});
        try {
            return a.getColor(0, 0);
        } finally {
            a.recycle();
        }
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams wide() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    /** What is left of the row or column goes to the view. */
    static LinearLayout.LayoutParams rest(boolean row) {
        return new LinearLayout.LayoutParams(row ? 0 : ViewGroup.LayoutParams.MATCH_PARENT, row ? ViewGroup.LayoutParams.WRAP_CONTENT : 0, 1);
    }

    static TextView text(Context c, CharSequence s, int size, boolean strong) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color(c, strong ? android.R.attr.textColorPrimary : android.R.attr.textColorSecondary));
        return t;
    }

    static TextView heading(Context c, CharSequence s) {
        TextView t = text(c, s, 14, true);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setTextColor(color(c, android.R.attr.colorAccent));
        t.setAccessibilityHeading(true);
        t.setPadding(0, dp(c, 24), 0, dp(c, 8));
        return t;
    }

    static Button button(Context c, CharSequence s, Runnable press) {
        Button b = new Button(c, null, android.R.attr.buttonBarButtonStyle);
        b.setText(s);
        b.setAllCaps(false);
        b.setOnClickListener(v -> press.run());
        return b;
    }

    static ImageButton icon(Context c, int drawable, CharSequence what, Runnable press) {
        ImageButton b = new ImageButton(c);
        b.setImageResource(drawable);
        b.setImageTintList(ColorStateList.valueOf(color(c, android.R.attr.textColorPrimary)));
        b.setContentDescription(what);
        b.setTooltipText(what);
        TypedArray a = c.obtainStyledAttributes(new int[] {android.R.attr.selectableItemBackgroundBorderless});
        b.setBackground(a.getDrawable(0));
        a.recycle();
        b.setOnClickListener(v -> press.run());
        b.setLayoutParams(new LinearLayout.LayoutParams(dp(c, 48), dp(c, 48)));
        return b;
    }

    /** A rounded surface that reacts to touch. */
    static void card(View v) {
        Context c = v.getContext();
        int ink = color(c, android.R.attr.textColorPrimary) & 0xFFFFFF;
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(c, 16));
        shape.setColor(0x12000000 | ink);
        v.setBackground(new RippleDrawable(ColorStateList.valueOf(0x28000000 | ink), shape, null));
        int p = dp(c, 16);
        v.setPadding(p, dp(c, 12), p, dp(c, 12));
    }

    /**
     * Fills the window with a title bar over body, clear of the system's bars and the keyboard. Icons go at the end of
     * the bar.
     */
    @SuppressWarnings("deprecation")
    static void show(Activity a, CharSequence title, boolean back, View body, View... icons) {
        LinearLayout all = column(a), bar = row(a);
        bar.setPadding(dp(a, back ? 4 : 20), dp(a, 8), dp(a, 8), dp(a, 8));
        if (back) {
            bar.addView(icon(a, R.drawable.back, "Back", a::finish));
        }
        TextView t = text(a, title, 22, true);
        t.setAccessibilityHeading(true);
        if (back) {
            t.setPadding(dp(a, 8), 0, 0, 0);
        }
        bar.addView(t, rest(true));
        for (View i : icons) {
            bar.addView(i);
        }
        all.addView(bar, wide());
        all.addView(body, rest(false));
        a.setContentView(all);
        if (Build.VERSION.SDK_INT >= 30) {
            Window w = a.getWindow();
            w.setDecorFitsSystemWindows(false);
            w.setStatusBarColor(0);
            w.setNavigationBarColor(0);
            int dark = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            boolean night = (a.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
            w.getInsetsController().setSystemBarsAppearance(night ? 0 : dark, dark);
            all.setOnApplyWindowInsetsListener((v, i) -> {
                Insets n = i.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(n.left, n.top, n.right, n.bottom);
                return WindowInsets.CONSUMED;
            });
        }
    }
}
