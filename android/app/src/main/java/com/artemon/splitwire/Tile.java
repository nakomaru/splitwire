package com.artemon.splitwire;

import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.TileService;

/** The Quick Settings tile, which turns the last tunnels on and off. */
public final class Tile extends TileService {
    private final Runnable draw = this::draw;

    @Override
    public void onStartListening() {
        Status.watch(draw);
    }

    @Override
    public void onStopListening() {
        Status.leave(draw);
    }

    private void draw() {
        android.service.quicksettings.Tile t = getQsTile();
        if (t == null) {
            return;
        }
        Store s = new Store(this);
        t.setState(s.running() ? android.service.quicksettings.Tile.STATE_ACTIVE : android.service.quicksettings.Tile.STATE_INACTIVE);
        t.setSubtitle(String.join(", ", s.chosen()));
        t.updateTile();
    }

    @Override
    public void onClick() {
        if (isLocked()) {
            unlockAndRun(this::toggle);
        } else {
            toggle();
        }
    }

    private void toggle() {
        Store s = new Store(this);
        if (!s.running() && (s.chosen().isEmpty() || VpnService.prepare(this) != null)) {
            open();
            return;
        }
        s.choose(s.chosen(), !s.running());
        Tunnel.follow(this);
    }

    @SuppressWarnings("deprecation")
    private void open() {
        Intent i = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE));
        } else {
            startActivityAndCollapse(i);
        }
    }
}
