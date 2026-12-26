package com.artemon.splitwire;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * The VPN service. It gives the engine what only an app can have: the VPN's adapter, news of the network, and the
 * owner of each connection.
 */
public final class Tunnel extends VpnService implements Engine.Listener {
    private static final String TAG = "SplitWire";
    private static final String STOP = "com.artemon.splitwire.STOP";
    private static final String CHANNEL = "tunnels";
    /** The adapter's addresses and MTU, which the engine knows too. */
    private static final String ADDRESS4 = "198.18.53.2", ADDRESS6 = "fd53:7769:7265::2";
    private static final int MTU = 1500;

    /** The running service, or null. */
    private static volatile Tunnel live;

    // Everything below belongs to the worker's thread.
    private HandlerThread thread;
    private Handler worker;
    private Store store;
    private Engine engine;
    private ParcelFileDescriptor adapter;
    private JSONObject plan;
    private int failures;
    private long started;

    private ConnectivityManager network;
    private Network under;
    private JSONObject underlying;

    /** Finds owners, where several calls can wait for the system at once. */
    private ExecutorService finders;

    /** Runs the tunnels that the store lists, or stops them all. The user has allowed the VPN before. */
    static void follow(Context c) {
        Intent i = new Intent(c, Tunnel.class);
        if (new Store(c).running()) {
            c.startForegroundService(i);
        } else {
            Tunnel t = live;
            if (t != null) {
                t.stop();
            }
        }
        Status.changed();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        store = new Store(this);
        finders = new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS, new LinkedBlockingQueue<>(), new ThreadPoolExecutor.DiscardPolicy());
        thread = new HandlerThread("tunnel");
        thread.start();
        worker = new Handler(thread.getLooper());
        network = getSystemService(ConnectivityManager.class);
        network.registerDefaultNetworkCallback(watcher, worker);
        IntentFilter f = new IntentFilter(Intent.ACTION_PACKAGE_ADDED);
        f.addDataScheme("package");
        registerReceiver(installs, f, null, worker);
        live = this;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            store.choose(store.chosen(), false);
            stop();
            Status.changed();
            return START_NOT_STICKY;
        }
        // Android starts the service itself when the VPN is always on, and again after it had to end it.
        if (intent != null && SERVICE_INTERFACE.equals(intent.getAction())) {
            store.choose(store.chosen(), true);
        }
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
        } else {
            startForeground(1, notification());
        }
        if (!store.running() || store.chosen().isEmpty()) {
            Status.setProblem(store.running() ? "No tunnel is turned on." : null);
            stop();
            return START_NOT_STICKY;
        }
        worker.post(() -> {
            failures = 0;
            run();
        });
        return START_STICKY;
    }

    private Notification notification() {
        NotificationManager m = getSystemService(NotificationManager.class);
        NotificationChannel c = new NotificationChannel(CHANNEL, "Running tunnels", NotificationManager.IMPORTANCE_LOW);
        c.setShowBadge(false);
        m.createNotificationChannel(c);
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 0, new Intent(this, Tunnel.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.wire)
                .setContentTitle(String.join(", ", store.chosen()))
                .setContentIntent(open)
                .setOngoing(true)
                .setShowWhen(false)
                .addAction(new Notification.Action.Builder(null, "Turn off", stop).build())
                .build();
    }

    @Override
    public void onRevoke() {
        // Another VPN app took over, or the user turned this one off in Android's settings.
        store.choose(store.chosen(), false);
        Status.setProblem("Android turned the VPN off. Another VPN app may have taken over.");
        stop();
    }

    @Override
    public void onDestroy() {
        network.unregisterNetworkCallback(watcher);
        unregisterReceiver(installs);
        live = null;
        worker.post(() -> {
            end();
            finders.shutdown();
            thread.quitSafely();
        });
        super.onDestroy();
    }

    /** Ends the engine and the VPN, and then the service, which Android keeps for as long as its VPN is there. */
    private void stop() {
        worker.post(() -> {
            end();
            Status.MAIN.post(() -> {
                if (!store.running() || store.chosen().isEmpty()) {
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            });
        });
    }

    private void end() {
        if (engine != null) {
            engine.close();
            engine = null;
        }
        plan = null;
        closeAdapter();
        Status.set(new JSONArray());
    }

    private void closeAdapter() {
        if (adapter != null) {
            try {
                adapter.close();
            } catch (IOException e) {
                Log.w(TAG, "The adapter", e);
            }
            adapter = null;
        }
    }

    /** Starts the engine where it does not run yet, and gives it the tunnels. */
    private void run() {
        try {
            if (engine == null) {
                Engine e = new Engine(this);
                e.start(this);
                engine = e;
                started = SystemClock.elapsedRealtime();
                if (underlying != null) {
                    engine.send(underlying, null);
                }
            }
            JSONArray tunnels = new JSONArray();
            for (String name : store.chosen()) {
                try {
                    tunnels.put(new JSONObject().put("name", name).put("text", store.read(name)));
                } catch (IOException e) {
                    Log.w(TAG, "A tunnel's file", e);
                }
            }
            engine.send(new JSONObject().put("op", "settings").put("killSwitch", store.killSwitch()).put("allowLan", store.allowLan())
                    .put("direct", new JSONArray(Store.lines(store.direct()))).put("tunnels", tunnels), null);
            Status.setProblem(null);
        } catch (IOException | JSONException e) {
            Log.w(TAG, "The engine", e);
            again();
        }
    }

    @Override
    public void ended(Engine e) {
        worker.post(() -> {
            if (e == engine) {
                again();
            }
        });
    }

    /** Starts the engine again a few times. Until it runs, the adapter stays, and what it carries goes nowhere. */
    private void again() {
        engine = null;
        if (SystemClock.elapsedRealtime() - started > 60_000) {
            failures = 0;
        }
        failures++;
        if (failures > 5) {
            Status.setProblem("The engine keeps stopping. What the tunnels carry stays blocked until they are turned off.");
            return;
        }
        worker.postDelayed(() -> {
            if (engine == null && store.running()) {
                run();
            }
        }, 500L << failures);
    }

    @Override
    public void report(Engine e, JSONObject r) throws JSONException {
        switch (r.getString("op")) {
            case "states" -> Status.set(r.has("tunnels") ? r.getJSONArray("tunnels") : new JSONArray());
            case "who" -> finders.execute(() -> find(e, r));
            case "plan" -> worker.post(() -> {
                if (e == engine) {
                    plan = r;
                    establish();
                }
            });
            default -> Log.w(TAG, "An unknown message: " + r.getString("op"));
        }
    }

    /** Makes the adapter that the plan asks for and hands it to the engine. */
    private void establish() {
        try {
            JSONObject answer = new JSONObject().put("op", "tun").put("serial", plan.getInt("serial"));
            Builder b = builder(plan);
            if (b == null) {
                closeAdapter();
                engine.send(answer, null);
                return;
            }
            // The new adapter replaces the last one without a gap.
            ParcelFileDescriptor now = b.establish();
            if (now == null) {
                Status.setProblem("Android has not allowed SplitWire to make a VPN. Turning a tunnel on asks again.");
                return;
            }
            closeAdapter();
            adapter = now;
            engine.send(answer, now);
        } catch (JSONException | RuntimeException e) {
            Log.w(TAG, "The adapter", e);
            Status.setProblem("Android refused the VPN's settings: " + e.getMessage());
        }
    }

    /** The adapter for a plan, or null where no app or address needs one. */
    private Builder builder(JSONObject plan) throws JSONException {
        JSONArray routes = plan.optJSONArray("routes");
        if (routes == null) {
            return null;
        }
        Builder b = new Builder()
                .setSession("SplitWire")
                .setMtu(MTU)
                .addAddress(ADDRESS4, 30)
                .addAddress(ADDRESS6, 126)
                .setMetered(false)
                .setConfigureIntent(PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
        for (int i = 0; i < routes.length(); i++) {
            String[] r = routes.getString(i).split("/");
            b.addRoute(InetAddresses.parseNumericAddress(r[0]), Integer.parseInt(r[1]));
        }
        if (plan.has("dns")) {
            b.addDnsServer(plan.getString("dns"));
        }
        JSONArray apps = plan.optJSONArray("apps");
        try {
            if (apps == null) {
                b.addDisallowedApplication(getPackageName());
                return b;
            }
            boolean any = false;
            for (ApplicationInfo a : getPackageManager().getInstalledApplications(0)) {
                if (!a.packageName.equals(getPackageName()) && Apps.match(apps, a.packageName)) {
                    b.addAllowedApplication(a.packageName);
                    any = true;
                }
            }
            return any ? b : null;
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private final BroadcastReceiver installs = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            if (engine != null && plan != null && plan.has("apps") && i.getData() != null
                    && Apps.match(plan.optJSONArray("apps"), i.getData().getSchemeSpecificPart())) {
                establish();
            }
        }
    };

    private void find(Engine e, JSONObject r) {
        JSONArray packages = new JSONArray();
        try {
            int uid = network.getConnectionOwnerUid(r.getInt("proto"), address(r.getString("src")), address(r.getString("dst")));
            String[] names = uid < 0 ? null : getPackageManager().getPackagesForUid(uid);
            if (names != null) {
                packages = new JSONArray(Arrays.asList(names));
            } else if (uid >= 0) {
                // Parts of the system belong to no package. An empty list would say that nobody knows.
                packages.put("uid:" + uid);
            }
        } catch (JSONException | IllegalArgumentException | SecurityException x) {
            Log.w(TAG, "The owner of a connection", x);
        }
        try {
            e.send(new JSONObject().put("op", "owner").put("id", r.getLong("id")).put("packages", packages), null);
        } catch (JSONException x) {
            throw new IllegalStateException(x);
        }
    }

    /** Reads 192.0.2.1:80 or [2001:db8::1]:80. */
    static InetSocketAddress address(String s) {
        int colon = s.lastIndexOf(':');
        String host = s.startsWith("[") ? s.substring(1, colon - 1) : s.substring(0, colon);
        return new InetSocketAddress(InetAddresses.parseNumericAddress(host), Integer.parseInt(s.substring(colon + 1)));
    }

    private final ConnectivityManager.NetworkCallback watcher = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onLinkPropertiesChanged(Network n, LinkProperties l) {
            NetworkCapabilities c = network.getNetworkCapabilities(n);
            if (c == null || !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                moved(n, l);
            }
        }

        @Override
        public void onLost(Network n) {
            if (n.equals(under)) {
                moved(null, null);
            }
        }
    };

    /** Tells the engine about the network under the VPN. */
    private void moved(Network n, LinkProperties l) {
        try {
            JSONArray servers = new JSONArray();
            boolean address = false, route = false;
            if (l != null) {
                for (InetAddress a : l.getDnsServers()) {
                    servers.put(a.getHostAddress());
                }
                for (LinkAddress a : l.getLinkAddresses()) {
                    address |= a.getAddress() instanceof Inet6Address && !a.getAddress().isLinkLocalAddress();
                }
                for (RouteInfo r : l.getRoutes()) {
                    route |= r.isDefaultRoute() && r.getDestination().getAddress() instanceof Inet6Address;
                }
            }
            JSONObject now = new JSONObject().put("op", "network").put("servers", servers).put("v6", address && route);
            boolean same = underlying != null && now.toString().equals(underlying.toString()) && (n == null ? under == null : n.equals(under));
            under = n;
            underlying = now;
            if (!same && engine != null) {
                engine.send(now, null);
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }
}
