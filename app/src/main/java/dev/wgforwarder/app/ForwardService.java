package dev.wgforwarder.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import engine.Engine;

public final class ForwardService extends Service {
    static final String START = "dev.wgforwarder.START";
    static final String STOP = "dev.wgforwarder.STOP";
    static final String RESTART = "dev.wgforwarder.RESTART";
    static final String SYNC = "dev.wgforwarder.SYNC";
    private static final String CHANNEL = "wireguard_forwarder";
    private static final int NOTIFICATION = 42;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private ConnectivityManager connectivity;
    private ConnectivityManager.NetworkCallback networkCallback;
    private PowerManager.WakeLock wakeLock;
    private boolean starting;
    private boolean networkReady;
    private int retryAttempt;
    private final Runnable reconnect = () -> {
        ProfileStore store = new ProfileStore(this);
        if (store.prefs().getBoolean("desiredRunning", false)
                && store.prefs().getBoolean("autoReconnect", true) && networkReady) {
            worker.execute(() -> {
                Engine.stopAll();
                startProfiles(false);
            });
        }
    };
    private final Runnable retry = () -> {
        ProfileStore store = new ProfileStore(this);
        if (store.prefs().getBoolean("desiredRunning", false) && networkReady) {
            worker.execute(() -> startProfiles(false));
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "WireGuard Forwarder",
                NotificationManager.IMPORTANCE_LOW));
        connectivity = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        PowerManager power = (PowerManager) getSystemService(POWER_SERVICE);
        wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "WGF:WireGuardForwarder");
        wakeLock.setReferenceCounted(false);
        networkReady = connectivity.getActiveNetwork() != null;
        registerNetworkMonitor();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        ProfileStore store = new ProfileStore(this);
        if (STOP.equals(action)) {
            // Switch every profile off. The proxy follows its own switch.
            store.setProfileEnabled(null, false);
            action = SYNC;
        }
        if (SYNC.equals(action)) {
            // A profile or the proxy was switched: keep what still runs, start or stop only the changes.
            if (store.enabledProfileCount() == 0 && !store.proxyEnabled()) {
                store.prefs().edit().putBoolean("desiredRunning", false).apply();
                main.removeCallbacks(reconnect);
                main.removeCallbacks(retry);
                promote("WireGuard 연결 종료 중");
                worker.execute(() -> stopAll(true));
                return START_NOT_STICKY;
            }
            store.prefs().edit().putBoolean("desiredRunning", true).apply();
            promote("WireGuard 프로필 연결 준비 중");
            if (!wakeLock.isHeld()) wakeLock.acquire();
            worker.execute(() -> {
                retryAttempt = 0;
                startProfiles(false);
            });
            return START_STICKY;
        }
        if (START.equals(action) || RESTART.equals(action)
                || (action == null && store.prefs().getBoolean("desiredRunning", false))) {
            if (START.equals(action) && store.enabledProfileCount() == 0) store.setProfileEnabled(null, true);
            store.prefs().edit().putBoolean("desiredRunning", true).apply();
            promote("WireGuard 프로필 연결 준비 중");
            if (!wakeLock.isHeld()) wakeLock.acquire();
            worker.execute(() -> startProfiles(true));
            return START_STICKY;
        }
        stopSelf();
        return START_NOT_STICKY;
    }

    private void promote(String state) {
        Notification.Builder builder = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("WireGuard Forwarder")
                .setContentText(state)
                .setOngoing(true)
                .setContentIntent(PendingIntent.getActivity(this, 0,
                        new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        Intent stop = new Intent(this, ForwardService.class).setAction(STOP);
        builder.addAction(new Notification.Action.Builder(null, "프로필 모두 끄기",
                PendingIntent.getService(this, 1, stop, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)).build());
        Notification notification = builder.build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(NOTIFICATION, notification);
        }
    }

    private void startProfiles(boolean reset) {
        if (starting) return;
        starting = true;
        try {
            ProfileStore store = new ProfileStore(this);
            if (!store.prefs().getBoolean("desiredRunning", false)) return;
            if (reset) {
                Engine.stopAll();
                retryAttempt = 0;
            }
            syncProxy(store);
            JSONArray profiles = store.profiles();
            for (int i = 0; i < profiles.length(); i++) {
                JSONObject profile = profiles.optJSONObject(i);
                if (profile == null) continue;
                String id = profile.optString("id");
                if (id.isEmpty() || store.isProfileEnabled(id) || !isRunning(id)) continue;
                Engine.stopProfile(id);
                LogStore.add(this, "프로필 연결 종료: " + profile.optString("name"));
            }
            int enabled = store.enabledProfileCount();
            int started = 0, failed = 0;
            for (int i = 0; i < profiles.length(); i++) {
                if (!store.prefs().getBoolean("desiredRunning", false)) break;
                JSONObject profile = profiles.optJSONObject(i);
                if (profile == null) continue;
                String id = profile.optString("id");
                if (id.isEmpty() || !store.isProfileEnabled(id) || isRunning(id)) continue;
                try {
                    Engine.startProfile(id, store.configText(id), store.rulesForProfile(id).toString());
                    started++;
                    LogStore.add(this, "프로필 연결 시작: " + profile.optString("name")
                            + " · 규칙 " + store.rulesForProfile(id).length() + "개");
                } catch (Exception e) {
                    failed++;
                    LogStore.add(this, "프로필 연결 실패: " + profile.optString("name") + " · " + safeMessage(e));
                }
            }
            int running = countRunning(store.profiles());
            String proxy = store.proxyEnabled() ? " · 프록시 127.0.0.1:" + store.proxyPort() : "";
            if (running > 0) {
                store.prefs().edit().remove("lastError").apply();
                main.post(() -> promote("WireGuard 연결 중 · " + running + "/" + enabled + "개 프로필" + proxy));
            } else if (enabled == 0 && store.proxyEnabled()) {
                store.prefs().edit().remove("lastError").apply();
                main.post(() -> promote("켜진 프로필 없음" + proxy));
            } else if (enabled == 0) {
                if (profiles.length() == 0) {
                    store.prefs().edit().putBoolean("desiredRunning", false)
                            .putString("lastError", "등록된 WireGuard 프로필이 없습니다.").apply();
                } else {
                    store.prefs().edit().putBoolean("desiredRunning", false).remove("lastError").apply();
                }
                main.post(() -> stopAll(true));
            } else if (!networkReady) {
                scheduleRetry("네트워크 연결 대기 중");
            } else {
                store.prefs().edit().putString("lastError", "모든 프로필 연결 실패").apply();
                scheduleRetry("WireGuard 재연결 대기 중");
            }
            if (failed > 0 && running > 0) scheduleRetry("실패한 프로필 재연결 대기 중");
            else if (failed == 0) {
                retryAttempt = 0;
                main.removeCallbacks(retry);
            }
        } catch (Exception e) {
            LogStore.add(this, "연결 처리 오류: " + safeMessage(e));
            scheduleRetry("연결 복구 대기 중");
        } finally {
            starting = false;
        }
    }

    private boolean isRunning(String id) {
        try { return new JSONObject(Engine.statsProfile(id)).optBoolean("running"); }
        catch (Exception | LinkageError e) { return false; }
    }

    private int countRunning(JSONArray profiles) {
        int count = 0;
        for (int i = 0; i < profiles.length(); i++) {
            JSONObject item = profiles.optJSONObject(i);
            if (item != null && isRunning(item.optString("id"))) count++;
        }
        return count;
    }

    private void scheduleRetry(String message) {
        if (!new ProfileStore(this).prefs().getBoolean("desiredRunning", false)) return;
        long delay = Math.min(60000L, 2000L << Math.min(retryAttempt++, 5));
        main.removeCallbacks(retry);
        main.postDelayed(retry, delay);
        main.post(() -> promote(message));
        LogStore.add(this, message + " · " + delay / 1000 + "초 후 재시도");
    }

    // Starts, moves or stops the loopback proxy to match its saved switch and port.
    private void syncProxy(ProfileStore store) {
        if (!store.proxyEnabled()) {
            Engine.stopProxy();
            store.prefs().edit().remove("proxyError").apply();
            return;
        }
        try {
            Engine.startProxy(store.proxyPort());
            store.prefs().edit().remove("proxyError").apply();
        } catch (Exception e) {
            store.prefs().edit().putString("proxyError", safeMessage(e)).apply();
            LogStore.add(this, "프록시 시작 실패: " + safeMessage(e));
        }
    }

    private void stopAll(boolean stopService) {
        Engine.stopAll();
        Engine.stopProxy();
        LogStore.add(this, "전체 WireGuard 프로필 연결 종료");
        if (!stopService) {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
            return;
        }
        main.post(() -> {
            // A profile may have been switched back on while this stop was queued.
            if (new ProfileStore(this).prefs().getBoolean("desiredRunning", false)) return;
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        });
    }

    private void registerNetworkMonitor() {
        if (networkCallback != null || Build.VERSION.SDK_INT < 24) return;
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                networkReady = true;
                main.removeCallbacks(reconnect);
                main.postDelayed(reconnect, 2500);
            }
            @Override public void onLost(Network network) {
                networkReady = connectivity.getActiveNetwork() != null;
                if (!networkReady) {
                    main.removeCallbacks(reconnect);
                    LogStore.add(ForwardService.this, "네트워크 연결 끊김 감지 · 기존 터널 정리");
                    worker.execute(Engine::stopAll);
                } else {
                    main.removeCallbacks(reconnect);
                    main.postDelayed(reconnect, 2500);
                }
            }
        };
        try { connectivity.registerDefaultNetworkCallback(networkCallback); }
        catch (Exception e) { LogStore.add(this, "네트워크 감시 실패: " + e.getClass().getSimpleName()); }
    }

    private void unregisterNetworkMonitor() {
        main.removeCallbacks(reconnect);
        main.removeCallbacks(retry);
        if (networkCallback != null) {
            try { connectivity.unregisterNetworkCallback(networkCallback); }
            catch (Exception ignored) { }
            networkCallback = null;
        }
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null ? e.getClass().getSimpleName() : message;
    }

    @Override public void onDestroy() {
        unregisterNetworkMonitor();
        worker.execute(() -> stopAll(false));
        worker.shutdown();
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
