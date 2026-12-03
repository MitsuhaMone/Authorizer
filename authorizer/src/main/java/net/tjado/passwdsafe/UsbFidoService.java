package net.tjado.passwdsafe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.widget.Toast;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;

import net.tjado.authorizer.ExecuteAsRootUtil;
import net.tjado.passwdsafe.lib.ApiCompat;
import net.tjado.passwdsafe.lib.PasswdSafeUtil;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;

import static android.app.PendingIntent.FLAG_UPDATE_CURRENT;

public class UsbFidoService extends Service {

    private static final String TAG = "UsbFidoService";
    private static final String CHANNEL_ID = "UsbFidoServiceChannel";
    private static final int MAIN_NOTIFICATION_ID = 3;
    private static final int REQUEST_NOTIFICATION_ID = 4;
    private static final int REPORT_SIZE = 64;

    private static final AtomicBoolean running = new AtomicBoolean(false);

    private final IBinder binder = new UsbFidoBinder();
    private final Object writeLock = new Object();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private volatile boolean stopping = false;
    private volatile Process readerProcess;
    private volatile Process writerProcess;
    private volatile String activeNode;
    private Thread sessionThread;

    public static boolean isRunning() {
        return running.get();
    }

    public final class UsbFidoBinder extends Binder {
        UsbFidoService getService() {
            return UsbFidoService.this;
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (!running.compareAndSet(false, true)) {
            return START_STICKY;
        }
        stopping = false;
        createNotificationChannel();
        startForeground(MAIN_NOTIFICATION_ID, buildStatusNotification("USB FIDO starting…"));

        sessionThread = new Thread(this::runSession, "usb-fido-session");
        sessionThread.start();
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        stopSession();
        super.onDestroy();
    }

    private void stopSession() {
        stopping = true;
        running.set(false);
        final String node = activeNode;
        if (readerProcess != null) {
            readerProcess.destroy();
            readerProcess = null;
        }
        if (writerProcess != null) {
            writerProcess.destroy();
            writerProcess = null;
        }
        if (node != null) {
            new Thread(() -> killNodeProcesses(node), "usb-fido-cleanup").start();
        }
        stopForeground(true);
        stopSelf();
    }

    private void runSession() {
        String node = findFidoHidNode();
        if (node == null) {
            showToast("No active FIDO CTAP /dev/hidg device found. Activate CTAP in USB Gadget Tool first.");
            stopSession();
            return;
        }
        activeNode = node;
        killNodeProcesses(node);

        try {
            readerProcess = ExecuteAsRootUtil.startSuProcess("exec dd if=" + node + " bs=" + REPORT_SIZE + " 2>/dev/null");
            writerProcess = ExecuteAsRootUtil.startSuProcess("exec dd of=" + node + " bs=" + REPORT_SIZE + " conv=notrunc 2>/dev/null");

            updateStatusNotification("USB FIDO listening on " + node);
            showToast("USB FIDO active on " + node);

            final DataInputStream in = new DataInputStream(readerProcess.getInputStream());
            final OutputStream out = writerProcess.getOutputStream();
            final byte[] report = new byte[REPORT_SIZE];

            while (!stopping) {
                in.readFully(report);
                final byte[] packetCopy = report.clone();

                PasswdSafe activity = ((PasswdSafeApp) getApplication()).getActiveActivity();
                if (PasswdSafe.mTransactionManager != null && activity != null && activity.isFileOpen() && !activity.isEditMode()) {
                    PasswdSafe.mTransactionManager.handleReport(packetCopy, rawReports -> {
                        synchronized (writeLock) {
                            if (stopping) {
                                return;
                            }
                            try {
                                for (byte[] reply : rawReports) {
                                    out.write(reply);
                                }
                                out.flush();
                            } catch (IOException e) {
                                PasswdSafeUtil.info(TAG, "Failed writing USB HID report", e);
                            }
                        }
                    });
                } else {
                    if (activity != null && !activity.isEditMode()) {
                        mainHandler.post(activity::openDefaultFile);
                    }
                    showRequestNotification();
                }
            }
        } catch (IOException e) {
            if (!stopping) {
                PasswdSafeUtil.info(TAG, "USB FIDO session ended: " + e.getMessage(), e);
                showToast("USB FIDO stopped: " + e.getMessage());
            }
        } finally {
            stopSession();
        }
    }

    private String findFidoHidNode() {
        String script =
                "for f in /config/usb_gadget/*/functions/hid.*; do\n" +
                "  [ -e \"$f/dev\" ] || continue\n" +
                "  b=$(basename \"$f\")\n" +
                "  ls -d /config/usb_gadget/*/configs/*/\"$b\" >/dev/null 2>&1 || continue\n" +
                "  desc=$(od -An -tx1 -N3 \"$f/report_desc\" 2>/dev/null | tr -d ' \\n')\n" +
                "  if [ \"$desc\" = \"06d0f1\" ]; then\n" +
                "    echo \"/dev/hidg$(cut -d: -f2 \"$f/dev\")\"\n" +
                "    exit 0\n" +
                "  fi\n" +
                "done\n" +
                "[ -e /dev/hidg0 ] && echo /dev/hidg0\n";
        Process p = null;
        try {
            p = ExecuteAsRootUtil.startSuProcess(script);
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line = br.readLine();
                p.waitFor();
                if (line != null) {
                    line = line.trim();
                    if (line.startsWith("/dev/hidg")) {
                        return line;
                    }
                }
            }
        } catch (Exception e) {
            PasswdSafeUtil.info(TAG, "Error discovering /dev/hidg node", e);
        } finally {
            if (p != null) {
                p.destroy();
            }
        }
        return null;
    }

    private void killNodeProcesses(String node) {
        try {
            Process p = ExecuteAsRootUtil.startSuProcess(
                    "pkill -f 'dd if=" + node + "' 2>/dev/null; pkill -f 'dd of=" + node + "' 2>/dev/null");
            p.waitFor();
        } catch (Exception ignored) {
        }
    }

    private void showToast(String message) {
        mainHandler.post(() -> Toast.makeText(getApplicationContext(), message, Toast.LENGTH_LONG).show());
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "USB FIDO Service",
                    NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildStatusNotification(String text) {
        Intent notificationIntent = new Intent(this, PasswdSafe.class);
        notificationIntent.setAction(Intent.ACTION_MAIN);
        PendingIntent pendingIntent = PendingIntent.getActivity(
                this, 0, notificationIntent,
                FLAG_UPDATE_CURRENT + ApiCompat.getPendingIntentImmutableFlag());

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(text)
                .setSmallIcon(R.drawable.ic_stat_app)
                .setContentIntent(pendingIntent)
                .setOngoing(true)
                .build();
    }

    private void updateStatusNotification(String text) {
        NotificationManagerCompat.from(this).notify(MAIN_NOTIFICATION_ID, buildStatusNotification(text));
    }

    private void showRequestNotification() {
        Intent notificationIntent = new Intent(this, PasswdSafe.class);
        notificationIntent.setAction(Intent.ACTION_MAIN);
        PendingIntent pendingIntent = PendingIntent.getActivity(
                this, 1, notificationIntent,
                FLAG_UPDATE_CURRENT + ApiCompat.getPendingIntentImmutableFlag());

        Notification notification = new NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(getString(R.string.fido_file_closed))
                .setSmallIcon(R.drawable.ic_stat_app)
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .build();
        NotificationManagerCompat.from(this).notify(REQUEST_NOTIFICATION_ID, notification);
    }
}
