package com.dhinesh2411.valari;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/** Receives the result bundle Termux sends back through our PendingIntent. */
public class TermuxResultReceiver extends BroadcastReceiver {
    static final ConcurrentHashMap<String, CompletableFuture<RawResult>> PENDING = new ConcurrentHashMap<>();

    static final class RawResult {
        String stdout = "";
        String stderr = "";
        Integer exitCode;
        int err = -1;
        String errMsg;
    }

    static void register(String token, CompletableFuture<RawResult> future) {
        PENDING.put(token, future);
    }

    static void forget(String token) {
        PENDING.remove(token);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) {
            return;
        }
        String token = intent.getStringExtra(Termux.RESULT_EXTRA_TOKEN);
        if (token == null && intent.getData() != null) {
            token = intent.getData().getLastPathSegment();
        }
        if (token == null) {
            return;
        }
        Bundle bundle = intent.getBundleExtra(Termux.EXTRA_PLUGIN_RESULT_BUNDLE);
        RawResult raw = new RawResult();
        if (bundle == null) {
            raw.errMsg = "Termux result broadcast had no result bundle";
            raw.err = -1;
        } else {
            raw.stdout = bundle.getString(Termux.RESULT_STDOUT, "");
            raw.stderr = bundle.getString(Termux.RESULT_STDERR, "");
            if (bundle.containsKey(Termux.RESULT_EXIT_CODE)) {
                raw.exitCode = bundle.getInt(Termux.RESULT_EXIT_CODE);
            }
            raw.err = bundle.getInt(Termux.RESULT_ERR, -1);
            raw.errMsg = bundle.getString(Termux.RESULT_ERRMSG);
        }
        CompletableFuture<RawResult> future = PENDING.remove(token);
        if (future != null) {
            future.complete(raw);
        }
    }
}
