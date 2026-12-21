/*
 * SPDX-FileCopyrightText: TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.hook;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

/**
 * Shared IPC contract between TapVault UI and the LSPosed hook running inside com.android.nfc.
 */
public final class NfcBridgeProtocol {
    public static final String APP_PKG = "com.andregamaliel.tapvault";
    public static final String NFC_PKG = "com.android.nfc";

    public static final String ACTION_CMD = "com.andregamaliel.tapvault.ACTION_NFC_CMD";
    public static final String ACTION_RESULT = "com.andregamaliel.tapvault.ACTION_NFC_RESULT";

    public static final String EXTRA_AUTH_TOKEN = "auth_token";
    public static final String EXTRA_CMD = "cmd";
    public static final String EXTRA_PROFILE_ID = "profile_id";
    public static final String EXTRA_PROFILE_NAME = "profile_name";
    public static final String EXTRA_CONFIG_PAYLOAD = "config_payload";
    public static final String EXTRA_TECH_KIND = "tech_kind"; // 1=A, 2=B, 3=F
    public static final String EXTRA_ROUTE_ISODEP_HOST = "route_isodep_host";
    public static final String EXTRA_RAW_MT = "raw_mt";
    public static final String EXTRA_RAW_GID = "raw_gid";
    public static final String EXTRA_RAW_OID = "raw_oid";
    public static final String EXTRA_RAW_PAYLOAD = "raw_payload";

    public static final String CMD_PING = "ping";
    public static final String CMD_APPLY_CONFIG = "apply_config";
    public static final String CMD_RESTORE = "restore";
    public static final String CMD_RAW_NCI = "raw_nci";

    // Result extras
    public static final String EXTRA_OK = "ok";
    public static final String EXTRA_MESSAGE = "message";
    public static final String EXTRA_CHIP_ID = "chip_id";
    public static final String EXTRA_FW_VER = "fw_ver";
    public static final String EXTRA_ACTIVE_ID = "active_id";
    public static final String EXTRA_ACTIVE_NAME = "active_name";
    public static final String EXTRA_ACTIVE_KIND = "active_kind";
    public static final String EXTRA_RESP_STATUS = "resp_status";
    public static final String EXTRA_RESP_PAYLOAD = "resp_payload";

    private NfcBridgeProtocol() {}

    public static Intent buildCommand(Context ctx, String cmd) {
        Intent i = new Intent(ACTION_CMD);
        i.setPackage(NFC_PKG);
        PendingIntent token = PendingIntent.getBroadcast(
                ctx, 0, new Intent("com.andregamaliel.tapvault.TOKEN"),
                PendingIntent.FLAG_IMMUTABLE);
        i.putExtra(EXTRA_AUTH_TOKEN, token);
        i.putExtra(EXTRA_CMD, cmd);
        return i;
    }

    public static boolean verifyCaller(Intent intent) {
        if (intent == null) return false;
        PendingIntent token = intent.getParcelableExtra(EXTRA_AUTH_TOKEN);
        if (token == null) return false;
        return APP_PKG.equals(token.getCreatorPackage());
    }
}
