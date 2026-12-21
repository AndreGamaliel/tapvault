/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.hook;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.util.Log;

import com.andregamaliel.tapvault.core.HexUtil;
import com.andregamaliel.tapvault.core.NciCodec;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * LSPosed hook loaded inside com.android.nfc (verified on onyx HyperOS 3 NQNfcNci / SN220U).
 *
 * Bridges volatile NCI 2.0 CORE_SET_CONFIG / CORE_GET_CONFIG / vendor NCI commands to TapVault
 * using NativeNfcManager.sendRawVendorCmd + discovery restart. Never touches 0xA0xx EEPROM.
 */
public final class NfcHookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "TapVaultNfcHook";

    private static volatile Object sNfcService;
    private static volatile Object sDeviceHost;
    private static volatile Context sNfcContext;
    private static volatile boolean sReceiverRegistered;

    private static volatile Method sSendRawVendorCmd;
    private static volatile Method sDisableDiscovery;
    private static volatile Method sRestartRfDiscovery;
    private static volatile Method sSetIsoDepRoute;
    private static volatile Method sApplyRouting;
    private static volatile Field sRespStatusField;
    private static volatile Field sRespPayloadField;

    // Saved original volatile Type-A registers so Restore Default cleanly reverts RAM state.
    private static volatile byte[] sSavedTypeARestorePayload;

    // Active emulation state (re-applied when NfcService.applyRouting runs).
    private static volatile int sActiveProfileId = 0;
    private static volatile String sActiveProfileName = "";
    private static volatile int sActiveTechKind = 0;
    private static volatile byte[] sActiveConfigPayload = null;
    private static volatile boolean sActiveRouteIsoDepHost = false;

    private static final ExecutorService sExec = Executors.newSingleThreadExecutor();
    private static final ThreadLocal<Boolean> sInReapply = new ThreadLocal<>();

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!NfcBridgeProtocol.NFC_PKG.equals(lp.packageName)) return;
        Log.i(TAG, "Loaded into " + lp.packageName + " process=" + lp.processName);

        try {
            final Class<?> nfcServiceCls = XposedHelpers.findClass(
                    "com.android.nfc.NfcService", lp.classLoader);

            XposedBridge.hookAllConstructors(nfcServiceCls, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    bindNfcService(param.thisObject);
                }
            });

            XposedBridge.hookAllMethods(nfcServiceCls, "applyRouting", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (sNfcService == null) bindNfcService(param.thisObject);
                    if (Boolean.TRUE.equals(sInReapply.get())) return;
                    final byte[] cfg = sActiveConfigPayload;
                    if (cfg == null) return;
                    final int tech = sActiveTechKind;
                    final boolean routeHost = sActiveRouteIsoDepHost;
                    sExec.execute(() -> {
                        try {
                            applyVolatileConfigOnly(cfg, tech, routeHost, false);
                        } catch (Throwable t) {
                            Log.w(TAG, "Re-apply after applyRouting failed", t);
                        }
                    });
                }
            });

            Log.i(TAG, "Hooked com.android.nfc.NfcService");
        } catch (Throwable t) {
            Log.e(TAG, "Failed to hook NfcService", t);
        }
    }

    private static synchronized void bindNfcService(Object service) {
        if (service == null) return;
        sNfcService = service;
        try {
            Object ctxObj = XposedHelpers.getObjectField(service, "mContext");
            if (ctxObj instanceof Context) sNfcContext = (Context) ctxObj;
        } catch (Throwable t) {
            Log.w(TAG, "Could not read NfcService.mContext", t);
        }
        try {
            Object host = XposedHelpers.getObjectField(service, "mDeviceHost");
            if (host != null) {
                sDeviceHost = host;
                bindDeviceHostMethods(host.getClass());
            }
        } catch (Throwable t) {
            Log.w(TAG, "Could not read NfcService.mDeviceHost", t);
        }
        try {
            sApplyRouting = service.getClass().getDeclaredMethod("applyRouting", boolean.class);
            sApplyRouting.setAccessible(true);
        } catch (Throwable ignored) {}

        if (sNfcContext != null && !sReceiverRegistered) {
            sReceiverRegistered = true;
            registerBridgeReceiver(sNfcContext);
        }
    }

    private static void bindDeviceHostMethods(Class<?> cls) {
        try {
            sSendRawVendorCmd = cls.getMethod("sendRawVendorCmd", int.class, int.class, int.class, byte[].class);
        } catch (Throwable t) {
            Log.e(TAG, "sendRawVendorCmd not found on " + cls.getName(), t);
        }
        try {
            sDisableDiscovery = cls.getMethod("disableDiscovery");
        } catch (Throwable ignored) {}
        try {
            sRestartRfDiscovery = cls.getMethod("restartRFDiscovery");
        } catch (Throwable ignored) {}
        try {
            sSetIsoDepRoute = cls.getMethod("setIsoDepProtocolRoute", int.class);
        } catch (Throwable ignored) {}
        Log.i(TAG, "Bound DeviceHost=" + cls.getName()
                + " sendRaw=" + (sSendRawVendorCmd != null)
                + " restart=" + (sRestartRfDiscovery != null));
    }

    private static void registerBridgeReceiver(Context ctx) {
        try {
            IntentFilter filter = new IntentFilter(NfcBridgeProtocol.ACTION_CMD);
            ctx.registerReceiver(new BroadcastReceiver() {
                @Override
                public void onReceive(Context c, Intent intent) {
                    if (!NfcBridgeProtocol.verifyCaller(intent)) {
                        Log.w(TAG, "Rejected unauthorized NFC command broadcast");
                        return;
                    }
                    final String cmd = intent.getStringExtra(NfcBridgeProtocol.EXTRA_CMD);
                    if (cmd == null) return;
                    sExec.execute(() -> handleCommand(c, cmd, intent));
                }
            }, filter, Context.RECEIVER_EXPORTED);
            Log.i(TAG, "Registered TapVault NFC bridge receiver inside com.android.nfc");
        } catch (Throwable t) {
            Log.e(TAG, "Failed to register bridge receiver", t);
        }
    }

    private static void handleCommand(Context ctx, String cmd, Intent intent) {
        // Refresh mDeviceHost in case it initialized after constructor
        if (sDeviceHost == null && sNfcService != null) {
            bindNfcService(sNfcService);
        }

        if (NfcBridgeProtocol.CMD_PING.equals(cmd)) {
            sendReply(ctx, cmd, sDeviceHost != null && sSendRawVendorCmd != null,
                    sDeviceHost != null ? "NFC bridge ready" : "DeviceHost not initialized yet",
                    0, null);
            return;
        }

        if (sDeviceHost == null || sSendRawVendorCmd == null) {
            sendReply(ctx, cmd, false, "NativeNfcManager not ready (is NFC turned on?)", -1, null);
            return;
        }

        try {
            if (NfcBridgeProtocol.CMD_APPLY_CONFIG.equals(cmd)) {
                int profileId = intent.getIntExtra(NfcBridgeProtocol.EXTRA_PROFILE_ID, 0);
                String profileName = intent.getStringExtra(NfcBridgeProtocol.EXTRA_PROFILE_NAME);
                int techKind = intent.getIntExtra(NfcBridgeProtocol.EXTRA_TECH_KIND, 1);
                byte[] payload = intent.getByteArrayExtra(NfcBridgeProtocol.EXTRA_CONFIG_PAYLOAD);
                boolean routeHost = intent.getBooleanExtra(NfcBridgeProtocol.EXTRA_ROUTE_ISODEP_HOST, false);

                if (payload == null || payload.length == 0) {
                    sendReply(ctx, cmd, false, "Empty NCI config payload", -1, null);
                    return;
                }

                // Snapshot original volatile Listen-A registers once before first Type-A override
                if (techKind == 1 && sSavedTypeARestorePayload == null) {
                    NciResult snap = sendNci(NciCodec.NCI_MT_CMD, NciCodec.NCI_GID_CORE,
                            NciCodec.NCI_OID_CORE_GET_CONFIG, NciCodec.encodeGetListenAConfig());
                    if (snap != null && snap.status == 0) {
                        byte[] restore = NciCodec.getConfigRespToSetConfig(snap.payload);
                        if (restore != null) {
                            sSavedTypeARestorePayload = restore;
                            Log.i(TAG, "Saved original Listen-A config (" + restore.length + "B)");
                        }
                    }
                }

                NciResult res = applyVolatileConfigOnly(payload, techKind, routeHost, true);
                boolean ok = res != null && res.status == 0;
                if (ok) {
                    sActiveProfileId = profileId;
                    sActiveProfileName = profileName == null ? "" : profileName;
                    sActiveTechKind = techKind;
                    sActiveConfigPayload = payload;
                    sActiveRouteIsoDepHost = routeHost;
                    sendReply(ctx, cmd, true,
                            "Emulating " + sActiveProfileName + " (NCI status=0x00)",
                            0, res.payload);
                } else {
                    int st = res == null ? -1 : (res.status & 0xFF);
                    sendReply(ctx, cmd, false,
                            "NCI CORE_SET_CONFIG failed (status=0x" + Integer.toHexString(st) + ")",
                            st, res == null ? null : res.payload);
                }
            } else if (NfcBridgeProtocol.CMD_RESTORE.equals(cmd)) {
                int prevKind = sActiveTechKind;
                sActiveProfileId = 0;
                sActiveProfileName = "";
                sActiveTechKind = 0;
                sActiveConfigPayload = null;
                sActiveRouteIsoDepHost = false;

                boolean ok = true;
                StringBuilder msg = new StringBuilder("Restored default NFC state");
                if (prevKind == 1 && sSavedTypeARestorePayload != null) {
                    NciResult r = applyVolatileConfigOnly(sSavedTypeARestorePayload, 1, false, true);
                    ok = r != null && r.status == 0;
                    msg.append(ok ? " (Type-A registers restored)" : " (Type-A restore status!=0)");
                } else if (prevKind == 2) {
                    NciResult r = applyVolatileConfigOnly(NciCodec.encodeListenBResetConfig(), 2, false, true);
                    ok = r != null && r.status == 0;
                    msg.append(" (Type-B reset)");
                } else if (prevKind == 3) {
                    NciResult r = applyVolatileConfigOnly(NciCodec.encodeListenFResetConfig(), 3, false, true);
                    ok = r != null && r.status == 0;
                    msg.append(" (Type-F reset)");
                } else {
                    triggerRoutingRefresh();
                }
                sendReply(ctx, cmd, ok, msg.toString(), ok ? 0 : -1, null);
            } else if (NfcBridgeProtocol.CMD_RAW_NCI.equals(cmd)) {
                int mt = intent.getIntExtra(NfcBridgeProtocol.EXTRA_RAW_MT, 1);
                int gid = intent.getIntExtra(NfcBridgeProtocol.EXTRA_RAW_GID, 0);
                int oid = intent.getIntExtra(NfcBridgeProtocol.EXTRA_RAW_OID, 0);
                byte[] pl = intent.getByteArrayExtra(NfcBridgeProtocol.EXTRA_RAW_PAYLOAD);
                if (pl == null) pl = new byte[0];
                NciResult res = sendNci(mt, gid, oid, pl);
                boolean ok = res != null && res.status == 0;
                int st = res == null ? -1 : (res.status & 0xFF);
                sendReply(ctx, cmd, ok,
                        "NCI " + Integer.toHexString(gid) + "/" + Integer.toHexString(oid)
                                + " status=0x" + Integer.toHexString(st),
                        st, res == null ? null : res.payload);
            }
        } catch (Throwable t) {
            Log.e(TAG, "Command " + cmd + " failed", t);
            sendReply(ctx, cmd, false, "Error: " + t.getMessage(), -1, null);
        }
    }

    private static NciResult applyVolatileConfigOnly(byte[] payload, int techKind,
                                                     boolean routeIsoDepHost, boolean restartRf) {
        try {
            if (restartRf && sDisableDiscovery != null) {
                try { sDisableDiscovery.invoke(sDeviceHost); } catch (Throwable ignored) {}
            }
            if (routeIsoDepHost && sSetIsoDepRoute != null) {
                try { sSetIsoDepRoute.invoke(sDeviceHost, 0); } catch (Throwable ignored) {}
            }
            NciResult res = sendNci(NciCodec.NCI_MT_CMD, NciCodec.NCI_GID_CORE,
                    NciCodec.NCI_OID_CORE_SET_CONFIG, payload);
            Log.i(TAG, "CORE_SET_CONFIG tech=" + techKind + " len=" + payload.length
                    + " status=" + (res == null ? "null" : res.status)
                    + " payload=" + HexUtil.encode(payload));
            if (restartRf) {
                triggerRoutingRefresh();
            }
            return res;
        } catch (Throwable t) {
            Log.e(TAG, "applyVolatileConfigOnly failed", t);
            return null;
        }
    }

    private static void triggerRoutingRefresh() {
        try {
            if (sRestartRfDiscovery != null && sDeviceHost != null) {
                sRestartRfDiscovery.invoke(sDeviceHost);
            }
            if (sApplyRouting != null && sNfcService != null) {
                sInReapply.set(Boolean.TRUE);
                try {
                    sApplyRouting.invoke(sNfcService, Boolean.TRUE);
                } finally {
                    sInReapply.remove();
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "triggerRoutingRefresh warning", t);
        }
    }

    private static final class NciResult {
        final byte status;
        final byte[] payload;
        NciResult(byte status, byte[] payload) {
            this.status = status;
            this.payload = payload;
        }
    }

    private static NciResult sendNci(int mt, int gid, int oid, byte[] payload) {
        try {
            Object resp = sSendRawVendorCmd.invoke(sDeviceHost, mt, gid, oid, payload);
            if (resp == null) return null;
            if (sRespStatusField == null) {
                sRespStatusField = resp.getClass().getField("status");
                sRespPayloadField = resp.getClass().getField("payload");
            }
            byte status = sRespStatusField.getByte(resp);
            byte[] data = (byte[]) sRespPayloadField.get(resp);
            return new NciResult(status, data);
        } catch (Throwable t) {
            Log.e(TAG, "sendNci failed", t);
            return null;
        }
    }

    private static String getSystemProp(String key) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class, String.class);
            return (String) get.invoke(null, key, "");
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static void sendReply(Context ctx, String cmd, boolean ok, String msg, int status, byte[] respPayload) {
        try {
            Intent reply = new Intent(NfcBridgeProtocol.ACTION_RESULT);
            reply.setPackage(NfcBridgeProtocol.APP_PKG);
            reply.putExtra(NfcBridgeProtocol.EXTRA_CMD, cmd);
            reply.putExtra(NfcBridgeProtocol.EXTRA_OK, ok);
            reply.putExtra(NfcBridgeProtocol.EXTRA_MESSAGE, msg);
            reply.putExtra(NfcBridgeProtocol.EXTRA_CHIP_ID, getSystemProp("vendor.qti.nfc.chipid"));
            reply.putExtra(NfcBridgeProtocol.EXTRA_FW_VER, getSystemProp("vendor.qti.nfc.fwver"));
            reply.putExtra(NfcBridgeProtocol.EXTRA_ACTIVE_ID, sActiveProfileId);
            reply.putExtra(NfcBridgeProtocol.EXTRA_ACTIVE_NAME, sActiveProfileName);
            reply.putExtra(NfcBridgeProtocol.EXTRA_ACTIVE_KIND, sActiveTechKind);
            reply.putExtra(NfcBridgeProtocol.EXTRA_RESP_STATUS, status);
            if (respPayload != null) {
                reply.putExtra(NfcBridgeProtocol.EXTRA_RESP_PAYLOAD, respPayload);
            }
            ctx.sendBroadcast(reply);
        } catch (Throwable t) {
            Log.e(TAG, "Failed to send reply", t);
        }
    }
}
