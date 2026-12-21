/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.service;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;
import android.util.Log;

import com.andregamaliel.tapvault.core.ApduEngine;
import com.andregamaliel.tapvault.core.HexUtil;
import com.andregamaliel.tapvault.core.VaultStore;

import java.util.List;

/**
 * Type-4A NDEF & scripted ISO-DEP Host Card Emulation service backed by ApduEngine.
 */
public final class TapVaultHceService extends HostApduService {
    private static final String TAG = "TapVaultHCE";
    private final ApduEngine.T4tSession mT4tSession = new ApduEngine.T4tSession();

    private static volatile byte[] sLiveNdefPayload = null;
    private static volatile List<ApduEngine.ApduRule> sLiveScriptRules = null;
    private static volatile int sLiveMode = 0; // 0=off, 1=NDEF T4T, 2=Scripted ISO-DEP

    public static void setNdefMode(byte[] ndefPayload) {
        sLiveNdefPayload = ndefPayload;
        sLiveScriptRules = null;
        sLiveMode = (ndefPayload != null && ndefPayload.length > 0) ? 1 : 0;
    }

    public static void setScriptMode(List<ApduEngine.ApduRule> rules) {
        sLiveScriptRules = rules;
        sLiveNdefPayload = null;
        sLiveMode = (rules != null && !rules.isEmpty()) ? 2 : 0;
    }

    public static void clearMode() {
        sLiveMode = 0;
        sLiveNdefPayload = null;
        sLiveScriptRules = null;
    }

    private void ensureLoadedFromVault() {
        if (sLiveMode != 0) return;
        try {
            VaultStore store = new VaultStore(getApplicationContext());
            int activeId = store.getActiveProfileId();
            if (activeId <= 0) return;
            VaultStore.CardProfile p = store.findById(activeId);
            if (p == null) return;
            if (p.kind == VaultStore.KIND_NDEF_T4T && !p.ndefPayloadHex.isEmpty()) {
                setNdefMode(HexUtil.decode(p.ndefPayloadHex));
            } else if (p.kind == VaultStore.KIND_ISODEP_HCE && !p.apduScript.isEmpty()) {
                setScriptMode(ApduEngine.parseApduRules(p.apduScript));
            }
        } catch (Throwable ignored) {}
    }

    @Override
    public byte[] processCommandApdu(byte[] commandApdu, Bundle extras) {
        ensureLoadedFromVault();
        int mode = sLiveMode;
        if (mode == 1) {
            byte[] resp = mT4tSession.process(sLiveNdefPayload, commandApdu);
            Log.d(TAG, "T4T RX=" + HexUtil.encode(commandApdu) + " TX=" + HexUtil.encode(resp));
            return resp;
        } else if (mode == 2) {
            byte[] resp = ApduEngine.processScript(sLiveScriptRules, commandApdu);
            Log.d(TAG, "HCE RX=" + HexUtil.encode(commandApdu) + " TX=" + HexUtil.encode(resp));
            return resp;
        }
        return ApduEngine.SW_FILE_NOT_FOUND;
    }

    @Override
    public void onDeactivated(int reason) {
        mT4tSession.reset();
    }
}
