/*
 * SPDX-FileCopyrightText: TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.core;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Persistent card vault storing up to 64 NFC profiles (Type-A/B/F UIDs, NDEF/HCE payloads,
 * MIFARE/NTAG dump blocks, and active emulation state).
 */
public final class VaultStore {
    public static final int MAX_PROFILES = 64;
    private static final String VAULT_FILE = "tapvault_profiles_v1.json";

    public static final int KIND_UID_A = 1;
    public static final int KIND_ISODEP_HCE = 2;
    public static final int KIND_NDEF_T4T = 3;
    public static final int KIND_FELICA_F = 4;
    public static final int KIND_UID_B = 5;

    public static final int[] CARD_COLORS = new int[]{
            0xFF2B2D31, // Matte Charcoal (matches app icon)
            0xFF1F3A5F, // Deep Slate Blue
            0xFF1B4332, // Forest Emerald
            0xFF4A2545, // Dark Plum
            0xFF5C3A21, // Espresso Bronze
            0xFF2A3B4C, // Steel Navy
            0xFF3E2723, // Dark Cocoa
            0xFF263238  // Graphite Teal
    };

    public static final class CardProfile {
        public int id;
        public int kind = KIND_UID_A;
        public String name = "Untitled Card";
        public int color = CARD_COLORS[0];
        public String uidHex = "";
        public String atqaHex = "0400";
        public String sakHex = "08";
        public String atsHex = "";
        public String appDataHex = "00000000";
        public String systemCodeHex = "88B4";
        public String pmmHex = "00F1000000014300";
        public String ndefPayloadHex = "";
        public String apduScript = "";
        public String notes = "";
        /** Stored Flipper .nfc text if card has full MIFARE/NTAG dump blocks/pages. */
        public String dumpFlipperNfc = "";

        public String kindLabel() {
            switch (kind) {
                case KIND_UID_A: return "NFC-A UID";
                case KIND_ISODEP_HCE: return "ISO-DEP HCE";
                case KIND_NDEF_T4T: return "NDEF Type-4A";
                case KIND_FELICA_F: return "FeliCa (NFC-F)";
                case KIND_UID_B: return "NFC-B PUPI";
                default: return "NFC";
            }
        }

        public JSONObject toJson() throws Exception {
            JSONObject o = new JSONObject();
            o.put("id", id);
            o.put("kind", kind);
            o.put("name", name);
            o.put("color", color);
            o.put("uidHex", uidHex);
            o.put("atqaHex", atqaHex);
            o.put("sakHex", sakHex);
            o.put("atsHex", atsHex);
            o.put("appDataHex", appDataHex);
            o.put("systemCodeHex", systemCodeHex);
            o.put("pmmHex", pmmHex);
            o.put("ndefPayloadHex", ndefPayloadHex);
            o.put("apduScript", apduScript);
            o.put("notes", notes);
            o.put("dumpFlipperNfc", dumpFlipperNfc);
            return o;
        }

        public static CardProfile fromJson(JSONObject o) {
            CardProfile p = new CardProfile();
            p.id = o.optInt("id", 0);
            p.kind = o.optInt("kind", KIND_UID_A);
            p.name = o.optString("name", "Card");
            p.color = o.optInt("color", CARD_COLORS[0]);
            p.uidHex = o.optString("uidHex", "");
            p.atqaHex = o.optString("atqaHex", "0400");
            p.sakHex = o.optString("sakHex", "08");
            p.atsHex = o.optString("atsHex", "");
            p.appDataHex = o.optString("appDataHex", "00000000");
            p.systemCodeHex = o.optString("systemCodeHex", "88B4");
            p.pmmHex = o.optString("pmmHex", "00F1000000014300");
            p.ndefPayloadHex = o.optString("ndefPayloadHex", "");
            p.apduScript = o.optString("apduScript", "");
            p.notes = o.optString("notes", "");
            p.dumpFlipperNfc = o.optString("dumpFlipperNfc", "");
            return p;
        }
    }

    private final File file;
    private final List<CardProfile> profiles = new ArrayList<>();
    private int nextId = 1;
    private int activeProfileId = 0;

    public VaultStore(Context ctx) {
        this.file = new File(ctx.getFilesDir(), VAULT_FILE);
        load();
    }

    public synchronized List<CardProfile> list() {
        return new ArrayList<>(profiles);
    }

    public synchronized int getActiveProfileId() {
        return activeProfileId;
    }

    public synchronized void setActiveProfileId(int id) {
        this.activeProfileId = id;
        save();
    }

    public synchronized CardProfile findById(int id) {
        for (CardProfile p : profiles) {
            if (p.id == id) return p;
        }
        return null;
    }

    public synchronized CardProfile addOrUpdate(CardProfile p) {
        if (p.id <= 0) {
            if (profiles.size() >= MAX_PROFILES) {
                throw new IllegalStateException("Vault is full (max " + MAX_PROFILES + " cards)");
            }
            p.id = nextId++;
            profiles.add(0, p);
        } else {
            boolean replaced = false;
            for (int i = 0; i < profiles.size(); i++) {
                if (profiles.get(i).id == p.id) {
                    profiles.set(i, p);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) profiles.add(0, p);
        }
        save();
        return p;
    }

    public synchronized void delete(int id) {
        for (int i = 0; i < profiles.size(); i++) {
            if (profiles.get(i).id == id) {
                profiles.remove(i);
                break;
            }
        }
        if (activeProfileId == id) activeProfileId = 0;
        save();
    }

    public synchronized void load() {
        profiles.clear();
        if (!file.isFile()) return;
        try (FileInputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            JSONObject root = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
            nextId = Math.max(1, root.optInt("nextId", 1));
            activeProfileId = root.optInt("activeProfileId", 0);
            JSONArray arr = root.optJSONArray("profiles");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    CardProfile cp = CardProfile.fromJson(arr.getJSONObject(i));
                    profiles.add(cp);
                    if (cp.id >= nextId) nextId = cp.id + 1;
                }
            }
        } catch (Throwable ignored) {
        }
    }

    public synchronized void save() {
        try {
            JSONObject root = new JSONObject();
            root.put("version", 1);
            root.put("nextId", nextId);
            root.put("activeProfileId", activeProfileId);
            JSONArray arr = new JSONArray();
            for (CardProfile p : profiles) arr.put(p.toJson());
            root.put("profiles", arr);
            byte[] bytes = root.toString(2).getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream out = new FileOutputStream(file)) {
                out.write(bytes);
            }
        } catch (Throwable ignored) {
        }
    }
}
