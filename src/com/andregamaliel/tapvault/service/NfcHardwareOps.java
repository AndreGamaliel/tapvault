/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.service;

import android.nfc.NdefMessage;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.nfc.tech.MifareClassic;
import android.nfc.tech.MifareUltralight;
import android.nfc.tech.Ndef;
import android.nfc.tech.NfcA;
import android.nfc.tech.NfcB;
import android.nfc.tech.NfcF;
import android.nfc.tech.NfcV;

import com.andregamaliel.tapvault.core.HexUtil;
import com.andregamaliel.tapvault.core.TagEngine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Physical NFC reader (classification, MIFARE sector read, NTAG read, Indonesian e-Money probe)
 * and physical Magic/NTAG/NFC-V/FeliCa card writer with anti-brick safety guards.
 */
public final class NfcHardwareOps {

    public static final class ScanResult {
        public byte[] uid = new byte[0];
        public byte[] atqa = new byte[]{0x04, 0x00};
        public byte sak = 0;
        public byte[] ats = new byte[0];
        public byte[] appData = new byte[4];
        public byte[] systemCode = new byte[2];
        public byte[] pmm = new byte[8];
        public int techMask = 0;
        public List<String> techNames = new ArrayList<>();
        public boolean hasNdef = false;
        public byte[] ndefRaw = null;
        public TagEngine.EMoneyInfo emoney = null;
        public TagEngine.CardAnalysis analysis = null;
        public TagEngine.ParsedCardDump dump = new TagEngine.ParsedCardDump();
        public int totalSectors = 0;
        public int readableSectors = 0;
        public String detailLog = "";
    }

    public static ScanResult scanTag(Tag tag) {
        ScanResult r = new ScanResult();
        r.uid = tag.getId() != null ? tag.getId() : new byte[0];
        StringBuilder log = new StringBuilder();

        String[] techs = tag.getTechList();
        for (String t : techs) {
            String shortName = t.substring(t.lastIndexOf('.') + 1);
            r.techNames.add(shortName);
            if (t.endsWith("NfcA")) r.techMask |= TagEngine.TECH_NFC_A;
            else if (t.endsWith("NfcB")) r.techMask |= TagEngine.TECH_NFC_B;
            else if (t.endsWith("NfcF")) r.techMask |= TagEngine.TECH_NFC_F;
            else if (t.endsWith("NfcV")) r.techMask |= TagEngine.TECH_NFC_V;
            else if (t.endsWith("IsoDep")) r.techMask |= TagEngine.TECH_ISO_DEP;
            else if (t.endsWith("MifareClassic")) r.techMask |= TagEngine.TECH_MIFARE_CLASSIC;
            else if (t.endsWith("MifareUltralight")) r.techMask |= TagEngine.TECH_MIFARE_ULTRALIGHT;
            else if (t.endsWith("Ndef")) r.techMask |= TagEngine.TECH_NDEF;
        }

        r.dump.uid = Arrays.copyOf(r.uid, r.uid.length);

        // 1. Basic radio parameters
        if ((r.techMask & TagEngine.TECH_NFC_A) != 0) {
            r.dump.tech = 1;
            NfcA nfca = NfcA.get(tag);
            if (nfca != null) {
                byte[] atqa = nfca.getAtqa();
                if (atqa != null && atqa.length >= 2) {
                    r.atqa = new byte[]{atqa[0], atqa[1]};
                    r.dump.atqa = Arrays.copyOf(r.atqa, 2);
                }
                r.sak = (byte) (nfca.getSak() & 0xFF);
                r.dump.sak = r.sak;
            }
        } else if ((r.techMask & TagEngine.TECH_NFC_B) != 0) {
            r.dump.tech = 2;
            NfcB nfcb = NfcB.get(tag);
            if (nfcb != null && nfcb.getApplicationData() != null && nfcb.getApplicationData().length >= 4) {
                r.appData = Arrays.copyOf(nfcb.getApplicationData(), 4);
            }
        } else if ((r.techMask & TagEngine.TECH_NFC_F) != 0) {
            r.dump.tech = 3;
            NfcF nfcf = NfcF.get(tag);
            if (nfcf != null) {
                if (nfcf.getSystemCode() != null && nfcf.getSystemCode().length >= 2) {
                    r.systemCode = Arrays.copyOf(nfcf.getSystemCode(), 2);
                    r.dump.systemCode = Arrays.copyOf(r.systemCode, 2);
                }
                if (nfcf.getManufacturer() != null && nfcf.getManufacturer().length >= 8) {
                    r.pmm = Arrays.copyOf(nfcf.getManufacturer(), 8);
                    r.dump.pmm = Arrays.copyOf(r.pmm, 8);
                }
            }
        } else if ((r.techMask & TagEngine.TECH_NFC_V) != 0) {
            r.dump.tech = 4;
        }

        // 2. NDEF check
        if ((r.techMask & TagEngine.TECH_NDEF) != 0) {
            try {
                Ndef ndef = Ndef.get(tag);
                if (ndef != null) {
                    ndef.connect();
                    NdefMessage msg = ndef.getNdefMessage();
                    if (msg != null) {
                        r.hasNdef = true;
                        r.ndefRaw = msg.toByteArray();
                        log.append("NDEF: ").append(r.ndefRaw.length).append(" bytes\n");
                    }
                    ndef.close();
                }
            } catch (Throwable ignored) {}
        }

        // 3. ISO-DEP: ATS + Indonesian e-Money read-only probe
        if ((r.techMask & TagEngine.TECH_ISO_DEP) != 0) {
            IsoDep iso = IsoDep.get(tag);
            if (iso != null) {
                try {
                    iso.connect();
                    iso.setTimeout(1500);
                    byte[] hist = iso.getHistoricalBytes();
                    if (hist != null && hist.length > 0) {
                        r.ats = Arrays.copyOf(hist, hist.length);
                        r.dump.ats = Arrays.copyOf(hist, hist.length);
                    }
                    r.emoney = probeIndonesianEMoney(iso, log);
                    iso.close();
                } catch (Throwable t) {
                    try { iso.close(); } catch (Throwable ignored) {}
                }
            }
        }

        // 4. MIFARE Classic sector readability scan with default/factory keys
        if ((r.techMask & TagEngine.TECH_MIFARE_CLASSIC) != 0) {
            MifareClassic mfc = MifareClassic.get(tag);
            if (mfc != null) {
                try {
                    mfc.connect();
                    mfc.setTimeout(500);
                    r.totalSectors = mfc.getSectorCount();
                    int totalBlocks = mfc.getBlockCount();
                    for (int i = 0; i < totalBlocks; i++) r.dump.mfcBlocks.add(new byte[16]);

                    for (int sec = 0; sec < r.totalSectors; sec++) {
                        byte[] foundKeyA = null;
                        byte[] foundKeyB = null;
                        for (byte[] key : TagEngine.DEFAULT_MFC_KEYS) {
                            try {
                                if (mfc.authenticateSectorWithKeyA(sec, key)) {
                                    foundKeyA = key;
                                    break;
                                }
                            } catch (Throwable ignored) {}
                        }
                        if (foundKeyA == null) {
                            for (byte[] key : TagEngine.DEFAULT_MFC_KEYS) {
                                try {
                                    if (mfc.authenticateSectorWithKeyB(sec, key)) {
                                        foundKeyB = key;
                                        break;
                                    }
                                } catch (Throwable ignored) {}
                            }
                        }
                        if (foundKeyA != null || foundKeyB != null) {
                            r.readableSectors++;
                            int firstBlk = mfc.sectorToBlock(sec);
                            int count = mfc.getBlockCountInSector(sec);
                            for (int b = 0; b < count; b++) {
                                try {
                                    byte[] data = mfc.readBlock(firstBlk + b);
                                    if (data != null && data.length == 16) {
                                        // Restore known key into sector trailer bytes so export works cleanly
                                        if (b == count - 1) {
                                            if (foundKeyA != null) System.arraycopy(foundKeyA, 0, data, 0, 6);
                                            if (foundKeyB != null) System.arraycopy(foundKeyB, 0, data, 10, 6);
                                        }
                                        r.dump.mfcBlocks.set(firstBlk + b, data);
                                    }
                                } catch (Throwable ignored) {}
                            }
                        }
                    }
                    log.append("MIFARE Classic: ").append(r.readableSectors)
                            .append("/").append(r.totalSectors).append(" sectors read with default keys\n");
                    mfc.close();
                } catch (Throwable t) {
                    try { mfc.close(); } catch (Throwable ignored) {}
                }
            }
        }

        // 5. NTAG / Ultralight page dump
        if ((r.techMask & TagEngine.TECH_MIFARE_ULTRALIGHT) != 0) {
            MifareUltralight ul = MifareUltralight.get(tag);
            if (ul != null) {
                try {
                    ul.connect();
                    ul.setTimeout(500);
                    int maxPages = 45;
                    try {
                        byte[] ver = ul.transceive(new byte[]{0x60});
                        TagEngine.NtagVariant nv = TagEngine.NtagVariant.fromGetVersion(ver);
                        if (nv != null) {
                            maxPages = nv.totalPages;
                            log.append("Detected ").append(nv.name()).append(" (").append(maxPages).append(" pages)\n");
                        }
                    } catch (Throwable ignored) {}
                    for (int pg = 0; pg < maxPages; pg += 4) {
                        try {
                            byte[] chunk = ul.readPages(pg);
                            if (chunk == null || chunk.length < 16) break;
                            for (int k = 0; k < 4 && pg + k < maxPages; k++) {
                                r.dump.ntagPages.add(Arrays.copyOfRange(chunk, k * 4, k * 4 + 4));
                            }
                        } catch (Throwable e) {
                            break;
                        }
                    }
                    log.append("NTAG/UL pages read: ").append(r.dump.ntagPages.size()).append('\n');
                    ul.close();
                } catch (Throwable t) {
                    try { ul.close(); } catch (Throwable ignored) {}
                }
            }
        }

        r.analysis = TagEngine.classifyTag(
                r.techMask, r.uid.length, r.sak & 0xFF, r.hasNdef,
                r.emoney != null, r.totalSectors, r.readableSectors);
        r.detailLog = log.toString().trim();
        return r;
    }

    private static TagEngine.EMoneyInfo probeIndonesianEMoney(IsoDep iso, StringBuilder log) {
        // 1. Mandiri e-Money
        try {
            byte[] sel = iso.transceive(TagEngine.APDU_MANDIRI_SELECT);
            if (TagEngine.isSwOk(sel)) {
                byte[] info = iso.transceive(TagEngine.APDU_MANDIRI_CARD_INFO);
                byte[] bal = iso.transceive(TagEngine.APDU_MANDIRI_BALANCE);
                TagEngine.EMoneyInfo res = TagEngine.decodeEmoney(TagEngine.EMoneyIssuer.MANDIRI_EMONEY, info, bal);
                if (res != null) {
                    log.append("Matched Mandiri e-Money\n");
                    return res;
                }
            }
        } catch (Throwable ignored) {}

        // 2. BCA Flazz
        try {
            byte[] sel = iso.transceive(TagEngine.APDU_FLAZZ_SELECT);
            if (TagEngine.isSwOk(sel)) {
                byte[] bal = iso.transceive(TagEngine.APDU_FLAZZ_BALANCE);
                TagEngine.EMoneyInfo res = TagEngine.decodeEmoney(TagEngine.EMoneyIssuer.BCA_FLAZZ, sel, bal);
                if (res != null) {
                    log.append("Matched BCA Flazz\n");
                    return res;
                }
            }
        } catch (Throwable ignored) {}

        // 3. BNI TapCash
        try {
            byte[] sel = iso.transceive(TagEngine.APDU_TAPCASH_SELECT);
            if (TagEngine.isSwOk(sel)) {
                byte[] bal = iso.transceive(TagEngine.APDU_TAPCASH_BALANCE);
                TagEngine.EMoneyInfo res = TagEngine.decodeEmoney(TagEngine.EMoneyIssuer.BNI_TAPCASH, sel, bal);
                if (res != null) {
                    log.append("Matched BNI TapCash\n");
                    return res;
                }
            }
        } catch (Throwable ignored) {}

        // 4. BRI Brizzi (DESFire EV1)
        try {
            byte[] sel = iso.transceive(TagEngine.APDU_BRIZZI_SELECT);
            if (TagEngine.isSwOk(sel)) {
                byte[] info = iso.transceive(TagEngine.APDU_BRIZZI_CARD_INFO);
                byte[] bal = iso.transceive(TagEngine.APDU_BRIZZI_BALANCE_FILE01);
                if (!TagEngine.isSwOk(bal)) {
                    bal = iso.transceive(TagEngine.APDU_BRIZZI_BALANCE_VALUE03);
                }
                TagEngine.EMoneyInfo res = TagEngine.decodeEmoney(TagEngine.EMoneyIssuer.BRI_BRIZZI, info, bal);
                if (res != null) {
                    log.append("Matched BRI Brizzi\n");
                    return res;
                }
            }
        } catch (Throwable ignored) {}

        return null;
    }

    // ---- Physical Card Writers ----

    public enum WriteTarget {
        MIFARE_GEN2_CUID("MIFARE Gen2 / CUID (Block 0 + Sectors)"),
        MIFARE_GEN3_APDU("MIFARE Gen3 APDU (Block 0 / 7B UID)"),
        GEN4_UMC("Gen4 Ultimate Magic Card (CF backdoor)"),
        NTAG_NDEF("NTAG213/215/216 Write NDEF"),
        NTAG_RAW_PAGES("NTAG213/215/216 Clone User Pages"),
        FELICA_LITE_S("FeliCa Lite-S Write Block 0"),
        NFC_V_BLOCK("ISO 15693 / NFC-V Write Block 0");

        public final String label;
        WriteTarget(String label) { this.label = label; }
    }

    public static String writePhysicalTag(Tag tag, WriteTarget target, TagEngine.ParsedCardDump sourceDump,
                                          byte[] ndefMsg, byte[] gen4Pwd4) throws Exception {
        StringBuilder log = new StringBuilder();
        switch (target) {
            case MIFARE_GEN2_CUID: {
                MifareClassic mfc = MifareClassic.get(tag);
                if (mfc == null) throw new IllegalStateException("Tag is not MIFARE Classic");
                mfc.connect();
                mfc.setTimeout(800);
                try {
                    byte[] block0 = (!sourceDump.mfcBlocks.isEmpty())
                            ? sourceDump.mfcBlocks.get(0)
                            : TagEngine.buildMfcBlock0(sourceDump.uid, sourceDump.sak, sourceDump.atqa, null);

                    if (!authSectorDefault(mfc, 0)) throw new IllegalStateException("Sector 0 auth failed with default keys");
                    mfc.writeBlock(0, block0);
                    log.append("Wrote Block 0 (UID=").append(HexUtil.encodeColon(sourceDump.uid)).append(")\n");

                    int written = 1;
                    if (sourceDump.mfcBlocks.size() > 1) {
                        int maxSectors = Math.min(mfc.getSectorCount(), sourceDump.mfcBlocks.size() > 64 ? 40 : 16);
                        for (int sec = 0; sec < maxSectors; sec++) {
                            if (!authSectorDefault(mfc, sec)) {
                                log.append("Skipped sector ").append(sec).append(" (auth failed)\n");
                                continue;
                            }
                            int first = mfc.sectorToBlock(sec);
                            int count = mfc.getBlockCountInSector(sec);
                            for (int b = 0; b < count; b++) {
                                int blkIdx = first + b;
                                if (blkIdx == 0 || blkIdx >= sourceDump.mfcBlocks.size()) continue;
                                byte[] data = sourceDump.mfcBlocks.get(blkIdx);
                                if (b == count - 1) {
                                    // Anti-brick guard on sector trailer
                                    if (!TagEngine.validateMfcAccessBits(data[6], data[7], data[8])) {
                                        log.append("BLOCKED bad trailer access bits at block ").append(blkIdx).append('\n');
                                        continue;
                                    }
                                }
                                mfc.writeBlock(blkIdx, data);
                                written++;
                            }
                        }
                    }
                    log.append("Done! Total blocks written: ").append(written);
                } finally {
                    try { mfc.close(); } catch (Throwable ignored) {}
                }
                return log.toString();
            }

            case MIFARE_GEN3_APDU: {
                IsoDep iso = IsoDep.get(tag);
                if (iso != null) {
                    iso.connect();
                    iso.setTimeout(1000);
                    try {
                        byte[] cmd = (sourceDump.uid.length == 7)
                                ? TagEngine.buildGen3WriteUid7(sourceDump.uid)
                                : TagEngine.buildGen3WriteBlock0(
                                (!sourceDump.mfcBlocks.isEmpty())
                                        ? sourceDump.mfcBlocks.get(0)
                                        : TagEngine.buildMfcBlock0(sourceDump.uid, sourceDump.sak, sourceDump.atqa, null));
                        byte[] resp = iso.transceive(cmd);
                        log.append("Gen3 APDU TX=").append(HexUtil.encode(cmd))
                                .append("\nRX=").append(HexUtil.encode(resp));
                        return log.toString();
                    } finally {
                        try { iso.close(); } catch (Throwable ignored) {}
                    }
                }
                NfcA nfca = NfcA.get(tag);
                if (nfca == null) throw new IllegalStateException("Tag does not support IsoDep or NfcA");
                nfca.connect();
                try {
                    byte[] cmd = (sourceDump.uid.length == 7)
                            ? TagEngine.buildGen3WriteUid7(sourceDump.uid)
                            : TagEngine.buildGen3WriteBlock0(TagEngine.buildMfcBlock0(sourceDump.uid, sourceDump.sak, sourceDump.atqa, null));
                    byte[] resp = nfca.transceive(cmd);
                    return "Gen3 NfcA RX=" + HexUtil.encode(resp);
                } finally {
                    try { nfca.close(); } catch (Throwable ignored) {}
                }
            }

            case GEN4_UMC: {
                NfcA nfca = NfcA.get(tag);
                if (nfca == null) throw new IllegalStateException("Tag does not support NfcA");
                byte[] pwd = (gen4Pwd4 != null && gen4Pwd4.length == 4) ? gen4Pwd4 : new byte[4];
                nfca.connect();
                nfca.setTimeout(1000);
                try {
                    byte[] cfg = nfca.transceive(TagEngine.buildGen4GetConfig(pwd));
                    log.append("Gen4 GetConfig RX=").append(HexUtil.encode(cfg)).append('\n');

                    byte[] block0 = (!sourceDump.mfcBlocks.isEmpty())
                            ? sourceDump.mfcBlocks.get(0)
                            : TagEngine.buildMfcBlock0(sourceDump.uid, sourceDump.sak, sourceDump.atqa, null);
                    nfca.transceive(TagEngine.buildGen4WriteBlock(pwd, 0, block0, false));
                    log.append("Gen4 wrote Block 0\n");

                    int written = 1;
                    for (int i = 1; i < sourceDump.mfcBlocks.size() && i < 256; i++) {
                        byte[] frame = TagEngine.buildGen4WriteBlock(pwd, i, sourceDump.mfcBlocks.get(i), true);
                        nfca.transceive(frame);
                        written++;
                    }
                    log.append("Gen4 complete! Blocks written: ").append(written);
                } finally {
                    try { nfca.close(); } catch (Throwable ignored) {}
                }
                return log.toString();
            }

            case NTAG_NDEF: {
                if (ndefMsg == null || ndefMsg.length == 0) {
                    throw new IllegalArgumentException("No NDEF message prepared to write");
                }
                NfcA nfca = NfcA.get(tag);
                if (nfca == null) throw new IllegalStateException("Tag does not support NfcA");
                nfca.connect();
                nfca.setTimeout(800);
                try {
                    TagEngine.NtagVariant variant = TagEngine.NtagVariant.NTAG213;
                    try {
                        TagEngine.NtagVariant det = TagEngine.NtagVariant.fromGetVersion(nfca.transceive(new byte[]{0x60}));
                        if (det != null) variant = det;
                    } catch (Throwable ignored) {}
                    List<byte[]> pages = TagEngine.buildNtagNdefPages(variant, ndefMsg);
                    for (byte[] p : pages) {
                        byte[] frame = TagEngine.buildNtagWritePage(variant, p[0] & 0xFF,
                                new byte[]{p[1], p[2], p[3], p[4]}, false);
                        nfca.transceive(frame);
                    }
                    return "Wrote " + pages.size() + " NDEF pages to " + variant.name() + " (anti-brick guard active)";
                } finally {
                    try { nfca.close(); } catch (Throwable ignored) {}
                }
            }

            case NTAG_RAW_PAGES: {
                if (sourceDump.ntagPages.isEmpty()) throw new IllegalArgumentException("Source card has no NTAG pages");
                NfcA nfca = NfcA.get(tag);
                if (nfca == null) throw new IllegalStateException("Tag does not support NfcA");
                nfca.connect();
                nfca.setTimeout(800);
                try {
                    TagEngine.NtagVariant variant = TagEngine.NtagVariant.NTAG213;
                    try {
                        TagEngine.NtagVariant det = TagEngine.NtagVariant.fromGetVersion(nfca.transceive(new byte[]{0x60}));
                        if (det != null) variant = det;
                    } catch (Throwable ignored) {}
                    int count = 0;
                    for (int pg = variant.firstUserPage; pg <= variant.lastUserPage && pg < sourceDump.ntagPages.size(); pg++) {
                        byte[] frame = TagEngine.buildNtagWritePage(variant, pg, sourceDump.ntagPages.get(pg), false);
                        nfca.transceive(frame);
                        count++;
                    }
                    return "Cloned " + count + " user pages to " + variant.name() + " (OTP/lock/CFG pages protected)";
                } finally {
                    try { nfca.close(); } catch (Throwable ignored) {}
                }
            }

            case FELICA_LITE_S: {
                NfcF nfcf = NfcF.get(tag);
                if (nfcf == null) throw new IllegalStateException("Tag is not FeliCa (NFC-F)");
                byte[] idm = tag.getId();
                if (idm == null || idm.length != 8) throw new IllegalStateException("Invalid FeliCa IDm");
                byte[] block = (!sourceDump.mfcBlocks.isEmpty()) ? sourceDump.mfcBlocks.get(0) : new byte[16];
                nfcf.connect();
                try {
                    byte[] resp = nfcf.transceive(TagEngine.buildFelicaWriteBlock(idm, 0, block));
                    return "FeliCa Lite-S Write Block 0 RX=" + HexUtil.encode(resp);
                } finally {
                    try { nfcf.close(); } catch (Throwable ignored) {}
                }
            }

            case NFC_V_BLOCK: {
                NfcV nfcv = NfcV.get(tag);
                if (nfcv == null) throw new IllegalStateException("Tag is not ISO 15693 (NFC-V)");
                byte[] uid8 = tag.getId();
                if (uid8 == null || uid8.length != 8) throw new IllegalStateException("Invalid NFC-V 8-byte UID");
                byte[] data4 = new byte[]{0x01, 0x02, 0x03, 0x04};
                if (!sourceDump.ntagPages.isEmpty()) data4 = sourceDump.ntagPages.get(0);
                nfcv.connect();
                try {
                    byte[] resp = nfcv.transceive(TagEngine.buildNfcVWriteBlock(uid8, 0, data4));
                    return "NFC-V Write Block 0 RX=" + HexUtil.encode(resp);
                } finally {
                    try { nfcv.close(); } catch (Throwable ignored) {}
                }
            }
        }
        throw new IllegalArgumentException("Unsupported write target");
    }

    private static boolean authSectorDefault(MifareClassic mfc, int sec) {
        for (byte[] key : TagEngine.DEFAULT_MFC_KEYS) {
            try { if (mfc.authenticateSectorWithKeyA(sec, key)) return true; } catch (Throwable ignored) {}
        }
        for (byte[] key : TagEngine.DEFAULT_MFC_KEYS) {
            try { if (mfc.authenticateSectorWithKeyB(sec, key)) return true; } catch (Throwable ignored) {}
        }
        return false;
    }
}
