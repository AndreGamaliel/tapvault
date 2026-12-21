/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.core;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * Hardware-verified NCI 2.0 & NXP SN220U encoders (ported from Yasvara Tempel nci.rs).
 *
 * Uses ONLY volatile RAM RF listen registers (0x30..0x59, 0x85) — never touches 0xA0xx EEPROM.
 */
public final class NciCodec {
    // NCI 2.0 parameter IDs (volatile RAM)
    public static final int PMID_LA_BIT_FRAME_SDD = 0x30;
    public static final int PMID_LA_PLATFORM_CONFIG = 0x31;
    public static final int PMID_LA_SEL_INFO = 0x32;
    public static final int PMID_LA_NFCID1 = 0x33;
    public static final int PMID_LB_SENSB_INFO = 0x38;
    public static final int PMID_LB_NFCID0 = 0x39;
    public static final int PMID_LB_APPLICATION_DATA = 0x3A;
    public static final int PMID_LB_H_INFO_RESP = 0x3E;
    public static final int PMID_LF_T3T_ID1 = 0x40;
    public static final int PMID_LF_T3T_FLAGS = 0x53;
    public static final int PMID_LI_A_RATS_TB1 = 0x58;
    public static final int PMID_LI_A_HIST_BY = 0x59;
    public static final int PMID_NFCC_CONFIG_CONTROL = 0x85;

    // NCI Message Type / GID / OID
    public static final int NCI_MT_CMD = 1;
    public static final int NCI_GID_CORE = 0x00;
    public static final int NCI_GID_RF = 0x01;
    public static final int NCI_GID_PROP = 0x0F;
    public static final int NCI_OID_CORE_SET_CONFIG = 0x02;
    public static final int NCI_OID_CORE_GET_CONFIG = 0x03;
    public static final int NCI_OID_RF_DEACTIVATE = 0x06;
    public static final int NCI_OID_NXP_MFC_VERIFY = 0x45;

    public static final int MAX_ATS_HIST_LEN = 15;
    public static final int MAX_LB_HINFO_LEN = 16;
    public static final int MFC_VERIFY_MAX_KEYS = 40;

    public static final byte[] DEFAULT_FELICA_PMM = new byte[]{
            0x00, (byte) 0xF1, 0x00, 0x00, 0x00, 0x01, 0x43, 0x00
    };

    private NciCodec() {}

    public static final class ListenAConfig {
        public final byte bitFrameSdd;
        public final byte platformConfig;
        public final byte selInfo;
        public final byte[] uid;
        public final byte ratsTb1;
        public final byte[] histBytes;

        private ListenAConfig(byte sdd, byte plat, byte sak, byte[] uid, byte ratsTb1, byte[] hist) {
            this.bitFrameSdd = sdd;
            this.platformConfig = plat;
            this.selInfo = sak;
            this.uid = uid;
            this.ratsTb1 = ratsTb1;
            this.histBytes = hist;
        }

        public static ListenAConfig fromCard(byte[] uid, byte[] atqa, byte sak, byte ratsTb1, byte[] hist) {
            if (uid == null || (uid.length != 4 && uid.length != 7 && uid.length != 10)) {
                throw new IllegalArgumentException("Type-A UID must be 4, 7, or 10 bytes");
            }
            if (atqa == null || atqa.length < 2) {
                atqa = new byte[]{0x04, 0x00};
            }
            byte[] safeHist = hist == null ? new byte[0] : hist;
            if (safeHist.length > MAX_ATS_HIST_LEN) {
                safeHist = Arrays.copyOf(safeHist, MAX_ATS_HIST_LEN);
            }
            // Trap T3: LA_BIT_FRAME_SDD carries only bits 4..0; default 0x04 if 0.
            int sdd = atqa[0] & 0x1F;
            if (sdd == 0) sdd = 0x04;
            int plat = atqa[1] & 0x0F;
            boolean isIsoDep = (sak & 0x20) != 0;
            byte tb1 = isIsoDep ? (ratsTb1 == 0 ? (byte) 0x78 : ratsTb1) : 0x00;
            byte[] hb = isIsoDep ? Arrays.copyOf(safeHist, safeHist.length) : new byte[0];
            return new ListenAConfig((byte) sdd, (byte) plat, sak, Arrays.copyOf(uid, uid.length), tb1, hb);
        }

        public boolean supportsIsoDep() {
            return (selInfo & 0x20) != 0;
        }

        public boolean disablesPayments() {
            return (selInfo & 0x20) == 0;
        }

        /** Encodes NCI 2.0 CORE_SET_CONFIG (20 02) payload (without 3-byte NCI header). */
        public byte[] encodeSetConfig() {
            ByteArrayOutputStream out = new ByteArrayOutputStream(64);
            int count = 5; // NFCC_CONFIG_CONTROL, LA_BIT_FRAME_SDD, LA_PLATFORM_CONFIG, LA_SEL_INFO, LA_NFCID1
            if (supportsIsoDep()) {
                count += 1; // LI_A_RATS_TB1
                if (histBytes.length > 0) count += 1; // LI_A_HIST_BY
            }
            out.write(count);

            // NFCC_CONFIG_CONTROL = 0x00 (allow volatile RAM override)
            out.write(PMID_NFCC_CONFIG_CONTROL);
            out.write(1);
            out.write(0x00);

            // LA_BIT_FRAME_SDD
            out.write(PMID_LA_BIT_FRAME_SDD);
            out.write(1);
            out.write(bitFrameSdd & 0xFF);

            // LA_PLATFORM_CONFIG
            out.write(PMID_LA_PLATFORM_CONFIG);
            out.write(1);
            out.write(platformConfig & 0xFF);

            // LA_SEL_INFO (SAK) - Trap T5: always 1 byte
            out.write(PMID_LA_SEL_INFO);
            out.write(1);
            out.write(selInfo & 0xFF);

            // LA_NFCID1 (4/7/10B UID)
            out.write(PMID_LA_NFCID1);
            out.write(uid.length);
            out.write(uid, 0, uid.length);

            if (supportsIsoDep()) {
                out.write(PMID_LI_A_RATS_TB1);
                out.write(1);
                out.write(ratsTb1 & 0xFF);
                if (histBytes.length > 0) {
                    out.write(PMID_LI_A_HIST_BY);
                    out.write(histBytes.length);
                    out.write(histBytes, 0, histBytes.length);
                }
            }
            return out.toByteArray();
        }
    }

    /** Encodes CORE_GET_CONFIG (20 03) payload to read current Listen-A volatile registers. */
    public static byte[] encodeGetListenAConfig() {
        return new byte[]{
                4,
                (byte) PMID_LA_BIT_FRAME_SDD,
                (byte) PMID_LA_PLATFORM_CONFIG,
                (byte) PMID_LA_SEL_INFO,
                (byte) PMID_LA_NFCID1
        };
    }

    /**
     * Converts a CORE_GET_CONFIG response payload (`[status, numParams, id, len, val...]`)
     * directly into a CORE_SET_CONFIG payload (`[numParams, id, len, val...]`) for restoration.
     */
    public static byte[] getConfigRespToSetConfig(byte[] respPayload) {
        if (respPayload == null || respPayload.length < 3 || respPayload[0] != 0x00) {
            return null;
        }
        int num = respPayload[1] & 0xFF;
        if (num == 0) return null;
        byte[] out = new byte[respPayload.length - 1];
        System.arraycopy(respPayload, 1, out, 0, out.length);
        return out;
    }

    public static byte[] encodeListenBSetConfig(byte[] pupi, byte[] appData, boolean isoDep, byte[] hInfo) {
        if (pupi == null || pupi.length != 4) {
            throw new IllegalArgumentException("Type-B PUPI must be 4 bytes");
        }
        byte[] ad = (appData != null && appData.length == 4) ? appData : new byte[4];
        byte[] hi = hInfo == null ? new byte[0] : hInfo;
        if (hi.length > MAX_LB_HINFO_LEN) {
            hi = Arrays.copyOf(hi, MAX_LB_HINFO_LEN);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(48);
        out.write(hi.length > 0 ? 5 : 4);
        out.write(PMID_NFCC_CONFIG_CONTROL);
        out.write(1);
        out.write(0x00);

        out.write(PMID_LB_NFCID0);
        out.write(4);
        out.write(pupi, 0, 4);

        out.write(PMID_LB_APPLICATION_DATA);
        out.write(4);
        out.write(ad, 0, 4);

        out.write(PMID_LB_SENSB_INFO);
        out.write(1);
        out.write(isoDep ? 0x01 : 0x00);

        if (hi.length > 0) {
            out.write(PMID_LB_H_INFO_RESP);
            out.write(hi.length);
            out.write(hi, 0, hi.length);
        }
        return out.toByteArray();
    }

    public static byte[] encodeListenBResetConfig() {
        return new byte[]{
                4,
                (byte) PMID_LB_NFCID0, 0,
                (byte) PMID_LB_APPLICATION_DATA, 4, 0, 0, 0, 0,
                (byte) PMID_LB_SENSB_INFO, 1, 0x00,
                (byte) PMID_LB_H_INFO_RESP, 1, 0x00
        };
    }

    public static byte[] encodeListenFSetConfig(byte[] systemCode, byte[] idm, byte[] pmm, int slot) {
        if (idm == null || idm.length != 8) {
            throw new IllegalArgumentException("FeliCa IDm must be 8 bytes");
        }
        if (slot < 0 || slot >= 4) {
            throw new IllegalArgumentException("FeliCa slot must be 0..3");
        }
        byte[] sc = (systemCode != null && systemCode.length == 2) ? systemCode : new byte[]{(byte) 0x88, (byte) 0xB4};
        byte[] pm = (pmm != null && pmm.length == 8) ? pmm : DEFAULT_FELICA_PMM;
        byte[] out = new byte[28];
        int p = 0;
        out[p++] = 3;
        out[p++] = (byte) PMID_NFCC_CONFIG_CONTROL;
        out[p++] = 1;
        out[p++] = 0x00;

        out[p++] = (byte) (PMID_LF_T3T_ID1 + slot);
        out[p++] = 18;
        out[p++] = sc[0];
        out[p++] = sc[1];
        System.arraycopy(idm, 0, out, p, 8);
        p += 8;
        System.arraycopy(pm, 0, out, p, 8);
        p += 8;

        int mask = 1 << slot;
        out[p++] = (byte) PMID_LF_T3T_FLAGS;
        out[p++] = 2;
        out[p++] = (byte) (mask & 0xFF);
        out[p] = (byte) ((mask >>> 8) & 0xFF);
        return out;
    }

    public static byte[] encodeListenFResetConfig() {
        return new byte[]{1, (byte) PMID_LF_T3T_FLAGS, 2, 0x00, 0x00};
    }

    public static byte[] encodeMfcVerifyInfo(int sector, boolean isKeyB) {
        return new byte[]{0x01, (byte) ((sector & 0x7F) | (isKeyB ? 0x80 : 0x00))};
    }

    public static byte[] encodeMfcVerifyKeys(byte[][] keys) {
        if (keys == null || keys.length == 0 || keys.length > MFC_VERIFY_MAX_KEYS) {
            throw new IllegalArgumentException("Key batch must have 1..40 keys");
        }
        byte[] out = new byte[1 + keys.length * 6];
        out[0] = 0x02;
        for (int i = 0; i < keys.length; i++) {
            System.arraycopy(keys[i], 0, out, 1 + i * 6, 6);
        }
        return out;
    }
}
