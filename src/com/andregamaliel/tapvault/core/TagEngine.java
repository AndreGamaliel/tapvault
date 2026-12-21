/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Card classifier, .mct/.nfc/.bin dump codecs, Indonesian e-Money read-only decoders,
 * and multi-tech physical card writer frame builders with anti-brick safety guards
 * (ported from Yasvara Tempel tag.rs).
 */
public final class TagEngine {
    public static final int TECH_NFC_A = 1 << 0;
    public static final int TECH_NFC_B = 1 << 1;
    public static final int TECH_NFC_F = 1 << 2;
    public static final int TECH_NFC_V = 1 << 3;
    public static final int TECH_ISO_DEP = 1 << 4;
    public static final int TECH_MIFARE_CLASSIC = 1 << 5;
    public static final int TECH_MIFARE_ULTRALIGHT = 1 << 6;
    public static final int TECH_NDEF = 1 << 7;

    public static final byte[][] DEFAULT_MFC_KEYS = new byte[][]{
            hex6("FFFFFFFFFFFF"), hex6("A0A1A2A3A4A5"), hex6("D3F7D3F7D3F7"), hex6("000000000000"),
            hex6("B0B1B2B3B4B5"), hex6("4D3A99C351DD"), hex6("1A982C7E459A"), hex6("AABBCCDDEEFF"),
            hex6("714C5C886E97"), hex6("587EE5F9350F"), hex6("A0478CC39091"), hex6("533CB6C723F6"),
            hex6("8FD0A4F256E9"), hex6("010203040506"), hex6("123456789ABC"), hex6("A0B0C0D0E0F0"),
            hex6("A1B1C1D1E1F1"), hex6("26973EA74321"), hex6("EE0042F88840")
    };

    private static byte[] hex6(String s) {
        return HexUtil.decode(s);
    }

    public enum CardPreset {
        UNKNOWN("Unknown NFC"),
        MIFARE_CLASSIC_1K("MIFARE Classic 1K"),
        MIFARE_CLASSIC_4K("MIFARE Classic 4K"),
        ULTRALIGHT_NTAG("NTAG / Ultralight"),
        DESFIRE_OR_TYPE4A("DESFire / ISO-DEP 4A"),
        FELICA("FeliCa (NFC-F)"),
        ISO_14443_B("ISO 14443-B"),
        ISO_15693_V("ISO 15693 (NFC-V)"),
        EMV_OR_EMONEY("EMV / Indonesian e-Money");

        public final String label;
        CardPreset(String label) { this.label = label; }
    }

    public enum EmulationVerdict {
        UID_ONLY_READY("Phone can emulate UID + ATQA + SAK live"),
        TYPE4_HCE_READY("Phone can emulate static UID + Type-4A HCE"),
        FELICA_READY("Phone can emulate FeliCa IDm + PMm + System Code live"),
        TYPE_B_READY("Phone can emulate ISO 14443-B PUPI + AppData live"),
        MIFARE_ENCRYPTED_NEEDS_MAGIC("Encrypted sectors: UID-only on phone; use Gen2/3/4 Magic Card for full clone"),
        EMV_OR_EMONEY_UID_ONLY("Purse protected: read-only balance + UID-only door clone"),
        NTAG_UID_ONLY_OR_WRITE("Phone emulates 7B UID; write physical NTAG for full memory clone"),
        NFC_V_WRITE_ONLY("No Listen-V on NFCC; read & physical NFC-V block write supported");

        public final String summary;
        EmulationVerdict(String summary) { this.summary = summary; }
    }

    public static final class CardAnalysis {
        public final CardPreset preset;
        public final EmulationVerdict verdict;
        public final boolean canEmulateOnPhone;
        public final boolean canWritePhysical;
        public final int encryptedSectors;
        public final int totalSectors;

        public CardAnalysis(CardPreset preset, EmulationVerdict verdict, boolean canEmulateOnPhone,
                            boolean canWritePhysical, int encryptedSectors, int totalSectors) {
            this.preset = preset;
            this.verdict = verdict;
            this.canEmulateOnPhone = canEmulateOnPhone;
            this.canWritePhysical = canWritePhysical;
            this.encryptedSectors = encryptedSectors;
            this.totalSectors = totalSectors;
        }
    }

    public static CardAnalysis classifyTag(int techMask, int uidLen, int sak, boolean hasNdef,
                                           boolean isEmvOrEmoney, int totalSectors, int readableSectors) {
        if ((techMask & TECH_NFC_V) != 0) {
            return new CardAnalysis(CardPreset.ISO_15693_V, EmulationVerdict.NFC_V_WRITE_ONLY, false, true, 0, 0);
        }
        if ((techMask & TECH_NFC_F) != 0) {
            return new CardAnalysis(CardPreset.FELICA, EmulationVerdict.FELICA_READY, true, true, 0, 0);
        }
        if ((techMask & TECH_NFC_B) != 0) {
            return new CardAnalysis(
                    isEmvOrEmoney ? CardPreset.EMV_OR_EMONEY : CardPreset.ISO_14443_B,
                    isEmvOrEmoney ? EmulationVerdict.EMV_OR_EMONEY_UID_ONLY : EmulationVerdict.TYPE_B_READY,
                    uidLen == 4, false, 0, 0);
        }
        if (isEmvOrEmoney) {
            return new CardAnalysis(CardPreset.EMV_OR_EMONEY, EmulationVerdict.EMV_OR_EMONEY_UID_ONLY,
                    uidLen == 4 || uidLen == 7 || uidLen == 10, false, 0, 0);
        }
        if ((techMask & TECH_MIFARE_CLASSIC) != 0 || sak == 0x08 || sak == 0x09 || sak == 0x18 || sak == 0x28 || sak == 0x38 || sak == 0x88) {
            CardPreset p = (sak == 0x18 || sak == 0x38 || totalSectors > 16)
                    ? CardPreset.MIFARE_CLASSIC_4K : CardPreset.MIFARE_CLASSIC_1K;
            int enc = Math.max(0, totalSectors - readableSectors);
            EmulationVerdict v = enc > 0 ? EmulationVerdict.MIFARE_ENCRYPTED_NEEDS_MAGIC : EmulationVerdict.UID_ONLY_READY;
            return new CardAnalysis(p, v, uidLen == 4 || uidLen == 7 || uidLen == 10, true, enc, totalSectors);
        }
        if ((techMask & TECH_ISO_DEP) != 0 || (sak & 0x20) != 0) {
            return new CardAnalysis(CardPreset.DESFIRE_OR_TYPE4A, EmulationVerdict.TYPE4_HCE_READY,
                    uidLen == 4 || uidLen == 7 || uidLen == 10, true, 0, 0);
        }
        if ((techMask & TECH_MIFARE_ULTRALIGHT) != 0 || sak == 0x00) {
            return new CardAnalysis(CardPreset.ULTRALIGHT_NTAG,
                    hasNdef ? EmulationVerdict.TYPE4_HCE_READY : EmulationVerdict.NTAG_UID_ONLY_OR_WRITE,
                    uidLen == 4 || uidLen == 7 || uidLen == 10, true, 0, 0);
        }
        return new CardAnalysis(CardPreset.UNKNOWN, EmulationVerdict.UID_ONLY_READY,
                uidLen == 4 || uidLen == 7 || uidLen == 10, false, 0, 0);
    }

    // ---- MIFARE Classic Block 0 & Anti-Brick Access Bits ----

    public static byte[] buildMfcBlock0(byte[] uid, byte sak, byte[] atqa, byte[] mfgTail) {
        byte[] blk = new byte[16];
        if (uid.length == 4) {
            System.arraycopy(uid, 0, blk, 0, 4);
            blk[4] = HexUtil.bccUid4(uid, 0);
            blk[5] = sak;
            blk[6] = atqa != null && atqa.length >= 2 ? atqa[0] : 0x04;
            blk[7] = atqa != null && atqa.length >= 2 ? atqa[1] : 0x00;
            if (mfgTail != null) {
                System.arraycopy(mfgTail, 0, blk, 8, Math.min(8, mfgTail.length));
            } else {
                byte[] def = new byte[]{(byte) 0x88, 0x04, 0x00, (byte) 0xC8, 0x00, 0x00, 0x20, 0x00};
                System.arraycopy(def, 0, blk, 8, 8);
            }
            return blk;
        } else if (uid.length == 7) {
            System.arraycopy(uid, 0, blk, 0, 7);
            if (mfgTail != null) {
                System.arraycopy(mfgTail, 0, blk, 7, Math.min(9, mfgTail.length));
            }
            return blk;
        }
        throw new IllegalArgumentException("UID must be 4 or 7 bytes");
    }

    /** Anti-brick validator for MIFARE Classic 3-byte sector trailer access bits (bytes 6,7,8). */
    public static boolean validateMfcAccessBits(byte b6, byte b7, byte b8) {
        int c1Inv = b6 & 0x0F;
        int c2Inv = (b6 >>> 4) & 0x0F;
        int c3Inv = b7 & 0x0F;
        int c1 = (b7 >>> 4) & 0x0F;
        int c2 = b8 & 0x0F;
        int c3 = (b8 >>> 4) & 0x0F;
        return ((c1 ^ c1Inv) == 0x0F) && ((c2 ^ c2Inv) == 0x0F) && ((c3 ^ c3Inv) == 0x0F);
    }

    public static boolean isMfcTrailerBlock(int block) {
        if (block < 128) return (block & 3) == 3;
        return ((block - 128) & 15) == 15;
    }

    // ---- Gen3 / Gen4 Magic Card Frame Builders ----

    public static byte[] buildGen3WriteBlock0(byte[] block0) {
        if (block0 == null || block0.length != 16) throw new IllegalArgumentException("Block 0 must be 16 bytes");
        byte[] out = new byte[21];
        out[0] = (byte) 0x90; out[1] = (byte) 0xF0; out[2] = (byte) 0xCC; out[3] = (byte) 0xCC; out[4] = 0x10;
        System.arraycopy(block0, 0, out, 5, 16);
        return out;
    }

    public static byte[] buildGen3WriteUid7(byte[] uid7) {
        if (uid7 == null || uid7.length != 7) throw new IllegalArgumentException("UID must be 7 bytes");
        byte[] out = new byte[12];
        out[0] = (byte) 0x90; out[1] = (byte) 0xFB; out[2] = (byte) 0xCC; out[3] = (byte) 0xCC; out[4] = 0x07;
        System.arraycopy(uid7, 0, out, 5, 7);
        return out;
    }

    public static byte[] buildGen4GetConfig(byte[] pwd4) {
        return new byte[]{(byte) 0xCF, pwd4[0], pwd4[1], pwd4[2], pwd4[3], (byte) 0xC6};
    }

    public static byte[] buildGen4ReadBlock(byte[] pwd4, int block) {
        return new byte[]{(byte) 0xCF, pwd4[0], pwd4[1], pwd4[2], pwd4[3], (byte) 0xCE, (byte) block};
    }

    public static byte[] buildGen4WriteBlock(byte[] pwd4, int block, byte[] data16, boolean checkTrailer) {
        if (data16 == null || data16.length != 16) throw new IllegalArgumentException("Block must be 16 bytes");
        if (checkTrailer && isMfcTrailerBlock(block)) {
            if (!validateMfcAccessBits(data16[6], data16[7], data16[8])) {
                throw new IllegalArgumentException("Anti-brick guard: invalid MIFARE access bits in trailer block " + block);
            }
        }
        byte[] out = new byte[23];
        out[0] = (byte) 0xCF;
        System.arraycopy(pwd4, 0, out, 1, 4);
        out[5] = (byte) 0xCD;
        out[6] = (byte) block;
        System.arraycopy(data16, 0, out, 7, 16);
        return out;
    }

    public static byte[] buildGen4SetConfig(byte[] pwd4, int mode, int uidLen, byte[] atqa, byte sak,
                                            boolean enableGen2Write, int shadowMode) {
        int uidCode = uidLen == 4 ? 0 : (uidLen == 7 ? 1 : (uidLen == 10 ? 2 : -1));
        if (uidCode < 0) throw new IllegalArgumentException("UID length must be 4, 7, or 10");
        byte[] out = new byte[34];
        out[0] = (byte) 0xCF;
        System.arraycopy(pwd4, 0, out, 1, 4);
        out[5] = (byte) 0xF0;
        out[6] = (byte) mode;
        out[7] = 0x00;
        out[8] = (byte) (enableGen2Write ? 0x02 : 0x01);
        out[9] = (byte) uidCode;
        out[10] = 0x00;
        out[11] = sak;
        out[12] = atqa[0];
        out[13] = atqa[1];
        out[14] = (byte) Math.min(2, Math.max(0, shadowMode));
        return out;
    }

    // ---- NTAG / Ultralight Writer + Anti-Brick ----

    public enum NtagVariant {
        ULTRALIGHT(16, 4, 15),
        ULTRALIGHT_C(48, 4, 39),
        NTAG213(45, 4, 39),
        NTAG215(135, 4, 129),
        NTAG216(231, 4, 225);

        public final int totalPages;
        public final int firstUserPage;
        public final int lastUserPage;

        NtagVariant(int totalPages, int firstUserPage, int lastUserPage) {
            this.totalPages = totalPages;
            this.firstUserPage = firstUserPage;
            this.lastUserPage = lastUserPage;
        }

        public boolean isProtectedPage(int page) {
            return page < firstUserPage || page > lastUserPage;
        }

        public static NtagVariant fromGetVersion(byte[] resp) {
            if (resp == null || resp.length < 7 || resp[1] != 0x04) return null;
            switch (resp[6] & 0xFF) {
                case 0x0F: return NTAG213;
                case 0x11: return NTAG215;
                case 0x13: return NTAG216;
                default: return null;
            }
        }
    }

    public static byte[] buildNtagWritePage(NtagVariant v, int page, byte[] data4, boolean allowProtected) {
        if (page < 0 || page >= v.totalPages) throw new IllegalArgumentException("Page out of range: " + page);
        if (!allowProtected && v.isProtectedPage(page)) {
            throw new IllegalArgumentException("Anti-brick guard: blocked write to protected/lock/CFG page " + page);
        }
        return new byte[]{(byte) 0xA2, (byte) page, data4[0], data4[1], data4[2], data4[3]};
    }

    public static List<byte[]> buildNtagNdefPages(NtagVariant v, byte[] ndefMsg) {
        int maxBytes = (v.lastUserPage - v.firstUserPage + 1) * 4;
        int hdrLen = ndefMsg.length < 0xFF ? 2 : 4;
        int total = hdrLen + ndefMsg.length + 1;
        if (total > maxBytes) throw new IllegalArgumentException("NDEF exceeds tag capacity (" + maxBytes + "B)");
        int padded = (total + 3) & ~3;
        byte[] stream = new byte[padded];
        stream[0] = 0x03;
        if (ndefMsg.length < 0xFF) {
            stream[1] = (byte) ndefMsg.length;
            System.arraycopy(ndefMsg, 0, stream, 2, ndefMsg.length);
            stream[2 + ndefMsg.length] = (byte) 0xFE;
        } else {
            stream[1] = (byte) 0xFF;
            stream[2] = (byte) ((ndefMsg.length >>> 8) & 0xFF);
            stream[3] = (byte) (ndefMsg.length & 0xFF);
            System.arraycopy(ndefMsg, 0, stream, 4, ndefMsg.length);
            stream[4 + ndefMsg.length] = (byte) 0xFE;
        }
        List<byte[]> pages = new ArrayList<>(padded / 4);
        for (int i = 0; i < padded; i += 4) {
            int pg = v.firstUserPage + (i / 4);
            pages.add(new byte[]{(byte) pg, stream[i], stream[i + 1], stream[i + 2], stream[i + 3]});
        }
        return pages;
    }

    // ---- NFC-V & FeliCa Lite-S ----

    public static byte[] buildNfcVReadBlock(byte[] uid8, int block) {
        byte[] f = new byte[11];
        f[0] = 0x22; f[1] = 0x20;
        System.arraycopy(uid8, 0, f, 2, 8);
        f[10] = (byte) block;
        return f;
    }

    public static byte[] buildNfcVWriteBlock(byte[] uid8, int block, byte[] data) {
        if (data == null || (data.length != 4 && data.length != 8)) {
            throw new IllegalArgumentException("NFC-V block must be 4 or 8 bytes");
        }
        byte[] f = new byte[11 + data.length];
        f[0] = 0x22; f[1] = 0x21;
        System.arraycopy(uid8, 0, f, 2, 8);
        f[10] = (byte) block;
        System.arraycopy(data, 0, f, 11, data.length);
        return f;
    }

    public static byte[] buildFelicaReadBlock(byte[] idm8, int blockNum) {
        byte[] f = new byte[16];
        f[0] = 16; f[1] = 0x06;
        System.arraycopy(idm8, 0, f, 2, 8);
        f[10] = 1; f[11] = 0x0B; f[12] = 0x00; f[13] = 1; f[14] = (byte) 0x80; f[15] = (byte) blockNum;
        return f;
    }

    public static byte[] buildFelicaWriteBlock(byte[] idm8, int blockNum, byte[] data16) {
        byte[] f = new byte[32];
        f[0] = 32; f[1] = 0x08;
        System.arraycopy(idm8, 0, f, 2, 8);
        f[10] = 1; f[11] = 0x09; f[12] = 0x00; f[13] = 1; f[14] = (byte) 0x80; f[15] = (byte) blockNum;
        System.arraycopy(data16, 0, f, 16, 16);
        return f;
    }

    // ---- Dump Codecs (.mct / .nfc / .bin) ----

    public static final class ParsedCardDump {
        public int tech = 1; // 1=NFC-A, 2=NFC-B, 3=NFC-F, 4=NFC-V
        public byte[] uid = new byte[0];
        public byte[] atqa = new byte[]{0x04, 0x00};
        public byte sak = 0x08;
        public byte[] ats = new byte[0];
        public byte[] systemCode = new byte[2];
        public byte[] pmm = new byte[8];
        public List<byte[]> mfcBlocks = new ArrayList<>();
        public List<byte[]> ntagPages = new ArrayList<>();
    }

    public static ParsedCardDump parseMct(String text) {
        int curSec = -1;
        List<int[]> secOrder = new ArrayList<>();
        List<List<byte[]>> secBlocks = new ArrayList<>();
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("+Sector:")) {
                curSec = Integer.parseInt(line.substring(8).trim());
                if (curSec < 0 || curSec >= 40) throw new IllegalArgumentException("Invalid sector " + curSec);
                secOrder.add(new int[]{curSec});
                secBlocks.add(new ArrayList<>());
                continue;
            }
            if (curSec >= 0 && line.length() == 32) {
                String clean = line.replace('-', '0');
                byte[] blk = HexUtil.decode(clean);
                if (blk == null || blk.length != 16) throw new IllegalArgumentException("Bad hex in sector " + curSec);
                secBlocks.get(secBlocks.size() - 1).add(blk);
            }
        }
        if (secOrder.isEmpty()) throw new IllegalArgumentException("No +Sector sections found in .mct");
        int maxSec = 0;
        for (int[] s : secOrder) if (s[0] > maxSec) maxSec = s[0];
        int totalBlocks = maxSec >= 16 ? 256 : 64;
        List<byte[]> dense = new ArrayList<>(totalBlocks);
        for (int i = 0; i < totalBlocks; i++) dense.add(new byte[16]);
        for (int idx = 0; idx < secOrder.size(); idx++) {
            int sec = secOrder.get(idx)[0];
            int base = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
            List<byte[]> blks = secBlocks.get(idx);
            for (int i = 0; i < blks.size() && base + i < totalBlocks; i++) {
                dense.set(base + i, blks.get(i));
            }
        }
        ParsedCardDump d = new ParsedCardDump();
        d.tech = 1;
        d.mfcBlocks = dense;
        byte[] b0 = dense.get(0);
        if (HexUtil.bccUid4(b0, 0) == b0[4]) {
            d.uid = Arrays.copyOfRange(b0, 0, 4);
            d.sak = b0[5];
            d.atqa = new byte[]{b0[6], b0[7]};
        } else {
            d.uid = Arrays.copyOfRange(b0, 0, 7);
            d.sak = (byte) (totalBlocks == 256 ? 0x18 : 0x08);
            d.atqa = new byte[]{0x44, 0x00};
        }
        return d;
    }

    public static String exportMct(List<byte[]> blocks) {
        int sectors = blocks.size() > 64 ? 40 : blocks.size() / 4;
        StringBuilder sb = new StringBuilder(blocks.size() * 34 + sectors * 14);
        for (int sec = 0; sec < sectors; sec++) {
            int base = sec < 32 ? sec * 4 : 128 + (sec - 32) * 16;
            int count = sec < 32 ? 4 : 16;
            if (base >= blocks.size()) break;
            sb.append("+Sector: ").append(sec).append('\n');
            for (int i = 0; i < count && base + i < blocks.size(); i++) {
                sb.append(HexUtil.encode(blocks.get(base + i))).append('\n');
            }
        }
        return sb.toString();
    }

    public static ParsedCardDump parseFlipperNfc(String text) {
        ParsedCardDump d = new ParsedCardDump();
        int maxBlk = -1;
        int maxPg = -1;
        List<int[]> blkIdx = new ArrayList<>();
        List<byte[]> blkData = new ArrayList<>();
        List<int[]> pgIdx = new ArrayList<>();
        List<byte[]> pgData = new ArrayList<>();

        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int colon = line.indexOf(':');
            if (colon < 0) continue;
            String k = line.substring(0, colon).trim();
            String v = line.substring(colon + 1).trim();
            if ("Device type".equals(k)) {
                if (v.contains("FeliCa")) d.tech = 3;
                else if (v.contains("14443-3B") || v.contains("14443-4B")) d.tech = 2;
                else if (v.contains("15693")) d.tech = 4;
            } else if ("UID".equals(k) || "IDm".equals(k) || "PUPI".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null) d.uid = b;
            } else if ("ATQA".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null && b.length == 2) {
                    if (b[0] == 0x00 && (b[1] & 0x1F) != 0) d.atqa = new byte[]{b[1], b[0]};
                    else d.atqa = new byte[]{b[0], b[1]};
                }
            } else if ("SAK".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null && b.length == 1) d.sak = b[0];
            } else if ("ATS".equals(k) || "Historical bytes".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null) d.ats = b;
            } else if ("PMm".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null && b.length == 8) d.pmm = b;
            } else if ("System code".equals(k)) {
                byte[] b = HexUtil.decode(v);
                if (b != null && b.length == 2) d.systemCode = b;
            } else if (k.startsWith("Block ")) {
                try {
                    int idx = Integer.parseInt(k.substring(6).trim());
                    byte[] b = HexUtil.decode(v.replace('?', '0'));
                    if (b != null && b.length == 16) {
                        blkIdx.add(new int[]{idx});
                        blkData.add(b);
                        if (idx > maxBlk) maxBlk = idx;
                    }
                } catch (NumberFormatException ignored) {}
            } else if (k.startsWith("Page ")) {
                try {
                    int idx = Integer.parseInt(k.substring(5).trim());
                    byte[] b = HexUtil.decode(v);
                    if (b != null && b.length == 4) {
                        pgIdx.add(new int[]{idx});
                        pgData.add(b);
                        if (idx > maxPg) maxPg = idx;
                    }
                } catch (NumberFormatException ignored) {}
            }
        }
        if (d.uid.length == 0) throw new IllegalArgumentException("No UID/IDm/PUPI found in .nfc file");
        if (maxBlk >= 0) {
            for (int i = 0; i <= maxBlk; i++) d.mfcBlocks.add(new byte[16]);
            for (int i = 0; i < blkIdx.size(); i++) d.mfcBlocks.set(blkIdx.get(i)[0], blkData.get(i));
        }
        if (maxPg >= 0) {
            for (int i = 0; i <= maxPg; i++) d.ntagPages.add(new byte[4]);
            for (int i = 0; i < pgIdx.size(); i++) d.ntagPages.set(pgIdx.get(i)[0], pgData.get(i));
        }
        return d;
    }

    public static String exportFlipperNfc(ParsedCardDump d) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("Filetype: Flipper NFC device\nVersion: 4\nDevice type: ");
        if (d.tech == 2) sb.append("ISO14443-3B");
        else if (d.tech == 3) sb.append("FeliCa");
        else if (d.tech == 4) sb.append("ISO15693");
        else if (!d.mfcBlocks.isEmpty()) sb.append("Mifare Classic");
        else if (!d.ntagPages.isEmpty()) sb.append("NTAG/Ultralight");
        else sb.append("ISO14443-3A");
        sb.append('\n');

        sb.append(d.tech == 2 ? "PUPI: " : (d.tech == 3 ? "IDm: " : "UID: "))
                .append(HexUtil.encodeSpaced(d.uid)).append('\n');
        if (d.tech == 1) {
            sb.append("ATQA: ").append(HexUtil.encodeSpaced(new byte[]{d.atqa[1], d.atqa[0]})).append('\n');
            sb.append("SAK: ").append(HexUtil.encode(new byte[]{d.sak})).append('\n');
        } else if (d.tech == 3) {
            sb.append("PMm: ").append(HexUtil.encodeSpaced(d.pmm)).append('\n');
            sb.append("System code: ").append(HexUtil.encodeSpaced(d.systemCode)).append('\n');
        }
        for (int i = 0; i < d.mfcBlocks.size(); i++) {
            sb.append("Block ").append(i).append(": ").append(HexUtil.encodeSpaced(d.mfcBlocks.get(i))).append('\n');
        }
        for (int i = 0; i < d.ntagPages.size(); i++) {
            sb.append("Page ").append(i).append(": ").append(HexUtil.encodeSpaced(d.ntagPages.get(i))).append('\n');
        }
        return sb.toString();
    }

    public static ParsedCardDump parseRawBin(byte[] data) {
        if (data == null) throw new IllegalArgumentException("Empty binary dump");
        ParsedCardDump d = new ParsedCardDump();
        d.tech = 1;
        if (data.length == 1024 || data.length == 4096) {
            for (int i = 0; i < data.length; i += 16) {
                d.mfcBlocks.add(Arrays.copyOfRange(data, i, i + 16));
            }
            byte[] b0 = d.mfcBlocks.get(0);
            if (HexUtil.bccUid4(b0, 0) == b0[4]) {
                d.uid = Arrays.copyOfRange(b0, 0, 4);
                d.sak = b0[5];
                d.atqa = new byte[]{b0[6], b0[7]};
            } else {
                d.uid = Arrays.copyOfRange(b0, 0, 7);
                d.sak = (byte) (data.length == 4096 ? 0x18 : 0x08);
                d.atqa = new byte[]{0x44, 0x00};
            }
            return d;
        } else if (data.length == 64 || data.length == 180 || data.length == 192 || data.length == 540 || data.length == 924) {
            for (int i = 0; i < data.length; i += 4) {
                d.ntagPages.add(Arrays.copyOfRange(data, i, i + 4));
            }
            byte[] uid = new byte[7];
            System.arraycopy(d.ntagPages.get(0), 0, uid, 0, 3);
            System.arraycopy(d.ntagPages.get(1), 0, uid, 3, 4);
            d.uid = uid;
            d.atqa = new byte[]{0x44, 0x00};
            d.sak = 0x00;
            return d;
        }
        throw new IllegalArgumentException("Unsupported binary dump size: " + data.length + " bytes");
    }

    // ---- Indonesian e-Money Read-Only Inspector ----

    public enum EMoneyIssuer {
        UNKNOWN("Unknown"),
        MANDIRI_EMONEY("Mandiri e-Money"),
        BCA_FLAZZ("BCA Flazz"),
        BNI_TAPCASH("BNI TapCash"),
        BRI_BRIZZI("BRI Brizzi");

        public final String displayName;
        EMoneyIssuer(String displayName) { this.displayName = displayName; }
    }

    public static final class EMoneyInfo {
        public final EMoneyIssuer issuer;
        public final String cardNumber;
        public final long balanceIdr;

        public EMoneyInfo(EMoneyIssuer issuer, String cardNumber, long balanceIdr) {
            this.issuer = issuer;
            this.cardNumber = cardNumber;
            this.balanceIdr = balanceIdr;
        }
    }

    public static final byte[] APDU_MANDIRI_SELECT = HexUtil.decode("00A40400080000000000000001");
    public static final byte[] APDU_MANDIRI_CARD_INFO = HexUtil.decode("00B300003F");
    public static final byte[] APDU_MANDIRI_BALANCE = HexUtil.decode("00B500000A");

    public static final byte[] APDU_FLAZZ_SELECT = HexUtil.decode("00A404000BA0000000180F0000018001");
    public static final byte[] APDU_FLAZZ_BALANCE = HexUtil.decode("803200030400000000");

    public static final byte[] APDU_TAPCASH_SELECT = HexUtil.decode("00A4040008A000424E49100001");
    public static final byte[] APDU_TAPCASH_BALANCE = HexUtil.decode("9032030000");

    public static final byte[] APDU_BRIZZI_SELECT = HexUtil.decode("905A00000301000000");
    public static final byte[] APDU_BRIZZI_CARD_INFO = HexUtil.decode("90BD0000070000000017000000");
    public static final byte[] APDU_BRIZZI_BALANCE_FILE01 = HexUtil.decode("90BD0000070100000004000000");
    public static final byte[] APDU_BRIZZI_BALANCE_VALUE03 = HexUtil.decode("906C0000010300");

    public static boolean isSwOk(byte[] resp) {
        if (resp == null || resp.length < 2) return false;
        int sw1 = resp[resp.length - 2] & 0xFF;
        int sw2 = resp[resp.length - 1] & 0xFF;
        return (sw1 == 0x90 || sw1 == 0x91) && sw2 == 0x00;
    }

    private static String bcdDigits(byte[] data, int off, int len) {
        StringBuilder sb = new StringBuilder(len * 2);
        for (int i = off; i < off + len && i < data.length; i++) {
            int b = data[i] & 0xFF;
            int hi = (b >>> 4) & 0x0F;
            int lo = b & 0x0F;
            if (hi <= 9) sb.append((char) ('0' + hi));
            if (lo <= 9) sb.append((char) ('0' + lo));
        }
        return sb.toString();
    }

    private static long u32Be(byte[] b, int off) {
        return (((long) (b[off] & 0xFF)) << 24)
                | (((long) (b[off + 1] & 0xFF)) << 16)
                | (((long) (b[off + 2] & 0xFF)) << 8)
                | ((long) (b[off + 3] & 0xFF));
    }

    private static long u32Le(byte[] b, int off) {
        return ((long) (b[off] & 0xFF))
                | (((long) (b[off + 1] & 0xFF)) << 8)
                | (((long) (b[off + 2] & 0xFF)) << 16)
                | (((long) (b[off + 3] & 0xFF)) << 24);
    }

    public static EMoneyInfo decodeEmoney(EMoneyIssuer issuer, byte[] infoResp, byte[] balResp) {
        if (!isSwOk(balResp)) return null;
        int balLen = balResp.length - 2;
        switch (issuer) {
            case MANDIRI_EMONEY: {
                if (balLen < 4) return null;
                long bal = u32Le(balResp, 0);
                String num = (isSwOk(infoResp) && infoResp.length >= 10) ? bcdDigits(infoResp, 0, 8) : "";
                return new EMoneyInfo(issuer, num, bal);
            }
            case BCA_FLAZZ: {
                if (balLen < 3) return null;
                long bal = balLen >= 4 ? u32Be(balResp, 0)
                        : (((long) (balResp[0] & 0xFF) << 16) | ((long) (balResp[1] & 0xFF) << 8) | (balResp[2] & 0xFF));
                String num = (isSwOk(infoResp) && infoResp.length >= 10) ? bcdDigits(infoResp, 0, 8) : "";
                return new EMoneyInfo(issuer, num, bal);
            }
            case BNI_TAPCASH: {
                if (balLen < 3) return null;
                long bal;
                if (balLen >= 6) {
                    bal = ((long) (balResp[2] & 0xFF) << 16) | ((long) (balResp[3] & 0xFF) << 8) | (balResp[4] & 0xFF);
                } else if (balLen >= 4) {
                    bal = u32Be(balResp, 0);
                } else {
                    bal = ((long) (balResp[0] & 0xFF) << 16) | ((long) (balResp[1] & 0xFF) << 8) | (balResp[2] & 0xFF);
                }
                String num = (isSwOk(infoResp) && infoResp.length >= 10) ? bcdDigits(infoResp, 0, 8) : "";
                return new EMoneyInfo(issuer, num, bal);
            }
            case BRI_BRIZZI: {
                if (balLen < 4) return null;
                long be = u32Be(balResp, 0);
                long le = u32Le(balResp, 0);
                long bal = (be <= 20_000_000L) ? be : (le <= 20_000_000L ? le : be);
                String num = (isSwOk(infoResp) && infoResp.length >= 13) ? bcdDigits(infoResp, 3, 8) : "";
                return new EMoneyInfo(issuer, num, bal);
            }
            default:
                return null;
        }
    }
}
