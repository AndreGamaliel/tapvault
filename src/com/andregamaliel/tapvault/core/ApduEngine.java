/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Type-4A NDEF & scripted ISO-DEP HCE responder plus NDEF message builders
 * (ported from Yasvara Tempel apdu.rs).
 */
public final class ApduEngine {
    public static final byte[] NDEF_APP_AID = new byte[]{
            (byte) 0xD2, 0x76, 0x00, 0x00, (byte) 0x85, 0x01, 0x01
    };
    public static final String NDEF_APP_AID_HEX = "D2760000850101";

    private static final byte[] CC_FILE_ID = new byte[]{(byte) 0xE1, 0x03};
    private static final byte[] NDEF_FILE_ID = new byte[]{(byte) 0xE1, 0x04};

    public static final byte[] SW_OK = new byte[]{(byte) 0x90, 0x00};
    public static final byte[] SW_FILE_NOT_FOUND = new byte[]{0x6A, (byte) 0x82};
    public static final byte[] SW_WRONG_P1P2 = new byte[]{0x6A, (byte) 0x86};
    public static final byte[] SW_WRONG_LENGTH = new byte[]{0x67, 0x00};
    public static final byte[] SW_SECURITY_NOT_SATISFIED = new byte[]{0x69, (byte) 0x82};
    public static final byte[] SW_INS_NOT_SUPPORTED = new byte[]{0x6D, 0x00};
    public static final byte[] SW_CONDITIONS_NOT_SATISFIED = new byte[]{0x69, (byte) 0x85};

    private static final byte[] CC_FILE = new byte[]{
            0x00, 0x0F,
            0x20,
            0x00, (byte) 0xFF,
            0x00, (byte) 0xFF,
            0x04, 0x06,
            (byte) 0xE1, 0x04,
            0x10, 0x00,
            0x00,
            (byte) 0xFF
    };

    public enum T4tSelection {
        NONE, NDEF_APP, CC_FILE, NDEF_FILE
    }

    public static final class ApduRule {
        public final byte[] matchPrefix;
        public final byte[] response;

        public ApduRule(byte[] matchPrefix, byte[] response) {
            this.matchPrefix = matchPrefix;
            this.response = response;
        }
    }

    public static final class T4tSession {
        public T4tSelection selection = T4tSelection.NONE;

        public void reset() {
            selection = T4tSelection.NONE;
        }

        public byte[] process(byte[] ndefPayload, byte[] apdu) {
            if (apdu == null || apdu.length < 4) return SW_WRONG_LENGTH;
            int cla = apdu[0] & 0xFF;
            int ins = apdu[1] & 0xFF;
            int p1 = apdu[2] & 0xFF;
            int p2 = apdu[3] & 0xFF;
            if ((cla & 0xFC) != 0) return SW_INS_NOT_SUPPORTED;

            if (ins == 0xA4) {
                if (apdu.length < 5) return SW_WRONG_LENGTH;
                int lc = apdu[4] & 0xFF;
                if (apdu.length < 5 + lc) return SW_WRONG_LENGTH;
                byte[] data = Arrays.copyOfRange(apdu, 5, 5 + lc);
                if (p1 == 0x04 && p2 == 0x00) {
                    if (Arrays.equals(data, NDEF_APP_AID)) {
                        selection = T4tSelection.NDEF_APP;
                        return SW_OK;
                    }
                    selection = T4tSelection.NONE;
                    return SW_FILE_NOT_FOUND;
                }
                if (p1 == 0x00 && (p2 == 0x0C || p2 == 0x00)) {
                    if (selection == T4tSelection.NONE) return SW_CONDITIONS_NOT_SATISFIED;
                    if (Arrays.equals(data, CC_FILE_ID)) {
                        selection = T4tSelection.CC_FILE;
                        return SW_OK;
                    }
                    if (Arrays.equals(data, NDEF_FILE_ID)) {
                        selection = T4tSelection.NDEF_FILE;
                        return SW_OK;
                    }
                    return SW_FILE_NOT_FOUND;
                }
                return SW_WRONG_P1P2;
            } else if (ins == 0xB0) {
                if (apdu.length < 5) return SW_WRONG_LENGTH;
                int offset = ((p1 << 8) | p2) & 0x7FFF;
                int rawLe = apdu[4] & 0xFF;
                int reqLen = rawLe == 0 ? 255 : Math.min(rawLe, 255);

                if (selection == T4tSelection.CC_FILE) {
                    if (offset > CC_FILE.length) return SW_WRONG_P1P2;
                    int end = Math.min(offset + reqLen, CC_FILE.length);
                    int n = end - offset;
                    byte[] out = new byte[n + 2];
                    System.arraycopy(CC_FILE, offset, out, 0, n);
                    out[n] = SW_OK[0];
                    out[n + 1] = SW_OK[1];
                    return out;
                }
                if (selection == T4tSelection.NDEF_FILE) {
                    byte[] payload = ndefPayload == null ? new byte[0] : ndefPayload;
                    int nlen = Math.min(payload.length, 4094);
                    int total = 2 + nlen;
                    if (offset > total) return SW_WRONG_P1P2;
                    int end = Math.min(offset + reqLen, total);
                    int n = end - offset;
                    byte[] out = new byte[n + 2];
                    byte h0 = (byte) ((nlen >>> 8) & 0xFF);
                    byte h1 = (byte) (nlen & 0xFF);
                    for (int i = 0; i < n; i++) {
                        int idx = offset + i;
                        out[i] = idx == 0 ? h0 : (idx == 1 ? h1 : payload[idx - 2]);
                    }
                    out[n] = SW_OK[0];
                    out[n + 1] = SW_OK[1];
                    return out;
                }
                return SW_CONDITIONS_NOT_SATISFIED;
            } else if (ins == 0xD6) {
                return SW_SECURITY_NOT_SATISFIED;
            }
            return SW_INS_NOT_SUPPORTED;
        }
    }

    public static byte[] processScript(List<ApduRule> rules, byte[] apdu) {
        if (rules == null || apdu == null) return SW_FILE_NOT_FOUND;
        ApduRule best = null;
        for (ApduRule r : rules) {
            if (r.matchPrefix.length > 0 && startsWith(apdu, r.matchPrefix)) {
                if (best == null || r.matchPrefix.length > best.matchPrefix.length) {
                    best = r;
                }
            }
        }
        if (best != null && best.response.length >= 2) {
            return best.response;
        }
        return SW_FILE_NOT_FOUND;
    }

    private static boolean startsWith(byte[] data, byte[] prefix) {
        if (data.length < prefix.length) return false;
        for (int i = 0; i < prefix.length; i++) {
            if (data[i] != prefix[i]) return false;
        }
        return true;
    }

    /** Parses `REQHEX -> RSPHEX` lines (also accepts `:` or `=` separators). */
    public static List<ApduRule> parseApduRules(String text) {
        List<ApduRule> list = new ArrayList<>();
        if (text == null) return list;
        for (String raw : text.split("\\r?\\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] parts = line.split("->|=>|=", 2);
            if (parts.length != 2) continue;
            byte[] req = HexUtil.decode(parts[0].trim());
            byte[] rsp = HexUtil.decode(parts[1].trim());
            if (req != null && req.length > 0 && rsp != null && rsp.length >= 2) {
                list.add(new ApduRule(req, rsp));
            }
        }
        return list;
    }

    public static List<String> extractSelectAids(List<ApduRule> rules) {
        List<String> aids = new ArrayList<>();
        for (ApduRule r : rules) {
            byte[] p = r.matchPrefix;
            if (p.length >= 10 && p[0] == 0x00 && (p[1] & 0xFF) == 0xA4 && p[2] == 0x04 && p[3] == 0x00) {
                int lc = p[4] & 0xFF;
                if (lc >= 5 && lc <= 16 && p.length >= 5 + lc) {
                    String hex = HexUtil.encode(Arrays.copyOfRange(p, 5, 5 + lc));
                    if (!aids.contains(hex)) aids.add(hex);
                }
            }
        }
        return aids;
    }

    // ---- NDEF encoders ----

    private static final String[] URI_PREFIX_STR = {
            "https://www.", "http://www.", "https://", "http://", "tel:", "mailto:"
    };
    private static final byte[] URI_PREFIX_CODE = {0x02, 0x01, 0x04, 0x03, 0x05, 0x06};

    private static byte[] encodeNdefRecord(int tnf, byte[] rtype, byte[] payload) {
        boolean sr = payload.length <= 255;
        int flags = 0xC0 | (sr ? 0x10 : 0x00) | (tnf & 0x07);
        ByteArrayOutputStream out = new ByteArrayOutputStream(8 + rtype.length + payload.length);
        out.write(flags);
        out.write(rtype.length);
        if (sr) {
            out.write(payload.length);
        } else {
            out.write((payload.length >>> 24) & 0xFF);
            out.write((payload.length >>> 16) & 0xFF);
            out.write((payload.length >>> 8) & 0xFF);
            out.write(payload.length & 0xFF);
        }
        out.write(rtype, 0, rtype.length);
        out.write(payload, 0, payload.length);
        return out.toByteArray();
    }

    public static byte[] encodeNdefUri(String uri) {
        byte code = 0x00;
        String rest = uri == null ? "" : uri;
        for (int i = 0; i < URI_PREFIX_STR.length; i++) {
            if (rest.startsWith(URI_PREFIX_STR[i])) {
                code = URI_PREFIX_CODE[i];
                rest = rest.substring(URI_PREFIX_STR[i].length());
                break;
            }
        }
        byte[] rb = rest.getBytes(StandardCharsets.UTF_8);
        byte[] payload = new byte[1 + rb.length];
        payload[0] = code;
        System.arraycopy(rb, 0, payload, 1, rb.length);
        return encodeNdefRecord(0x01, new byte[]{'U'}, payload);
    }

    public static byte[] encodeNdefText(String lang, String text) {
        byte[] lb = (lang == null ? "en" : lang).getBytes(StandardCharsets.UTF_8);
        int llen = Math.min(lb.length, 63);
        byte[] tb = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        byte[] payload = new byte[1 + llen + tb.length];
        payload[0] = (byte) llen;
        System.arraycopy(lb, 0, payload, 1, llen);
        System.arraycopy(tb, 0, payload, 1 + llen, tb.length);
        return encodeNdefRecord(0x01, new byte[]{'T'}, payload);
    }

    public static byte[] encodeNdefWifi(String ssid, String passphrase, boolean wpa2Personal) {
        ByteArrayOutputStream cred = new ByteArrayOutputStream(96);
        // Network Index = 1
        cred.write(new byte[]{0x10, 0x26, 0x00, 0x01, 0x01}, 0, 5);
        byte[] sb = (ssid == null ? "" : ssid).getBytes(StandardCharsets.UTF_8);
        cred.write(0x10); cred.write(0x45);
        cred.write((sb.length >>> 8) & 0xFF); cred.write(sb.length & 0xFF);
        cred.write(sb, 0, sb.length);

        boolean useWpa2 = wpa2Personal && passphrase != null && !passphrase.isEmpty();
        int auth = useWpa2 ? 0x0020 : 0x0001;
        cred.write(0x10); cred.write(0x03); cred.write(0x00); cred.write(0x02);
        cred.write((auth >>> 8) & 0xFF); cred.write(auth & 0xFF);

        int enc = useWpa2 ? 0x0008 : 0x0001;
        cred.write(0x10); cred.write(0x0F); cred.write(0x00); cred.write(0x02);
        cred.write((enc >>> 8) & 0xFF); cred.write(enc & 0xFF);

        byte[] kb = (passphrase == null ? "" : passphrase).getBytes(StandardCharsets.UTF_8);
        cred.write(0x10); cred.write(0x27);
        cred.write((kb.length >>> 8) & 0xFF); cred.write(kb.length & 0xFF);
        cred.write(kb, 0, kb.length);

        cred.write(new byte[]{0x10, 0x20, 0x00, 0x06, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}, 0, 10);

        byte[] cb = cred.toByteArray();
        ByteArrayOutputStream payload = new ByteArrayOutputStream(4 + cb.length);
        payload.write(0x10); payload.write(0x0E);
        payload.write((cb.length >>> 8) & 0xFF); payload.write(cb.length & 0xFF);
        payload.write(cb, 0, cb.length);
        return encodeNdefRecord(0x02, "application/vnd.wfa.wsc".getBytes(StandardCharsets.US_ASCII), payload.toByteArray());
    }

    public static byte[] encodeNdefVcard(String name, String phone, String email) {
        StringBuilder sb = new StringBuilder();
        sb.append("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:").append(name == null ? "" : name);
        if (phone != null && !phone.isEmpty()) sb.append("\r\nTEL:").append(phone);
        if (email != null && !email.isEmpty()) sb.append("\r\nEMAIL:").append(email);
        sb.append("\r\nEND:VCARD");
        return encodeNdefRecord(0x02, "text/vcard".getBytes(StandardCharsets.US_ASCII),
                sb.toString().getBytes(StandardCharsets.UTF_8));
    }
}
