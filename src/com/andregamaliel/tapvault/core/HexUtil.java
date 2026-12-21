/*
 * SPDX-FileCopyrightText: The Yasvara Project / TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.core;

public final class HexUtil {
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private HexUtil() {}

    /** IEEE 802.3 CRC-32 (polynomial 0xEDB88320, reflected). */
    public static int crc32Ieee(byte[] data, int off, int len) {
        int crc = 0xFFFFFFFF;
        for (int i = off; i < off + len; i++) {
            crc ^= (data[i] & 0xFF);
            for (int bit = 0; bit < 8; bit++) {
                if ((crc & 1) != 0) {
                    crc = (crc >>> 1) ^ 0xEDB88320;
                } else {
                    crc >>>= 1;
                }
            }
        }
        return ~crc;
    }

    /** ISO 14443-3A 4-byte UID Block Check Character (XOR of all 4 UID bytes). */
    public static byte bccUid4(byte[] uid, int off) {
        return (byte) ((uid[off] ^ uid[off + 1] ^ uid[off + 2] ^ uid[off + 3]) & 0xFF);
    }

    /** Decodes hex string ignoring ASCII whitespace, ':', and '-'. Returns null on error. */
    public static byte[] decode(String input) {
        if (input == null) return null;
        byte[] tmp = new byte[input.length() / 2 + 1];
        int n = 0;
        int hi = -1;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':' || c == '-') {
                continue;
            }
            int nib;
            if (c >= '0' && c <= '9') nib = c - '0';
            else if (c >= 'a' && c <= 'f') nib = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') nib = c - 'A' + 10;
            else return null;
            if (hi < 0) {
                hi = nib;
            } else {
                tmp[n++] = (byte) ((hi << 4) | nib);
                hi = -1;
            }
        }
        if (hi >= 0) return null;
        byte[] out = new byte[n];
        System.arraycopy(tmp, 0, out, 0, n);
        return out;
    }

    public static String encode(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int b = bytes[i] & 0xFF;
            out[i * 2] = HEX[b >>> 4];
            out[i * 2 + 1] = HEX[b & 0x0F];
        }
        return new String(out);
    }

    public static String encodeColon(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 3 - 1);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(':');
            int b = bytes[i] & 0xFF;
            sb.append(HEX[b >>> 4]).append(HEX[b & 0x0F]);
        }
        return sb.toString();
    }

    public static String encodeSpaced(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 3 - 1);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(' ');
            int b = bytes[i] & 0xFF;
            sb.append(HEX[b >>> 4]).append(HEX[b & 0x0F]);
        }
        return sb.toString();
    }
}
