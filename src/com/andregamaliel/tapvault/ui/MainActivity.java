/*
 * SPDX-FileCopyrightText: TapVault Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.andregamaliel.tapvault.ui;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.cardemulation.CardEmulation;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import com.andregamaliel.tapvault.core.ApduEngine;
import com.andregamaliel.tapvault.core.HexUtil;
import com.andregamaliel.tapvault.core.NciCodec;
import com.andregamaliel.tapvault.core.TagEngine;
import com.andregamaliel.tapvault.core.VaultStore;
import com.andregamaliel.tapvault.hook.NfcBridgeProtocol;
import com.andregamaliel.tapvault.service.NfcHardwareOps;
import com.andregamaliel.tapvault.service.TapVaultHceService;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.NumberFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * TapVault all-in-one NFC UI:
 *  - Tab 0: Vault (visual contactless cards, live NCI 2.0 emulation, import/export)
 *  - Tab 1: Scan & Indonesian e-Money Reader
 *  - Tab 2: Physical Card Writer (Gen2/CUID, Gen3, Gen4 UMC, NTAG, FeliCa, NFC-V)
 *  - Tab 3: HCE (Type-4A NDEF & Scripted APDU) & NFC Bridge Diagnostics
 */
public final class MainActivity extends Activity implements NfcAdapter.ReaderCallback {

    private static final int REQ_IMPORT_DUMP = 1001;

    private static final int BG_ROOT = 0xFF0F1115;
    private static final int BG_SURFACE = 0xFF181C24;
    private static final int BG_SURFACE_ALT = 0xFF202632;
    private static final int TEXT_PRIMARY = 0xFFF2F4F8;
    private static final int TEXT_SECONDARY = 0xFF9AA4B2;
    private static final int ACCENT = 0xFF4F8CFF;
    private static final int OK_GREEN = 0xFF22C55E;
    private static final int WARN_AMBER = 0xFFF59E0B;
    private static final int DANGER_RED = 0xFFEF4444;

    private VaultStore mVault;
    private NfcAdapter mNfcAdapter;
    private CardEmulation mCardEmulation;

    private int mCurrentTab = 0;
    private boolean mBridgeActive = false;
    private String mBridgeChipInfo = "Checking LSPosed bridge...";
    private int mBridgeActiveProfileId = 0;
    private String mBridgeActiveName = "";

    private TextView mStatusPill;
    private LinearLayout mActiveBanner;
    private TextView mActiveBannerText;
    private FrameLayout mTabContainer;
    private final TextView[] mNavButtons = new TextView[4];

    // Scan tab state
    private NfcHardwareOps.ScanResult mLastScan;
    private LinearLayout mScanResultContainer;

    // Writer tab state
    private boolean mWriterArmed = false;
    private Spinner mWriterSourceSpinner;
    private Spinner mWriterTargetSpinner;
    private EditText mWriterNdefInput;
    private EditText mWriterGen4PwdInput;
    private Button mWriterArmBtn;
    private TextView mWriterLogView;

    // HCE / Tools state
    private TextView mToolsLogView;
    private final StringBuilder mDiagLog = new StringBuilder();

    private final BroadcastReceiver mBridgeReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!NfcBridgeProtocol.ACTION_RESULT.equals(intent.getAction())) return;
            String cmd = intent.getStringExtra(NfcBridgeProtocol.EXTRA_CMD);
            boolean ok = intent.getBooleanExtra(NfcBridgeProtocol.EXTRA_OK, false);
            String msg = intent.getStringExtra(NfcBridgeProtocol.EXTRA_MESSAGE);
            String chip = intent.getStringExtra(NfcBridgeProtocol.EXTRA_CHIP_ID);
            String fw = intent.getStringExtra(NfcBridgeProtocol.EXTRA_FW_VER);
            mBridgeActiveProfileId = intent.getIntExtra(NfcBridgeProtocol.EXTRA_ACTIVE_ID, 0);
            mBridgeActiveName = intent.getStringExtra(NfcBridgeProtocol.EXTRA_ACTIVE_NAME);
            byte[] respPayload = intent.getByteArrayExtra(NfcBridgeProtocol.EXTRA_RESP_PAYLOAD);

            mBridgeActive = true;
            if (!TextUtils.isEmpty(chip) || !TextUtils.isEmpty(fw)) {
                mBridgeChipInfo = "NFC Bridge Active • "
                        + (TextUtils.isEmpty(chip) ? "NCI" : chip)
                        + (TextUtils.isEmpty(fw) ? "" : " FW " + fw);
            } else {
                mBridgeChipInfo = "NFC Bridge Active";
            }

            appendDiag("[" + cmd + "] " + (ok ? "OK: " : "ERR: ") + msg
                    + (respPayload != null && respPayload.length > 0 ? " | RX=" + HexUtil.encode(respPayload) : ""));

            if (NfcBridgeProtocol.CMD_APPLY_CONFIG.equals(cmd)) {
                if (ok) {
                    mVault.setActiveProfileId(mBridgeActiveProfileId);
                }
                toast(msg);
            } else if (NfcBridgeProtocol.CMD_RESTORE.equals(cmd)) {
                mVault.setActiveProfileId(0);
                TapVaultHceService.clearMode();
                toast(msg);
            }
            refreshTopStatus();
            if (mCurrentTab == 0) renderCurrentTab();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mVault = new VaultStore(this);
        mNfcAdapter = NfcAdapter.getDefaultAdapter(this);
        if (mNfcAdapter != null) {
            try {
                mCardEmulation = CardEmulation.getInstance(mNfcAdapter);
            } catch (Throwable ignored) {}
        }

        registerReceiver(mBridgeReceiver,
                new IntentFilter(NfcBridgeProtocol.ACTION_RESULT),
                Context.RECEIVER_EXPORTED);

        buildRootLayout();
        switchTab(0);
        pingBridge();
    }

    @Override
    protected void onResume() {
        super.onResume();
        pingBridge();
        updateReaderModeState();
    }

    @Override
    protected void onPause() {
        super.onPause();
        disableReaderMode();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        try { unregisterReceiver(mBridgeReceiver); } catch (Throwable ignored) {}
    }

    // ---- Root Chrome ----

    private void buildRootLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_ROOT);
        root.setFitsSystemWindows(true);

        // Header
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(18), dp(14), dp(18), dp(10));

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(this);
        title.setText("TapVault");
        title.setTextColor(TEXT_PRIMARY);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        titleRow.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        mStatusPill = new TextView(this);
        mStatusPill.setText("Checking bridge...");
        mStatusPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        mStatusPill.setTextColor(TEXT_PRIMARY);
        mStatusPill.setPadding(dp(10), dp(5), dp(10), dp(5));
        mStatusPill.setBackground(roundRect(BG_SURFACE_ALT, 20));
        mStatusPill.setOnClickListener(v -> {
            pingBridge();
            toast("Pinging com.android.nfc bridge...");
        });
        titleRow.addView(mStatusPill);
        header.addView(titleRow);

        // Active Emulation Banner
        mActiveBanner = new LinearLayout(this);
        mActiveBanner.setOrientation(LinearLayout.HORIZONTAL);
        mActiveBanner.setGravity(Gravity.CENTER_VERTICAL);
        mActiveBanner.setPadding(dp(14), dp(10), dp(10), dp(10));
        mActiveBanner.setBackground(roundRect(0xFF143524, 14));
        LinearLayout.LayoutParams abLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        abLp.topMargin = dp(10);
        mActiveBanner.setLayoutParams(abLp);
        mActiveBanner.setVisibility(View.GONE);

        mActiveBannerText = new TextView(this);
        mActiveBannerText.setTextColor(0xFFD1FAE5);
        mActiveBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        mActiveBannerText.setTypeface(Typeface.DEFAULT_BOLD);
        mActiveBanner.addView(mActiveBannerText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button stopBtn = makeSmallButton("Restore", 0xFF1F5137);
        stopBtn.setOnClickListener(v -> restoreDefaultNfc());
        mActiveBanner.addView(stopBtn);
        header.addView(mActiveBanner);

        root.addView(header);

        // Main content container
        mTabContainer = new FrameLayout(this);
        root.addView(mTabContainer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // Bottom Navigation
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setBackgroundColor(0xFF151820);
        nav.setPadding(dp(8), dp(8), dp(8), dp(10));
        String[] labels = {"Vault", "Scan", "Writer", "HCE / Tools"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            TextView tv = new TextView(this);
            tv.setText(labels[i]);
            tv.setGravity(Gravity.CENTER);
            tv.setPadding(dp(4), dp(10), dp(4), dp(10));
            tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            tv.setTypeface(Typeface.DEFAULT_BOLD);
            tv.setOnClickListener(v -> switchTab(idx));
            mNavButtons[i] = tv;
            nav.addView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        root.addView(nav);

        setContentView(root);
        refreshTopStatus();
    }

    private void refreshTopStatus() {
        if (mStatusPill == null) return;
        if (mBridgeActive) {
            mStatusPill.setText(mBridgeChipInfo);
            mStatusPill.setBackground(roundRect(0xFF143524, 20));
            mStatusPill.setTextColor(0xFF86EFAC);
        } else {
            mStatusPill.setText("LSPosed Bridge Offline");
            mStatusPill.setBackground(roundRect(0xFF3A2410, 20));
            mStatusPill.setTextColor(0xFFFCD34D);
        }

        int activeId = mBridgeActiveProfileId != 0 ? mBridgeActiveProfileId : mVault.getActiveProfileId();
        if (activeId != 0) {
            VaultStore.CardProfile p = mVault.findById(activeId);
            String label = !TextUtils.isEmpty(mBridgeActiveName) ? mBridgeActiveName
                    : (p != null ? p.name : "Card #" + activeId);
            mActiveBannerText.setText("Emulating: " + label);
            mActiveBanner.setVisibility(View.VISIBLE);
        } else {
            mActiveBanner.setVisibility(View.GONE);
        }
    }

    private void switchTab(int idx) {
        mCurrentTab = idx;
        if (idx != 2) mWriterArmed = false;
        for (int i = 0; i < 4; i++) {
            boolean sel = (i == idx);
            mNavButtons[i].setTextColor(sel ? TEXT_PRIMARY : TEXT_SECONDARY);
            mNavButtons[i].setBackground(sel ? roundRect(BG_SURFACE_ALT, 12) : null);
        }
        renderCurrentTab();
        updateReaderModeState();
    }

    private void renderCurrentTab() {
        mTabContainer.removeAllViews();
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(8), dp(16), dp(24));

        if (mCurrentTab == 0) buildVaultTab(content);
        else if (mCurrentTab == 1) buildScanTab(content);
        else if (mCurrentTab == 2) buildWriterTab(content);
        else buildToolsTab(content);

        sv.addView(content);
        mTabContainer.addView(sv);
    }

    // ---- TAB 0: VAULT ----

    private void buildVaultTab(LinearLayout parent) {
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button addBtn = makeActionButton("+ Add Card", ACCENT);
        addBtn.setOnClickListener(v -> showManualCardDialog(null));
        Button importBtn = makeActionButton("Import .mct/.nfc/.bin", BG_SURFACE_ALT);
        importBtn.setOnClickListener(v -> launchDumpImport());

        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(8);
        actions.addView(addBtn, lp1);
        actions.addView(importBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        parent.addView(actions);

        List<VaultStore.CardProfile> cards = mVault.list();
        if (cards.isEmpty()) {
            LinearLayout empty = makeCardContainer(BG_SURFACE);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(24), dp(36), dp(24), dp(36));
            TextView t1 = makeLabel("No cards in your vault yet", 16, TEXT_PRIMARY, true);
            TextView t2 = makeLabel("Tap Scan to read an access card or e-Money card, import a Flipper .nfc / .mct dump, or add one manually.", 13, TEXT_SECONDARY, false);
            t2.setGravity(Gravity.CENTER);
            t2.setPadding(0, dp(8), 0, 0);
            empty.addView(t1);
            empty.addView(t2);
            parent.addView(empty);
            return;
        }

        int activeId = mBridgeActiveProfileId != 0 ? mBridgeActiveProfileId : mVault.getActiveProfileId();
        for (VaultStore.CardProfile p : cards) {
            boolean isActive = (p.id == activeId);
            LinearLayout card = makeCardContainer(p.color);
            card.setPadding(dp(18), dp(16), dp(18), dp(16));

            LinearLayout topRow = new LinearLayout(this);
            topRow.setOrientation(LinearLayout.HORIZONTAL);
            topRow.setGravity(Gravity.CENTER_VERTICAL);

            TextView nameView = makeLabel(p.name, 18, TEXT_PRIMARY, true);
            topRow.addView(nameView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView badge = makeLabel(p.kindLabel(), 11, 0xFFE2E8F0, true);
            badge.setPadding(dp(8), dp(4), dp(8), dp(4));
            badge.setBackground(roundRect(0x44000000, 10));
            topRow.addView(badge);
            card.addView(topRow);

            String idLine = TextUtils.isEmpty(p.uidHex)
                    ? "(HCE / Virtual)"
                    : formatColonHex(p.uidHex);
            TextView uidView = makeLabel(idLine, 15, 0xFFE5E7EB, false);
            uidView.setTypeface(Typeface.MONOSPACE);
            uidView.setPadding(0, dp(10), 0, dp(4));
            card.addView(uidView);

            String meta = buildProfileMeta(p);
            if (!meta.isEmpty()) {
                TextView metaView = makeLabel(meta, 12, 0xCCFFFFFF, false);
                card.addView(metaView);
            }
            if (!TextUtils.isEmpty(p.notes)) {
                TextView notesView = makeLabel(p.notes, 12, 0xAAFFFFFF, false);
                notesView.setPadding(0, dp(4), 0, 0);
                card.addView(notesView);
            }

            LinearLayout btnRow = new LinearLayout(this);
            btnRow.setOrientation(LinearLayout.HORIZONTAL);
            btnRow.setPadding(0, dp(14), 0, 0);

            Button emuBtn = makeSmallButton(isActive ? "Active • Stop" : "Emulate",
                    isActive ? OK_GREEN : 0x55000000);
            emuBtn.setOnClickListener(v -> {
                if (isActive) restoreDefaultNfc();
                else emulateProfile(p);
            });
            btnRow.addView(emuBtn);

            Button writeBtn = makeSmallButton("Write", 0x33000000);
            writeBtn.setOnClickListener(v -> {
                switchTab(2);
                selectWriterSourceById(p.id);
            });
            addGap(btnRow, 6);
            btnRow.addView(writeBtn);

            Button expBtn = makeSmallButton("Export", 0x33000000);
            expBtn.setOnClickListener(v -> showExportDialog(p));
            addGap(btnRow, 6);
            btnRow.addView(expBtn);

            Button delBtn = makeSmallButton("Delete", 0x33FF3B30);
            delBtn.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle("Delete " + p.name + "?")
                    .setPositiveButton("Delete", (d, w) -> {
                        if (isActive) restoreDefaultNfc();
                        mVault.delete(p.id);
                        renderCurrentTab();
                        refreshTopStatus();
                    })
                    .setNegativeButton("Cancel", null)
                    .show());
            addGap(btnRow, 6);
            btnRow.addView(delBtn);

            card.addView(btnRow);
            parent.addView(card);
        }
    }

    private String buildProfileMeta(VaultStore.CardProfile p) {
        if (p.kind == VaultStore.KIND_UID_A) {
            return "ATQA " + p.atqaHex + "  •  SAK " + p.sakHex
                    + (!TextUtils.isEmpty(p.dumpFlipperNfc) ? "  •  Dump saved" : "");
        } else if (p.kind == VaultStore.KIND_UID_B) {
            return "AppData " + p.appDataHex;
        } else if (p.kind == VaultStore.KIND_FELICA_F) {
            return "SC " + p.systemCodeHex + "  •  PMm " + p.pmmHex;
        } else if (p.kind == VaultStore.KIND_NDEF_T4T) {
            int bytes = p.ndefPayloadHex.length() / 2;
            return "Type-4A NDEF HCE (" + bytes + " bytes)";
        } else if (p.kind == VaultStore.KIND_ISODEP_HCE) {
            int rules = ApduEngine.parseApduRules(p.apduScript).size();
            return "Scripted ISO-DEP HCE (" + rules + " rules)";
        }
        return "";
    }

    // ---- TAB 1: SCAN & E-MONEY ----

    private void buildScanTab(LinearLayout parent) {
        LinearLayout prompt = makeCardContainer(BG_SURFACE);
        prompt.setPadding(dp(18), dp(18), dp(18), dp(18));
        prompt.addView(makeLabel("Ready to Scan NFC Card", 17, TEXT_PRIMARY, true));
        TextView sub = makeLabel("Hold any access badge, MIFARE Classic, NTAG, FeliCa, or Indonesian e-Money card (Mandiri, BCA Flazz, BNI TapCash, BRI Brizzi) to the back of your phone.", 13, TEXT_SECONDARY, false);
        sub.setPadding(0, dp(6), 0, 0);
        prompt.addView(sub);
        parent.addView(prompt);

        mScanResultContainer = new LinearLayout(this);
        mScanResultContainer.setOrientation(LinearLayout.VERTICAL);
        parent.addView(mScanResultContainer);
        renderScanResult();
    }

    private void renderScanResult() {
        if (mScanResultContainer == null) return;
        mScanResultContainer.removeAllViews();
        if (mLastScan == null) return;

        NfcHardwareOps.ScanResult r = mLastScan;

        // Indonesian e-Money card highlight
        if (r.emoney != null) {
            LinearLayout emCard = makeCardContainer(0xFF143554);
            emCard.setPadding(dp(18), dp(18), dp(18), dp(18));
            emCard.addView(makeLabel(r.emoney.issuer.displayName, 14, 0xFF93C5FD, true));
            TextView balTv = makeLabel(formatIdr(r.emoney.balanceIdr), 28, TEXT_PRIMARY, true);
            balTv.setPadding(0, dp(6), 0, dp(6));
            emCard.addView(balTv);
            if (!TextUtils.isEmpty(r.emoney.cardNumber)) {
                TextView numTv = makeLabel("Card No: " + group4(r.emoney.cardNumber), 14, 0xFFE2E8F0, false);
                numTv.setTypeface(Typeface.MONOSPACE);
                emCard.addView(numTv);
            }
            mScanResultContainer.addView(emCard);
        }

        // General Technical Info Card
        LinearLayout info = makeCardContainer(BG_SURFACE);
        info.setPadding(dp(18), dp(16), dp(18), dp(16));
        String title = r.analysis != null ? r.analysis.preset.label : "Scanned Card";
        info.addView(makeLabel(title, 18, TEXT_PRIMARY, true));

        if (r.analysis != null) {
            TextView verd = makeLabel(r.analysis.verdict.summary, 13, 0xFF93C5FD, false);
            verd.setPadding(0, dp(6), 0, dp(10));
            info.addView(verd);
        }

        StringBuilder details = new StringBuilder();
        details.append("ID / UID: ").append(HexUtil.encodeColon(r.uid)).append('\n');
        details.append("Techs: ").append(TextUtils.join(", ", r.techNames)).append('\n');
        if ((r.techMask & TagEngine.TECH_NFC_A) != 0) {
            details.append("ATQA: ").append(HexUtil.encodeSpaced(r.atqa))
                    .append("   SAK: ").append(HexUtil.encode(new byte[]{r.sak})).append('\n');
            if (r.ats.length > 0) details.append("ATS Hist: ").append(HexUtil.encodeSpaced(r.ats)).append('\n');
        } else if ((r.techMask & TagEngine.TECH_NFC_B) != 0) {
            details.append("AppData: ").append(HexUtil.encodeSpaced(r.appData)).append('\n');
        } else if ((r.techMask & TagEngine.TECH_NFC_F) != 0) {
            details.append("System Code: ").append(HexUtil.encodeSpaced(r.systemCode))
                    .append("\nPMm: ").append(HexUtil.encodeSpaced(r.pmm)).append('\n');
        }
        if (!TextUtils.isEmpty(r.detailLog)) {
            details.append('\n').append(r.detailLog);
        }

        TextView detTv = makeLabel(details.toString().trim(), 13, TEXT_SECONDARY, false);
        detTv.setTypeface(Typeface.MONOSPACE);
        info.addView(detTv);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(14), 0, 0);

        Button saveBtn = makeSmallButton("Save to Vault", ACCENT);
        saveBtn.setOnClickListener(v -> promptSaveScannedCard(r));
        row.addView(saveBtn);

        if (r.analysis != null && r.analysis.canEmulateOnPhone) {
            addGap(row, 8);
            Button emuBtn = makeSmallButton("Emulate Now", OK_GREEN);
            emuBtn.setOnClickListener(v -> {
                VaultStore.CardProfile p = buildProfileFromScan(r, title);
                emulateProfile(p);
            });
            row.addView(emuBtn);
        }

        addGap(row, 8);
        Button copyNfcBtn = makeSmallButton("Copy .nfc", BG_SURFACE_ALT);
        copyNfcBtn.setOnClickListener(v -> copyText("Flipper .nfc", TagEngine.exportFlipperNfc(r.dump)));
        row.addView(copyNfcBtn);

        if (!r.dump.mfcBlocks.isEmpty()) {
            addGap(row, 8);
            Button copyMctBtn = makeSmallButton("Copy .mct", BG_SURFACE_ALT);
            copyMctBtn.setOnClickListener(v -> copyText("MCT .mct", TagEngine.exportMct(r.dump.mfcBlocks)));
            row.addView(copyMctBtn);
        }

        info.addView(row);
        mScanResultContainer.addView(info);
    }

    // ---- TAB 2: PHYSICAL CARD WRITER ----

    private void buildWriterTab(LinearLayout parent) {
        LinearLayout card = makeCardContainer(BG_SURFACE);
        card.setPadding(dp(18), dp(16), dp(18), dp(16));
        card.addView(makeLabel("Physical Card Writer", 18, TEXT_PRIMARY, true));
        TextView sub = makeLabel("Anti-brick guards active: validates MIFARE sector trailer access bits and blocks accidental NTAG OTP/lock/CFG page writes.", 12, 0xFF86EFAC, false);
        sub.setPadding(0, dp(4), 0, dp(12));
        card.addView(sub);

        card.addView(makeLabel("Source Card from Vault", 12, TEXT_SECONDARY, true));
        mWriterSourceSpinner = new Spinner(this);
        List<VaultStore.CardProfile> cards = mVault.list();
        List<String> srcLabels = new ArrayList<>();
        for (VaultStore.CardProfile p : cards) {
            srcLabels.add("#" + p.id + " " + p.name + " (" + p.uidHex + ")");
        }
        if (srcLabels.isEmpty()) srcLabels.add("(No cards in vault — NDEF write still works)");
        mWriterSourceSpinner.setAdapter(makeDarkAdapter(srcLabels));
        card.addView(mWriterSourceSpinner);

        card.addView(makeLabel("Physical Card Target", 12, TEXT_SECONDARY, true));
        mWriterTargetSpinner = new Spinner(this);
        List<String> targets = new ArrayList<>();
        for (NfcHardwareOps.WriteTarget wt : NfcHardwareOps.WriteTarget.values()) targets.add(wt.label);
        mWriterTargetSpinner.setAdapter(makeDarkAdapter(targets));
        card.addView(mWriterTargetSpinner);

        card.addView(makeLabel("NDEF URL / Text (for NTAG Write NDEF)", 12, TEXT_SECONDARY, true));
        mWriterNdefInput = makeDarkInput("https://example.com");
        card.addView(mWriterNdefInput);

        card.addView(makeLabel("Gen4 UMC Password (8 hex chars, default 00000000)", 12, TEXT_SECONDARY, true));
        mWriterGen4PwdInput = makeDarkInput("00000000");
        mWriterGen4PwdInput.setText("00000000");
        card.addView(mWriterGen4PwdInput);

        mWriterArmBtn = makeActionButton(mWriterArmed ? "ARMED — Tap Blank Card Now (Tap to Cancel)" : "Arm Writer",
                mWriterArmed ? DANGER_RED : ACCENT);
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = dp(14);
        mWriterArmBtn.setLayoutParams(btnLp);
        mWriterArmBtn.setOnClickListener(v -> {
            mWriterArmed = !mWriterArmed;
            mWriterArmBtn.setText(mWriterArmed ? "ARMED — Tap Blank Card Now (Tap to Cancel)" : "Arm Writer");
            mWriterArmBtn.setBackground(roundRect(mWriterArmed ? DANGER_RED : ACCENT, 12));
            updateReaderModeState();
        });
        card.addView(mWriterArmBtn);

        mWriterLogView = makeLabel("Writer idle.", 12, TEXT_SECONDARY, false);
        mWriterLogView.setTypeface(Typeface.MONOSPACE);
        mWriterLogView.setPadding(0, dp(12), 0, 0);
        card.addView(mWriterLogView);

        parent.addView(card);
    }

    private void selectWriterSourceById(int profileId) {
        if (mWriterSourceSpinner == null) return;
        List<VaultStore.CardProfile> cards = mVault.list();
        for (int i = 0; i < cards.size(); i++) {
            if (cards.get(i).id == profileId) {
                mWriterSourceSpinner.setSelection(i);
                break;
            }
        }
    }

    // ---- TAB 3: HCE & TOOLS ----

    private void buildToolsTab(LinearLayout parent) {
        // 1. Type-4A NDEF HCE Creator
        LinearLayout ndefCard = makeCardContainer(BG_SURFACE);
        ndefCard.setPadding(dp(18), dp(16), dp(18), dp(16));
        ndefCard.addView(makeLabel("Type-4A NDEF Virtual Tag (HCE)", 16, TEXT_PRIMARY, true));
        ndefCard.addView(makeLabel("Emulate a virtual NDEF URL, Text, or Wi-Fi tag directly from your phone.", 12, TEXT_SECONDARY, false));

        Spinner ndefType = new Spinner(this);
        ndefType.setAdapter(makeDarkAdapter(java.util.Arrays.asList("URL (https://...)", "Plain Text", "Wi-Fi (SSID|Password)")));
        ndefCard.addView(ndefType);

        EditText ndefName = makeDarkInput("Card Name (e.g. My Link)");
        EditText ndefVal = makeDarkInput("https://github.com/AndreGamaliel");
        ndefCard.addView(ndefName);
        ndefCard.addView(ndefVal);

        Button saveNdefBtn = makeActionButton("Save & Emulate NDEF Tag", ACCENT);
        saveNdefBtn.setOnClickListener(v -> {
            String val = ndefVal.getText().toString().trim();
            if (val.isEmpty()) { toast("Enter a payload"); return; }
            int t = ndefType.getSelectedItemPosition();
            byte[] payload;
            if (t == 0) payload = ApduEngine.encodeNdefUri(val);
            else if (t == 1) payload = ApduEngine.encodeNdefText("en", val);
            else {
                String[] parts = val.split("\\|", 2);
                payload = ApduEngine.encodeNdefWifi(parts[0], parts.length > 1 ? parts[1] : "", parts.length > 1);
            }
            VaultStore.CardProfile p = new VaultStore.CardProfile();
            p.kind = VaultStore.KIND_NDEF_T4T;
            p.name = TextUtils.isEmpty(ndefName.getText().toString().trim()) ? "NDEF Tag" : ndefName.getText().toString().trim();
            p.color = VaultStore.CARD_COLORS[2];
            p.ndefPayloadHex = HexUtil.encode(payload);
            p.notes = val;
            mVault.addOrUpdate(p);
            emulateProfile(p);
            toast("Saved & activated NDEF HCE tag");
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        ndefCard.addView(saveNdefBtn, lp);
        parent.addView(ndefCard);

        // 2. Scripted ISO-DEP APDU HCE
        LinearLayout scriptCard = makeCardContainer(BG_SURFACE);
        scriptCard.setPadding(dp(18), dp(16), dp(18), dp(16));
        scriptCard.addView(makeLabel("Scripted ISO-DEP APDU HCE", 16, TEXT_PRIMARY, true));
        scriptCard.addView(makeLabel("Format: REQHEX -> RSPHEX (one rule per line; SELECT AID prefixes auto-register with Android HCE).", 12, TEXT_SECONDARY, false));
        EditText scriptName = makeDarkInput("Card Name (e.g. Custom HCE)");
        EditText scriptInput = makeDarkInput("00A4040007F0010203040506 -> 9000");
        scriptInput.setMinLines(3);
        scriptCard.addView(scriptName);
        scriptCard.addView(scriptInput);

        Button saveScriptBtn = makeActionButton("Save & Activate APDU Script", BG_SURFACE_ALT);
        saveScriptBtn.setOnClickListener(v -> {
            String raw = scriptInput.getText().toString().trim();
            List<ApduEngine.ApduRule> rules = ApduEngine.parseApduRules(raw);
            if (rules.isEmpty()) { toast("No valid REQ -> RSP rules found"); return; }
            VaultStore.CardProfile p = new VaultStore.CardProfile();
            p.kind = VaultStore.KIND_ISODEP_HCE;
            p.name = TextUtils.isEmpty(scriptName.getText().toString().trim()) ? "Scripted HCE" : scriptName.getText().toString().trim();
            p.color = VaultStore.CARD_COLORS[3];
            p.apduScript = raw;
            mVault.addOrUpdate(p);
            emulateProfile(p);
            toast("Activated " + rules.size() + " HCE APDU rule(s)");
        });
        scriptCard.addView(saveScriptBtn, lp);
        parent.addView(scriptCard);

        // 3. LSPosed NFC Bridge Diagnostics
        LinearLayout diagCard = makeCardContainer(BG_SURFACE);
        diagCard.setPadding(dp(18), dp(16), dp(18), dp(16));
        diagCard.addView(makeLabel("LSPosed NFC Bridge Diagnostics", 16, TEXT_PRIMARY, true));

        LinearLayout dRow = new LinearLayout(this);
        dRow.setOrientation(LinearLayout.HORIZONTAL);
        dRow.setPadding(0, dp(10), 0, dp(10));

        Button pingBtn = makeSmallButton("Ping", ACCENT);
        pingBtn.setOnClickListener(v -> pingBridge());
        dRow.addView(pingBtn);

        addGap(dRow, 8);
        Button getCfgBtn = makeSmallButton("Read Type-A (20 03)", BG_SURFACE_ALT);
        getCfgBtn.setOnClickListener(v -> {
            Intent i = NfcBridgeProtocol.buildCommand(this, NfcBridgeProtocol.CMD_RAW_NCI);
            i.putExtra(NfcBridgeProtocol.EXTRA_RAW_MT, NciCodec.NCI_MT_CMD);
            i.putExtra(NfcBridgeProtocol.EXTRA_RAW_GID, NciCodec.NCI_GID_CORE);
            i.putExtra(NfcBridgeProtocol.EXTRA_RAW_OID, NciCodec.NCI_OID_CORE_GET_CONFIG);
            i.putExtra(NfcBridgeProtocol.EXTRA_RAW_PAYLOAD, NciCodec.encodeGetListenAConfig());
            sendBroadcast(i);
        });
        dRow.addView(getCfgBtn);

        addGap(dRow, 8);
        Button resetBtn = makeSmallButton("Restore Default", DANGER_RED);
        resetBtn.setOnClickListener(v -> restoreDefaultNfc());
        dRow.addView(resetBtn);
        diagCard.addView(dRow);

        mToolsLogView = makeLabel(mDiagLog.length() == 0 ? "No bridge events yet." : mDiagLog.toString(), 11, TEXT_SECONDARY, false);
        mToolsLogView.setTypeface(Typeface.MONOSPACE);
        diagCard.addView(mToolsLogView);
        parent.addView(diagCard);
    }

    // ---- NFC Emulation & Bridge Calls ----

    private void pingBridge() {
        sendBroadcast(NfcBridgeProtocol.buildCommand(this, NfcBridgeProtocol.CMD_PING));
    }

    private void restoreDefaultNfc() {
        TapVaultHceService.clearMode();
        mVault.setActiveProfileId(0);
        mBridgeActiveProfileId = 0;
        mBridgeActiveName = "";
        sendBroadcast(NfcBridgeProtocol.buildCommand(this, NfcBridgeProtocol.CMD_RESTORE));
        refreshTopStatus();
    }

    private void emulateProfile(VaultStore.CardProfile p) {
        try {
            if (p.kind == VaultStore.KIND_NDEF_T4T) {
                byte[] ndef = HexUtil.decode(p.ndefPayloadHex);
                TapVaultHceService.setNdefMode(ndef);
                registerDynamicHceAids(java.util.Collections.singletonList(ApduEngine.NDEF_APP_AID_HEX));
                mVault.setActiveProfileId(p.id);
                if (!TextUtils.isEmpty(p.uidHex)) {
                    byte[] uid = HexUtil.decode(p.uidHex);
                    if (uid != null && (uid.length == 4 || uid.length == 7 || uid.length == 10)) {
                        NciCodec.ListenAConfig cfg = NciCodec.ListenAConfig.fromCard(uid, new byte[]{0x04, 0x00}, (byte) 0x20, (byte) 0x78, null);
                        sendApplyConfig(p, 1, cfg.encodeSetConfig(), true);
                        return;
                    }
                }
                refreshTopStatus();
                toast("NDEF Type-4A HCE active (" + p.name + ")");
                return;
            }
            if (p.kind == VaultStore.KIND_ISODEP_HCE) {
                List<ApduEngine.ApduRule> rules = ApduEngine.parseApduRules(p.apduScript);
                TapVaultHceService.setScriptMode(rules);
                List<String> aids = ApduEngine.extractSelectAids(rules);
                if (!aids.isEmpty()) registerDynamicHceAids(aids);
                mVault.setActiveProfileId(p.id);
                refreshTopStatus();
                toast("Scripted ISO-DEP HCE active (" + p.name + ")");
                return;
            }

            // Volatile NCI 2.0 RF emulation via LSPosed com.android.nfc bridge
            if (p.kind == VaultStore.KIND_UID_A) {
                byte[] uid = HexUtil.decode(p.uidHex);
                byte[] atqa = HexUtil.decode(p.atqaHex);
                byte[] sakB = HexUtil.decode(p.sakHex);
                byte sak = (sakB != null && sakB.length > 0) ? sakB[0] : 0x08;
                byte[] ats = HexUtil.decode(p.atsHex);
                NciCodec.ListenAConfig cfg = NciCodec.ListenAConfig.fromCard(uid, atqa, sak, (byte) 0, ats);
                sendApplyConfig(p, 1, cfg.encodeSetConfig(), cfg.supportsIsoDep());
            } else if (p.kind == VaultStore.KIND_UID_B) {
                byte[] pupi = HexUtil.decode(p.uidHex);
                byte[] appData = HexUtil.decode(p.appDataHex);
                byte[] payload = NciCodec.encodeListenBSetConfig(pupi, appData, false, null);
                sendApplyConfig(p, 2, payload, false);
            } else if (p.kind == VaultStore.KIND_FELICA_F) {
                byte[] idm = HexUtil.decode(p.uidHex);
                byte[] sc = HexUtil.decode(p.systemCodeHex);
                byte[] pmm = HexUtil.decode(p.pmmHex);
                byte[] payload = NciCodec.encodeListenFSetConfig(sc, idm, pmm, 0);
                sendApplyConfig(p, 3, payload, false);
            }
        } catch (Throwable t) {
            toast("Emulate error: " + t.getMessage());
        }
    }

    private void sendApplyConfig(VaultStore.CardProfile p, int techKind, byte[] payload, boolean routeHost) {
        if (!mBridgeActive) {
            toast("Enable TapVault in LSPosed (scope: com.android.nfc) and reboot/restart NFC first");
        }
        Intent i = NfcBridgeProtocol.buildCommand(this, NfcBridgeProtocol.CMD_APPLY_CONFIG);
        i.putExtra(NfcBridgeProtocol.EXTRA_PROFILE_ID, p.id);
        i.putExtra(NfcBridgeProtocol.EXTRA_PROFILE_NAME, p.name);
        i.putExtra(NfcBridgeProtocol.EXTRA_TECH_KIND, techKind);
        i.putExtra(NfcBridgeProtocol.EXTRA_CONFIG_PAYLOAD, payload);
        i.putExtra(NfcBridgeProtocol.EXTRA_ROUTE_ISODEP_HOST, routeHost);
        sendBroadcast(i);
    }

    private void registerDynamicHceAids(List<String> aids) {
        if (mCardEmulation == null || aids.isEmpty()) return;
        try {
            ComponentName svc = new ComponentName(this, TapVaultHceService.class);
            mCardEmulation.registerAidsForService(svc, CardEmulation.CATEGORY_OTHER, aids);
        } catch (Throwable t) {
            appendDiag("registerAids warning: " + t.getMessage());
        }
    }

    // ---- NFC Reader Mode (Scan & Writer) ----

    private void updateReaderModeState() {
        if (mNfcAdapter == null) return;
        boolean wantReader = (mCurrentTab == 1) || (mCurrentTab == 2 && mWriterArmed);
        if (wantReader) {
            int flags = NfcAdapter.FLAG_READER_NFC_A
                    | NfcAdapter.FLAG_READER_NFC_B
                    | NfcAdapter.FLAG_READER_NFC_F
                    | NfcAdapter.FLAG_READER_NFC_V
                    | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK;
            try {
                mNfcAdapter.enableReaderMode(this, this, flags, null);
            } catch (Throwable ignored) {}
        } else {
            disableReaderMode();
        }
    }

    private void disableReaderMode() {
        if (mNfcAdapter != null) {
            try { mNfcAdapter.disableReaderMode(this); } catch (Throwable ignored) {}
        }
    }

    @Override
    public void onTagDiscovered(Tag tag) {
        if (mCurrentTab == 2 && mWriterArmed) {
            handlePhysicalWrite(tag);
        } else {
            NfcHardwareOps.ScanResult res = NfcHardwareOps.scanTag(tag);
            mLastScan = res;
            runOnUiThread(() -> {
                if (mCurrentTab == 1) renderScanResult();
                toast("Scanned " + (res.emoney != null ? res.emoney.issuer.displayName : HexUtil.encodeColon(res.uid)));
            });
        }
    }

    private void handlePhysicalWrite(Tag tag) {
        try {
            NfcHardwareOps.WriteTarget target = NfcHardwareOps.WriteTarget.values()[mWriterTargetSpinner.getSelectedItemPosition()];
            TagEngine.ParsedCardDump srcDump = new TagEngine.ParsedCardDump();
            List<VaultStore.CardProfile> cards = mVault.list();
            int selIdx = mWriterSourceSpinner.getSelectedItemPosition();
            if (selIdx >= 0 && selIdx < cards.size()) {
                VaultStore.CardProfile p = cards.get(selIdx);
                if (!TextUtils.isEmpty(p.dumpFlipperNfc)) {
                    srcDump = TagEngine.parseFlipperNfc(p.dumpFlipperNfc);
                } else {
                    byte[] u = HexUtil.decode(p.uidHex);
                    srcDump.uid = u != null ? u : new byte[]{0x01, 0x02, 0x03, 0x04};
                    byte[] a = HexUtil.decode(p.atqaHex);
                    if (a != null && a.length == 2) srcDump.atqa = a;
                    byte[] s = HexUtil.decode(p.sakHex);
                    if (s != null && s.length == 1) srcDump.sak = s[0];
                }
            }
            String ndefText = mWriterNdefInput.getText().toString().trim();
            byte[] ndefMsg = ndefText.isEmpty() ? null
                    : (ndefText.contains("://") ? ApduEngine.encodeNdefUri(ndefText) : ApduEngine.encodeNdefText("en", ndefText));
            byte[] pwd4 = HexUtil.decode(mWriterGen4PwdInput.getText().toString().trim());

            String out = NfcHardwareOps.writePhysicalTag(tag, target, srcDump, ndefMsg, pwd4);
            runOnUiThread(() -> {
                mWriterArmed = false;
                mWriterArmBtn.setText("Arm Writer");
                mWriterArmBtn.setBackground(roundRect(ACCENT, 12));
                mWriterLogView.setText(out);
                mWriterLogView.setTextColor(0xFF86EFAC);
                updateReaderModeState();
                toast("Write finished!");
            });
        } catch (Throwable t) {
            runOnUiThread(() -> {
                mWriterLogView.setText("Write failed:\n" + t.getMessage());
                mWriterLogView.setTextColor(0xFFFCA5A5);
                toast("Write failed: " + t.getMessage());
            });
        }
    }

    // ---- Import / Export / Manual Card Dialogs ----

    private void launchDumpImport() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, REQ_IMPORT_DUMP);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_IMPORT_DUMP && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                byte[] raw = bos.toByteArray();
                String text = new String(raw, StandardCharsets.UTF_8);

                TagEngine.ParsedCardDump parsed;
                if (text.contains("+Sector:")) parsed = TagEngine.parseMct(text);
                else if (text.contains("Flipper NFC") || text.contains("UID:") || text.contains("IDm:") || text.contains("PUPI:"))
                    parsed = TagEngine.parseFlipperNfc(text);
                else parsed = TagEngine.parseRawBin(raw);

                VaultStore.CardProfile p = new VaultStore.CardProfile();
                p.name = "Imported " + HexUtil.encode(parsed.uid);
                p.uidHex = HexUtil.encode(parsed.uid);
                p.atqaHex = HexUtil.encode(parsed.atqa);
                p.sakHex = HexUtil.encode(new byte[]{parsed.sak});
                p.atsHex = HexUtil.encode(parsed.ats);
                p.systemCodeHex = HexUtil.encode(parsed.systemCode);
                p.pmmHex = HexUtil.encode(parsed.pmm);
                p.kind = parsed.tech == 2 ? VaultStore.KIND_UID_B
                        : (parsed.tech == 3 ? VaultStore.KIND_FELICA_F : VaultStore.KIND_UID_A);
                p.color = VaultStore.CARD_COLORS[mVault.list().size() % VaultStore.CARD_COLORS.length];
                p.dumpFlipperNfc = TagEngine.exportFlipperNfc(parsed);
                mVault.addOrUpdate(p);
                renderCurrentTab();
                toast("Imported card " + p.uidHex);
            } catch (Throwable t) {
                toast("Import failed: " + t.getMessage());
            }
        }
    }

    private void showManualCardDialog(VaultStore.CardProfile existing) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(8));

        Spinner kindSp = new Spinner(this);
        kindSp.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
                new String[]{"NFC-A UID (4/7/10B)", "NFC-B PUPI (4B)", "FeliCa IDm (8B)"}));
        EditText nameIn = new EditText(this);
        nameIn.setHint("Card name (e.g. Office Door)");
        EditText uidIn = new EditText(this);
        uidIn.setHint("UID / PUPI / IDm hex (e.g. DE AD BE EF)");
        EditText atqaIn = new EditText(this);
        atqaIn.setHint("ATQA hex (Type-A, default 0400)");
        atqaIn.setText("0400");
        EditText sakIn = new EditText(this);
        sakIn.setHint("SAK hex (Type-A, default 08)");
        sakIn.setText("08");
        EditText scIn = new EditText(this);
        scIn.setHint("System Code (FeliCa, default 88B4)");
        scIn.setText("88B4");

        box.addView(kindSp);
        box.addView(nameIn);
        box.addView(uidIn);
        box.addView(atqaIn);
        box.addView(sakIn);
        box.addView(scIn);

        new AlertDialog.Builder(this)
                .setTitle("Add Virtual Card")
                .setView(box)
                .setPositiveButton("Save", (d, w) -> {
                    byte[] uid = HexUtil.decode(uidIn.getText().toString().trim());
                    if (uid == null || uid.length == 0) { toast("Invalid UID hex"); return; }
                    VaultStore.CardProfile p = existing != null ? existing : new VaultStore.CardProfile();
                    int sel = kindSp.getSelectedItemPosition();
                    p.kind = sel == 1 ? VaultStore.KIND_UID_B : (sel == 2 ? VaultStore.KIND_FELICA_F : VaultStore.KIND_UID_A);
                    String nm = nameIn.getText().toString().trim();
                    p.name = nm.isEmpty() ? "Card " + HexUtil.encode(uid) : nm;
                    p.uidHex = HexUtil.encode(uid);
                    p.atqaHex = atqaIn.getText().toString().trim().isEmpty() ? "0400" : atqaIn.getText().toString().trim().toUpperCase(Locale.US);
                    p.sakHex = sakIn.getText().toString().trim().isEmpty() ? "08" : sakIn.getText().toString().trim().toUpperCase(Locale.US);
                    p.systemCodeHex = scIn.getText().toString().trim().isEmpty() ? "88B4" : scIn.getText().toString().trim().toUpperCase(Locale.US);
                    p.color = VaultStore.CARD_COLORS[mVault.list().size() % VaultStore.CARD_COLORS.length];
                    mVault.addOrUpdate(p);
                    renderCurrentTab();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptSaveScannedCard(NfcHardwareOps.ScanResult r) {
        EditText nameIn = new EditText(this);
        String defName = r.emoney != null ? r.emoney.issuer.displayName
                : (r.analysis != null ? r.analysis.preset.label : "Scanned Card");
        nameIn.setText(defName);
        new AlertDialog.Builder(this)
                .setTitle("Save Card to Vault")
                .setView(nameIn)
                .setPositiveButton("Save", (d, w) -> {
                    VaultStore.CardProfile p = buildProfileFromScan(r, nameIn.getText().toString().trim());
                    mVault.addOrUpdate(p);
                    toast("Saved " + p.name);
                    switchTab(0);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private VaultStore.CardProfile buildProfileFromScan(NfcHardwareOps.ScanResult r, String name) {
        VaultStore.CardProfile p = new VaultStore.CardProfile();
        p.name = TextUtils.isEmpty(name) ? "Card " + HexUtil.encode(r.uid) : name;
        p.uidHex = HexUtil.encode(r.uid);
        p.atqaHex = HexUtil.encode(r.atqa);
        p.sakHex = HexUtil.encode(new byte[]{r.sak});
        p.atsHex = HexUtil.encode(r.ats);
        p.appDataHex = HexUtil.encode(r.appData);
        p.systemCodeHex = HexUtil.encode(r.systemCode);
        p.pmmHex = HexUtil.encode(r.pmm);
        if ((r.techMask & TagEngine.TECH_NFC_F) != 0) p.kind = VaultStore.KIND_FELICA_F;
        else if ((r.techMask & TagEngine.TECH_NFC_B) != 0) p.kind = VaultStore.KIND_UID_B;
        else p.kind = VaultStore.KIND_UID_A;
        if (r.emoney != null) {
            p.notes = r.emoney.issuer.displayName + " • " + formatIdr(r.emoney.balanceIdr);
        }
        p.dumpFlipperNfc = TagEngine.exportFlipperNfc(r.dump);
        p.color = VaultStore.CARD_COLORS[mVault.list().size() % VaultStore.CARD_COLORS.length];
        return p;
    }

    private void showExportDialog(VaultStore.CardProfile p) {
        String nfcText = !TextUtils.isEmpty(p.dumpFlipperNfc) ? p.dumpFlipperNfc : buildMinimalFlipper(p);
        String[] options = {"Copy Flipper .nfc", "Copy UID Hex"};
        new AlertDialog.Builder(this)
                .setTitle("Export " + p.name)
                .setItems(options, (d, which) -> {
                    if (which == 0) copyText("Flipper .nfc", nfcText);
                    else copyText("UID", p.uidHex);
                })
                .show();
    }

    private String buildMinimalFlipper(VaultStore.CardProfile p) {
        TagEngine.ParsedCardDump d = new TagEngine.ParsedCardDump();
        d.tech = p.kind == VaultStore.KIND_UID_B ? 2 : (p.kind == VaultStore.KIND_FELICA_F ? 3 : 1);
        byte[] u = HexUtil.decode(p.uidHex);
        d.uid = u != null ? u : new byte[0];
        byte[] a = HexUtil.decode(p.atqaHex);
        if (a != null && a.length == 2) d.atqa = a;
        byte[] s = HexUtil.decode(p.sakHex);
        if (s != null && s.length == 1) d.sak = s[0];
        return TagEngine.exportFlipperNfc(d);
    }

    // ---- UI Helpers ----

    private void appendDiag(String line) {
        mDiagLog.insert(0, line + "\n");
        if (mDiagLog.length() > 4000) mDiagLog.setLength(4000);
        if (mToolsLogView != null) mToolsLogView.setText(mDiagLog.toString());
    }

    private void copyText(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText(label, text));
        toast("Copied " + label + " to clipboard");
    }

    private String formatColonHex(String hex) {
        byte[] b = HexUtil.decode(hex);
        return b != null ? HexUtil.encodeColon(b) : hex;
    }

    private static String formatIdr(long amount) {
        NumberFormat nf = NumberFormat.getNumberInstance(new Locale("id", "ID"));
        return "Rp " + nf.format(amount);
    }

    private static String group4(String digits) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < digits.length(); i++) {
            if (i > 0 && i % 4 == 0) sb.append(' ');
            sb.append(digits.charAt(i));
        }
        return sb.toString();
    }

    private LinearLayout makeCardContainer(int bgColor) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setBackground(roundRect(bgColor, 18));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(12);
        ll.setLayoutParams(lp);
        return ll;
    }

    private TextView makeLabel(String text, int sp, int color, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private EditText makeDarkInput(String hint) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(0xFF6B7280);
        et.setTextColor(TEXT_PRIMARY);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        et.setBackground(roundRect(BG_SURFACE_ALT, 10));
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        lp.bottomMargin = dp(8);
        et.setLayoutParams(lp);
        return et;
    }

    private ArrayAdapter<String> makeDarkAdapter(List<String> items) {
        return new ArrayAdapter<String>(this, android.R.layout.simple_spinner_dropdown_item, items) {
            @Override
            public View getView(int pos, View cv, ViewGroup parent) {
                TextView tv = (TextView) super.getView(pos, cv, parent);
                tv.setTextColor(TEXT_PRIMARY);
                tv.setBackground(roundRect(BG_SURFACE_ALT, 10));
                tv.setPadding(dp(12), dp(10), dp(12), dp(10));
                return tv;
            }
        };
    }

    private Button makeActionButton(String text, int bgColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(TEXT_PRIMARY);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setBackground(roundRect(bgColor, 12));
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        return b;
    }

    private Button makeSmallButton(String text, int bgColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(TEXT_PRIMARY);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundRect(bgColor, 10));
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        return b;
    }

    private void addGap(LinearLayout row, int dpWidth) {
        View v = new View(this);
        row.addView(v, new LinearLayout.LayoutParams(dp(dpWidth), 1));
    }

    private GradientDrawable roundRect(int color, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(color);
        gd.setCornerRadius(dp(radiusDp));
        return gd;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
