package df.root;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListPopupWindow;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class MainActivity extends Activity implements IReporter {

    private static final String TAG = "dfroot";

    private Button btnRun;
    private ScrollView outputScroll;
    private TextView outputView;
    private LinearLayout suSelector;
    private LinearLayout exploitSelector;
    private LinearLayout typeSelector;
    private ImageView suIcon;
    private TextView suPlaceholder;
    private TextView exploitValue;
    private TextView typeValue;
    private Context mDeCtx;
    private SharedPreferences mPrefs;
    private final Handler mMain = new Handler(Looper.getMainLooper());
    private final Executor mExec = Executors.newSingleThreadExecutor();
    private final List<SuManagerEntry> mSuEntries = new ArrayList<>();

    private int mSelectedSuIndex = -1;
    private String mMethod = ExploitRunner.METHOD_DFROOT;
    private String mLastUarType = ExploitRunner.METHOD_UAR_APPDOMAIN;

    private static final String EXPLOIT_DIRTYFRAG = "DirtyFrag (CVE-2026-43284)";
    private static final String EXPLOIT_UAR = "UAR (CVE-2026-143204)";
    private static final String EXPLOIT_TIMER = "TimerUAF (CVE-2026-98260)";
    private static final String EXPLOIT_UHID = "UHIDRoot (CVE-2026-98499 + 99491)";
    private static final String EXPLOIT_VMA = "VMA Pad (CVE-2026-58845)";
    private static final String EXPLOIT_BADEPOLL = "Bad Epoll (CVE-2026-46242)";
    private static final String EXPLOIT_HIST = "Hist UAF (CVE-2026-99235)";
    private static final String EXPLOIT_DIRTYCLONE = "DirtyClone (CVE-2026-43503)";

    private static final String[] TYPE_LABELS = {
            "Legacy",
            "Fraggap (CVE-2026-53362)",
            "App-Domain"
    };
    private static final String[] TYPE_VALUES = {
            ExploitRunner.METHOD_UAR,
            ExploitRunner.METHOD_UAR_FRAGGAP,
            ExploitRunner.METHOD_UAR_APPDOMAIN
    };

    private interface PickHandler {
        void onPick(int index);
    }

    @Override
    public void report(String msg) {
        Log.i(TAG, msg.trim());
        mMain.post(() -> {
            outputView.append(msg);
            outputScroll.post(() -> outputScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private static boolean isUarMethod(String method) {
        return ExploitRunner.METHOD_UAR.equals(method)
                || ExploitRunner.METHOD_UAR_APPDOMAIN.equals(method)
                || ExploitRunner.METHOD_UAR_FRAGGAP.equals(method);
    }

    private static boolean validMethod(String method) {
        return ExploitRunner.METHOD_DFROOT.equals(method)
                || ExploitRunner.METHOD_TIMER98260.equals(method)
                || ExploitRunner.METHOD_UHID99491.equals(method)
                || ExploitRunner.METHOD_VMA58845.equals(method)
                || ExploitRunner.METHOD_BADEPOLL.equals(method)
                || ExploitRunner.METHOD_HIST99235.equals(method)
                || ExploitRunner.METHOD_DIRTYCLONE.equals(method)
                || isUarMethod(method);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mDeCtx = createDeviceProtectedStorageContext();
        setContentView(R.layout.activity_main);

        getActionBar().setSubtitle("@diabl0w github/xda");

        btnRun = findViewById(R.id.btnRun);
        outputScroll = findViewById(R.id.outputScroll);
        outputView = findViewById(R.id.outputView);
        suSelector = findViewById(R.id.suSelector);
        exploitSelector = findViewById(R.id.exploitSelector);
        typeSelector = findViewById(R.id.typeSelector);
        suIcon = findViewById(R.id.suIcon);
        suPlaceholder = findViewById(R.id.suPlaceholder);
        exploitValue = findViewById(R.id.exploitValue);
        typeValue = findViewById(R.id.typeValue);

        PackageManager pm = getPackageManager();
        for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
            if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            if (!ExploitRunner.hasKsud(ai)) continue;
            mSuEntries.add(new SuManagerEntry(ai.packageName,
                    pm.getApplicationLabel(ai), pm.getApplicationIcon(ai)));
        }
        mSuEntries.sort((a, b) -> a.label.toString().compareToIgnoreCase(b.label.toString()));

        mPrefs = mDeCtx.getSharedPreferences(ExploitRunner.PREFS_NAME, Context.MODE_PRIVATE);
        String savedSu = mPrefs.getString(ExploitRunner.PREF_SU_MANAGER, null);
        boolean savedFound = false;
        for (int i = 0; i < mSuEntries.size(); i++) {
            if (mSuEntries.get(i).packageName.equals(savedSu)) {
                mSelectedSuIndex = i;
                savedFound = true;
                break;
            }
        }
        if (!savedFound && savedSu != null) {
            mPrefs.edit().remove(ExploitRunner.PREF_SU_MANAGER).apply();
        }
        updateSuViews();

        String savedMethod = mPrefs.getString(ExploitRunner.PREF_METHOD,
                ExploitRunner.METHOD_DFROOT);
        if (!validMethod(savedMethod)) savedMethod = ExploitRunner.METHOD_DFROOT;
        if (isUarMethod(savedMethod)) mLastUarType = savedMethod;
        mMethod = savedMethod;
        updateMethodViews();

        suSelector.setOnClickListener(v -> showSuPopup());
        exploitSelector.setOnClickListener(v -> showExploitPopup());
        typeSelector.setOnClickListener(v -> {
            if (isUarMethod(mMethod)) showTypePopup();
        });

        updateRunButton();

        btnRun.setOnClickListener(v -> {
            btnRun.setEnabled(false);
            outputView.setText("");
            mExec.execute(this::runExploit);
        });

        if (BuildConfig.DEBUG) {
            Intent launch = getIntent();
            String forcedMethod = launch != null ? launch.getStringExtra("method") : null;
            if (forcedMethod != null && validMethod(forcedMethod)) {
                setMethod(forcedMethod, true);
            }
            if (launch != null && launch.getBooleanExtra("autorun", false)) {
                btnRun.post(() -> {
                    updateRunButton();
                    if (btnRun.isEnabled()) btnRun.performClick();
                    else report("autorun: launch button disabled\n");
                });
            }
        }
    }

    private void updateSuViews() {
        if (mSelectedSuIndex >= 0 && mSelectedSuIndex < mSuEntries.size()) {
            suIcon.setVisibility(View.VISIBLE);
            suIcon.setImageDrawable(mSuEntries.get(mSelectedSuIndex).icon);
            suPlaceholder.setVisibility(View.GONE);
        } else {
            suIcon.setVisibility(View.GONE);
            suIcon.setImageDrawable(null);
            suPlaceholder.setVisibility(View.VISIBLE);
            suPlaceholder.setText("X");
        }
    }

    private void updateMethodViews() {
        boolean uar = isUarMethod(mMethod);
        boolean timer = ExploitRunner.METHOD_TIMER98260.equals(mMethod);
        boolean uhid = ExploitRunner.METHOD_UHID99491.equals(mMethod);
        boolean vma = ExploitRunner.METHOD_VMA58845.equals(mMethod);
        boolean badEpoll = ExploitRunner.METHOD_BADEPOLL.equals(mMethod);
        boolean hist = ExploitRunner.METHOD_HIST99235.equals(mMethod);
        boolean dirtyClone = ExploitRunner.METHOD_DIRTYCLONE.equals(mMethod);
        exploitValue.setText(dirtyClone ? EXPLOIT_DIRTYCLONE
                : (hist ? EXPLOIT_HIST
                : (badEpoll ? EXPLOIT_BADEPOLL
                : (vma ? EXPLOIT_VMA
                : (uhid ? EXPLOIT_UHID
                : (timer ? EXPLOIT_TIMER : (uar ? EXPLOIT_UAR : EXPLOIT_DIRTYFRAG)))))));
        if (!uar) {
            typeValue.setText("None (Default)");
            typeValue.setTextColor(0xFF5F7367);
            typeValue.setAlpha(1.0f);
            typeSelector.setEnabled(false);
            typeSelector.setClickable(false);
            return;
        }
        typeSelector.setEnabled(true);
        typeSelector.setClickable(true);
        typeValue.setAlpha(1.0f);
        if (ExploitRunner.METHOD_UAR.equals(mMethod)) {
            typeValue.setText(TYPE_LABELS[0]);
            typeValue.setTextColor(0xFF6D8075);
        } else if (ExploitRunner.METHOD_UAR_FRAGGAP.equals(mMethod)) {
            typeValue.setText(TYPE_LABELS[1]);
            typeValue.setTextColor(0xFFFFFFFF);
        } else {
            typeValue.setText(TYPE_LABELS[2]);
            typeValue.setTextColor(0xFFFFFFFF);
        }
    }

    private void setMethod(String method, boolean save) {
        if (!validMethod(method)) method = ExploitRunner.METHOD_DFROOT;
        if (isUarMethod(method)) mLastUarType = method;
        mMethod = method;
        if (save) {
            mPrefs.edit().putString(ExploitRunner.PREF_METHOD, mMethod).apply();
        }
        updateMethodViews();
    }

    private int popupWidth() {
        float density = getResources().getDisplayMetrics().density;
        int available = getResources().getDisplayMetrics().widthPixels - Math.round(48 * density);
        return Math.min(available, Math.round(280 * density));
    }

    private void showSuPopup() {
        if (mSuEntries.isEmpty()) return;
        ListPopupWindow popup = new ListPopupWindow(this);
        SuPopupAdapter adapter = new SuPopupAdapter(this, mSuEntries);
        popup.setAdapter(adapter);
        popup.setAnchorView(suSelector);
        popup.setModal(true);
        popup.setWidth(popupWidth());
        popup.setOnItemClickListener((parent, view, position, id) -> {
            mSelectedSuIndex = position;
            mPrefs.edit().putString(ExploitRunner.PREF_SU_MANAGER,
                    mSuEntries.get(position).packageName).apply();
            updateSuViews();
            updateRunButton();
            popup.dismiss();
        });
        popup.show();
    }

    private void showExploitPopup() {
        String[] items = {EXPLOIT_DIRTYFRAG, EXPLOIT_DIRTYCLONE, EXPLOIT_UAR,
                EXPLOIT_TIMER, EXPLOIT_VMA, EXPLOIT_UHID, EXPLOIT_HIST,
                EXPLOIT_BADEPOLL};
        int selected = isUarMethod(mMethod) ? 2
                : (ExploitRunner.METHOD_DIRTYCLONE.equals(mMethod) ? 1
                : (ExploitRunner.METHOD_TIMER98260.equals(mMethod) ? 3
                : (ExploitRunner.METHOD_VMA58845.equals(mMethod) ? 4
                : (ExploitRunner.METHOD_UHID99491.equals(mMethod) ? 5
                : (ExploitRunner.METHOD_HIST99235.equals(mMethod) ? 6
                : (ExploitRunner.METHOD_BADEPOLL.equals(mMethod) ? 7 : 0))))));
        showTextDropdown(exploitSelector, items, selected, -1, index -> {
            if (index == 0) {
                setMethod(ExploitRunner.METHOD_DFROOT, true);
            } else if (index == 1) {
                setMethod(ExploitRunner.METHOD_DIRTYCLONE, true);
            } else if (index == 2) {
                setMethod(mLastUarType, true);
            } else if (index == 3) {
                setMethod(ExploitRunner.METHOD_TIMER98260, true);
            } else if (index == 4) {
                setMethod(ExploitRunner.METHOD_VMA58845, true);
            } else if (index == 5) {
                setMethod(ExploitRunner.METHOD_UHID99491, true);
            } else if (index == 6) {
                setMethod(ExploitRunner.METHOD_HIST99235, true);
            } else if (index == 7) {
                setMethod(ExploitRunner.METHOD_BADEPOLL, true);
            }
        });
    }

    private void showTypePopup() {
        int selected = 0;
        for (int i = 0; i < TYPE_VALUES.length; i++) {
            if (TYPE_VALUES[i].equals(mMethod)) {
                selected = i;
                break;
            }
        }
        showTextDropdown(typeSelector, TYPE_LABELS, selected, 0,
                index -> setMethod(TYPE_VALUES[index], true));
    }

    private void showTextDropdown(View anchor, String[] items, int selected,
                                  int dimPosition, PickHandler handler) {
        ListPopupWindow popup = new ListPopupWindow(this);
        DropdownAdapter adapter = new DropdownAdapter(this, items, dimPosition);
        popup.setAdapter(adapter);
        popup.setAnchorView(anchor);
        popup.setModal(true);
        popup.setWidth(popupWidth());
        popup.setOnItemClickListener((parent, view, position, id) -> {
            handler.onPick(position);
            popup.dismiss();
        });
        popup.show();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.main_menu, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == R.id.action_settings) {
            startActivity(new Intent(this, SettingsActivity.class));
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void updateRunButton() {
        btnRun.setEnabled(mSelectedSuIndex >= 0 && !new File("/dev/df").exists());
    }

    private void runExploit() {
        try {
            int rc = ExploitRunner.run(mDeCtx, this);
            String msg = rc == 0 ? "DFRoot: SUCCESS"
                       : rc == 1 ? "DFRoot: Error - ksud nonzero exit"
                       : rc == 2 ? "DFRoot: Error - check logcat & dmesg"
                       : "DFRoot: Error - failed to patch files";
            mMain.post(() -> Toast.makeText(this, msg, Toast.LENGTH_LONG).show());
        } catch (Exception e) {
            Log.e(TAG, "exploit exception", e);
            report("\nexception: " + e + "\n");
        } finally {
            mMain.post(this::updateRunButton);
        }
    }

    private static class SuManagerEntry {
        final String packageName;
        final CharSequence label;
        final Drawable icon;

        SuManagerEntry(String pkg, CharSequence label, Drawable icon) {
            this.packageName = pkg;
            this.label = label;
            this.icon = icon;
        }
    }

    private static class SuPopupAdapter extends ArrayAdapter<SuManagerEntry> {
        SuPopupAdapter(Context ctx, List<SuManagerEntry> items) {
            super(ctx, R.layout.item_su_manager, items);
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View v = convertView;
            if (v == null) {
                v = LayoutInflater.from(getContext())
                        .inflate(R.layout.item_su_manager, parent, false);
            }
            SuManagerEntry e = getItem(position);
            ((ImageView) v.findViewById(R.id.iconApp)).setImageDrawable(e.icon);
            ((TextView) v.findViewById(R.id.labelApp))
                    .setText(e.label + " (" + e.packageName + ")");
            return v;
        }
    }

    private static class DropdownAdapter extends ArrayAdapter<String> {
        private final int dimPosition;

        DropdownAdapter(Context ctx, String[] items, int dimPosition) {
            super(ctx, R.layout.item_method_dropdown, items);
            this.dimPosition = dimPosition;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View v = super.getView(position, convertView, parent);
            v.setAlpha(position == dimPosition ? 0.4f : 1.0f);
            return v;
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            View v = super.getDropDownView(position, convertView, parent);
            v.setAlpha(position == dimPosition ? 0.4f : 1.0f);
            return v;
        }
    }
}
