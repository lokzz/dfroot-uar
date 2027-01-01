package df.root;

import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.preference.PreferenceFragment;
import android.preference.SwitchPreference;

public class SettingsFragment extends PreferenceFragment {

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        addPreferencesFromResource(R.xml.preferences);

        Context ctx = getActivity();
        SharedPreferences dePrefs = ctx.createDeviceProtectedStorageContext()
                .getSharedPreferences(ExploitRunner.PREFS_NAME, Context.MODE_PRIVATE);

        ComponentName bootReceiver = new ComponentName(ctx, BootReceiver.class);
        SwitchPreference bootPref = (SwitchPreference) findPreference("boot_start");
        bootPref.setPersistent(false);
        int state = ctx.getPackageManager().getComponentEnabledSetting(bootReceiver);
        boolean bootEnabled = state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
        bootPref.setChecked(bootEnabled);
        if (bootEnabled) {
            String bootMethod = dePrefs.getString(ExploitRunner.PREF_BOOT_METHOD,
                    dePrefs.getString(ExploitRunner.PREF_METHOD, ExploitRunner.METHOD_DFROOT));
            bootPref.setSummary("Automatically run DFRoot on device boot\n(selected: "
                    + ExploitRunner.methodDisplayName(bootMethod) + ")");
        } else {
            bootPref.setSummary("Automatically run DFRoot on device boot");
        }
        bootPref.setOnPreferenceChangeListener((pref, value) -> {
            boolean on = (Boolean) value;
            ctx.getPackageManager().setComponentEnabledSetting(bootReceiver,
                    on ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                       : PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP);
            if (on) {
                // Snapshot the current selection only when enabling boot start;
                // BootReceiver reads this snapshot through ExploitRunner.runBoot().
                String current = dePrefs.getString(ExploitRunner.PREF_METHOD,
                        ExploitRunner.METHOD_DFROOT);
                dePrefs.edit().putString(ExploitRunner.PREF_BOOT_METHOD, current).commit();
                ((SwitchPreference) pref).setSummary(
                        "Automatically run DFRoot on device boot\n(selected: "
                        + ExploitRunner.methodDisplayName(current) + ")");
            } else {
                dePrefs.edit().remove(ExploitRunner.PREF_BOOT_METHOD).commit();
                ((SwitchPreference) pref).setSummary("Automatically run DFRoot on device boot");
            }
            return true;
        });

        SwitchPreference showUarVerifyPref = (SwitchPreference) findPreference("show_uar_verification");
        showUarVerifyPref.setPersistent(false);
        showUarVerifyPref.setChecked(dePrefs.getBoolean(
                ExploitRunner.PREF_SHOW_UAR_VERIFICATION, false));
        showUarVerifyPref.setOnPreferenceChangeListener((pref, value) -> {
            dePrefs.edit().putBoolean(ExploitRunner.PREF_SHOW_UAR_VERIFICATION,
                    (Boolean) value).commit();
            return true;
        });

        SwitchPreference softRebootPref = (SwitchPreference) findPreference("soft_reboot");
        SwitchPreference fixVectorPref = (SwitchPreference) findPreference("fix_vector_reboot");
        softRebootPref.setPersistent(false);
        softRebootPref.setChecked(dePrefs.getBoolean("soft_reboot", false));
        fixVectorPref.setPersistent(false);
        fixVectorPref.setChecked(dePrefs.getBoolean(
                ExploitRunner.PREF_FIX_VECTOR_REBOOT, true));
        updateFixVectorState(fixVectorPref, softRebootPref.isChecked());
        softRebootPref.setOnPreferenceChangeListener((pref, value) -> {
            // commit() so the bootstrap helper never reads a stale value.
            boolean on = (Boolean) value;
            dePrefs.edit().putBoolean("soft_reboot", on).commit();
            updateFixVectorState(fixVectorPref, on);
            return true;
        });
        fixVectorPref.setOnPreferenceChangeListener((pref, value) -> {
            dePrefs.edit().putBoolean(ExploitRunner.PREF_FIX_VECTOR_REBOOT,
                    (Boolean) value).commit();
            return true;
        });

        SwitchPreference disableModulesPref = (SwitchPreference) findPreference("disable_modules");
        disableModulesPref.setPersistent(false);
        disableModulesPref.setChecked(dePrefs.getBoolean("disable_modules", false));
        disableModulesPref.setOnPreferenceChangeListener((pref, value) -> {
            dePrefs.edit().putBoolean("disable_modules", (Boolean) value).commit();
            return true;
        });
    }

    private static void updateFixVectorState(SwitchPreference pref, boolean autoSoftReboot) {
        pref.setEnabled(!autoSoftReboot);
        pref.setSummary(autoSoftReboot
                ? "Disabled while Auto Soft Reboot is on"
                : "Temporarily hide the Vector module during late-load so its daemon does not restart zygote.");
    }
}
