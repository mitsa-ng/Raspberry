package dev.raspberry.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Picks a Custom Tabs-capable browser package for Discord sign-in.
 * Respects the user's default browser when it supports Custom Tabs; otherwise
 * prefers a known Custom Tabs browser (Chrome, Samsung Internet, Firefox, etc.)
 * or the first available Custom Tabs browser so WebView-only defaults do not
 * intercept OAuth or drop the raspberry://auth return.
 */
public final class BrowserPicker {
    private static final String[] PREFERRED = {
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "com.sec.android.app.sbrowser",
        "org.mozilla.firefox",
        "com.brave.browser",
        "com.microsoft.emmx",
        "com.opera.browser",
        "com.vivaldi.browser",
    };

    private BrowserPicker() {}

    /**
     * Selects a browser package from {@code customTabsPackages} (packages that
     * handle ACTION_VIEW https:// and expose CustomTabsService). Returns null
     * when no Custom Tabs-capable package is available.
     */
    public static String pick(String defaultBrowser, List<String> customTabsPackages) {
        if (customTabsPackages == null || customTabsPackages.isEmpty()) {
            return null;
        }
        List<String> valid = new ArrayList<String>(customTabsPackages.size());
        for (String pkg : customTabsPackages) {
            if (!isPackage(pkg) || valid.contains(pkg)) {
                continue;
            }
            valid.add(pkg);
        }
        if (valid.isEmpty()) {
            return null;
        }
        if (isPackage(defaultBrowser) && valid.contains(defaultBrowser)) {
            return defaultBrowser;
        }
        for (String want : PREFERRED) {
            if (valid.contains(want)) {
                return want;
            }
        }
        return valid.get(0);
    }

    private static boolean isPackage(String pkg) {
        if (pkg == null) {
            return false;
        }
        String t = pkg.trim();
        return !t.isEmpty() && t.equals(pkg) && !"android".equals(pkg);
    }
}
