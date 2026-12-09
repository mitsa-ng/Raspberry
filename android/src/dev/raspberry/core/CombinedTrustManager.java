package dev.raspberry.core;

import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.X509TrustManager;

/**
 * TrustManager that checks the platform/system TrustManager first and falls back to
 * a supplemental TrustManager (BundledRoots) only when the primary rejects the chain.
 *
 * Never replaces the system trust store, never disables certificate or hostname checks,
 * and never accepts client authentication. Compatible with Android API 23+.
 */
public final class CombinedTrustManager implements X509TrustManager {
    public interface HostChainChecker {
        List<X509Certificate> checkServerTrusted(X509Certificate[] chain, String authType, String host)
                throws CertificateException;
    }

    private final X509TrustManager primary;
    private final X509TrustManager fallback;

    public CombinedTrustManager(X509TrustManager primary, X509TrustManager fallback) {
        if (primary == null || fallback == null) {
            throw new IllegalArgumentException("trust manager");
        }
        this.primary = primary;
        this.fallback = fallback;
    }

    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        throw new CertificateException("client authentication unsupported");
    }

    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        if (chain == null || chain.length == 0 || chain[0] == null
                || authType == null || authType.length() == 0) {
            throw new CertificateException("invalid server chain");
        }
        CertificateException primaryErr;
        try {
            primary.checkServerTrusted(chain, authType);
            return;
        } catch (CertificateException e) {
            primaryErr = e;
        }
        try {
            fallback.checkServerTrusted(chain, authType);
        } catch (CertificateException fallbackErr) {
            if (fallbackErr != primaryErr) {
                primaryErr.addSuppressed(fallbackErr);
            }
            throw primaryErr;
        }
    }

    public X509Certificate[] getAcceptedIssuers() {
        List<X509Certificate> out = new ArrayList<X509Certificate>();
        addIssuers(out, primary.getAcceptedIssuers());
        addIssuers(out, fallback.getAcceptedIssuers());
        return out.toArray(new X509Certificate[out.size()]);
    }

    /**
     * Checks a server chain with host context: primary first, supplemental fallback second.
     * Used with Android's X509TrustManagerExtensions on API 23+.
     */
    public static List<X509Certificate> checkServerTrustedWithHost(
            X509Certificate[] chain,
            String authType,
            String host,
            HostChainChecker primary,
            HostChainChecker fallback) throws CertificateException {
        if (chain == null || chain.length == 0 || chain[0] == null
                || authType == null || authType.length() == 0
                || host == null || host.length() == 0
                || primary == null || fallback == null) {
            throw new CertificateException("invalid server chain");
        }
        CertificateException primaryErr;
        try {
            List<X509Certificate> checked = primary.checkServerTrusted(chain, authType, host);
            if (checked == null || checked.isEmpty() || checked.get(0) == null) {
                throw new CertificateException("empty verified chain");
            }
            return checked;
        } catch (CertificateException e) {
            primaryErr = e;
        }
        try {
            List<X509Certificate> checked = fallback.checkServerTrusted(chain, authType, host);
            if (checked == null || checked.isEmpty() || checked.get(0) == null) {
                throw new CertificateException("empty verified chain");
            }
            return checked;
        } catch (CertificateException fallbackErr) {
            if (fallbackErr != primaryErr) {
                primaryErr.addSuppressed(fallbackErr);
            }
            throw primaryErr;
        }
    }

    /** Verifies the optional developer leaf DER SHA-256 pin after chain and host validation. */
    public static void verifyLeafPin(List<X509Certificate> checked, byte[] expectPin)
            throws CertificateException {
        if (checked == null || checked.isEmpty() || checked.get(0) == null
                || expectPin == null || expectPin.length != 32) {
            throw new CertificateException("pin");
        }
        try {
            byte[] got = MessageDigest.getInstance("SHA-256").digest(checked.get(0).getEncoded());
            if (!PinPolicy.accept(true, true, got, expectPin)) {
                throw new CertificateException("pin");
            }
        } catch (CertificateException e) {
            throw e;
        } catch (Exception e) {
            throw new CertificateException("pin");
        }
    }

    private static void addIssuers(List<X509Certificate> out, X509Certificate[] src) {
        if (src == null) {
            return;
        }
        for (int i = 0; i < src.length; i++) {
            if (src[i] != null) {
                out.add(src[i]);
            }
        }
    }
}
