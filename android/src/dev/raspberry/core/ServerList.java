package dev.raspberry.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The player's server list, kept in files under one directory (files/raspberry on a device), the same model as iOS
 * RBServerList. Players add servers (servers.json) and pick one; the pick is used by the next start only
 * (endpoint-next.json). A sign-in records the server it was made on (endpoint-last.json), and later starts connect
 * there. The built-in endpoint is used until the first sign-in. A switch needs a restart: the native routing is set
 * up once.
 */
public final class ServerList {
    static final String SAVED = "servers.json";
    static final String NEXT = "endpoint-next.json";
    static final String LAST = "endpoint-last.json";
    private static final int[] CLIENT_PORTS = {80, 443, 10000, 10123};

    private final File dir;
    private String running; // what this run connected to (start), or null for the built-in endpoint

    public ServerList(File dir) {
        this.dir = dir;
    }

    /**
     * The saved servers in order, each {host, ports, name}; ports is a map such as "443=8443,80=8080", or ""; name is
     * the player's name for it, or "".
     */
    public List<String[]> saved() {
        List<String[]> out = new ArrayList<String[]>();
        String text = read(SAVED);
        if (text == null) {
            return out;
        }
        Object top;
        try {
            top = Json.parse(text);
        } catch (IllegalArgumentException e) {
            return out;
        }
        if (!(top instanceof List)) {
            return out;
        }
        for (Object item : (List<?>) top) {
            if (!(item instanceof Map)) {
                continue;
            }
            Object host = ((Map<?, ?>) item).get("host");
            Object ports = ((Map<?, ?>) item).get("ports");
            if (host instanceof String && ((String) host).length() > 0) {
                out.add(new String[] {(String) host, ports instanceof String ? (String) ports : "",
                        nameOf(((Map<?, ?>) item).get("name"))});
            }
        }
        return out;
    }

    /**
     * The descriptor JSON for host and an optional port map ("client=server,...", client ports 80, 443, 10000,
     * 10123; unlisted ports map to themselves), or null when it is not a valid endpoint.
     */
    public static String descriptor(String host, String ports) {
        String h = host == null ? "" : host.trim();
        if (h.length() == 0) {
            return null;
        }
        int[] mapped = CLIENT_PORTS.clone();
        String p = ports == null ? "" : ports.trim();
        if (p.length() > 0) {
            for (String pair : p.split(",", -1)) {
                String[] kv = pair.split("=", -1);
                if (kv.length != 2) {
                    return null;
                }
                String client = kv[0].trim();
                String server = kv[1].trim();
                int index = -1;
                for (int i = 0; i < CLIENT_PORTS.length; i++) {
                    if (String.valueOf(CLIENT_PORTS[i]).equals(client)) {
                        index = i;
                    }
                }
                int value;
                try {
                    value = Integer.parseInt(server);
                } catch (NumberFormatException e) {
                    return null;
                }
                if (index < 0 || value < 1 || value > 65535 || !String.valueOf(value).equals(server)) {
                    return null;
                }
                mapped[index] = value;
            }
        }
        StringBuilder b = new StringBuilder();
        b.append("{\"host\":").append(quote(h)).append(",\"ports\":{");
        for (int i = 0; i < CLIENT_PORTS.length; i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append('"').append(CLIENT_PORTS[i]).append("\":").append(mapped[i]);
        }
        b.append("},\"v\":1}");
        String json = b.toString();
        return valid(json) ? json : null;
    }

    /**
     * Writes a packaged default list (same format as servers.json) when the player has no saved list yet, so a build
     * can ship extra servers beside the built-in one. Invalid entries are dropped; a list the player edited is kept.
     */
    public void seed(String json) {
        if (json == null || new File(dir, SAVED).exists()) {
            return;
        }
        Object top;
        try {
            top = Json.parse(json);
        } catch (IllegalArgumentException e) {
            return;
        }
        if (!(top instanceof List)) {
            return;
        }
        List<String[]> list = new ArrayList<String[]>();
        for (Object item : (List<?>) top) {
            if (!(item instanceof Map)) {
                continue;
            }
            Object host = ((Map<?, ?>) item).get("host");
            Object ports = ((Map<?, ?>) item).get("ports");
            String p = ports instanceof String ? ((String) ports).trim() : "";
            if (host instanceof String && descriptor((String) host, p) != null) {
                String[] entry = {((String) host).trim(), p, nameOf(((Map<?, ?>) item).get("name"))};
                if (indexOf(list, entry) < 0) {
                    list.add(entry);
                }
            }
        }
        writeSaved(list);
    }

    /** Adds (or moves to the end) a valid server; name may be null or "". */
    public boolean save(String host, String ports, String name) {
        if (descriptor(host, ports) == null) {
            return false;
        }
        String[] entry = {host.trim(), ports == null ? "" : ports.trim(), nameOf(name)};
        List<String[]> list = saved();
        removeEntry(list, entry);
        list.add(entry);
        return writeSaved(list);
    }

    /**
     * Replaces a saved server in place. When the old one is the current server the next start uses the new one;
     * when it is the last signed-in server, that record follows the edit.
     */
    public boolean replace(String oldHost, String oldPorts, String host, String ports, String name) {
        String oldData = descriptor(oldHost, oldPorts);
        String newData = descriptor(host, ports);
        if (newData == null) {
            return false;
        }
        String[] entry = {host.trim(), ports == null ? "" : ports.trim(), nameOf(name)};
        List<String[]> list = saved();
        int index = indexOf(list, new String[] {oldHost, oldPorts});
        if (index < 0) {
            return false;
        }
        list.set(index, entry);
        for (int i = list.size() - 1; i >= 0; i--) {
            if (i != index && same(list.get(i), entry)) {
                list.remove(i);
            }
        }
        if (!writeSaved(list)) {
            return false;
        }
        if (oldData == null) {
            return true;
        }
        if (oldData.equals(read(LAST))) {
            write(LAST, newData);
        }
        if (oldData.equals(read(NEXT)) || oldData.equals(running)) {
            return write(NEXT, newData);
        }
        return true;
    }

    /** Removes a saved server with any pick or sign-in record of it. */
    public void remove(String host, String ports) {
        String data = descriptor(host, ports);
        if (data != null) {
            for (String name : new String[] {NEXT, LAST}) {
                if (data.equals(read(name))) {
                    new File(dir, name).delete();
                }
            }
        }
        List<String[]> list = saved();
        removeEntry(list, new String[] {host, ports});
        writeSaved(list);
    }

    /** Picks host/ports for the next start. */
    public boolean choose(String host, String ports) {
        String data = descriptor(host, ports);
        return data != null && write(NEXT, data);
    }

    /** Picks the built-in endpoint (its descriptor text) for the next start. */
    public void chooseBuiltIn(String builtIn) {
        if (builtIn == null || !valid(builtIn) || !write(NEXT, builtIn)) {
            new File(dir, NEXT).delete();
        }
    }

    /** Once per run, at start: the descriptor to connect to (the pick, which is used up, else the last signed-in). */
    public String start() {
        String next = read(NEXT);
        new File(dir, NEXT).delete(); // a pick is for one start; a sign-in makes it stick
        if (next == null || !valid(next)) {
            next = null;
        }
        String last = read(LAST);
        running = next != null ? next : (last != null && valid(last) ? last : null);
        return running;
    }

    /** Records the server this run connected to as the last signed-in one. */
    public void recordSignIn() {
        if (running != null) {
            write(LAST, running);
        } else {
            new File(dir, LAST).delete();
        }
    }

    public boolean isCurrent(String host, String ports) {
        String data = descriptor(host, ports);
        return data != null && data.equals(running);
    }

    /** The host this run is connected to, or builtInHost. */
    public String currentHost(String builtInHost) {
        return hostOf(running, builtInHost);
    }

    /** The player's name for the saved server this run is connected to, or null. */
    public String currentName() {
        for (String[] server : saved()) {
            if (server[2].length() > 0 && isCurrent(server[0], server[1])) {
                return server[2];
            }
        }
        return null;
    }

    /** naot-client: the SignInText key of the default name of a known host (the Festivity and Naot servers), or null. */
    public static String defaultNameKey(String host) {
        String h = host == null ? "" : host.toLowerCase(java.util.Locale.ROOT);
        if (h.equals("cherry.festivity.moe")) {
            return "server.name.festivity";
        }
        if (h.equals("168-110-12-27.sslip.io")) {
            return "server.name.naot";
        }
        return null;
    }

    /** The player's name for the last signed-in server, or null. */
    public String fallbackName() {
        String last = read(LAST);
        for (String[] server : saved()) {
            if (last != null && server[2].length() > 0 && last.equals(descriptor(server[0], server[1]))) {
                return server[2];
            }
        }
        return null;
    }

    private static String nameOf(Object name) {
        return name instanceof String ? ((String) name).trim() : "";
    }

    /** The host the next start uses when nothing is picked: the last signed-in server's, else builtInHost. */
    public String fallbackHost(String builtInHost) {
        return hostOf(read(LAST), builtInHost);
    }

    private static String hostOf(String json, String otherwise) {
        if (json != null) {
            try {
                return Descriptor.parse(json).host();
            } catch (IllegalArgumentException e) {
                // fall through
            }
        }
        return otherwise;
    }

    static boolean valid(String json) {
        try {
            Descriptor.parse(json);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // Same host and ports, whatever the names.
    private static boolean same(String[] a, String[] b) {
        return a[0].equals(b[0]) && a[1].equals(b[1]);
    }

    private static int indexOf(List<String[]> list, String[] entry) {
        for (int i = 0; i < list.size(); i++) {
            if (same(list.get(i), entry)) {
                return i;
            }
        }
        return -1;
    }

    private static void removeEntry(List<String[]> list, String[] entry) {
        int i;
        while ((i = indexOf(list, entry)) >= 0) {
            list.remove(i);
        }
    }

    private boolean writeSaved(List<String[]> list) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append("{\"host\":").append(quote(list.get(i)[0]))
                    .append(",\"ports\":").append(quote(list.get(i)[1]))
                    .append(",\"name\":").append(quote(list.get(i)[2])).append('}');
        }
        return write(SAVED, b.append(']').toString());
    }

    static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }

    private String read(String name) {
        File f = new File(dir, name);
        if (!f.isFile() || f.length() > Descriptor.MAX_CHARS) {
            return null;
        }
        InputStream in = null;
        try {
            in = new FileInputStream(f);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (IOException e) {
                    // ignore
                }
            }
        }
    }

    // Write a temp file, then rename: a switch kills the process right after.
    private boolean write(String name, String text) {
        if (!dir.isDirectory() && !dir.mkdirs()) {
            return false;
        }
        File tmp = new File(dir, name + ".tmp");
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(tmp);
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        } catch (IOException e) {
            tmp.delete();
            return false;
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (IOException e) {
                    // ignore
                }
            }
        }
        return tmp.renameTo(new File(dir, name));
    }
}
