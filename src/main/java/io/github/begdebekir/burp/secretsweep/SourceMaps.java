package io.github.begdebekir.burp.secretsweep;

import io.github.begdebekir.burp.common.MiniJson;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JavaScript source maps: production bundles often ship a {@code .map} whose {@code sourcesContent} holds the original, unminified
 * source files — comments, config files and server-side constants included.
 */
public final class SourceMaps {
    private SourceMaps() {}

    static final Pattern REF = Pattern.compile("//[#@] sourceMappingURL=(?!data:)(\\S+?\\.map)\\s*$", Pattern.MULTILINE);
    static final int MAX_FILES = 3000;
    static final long MAX_TOTAL = 40L * 1024 * 1024;

    /** One original file from a source map. */
    public record Source(String name, String content) {}

    /** Absolute URL of the source map a script points to, or null. Only http(s) URLs are returned. */
    public static String mapUrl(String scriptUrl, String body) {
        if (body == null) return null;
        Matcher m = REF.matcher(body);
        String ref = null;
        while (m.find()) ref = m.group(1); // the last reference wins, as in browsers
        if (ref == null) return null;
        try {
            URI u = URI.create(scriptUrl).resolve(ref.trim());
            String s = u.getScheme();
            return s != null && (s.equalsIgnoreCase("http") || s.equalsIgnoreCase("https")) ? u.toString() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** True when the JSON text is a source map (version + mappings + sources). */
    public static boolean isSourceMap(String body) {
        if (body == null) return false;
        String b = body.stripLeading();
        if (b.startsWith(")]}'")) b = b.substring(b.indexOf('\n') + 1);
        if (!b.startsWith("{") || !b.contains("\"mappings\"") || !b.contains("\"sources\"")) return false;
        return MiniJson.asObject(MiniJson.tryParse(b)) != null;
    }

    /** The original files embedded in a source map (sourcesContent); files without content are skipped. */
    public static List<Source> sources(String body) {
        List<Source> out = new ArrayList<>();
        if (body == null) return out;
        String b = body.stripLeading();
        if (b.startsWith(")]}'")) b = b.substring(b.indexOf('\n') + 1);
        Map<String, Object> map = MiniJson.asObject(MiniJson.tryParse(b));
        if (map == null) return out;
        List<Object> sections = MiniJson.asList(map.get("sections"));
        if (sections != null) { // indexed source map
            for (Object sec : sections) {
                Map<String, Object> s = MiniJson.asObject(sec);
                Map<String, Object> inner = s == null ? null : MiniJson.asObject(s.get("map"));
                if (inner != null) out.addAll(sources(MiniJson.compact(inner)));
            }
            return out;
        }
        List<Object> names = MiniJson.asList(map.get("sources"));
        List<Object> contents = MiniJson.asList(map.get("sourcesContent"));
        if (names == null || contents == null) return out;
        long total = 0;
        for (int i = 0; i < contents.size() && i < MAX_FILES; i++) {
            if (!(contents.get(i) instanceof String c) || c.isEmpty()) continue;
            total += c.length();
            if (total > MAX_TOTAL) break;
            String name = i < names.size() && names.get(i) != null ? String.valueOf(names.get(i)) : "source " + (i + 1);
            out.add(new Source(name.replaceFirst("^webpack:///", ""), c));
        }
        return out;
    }
}
