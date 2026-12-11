package io.github.begdebekir.burp.chunkhunter;

import io.github.begdebekir.burp.common.MiniJson;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reconstructs the full list of code-split chunks of a single-page application from what the bundler ships to the
 * browser: the webpack runtime's chunk-URL function ({@code __webpack_require__.u} / {@code jsonpScriptSrc}), a Vite
 * {@code manifest.json}, Vite/Rollup/esbuild {@code import()} and {@code __vite__mapDeps} lists (Angular lazy routes
 * included), and the Next.js {@code _buildManifest.js} / {@code _ssgManifest.js}. Pure functions, no I/O.
 */
public final class ChunkMaps {
    private ChunkMaps() {}

    /** The kind of chunk map, i.e. where the chunk list was read from. */
    public enum Kind {
        WEBPACK("webpack runtime chunk map"),
        VITE_MANIFEST("Vite manifest.json"),
        ESM_IMPORTS("ES module dynamic imports (Vite / Rollup / esbuild)"),
        ANGULAR("Angular lazy routes (dynamic imports)"),
        NEXT_BUILD("Next.js _buildManifest.js"),
        NEXT_SSG("Next.js _ssgManifest.js");

        public final String label;

        Kind(String label) { this.label = label; }
    }

    /** One chunk the application can load: display name, absolute URL, and the client route it serves (or null). */
    public record Entry(String name, String url, String route) {}

    /**
     * A chunk map found in one response. {@code routes} are client routes the map itself lists (Next.js pages);
     * {@code probes} are same-origin URLs of build manifests worth requesting on an explicit user action.
     */
    public record ChunkMap(Kind kind, String source, List<Entry> entries, List<String> routes, List<String> probes) {}

    static final int MAX_ENTRIES = 2000;

    /** Every chunk map in a response body (JavaScript, HTML with inline runtime, or a JSON manifest). */
    public static List<ChunkMap> find(String url, String body) {
        List<ChunkMap> out = new ArrayList<>();
        if (url == null || body == null || body.isEmpty()) return out;
        String t = body.stripLeading();
        if (t.startsWith("{")) {
            ChunkMap v = viteManifest(url, t);
            if (v != null) out.add(v);
            return out;
        }
        ChunkMap w = webpack(url, body);
        if (w != null) out.add(w);
        ChunkMap n = nextBuild(url, body);
        if (n != null) out.add(n);
        ChunkMap s = nextSsg(url, body);
        if (s != null) out.add(s);
        ChunkMap e = esmImports(url, body);
        if (e != null) out.add(e);
        return out;
    }

    // ------------------------------------------------------------------ URL helpers

    /** scheme://host[:port] in lower case, default ports omitted; null for a non-http(s) URL. */
    public static String origin(String url) {
        try {
            URI u = URI.create(url.trim());
            String s = u.getScheme();
            if (s == null || u.getHost() == null) return null;
            s = s.toLowerCase(Locale.ROOT);
            if (!s.equals("http") && !s.equals("https")) return null;
            int p = u.getPort();
            boolean def = p < 0 || (s.equals("http") && p == 80) || (s.equals("https") && p == 443);
            return s + "://" + u.getHost().toLowerCase(Locale.ROOT) + (def ? "" : ":" + p);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public static boolean sameOrigin(String a, String b) {
        String oa = origin(a);
        return oa != null && oa.equals(origin(b));
    }

    /** URL without fragment and query, origin normalised: the key used to compare chunks with traffic. */
    public static String normalize(String url) {
        if (url == null) return "";
        String u = url;
        int h = u.indexOf('#');
        if (h >= 0) u = u.substring(0, h);
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        String o = origin(u);
        if (o == null) return u;
        int start = u.indexOf("://") + 3;
        int slash = u.indexOf('/', start);
        return o + (slash < 0 ? "/" : u.substring(slash));
    }

    /** Resolve a reference against a base URL; null when it is not an http(s) URL. */
    public static String resolve(String base, String ref) {
        try {
            String r = ref.trim();
            if (r.startsWith("//")) r = URI.create(base).getScheme() + ":" + r;
            URI u = URI.create(base).resolve(r);
            String s = u.getScheme();
            return s != null && (s.equalsIgnoreCase("http") || s.equalsIgnoreCase("https")) ? u.normalize().toString() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The directory of a URL (everything up to and including the last '/'). */
    static String dir(String url) {
        String u = url;
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        int h = u.indexOf('#');
        if (h >= 0) u = u.substring(0, h);
        int start = u.indexOf("://");
        int slash = u.lastIndexOf('/');
        if (slash <= start + 2) return u + "/";
        return u.substring(0, slash + 1);
    }

    static boolean isScript(String ref) {
        String r = ref.toLowerCase(Locale.ROOT);
        int q = r.indexOf('?');
        if (q >= 0) r = r.substring(0, q);
        return r.endsWith(".js") || r.endsWith(".mjs");
    }

    // ------------------------------------------------------------------ JavaScript mini-parsing

    /** The expression starting at {@code i}, up to the first top-level ';', ',' or closing bracket. */
    static String expressionAt(String s, int i) {
        int depth = 0;
        char quote = 0;
        int limit = Math.min(s.length(), i + 50_000);
        for (int j = i; j < limit; j++) {
            char c = s.charAt(j);
            if (quote != 0) {
                if (c == '\\') { j++; continue; }
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'' || c == '`') { quote = c; continue; }
            if (c == '(' || c == '[' || c == '{') depth++;
            else if (c == ')' || c == ']' || c == '}') {
                if (depth == 0) return s.substring(i, j);
                depth--;
            } else if ((c == ';' || c == ',') && depth == 0) {
                return s.substring(i, j);
            }
        }
        return null;
    }

    /** Split on a top-level separator (outside strings and brackets). */
    static List<String> splitTop(String s, String sep) {
        List<String> out = new ArrayList<>();
        int depth = 0;
        char quote = 0;
        int last = 0;
        for (int j = 0; j < s.length(); j++) {
            char c = s.charAt(j);
            if (quote != 0) {
                if (c == '\\') { j++; continue; }
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'' || c == '`') { quote = c; continue; }
            if (c == '(' || c == '[' || c == '{') depth++;
            else if (c == ')' || c == ']' || c == '}') depth--;
            else if (depth == 0 && s.startsWith(sep, j)) {
                out.add(s.substring(last, j));
                last = j + sep.length();
                j += sep.length() - 1;
            }
        }
        out.add(s.substring(last));
        return out;
    }

    /** Index of the bracket matching the one at {@code open}, or -1. */
    static int matching(String s, int open) {
        int depth = 0;
        char quote = 0;
        for (int j = open; j < s.length(); j++) {
            char c = s.charAt(j);
            if (quote != 0) {
                if (c == '\\') { j++; continue; }
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'' || c == '`') { quote = c; continue; }
            if (c == '(' || c == '[' || c == '{') depth++;
            else if (c == ')' || c == ']' || c == '}') {
                depth--;
                if (depth == 0) return j;
            }
        }
        return -1;
    }

    /** The value of a JS string literal (simple escapes), or null when {@code t} is not one. */
    static String literal(String t) {
        String s = t.trim();
        if (s.length() < 2) return null;
        char q = s.charAt(0);
        if ((q != '"' && q != '\'' && q != '`') || s.charAt(s.length() - 1) != q) return null;
        String inner = s.substring(1, s.length() - 1);
        if (q == '`' && inner.contains("${")) return null;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < inner.length(); i++) {
            char c = inner.charAt(i);
            if (c == q) return null; // two literals, not one
            if (c != '\\' || i + 1 >= inner.length()) { sb.append(c); continue; }
            char n = inner.charAt(++i);
            if (n == 'u' && i + 4 < inner.length()) {
                try {
                    sb.append((char) Integer.parseInt(inner.substring(i + 1, i + 5), 16));
                    i += 4;
                    continue;
                } catch (NumberFormatException ignored) {
                    // fall through: keep the character
                }
            }
            sb.append(switch (n) { case 'n' -> '\n'; case 't' -> '\t'; default -> n; });
        }
        return sb.toString();
    }

    static final Pattern OBJ_PAIR = Pattern.compile(
            "(?:\"((?:[^\"\\\\]|\\\\.)*)\"|'((?:[^'\\\\]|\\\\.)*)'|([\\w$.\\-]+))\\s*:\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|'((?:[^'\\\\]|\\\\.)*)')");

    /** A JS object literal whose values are all strings ({"1":"a",2:'b'}), or null when it is something else. */
    static Map<String, String> stringObject(String t) {
        String s = t.trim();
        if (!s.startsWith("{") || !s.endsWith("}")) return null;
        String inner = s.substring(1, s.length() - 1).trim();
        Map<String, String> out = new LinkedHashMap<>();
        if (inner.isEmpty()) return out;
        for (String pair : splitTop(inner, ",")) {
            if (pair.isBlank()) continue;
            Matcher m = OBJ_PAIR.matcher(pair.trim());
            if (!m.matches()) return null;
            String k = m.group(1) != null ? m.group(1) : m.group(2) != null ? m.group(2) : m.group(3);
            String v = m.group(4) != null ? m.group(4) : m.group(5);
            out.put(k, v);
        }
        return out;
    }

    // ------------------------------------------------------------------ webpack

    /** One term of the chunk-URL expression. */
    record Term(int kind, String text, Map<String, String> map, Term fallback) {
        static final int LIT = 0, ID = 1, PUBLIC = 2, MAP = 3;
    }

    static final Pattern WP_U = Pattern.compile(
            "(__webpack_require__|(?<![\\w$.])[A-Za-z_$][\\w$]{0,2})\\.u\\s*=\\s*(?:function\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\s*\\{\\s*return\\s+"
                    + "|\\(?\\s*([A-Za-z_$][\\w$]*)\\s*\\)?\\s*=>\\s*(?:\\{\\s*return\\s+)?)");
    static final Pattern WP4 = Pattern.compile(
            "function\\s*[\\w$]*\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\s*\\{\\s*return\\s+(?=(__webpack_require__|[A-Za-z_$][\\w$]{0,2})\\.p\\s*\\+)");

    static List<Term> terms(String expr, String param, String recv) {
        List<Term> out = new ArrayList<>();
        for (String part : splitTop(expr, "+")) {
            List<Term> t = term(part.trim(), param, recv);
            if (t == null) return null;
            out.addAll(t);
        }
        return out;
    }

    static List<Term> term(String t, String param, String recv) {
        if (t.isEmpty()) return null;
        if (t.startsWith("(") && matching(t, 0) == t.length() - 1) {
            String inner = t.substring(1, t.length() - 1).trim();
            List<String> or = splitTop(inner, "||");
            if (or.size() == 2) {
                List<Term> left = term(or.get(0).trim(), param, recv);
                List<Term> right = term(or.get(1).trim(), param, recv);
                if (left == null || right == null || left.size() != 1 || right.size() != 1 || left.get(0).kind() != Term.MAP) return null;
                Term l = left.get(0);
                return List.of(new Term(Term.MAP, null, l.map(), right.get(0)));
            }
            return terms(inner, param, recv);
        }
        String lit = literal(t);
        if (lit != null) return List.of(new Term(Term.LIT, lit, null, null));
        if (t.equals(param)) return List.of(new Term(Term.ID, null, null, null));
        if (t.equals(recv + ".p") || t.equals("__webpack_require__.p")) return List.of(new Term(Term.PUBLIC, null, null, null));
        if (t.startsWith("{")) {
            int close = matching(t, 0);
            if (close > 0) {
                String rest = t.substring(close + 1).replaceAll("\\s", "");
                if (rest.equals("[" + param + "]")) {
                    Map<String, String> m = stringObject(t.substring(0, close + 1));
                    if (m != null) return List.of(new Term(Term.MAP, null, m, null));
                }
            }
        }
        return null;
    }

    /** Evaluate the chunk-URL expression for one chunk id; null when webpack would not produce a URL for it. */
    static String eval(List<Term> ts, String id) {
        StringBuilder sb = new StringBuilder();
        for (Term t : ts) {
            switch (t.kind()) {
                case Term.LIT -> sb.append(t.text());
                case Term.ID -> sb.append(id);
                case Term.PUBLIC -> { }
                default -> {
                    String v = t.map().get(id);
                    if (v == null) {
                        Term f = t.fallback();
                        if (f == null) return null;
                        if (f.kind() == Term.ID) v = id;
                        else if (f.kind() == Term.LIT) v = f.text();
                        else return null;
                    }
                    sb.append(v);
                }
            }
        }
        return sb.toString();
    }

    /** The webpack chunk map of a runtime (or an HTML page with the runtime inlined), or null. */
    static ChunkMap webpack(String url, String body) {
        String recv = null, param = null, expr = null;
        Matcher m = WP_U.matcher(body);
        while (m.find()) {
            String p = m.group(2) != null ? m.group(2) : m.group(3);
            String e = expressionAt(body, m.end());
            if (e != null && e.contains(".js")) { recv = m.group(1); param = p; expr = e; break; }
        }
        if (expr == null) {
            Matcher m4 = WP4.matcher(body);
            while (m4.find()) {
                String e = expressionAt(body, m4.end());
                if (e != null && e.contains(".js")) { recv = m4.group(2); param = m4.group(1); expr = e; break; }
            }
        }
        if (expr == null) return null;
        List<Term> ts = terms(expr, param, recv);
        if (ts == null) return null;

        // Chunk ids: the keys of the lookups webpack needs for every chunk (the hash map); else the named ones,
        // else every id passed to the chunk loader (recv.e("id")).
        Set<String> ids = new LinkedHashSet<>();
        Map<String, String> names = null;
        for (Term t : ts) {
            if (t.kind() != Term.MAP) continue;
            if (t.fallback() == null) ids.addAll(t.map().keySet());
            else if (names == null) names = t.map();
        }
        if (ids.isEmpty() && names != null) ids.addAll(names.keySet());
        // Loader ids only count when no lookup lists every chunk (otherwise that map's keys are authoritative).
        boolean hasHashMap = ts.stream().anyMatch(t -> t.kind() == Term.MAP && t.fallback() == null);
        if (!hasHashMap) {
            Matcher le = Pattern.compile("(?<![\\w$])" + Pattern.quote(recv) + "\\.e\\(\\s*[\"']?([\\w\\-/.]{1,80})[\"']?\\s*\\)").matcher(body);
            while (le.find() && ids.size() < MAX_ENTRIES) ids.add(le.group(1));
        }
        if (ids.isEmpty()) return null;

        String base = publicPath(url, body, recv);
        if (base == null) return null;
        List<Entry> entries = new ArrayList<>();
        Set<String> urls = new LinkedHashSet<>();
        for (String id : ids) {
            String rel = eval(ts, id);
            if (rel == null || !isScript(rel)) continue;
            String abs = resolve(base, rel);
            if (abs == null || !urls.add(abs)) continue;
            String name = names != null && names.get(id) != null ? names.get(id) : id;
            entries.add(new Entry(name, abs, null));
            if (entries.size() >= MAX_ENTRIES) break;
        }
        return entries.isEmpty() ? null : new ChunkMap(Kind.WEBPACK, url, entries, List.of(), List.of());
    }

    /**
     * The URL chunk paths are relative to: {@code recv.p = "..."} (absolute URL, absolute path, or relative to the
     * runtime script for webpack's automatic public path).
     */
    static String publicPath(String url, String body, String recv) {
        Matcher p = Pattern.compile("(?<![\\w$])" + Pattern.quote(recv) + "\\.p\\s*=\\s*(?:([A-Za-z_$][\\w$]*)\\s*\\+\\s*)?(\"[^\"\\n]*\"|'[^'\\n]*')").matcher(body);
        String scriptDir = dir(url);
        if (!p.find()) return scriptDir; // automatic public path: the runtime's own directory
        String v = literal(p.group(2));
        if (v == null) return scriptDir;
        if (p.group(1) != null) return resolve(scriptDir, v.isEmpty() ? "./" : v); // e.g. r.p = scriptUrl + "../../"
        if (v.equals("auto")) return scriptDir;
        if (v.isEmpty()) return origin(url) == null ? null : origin(url) + "/";
        if (v.startsWith("/") || v.startsWith("http://") || v.startsWith("https://") || v.startsWith("//")) {
            String r = resolve(url, v);
            return r == null ? null : (r.endsWith("/") ? r : r + "/");
        }
        String o = origin(url);
        return o == null ? null : resolve(o + "/", v.endsWith("/") ? v : v + "/");
    }

    // ------------------------------------------------------------------ Vite manifest.json

    /** A Vite build manifest ({@code {"src/x.ts": {"file": "assets/x-123.js", ...}}}), or null. */
    static ChunkMap viteManifest(String url, String body) {
        Map<String, Object> o = MiniJson.asObject(MiniJson.tryParse(body));
        if (o == null || o.isEmpty()) return null;
        String base = dir(url);
        if (base.endsWith("/.vite/")) base = base.substring(0, base.length() - ".vite/".length());
        List<Entry> entries = new ArrayList<>();
        Set<String> urls = new LinkedHashSet<>();
        for (Map.Entry<String, Object> e : o.entrySet()) {
            Map<String, Object> v = MiniJson.asObject(e.getValue());
            if (v == null || !(v.get("file") instanceof String file)) return null; // not a Vite manifest (e.g. a PWA manifest)
            if (!isScript(file)) continue;
            String abs = resolve(base, file);
            if (abs == null || !urls.add(abs)) continue;
            String tag = Boolean.TRUE.equals(v.get("isDynamicEntry")) ? " (lazy)" : Boolean.TRUE.equals(v.get("isEntry")) ? " (entry)" : "";
            entries.add(new Entry(e.getKey() + tag, abs, null));
            if (entries.size() >= MAX_ENTRIES) break;
        }
        return entries.isEmpty() ? null : new ChunkMap(Kind.VITE_MANIFEST, url, entries, List.of(), List.of());
    }

    // ------------------------------------------------------------------ ES module import() / Vite preload lists

    static final Pattern DYN_IMPORT = Pattern.compile("(?<![\\w$.])import\\(\\s*([\"'`])([^\"'`\\s]{1,300}?\\.m?js)\\1\\s*\\)");
    static final Pattern VITE_DEPS = Pattern.compile("(?:\\bm\\.f\\s*=\\s*|__vitePreload\\(\\s*\\(\\)\\s*=>\\s*import\\([^)]{1,300}\\)\\s*,\\s*)\\[");
    static final Pattern STRING = Pattern.compile("\"((?:[^\"\\\\\\n]|\\\\.){1,300})\"|'((?:[^'\\\\\\n]|\\\\.){1,300})'");

    static ChunkMap esmImports(String url, String body) {
        String self = normalize(url);
        Set<String> urls = new LinkedHashSet<>();
        List<Entry> entries = new ArrayList<>();
        Matcher m = DYN_IMPORT.matcher(body);
        while (m.find() && entries.size() < MAX_ENTRIES) {
            String abs = resolve(url, m.group(2));
            if (abs == null || normalize(abs).equals(self) || !urls.add(normalize(abs))) continue;
            entries.add(new Entry(name(abs), abs, null));
        }
        String viteBase = null;
        Matcher d = VITE_DEPS.matcher(body);
        while (d.find() && entries.size() < MAX_ENTRIES) {
            int close = matching(body, d.end() - 1);
            if (close < 0) continue;
            Matcher s = STRING.matcher(body.substring(d.end(), close));
            while (s.find()) {
                String ref = literal(s.group());
                if (ref == null || !isScript(ref)) continue;
                if (viteBase == null) viteBase = viteBase(url, ref);
                String abs = ref.startsWith("/") || ref.startsWith("http") ? resolve(url, ref) : resolve(viteBase, ref);
                if (abs == null || normalize(abs).equals(self) || !urls.add(normalize(abs))) continue;
                entries.add(new Entry(name(abs), abs, null));
            }
        }
        if (entries.isEmpty()) return null;
        List<String> probes = new ArrayList<>();
        if (body.contains("__vite") || viteBase != null) {
            String b = viteBase != null ? viteBase : viteBase(url, "assets/x.js");
            probes.add(b + ".vite/manifest.json");
            probes.add(b + "manifest.json");
        }
        Kind k = body.contains("loadChildren") || body.contains("loadComponent") ? Kind.ANGULAR : Kind.ESM_IMPORTS;
        return new ChunkMap(k, url, entries, List.of(), probes);
    }

    /**
     * Vite's base: preload paths are relative to it ("assets/x.js"); the script itself lives under it, so the base
     * is the script path up to that first directory (".../app/assets/index.js" + "assets/x.js" -> ".../app/").
     */
    static String viteBase(String scriptUrl, String ref) {
        String o = origin(scriptUrl);
        if (o == null) return scriptUrl;
        int slash = ref.indexOf('/');
        String first = slash > 0 ? ref.substring(0, slash) : null;
        String path = normalize(scriptUrl).substring(o.length());
        if (first != null) {
            int i = path.lastIndexOf("/" + first + "/");
            if (i >= 0) return o + path.substring(0, i + 1);
        }
        return o + "/";
    }

    static String name(String url) {
        String n = normalize(url);
        return n.substring(n.lastIndexOf('/') + 1);
    }

    // ------------------------------------------------------------------ Next.js

    static final Pattern NEXT_FN = Pattern.compile("__BUILD_MANIFEST\\s*=\\s*\\(?\\s*function\\s*\\(([^)]*)\\)");
    static final Pattern NEXT_ROUTE = Pattern.compile("(\"(?:\\\\/|\\\\u002[fF]|/)(?:[^\"\\\\]|\\\\.)*\")\\s*:\\s*\\[");
    static final Pattern NEXT_SSG = Pattern.compile("__SSG_MANIFEST\\s*=\\s*new\\s+Set\\(\\s*\\[");

    /** The Next.js build manifest ({@code self.__BUILD_MANIFEST}): every page route and the chunks that serve it. */
    static ChunkMap nextBuild(String url, String body) {
        int at = body.indexOf("__BUILD_MANIFEST");
        if (at < 0 || !Pattern.compile("__BUILD_MANIFEST\\s*=").matcher(body).find()) return null;
        Map<String, String> params = new LinkedHashMap<>();
        Matcher fn = NEXT_FN.matcher(body);
        if (fn.find()) {
            List<String> names = new ArrayList<>();
            for (String p : fn.group(1).split(",")) names.add(p.trim());
            int call = body.lastIndexOf("}(");
            if (call > fn.end()) {
                int close = matching(body, call + 1);
                if (close > 0) {
                    List<String> args = splitTop(body.substring(call + 2, close), ",");
                    for (int i = 0; i < names.size() && i < args.size(); i++) {
                        String v = literal(args.get(i));
                        if (v != null) params.put(names.get(i), v);
                    }
                }
            }
        }
        int nx = url.indexOf("/_next/");
        String base = nx >= 0 ? url.substring(0, nx + "/_next/".length()) : (origin(url) == null ? null : origin(url) + "/_next/");
        if (base == null) return null;
        Map<String, Integer> uses = new LinkedHashMap<>();
        Map<String, String> routeOf = new LinkedHashMap<>();
        List<String> routes = new ArrayList<>();
        Matcher r = NEXT_ROUTE.matcher(body);
        while (r.find()) {
            String route = literal(r.group(1));
            if (route == null) continue;
            int close = matching(body, r.end() - 1);
            if (close < 0) continue;
            if (!route.startsWith("/_")) routes.add(route);
            for (String item : splitTop(body.substring(r.end(), close), ",")) {
                String it = item.trim();
                String file = literal(it);
                if (file == null) file = params.get(it);
                if (file == null || !isScript(file)) continue;
                uses.merge(file, 1, Integer::sum);
                routeOf.putIfAbsent(file, route);
            }
        }
        // Files referenced only through params (shared chunks) or listed elsewhere in the manifest.
        for (String v : params.values()) if (isScript(v)) uses.putIfAbsent(v, 2);
        List<Entry> entries = new ArrayList<>();
        Set<String> urls = new LinkedHashSet<>();
        for (Map.Entry<String, Integer> e : uses.entrySet()) {
            String abs = resolve(base, e.getKey());
            if (abs == null || !urls.add(abs)) continue;
            String route = e.getValue() == 1 ? routeOf.get(e.getKey()) : null;
            if (route != null && route.startsWith("/_")) route = null;
            entries.add(new Entry(name(abs), abs, route));
            if (entries.size() >= MAX_ENTRIES) break;
        }
        if (entries.isEmpty() && routes.isEmpty()) return null;
        return new ChunkMap(Kind.NEXT_BUILD, url, entries, routes, List.of());
    }

    /** The Next.js SSG manifest: statically generated routes. */
    static ChunkMap nextSsg(String url, String body) {
        Matcher m = NEXT_SSG.matcher(body);
        if (!m.find()) return null;
        int close = matching(body, m.end() - 1);
        if (close < 0) return null;
        List<String> routes = new ArrayList<>();
        Matcher s = STRING.matcher(body.substring(m.end(), close));
        while (s.find()) {
            String v = literal(s.group());
            if (v != null && v.startsWith("/")) routes.add(v);
        }
        return routes.isEmpty() ? null : new ChunkMap(Kind.NEXT_SSG, url, List.of(), routes, List.of());
    }

    static final Pattern NEXT_HTML = Pattern.compile("[\"']((?:[^\"'\\s<>]*?)/_next/static/[\\w\\-]{1,80}/_(?:build|ssg)Manifest\\.js)[\"']");

    /** Same-origin build-manifest URLs an HTML page references (Next.js), worth probing on an explicit action. */
    public static List<String> htmlProbes(String pageUrl, String html) {
        List<String> out = new ArrayList<>();
        if (html == null) return out;
        Matcher m = NEXT_HTML.matcher(html);
        while (m.find() && out.size() < 10) {
            String abs = resolve(pageUrl, m.group(1));
            if (abs != null && sameOrigin(abs, pageUrl) && !out.contains(abs)) out.add(abs);
        }
        return out;
    }
}
