package io.github.begdebekir.burp.chunkhunter;

import io.github.begdebekir.burp.common.Text;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a JavaScript chunk reveals: client routes (router definitions), API endpoints and other paths/URLs,
 * role / permission / feature-flag checks near route guards, source-map references, and secrets (SecretSweep rules,
 * always masked). Pure functions, no I/O.
 */
public final class Extract {
    private Extract() {}

    public enum Type {
        ROUTE("Client route"),
        API("API endpoint"),
        PATH("Path / URL"),
        ACCESS("Role / permission / flag"),
        SOURCE_MAP("Source map"),
        SECRET("Secret");

        public final String label;

        Type(String label) { this.label = label; }

        public static Type of(String label) {
            for (Type t : values()) if (t.label.equals(label)) return t;
            return null;
        }
    }

    /**
     * One finding. {@code value} is what is displayed and stored (a secret is masked); {@code raw} is the unmasked
     * secret, used only to highlight the evidence and never displayed or stored; {@code rule} is set for secrets.
     */
    public record Finding(Type type, String value, String context, Secrets.Rule rule, String raw) {}

    static final int MAX_PER_TYPE = 300;

    // ------------------------------------------------------------------ routes

    static final Pattern ROUTE_PATH = Pattern.compile("[{,]\\s*[\"']?path[\"']?\\s*:\\s*([\"'`])([^\"'`\\s]{1,150})\\1");
    static final Pattern ROUTE_CTX = Pattern.compile(
            "[{,]\\s*[\"']?(?:component|element|Component|loadChildren|loadComponent|children|redirectTo|lazy|canActivate|canMatch|canLoad"
                    + "|beforeEnter|pathMatch|exact|render|errorElement|loader)[\"']?\\s*:");
    static final Pattern ROUTE_VALUE = Pattern.compile("[A-Za-z0-9_\\-/:.*?()\\[\\]{}+]+");
    static final Pattern FILEISH = Pattern.compile("(?i)\\.(m?js|map|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|json|html?)$");

    // ------------------------------------------------------------------ access checks

    record AccessRule(Pattern pattern, String label, int group) {}

    static final String NAME = "([A-Za-z0-9_:.\\-]{2,60})";
    static final List<AccessRule> ACCESS_RULES = List.of(
            new AccessRule(Pattern.compile("(?i)[{,]\\s*[\"']?(?:roles|requiredRoles?|allowedRoles|requiresRole|minRole|userRoles|authorizedRoles)[\"']?\\s*:\\s*\\[?\\s*([\"'])" + NAME + "\\1"), "role", 2),
            new AccessRule(Pattern.compile("(?i)[{,]\\s*[\"']?(?:permissions?|requiredPermissions?|requiresPermission|authorities|requiredAuthorities|requiredScopes|privileges?)[\"']?\\s*:\\s*\\[?\\s*([\"'])" + NAME + "\\1"), "permission", 2),
            new AccessRule(Pattern.compile("\\b(?:hasRole|hasAnyRole|isInRole|userHasRole|checkRole|requireRole)\\(\\s*([\"'])" + NAME + "\\1"), "role check", 2),
            new AccessRule(Pattern.compile("\\b(?:hasPermission|hasAnyPermission|hasAuthority|hasAnyAuthority|isGranted|checkPermission|requirePermission|hasScope)\\(\\s*([\"'])" + NAME + "\\1"), "permission check", 2),
            new AccessRule(Pattern.compile("\\b(?:role|userRole|accountType|userType)\\s*(?:===?|!==?)\\s*([\"'])" + NAME + "\\1"), "role comparison", 2),
            new AccessRule(Pattern.compile("\\b(?:roles|permissions|scopes|authorities|groups)\\s*\\.\\s*(?:includes|indexOf|has|some)\\(\\s*([\"'])" + NAME + "\\1"), "role / permission membership", 2),
            new AccessRule(Pattern.compile("\\b(?:isEnabled|isFeatureEnabled|featureEnabled|isFlagEnabled|useFeature|useFeatureFlag|useFlag|getFlag|getFeatureFlag|flagEnabled|checkFeature|hasFeature)\\(\\s*([\"'])([A-Za-z0-9_.:\\-]{2,80})\\1"), "feature flag", 2),
            new AccessRule(Pattern.compile("\\bfeatureFlags?\\s*(?:\\?\\.|\\.)\\s*([A-Za-z_][\\w]{2,60})\\b"), "feature flag", 1),
            new AccessRule(Pattern.compile("\\b(?:canActivate|canActivateChild|canLoad|canMatch)\\s*:\\s*\\[\\s*([A-Za-z_$][\\w$]{2,60})"), "route guard", 1));

    static final Set<String> NOT_ACCESS = Set.of(
            // ARIA roles and browser permission states compared in UI code
            "button", "dialog", "link", "menu", "menuitem", "tab", "tabpanel", "alert", "presentation", "img", "listbox",
            "option", "checkbox", "radio", "textbox", "tooltip", "grid", "row", "cell", "list", "listitem", "heading",
            "navigation", "banner", "main", "region", "search", "status", "progressbar", "separator", "switch", "group",
            "tablist", "toolbar", "tree", "treeitem", "combobox", "form", "article", "none", "granted", "denied", "default",
            "prompt", "length", "map", "forEach", "filter", "includes", "has", "get", "set", "size", "push", "keys", "values");

    // ------------------------------------------------------------------ source maps

    static final Pattern MAP_REF = Pattern.compile("//[#@] sourceMappingURL=(?!data:)(\\S+?\\.map)\\s*$", Pattern.MULTILINE);

    /** Absolute URL of the source map a script points to, or null (same logic as SecretSweep). */
    public static String sourceMapUrl(String scriptUrl, String body) {
        if (body == null) return null;
        Matcher m = MAP_REF.matcher(body);
        String ref = null;
        while (m.find()) ref = m.group(1);
        if (ref == null) return null;
        try {
            URI u = URI.create(scriptUrl).resolve(ref.trim());
            String s = u.getScheme();
            return s != null && (s.equalsIgnoreCase("http") || s.equalsIgnoreCase("https")) ? u.toString() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // ------------------------------------------------------------------ extraction

    static final Pattern API_LIKE = Pattern.compile("(?i)(?:^|[/.])(?:api|apis|graphql|gql|rest|rpc|v\\d{1,2}|internal|admin-api|oauth2?|auth|ws)(?:[/?.]|$)");

    /** Everything worth reporting in one chunk. */
    public static List<Finding> extract(String url, String js) {
        return extract(url, js, true);
    }

    static List<Finding> extract(String url, String js, boolean withSecrets) {
        List<Finding> out = new ArrayList<>();
        if (js == null || js.isEmpty()) return out;
        Set<String> seen = new LinkedHashSet<>();

        Set<String> routes = routes(js);
        for (String r : routes) add(out, seen, new Finding(Type.ROUTE, r, context(js, r), null, null));

        for (String e : Secrets.endpoints(js, 1000)) {
            if (routes.contains(e) || FILEISH.matcher(stripQuery(e)).find()) continue;
            Type t = API_LIKE.matcher(stripQuery(e)).find() ? Type.API : Type.PATH;
            add(out, seen, new Finding(t, e, context(js, e), null, null));
        }

        for (AccessRule rule : ACCESS_RULES) {
            Matcher m = rule.pattern().matcher(js);
            int n = 0;
            while (m.find() && n < MAX_PER_TYPE) {
                String name = m.group(rule.group());
                if (NOT_ACCESS.contains(name) || NOT_ACCESS.contains(name.toLowerCase(Locale.ROOT))) continue;
                if (add(out, seen, new Finding(Type.ACCESS, rule.label() + ": " + name, Text.snippet(js, m.start(), 60), null, null))) n++;
            }
        }

        String map = sourceMapUrl(url, js);
        if (map != null) add(out, seen, new Finding(Type.SOURCE_MAP, map, "sourceMappingURL", null, null));

        if (!withSecrets) return out;
        List<String[]> masks = new ArrayList<>();
        for (Secrets.Match m : Secrets.scan(js, 10)) {
            if (m.rule().name().equals("Source map reference")) continue;
            String masked = Secrets.redact(m.value());
            masks.add(new String[]{m.value(), masked});
            int end = m.index() + m.value().length();
            String ctx = js.substring(Math.max(0, m.index() - 50), m.index()) + masked + js.substring(end, Math.min(js.length(), end + 30));
            add(out, seen, new Finding(Type.SECRET, masked, ctx.replaceAll("[\\r\\n\\t]+", " "), m.rule(), m.value()));
        }
        if (masks.isEmpty()) return out;
        // No secret may appear unmasked in any displayed or stored text (contexts of other findings included).
        List<Finding> safe = new ArrayList<>(out.size());
        for (Finding f : out) safe.add(new Finding(f.type(), mask(f.value(), masks, f.raw() != null), mask(f.context(), masks, false), f.rule(), f.raw()));
        return safe;
    }

    static String mask(String s, List<String[]> masks, boolean alreadyMasked) {
        if (s == null || alreadyMasked) return s;
        String r = s;
        for (String[] m : masks) {
            r = r.replace(m[0], m[1]);
            // a context window may cut a long secret: mask any visible prefix/suffix of 12+ characters too
            for (int k = Math.min(m[0].length() - 1, 40); k >= 12; k--) {
                if (r.endsWith(m[0].substring(0, k))) { r = r.substring(0, r.length() - k) + m[1]; break; }
            }
        }
        return r;
    }

    private static boolean add(List<Finding> out, Set<String> seen, Finding f) {
        if (!seen.add(f.type() + "|" + f.value() + (f.rule() == null ? "" : "|" + f.rule().name()))) return false;
        out.add(f);
        return true;
    }

    /** Values that already exist in code the browser loaded (routes, paths, access checks; secrets excluded). */
    public static Set<String> surface(String url, String js) {
        Set<String> out = new LinkedHashSet<>();
        for (Finding f : extract(url, js, false)) if (f.type() != Type.SECRET && f.type() != Type.SOURCE_MAP) out.add(f.value());
        return out;
    }

    /** Client routes declared in router configuration objects ({@code {path: "/x", component: ...}}). */
    static Set<String> routes(String js) {
        Set<String> out = new LinkedHashSet<>();
        Matcher m = ROUTE_PATH.matcher(js);
        while (m.find() && out.size() < MAX_PER_TYPE) {
            String v = m.group(2);
            if (v.equals("*") || v.equals("**") || !ROUTE_VALUE.matcher(v).matches() || FILEISH.matcher(v).find()) continue;
            if (v.startsWith("http") || v.startsWith("//")) continue;
            String obj = enclosingObject(js, m.start());
            if (obj == null || !ROUTE_CTX.matcher(obj).find()) continue;
            out.add(v);
        }
        return out;
    }

    /** The object literal around position {@code at} (at most 3000 characters), or null. */
    static String enclosingObject(String js, int at) {
        int depth = 0;
        int open = -1;
        for (int i = at; i >= 0 && i > at - 3000; i--) {
            char c = js.charAt(i);
            if (c == '}' || c == ']' || c == ')') depth++;
            else if (c == '{' || c == '[' || c == '(') {
                if (depth == 0) { if (c == '{') open = i; break; }
                depth--;
            }
        }
        if (open < 0) return null;
        int close = ChunkMaps.matching(js, open);
        if (close < 0 || close - open > 3000) return js.substring(open, Math.min(js.length(), open + 600));
        // only the object's own keys: drop nested objects/arrays/calls so a sibling route's keys do not count
        StringBuilder own = new StringBuilder();
        int d = 0;
        for (int i = open; i <= close; i++) {
            char c = js.charAt(i);
            if (c == '{' || c == '[' || c == '(') { if (d++ == 0) own.append(c); continue; }
            if (c == '}' || c == ']' || c == ')') { if (--d == 0) own.append(c); continue; }
            if (d == 1) own.append(c);
        }
        return own.toString();
    }

    static String stripQuery(String s) {
        int q = s.indexOf('?');
        return q < 0 ? s : s.substring(0, q);
    }

    static String context(String js, String needle) {
        int i = js.indexOf(needle);
        return i < 0 ? "" : Text.snippet(js, i, 50);
    }
}
