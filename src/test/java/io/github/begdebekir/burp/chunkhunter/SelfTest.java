package io.github.begdebekir.burp.chunkhunter;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/** Offline unit tests of the pure logic: chunk-map parsers, URL handling, extraction, masking and the chunk model. */
public final class SelfTest {

    // Token-shaped test values are assembled at runtime so no such literal exists in the source.
    static String j(String... parts) { return String.join("", parts); }

    static List<String> urls(ChunkMaps.ChunkMap m) {
        return m.entries().stream().map(ChunkMaps.Entry::url).collect(Collectors.toList());
    }

    static ChunkMaps.ChunkMap first(List<ChunkMaps.ChunkMap> l, ChunkMaps.Kind k) {
        return l.stream().filter(m -> m.kind() == k).findFirst().orElse(null);
    }

    static boolean has(List<Extract.Finding> fs, Extract.Type t, String v) {
        return fs.stream().anyMatch(f -> f.type() == t && f.value().equals(v));
    }

    public static void main(String[] args) {
        // ---- URL helpers
        T.eq("origin drops default port", "https://a.example", ChunkMaps.origin("https://A.example:443/x?y"));
        T.eq("origin keeps other port", "http://a.example:8080", ChunkMaps.origin("http://a.example:8080/"));
        T.eq("origin of non-http is null", null, ChunkMaps.origin("javascript:alert(1)"));
        T.check("same origin", ChunkMaps.sameOrigin("http://h:1/a", "http://h:1/b/c"));
        T.check("different port is another origin", !ChunkMaps.sameOrigin("http://h:1/a", "http://h:2/a"));
        T.eq("normalize strips query and fragment", "http://h/a/b.js", ChunkMaps.normalize("http://h:80/a/b.js?v=1#x"));
        T.eq("resolve relative", "http://h/app/static/x.js", ChunkMaps.resolve("http://h/app/index.html", "static/x.js"));
        T.eq("resolve rejects other schemes", null, ChunkMaps.resolve("http://h/", "data:text/javascript,1"));

        // ---- webpack 5 runtime (readable): names + hashes, explicit public path
        String wp5 = "__webpack_require__.p = \"/app/\";\n"
                + "__webpack_require__.u = (chunkId) => {\n  return \"static/js/\" + ({\"101\":\"profile\",\"179\":\"main\",\"202\":\"admin\"}[chunkId] || chunkId)"
                + " + \".\" + {\"101\":\"p1f2\",\"179\":\"m0a1\",\"202\":\"a9d8\",\"303\":\"c4e5\"}[chunkId] + \".chunk.js\";\n};";
        ChunkMaps.ChunkMap w = first(ChunkMaps.find("http://h/app/static/js/runtime.js", wp5), ChunkMaps.Kind.WEBPACK);
        T.check("webpack 5 runtime detected", w != null);
        T.eq("webpack 5: every chunk of the hash map", 4, w == null ? 0 : w.entries().size());
        T.check("webpack 5: admin chunk URL", w != null && urls(w).contains("http://h/app/static/js/admin.a9d8.chunk.js"));
        T.check("webpack 5: unnamed chunk falls back to its id", w != null && urls(w).contains("http://h/app/static/js/303.c4e5.chunk.js"));
        T.check("webpack 5: chunk names kept", w != null && w.entries().stream().anyMatch(e -> e.name().equals("admin")));

        // ---- webpack 5 minified, numeric keys, comma-terminated
        String wpMin = "r.p=\"/\",r.u=e=>\"static/js/\"+e+\".\"+{12:\"abc1\",34:\"def2\"}[e]+\".chunk.js\",r.miniCssF=e=>\"static/css/\"+e+\".css\"";
        ChunkMaps.ChunkMap wm = first(ChunkMaps.find("https://s.example/static/js/runtime-main.js", wpMin), ChunkMaps.Kind.WEBPACK);
        T.check("minified webpack runtime detected", wm != null);
        T.eq("minified: two chunks", List.of("https://s.example/static/js/12.abc1.chunk.js", "https://s.example/static/js/34.def2.chunk.js"),
                wm == null ? null : urls(wm));

        // ---- webpack 4 jsonpScriptSrc with a CDN public path (other origin)
        String wp4 = "__webpack_require__.p = \"https://cdn.example/assets/\";\nfunction jsonpScriptSrc(chunkId) {\n"
                + "  return __webpack_require__.p + \"\" + ({\"0\":\"admin\"}[chunkId]||chunkId) + \".\" + {\"0\":\"aa11\",\"1\":\"bb22\"}[chunkId] + \".js\"\n}";
        ChunkMaps.ChunkMap w4 = first(ChunkMaps.find("https://app.example/main.js", wp4), ChunkMaps.Kind.WEBPACK);
        T.check("webpack 4 jsonpScriptSrc detected", w4 != null);
        T.check("webpack 4: CDN chunk URLs", w4 != null && urls(w4).contains("https://cdn.example/assets/admin.aa11.js")
                && urls(w4).contains("https://cdn.example/assets/1.bb22.js"));

        // ---- automatic public path (scriptUrl + "../../") and ids from the chunk loader calls
        String auto = "r.p=t+\"../../\";r.u=e=>\"static/js/\"+e+\".js\";Promise.all([r.e(5),r.e(\"7\")]).then(r.bind(r,5))";
        ChunkMaps.ChunkMap wa = first(ChunkMaps.find("http://h/static/js/runtime.js", auto), ChunkMaps.Kind.WEBPACK);
        T.eq("auto public path + loader ids", List.of("http://h/static/js/5.js", "http://h/static/js/7.js"), wa == null ? null : urls(wa));

        // ---- not a chunk map
        T.check("plain bundle: no chunk map", ChunkMaps.find("http://h/plain/bundle.js",
                "var a={u:1};a.u=function(x){return x};fetch(\"/api/items\");").isEmpty());
        T.check("empty body: no chunk map", ChunkMaps.find("http://h/x.js", "").isEmpty());

        // ---- Vite manifest.json (and a PWA manifest that is not one)
        String vm = "{\"index.html\":{\"file\":\"assets/index-V1.js\",\"isEntry\":true,\"dynamicImports\":[\"src/Settings.vue\"]},"
                + "\"src/Settings.vue\":{\"file\":\"assets/settings-S2.js\",\"isDynamicEntry\":true,\"css\":[\"assets/settings.css\"]},"
                + "\"src/style.css\":{\"file\":\"assets/style.css\"}}";
        ChunkMaps.ChunkMap v = first(ChunkMaps.find("http://h/vite/.vite/manifest.json", vm), ChunkMaps.Kind.VITE_MANIFEST);
        T.check("Vite manifest detected", v != null);
        T.eq("Vite manifest: JS files only, relative to the build root", List.of("http://h/vite/assets/index-V1.js", "http://h/vite/assets/settings-S2.js"),
                v == null ? null : urls(v));
        T.check("Vite manifest: lazy entry labelled", v != null && v.entries().get(1).name().contains("(lazy)"));
        T.check("PWA manifest is not a chunk map", ChunkMaps.find("http://h/manifest.json",
                "{\"name\":\"App\",\"icons\":[{\"src\":\"/i.png\"}],\"start_url\":\"/\"}").isEmpty());

        // ---- Vite preload list + import() in an entry chunk
        String vi = "const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=[\"assets/settings-S2.js\",\"assets/settings-S2.css\"])))=>i.map(i=>d[i]);"
                + "const S=()=>__vitePreload(()=>import(\"./settings-S2.js\"),__vite__mapDeps([0,1]));"
                + "const W=()=>import(\"http://other.example/remote/widget.js\");";
        ChunkMaps.ChunkMap e = first(ChunkMaps.find("http://h/vite/assets/index-V1.js", vi), ChunkMaps.Kind.ESM_IMPORTS);
        T.check("ESM import list detected", e != null);
        T.check("ESM: lazy chunk resolved against the script", e != null && urls(e).contains("http://h/vite/assets/settings-S2.js"));
        T.eq("ESM: preload list deduplicated, CSS skipped", 2, e == null ? 0 : e.entries().size());
        T.check("ESM: cross-origin import kept (marked later, never fetched)", e != null && urls(e).contains("http://other.example/remote/widget.js"));
        T.eq("ESM: Vite manifest probes under the Vite base", List.of("http://h/vite/.vite/manifest.json", "http://h/vite/manifest.json"),
                e == null ? null : e.probes());
        T.eq("Vite base from the assets folder", "http://h/vite/", ChunkMaps.viteBase("http://h/vite/assets/index.js", "assets/x.js"));

        // ---- Angular lazy routes
        String ng = "const routes=[{path:\"admin\",loadChildren:()=>import(\"./chunk-AB12CD.js\").then(m=>m.AdminModule)}];";
        ChunkMaps.ChunkMap a = first(ChunkMaps.find("http://h/main.js", ng), ChunkMaps.Kind.ANGULAR);
        T.check("Angular lazy route chunk", a != null && urls(a).contains("http://h/chunk-AB12CD.js"));

        // ---- Next.js build manifest (function form) and SSG manifest
        String nb = "self.__BUILD_MANIFEST=function(s,a){return{__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},"
                + "\"/\":[s,\"static/chunks/pages/index-11.js\"],\"/admin/users\":[s,a,\"static/chunks/pages/admin/users-22.js\"],"
                + "\"/_error\":[\"static/chunks/pages/_error-33.js\"],sortedPages:[\"/\",\"/_app\",\"/_error\",\"/admin/users\"]}}"
                + "(\"static/chunks/shared-44.js\",\"static/chunks/admin-common-55.js\"),self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();";
        ChunkMaps.ChunkMap nm = first(ChunkMaps.find("http://h/_next/static/B1/_buildManifest.js", nb), ChunkMaps.Kind.NEXT_BUILD);
        T.check("Next build manifest detected", nm != null);
        T.check("Next: page chunk resolved under /_next/", nm != null && urls(nm).contains("http://h/_next/static/chunks/pages/admin/users-22.js"));
        T.check("Next: shared chunk from the function arguments", nm != null && urls(nm).contains("http://h/_next/static/chunks/shared-44.js"));
        T.check("Next: page chunk knows its route", nm != null && nm.entries().stream()
                .anyMatch(x -> x.url().endsWith("users-22.js") && "/admin/users".equals(x.route())));
        T.check("Next: shared chunk has no single route", nm != null && nm.entries().stream()
                .anyMatch(x -> x.url().endsWith("shared-44.js") && x.route() == null));
        T.check("Next: routes listed, internal pages excluded", nm != null && nm.routes().contains("/admin/users") && !nm.routes().contains("/_error"));
        ChunkMaps.ChunkMap ss = first(ChunkMaps.find("http://h/_next/static/B1/_ssgManifest.js",
                "self.__SSG_MANIFEST=new Set([\"\\u002Fblog\\u002F[slug]\"]);self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB()"), ChunkMaps.Kind.NEXT_SSG);
        T.eq("Next SSG routes unescaped", List.of("/blog/[slug]"), ss == null ? null : ss.routes());
        T.eq("Next build manifest referenced by HTML", List.of("http://h/_next/static/B1/_buildManifest.js"),
                ChunkMaps.htmlProbes("http://h/page", "<script src=\"/_next/static/B1/_buildManifest.js\" defer></script>"));
        T.check("HTML probe on another origin ignored", ChunkMaps.htmlProbes("http://h/page",
                "<script src=\"https://cdn.example/_next/static/B1/_buildManifest.js\"></script>").isEmpty());

        // ---- extraction
        String key = j("AK", "IA", "FAKELABKEY", "000000");
        String admin = "const routes=[{path:\"/admin/users\",element:Users,requiredRoles:[\"superadmin\"]}];"
                + "if(hasRole(\"admin\")){fetch(\"/api/admin/export\")}fetch(\"/api/me\");"
                + "const icon={path:\"/not/a/route\",fill:\"red\"};"
                + "const b={role:\"button\"};"
                + "isEnabled(\"beta-billing\");const r2=[{path:\"settings\",component:S,canActivate:[AdminGuard]}];"
                + "// LAB DATA - fake test key\nconst awsKey=\"" + key + "\";\n"
                + "//# sourceMappingURL=admin.a9d8.chunk.js.map\n";
        List<Extract.Finding> fs = Extract.extract("http://h/app/static/js/admin.a9d8.chunk.js", admin);
        T.check("route from router config", has(fs, Extract.Type.ROUTE, "/admin/users"));
        T.check("relative Angular-style route", has(fs, Extract.Type.ROUTE, "settings"));
        T.check("path without router context is not a route", !has(fs, Extract.Type.ROUTE, "/not/a/route"));
        T.check("API endpoint", has(fs, Extract.Type.API, "/api/admin/export"));
        T.check("route is not repeated as a path", !has(fs, Extract.Type.PATH, "/admin/users"));
        T.check("required role", has(fs, Extract.Type.ACCESS, "role: superadmin"));
        T.check("role check call", has(fs, Extract.Type.ACCESS, "role check: admin"));
        T.check("feature flag", has(fs, Extract.Type.ACCESS, "feature flag: beta-billing"));
        T.check("route guard", has(fs, Extract.Type.ACCESS, "route guard: AdminGuard"));
        T.check("ARIA role is not an access check", fs.stream().noneMatch(f -> f.value().contains("button")));
        T.check("source map reference resolved", has(fs, Extract.Type.SOURCE_MAP, "http://h/app/static/js/admin.a9d8.chunk.js.map"));
        Extract.Finding sec = fs.stream().filter(f -> f.type() == Extract.Type.SECRET).findFirst().orElse(null);
        T.check("secret found", sec != null && sec.rule().name().equals("AWS access key ID"));
        T.eq("secret masked", Secrets.redact(key), sec == null ? null : sec.value());
        T.check("masked value hides the middle", sec != null && !sec.value().contains(key));
        T.check("raw value kept only for evidence highlighting", sec != null && key.equals(sec.raw()));
        T.check("no displayed text contains the secret", fs.stream().noneMatch(f -> f.value().contains(key) || f.context().contains(key)));
        T.check("placeholder is not a secret", Extract.extract("http://h/x.js", "const apiKey=\"your_api_key_here_placeholder\";")
                .stream().noneMatch(f -> f.type() == Extract.Type.SECRET));
        Set<String> surface = Extract.surface("http://h/app/static/js/main.js", admin);
        T.check("surface holds routes and endpoints", surface.contains("/admin/users") && surface.contains("/api/me"));
        T.check("surface never holds secrets", surface.stream().noneMatch(s -> s.contains(key) || s.contains(Secrets.redact(key))));
        T.check("static assets are not endpoints", Extract.extract("http://h/x.js", "a(\"/img/logo.png\");b(\"/static/js/x.chunk.js\")").isEmpty());
        T.check("mask hides a cut-off prefix", !Extract.mask("…const k=\"" + key.substring(0, 15), List.<String[]>of(new String[]{key, "M"}), false).contains(key.substring(0, 15)));

        // ---- model
        Model m = new Model();
        m.markSeen("http://h/app/static/js/main.m0a1.chunk.js?x=1");
        ChunkMaps.ChunkMap map = new ChunkMaps.ChunkMap(ChunkMaps.Kind.WEBPACK, "http://h/app/static/js/runtime.js", List.of(
                new ChunkMaps.Entry("main", "http://h/app/static/js/main.m0a1.chunk.js", null),
                new ChunkMaps.Entry("profile", "http://h/app/static/js/profile.p1f2.chunk.js", null),
                new ChunkMaps.Entry("admin", "http://h/app/static/js/admin.a9d8.chunk.js", null),
                new ChunkMaps.Entry("cdn", "http://cdn.example/app/x.js", null)), List.of(), List.of("http://h/vite/manifest.json", "http://evil.example/m.json"));
        T.eq("merge: two new unloaded chunks", 2, m.merge(map, "http://h"));
        m.markSeen("http://h/app/static/js/profile.p1f2.chunk.js");
        List<String> rep = m.report();
        T.check("seen before the map: loaded", rep.stream().anyMatch(l -> l.contains("main.m0a1") && l.endsWith("LOADED")));
        T.check("seen after the map: loaded", rep.stream().anyMatch(l -> l.contains("profile.p1f2") && l.endsWith("LOADED")));
        T.check("never seen: unloaded", rep.stream().anyMatch(l -> l.contains("admin.a9d8") && l.endsWith("UNLOADED")));
        T.check("other origin: cross-origin", rep.stream().anyMatch(l -> l.contains("cdn.example") && l.endsWith("CROSS_ORIGIN")));
        List<Model.Chunk> un = m.unloaded("http://h");
        T.eq("only the unloaded same-origin chunk is fetchable", 1, un.size());
        T.check("claim once", m.claim(un.get(0)) && !m.claim(un.get(0)));
        m.setStatus(un.get(0), Model.Status.FETCHED, 200);
        T.check("fetched chunk is no longer unloaded", m.unloaded("http://h").isEmpty());
        T.check("fetched chunk still counts as never loaded by the browser", Model.Status.FETCHED.wasUnloaded() && !Model.Status.LOADED.wasUnloaded());
        T.eq("probes: same origin only, once", List.of("http://h/vite/manifest.json"), m.takeProbes("http://h"));
        T.check("probes are not repeated", m.takeProbes("http://h").isEmpty());
        Model copy = new Model();
        copy.decode(m.encode());
        T.eq("model round-trips through the project file", m.report(), copy.report());
        Model garbage = new Model();
        garbage.decode("not a model");
        T.check("decode ignores garbage", garbage.report().isEmpty());
        m.clear();
        T.check("clear forgets everything", m.report().isEmpty() && m.origins().isEmpty());

        // ---- model: damaged lines are counted (the extension logs them), failures counted, manifest lookup
        T.eq("decode counts a damaged line", 1, new Model().decode("chunkhunter-model 1\nM\tNOT_A_KIND\tx\ty\n"));
        T.eq("decode of foreign text skips nothing", 0, new Model().decode("not a model"));
        Model fm = new Model();
        ChunkMaps.ChunkMap fmap = first(ChunkMaps.find("http://h/app/static/js/runtime.js", wp5), ChunkMaps.Kind.WEBPACK);
        fm.merge(fmap, "http://h");
        T.check("hasManifest finds a recorded chunk map", fm.hasManifest(ChunkMaps.Kind.WEBPACK, "http://h/app/static/js/runtime.js?v=2"));
        T.check("hasManifest: other kind is another map", !fm.hasManifest(ChunkMaps.Kind.VITE_MANIFEST, "http://h/app/static/js/runtime.js"));
        Model.Chunk fc = fm.unloaded("http://h").get(0);
        fm.claim(fc);
        fm.setStatus(fc, Model.Status.FAILED, 500);
        T.eq("counts report fetch failures", 1, fm.counts()[4]);

        // ---- bounded caches (memory on large projects)
        java.util.Map<String, String> lru = Bounded.map(3);
        for (String k : List.of("a", "b", "c")) lru.put(k, k);
        lru.get("a");
        lru.put("d", "d");
        T.eq("bounded map keeps its cap", 3, lru.size());
        T.check("bounded map drops the least recently used entry", !lru.containsKey("b") && lru.containsKey("a") && lru.containsKey("d"));
        Set<Integer> bs = Bounded.set(100);
        for (int i = 0; i < 1000; i++) bs.add(i);
        T.eq("bounded set keeps its cap", 100, bs.size());
        T.check("bounded set keeps the newest", bs.contains(999) && !bs.contains(0));

        // ---- secret rule wording: provider-neutral labels for model-provider keys
        String providerKey = j("sk-", "ant-", "api03-", "Zq8Xw2Lm4Np6Rt1Vb3Yc5Hd7Jf9Kg0Ms2Pu4Qw6Er8Ty1Ui3Op5As7Df9Gh0Jk2Lz4Xc6Vb8Nm1Qa3Ws5Ed7Rf9Tg0Yh2Uj4Ik6Ol8P");
        List<Secrets.Match> pk = Secrets.scan("const k=\"" + providerKey + "\";", 5);
        T.check("model-provider key labelled \"AI provider API key\"", pk.stream().anyMatch(x -> x.rule().name().equals("AI provider API key")));
        T.check("every sk- key rule has a provider-neutral label", Secrets.RULES.stream()
                .filter(r -> r.pattern().pattern().contains("bsk-")).allMatch(r -> r.name().startsWith("AI provider API key")));
        T.eq("two provider-neutral key rules", 2L, Secrets.RULES.stream().filter(r -> r.name().startsWith("AI provider API key")).count());

        T.done();
    }
}
