package io.github.begdebekir.burp.chunkhunter;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ChunkHunter – finds the JavaScript chunks of a single-page application that the browser never loaded.
 *
 * <p>Code-split SPAs ship the complete list of their chunks to every user, inside the bundler's runtime or build
 * manifest (webpack chunk maps, Vite manifest / preload lists, Next.js build manifest, Angular lazy routes). The
 * chunks for routes the tester's role never visits — admin panels, internal tools, feature-flagged features — are
 * never requested, so tools that only analyse proxied JavaScript never see them. ChunkHunter reconstructs that list,
 * marks each chunk as loaded or unloaded, fetches the unloaded ones (same origin only, in scope, with a budget and a
 * delay) and extracts routes, API endpoints, access checks, source maps and masked secrets — highlighting what exists
 * <i>only</i> in code the browser never loaded.</p>
 *
 * <p>Where the work happens:</p>
 * <ul>
 *   <li>{@link Recorder} (HTTP handler) only records lightweight facts: the URLs the browser loaded through the Proxy
 *       and, per origin, the browser's User-Agent and Cookie header. It never reads or parses a body.</li>
 *   <li>{@link Passive} (passive scan check) reads responses Burp already captured: chunk maps and build-manifest
 *       pointers, the routes/endpoints of loaded code, and — when another Burp tool captured a chunk the browser never
 *       loaded — the routes, endpoints, access checks and secrets inside it. It never sends a request.</li>
 *   <li>{@link Active} (active scan check, per request) fetches the unloaded chunks of the scanned request's origin
 *       through Burp's scanner. The context-menu action runs the same engine ({@link Run}) on demand.</li>
 * </ul>
 * <p>No HTTP message is kept in a long-lived collection: the model holds URL strings, the caches are size-capped
 * ({@link Bounded}) and table evidence lives in temp files ({@link ResultsTable}).</p>
 */
public class ChunkHunterExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "ChunkHunter \u2013 Unloaded JavaScript Chunk Finder";
    static final String TAB = "ChunkHunter";
    static final String MODEL_KEY = "chunkhunter.model";
    static final int MAX_BODY = 8 * 1024 * 1024;
    /** Routes/endpoints remembered per origin for the "only in unloaded chunks" diff. */
    static final int MAX_KNOWN = 20_000;
    /** Origins whose loaded routes / browser headers are remembered (least recently used dropped first). */
    static final int MAX_ORIGINS = 100;
    /** Finding keys remembered to avoid duplicate rows and issues. */
    static final int MAX_REPORTED = 100_000;
    /** Site map entries read per origin on an explicit fetch (chunk-map discovery without the passive scanner). */
    static final int MAX_SITEMAP_READ = 2_000;

    static final String BG = "Single-page applications split their JavaScript into chunks that are loaded on demand. The bundler "
            + "ships the complete list of chunks to every user, so the code of routes a user never visits (admin panels, internal "
            + "tools, feature-flagged features) can be downloaded and read by anyone. It maps hidden attack surface: routes and API "
            + "endpoints to test for broken access control, role and permission names, and occasionally secrets.";
    static final String FIX = "Treat client-side code as public. Enforce authorization on the server for every route and API endpoint "
            + "listed; never rely on a route being hidden. Where the existence of a feature is sensitive, serve its code only to users "
            + "who may use it (separate builds or server-side gating of chunk delivery). Remove secrets from client code, then revoke "
            + "and rotate them.";

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Workers, the scan checks
     * and the HTTP handler receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(boolean scopeOnly, boolean probeManifests, boolean reportIssues, int maxChunks, int delayMs) {
        static final Settings DEFAULTS = new Settings(true, true, true, 100, 150);
    }

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; read by the scan checks and the handler. */
    private volatile Settings current = Settings.DEFAULTS;

    private MontoyaApi api;
    private ExecutorService pool;
    private final Model model = new Model();
    private final AtomicInteger counter = new AtomicInteger();
    /** origin → routes/endpoints present in code the browser loaded (bounded: MAX_ORIGINS × MAX_KNOWN short strings). */
    private final Map<String, Set<String>> known = Bounded.map(MAX_ORIGINS);
    /** "origin|type|value" of every finding already reported (bounded). */
    private final Set<String> reported = Bounded.set(MAX_REPORTED);
    /** origin → {User-Agent, Cookie} of the browser, so fetched chunks are requested like the browser would. */
    private final Map<String, String[]> templates = Bounded.map(MAX_ORIGINS);

    private volatile ResultsTable findings;
    private volatile ResultsTable diff;
    private volatile JTree tree;
    private volatile DefaultTreeModel treeModel;
    private JCheckBox scopeOnly;
    private JCheckBox probeManifests;
    private JCheckBox reportIssues;
    private JSpinner maxChunks;
    private JSpinner delayMs;
    private JLabel stats;
    private JLabel notice;
    private volatile boolean ready;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "chunkhunter", 3);
        current = savedSettings();
        try {
            int damaged = model.decode(api.persistence().extensionData().getString(MODEL_KEY));
            if (damaged > 0) api.logging().logToError(TAB + ": " + damaged + " damaged line(s) of the saved chunk map were skipped.");
        } catch (Throwable t) {
            api.logging().logToError(TAB + ": could not restore the chunk map: " + t, t);
        }
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
            ready = true;
            // Rows restored from the project are added on the EDT; rebuild the dedupe set and tree after them.
            Ui.later(() -> { restoreReported(); refreshUi(); });
        });
        api.http().registerHttpHandler(new Recorder());
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            saveModel();
            ResultsTable f = findings, d = diff;
            if (f != null) f.saveNow();
            if (d != null) d.saveNow();
            if (pool != null) pool.shutdownNow();
            known.clear();
            reported.clear();
            templates.clear();
        });
        api.logging().logToOutput(NAME + " loaded — browse the application through Burp. Chunk maps are read by the passive "
                + "scanner; right-click a request of the app and choose \"ChunkHunter: fetch unloaded chunks\" (or run an "
                + "active scan) to download the chunks the browser never loaded.");
    }

    // ------------------------------------------------------------------ settings and UI

    private Settings savedSettings() {
        return new Settings(Ui.prefBool(api, "ch.scope", true), Ui.prefBool(api, "ch.probe", true), Ui.prefBool(api, "ch.issues", true),
                clamp(parseInt(Ui.pref(api, "ch.max", "100"), 100), 1, 5000), clamp(parseInt(Ui.pref(api, "ch.delay", "150"), 150), 0, 10000));
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        if (maxChunks == null) return current;
        return new Settings(scopeOnly.isSelected(), probeManifests.isSelected(), reportIssues.isSelected(),
                (Integer) maxChunks.getValue(), (Integer) delayMs.getValue());
    }

    private JComponent buildUi() {
        Settings s = current;
        scopeOnly = new JCheckBox("In-scope only (read and fetch)", s.scopeOnly());
        probeManifests = new JCheckBox("Probe for build manifests (Vite manifest.json, Next.js _buildManifest.js)", s.probeManifests());
        probeManifests.setToolTipText("When fetching (context menu or active scan): request the same-origin build manifest "
                + "locations the application points to, once each.");
        reportIssues = new JCheckBox("Report Burp issues", s.reportIssues());
        maxChunks = new JSpinner(new SpinnerNumberModel(s.maxChunks(), 1, 5000, 10));
        maxChunks.setToolTipText("Upper bound of requests for one context-menu run or one active-scan check of a request.");
        delayMs = new JSpinner(new SpinnerNumberModel(s.delayMs(), 0, 10000, 50));
        stats = new JLabel();
        notice = Ui.plainLabel(" ");
        Runnable refresh = () -> current = settings();
        for (JCheckBox b : new JCheckBox[]{scopeOnly, probeManifests, reportIssues}) b.addItemListener(e -> refresh.run());
        maxChunks.addChangeListener(e -> refresh.run());
        delayMs.addChangeListener(e -> refresh.run());
        current = settings();

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton fetchAll = Ui.button("Fetch unloaded chunks (all origins)", e -> {
            Settings snap = settings();
            Set<String> origins = model.origins();
            Workers.run(api, pool, () -> fetchManually(origins, List.of(), snap));
        });
        JButton clearMap = Ui.button("Clear chunk map", e -> {
            int ok = JOptionPane.showConfirmDialog(Ui.parent(api, tree), "Forget every chunk map and chunk state? "
                    + "(Findings tables are cleared with their own Clear buttons.)", TAB, JOptionPane.OK_CANCEL_OPTION);
            if (ok == JOptionPane.OK_OPTION) Workers.run(api, pool, () -> { model.clear(); clearModel(); });
        });

        String[] cols = {"#", "Type", "Finding", "Diff", "Chunk", "Chunk map", "Context"};
        Class<?>[] types = {Integer.class, String.class, String.class, String.class, String.class, String.class, String.class};
        ResultsTable f = new ResultsTable(api, cols, types);
        f.persistIn("findings");
        f.setReportTitle("ChunkHunter — findings in JavaScript chunks the browser never loaded");
        f.setColumnWidths(40, 130, 320, 130, 360, 200, 360);
        ResultsTable d = new ResultsTable(api, cols, types);
        d.persistIn("diff");
        d.setReportTitle("ChunkHunter — attack surface that exists only in unloaded chunks");
        d.setColumnWidths(40, 130, 320, 130, 360, 200, 360);
        findings = f;
        diff = d;

        DefaultTreeModel tm = new DefaultTreeModel(new DefaultMutableTreeNode(TAB));
        JTree t = new JTree(tm);
        t.setRootVisible(false);
        t.setShowsRootHandles(true);
        t.setCellRenderer(new DefaultTreeCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // node text comes from HTTP traffic
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });
        treeModel = tm;
        tree = t;

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Chunk map", new JScrollPane(t));
        tabs.addTab("Only in unloaded chunks", d);
        tabs.addTab("All findings", f);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ChunkHunter — JavaScript chunks the browser never loaded",
                "Reads the bundler's chunk map (webpack, Vite, Next.js, Angular) from captured traffic, marks each chunk "
                        + "<b>loaded</b> or <b>unloaded</b>, fetches the unloaded ones on request or during an active scan "
                        + "(same origin, in scope) and extracts routes, API endpoints, role/permission/flag checks, source maps "
                        + "and masked secrets. <b>Only in unloaded chunks</b> = attack surface absent from every script the "
                        + "browser loaded."), BorderLayout.NORTH);
        top.add(Ui.stack(
                Ui.row(scopeOnly, probeManifests, reportIssues),
                Ui.row(new JLabel("Max requests per run:"), maxChunks, new JLabel("Delay between requests (ms):"), delayMs,
                        save, fetchAll, clearMap),
                Ui.row(stats),
                Ui.row(notice)), BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Settings s = settings();
        current = s;
        Ui.savePrefBool(api, "ch.scope", s.scopeOnly());
        Ui.savePrefBool(api, "ch.probe", s.probeManifests());
        Ui.savePrefBool(api, "ch.issues", s.reportIssues());
        Ui.savePref(api, "ch.max", String.valueOf(s.maxChunks()));
        Ui.savePref(api, "ch.delay", String.valueOf(s.delayMs()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (NumberFormatException | NullPointerException e) { return def; }
    }

    private static int clamp(int v, int min, int max) { return Math.max(min, Math.min(max, v)); }

    private void restoreReported() {
        ResultsTable f = findings;
        if (f == null) return;
        for (ResultsTable.Row r : f.rows()) {
            String origin = ChunkMaps.origin(String.valueOf(r.value(4)));
            if (origin != null) reported.add(origin + "|" + r.value(1) + "|" + r.value(2));
        }
    }

    /** Rebuild the tree and the counters (runs on the EDT, after rows queued by workers). */
    private void refreshUi() {
        Ui.later(() -> {
            ResultsTable f = findings, d = diff;
            DefaultTreeModel tm = treeModel;
            JTree t = tree;
            if (!ready || f == null || d == null || tm == null || t == null) return;
            int[] c = model.counts();
            stats.setText("Chunk maps: " + c[0] + "  |  Chunks: " + c[1] + "  |  Never loaded, not fetched: " + c[2]
                    + "  |  Fetched: " + c[3] + "  |  Fetch failures: " + c[4] + "  |  Findings: " + f.rowCount()
                    + " (only in unloaded chunks: " + d.rowCount() + ")");
            Map<String, List<String>> byChunk = new LinkedHashMap<>();
            for (ResultsTable.Row r : f.rows()) {
                byChunk.computeIfAbsent(ChunkMaps.normalize(String.valueOf(r.value(4))), k -> new ArrayList<>())
                        .add(r.value(1) + ": " + r.value(2) + ("only in unloaded".equals(r.value(3)) ? "   [only in unloaded]" : ""));
            }
            DefaultMutableTreeNode root = new DefaultMutableTreeNode(TAB);
            for (Model.Manifest m : model.manifests(null)) {
                List<Model.Chunk> cs = model.chunksOf(m);
                long never = cs.stream().filter(x -> x.status.wasUnloaded()).count();
                DefaultMutableTreeNode mn = new DefaultMutableTreeNode("[" + m.kind.label + "] " + m.source
                        + "   (" + cs.size() + " chunks, " + never + " never loaded by the browser)");
                for (String route : m.routes) mn.add(new DefaultMutableTreeNode("Route listed in the manifest: " + route));
                for (Model.Chunk ch : cs) {
                    DefaultMutableTreeNode cn = new DefaultMutableTreeNode(ch.status.label.toUpperCase(Locale.ROOT)
                            + (ch.code > 0 ? " (" + ch.code + ")" : "") + "  ·  " + ch.name + "  ·  " + ch.url
                            + (ch.route != null ? "  ·  route " + ch.route : ""));
                    for (String s : byChunk.getOrDefault(ch.key, List.of())) cn.add(new DefaultMutableTreeNode(s));
                    mn.add(cn);
                }
                root.add(mn);
            }
            tm.setRoot(root);
            for (int i = 0; i < t.getRowCount() && i < 200; i++) {
                Object last = t.getPathForRow(i).getLastPathComponent();
                if (last instanceof DefaultMutableTreeNode n && n.getParent() == root) t.expandRow(i);
            }
        });
    }

    private void note(String s) {
        api.logging().logToOutput(TAB + ": " + s);
        Ui.later(() -> { if (notice != null) notice.setText(s); });
    }

    private void saveModel() {
        try {
            api.persistence().extensionData().setString(MODEL_KEY, model.encode());
        } catch (Throwable t) {
            api.logging().logToError(TAB + ": could not save the chunk map: " + t, t);
        }
    }

    private void clearModel() {
        known.clear();
        saveModel();
        refreshUi();
        note("chunk map cleared");
    }

    /** Package-private for the end-to-end test: one line per chunk, "kind | manifest | chunk url | status". */
    List<String> chunkReport() {
        return model.report();
    }

    // ------------------------------------------------------------------ reading captured responses (no requests)

    static boolean interesting(HttpRequest req, HttpResponse resp) {
        if (req == null || resp == null) return false;
        int sc = resp.statusCode();
        int len = resp.body().length();
        if (sc < 200 || sc >= 300 || len == 0 || len > MAX_BODY) return false;
        MimeType mt = resp.mimeType();
        if (mt == MimeType.SCRIPT || mt == MimeType.HTML || mt == MimeType.JSON) return true;
        String ext = req.fileExtension() == null ? "" : req.fileExtension().toLowerCase(Locale.ROOT);
        return ext.equals("js") || ext.equals("mjs") || ext.equals("json");
    }

    private Set<String> known(String origin) {
        return known.computeIfAbsent(origin, k -> ConcurrentHashMap.newKeySet());
    }

    private boolean inScope(String url) {
        try {
            return api.scope().isInScope(url);
        } catch (Throwable t) {
            api.logging().logToError(TAB + ": scope check failed for " + url + " (treated as out of scope): " + t);
            return false;
        }
    }

    /**
     * Reads one captured response: records the chunk maps it contains, the build manifests it points to, and the
     * routes/endpoints it already exposes (the "loaded" side of the diff). Sends no request. The body is only read
     * here, transiently; nothing of it is kept but the short strings above.
     */
    void read(HttpRequestResponse rr) {
        if (rr == null || rr.request() == null || rr.response() == null) return;
        String url = rr.request().url();
        String origin = ChunkMaps.origin(url);
        if (origin == null) return;
        String body = rr.response().bodyToString();
        Model.Chunk self = model.chunk(ChunkMaps.normalize(url));
        // A chunk the browser never loaded is the "unloaded" side of the diff: its contents must not count as loaded code.
        if (self == null || !self.status.wasUnloaded()) {
            Set<String> k = known(origin);
            for (String v : Extract.surface(url, body)) {
                if (k.size() >= MAX_KNOWN) break;
                k.add(v);
            }
        }
        for (String p : ChunkMaps.htmlProbes(url, body)) model.addProbe(origin, p);
        boolean changed = false;
        for (ChunkMaps.ChunkMap m : ChunkMaps.find(url, body)) {
            boolean isNew = !model.hasManifest(m.kind(), m.source());
            int fresh = model.merge(m, origin);
            if (isNew || fresh > 0) {
                changed = true;
                note("found a " + m.kind().label + " in " + Text.truncate(url, 150) + " listing " + m.entries().size() + " chunk(s)");
            }
        }
        if (changed) {
            saveModel();
            refreshUi();
        }
    }

    /**
     * Explicit fetch only: reads the origin's entries in Burp's site map. Responses answered there count as loaded
     * (e.g. browsed before the extension was loaded) and chunk maps in them are recorded, so discovery also works
     * without the passive scanner (Burp Community). Bounded to {@link #MAX_SITEMAP_READ} script/HTML/JSON entries.
     */
    private void readSiteMap(String origin) {
        try {
            int n = 0;
            for (HttpRequestResponse rr : api.siteMap().requestResponses(x -> x.url() != null && x.url().startsWith(origin + "/"))) {
                if (rr.request() == null || rr.response() == null) continue;
                int sc = rr.response().statusCode();
                if ((sc >= 200 && sc < 300) || sc == 304) model.markSeen(rr.request().url());
                if (n < MAX_SITEMAP_READ && interesting(rr.request(), rr.response())) {
                    read(rr);
                    n++;
                }
            }
        } catch (Throwable t) {
            api.logging().logToError(TAB + ": site map lookup failed for " + origin + ": " + t, t);
        }
    }

    // ------------------------------------------------------------------ engine: fetching and mining unloaded chunks

    /** Evidence and new attack surface collected for one chunk map during one run. Discarded when the run ends. */
    private static final class Batch {
        final List<HttpRequestResponse> evidence = new ArrayList<>();
        final List<String> items = new ArrayList<>();
        final Set<String> chunks = new LinkedHashSet<>();
        int routes, apis, others;
    }

    /**
     * One run of the engine, shared by the context-menu action, the "fetch all" button, the active scan check (which
     * passes the scanner's {@link Http}) and the passive scan check (no {@link Http}: it only mines a captured chunk).
     * Holds the settings snapshot and collects the issues it finds; the caller returns them to the scanner or adds
     * them to the site map.
     */
    private final class Run {
        final Settings s;
        final Http http;
        final boolean explicit;
        final Map<String, String[]> headers;
        final List<AuditIssue> issues = new ArrayList<>();
        final Map<String, Batch> batches = new LinkedHashMap<>();
        int budget;

        Run(Settings s, Http http, boolean explicit, Map<String, String[]> headers) {
            this.s = s;
            this.http = http;
            this.explicit = explicit;
            this.headers = headers;
            this.budget = s.maxChunks();
        }

        private void pause() {
            if (s.delayMs() > 0) Workers.sleep(s.delayMs());
        }

        private boolean allowed(String url) {
            return !s.scopeOnly() || inScope(url);
        }

        private HttpRequestResponse get(String origin, String url, String referer) {
            if (!origin.equals(ChunkMaps.origin(url))) return null; // defence in depth: never leave the origin
            HttpRequest r = HttpRequest.httpRequestFromUrl(url);
            String[] t = headers.getOrDefault(origin, templates.get(origin));
            if (t != null && t[0] != null) r = Net.setHeader(r, "User-Agent", t[0]);
            if (t != null && t[1] != null) r = Net.setHeader(r, "Cookie", t[1]);
            r = Net.setHeader(r, "Accept", "*/*");
            if (referer != null && origin.equals(ChunkMaps.origin(referer))) r = Net.setHeader(r, "Referer", referer);
            return http == null ? Net.send(api, r) : Net.send(http, r);
        }

        private void addToSiteMap(HttpRequestResponse rr) {
            try {
                api.siteMap().add(rr);
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": could not add " + rr.request().url() + " to the site map: " + t);
            }
        }

        /**
         * Fetches the unloaded chunks of the given origins: same origin as the chunk map only, in scope, at most
         * "Max requests per run" requests, with the configured delay.
         */
        void fetch(Set<String> origins) {
            try {
                for (String origin : origins) {
                    if (origin == null || Thread.currentThread().isInterrupted()) continue;
                    if (explicit) readSiteMap(origin);
                    if (s.probeManifests()) probe(origin);
                    if (model.manifests(origin).isEmpty()) {
                        if (explicit) note("no chunk map found for " + origin + " — nothing to fetch (browse the application "
                                + "through Burp, or select its HTML/JavaScript and use \"find chunk maps\").");
                        continue;
                    }
                    int fetched = 0, skipped = 0, failed = 0;
                    while (budget > 0) {
                        boolean progressed = false;
                        for (Model.Chunk c : model.unloaded(origin)) {
                            if (budget <= 0 || Thread.currentThread().isInterrupted()) break;
                            if (!allowed(c.url)) { model.setStatus(c, Model.Status.OUT_OF_SCOPE, 0); skipped++; continue; }
                            if (!model.claim(c)) continue;
                            progressed = true;
                            Model.Manifest m = model.manifestOf(c);
                            HttpRequestResponse rr = get(origin, c.url, m == null ? null : m.source);
                            budget--;
                            int sc = Net.status(rr);
                            boolean ok = sc >= 200 && sc < 300 && Net.length(rr) > 0;
                            model.setStatus(c, ok ? Model.Status.FETCHED : Model.Status.FAILED, Math.max(sc, 0));
                            if (Net.ok(rr)) addToSiteMap(rr);
                            if (ok) { fetched++; process(origin, c, m, rr); }
                            else {
                                failed++;
                                api.logging().logToError(TAB + ": fetching the unloaded chunk " + c.url + " failed ("
                                        + (sc < 0 ? "no response" : "status " + sc) + ").");
                            }
                            pause();
                        }
                        if (!progressed) break;
                    }
                    if (budget <= 0 && !model.unloaded(origin).isEmpty())
                        note("request budget reached for " + origin + " — raise \"Max requests per run\" and run again for the rest.");
                    int news = batches.values().stream().mapToInt(b -> b.items.size()).sum();
                    finishBatches();
                    if (explicit || fetched > 0 || failed > 0 || skipped > 0) {
                        note(origin + ": fetched " + fetched + " unloaded chunk(s)" + (failed > 0 ? ", " + failed + " failed" : "")
                                + (skipped > 0 ? ", " + skipped + " out of scope" : "")
                                + "; " + news + " route(s)/endpoint(s)/check(s) exist only in unloaded chunks.");
                    }
                }
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": fetch failed: " + t, t);
            } finally {
                saveModel();
                refreshUi();
            }
        }

        /** Requests the same-origin build manifests the application points to (each at most once per project). */
        private void probe(String origin) {
            for (String p : model.takeProbes(origin)) {
                if (budget <= 0) {
                    note("request budget reached before probing " + Text.truncate(p, 150) + " — it stays unprobed.");
                    continue;
                }
                if (!allowed(p)) continue;
                HttpRequestResponse rr = get(origin, p, null);
                budget--;
                pause();
                int sc = Net.status(rr);
                if (sc < 200 || sc >= 300) continue;
                List<ChunkMaps.ChunkMap> maps = ChunkMaps.find(p, Net.body(rr));
                if (maps.isEmpty()) continue;
                addToSiteMap(rr);
                for (ChunkMaps.ChunkMap m : maps) {
                    model.merge(m, origin);
                    note("probed " + Text.truncate(p, 150) + ": " + m.kind().label + " listing " + m.entries().size() + " chunk(s)");
                }
            }
        }

        /** Mines a chunk the browser never loaded that another Burp tool captured (passive scan check: no request). */
        void mineCaptured(String origin, Model.Chunk c, HttpRequestResponse rr) {
            process(origin, c, model.manifestOf(c), rr);
            finishBatches();
            note("mined the captured, never-loaded chunk " + Text.truncate(c.url, 150));
            saveModel();
            refreshUi();
        }

        /** Extracts findings from one chunk and records chunk maps nested in it. */
        private void process(String origin, Model.Chunk c, Model.Manifest m, HttpRequestResponse rr) {
            String body = Net.body(rr);
            String mapLabel = m == null ? "" : m.kind.label;
            Batch batch = m == null ? new Batch() : batches.computeIfAbsent(m.id, k -> new Batch());
            if (batch.evidence.size() < 10) batch.evidence.add(rr);
            batch.chunks.add(c.url);
            List<Extract.Finding> fs = new ArrayList<>();
            if (c.route != null) fs.add(new Extract.Finding(Extract.Type.ROUTE, c.route, "page route served by this chunk (" + mapLabel + ")", null, null));
            fs.addAll(Extract.extract(c.url, body));
            Set<String> loaded = known(origin);
            ResultsTable all = findings, only = diff;
            for (Extract.Finding f : fs) {
                if (!reported.add(origin + "|" + f.type().label + "|" + f.value())) continue;
                boolean onlyHere = f.type() == Extract.Type.SECRET || !loaded.contains(f.value());
                Color color = null;
                if (f.type() == Extract.Type.SECRET && f.rule() != null) {
                    color = switch (f.rule().severity()) {
                        case HIGH -> ResultsTable.RED;
                        case MEDIUM -> ResultsTable.ORANGE;
                        case LOW -> ResultsTable.YELLOW;
                        default -> null;
                    };
                } else if (onlyHere && (f.type() == Extract.Type.ROUTE || f.type() == Extract.Type.API || f.type() == Extract.Type.ACCESS)) {
                    color = ResultsTable.YELLOW;
                }
                HttpRequestResponse ev = Issues.markResponse(rr, f.raw() != null ? f.raw() : f.value());
                Object[] row = {counter.incrementAndGet(), f.type().label, f.value(), onlyHere ? "only in unloaded" : "also in loaded code",
                        c.url, mapLabel, f.context()};
                // ResultsTable copies the evidence to a temp file; no HTTP message stays in memory for the session.
                if (all != null) all.add(row, color, "Unloaded chunk", ev);
                if (onlyHere && only != null) only.add(row.clone(), color, "Unloaded chunk", ev);
                if (onlyHere && f.type() != Extract.Type.SECRET && f.type() != Extract.Type.SOURCE_MAP) {
                    if (batch.items.size() < 80) batch.items.add(Text.html(f.type().label) + ": " + Issues.code(f.value()) + " — in " + Issues.code(c.url));
                    else batch.items.add("");
                    switch (f.type()) {
                        case ROUTE -> batch.routes++;
                        case API -> batch.apis++;
                        default -> batch.others++;
                    }
                }
                if (f.type() == Extract.Type.SECRET && f.rule() != null) secretIssue(c, m, rr, f);
            }
            for (ChunkMaps.ChunkMap nested : ChunkMaps.find(c.url, body)) model.merge(nested, origin);
        }

        private void finishBatches() {
            for (Map.Entry<String, Batch> e : batches.entrySet()) surfaceIssue(e.getKey(), e.getValue());
            batches.clear();
        }

        private void surfaceIssue(String manifestId, Batch b) {
            if (b.items.isEmpty() || !s.reportIssues()) return;
            Model.Manifest m = null;
            for (Model.Manifest x : model.manifests(null)) if (x.id.equals(manifestId)) m = x;
            if (m == null) return;
            int n = b.items.size();
            List<String> shown = new ArrayList<>();
            for (String it : b.items) if (!it.isEmpty()) shown.add(it);
            String detail = "The " + Text.html(m.kind.label) + " in " + Issues.code(m.source) + " lists JavaScript chunks the browser "
                    + "never loaded. ChunkHunter read " + b.chunks.size() + " of them (same origin). They reveal <b>" + n
                    + " route(s), endpoint(s) and access check(s)</b> (" + b.routes + " client route(s), " + b.apis
                    + " API endpoint(s), " + b.others + " other) that appear in <b>no</b> script the browser loaded:"
                    + Issues.ul(shown) + (n > shown.size() ? "<p>… and " + (n - shown.size()) + " more (see the ChunkHunter tab).</p>" : "")
                    + "<p>Test each of them for broken access control with the current, lower-privileged session.</p>";
            issues.add(Issues.issue("Unloaded application chunks reveal " + n + " routes/endpoints", detail, FIX, BG,
                    m.source, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN,
                    b.evidence.toArray(new HttpRequestResponse[0])));
        }

        private void secretIssue(Model.Chunk c, Model.Manifest m, HttpRequestResponse rr, Extract.Finding f) {
            if (!s.reportIssues()) return;
            AuditIssueSeverity sev = switch (f.rule().severity()) {
                case HIGH -> AuditIssueSeverity.HIGH;
                case MEDIUM -> AuditIssueSeverity.MEDIUM;
                case LOW -> AuditIssueSeverity.LOW;
                default -> null;
            };
            if (sev == null) return; // informational rules (JWTs, internal IPs) stay in the table only
            AuditIssueConfidence conf = f.rule().severity() == Secrets.Sev.LOW ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM;
            String detail = "The JavaScript chunk " + Issues.code(c.url) + " — listed in the " + Text.html(m == null ? "chunk map" : m.kind.label)
                    + " but never loaded by the browser — contains a value matching <b>" + Text.html(f.rule().name()) + "</b>: "
                    + Issues.code(f.value()) + " (masked).<br><br>Context: " + Issues.code(f.context())
                    + "<br><br>Verify that the value is real and still valid before reporting.";
            issues.add(Issues.issue(f.rule().name() + " in unloaded JavaScript chunk (ChunkHunter)", detail,
                    "Remove the secret from client-side code, revoke and rotate it, and load it from a server-side secret store.",
                    "Credentials shipped in JavaScript can be harvested by anyone. Chunks the application never loads for a user are "
                            + "still downloadable, so a secret in an admin-only chunk is exposed to every user.",
                    rr, sev, conf, Issues.markResponse(rr, f.raw())));
        }
    }

    /** Context-menu action and "fetch all" button: runs on the worker pool with settings captured on the EDT. */
    void fetchManually(Set<String> origins, List<HttpRequestResponse> selected, Settings s) {
        Map<String, String[]> headers = new LinkedHashMap<>();
        for (HttpRequestResponse rr : selected) {
            read(rr);
            String o = ChunkMaps.origin(rr.request().url());
            if (o != null) headers.putIfAbsent(o, browserHeaders(rr.request()));
        }
        Run run = new Run(s, null, true, headers);
        run.fetch(origins);
        for (AuditIssue i : run.issues) {
            try {
                // A manual run is not a scanner task, so its issues are added to the site map.
                api.siteMap().add(i);
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": could not add the issue \"" + i.name() + "\" to the site map (issues need "
                        + "Burp Suite Professional; the result is still in the ChunkHunter tab): " + t);
            }
        }
    }

    static String[] browserHeaders(HttpRequest req) {
        return new String[]{req.headerValue("User-Agent"), req.headerValue("Cookie")};
    }

    // ------------------------------------------------------------------ Burp plumbing

    /** Records which URLs the browser loaded through the Proxy, and its User-Agent/Cookie per origin. Nothing else. */
    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            try {
                if (resp.toolSource().isFromTool(ToolType.PROXY)) {
                    HttpRequest req = resp.initiatingRequest();
                    int sc = resp.statusCode();
                    if ((sc >= 200 && sc < 300) || sc == 304) {
                        model.markSeen(req.url());
                        String origin = ChunkMaps.origin(req.url());
                        if (origin != null && (!current.scopeOnly() || req.isInScope())) templates.put(origin, browserHeaders(req));
                    }
                }
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": proxy handler: " + t, t);
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    /**
     * Passive scan check: reads chunk maps and loaded routes from captured responses, and mines a captured chunk the
     * browser never loaded (requested by Repeater, the crawler or another tool). Never sends a request.
     */
    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return TAB + " chunk maps and captured unloaded chunks"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            try {
                Settings s = current;
                if (rr == null || rr.request() == null || !rr.hasResponse() || !interesting(rr.request(), rr.response()))
                    return AuditResult.auditResult();
                String url = rr.request().url();
                String origin = ChunkMaps.origin(url);
                if (origin == null || (s.scopeOnly() && !inScope(url))) return AuditResult.auditResult();
                Model.Chunk c = model.chunk(ChunkMaps.normalize(url));
                if (c != null && origin.equals(c.origin) && model.claim(c)) {
                    model.setStatus(c, Model.Status.FETCHED, rr.response().statusCode());
                    Run run = new Run(s, null, false, Map.of());
                    run.mineCaptured(origin, c, rr);
                    return AuditResult.auditResult(run.issues);
                }
                read(rr);
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": passive check failed for " + (rr == null || rr.request() == null ? "?" : rr.request().url()) + ": " + t, t);
            }
            return AuditResult.auditResult();
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    /**
     * Active scan check (Burp Suite Professional), once per scanned request: reads the request's own response for chunk
     * maps, then fetches the still-unloaded chunks of its origin with the scanner's connection (same origin, in scope,
     * budget and delay from the tab). Each chunk is fetched at most once per project, so later checks of the same origin
     * send nothing. Only GET requests for static JavaScript files are sent; nothing state-changing.
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return TAB + " unloaded JavaScript chunks"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            if (base == null || base.request() == null) return AuditResult.auditResult();
            String url = base.request().url();
            String origin = ChunkMaps.origin(url);
            if (origin == null || (s.scopeOnly() && !inScope(url))) return AuditResult.auditResult();
            if (base.hasResponse() && interesting(base.request(), base.response())) read(base);
            if (model.manifests(origin).isEmpty()) return AuditResult.auditResult();
            Run run = new Run(s, http, false, Map.of(origin, browserHeaders(base.request())));
            run.fetch(Set.of(origin));
            return AuditResult.auditResult(run.issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> withResp = new ArrayList<>();
            Set<String> origins = new LinkedHashSet<>();
            for (HttpRequestResponse rr : sel) {
                if (rr == null || rr.request() == null) continue;
                String o = ChunkMaps.origin(rr.request().url());
                if (o != null) origins.add(o);
                if (rr.response() != null) withResp.add(rr);
            }
            if (origins.isEmpty()) return List.of();
            List<Component> items = new ArrayList<>();
            if (!withResp.isEmpty()) {
                JMenuItem find = new JMenuItem("ChunkHunter: find chunk maps in selected responses (" + withResp.size() + ")");
                find.addActionListener(e -> Workers.run(api, pool, () -> {
                    for (HttpRequestResponse rr : withResp) read(rr);
                    if (model.manifests(null).isEmpty()) note("no chunk map found in the selected responses.");
                }));
                items.add(find);
            }
            JMenuItem fetch = new JMenuItem("ChunkHunter: fetch unloaded chunks of "
                    + (origins.size() == 1 ? origins.iterator().next() : origins.size() + " origins"));
            fetch.addActionListener(e -> {
                Settings s = settings(); // on the EDT: the worker never touches Swing components
                Workers.run(api, pool, () -> fetchManually(origins, withResp, s));
            });
            items.add(fetch);
            return items;
        }
    }
}
