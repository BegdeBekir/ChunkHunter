package io.github.begdebekir.burp.chunkhunter;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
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
 * ChunkHunter — finds the JavaScript chunks of a single-page application that the browser never loaded.
 *
 * <p>Code-split SPAs ship the complete list of their chunks to every user, inside the bundler's runtime or build
 * manifest (webpack chunk maps, Vite manifest / preload lists, Next.js build manifest, Angular lazy routes). The
 * chunks for routes the tester's role never visits — admin panels, internal tools, feature-flagged features — are
 * never requested, so tools that only analyse proxied JavaScript never see them. ChunkHunter reconstructs that list
 * passively, marks each chunk as loaded or unloaded, and on an explicit action fetches the unloaded ones (same origin
 * only, in scope, with a budget and a delay) and extracts routes, API endpoints, access checks, source maps and masked
 * secrets — highlighting what exists <i>only</i> in code the browser never loaded.</p>
 */
public class ChunkHunterExtension implements BurpExtension {
    static final String NAME = "ChunkHunter";
    static final String MODEL_KEY = "chunkhunter.model";
    static final int MAX_BODY = 8 * 1024 * 1024;
    static final int MAX_KNOWN = 50_000;

    static final String BG = "Single-page applications split their JavaScript into chunks that are loaded on demand. The bundler "
            + "ships the complete list of chunks to every user, so the code of routes a user never visits (admin panels, internal "
            + "tools, feature-flagged features) can be downloaded and read by anyone. It maps hidden attack surface: routes and API "
            + "endpoints to test for broken access control, role and permission names, and occasionally secrets.";
    static final String FIX = "Treat client-side code as public. Enforce authorization on the server for every route and API endpoint "
            + "listed; never rely on a route being hidden. Where the existence of a feature is sensitive, serve its code only to users "
            + "who may use it (separate builds or server-side gating of chunk delivery). Remove secrets from client code, then revoke "
            + "and rotate them.";

    private MontoyaApi api;
    private ExecutorService pool;
    private final Model model = new Model();
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger newCount = new AtomicInteger();
    private final Map<String, Set<String>> known = new ConcurrentHashMap<>();
    private final Set<String> reported = ConcurrentHashMap.newKeySet();
    private final Map<String, String[]> templates = new ConcurrentHashMap<>();

    private ResultsTable findings;
    private ResultsTable diff;
    private JTree tree;
    private DefaultTreeModel treeModel;
    private JCheckBox scopeOnly;
    private JCheckBox autoFetch;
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
        try {
            model.decode(api.persistence().extensionData().getString(MODEL_KEY));
        } catch (Throwable t) {
            api.logging().logToError(NAME + ": could not restore the chunk map: " + t);
        }
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
            ready = true;
            // Rows restored from the project are added on the EDT; rebuild the dedupe set and tree after them.
            Ui.later(() -> { restoreReported(); refreshUi(); });
        });
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            saveModel();
            if (findings != null) findings.saveNow();
            if (diff != null) diff.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — browse the application through Burp; chunk maps are read passively. "
                + "Right-click a request of the app and choose \"ChunkHunter: fetch unloaded chunks\" to download the chunks "
                + "the browser never loaded.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        scopeOnly = new JCheckBox("In-scope only (read and fetch)", Ui.prefBool(api, "ch.scope", true));
        autoFetch = new JCheckBox("Fetch unloaded chunks automatically", Ui.prefBool(api, "ch.auto", false));
        autoFetch.setToolTipText("Off by default. When on, newly discovered unloaded chunks of in-scope origins are fetched "
                + "without a context-menu action (same origin only, within the budget).");
        probeManifests = new JCheckBox("Probe for build manifests (Vite manifest.json, Next.js _buildManifest.js)", Ui.prefBool(api, "ch.probe", true));
        probeManifests.setToolTipText("On the explicit fetch action only: request the same-origin build manifest locations the "
                + "application points to, once each.");
        reportIssues = new JCheckBox("Report Burp issues", Ui.prefBool(api, "ch.issues", true));
        maxChunks = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ch.max", "100"), 100), 1, 5000, 10));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ch.delay", "150"), 150), 0, 10000, 50));
        stats = new JLabel();
        notice = Ui.plainLabel(" ");
        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton fetchAll = Ui.button("Fetch unloaded chunks (all origins)", e -> {
            Set<String> origins = model.origins();
            Workers.run(api, pool, () -> fetch(origins, true));
        });
        JButton clearMap = Ui.button("Clear chunk map", e -> {
            int ok = JOptionPane.showConfirmDialog(Ui.parent(api, tree), "Forget every chunk map and chunk state? "
                    + "(Findings tables are cleared with their own Clear buttons.)", NAME, JOptionPane.OK_CANCEL_OPTION);
            if (ok == JOptionPane.OK_OPTION) Workers.run(api, pool, () -> { model.clear(); clearModel(); });
        });

        String[] cols = {"#", "Type", "Finding", "Diff", "Chunk", "Chunk map", "Context"};
        Class<?>[] types = {Integer.class, String.class, String.class, String.class, String.class, String.class, String.class};
        findings = new ResultsTable(api, cols, types);
        findings.persistIn("findings");
        findings.setReportTitle("ChunkHunter — findings in JavaScript chunks the browser never loaded");
        findings.setColumnWidths(40, 130, 320, 130, 360, 200, 360);
        diff = new ResultsTable(api, cols, types);
        diff.persistIn("diff");
        diff.setReportTitle("ChunkHunter — attack surface that exists only in unloaded chunks");
        diff.setColumnWidths(40, 130, 320, 130, 360, 200, 360);

        treeModel = new DefaultTreeModel(new DefaultMutableTreeNode(NAME));
        tree = new JTree(treeModel);
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // node text comes from HTTP traffic
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Chunk map", new JScrollPane(tree));
        tabs.addTab("Only in unloaded chunks", diff);
        tabs.addTab("All findings", findings);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ChunkHunter — JavaScript chunks the browser never loaded",
                "Reads the bundler's chunk map (webpack, Vite, Next.js, Angular) from proxied traffic, marks each chunk "
                        + "<b>loaded</b> or <b>unloaded</b>, fetches the unloaded ones on request (same origin, in scope) and "
                        + "extracts routes, API endpoints, role/permission/flag checks, source maps and masked secrets. "
                        + "<b>Only in unloaded chunks</b> = attack surface absent from every script the browser loaded."), BorderLayout.NORTH);
        top.add(Ui.stack(
                Ui.row(scopeOnly, autoFetch, probeManifests, reportIssues),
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
        Ui.savePrefBool(api, "ch.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "ch.auto", autoFetch.isSelected());
        Ui.savePrefBool(api, "ch.probe", probeManifests.isSelected());
        Ui.savePrefBool(api, "ch.issues", reportIssues.isSelected());
        Ui.savePref(api, "ch.max", String.valueOf(maxChunks.getValue()));
        Ui.savePref(api, "ch.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private void restoreReported() {
        for (ResultsTable.Row r : findings.rows()) {
            String origin = ChunkMaps.origin(String.valueOf(r.value(4)));
            if (origin != null) reported.add(origin + "|" + r.value(1) + "|" + r.value(2));
        }
    }

    /** Rebuild the tree and the counters (runs on the EDT, after rows queued by workers). */
    private void refreshUi() {
        Ui.later(() -> {
            if (!ready) return;
            int[] c = model.counts();
            int rows = findings.rowCount();
            stats.setText("Chunk maps: " + c[0] + "  |  Chunks: " + c[1] + "  |  Never loaded, not fetched: " + c[2]
                    + "  |  Fetched: " + c[3] + "  |  Findings: " + rows + " (only in unloaded chunks: " + diff.rowCount() + ")");
            Map<String, List<String>> byChunk = new LinkedHashMap<>();
            for (ResultsTable.Row r : findings.rows()) {
                byChunk.computeIfAbsent(ChunkMaps.normalize(String.valueOf(r.value(4))), k -> new ArrayList<>())
                        .add(r.value(1) + ": " + r.value(2) + ("only in unloaded".equals(r.value(3)) ? "   [only in unloaded]" : ""));
            }
            DefaultMutableTreeNode root = new DefaultMutableTreeNode(NAME);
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
                    for (String f : byChunk.getOrDefault(ch.key, List.of())) cn.add(new DefaultMutableTreeNode(f));
                    mn.add(cn);
                }
                root.add(mn);
            }
            treeModel.setRoot(root);
            for (int i = 0; i < tree.getRowCount() && i < 200; i++) {
                Object last = tree.getPathForRow(i).getLastPathComponent();
                if (last instanceof DefaultMutableTreeNode n && n.getParent() == root) tree.expandRow(i);
            }
        });
    }

    private void note(String s) {
        api.logging().logToOutput(NAME + ": " + s);
        Ui.later(() -> { if (notice != null) notice.setText(s); });
    }

    private void saveModel() {
        try {
            api.persistence().extensionData().setString(MODEL_KEY, model.encode());
        } catch (Throwable t) {
            api.logging().logToError(NAME + ": could not save the chunk map: " + t);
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

    // ------------------------------------------------------------------ passive: reading chunk maps

    private boolean selected(JCheckBox b, boolean def) {
        return b == null ? def : b.isSelected();
    }

    static boolean interesting(HttpRequest req, HttpResponse resp) {
        if (resp == null) return false;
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

    private void rememberTemplate(HttpRequest req) {
        String origin = ChunkMaps.origin(req.url());
        if (origin == null) return;
        templates.put(origin, new String[]{req.headerValue("User-Agent"), req.headerValue("Cookie")});
    }

    /**
     * Reads a response the browser loaded: records the chunk maps it contains, the build manifests it points to, and
     * the routes/endpoints it already exposes (the "loaded" side of the diff). Sends no request.
     */
    void analyse(HttpRequestResponse rr, boolean allowAuto) {
        if (rr == null || rr.response() == null) return;
        String url = rr.request().url();
        String origin = ChunkMaps.origin(url);
        if (origin == null) return;
        model.markSeen(url);
        rememberTemplate(rr.request());
        String body = rr.response().bodyToString();
        Set<String> k = known(origin);
        if (k.size() < MAX_KNOWN) k.addAll(Extract.surface(url, body));
        for (String p : ChunkMaps.htmlProbes(url, body)) model.addProbe(origin, p);
        List<ChunkMaps.ChunkMap> maps = ChunkMaps.find(url, body);
        int fresh = 0;
        for (ChunkMaps.ChunkMap m : maps) {
            fresh += model.merge(m, origin);
            note("found a " + m.kind().label + " in " + Text.truncate(url, 150) + " listing " + m.entries().size() + " chunk(s)");
        }
        if (maps.isEmpty()) return;
        saveModel();
        refreshUi();
        if (fresh > 0 && allowAuto && selected(autoFetch, false)) Workers.run(api, pool, () -> fetch(Set.of(origin), false));
    }

    // ------------------------------------------------------------------ active: fetching unloaded chunks

    /** Evidence and new attack surface collected for one chunk map during one fetch run. */
    private static final class Run {
        final List<HttpRequestResponse> evidence = new ArrayList<>();
        final List<String> items = new ArrayList<>();
        final Set<String> chunks = new LinkedHashSet<>();
        int routes, apis, others;
    }

    private void pause() {
        int d = delayMs == null ? 0 : (Integer) delayMs.getValue();
        if (d > 0) Workers.sleep(d);
    }

    private boolean inScope(String url) {
        if (!selected(scopeOnly, true)) return true;
        try {
            return api.scope().isInScope(url);
        } catch (Throwable t) {
            return false;
        }
    }

    private HttpRequestResponse get(String origin, String url, String referer) {
        if (!origin.equals(ChunkMaps.origin(url))) return null; // defence in depth: never leave the origin
        HttpRequest r = HttpRequest.httpRequestFromUrl(url);
        String[] t = templates.get(origin);
        if (t != null && t[0] != null) r = Net.setHeader(r, "User-Agent", t[0]);
        if (t != null && t[1] != null) r = Net.setHeader(r, "Cookie", t[1]);
        r = Net.setHeader(r, "Accept", "*/*");
        if (referer != null && origin.equals(ChunkMaps.origin(referer))) r = Net.setHeader(r, "Referer", referer);
        return Net.send(api, r);
    }

    /** Chunks served for an origin and already in Burp's site map count as loaded (e.g. browsed before loading the extension). */
    private void refreshFromSiteMap(String origin) {
        try {
            for (HttpRequestResponse rr : api.siteMap().requestResponses(n -> n.url() != null && n.url().startsWith(origin + "/"))) {
                if (rr.response() == null) continue;
                int sc = rr.response().statusCode();
                if ((sc >= 200 && sc < 300) || sc == 304) model.markSeen(rr.request().url());
            }
        } catch (Throwable t) {
            api.logging().logToError(NAME + ": site map lookup failed: " + t);
        }
    }

    /**
     * Fetches the unloaded chunks of the given origins: same origin as the chunk map only, in scope, at most
     * "Max requests per run" requests, with the configured delay. Fetched chunks are added to the site map.
     */
    void fetch(Set<String> origins, boolean explicit) {
        try {
            int budget = maxChunks == null ? 100 : (Integer) maxChunks.getValue();
            for (String origin : origins) {
                if (origin == null) continue;
                if (explicit && selected(probeManifests, true)) {
                    for (String p : model.takeProbes(origin)) {
                        if (budget <= 0 || !inScope(p)) continue;
                        HttpRequestResponse rr = get(origin, p, null);
                        budget--;
                        pause();
                        int sc = Net.status(rr);
                        if (sc >= 200 && sc < 300 && !ChunkMaps.find(p, Net.body(rr)).isEmpty()) {
                            api.siteMap().add(rr);
                            analyseFetchedManifest(rr, origin);
                        }
                    }
                }
                if (model.manifests(origin).isEmpty()) {
                    note("no chunk map found for " + origin + " — nothing to fetch (browse the application through Burp, "
                            + "or select its HTML/JavaScript and use \"find chunk maps\").");
                    continue;
                }
                if (explicit) refreshFromSiteMap(origin);
                Map<String, Run> runs = new LinkedHashMap<>();
                int fetched = 0, skipped = 0;
                while (budget > 0) {
                    List<Model.Chunk> todo = model.unloaded(origin);
                    boolean progressed = false;
                    for (Model.Chunk c : todo) {
                        if (budget <= 0 || Thread.currentThread().isInterrupted()) break;
                        if (!inScope(c.url)) { model.setStatus(c, Model.Status.OUT_OF_SCOPE, 0); skipped++; continue; }
                        if (!model.claim(c)) continue;
                        progressed = true;
                        Model.Manifest m = model.manifestOf(c);
                        HttpRequestResponse rr = get(origin, c.url, m == null ? null : m.source);
                        budget--;
                        int sc = Net.status(rr);
                        boolean ok = sc >= 200 && sc < 300 && Net.length(rr) > 0;
                        model.setStatus(c, ok ? Model.Status.FETCHED : Model.Status.FAILED, Math.max(sc, 0));
                        if (Net.ok(rr)) api.siteMap().add(rr);
                        if (ok) { fetched++; process(origin, c, m, rr, runs); }
                        pause();
                    }
                    if (!progressed) break;
                }
                if (budget <= 0 && !model.unloaded(origin).isEmpty())
                    note("request budget reached for " + origin + " — raise \"Max requests per run\" and run again for the rest.");
                for (Map.Entry<String, Run> e : runs.entrySet()) report(e.getKey(), e.getValue());
                int news = runs.values().stream().mapToInt(r -> r.items.size()).sum();
                note(origin + ": fetched " + fetched + " unloaded chunk(s)" + (skipped > 0 ? ", " + skipped + " out of scope" : "")
                        + "; " + news + " route(s)/endpoint(s)/check(s) exist only in unloaded chunks.");
            }
        } catch (Throwable t) {
            api.logging().logToError(NAME + ": fetch failed: " + t, t);
        } finally {
            saveModel();
            refreshUi();
        }
    }

    private void analyseFetchedManifest(HttpRequestResponse rr, String origin) {
        String url = rr.request().url();
        for (ChunkMaps.ChunkMap m : ChunkMaps.find(url, Net.body(rr))) {
            model.merge(m, origin);
            note("probed " + Text.truncate(url, 150) + ": " + m.kind().label + " listing " + m.entries().size() + " chunk(s)");
        }
    }

    /** Extracts findings from one fetched chunk and records chunk maps nested in it. */
    private void process(String origin, Model.Chunk c, Model.Manifest m, HttpRequestResponse rr, Map<String, Run> runs) {
        String body = Net.body(rr);
        String mapLabel = m == null ? "" : m.kind.label;
        Run run = m == null ? new Run() : runs.computeIfAbsent(m.id, k -> new Run());
        if (run.evidence.size() < 10) run.evidence.add(rr);
        run.chunks.add(c.url);
        List<Extract.Finding> fs = new ArrayList<>();
        if (c.route != null) fs.add(new Extract.Finding(Extract.Type.ROUTE, c.route, "page route served by this chunk (" + mapLabel + ")", null, null));
        fs.addAll(Extract.extract(c.url, body));
        Set<String> loaded = known(origin);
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
            findings.add(row, color, "Unloaded chunk", ev);
            if (onlyHere) {
                newCount.incrementAndGet();
                diff.add(row.clone(), color, "Unloaded chunk", ev);
            }
            if (onlyHere && f.type() != Extract.Type.SECRET && f.type() != Extract.Type.SOURCE_MAP) {
                if (run.items.size() < 80) run.items.add(Text.html(f.type().label) + ": " + Issues.code(f.value()) + " — in " + Issues.code(c.url));
                else run.items.add("");
                switch (f.type()) {
                    case ROUTE -> run.routes++;
                    case API -> run.apis++;
                    default -> run.others++;
                }
            }
            if (f.type() == Extract.Type.SECRET && f.rule() != null) secretIssue(c, m, rr, f);
        }
        for (ChunkMaps.ChunkMap nested : ChunkMaps.find(c.url, body)) model.merge(nested, origin);
    }

    // ------------------------------------------------------------------ issues

    private void report(String manifestId, Run run) {
        if (run.items.isEmpty() || !selected(reportIssues, true)) return;
        Model.Manifest m = null;
        for (Model.Manifest x : model.manifests(null)) if (x.id.equals(manifestId)) m = x;
        if (m == null) return;
        int n = run.items.size();
        List<String> shown = new ArrayList<>();
        for (String s : run.items) if (!s.isEmpty()) shown.add(s);
        String detail = "The " + Text.html(m.kind.label) + " in " + Issues.code(m.source) + " lists JavaScript chunks the browser "
                + "never loaded. ChunkHunter fetched " + run.chunks.size() + " of them (same origin). They reveal <b>" + n
                + " route(s), endpoint(s) and access check(s)</b> (" + run.routes + " client route(s), " + run.apis
                + " API endpoint(s), " + run.others + " other) that appear in <b>no</b> script the browser loaded:"
                + Issues.ul(shown) + (n > shown.size() ? "<p>… and " + (n - shown.size()) + " more (see the ChunkHunter tab).</p>" : "")
                + "<p>Test each of them for broken access control with the current, lower-privileged session.</p>";
        try {
            api.siteMap().add(Issues.issue("Unloaded application chunks reveal " + n + " routes/endpoints", detail, FIX, BG,
                    m.source, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.CERTAIN,
                    run.evidence.toArray(new HttpRequestResponse[0])));
        } catch (Throwable t) {
            // Community edition: issues are unavailable; the tables still show the result.
        }
    }

    private void secretIssue(Model.Chunk c, Model.Manifest m, HttpRequestResponse rr, Extract.Finding f) {
        if (!selected(reportIssues, true)) return;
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
        try {
            api.siteMap().add(Issues.issue(f.rule().name() + " in unloaded JavaScript chunk (ChunkHunter)", detail,
                    "Remove the secret from client-side code, revoke and rotate it, and load it from a server-side secret store.",
                    "Credentials shipped in JavaScript can be harvested by anyone. Chunks the application never loads for a user are "
                            + "still downloadable, so a secret in an admin-only chunk is exposed to every user.",
                    rr, sev, conf, Issues.markResponse(rr, f.raw())));
        } catch (Throwable t) {
            // Community edition
        }
    }

    // ------------------------------------------------------------------ Burp plumbing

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
                    if ((sc >= 200 && sc < 300) || sc == 304) model.markSeen(req.url());
                    if (ready && interesting(req, resp) && (!selected(scopeOnly, true) || req.isInScope())) {
                        HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
                        Workers.run(api, pool, () -> analyse(rr, true));
                    }
                }
            } catch (Throwable t) {
                api.logging().logToError(NAME + ": proxy handler: " + t, t);
            }
            return ResponseReceivedAction.continueWith(resp);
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
                    for (HttpRequestResponse rr : withResp) analyse(rr, false);
                    if (model.manifests(null).isEmpty()) note("no chunk map found in the selected responses.");
                }));
                items.add(find);
            }
            JMenuItem fetch = new JMenuItem("ChunkHunter: fetch unloaded chunks of "
                    + (origins.size() == 1 ? origins.iterator().next() : origins.size() + " origins"));
            fetch.addActionListener(e -> Workers.run(api, pool, () -> {
                for (HttpRequestResponse rr : withResp) analyse(rr, false);
                fetch(origins, true);
            }));
            items.add(fetch);
            return items;
        }
    }
}
