<#
.SYNOPSIS
  Real-process scenarios for a three-node Sentinel cluster (works on Windows PowerShell 5.1 and PowerShell 7).

.DESCRIPTION
  Starts three real sentinel-node processes on this machine (loopback, real mTLS, real redb/Raft/audit files),
  drives them with real client certificates and checks what happens when nodes are killed, paused, sealed and
  restarted. Nothing is mocked. All data lives in a fresh run-<time> folder that is never deleted by this script.

  Scenarios:
    smoke    start-up log, nodes start sealed, unseal, write/read/list/delete across all nodes, a write and a
             consistent read sent to a follower (forwarded to the leader)
    outside  connections that never start their TLS handshake are closed after 10 s (and past 512 at once, at
             once) while the node keeps serving; `sentinel-cli audit checkpoint` twice, every log checked against
             the checkpoints, `audit merge` of all three, and a cut log, a swapped log and an edited checkpoint
             file refused
    replicas every node keeps a copy of the others' audit logs; a copy matches the log line for line; a node whose
             log is lost starts on a copy; a log cut back is reported by the nodes holding copies, which keep theirs
    restart  kill -9 a follower, write past a snapshot while it is down, restart it: caught up by snapshot
    pause    suspend an unsealed follower, seal the whole cluster, trim the log past the seal, resume it:
             it must seal itself from the snapshot
    chaos    timed run of writes with random kills and pauses, then a cold restart of all three nodes and a
             check that every acknowledged write is on every node
    autounseal  arms auto-unseal through scripts/kms-standin.py (needs Python); a killed node, a node using
             instance-metadata credentials and a cold restart of all three unseal themselves; a cluster seal
             disarms it; KMS down leaves a node sealed until it is back; disarm. Runs last and disarms at its end
    all      all of the above in this order (default)
    members  not part of 'all': starts a fourth node with join = true, adds it with `sentinel-cli members add`
             (the leader catches it up by snapshot first), checks it serves every value, then removes the leader
             with `sentinel-cli members remove` and checks a new leader takes over and the removed node stays out
    large    not part of 'all': with the default snapshot threshold (1000), a 1 MiB secret reaches every node and
             does not hold up the writes after it; a follower that missed 80 values of 100 kB gets them from the log
    replace  not part of 'all': with about 28 MB of secrets, node 3's disk is lost for good. It is removed, set up again
             empty under the same id at another address (join = true) and added back: the leader sends it the whole
             state in one snapshot, it votes again, and nodes restarted with the old address still reach it
    wiped    not part of 'all': the mistake 'replace' avoids. A write is acknowledged by two nodes while the third is
             paused; one of the two loses its data and is started again as if nothing had happened, the other is
             killed. The wiped node must not help elect the third one, which lacks the write. It is then put right
             with `members remove` and `members add`
    upgrade  not part of 'all', needs -OldBinDir: a cluster set up with an earlier release is moved to this one node by node
             while clients write, overwrite, delete and read consistently. The first node goes back to the old version once
             and forward again; then the leader, then the last node, which must first follow a leader of the new version
             Once it no longer has to go back, the audit logs are archived every 1000 entries
    archive  not part of 'all': audit logs archived every 1000 entries while clients write and nodes are killed at random.
             Every log and every copy is whole afterwards; a lost log is put back from a copy with its archive; an archived
             part that is changed or missing is reported by its node
    burst    not part of 'all': with the default anomaly_min_burst, secrets are read as fast as possible from a node that
             has only just started. It must hand out a few at most, and every node must seal itself
    soak     not part of 'all': -SoakMinutes (60) of steady load on a fixed set of keys while nodes are killed, paused and
             restarted at random. Records every node's memory, handles, threads, files and the clients' response times in
             soak.csv, and fails if any of them keeps climbing. Audit logs are archived every -SoakArchiveEntries (5000), and
             every -SoakRemakeMinutes (15) a node loses a copy of another node's log and is disturbed while it makes a new one.
             Node 1 is paused but never killed, so that its memory has one unbroken history. To end a run early, with all its checks, create a file named 'stop' in the run folder.
             Give it an hour or more, on a computer that does nothing else. Only the audit logs may grow; for a night, point -WorkDir at a disk with some GB free
    bench    not part of 'all': measures throughput and latency with `sentinel-cli bench` against the leader of a
             -NodeCount 1 or -NodeCount 3 cluster and saves the numbers as bench.json in the run folder. Use release builds
             (-BinDir target\release) for numbers worth quoting.

  Needs: target\debug\sentinel-node.exe and sentinel-cli.exe (cargo build -p sentinel-node -p sentinel-cli) and
  an openssl.exe (the one that ships with Git for Windows is found automatically). The client certificates made
  by sentinel-cli are converted to .pfx files with openssl, because Windows PowerShell cannot load a PEM key.

  Run from anywhere:  powershell -ExecutionPolicy Bypass -File .\scripts\cluster-test.ps1
  The exit code is 0 only if every check passed.
#>
param(
    [ValidateSet('smoke', 'outside', 'replicas', 'restart', 'pause', 'chaos', 'autounseal', 'all', 'bench', 'members', 'large', 'replace', 'wiped', 'upgrade', 'archive', 'burst', 'soak')]
    [string]$Scenario = 'all',
    [ValidateSet(1, 3)]
    [int]$NodeCount = 3,
    [int]$BenchSeconds = 10,
    [int]$BenchWorkers = 8,
    [string]$BinDir = '',
    [string]$OldBinDir = '',
    [string]$OpenSsl = '',
    [string]$WorkDir = '',
    [int]$BasePort = 18441,
    [int]$ChaosSeconds = 60,
    [int]$SoakMinutes = 60,
    [int]$SoakWorkers = 6,
    [int]$SoakPauseMs = 60,
    [int]$SoakArchiveEntries = 5000,
    [double]$SoakRemakeMinutes = 15,
    [int]$Seed = 0
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:IsWin = ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
$script:ExeSuffix = ''
if ($script:IsWin) { $script:ExeSuffix = '.exe' }
$script:Results = New-Object System.Collections.ArrayList
$script:Nodes = @{}
$script:LeaderHint = 0
$script:PfxPass = 'sentinel'

# ---------------------------------------------------------------- the HTTPS helper (C# 5 compatible)
$csharp = @'
#pragma warning disable SYSLIB0057, SYSLIB0014
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

public static class SentinelHttp
{
    private static readonly Dictionary<string, X509Certificate2> Certs = new Dictionary<string, X509Certificate2>();
    private static readonly object Gate = new object();
    private static List<X509Certificate2> Cas = new List<X509Certificate2>();

    // Reads every certificate of a PEM file by hand: .NET Framework cannot be relied on to load PEM files itself.
    private static List<X509Certificate2> LoadPem(string path)
    {
        const string Begin = "-----BEGIN CERTIFICATE-----", End = "-----END CERTIFICATE-----";
        string text = File.ReadAllText(path);
        List<X509Certificate2> found = new List<X509Certificate2>();
        int a = text.IndexOf(Begin, StringComparison.Ordinal);
        while (a >= 0)
        {
            int b = text.IndexOf(End, a, StringComparison.Ordinal);
            if (b < 0) break;
            string base64 = text.Substring(a + Begin.Length, b - (a + Begin.Length)).Replace("\r", "").Replace("\n", "").Trim();
            found.Add(new X509Certificate2(Convert.FromBase64String(base64)));
            a = text.IndexOf(Begin, b, StringComparison.Ordinal);
        }
        if (found.Count == 0) throw new InvalidDataException("no certificate in " + path);
        return found;
    }

    public static void SetCa(string pemPath)
    {
        lock (Gate) { Cas = LoadPem(pemPath); }
    }

    private static X509Certificate2 LoadPfx(string path, string pass)
    {
        lock (Gate)
        {
            X509Certificate2 c;
            if (!Certs.TryGetValue(path, out c))
            {
                c = new X509Certificate2(path, pass);
                Certs[path] = c;
            }
            return c;
        }
    }

    public static void Cleanup()
    {
        lock (Gate)
        {
            foreach (KeyValuePair<string, X509Certificate2> kv in Certs) kv.Value.Dispose();
            Certs.Clear();
        }
    }

    // The server certificate must chain to one of OUR CAs (those given to SetCa) and to nothing else.
    // The host name is not checked: this is a loopback test harness.
    private static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
    {
        if (cert == null) return false;
        // One at a time: the two CAs have the same name, so a chain is only right if the signature is.
        foreach (X509Certificate2 ca in Cas)
        {
            using (X509Chain c = new X509Chain())
            using (X509Certificate2 leaf = new X509Certificate2(cert))
            {
                c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                c.ChainPolicy.ExtraStore.Add(ca);
                bool built = c.Build(leaf);
                if (!built || c.ChainElements.Count < 2) continue;
                X509Certificate2 root = c.ChainElements[c.ChainElements.Count - 1].Certificate;
                if (string.Equals(root.Thumbprint, ca.Thumbprint, StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        return false;
    }

    private static readonly Dictionary<string, HttpClient> Clients = new Dictionary<string, HttpClient>();

    // One client for each certificate, kept: .NET holds on to a little memory for every client that made a TLS connection,
    // which over a million requests slowed the test itself down. Connections are still not reused.
    private static HttpClient Client(string pfxPath, string pfxPass)
    {
        string name = pfxPath ?? "";
        lock (Clients)
        {
            HttpClient c;
            if (!Clients.TryGetValue(name, out c))
            {
                HttpClientHandler h = new HttpClientHandler();
                h.AllowAutoRedirect = false;
                h.UseProxy = false;
                h.UseCookies = false;
                h.MaxConnectionsPerServer = 256;
                h.ClientCertificateOptions = ClientCertificateOption.Manual;
                if (name != "") h.ClientCertificates.Add(LoadPfx(pfxPath, pfxPass));
                h.ServerCertificateCustomValidationCallback = delegate (HttpRequestMessage m, X509Certificate2 cert, X509Chain chain, SslPolicyErrors e) { return Validate(m, cert, chain, e); };
                c = new HttpClient(h);
                c.Timeout = Timeout.InfiniteTimeSpan;
                Clients[name] = c;
            }
            return c;
        }
    }

    // Returns { status, body, error }. Status 0 means no HTTP answer at all (see error).
    public static string[] Request(string method, string url, string pfxPath, string pfxPass,
                                   string contentType, byte[] body, int timeoutMs)
    {
        try
        {
            using (CancellationTokenSource limit = new CancellationTokenSource(timeoutMs))
            using (HttpRequestMessage req = new HttpRequestMessage(new HttpMethod(method), url))
            {
                req.Headers.ConnectionClose = true;
                req.Headers.ExpectContinue = false;
                if (body != null)
                {
                    req.Content = new ByteArrayContent(body);
                    if (!string.IsNullOrEmpty(contentType)) req.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                }
                using (HttpResponseMessage resp = Client(pfxPath, pfxPass).SendAsync(req, limit.Token).GetAwaiter().GetResult())
                {
                    byte[] got = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                    return new string[] { ((int)resp.StatusCode).ToString(), Encoding.UTF8.GetString(got), "" };
                }
            }
        }
        catch (OperationCanceledException) { return new string[] { "0", "", "no answer within " + timeoutMs + " ms" }; }
        catch (Exception e)
        {
            Exception inner = e;
            while (inner.InnerException != null) inner = inner.InnerException;
            return new string[] { "0", "", e.GetType().Name + ": " + inner.Message };
        }
    }
}

// Clients that keep working in the background while a scenario does something to the cluster. Each has keys of its own: it
// writes new ones, overwrites and deletes them, and reads them back with ?consistent=true, which must return what was last
// acknowledged. An operation without a clear answer is repeated, on another node, until it is acknowledged; its key is then
// left alone, because an earlier attempt could still arrive. Besides those there is one client for each node that only ever
// talks to that one: the others can all end up waiting for a node that is behind, while the rest of the cluster is fine.
public class SentinelLoad
{
    private readonly string[] urls;
    private readonly string writer, reader, pass;
    private readonly object gate = new object();
    private readonly List<Thread> threads = new List<Thread>();
    private readonly Dictionary<string, string> expected = new Dictionary<string, string>();
    private readonly SortedDictionary<string, int> failures = new SortedDictionary<string, int>();
    private readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
    private volatile bool stop;
    private long lastAck, longestGap;
    public int Acked, Deleted, Reads, Unfinished;
    public readonly List<string> Wrong = new List<string>();

    public SentinelLoad(string[] urls, string writerPfx, string readerPfx, string pass)
    {
        this.urls = urls; writer = writerPfx; reader = readerPfx; this.pass = pass;
        ServicePointManager.DefaultConnectionLimit = 64;
    }

    public void Start(int workers)
    {
        lastAck = clock.ElapsedMilliseconds;
        for (int i = 0; i < workers; i++)
        {
            int id = i;
            Thread t = new Thread(delegate () { Work(id); });
            t.IsBackground = true; t.Start(); threads.Add(t);
        }
        foreach (string u in urls)
        {
            string node = u;
            Thread t = new Thread(delegate ()
            {
                Random rng = new Random();
                for (int n = 0; !stop; n++)
                {
                    Write(rng, node, "pin-" + new Uri(node).Port + "-" + n.ToString("D5"), Guid.NewGuid().ToString("N"));
                    Thread.Sleep(100);
                }
            });
            t.IsBackground = true; t.Start(); threads.Add(t);
        }
    }

    public void Stop() { stop = true; foreach (Thread t in threads) t.Join(); }

    // The longest time without any acknowledged write since the last call, in milliseconds.
    public long TakeLongestGap()
    {
        lock (gate)
        {
            long now = Math.Max(longestGap, stop ? 0 : clock.ElapsedMilliseconds - lastAck);
            longestGap = 0;
            return now;
        }
    }

    public string Failures()
    {
        lock (gate)
        {
            List<string> parts = new List<string>();
            foreach (KeyValuePair<string, int> kv in failures) parts.Add(kv.Key + " x" + kv.Value);
            return string.Join(", ", parts.ToArray());
        }
    }

    // Windows takes over four seconds to report a refused connection, in which all clients would wait for a node that is
    // down and the cluster would seem to stand still. A listening node on this machine accepts at once.
    public static string[] Send(string method, string node, string path, string pfx, string pass, byte[] body)
    {
        using (System.Net.Sockets.Socket s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,
            System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp))
        {
            try
            {
                IAsyncResult a = s.BeginConnect(IPAddress.Loopback, new Uri(node).Port, null, null);
                if (!a.AsyncWaitHandle.WaitOne(300)) return new string[] { "0", "", "not listening" };
                s.EndConnect(a);
            }
            catch (System.Net.Sockets.SocketException) { return new string[] { "0", "", "not listening" }; }
        }
        return SentinelHttp.Request(method, node + path, pfx, pass, "application/octet-stream", body, 8000);
    }

    private void Failed(string[] r)
    {
        string what = r[0] == "0" ? "no answer" : "http " + r[0];
        lock (gate) { int n; failures.TryGetValue(what, out n); failures[what] = n + 1; }
    }

    // On `only`, or on any node if that is null. Returns 1 acknowledged at the first attempt, 2 after others, 0 never.
    private int Write(Random rng, string only, string key, string value)
    {
        long stopping = 0;
        for (int attempt = 0; ; attempt++)
        {
            string[] r = Send(value == null ? "DELETE" : "PUT", only ?? urls[rng.Next(urls.Length)], "/secrets/" + key, writer, pass,
                value == null ? null : Encoding.UTF8.GetBytes(value));
            // A repeated delete can find that the first one was carried out.
            if (r[0] == "200" || r[0] == "204" || (value == null && attempt > 0 && r[0] == "404"))
            {
                lock (gate)
                {
                    long now = clock.ElapsedMilliseconds;
                    longestGap = Math.Max(longestGap, now - lastAck);
                    lastAck = now;
                    if (value == null) Deleted++; else Acked++;
                    expected[key] = value;
                }
                return attempt == 0 ? 1 : 2;
            }
            Failed(r);
            if (stop && stopping == 0) stopping = clock.ElapsedMilliseconds;
            if (stop && clock.ElapsedMilliseconds - stopping > 30000)
            {
                lock (gate) { Unfinished++; expected.Remove(key); }
                return 0;
            }
            Thread.Sleep(100);
        }
    }

    private void Work(int id)
    {
        Random rng = new Random(1000 + id);
        List<string> mine = new List<string>();
        int n = 0;
        while (!stop)
        {
            int dice = rng.Next(100);
            if (dice < 60 || mine.Count == 0)
            {
                string key = "load-" + id + "-" + (n++).ToString("D5");
                if (Write(rng, null, key, Guid.NewGuid().ToString("N")) == 1) mine.Add(key);
            }
            else
            {
                int at = rng.Next(mine.Count);
                string key = mine[at];
                if (dice < 75) { if (Write(rng, null, key, Guid.NewGuid().ToString("N")) != 1) mine.RemoveAt(at); }
                else if (dice < 82) { Write(rng, null, key, null); mine.RemoveAt(at); }
                else
                {
                    string want, got;
                    lock (gate) { want = expected[key]; }
                    string node = urls[rng.Next(urls.Length)];
                    string[] r = Send("GET", node, "/secrets/" + key + "?consistent=true", reader, pass, null);
                    got = r[0] == "200" ? r[1] : null;
                    if (r[0] != "200" && r[0] != "404") Failed(r);
                    else lock (gate)
                    {
                        Reads++;
                        if (got != want) Wrong.Add(key + " from " + node + ": http " + r[0]);
                    }
                }
            }
            Thread.Sleep(40);
        }
    }

    // Reads everything back from one node's own storage. Returns the keys that are wrong, after trying for a while.
    public string[] Check(string url, int seconds) { return CheckKeys(expected, url, seconds, reader, pass); }

    public static string[] CheckKeys(Dictionary<string, string> expected, string url, int seconds, string reader, string pass)
    {
        List<KeyValuePair<string, string>> left = new List<KeyValuePair<string, string>>(expected);
        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            Queue<KeyValuePair<string, string>> todo = new Queue<KeyValuePair<string, string>>(left);
            List<KeyValuePair<string, string>> bad = new List<KeyValuePair<string, string>>();
            List<string> notes = new List<string>();
            List<Thread> ts = new List<Thread>();
            for (int i = 0; i < 8; i++)
            {
                Thread t = new Thread(delegate ()
                {
                    while (true)
                    {
                        KeyValuePair<string, string> kv;
                        lock (todo) { if (todo.Count == 0) return; kv = todo.Dequeue(); }
                        string[] r = SentinelHttp.Request("GET", url + "/secrets/" + kv.Key, reader, pass, null, null, 8000);
                        bool ok = kv.Value == null ? r[0] == "404" : (r[0] == "200" && r[1] == kv.Value);
                        if (!ok) lock (bad) { bad.Add(kv); notes.Add(kv.Key + ": http " + r[0]); }
                    }
                });
                t.Start(); ts.Add(t);
            }
            foreach (Thread t in ts) t.Join();
            if (bad.Count == 0 || sw.Elapsed.TotalSeconds > seconds) return notes.ToArray();
            left = bad;
            Thread.Sleep(500);
        }
    }
}
// Steady load for hours on a fixed set of keys, so that nothing the cluster stores has a reason to grow. Every client has
// its own keys and overwrites, deletes and reads them. An operation without a clear answer is repeated until it is
// acknowledged; its key then rests for a while, because an earlier attempt could still arrive.
public class SentinelSoak
{
    private const int KeysPerWorker = 150;
    private readonly string[] urls;
    private readonly string writer, reader, pass;
    private readonly object gate = new object();
    private readonly List<Thread> threads = new List<Thread>();
    private readonly Dictionary<string, string> expected = new Dictionary<string, string>();
    private readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
    private List<double> writeMs = new List<double>(), readMs = new List<double>();
    private volatile bool stop;
    private long lastAck, longestGap;
    public long Writes, Reads, Consistent, Retries;
    public int Unfinished, Wrong;
    public readonly List<string> WrongSample = new List<string>();

    public SentinelSoak(string[] urls, string writerPfx, string readerPfx, string pass)
    {
        this.urls = urls; writer = writerPfx; reader = readerPfx; this.pass = pass;
        ServicePointManager.DefaultConnectionLimit = 64;
    }

    public void Start(int workers, int pauseMs)
    {
        lastAck = clock.ElapsedMilliseconds;
        for (int i = 0; i < workers; i++)
        {
            int id = i;
            Thread t = new Thread(delegate () { Work(id, pauseMs); });
            t.IsBackground = true; t.Start(); threads.Add(t);
        }
    }

    public void Stop() { stop = true; foreach (Thread t in threads) t.Join(); }

    private static double Rank(List<double> v, double q)
    {
        if (v.Count == 0) return -1;
        v.Sort();
        return v[(int)Math.Min(v.Count - 1, Math.Floor(q * v.Count))];
    }

    // Since the last call: writes, reads, median and 95th percentile of the write time, median of the read time (all in
    // ms, -1 without any), and the longest time without an acknowledged write.
    public double[] Take()
    {
        List<double> w, r; long gap;
        lock (gate)
        {
            w = writeMs; r = readMs; writeMs = new List<double>(); readMs = new List<double>();
            gap = Math.Max(longestGap, stop ? 0 : clock.ElapsedMilliseconds - lastAck);
            longestGap = 0;
        }
        return new double[] { w.Count, r.Count, Rank(w, 0.5), Rank(w, 0.95), Rank(r, 0.5), gap };
    }

    private void Work(int id, int pauseMs)
    {
        Random rng = new Random(5000 + id);
        long[] rest = new long[KeysPerWorker];
        while (!stop)
        {
            Thread.Sleep(pauseMs);
            int at = rng.Next(KeysPerWorker);
            if (rest[at] > clock.ElapsedMilliseconds) continue;
            string key = "soak-" + id + "-" + at.ToString("D3"), want;
            bool known;
            lock (gate) { known = expected.TryGetValue(key, out want); }
            int dice = rng.Next(100);
            if (dice < 50 || !known)
            {
                // 0.1 to 4 kB, so that a new value rarely has the old one's size.
                StringBuilder v = new StringBuilder(Guid.NewGuid().ToString("N"));
                v.Append('x', 70 + rng.Next(3900));
                if (!Write(rng, key, v.ToString())) rest[at] = clock.ElapsedMilliseconds + 60000;
            }
            else if (dice < 55) { if (!Write(rng, key, null)) rest[at] = clock.ElapsedMilliseconds + 60000; }
            else
            {
                // Half of the reads go through the leader and must see the last acknowledged write.
                bool consistent = dice < 78;
                string node = urls[rng.Next(urls.Length)];
                long t0 = clock.ElapsedTicks;
                string[] r = SentinelLoad.Send("GET", node, "/secrets/" + key + (consistent ? "?consistent=true" : ""), reader, pass, null);
                double ms = (clock.ElapsedTicks - t0) * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
                lock (gate)
                {
                    if (r[0] != "200" && r[0] != "404") { Retries++; continue; }
                    Reads++; readMs.Add(ms);
                    if (!consistent) continue;
                    Consistent++;
                    if ((r[0] == "200" ? r[1] : null) != want)
                    {
                        Wrong++;
                        if (WrongSample.Count < 5) WrongSample.Add(key + " from " + node + ": http " + r[0]);
                    }
                }
            }
        }
    }

    // True if the first attempt was acknowledged.
    private bool Write(Random rng, string key, string value)
    {
        long stopping = 0;
        for (int attempt = 0; ; attempt++)
        {
            long t0 = clock.ElapsedTicks;
            string[] r = SentinelLoad.Send(value == null ? "DELETE" : "PUT", urls[rng.Next(urls.Length)], "/secrets/" + key, writer, pass,
                value == null ? null : Encoding.UTF8.GetBytes(value));
            double ms = (clock.ElapsedTicks - t0) * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
            // The key of a delete can be gone already: deleted before, or by an earlier attempt.
            if (r[0] == "200" || r[0] == "204" || (value == null && r[0] == "404"))
            {
                lock (gate)
                {
                    long now = clock.ElapsedMilliseconds;
                    longestGap = Math.Max(longestGap, now - lastAck);
                    lastAck = now;
                    Writes++; writeMs.Add(ms);
                    expected[key] = value;
                }
                return attempt == 0;
            }
            lock (gate) { Retries++; }
            if (stop && stopping == 0) stopping = clock.ElapsedMilliseconds;
            if (stop && clock.ElapsedMilliseconds - stopping > 30000)
            {
                lock (gate) { Unfinished++; expected.Remove(key); }
                return false;
            }
            Thread.Sleep(100);
        }
    }

    // The median of the slopes between all pairs of points; for a long run, of a few hundred medians of neighbours.
    public static double Slope(double[] x, double[] y)
    {
        int group = Math.Max(1, y.Length / 400);
        List<double> px = new List<double>(), py = new List<double>();
        for (int i = 0; i + group <= y.Length; i += group)
        {
            List<double> g = new List<double>();
            for (int j = 0; j < group; j++) g.Add(y[i + j]);
            px.Add(x[i + group / 2]); py.Add(Rank(g, 0.5));
        }
        List<double> s = new List<double>();
        for (int i = 0; i < px.Count; i++)
            for (int j = i + 1; j < px.Count; j++)
                if (px[j] > px[i]) s.Add((py[j] - py[i]) / (px[j] - px[i]));
        return s.Count == 0 ? 0 : Rank(s, 0.5);
    }

    public int KeyCount { get { return expected.Count; } }

    // Reads every key from one node's own storage. Returns the keys that are wrong, after trying for a while.
    public string[] Check(string url, int seconds) { return SentinelLoad.CheckKeys(expected, url, seconds, reader, pass); }
}
'@
if (-not ('SentinelHttp' -as [type])) {
    # PowerShell 7 finds System.Net.Http by itself; Windows PowerShell has to be told.
    if ($PSVersionTable.PSVersion.Major -lt 6) { Add-Type -TypeDefinition $csharp -IgnoreWarnings -ReferencedAssemblies 'System', 'System.Core', 'System.Net.Http' }
    else { Add-Type -TypeDefinition $csharp -IgnoreWarnings }
}
if ($script:IsWin -and -not ('SentinelProc' -as [type])) {
    Add-Type -IgnoreWarnings -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SentinelProc
{
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr handle);
    [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr handle);
    [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);
}
'@
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---------------------------------------------------------------- small utilities
function P([string]$a, [string]$b) { return (Join-Path $a $b) }

function Log([string]$Text, [string]$Color = '') {
    if ($Color -ne '') { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $Text }
}

function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    [void]$script:Results.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
    $tag = 'FAIL'; $color = 'Red'
    if ($Ok) { $tag = 'PASS'; $color = 'Green' }
    $line = '[{0}] {1}' -f $tag, $Name
    if ($Detail -ne '') { $line += '  (' + $Detail + ')' }
    Log $line $color
}

function Section([string]$Title) { Log ''; Log ('=== ' + $Title + ' ===') 'Cyan' }

function Quote-Arg([string]$a) {
    if ($a -eq '' -or $a -match '[\s"]') { return '"' + ($a -replace '"', '\"') + '"' }
    return $a
}

function Invoke-Native([string]$Exe, [string[]]$ArgList, $Stdin = $null, [string]$Cwd = '', [int]$TimeoutSec = 60) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = (($ArgList | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = ($null -ne $Stdin)
    # Nothing we send may start with a byte-order mark (the share must be bare hex). PowerShell 7 / .NET Core has this property;
    # Windows PowerShell 5.1 does not, and uses Console.InputEncoding instead (set once at start-up, see the main block).
    if ($null -ne $Stdin) { try { $psi.StandardInputEncoding = (New-Object System.Text.UTF8Encoding($false)) } catch { } }
    if ($Cwd -ne '') { $psi.WorkingDirectory = $Cwd }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if ($null -ne $Stdin) { $p.StandardInput.Write([string]$Stdin); $p.StandardInput.Close() }
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        return @{ Code = -1; Out = ''; Err = 'timed out' }
    }
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $outTask.Result; Err = $errTask.Result }
}

function Wait-Until([scriptblock]$Cond, [int]$TimeoutSec) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if (& $Cond) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Read-SharedText([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $fs = New-Object System.IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $sr = New-Object System.IO.StreamReader($fs)
        return $sr.ReadToEnd()
    } finally { $fs.Dispose() }
}

# Reads a file a running node holds open for writing (File.ReadAllText would be refused on Windows).
function Read-SharedText([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# ---------------------------------------------------------------- environment: CA, certificates, vault, configs
function Initialize-Environment {
    $script:Cli = P $script:Bin ('sentinel-cli' + $script:ExeSuffix)
    $script:NodeExe = P $script:Bin ('sentinel-node' + $script:ExeSuffix)
    foreach ($f in @($script:Cli, $script:NodeExe)) {
        if (-not (Test-Path -LiteralPath $f)) { throw "missing $f - run: cargo build -p sentinel-node -p sentinel-cli" }
    }
    $script:OpenSslPath = $OpenSsl
    if ($script:OpenSslPath -eq '') {
        $cands = @()
        if ($script:IsWin) {
            $cands += (P $env:ProgramFiles 'Git\usr\bin\openssl.exe')
            $cands += 'C:\Program Files\Git\usr\bin\openssl.exe'
        }
        foreach ($c in $cands) { if (Test-Path -LiteralPath $c) { $script:OpenSslPath = $c; break } }
        if ($script:OpenSslPath -eq '') {
            $g = Get-Command openssl -ErrorAction SilentlyContinue
            if ($g) { $script:OpenSslPath = $g.Source }
        }
    }
    if ($script:OpenSslPath -eq '') { throw 'openssl not found: pass -OpenSsl <path to openssl.exe>' }

    foreach ($i in 1..$script:AllN) {
        $port = $BasePort + $i - 1
        $l = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $port)
        try { $l.Start(); $l.Stop() } catch { throw "port $port is already in use: pass -BasePort <free port>" }
    }

    New-Item -ItemType Directory -Force -Path $script:Run | Out-Null
    $script:PkiDir = P $script:Run 'pki'
    $script:VaultDir = P $script:Run 'vault'
    Log ('run folder: ' + $script:Run)

    # Two CAs with the same (default) name, as while a cluster changes its CA (phase 50): node 3 and the client
    # app-newca have certificates of the second one, everybody trusts both.
    foreach ($ca in @('ca', 'ca2')) {
        $r = Invoke-Native $script:Cli @('pki', 'ca', '--out', $ca) -Cwd $script:Run
        if ($r.Code -ne 0) { throw ("pki ca $ca failed: " + $r.Out + $r.Err) }
    }
    foreach ($i in 1..[math]::Max(3, $script:AllN)) {
        $r = Invoke-Native $script:Cli @('pki', 'issue', '--ca', $(if ($i -eq 3) { 'ca2' } else { 'ca' }), '--out', 'pki', '--cn', "node$i", '--kind', 'node', '--san', 'localhost', '--san', '127.0.0.1') -Cwd $script:Run
        if ($r.Code -ne 0) { throw ("pki issue node$i failed: " + $r.Out + $r.Err) }
    }
    foreach ($cn in @('alice-admin', 'app-writer', 'app-reader', 'app-revoked', 'app-pushed', 'app-newca')) {
        $r = Invoke-Native $script:Cli @('pki', 'issue', '--ca', $(if ($cn -eq 'app-newca') { 'ca2' } else { 'ca' }), '--out', 'pki', '--cn', $cn, '--kind', 'client') -Cwd $script:Run
        if ($r.Code -ne 0) { throw ("pki issue $cn failed: " + $r.Out + $r.Err) }
    }
    $bundle = [IO.File]::ReadAllText((P (P $script:Run 'ca') 'ca.crt')).TrimEnd() + "`n" + [IO.File]::ReadAllText((P (P $script:Run 'ca2') 'ca.crt'))
    [IO.File]::WriteAllText((P $script:PkiDir 'ca.crt'), $bundle)
    # Phase 48: every node starts with an empty revocation list, re-read every second.
    $r = Invoke-Native $script:Cli @('pki', 'crl', '--ca', 'ca', '--out', (P 'pki' 'crl.pem')) -Cwd $script:Run
    if ($r.Code -ne 0) { throw ('pki crl failed: ' + $r.Out + $r.Err) }

    # PEM -> PFX, with algorithms every Windows version can read (3DES + SHA1 instead of OpenSSL 3's AES default).
    foreach ($name in @('alice-admin', 'app-writer', 'app-reader', 'app-revoked', 'app-pushed', 'app-newca', 'node1')) {
        $r = Invoke-Native $script:OpenSslPath @('pkcs12', '-export',
            '-inkey', (P $script:PkiDir "$name.key"), '-in', (P $script:PkiDir "$name.crt"),
            '-out', (P $script:PkiDir "$name.pfx"), '-passout', ('pass:' + $script:PfxPass),
            '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1')
        if ($r.Code -ne 0) { throw ("openssl pkcs12 for $name failed: " + $r.Out + $r.Err) }
    }
    [SentinelHttp]::SetCa((P $script:PkiDir 'ca.crt'))

    $r = Invoke-Native $script:Cli @('init', '--holder', 'alice', '--holder', 'bob', '--holder', 'carol', '--threshold', '2', '--out', 'vault', '--format', 'plain') -Cwd $script:Run
    if ($r.Code -ne 0) { throw ('init failed: ' + $r.Out + $r.Err) }

    # Every node accepts node1..node4 as peers when a fourth node will join, so none needs a restart for it.
    $peerCns = @()
    foreach ($j in 1..[math]::Max(3, $script:AllN)) { $peerCns += "'node$j'" }
    foreach ($i in 1..$script:AllN) {
        $dir = P $script:Run "node$i"
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $peers = @()
        # A joining node lists the existing nodes; they learn its address when it is added.
        foreach ($j in 1..$script:N) { if ($j -ne $i) { $peers += ("'{0}=https://127.0.0.1:{1}'" -f $j, ($BasePort + $j - 1)) } }
        $toml = @(
            "node_id = $i",
            "api_bind_addr = '127.0.0.1:$($BasePort + $i - 1)'",
            "storage_path = '$(P $dir 'data')'",
            "tls_cert_path = '$(P $script:PkiDir "node$i.crt")'",
            "tls_key_path = '$(P $script:PkiDir "node$i.key")'",
            "ca_cert_path = '$(P $script:PkiDir 'ca.crt')'",
            "canary_file = '$(P $script:VaultDir 'canary.bin')'",
            'unseal_threshold = 2',
            "admin_cns = ['alice-admin']",
            "writer_cns = ['app-writer']",
            "reader_cns = ['app-reader', 'app-revoked', 'app-pushed', 'app-newca']",
            "crl_path = '$(P $script:PkiDir 'crl.pem')'",
            'crl_reload_secs = 1',
            ('peers = [' + ($peers -join ', ') + ']'),
            ('peer_cns = [' + ($peerCns -join ', ') + ']'),
            ('snapshot_threshold = {0}' -f $script:SnapshotThreshold),
            'anomaly_min_burst = 100000',
            'audit_anchor_interval_secs = 2',
            'audit_replication_interval_secs = 2',
            ('audit_archive_entries = {0}' -f $script:ArchiveEntries),
            "auto_unseal_kms_key_id = 'alias/sentinel-test'",
            "aws_region = 'eu-west-1'",
            ("kms_endpoint = 'http://127.0.0.1:{0}'" -f $script:KmsPort),
            ('join = {0}' -f $(if ($i -gt $script:N) { 'true' } else { 'false' }))
        ) -join "`n"
        Write-Utf8NoBom (P $dir '.env.toml') ($toml + "`n")
        # Node 3 takes AWS credentials from the (stand-in) instance metadata service, the others from the environment.
        $envs = @{ 'AWS_ACCESS_KEY_ID' = 'AKIDSTANDIN'; 'AWS_SECRET_ACCESS_KEY' = 'standin-secret'; 'AWS_SESSION_TOKEN' = '' }
        if ($i -eq 3) {
            $envs = @{ 'AWS_ACCESS_KEY_ID' = ''; 'AWS_SECRET_ACCESS_KEY' = ''; 'AWS_SESSION_TOKEN' = ''
                'AWS_EC2_METADATA_SERVICE_ENDPOINT' = ('http://127.0.0.1:{0}' -f $script:KmsPort) }
        }
        $script:Nodes[$i] = @{
            Env = $envs; Exe = $script:NodeExe
            Index = $i; Port = ($BasePort + $i - 1); Dir = $dir; Proc = $null; Paused = $false; Starts = 0
            Audit = ((P $dir 'data') + '.audit.jsonl')
        }
    }
}

# ---------------------------------------------------------------- nodes
function Test-Alive([int]$i) {
    $n = $script:Nodes[$i]
    return (($null -ne $n.Proc) -and (-not $n.Proc.HasExited))
}
function Test-Reachable([int]$i) { return ((Test-Alive $i) -and (-not $script:Nodes[$i].Paused)) }

function Start-Node([int]$i) {
    $n = $script:Nodes[$i]
    $n.Starts = $n.Starts + 1
    $sp = @{
        FilePath               = $n.Exe
        WorkingDirectory       = $n.Dir
        RedirectStandardOutput = (P $n.Dir ('out-{0}.log' -f $n.Starts))
        RedirectStandardError  = (P $n.Dir ('err-{0}.log' -f $n.Starts))
        PassThru               = $true
    }
    if ($script:IsWin) { $sp['WindowStyle'] = 'Hidden' }
    # A child inherits the environment at the moment it starts: set this node's variables just for that moment.
    $saved = @{}
    foreach ($k in $n.Env.Keys) {
        $saved[$k] = [Environment]::GetEnvironmentVariable($k)
        [Environment]::SetEnvironmentVariable($k, $(if ($n.Env[$k] -eq '') { $null } else { $n.Env[$k] }))
    }
    try { $n.Proc = Start-Process @sp }
    finally { foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
    $n.Paused = $false
}

function Stop-NodeHard([int]$i) {
    $n = $script:Nodes[$i]
    if (Test-Alive $i) {
        Stop-Process -Id $n.Proc.Id -Force
        [void]$n.Proc.WaitForExit(15000)
    }
    $n.Paused = $false
}

function Suspend-Node([int]$i) {
    $n = $script:Nodes[$i]
    if ($script:IsWin) {
        $st = [SentinelProc]::NtSuspendProcess($n.Proc.Handle)
        if ($st -ne 0) { throw ('NtSuspendProcess failed for node {0}: NTSTATUS 0x{1:X8}' -f $i, $st) }
    }
    else { [void](Invoke-Native '/bin/kill' @('-STOP', [string]$n.Proc.Id)) }
    $n.Paused = $true
}

function Resume-Node([int]$i) {
    $n = $script:Nodes[$i]
    if ($script:IsWin) {
        $st = [SentinelProc]::NtResumeProcess($n.Proc.Handle)
        if ($st -ne 0) { throw ('NtResumeProcess failed for node {0}: NTSTATUS 0x{1:X8}' -f $i, $st) }
    }
    else { [void](Invoke-Native '/bin/kill' @('-CONT', [string]$n.Proc.Id)) }
    $n.Paused = $false
}

function Get-NodeLogText([int]$i) {
    $text = ''
    foreach ($f in (Get-ChildItem -LiteralPath $script:Nodes[$i].Dir -Filter '*.log' | Sort-Object Name)) {
        $text += (Read-SharedText $f.FullName) + "`n"
    }
    return $text
}

# ---------------------------------------------------------------- talking to a node
function Invoke-Sentinel([int]$Node, [string]$Method, [string]$Path, [string]$Identity = 'alice-admin',
                         $Body = $null, [string]$ContentType = 'application/octet-stream', [int]$TimeoutMs = 4000) {
    # A node number that is not in the cluster (0 means "no leader found") is answered like an unreachable node.
    # Without this, strict mode turns $script:Nodes[0].Port into an exception.
    if (-not $script:Nodes.ContainsKey($Node)) { return @{ Status = 0; Body = ''; Error = "no such node: $Node" } }
    $url = 'https://127.0.0.1:{0}{1}' -f $script:Nodes[$Node].Port, $Path
    $bytes = $null
    if ($null -ne $Body) { $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Body) }
    $r = [SentinelHttp]::Request($Method, $url, (P $script:PkiDir "$Identity.pfx"), $script:PfxPass, $ContentType, $bytes, $TimeoutMs)
    return @{ Status = [int]$r[0]; Body = $r[1]; Error = $r[2] }
}

# The key list is a JSON array of plain strings. Windows PowerShell 5.1 does not unroll a top-level array from
# ConvertFrom-Json, so it is read with a regex instead, which behaves the same on every version.
function Get-KeyList([int]$i, [int]$TimeoutMs = 8000) {
    $r = Invoke-Sentinel $i 'GET' '/secrets' 'app-reader' $null 'application/json' $TimeoutMs
    if ($r.Status -ne 200) { return $null }
    $keys = New-Object System.Collections.ArrayList
    foreach ($m in [regex]::Matches($r.Body, '"([^"\\]*)"')) { [void]$keys.Add($m.Groups[1].Value) }
    return , $keys.ToArray()
}

function Get-NodeStatus([int]$i) {
    $r = Invoke-Sentinel $i 'GET' '/cluster/status' 'alice-admin' $null 'application/json' 2500
    if ($r.Status -eq 200) { return ($r.Body | ConvertFrom-Json) }
    return $null
}

function Get-Ready([int]$i) {
    return (Invoke-Sentinel $i 'GET' '/readyz' 'alice-admin' $null 'application/json' 2500).Status
}

# 1 = sealed, 0 = unsealed, $null = could not be read. /readyz alone cannot say this: it is also 503 when the
# audit log cannot be written or the Raft actor does not answer.
function Get-Sealed([int]$i) {
    $v = Get-Metric $i 'sentinel_sealed'
    if ($null -eq $v) { return $null }
    return [int]$v
}

function Get-ReadyDetail([int]$i) {
    $r = Invoke-Sentinel $i 'GET' '/readyz' 'alice-admin' $null 'application/json' 2500
    return ('readyz {0} {1} {2}' -f $r.Status, $r.Body, $r.Error).Trim()
}

function Get-Metric([int]$i, [string]$Name) {
    $r = Invoke-Sentinel $i 'GET' '/metrics' 'alice-admin' $null 'application/json' 3000
    if ($r.Status -ne 200) { return $null }
    $m = [regex]::Match($r.Body, '(?m)^' + [regex]::Escape($Name) + '(\{[^}]*\})?\s+(-?[0-9.eE+-]+)\s*$')
    if (-not $m.Success) { return $null }
    return [double]::Parse($m.Groups[2].Value, [Globalization.CultureInfo]::InvariantCulture)
}

function Find-Leader {
    $best = 0; $bestTerm = -1
    foreach ($i in ($script:Nodes.Keys | Sort-Object)) {
        if (-not (Test-Reachable $i)) { continue }
        $s = Get-NodeStatus $i
        if (($null -ne $s) -and ($s.role -eq 'Leader') -and ($s.term -gt $bestTerm)) { $best = $i; $bestTerm = $s.term }
    }
    return $best
}

# The applied index of a node, or $null when it cannot be read right now (node down or paused, or one slow answer).
# Reading .applied_index straight from a missing status is an exception under strict mode, so every wait goes through this.
function Get-AppliedIndex([int]$i) {
    $s = Get-NodeStatus $i
    if ($null -eq $s) { return $null }
    if ($null -eq $s.PSObject.Properties['applied_index']) { return $null }
    return [int64]$s.applied_index
}

# Like Get-AppliedIndex, but keeps asking for up to $TimeoutSec seconds and then stops with a clear message.
function Read-AppliedIndex([int]$i, [int]$TimeoutSec = 10) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $v = Get-AppliedIndex $i
        if ($null -ne $v) { return $v }
        if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { throw "the applied index of node $i could not be read within $TimeoutSec seconds" }
        Start-Sleep -Milliseconds 250
    }
}

# The highest applied index among the reachable nodes other than $Except, or $null when none of them can be read.
function Get-ReferenceIndex([int]$Except) {
    $best = $null
    foreach ($n in ($script:Nodes.Keys | Sort-Object)) {
        if ($n -eq $Except) { continue }
        if (-not (Test-Reachable $n)) { continue }
        $v = Get-AppliedIndex $n
        if (($null -ne $v) -and (($null -eq $best) -or ($v -gt $best))) { $best = $v }
    }
    return $best
}

# True when the node has applied at least as much as every other reachable node. It is looked at again on every call, so
# a leader change cannot leave it comparing against a node that is no longer the leader. False when either side cannot be
# read, so a Wait-Until keeps polling instead of throwing.
function Test-CaughtUp([int]$i) {
    $mine = Get-AppliedIndex $i
    if ($null -eq $mine) { return $false }
    $ref = Get-ReferenceIndex $i
    if ($null -eq $ref) { return $false }
    return ($mine -ge $ref)
}

# Waits for a reachable leader and returns its node number; stops with a clear message instead of returning 0.
function Wait-ForLeader([int]$TimeoutSec = 20) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $l = Find-Leader
        if ($l -ne 0) { return $l }
        if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { throw "no leader was found within $TimeoutSec seconds" }
        Start-Sleep -Milliseconds 250
    }
}

# Leadership can move while a scenario writes before its fault. Returns $Candidate if it is not the leader right now,
# otherwise another node.
function Select-Victim([int]$Candidate) {
    $l = Find-Leader
    if (($l -ne 0) -and ($l -eq $Candidate)) {
        $v = Pick-Follower $l
        Log "leadership moved: node $Candidate is the leader now, the victim is node $v instead"
        return $v
    }
    return $Candidate
}

# True when the current leader's snapshot index is above $Index. The leader is looked up on every call.
function Test-LogTrimmedPast([int64]$Index) {
    $l = Find-Leader
    if ($l -eq 0) { return $false }
    $v = Get-Metric $l 'sentinel_raft_snapshot_index'
    return (($null -ne $v) -and ($v -gt $Index))
}

function Put-Secret([string]$Key, [string]$Value) {
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        if (($script:LeaderHint -eq 0) -or (-not (Test-Reachable $script:LeaderHint))) { $script:LeaderHint = Find-Leader }
        if ($script:LeaderHint -eq 0) { Start-Sleep -Milliseconds 150; return $false }
        $r = Invoke-Sentinel $script:LeaderHint 'PUT' "/secrets/$Key" 'app-writer' $Value 'application/octet-stream' 8000
        if ($r.Status -eq 200) { return $true }
        $script:LeaderHint = 0
        if ($r.Status -ne 421) { Start-Sleep -Milliseconds 100; return $false }
    }
    return $false
}

function Put-SecretRetry([string]$Key, [string]$Value, [int]$TimeoutSec = 20) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if (Put-Secret $Key $Value) { return $true }
    }
    return $false
}

function Remove-SecretRetry([string]$Key, [int]$TimeoutSec = 20) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if (($script:LeaderHint -eq 0) -or (-not (Test-Reachable $script:LeaderHint))) { $script:LeaderHint = Find-Leader }
        if ($script:LeaderHint -ne 0) {
            $r = Invoke-Sentinel $script:LeaderHint 'DELETE' "/secrets/$Key" 'app-writer' $null 'application/octet-stream' 8000
            if (($r.Status -eq 200) -or ($r.Status -eq 204)) { return $true }
            $script:LeaderHint = 0
        }
        Start-Sleep -Milliseconds 150
    }
    return $false
}

# Polls until every expected key reads back right on the node. $Expected maps key -> value; $Absent are keys that must be 404.
function Test-NodeHasKeys([int]$i, [hashtable]$Expected, [string[]]$Absent = @(), [int]$TimeoutSec = 25) {
    $pending = New-Object System.Collections.ArrayList
    foreach ($k in $Expected.Keys) { [void]$pending.Add(@{ Key = $k; Want = $Expected[$k] }) }
    foreach ($k in $Absent) { [void]$pending.Add(@{ Key = $k; Want = $null }) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sample = ''
    while ($true) {
        $still = New-Object System.Collections.ArrayList
        foreach ($item in $pending) {
            $r = Invoke-Sentinel $i 'GET' ('/secrets/' + $item.Key) 'app-reader' $null 'application/octet-stream' 4000
            $ok = $false
            if ($null -eq $item.Want) { $ok = ($r.Status -eq 404) }
            else { $ok = (($r.Status -eq 200) -and ($r.Body -ceq $item.Want)) }
            if (-not $ok) {
                [void]$still.Add($item)
                $sample = 'key {0}: http {1} {2}' -f $item.Key, $r.Status, $r.Error
            }
        }
        $pending = $still
        if ($pending.Count -eq 0) { return @{ Ok = $true; Bad = 0; Sample = '' } }
        if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { return @{ Ok = $false; Bad = $pending.Count; Sample = $sample } }
        Start-Sleep -Milliseconds 400
    }
}

function Unseal-Node([int]$i) {
    $port = $script:Nodes[$i].Port
    foreach ($holder in @('alice', 'bob')) {
        $share = [IO.File]::ReadAllText((P $script:VaultDir "share-$holder.hex"))
        $r = Invoke-Native $script:Cli @('submit-share', '--node', "https://127.0.0.1:$port",
            '--cert', (P $script:PkiDir 'alice-admin.crt'), '--key', (P $script:PkiDir 'alice-admin.key'),
            '--ca', (P $script:PkiDir 'ca.crt'), '--holder', $holder) $share
        if ($r.Code -ne 0) {
            # Say WHY (the first CI run on Windows PowerShell 5.1 failed here without a reason). The share itself is never logged.
            $c0 = -1
            if ($share.Length -gt 0) { $c0 = [int][char]$share[0] }
            $so = ([string]$r.Out).Trim()
            $se = ([string]$r.Err).Trim()
            if ($share.Trim().Length -gt 0) { $so = $so.Replace($share.Trim(), '<share>'); $se = $se.Replace($share.Trim(), '<share>') }
            if ($so.Length -gt 400) { $so = $so.Substring(0, 400) + '...' }
            if ($se.Length -gt 400) { $se = $se.Substring(0, 400) + '...' }
            Log ("unseal node {0}: submit-share for '{1}' failed, exit code {2}; stderr: [{3}]; stdout: [{4}]; share file is {5} characters, first character code {6}" -f $i, $holder, $r.Code, $se, $so, $share.Length, $c0)
            return $false
        }
    }
    $ready = Wait-Until { (Get-Ready $i) -eq 200 } 10
    if (-not $ready) {
        Log ("unseal node {0}: both shares were accepted but /readyz did not become 200 within 10 s (now {1}; {2})" -f $i, (Get-Ready $i), (Get-ReadyDetail $i))
    }
    return $ready
}

function Test-AuditChain([int]$i) {
    $f = $script:Nodes[$i].Audit
    # After a long run a log takes a while, more so when nodes that have just started check their own archives at the same time.
    $r = Invoke-Native $script:Cli @('verify', $f) $null '' 900
    if ($r.Code -eq 0) { return @{ Ok = $true; Note = ($r.Out.Trim().Split("`n") | Select-Object -Last 1).Trim() } }
    if ((($r.Out + $r.Err) -match 'INCOMPLETE FINAL RECORD')) {
        $r2 = Invoke-Native $script:Cli @('verify', $f, '--allow-torn-tail') $null '' 900
        if ($r2.Code -eq 0) { return @{ Ok = $true; Note = 'chain OK; an unfinished last record was ignored' } }
    }
    return @{ Ok = $false; Note = (($r.Out + $r.Err).Trim()) }
}

# Starts every node that is not running, waits for them to answer, unseals the sealed ones, waits for a leader.
function Ensure-ClusterReady([bool]$ReportSealedStart = $false) {
    foreach ($i in 1..$script:N) {
        if ($script:Nodes[$i].Paused) { Resume-Node $i }
        if (-not (Test-Alive $i)) { Start-Node $i }
    }
    foreach ($i in 1..$script:N) {
        $up = Wait-Until { $null -ne (Get-NodeStatus $i) } 30
        if (-not $up) { throw "node $i does not answer on port $($script:Nodes[$i].Port) - see $($script:Nodes[$i].Dir)" }
    }
    if ($ReportSealedStart) {
        $allSealed = $true
        foreach ($i in 1..$script:N) { if (((Get-Sealed $i) -ne 1) -or ((Get-Ready $i) -ne 503)) { $allSealed = $false } }
        Check 'a freshly started node is sealed (sentinel_sealed 1, readyz 503) on every node' $allSealed
    }
    foreach ($i in 1..$script:N) {
        if ((Get-Ready $i) -ne 200) {
            if (-not (Unseal-Node $i)) { throw "could not unseal node $i" }
        }
    }
    $script:LeaderHint = 0
    if (-not (Wait-Until { (Find-Leader) -ne 0 } 30)) { throw 'no leader elected' }
}

function Pick-Follower([int]$Leader) {
    foreach ($i in 1..3) { if ($i -ne $Leader) { return $i } }
    return 0
}

# ---------------------------------------------------------------- scenarios
# A node closes a new connection from a revoked certificate right after the handshake, so the client sees no status at
# all, just as from a node that is down. The node's own count of refusals tells the two apart.
function Test-RefusedAsRevoked([int]$Node, [string]$Cn) {
    $before = Get-Metric $Node 'sentinel_revoked_refusals_total'
    if ($null -eq $before) { return $false }
    if ((Invoke-Sentinel $Node 'GET' '/secrets' $Cn $null 'application/json').Status -eq 200) { return $false }
    return ((Get-Metric $Node 'sentinel_revoked_refusals_total') -gt $before)
}

function Scenario-Smoke {
    Section 'smoke: start-up, unseal, write / read / list / delete'
    Ensure-ClusterReady $true
    $leader = Find-Leader
    $leaders = 0
    foreach ($i in 1..3) { $s = Get-NodeStatus $i; if (($null -ne $s) -and ($s.role -eq 'Leader')) { $leaders++ } }
    Check 'exactly one leader' ($leaders -eq 1) "leader is node $leader"

    $withLine = 0
    foreach ($i in 1..3) { if ((Get-NodeLogText $i) -match 'snapshots on') { $withLine++ } }
    Check 'start-up log shows "snapshots on" with RUST_LOG unset (the info default, phase 20c)' ($withLine -eq 3)

    $exp = @{}
    foreach ($k in 1..5) {
        $key = 'smoke-{0}' -f $k; $val = 'smoke-value-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val }
    }
    Check 'five writes acknowledged' ($exp.Count -eq 5)
    foreach ($i in 1..3) {
        $t = Test-NodeHasKeys $i $exp @('smoke-missing')
        Check "node $i returns all five values and 404 for a missing key" $t.Ok $t.Sample
    }
    $listed = Get-KeyList 1 4000
    $allListed = ($null -ne $listed)
    if ($allListed) { foreach ($k in $exp.Keys) { if ($listed -notcontains $k) { $allListed = $false } } }
    $count = 0
    if ($null -ne $listed) { $count = $listed.Count }
    Check 'list shows the written keys' $allListed "$count keys listed"
    $del = Remove-SecretRetry 'smoke-1'
    $gone = $true
    foreach ($i in 1..3) { $t = Test-NodeHasKeys $i @{} @('smoke-1') 15; if (-not $t.Ok) { $gone = $false } }
    Check 'a deleted key is 404 on every node' ($del -and $gone)
    $wl = Wait-ForLeader
    $w = Invoke-Sentinel $wl 'PUT' '/secrets/smoke-denied' 'app-reader' 'x' 'application/octet-stream' 4000
    Check 'a reader certificate cannot write (authorization is enforced)' ($w.Status -eq 403) "http $($w.Status)"

    # Phase 46: a follower takes a write and a consistent read itself, forwarding only the Raft step to the leader.
    $fl = Wait-ForLeader
    $f = Pick-Follower $fl
    $fval = 'via-follower-{0}' -f ([guid]::NewGuid().ToString('N'))
    $fw = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        $fw = Invoke-Sentinel $f 'PUT' '/secrets/smoke-follower' 'app-writer' $fval 'application/octet-stream' 8000
        if ($fw.Status -eq 200) { break }
        Start-Sleep -Milliseconds 200
    }
    Check "a write sent to follower node $f is accepted (forwarded to the leader)" ($fw.Status -eq 200) "http $($fw.Status)"
    $fr = Invoke-Sentinel $f 'GET' '/secrets/smoke-follower' 'app-reader' $null 'application/octet-stream' 4000
    Check 'the follower reads its own write back at once' (($fr.Status -eq 200) -and ([string]$fr.Body -eq $fval)) "http $($fr.Status)"
    $t = Test-NodeHasKeys $fl @{ 'smoke-follower' = $fval }
    Check 'the leader has the follower''s write' $t.Ok $t.Sample
    $fc = Invoke-Sentinel $f 'GET' '/secrets/smoke-follower?consistent=true' 'app-reader' $null 'application/octet-stream' 8000
    Check 'a consistent read on a follower is served (read index from the leader)' (($fc.Status -eq 200) -and ([string]$fc.Body -eq $fval)) "http $($fc.Status)"
    $fwd = Get-Metric $f 'sentinel_forwarded_writes_total'
    Check 'the follower counts the forwarded write' (($null -ne $fwd) -and ($fwd -ge 1)) "sentinel_forwarded_writes_total=$fwd"

    # Phase 47: every node's audit tip is anchored on every node (the harness sets a 2-second interval).
    $anchored = Wait-Until {
        foreach ($i in 1..3) {
            $r = Invoke-Sentinel $i 'GET' '/sys/audit-anchors' 'alice-admin' $null 'application/json' 4000
            if ($r.Status -ne 200) { return $false }
            $j = $r.Body | ConvertFrom-Json
            if (@($j.anchors).Count -lt 3) { return $false }
            if ($null -ne $j.mismatch) { return $false }
        }
        return $true
    } 30
    Check 'every node holds an audit anchor for every node, and none reports a mismatch' $anchored

    # Cut a stopped follower's audit log back below its anchor: the chain still verifies, but the anchor gives it
    # away. Only entries below the anchor count (those written since the last anchor can be cut unseen, by design),
    # so first wait until the follower has anchored a few entries, and cut to half of what it anchored.
    $script:Anchored = 0
    [void](Wait-Until {
        $r = Invoke-Sentinel $f 'GET' '/sys/audit-anchors' 'alice-admin' $null 'application/json' 4000
        if ($r.Status -ne 200) { return $false }
        $mine = @(($r.Body | ConvertFrom-Json).anchors) | Where-Object { $_.node -eq $f }
        if ($null -eq $mine) { return $false }
        $script:Anchored = [int64]$mine.length
        return ($script:Anchored -ge 4)
    } 30)
    $af = $script:Nodes[$f].Audit
    Stop-NodeHard $f
    $lines = [IO.File]::ReadAllLines($af)
    $keep = [math]::Max(1, [math]::Floor($script:Anchored / 2))
    Write-Utf8NoBom $af ((($lines | Select-Object -First $keep) -join "`n") + "`n")
    $cut = Test-AuditChain $f
    Check ('the cut log of node {0} still verifies on its own ({1} of {2} entries kept; {3} were anchored)' -f $f, $keep, $lines.Count, $script:Anchored) $cut.Ok $cut.Note
    Start-Node $f
    $script:AnchorWhy = ''
    $seen = Wait-Until {
        $r = Invoke-Sentinel $f 'GET' '/sys/audit-anchors' 'alice-admin' $null 'application/json' 4000
        if ($r.Status -ne 200) { return $false }
        $m = ($r.Body | ConvertFrom-Json).mismatch
        if ($null -eq $m) { return $false }
        $script:AnchorWhy = [string]$m
        return $true
    } 30
    # Shorter than the anchor, or (once its own start-up entries have refilled it) different at the anchored entry.
    Check "node $f reports that its audit log does not match its anchor" $seen $script:AnchorWhy
    $gauge = Get-Metric $f 'sentinel_audit_anchor_mismatch'
    Check 'and its metric says so' ($gauge -eq 1) "sentinel_audit_anchor_mismatch=$gauge"

    # Put the cut log aside: a new log is a new chain, and every node records that it started over.
    Stop-NodeHard $f
    Move-Item -Force $af ($af + '.cut')
    Start-Node $f
    Ensure-ClusterReady
    $other = Find-Leader
    if ($other -eq $f) { $other = Pick-Follower $f }
    $recorded = Wait-Until { (Read-SharedText $script:Nodes[$other].Audit) -match ('audit log of node {0} started over' -f $f) } 30
    Check "node $other records that node $f's audit log started over" $recorded

    # Phase 48: revoke a certificate while every node runs, with no restart and no config change.
    $okBefore = $true
    foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-revoked' $null 'application/json').Status -ne 200) { $okBefore = $false } }
    Check 'a reader certificate is served on every node before it is revoked' $okBefore
    $crl = P $script:PkiDir 'crl.pem'
    Copy-Item -LiteralPath $crl -Destination ($crl + '.1')
    $r = Invoke-Native $script:Cli @('pki', 'crl', '--ca', 'ca', '--out', (P 'pki' 'crl.pem'), '--revoke-cert', (P 'pki' 'app-revoked.crt')) -Cwd $script:Run
    Check 'sentinel-cli pki crl revokes it (a CRL signed by the CA, number 2)' (($r.Code -eq 0) -and ($r.Out -match 'CRL number 2')) ($r.Out + $r.Err).Trim()
    Copy-Item -LiteralPath $crl -Destination ($crl + '.2')
    $refused = Wait-Until {
        foreach ($i in 1..3) {
            if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-revoked' $null 'application/json').Status -eq 200) { return $false }
            if ((Get-Metric $i 'sentinel_crl_revoked_certificates') -ne 1) { return $false }
        }
        return $true
    } 20
    Check 'within seconds every node refuses the revoked certificate' $refused
    $counted = $true
    foreach ($i in 1..3) { if (-not ((Get-Metric $i 'sentinel_revoked_refusals_total') -ge 1)) { $counted = $false } }
    Check 'and every node counts the refusals (sentinel_revoked_refusals_total)' $counted
    $others = $true
    foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-reader' $null 'application/json').Status -ne 200) { $others = $false } }
    Check 'other certificates are still served' $others

    # Putting the older list back would un-revoke it: every node refuses that list and keeps the newer one.
    Copy-Item -Force -LiteralPath ($crl + '.1') -Destination $crl
    $flagged = Wait-Until {
        foreach ($i in 1..3) { if ((Get-Metric $i 'sentinel_crl_problem') -ne 1) { return $false } }
        return $true
    } 20
    $still = $true
    foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-revoked' $null 'application/json').Status -eq 200) { $still = $false } }
    Check 'an older CRL put back is refused on every node (sentinel_crl_problem 1, readyz 503)' ($flagged -and ((Get-Ready 1) -eq 503)) (Get-ReadyDetail 1)
    Check 'and the certificate stays revoked' $still
    Copy-Item -Force -LiteralPath ($crl + '.2') -Destination $crl
    $cleared = Wait-Until {
        foreach ($i in 1..3) { if ((Get-Ready $i) -ne 200) { return $false } }
        return $true
    } 20
    Check 'with the current CRL back, every node is ready again' $cleared

    # Phase 49: the same through the cluster. One push, to a follower, and no file is copied anywhere.
    $okBefore = $true
    foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-pushed' $null 'application/json').Status -ne 200) { $okBefore = $false } }
    Check 'another reader certificate is served on every node before the cluster revokes it' $okBefore
    $r = Invoke-Native $script:Cli @('pki', 'crl', '--ca', 'ca', '--out', (P 'pki' 'cluster-crl.pem'), '--revoke-cert', (P 'pki' 'app-pushed.crt')) -Cwd $script:Run
    if ($r.Code -ne 0) { throw ('pki crl for the cluster failed: ' + $r.Out + $r.Err) }
    $f = Pick-Follower (Wait-ForLeader)
    $r = Invoke-CrlCli $f @('push', '--file', (P $script:PkiDir 'cluster-crl.pem'))
    Check "sentinel-cli crl push to follower node $f sets the cluster's CRL" (($r.Code -eq 0) -and ($r.Out -match 'CRL number 1')) ($r.Out + $r.Err).Trim()
    $pushed = Wait-Until {
        foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-pushed' $null 'application/json').Status -eq 200) { return $false } }
        return $true
    } 20
    Check 'within seconds every node refuses the certificate the cluster revoked' $pushed
    $both = $true
    foreach ($i in 1..3) {
        if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-revoked' $null 'application/json').Status -eq 200) { $both = $false }
        if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-reader' $null 'application/json').Status -ne 200) { $both = $false }
        if ((Get-Ready $i) -ne 200) { $both = $false }
    }
    Check 'the file list still holds on every node, other certificates are served, every node is ready' $both
    $other = 1 + ($f % 3)
    $r = Invoke-CrlCli $other @('status')
    Check "sentinel-cli crl status on node $other shows the cluster's list and the file's" (($r.Code -eq 0) -and ($r.Out -match 'cluster: CRL number 1') -and ($r.Out -match 'file \(crl_path\): CRL number 2') -and ($r.Out -match 'no problem reported')) ($r.Out + $r.Err).Trim()
    $r = Invoke-CrlCli $other @('push', '--file', (P $script:PkiDir 'cluster-crl.pem'))
    Check 'pushing the same list again is refused (it is not newer)' (($r.Code -ne 0) -and (($r.Out + $r.Err) -match 'not higher than')) ($r.Out + $r.Err).Trim()
    $audited = $true
    foreach ($i in 1..3) { if (-not ((Read-SharedText $script:Nodes[$i].Audit) -match 'cluster certificate revocation list set \(log index \d+\): CRL number 1')) { $audited = $false } }
    Check "every node's audit log records the cluster's CRL" $audited

    # Phase 50: one list per CA. The second CA has the first one's name, and its list the same number, so only
    # the CA's key tells them apart. A node that is down during the push has to learn of it when it comes back.
    $okBefore = $true
    foreach ($i in 1..3) { if ((Invoke-Sentinel $i 'GET' '/secrets' 'app-newca' $null 'application/json').Status -ne 200) { $okBefore = $false } }
    Check 'a certificate of the second CA (same name, another key) is served on every node' $okBefore
    $r = Invoke-Native $script:Cli @('pki', 'crl', '--ca', 'ca2', '--out', (P 'pki' 'ca2-crl.pem'), '--revoke-cert', (P 'pki' 'app-newca.crt')) -Cwd $script:Run
    if ($r.Code -ne 0) { throw ('pki crl for the second CA failed: ' + $r.Out + $r.Err) }
    $leader = Wait-ForLeader
    $down = Pick-Follower $leader
    $up = @(1..3 | Where-Object { $_ -ne $down })
    Stop-NodeHard $down
    $r = Invoke-CrlCli $leader @('push', '--file', (P $script:PkiDir 'ca2-crl.pem'))
    Check "the second CA's list (number 1 as well) is taken next to the first one's, with node $down down" (($r.Code -eq 0) -and ($r.Out -match 'CRL number 1')) ($r.Out + $r.Err).Trim()
    $refused = Wait-Until {
        foreach ($i in $up) {
            foreach ($cn in @('app-newca', 'app-pushed')) { if (-not (Test-RefusedAsRevoked $i $cn)) { return $false } }
        }
        return $true
    } 20
    Check 'the nodes that are up refuse what either CA revoked' $refused
    Start-Node $down
    Ensure-ClusterReady
    $caught = Wait-Until {
        foreach ($cn in @('app-newca', 'app-pushed')) { if (-not (Test-RefusedAsRevoked $down $cn)) { return $false } }
        return ((Invoke-Sentinel $down 'GET' '/secrets' 'app-reader' $null 'application/json').Status -eq 200)
    } 20
    Check "node $down, down during the push, refuses them too once it is back, and serves the others" $caught
    $r = Invoke-CrlCli $down @('status')
    $keys = @([regex]::Matches($r.Out, 'cluster: CRL number 1 from CN=Sentinel CA \(CA key ([0-9a-f]{16})\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    Check 'crl status shows one list for each CA key, and no problem' (($r.Code -eq 0) -and ($keys.Count -eq 2) -and ($r.Out -match 'no problem reported')) ($r.Out + $r.Err).Trim()
}

function Scenario-Restart {
    Section 'restart: kill a follower, write past a snapshot, restart it'
    Ensure-ClusterReady
    $leader = Wait-ForLeader
    $f = Pick-Follower $leader
    Log "leader is node $leader, victim is node $f"
    $exp = @{}
    foreach ($k in 1..25) {
        $key = 'rs-a-{0:D2}' -f $k; $val = 'a-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val }
    }
    Check '25 writes acknowledged before the kill' ($exp.Count -eq 25)
    $f = Select-Victim $f
    [void](Wait-Until { Test-CaughtUp $f } 20)
    $appliedBefore = Read-AppliedIndex $f
    $installedBefore = Get-Metric $f 'sentinel_raft_snapshots_installed_total'
    Stop-NodeHard $f
    Log "node $f killed with it applied up to index $appliedBefore"

    $more = 0
    foreach ($k in 1..40) {
        $key = 'rs-b-{0:D2}' -f $k; $val = 'b-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val; $more++ }
    }
    $absent = @('rs-a-01', 'rs-a-02')
    $dels = 0
    foreach ($k in $absent) { if (Remove-SecretRetry $k) { $dels++ }; $exp.Remove($k) }
    Check '40 writes and 2 deletes acknowledged while the node was down' (($more -eq 40) -and ($dels -eq 2))
    $trimmed = Wait-Until { Test-LogTrimmedPast $appliedBefore } 30
    Check 'the survivors trimmed their log past where the dead node stopped' $trimmed

    Start-Node $f
    Check 'the killed node answers again after a restart' (Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
    Check 'a restarted node comes back sealed (sentinel_sealed 1)' ((Get-Sealed $f) -eq 1) (Get-ReadyDetail $f)
    $caught = Wait-Until { Test-CaughtUp $f } 30
    Check 'it catches up while sealed' $caught
    $installedAfter = Get-Metric $f 'sentinel_raft_snapshots_installed_total'
    Check 'it was caught up by a snapshot (installed counter went up)' (($null -ne $installedAfter) -and ($installedAfter -ge 1)) "installed $installedBefore -> $installedAfter"
    # Leadership can change while the follower is down (seen in repeated runs on a loaded one-core machine),
    # so the node that sent the snapshot is whichever one led when the follower caught up: ask all of them.
    $sentTotal = 0
    $sentBy = @()
    foreach ($i in 1..3) {
        $v = Get-Metric $i 'sentinel_raft_snapshots_sent_total'
        if ($null -eq $v) { $v = 0 }
        $sentTotal += $v
        $sentBy += "node $i sent $v"
    }
    Check 'a surviving node reports having sent a snapshot' ($sentTotal -ge 1) ($sentBy -join ', ')
    Check 'it can be unsealed again' (Unseal-Node $f)
    $t = Test-NodeHasKeys $f $exp $absent
    Check 'the restarted node serves every right value and 404 for the deleted keys' $t.Ok $t.Sample
    $restored = Wait-Until { (Read-SharedText $script:Nodes[$f].Audit) -match 'state restored from a snapshot' } 10
    Check 'its audit log records the restore from a snapshot' $restored
}

function Scenario-Pause {
    Section 'pause: suspend an unsealed follower, seal the cluster, trim past the seal, resume'
    Ensure-ClusterReady
    $leader = Wait-ForLeader
    $f = Pick-Follower $leader
    $others = @()
    foreach ($i in 1..3) { if ($i -ne $f) { $others += $i } }
    Log "leader is node $leader, victim is node $f"
    $exp = @{}
    foreach ($k in 1..5) {
        $key = 'ps-pre-{0}' -f $k; $val = 'pre-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val }
    }
    $f = Select-Victim $f
    $others = @()
    foreach ($i in 1..3) { if ($i -ne $f) { $others += $i } }
    [void](Wait-Until { Test-CaughtUp $f } 20)
    Check 'the victim is unsealed before it is paused (sentinel_sealed 0, readyz 200)' (((Get-Sealed $f) -eq 0) -and ((Get-Ready $f) -eq 200))
    $appliedBefore = Read-AppliedIndex $f
    $installedBefore = Get-Metric $f 'sentinel_raft_snapshots_installed_total'
    Suspend-Node $f
    Log "node $f suspended at applied index $appliedBefore"

    $leader = Wait-ForLeader
    $r = Invoke-Sentinel $leader 'POST' '/raft/seal-request' 'node1' '{"reason":"cluster-test: seal while a node is paused"}' 'application/json' 6000
    Check 'a node certificate can ask the leader to seal the whole cluster (202)' ($r.Status -eq 202) "http $($r.Status) $($r.Error)"
    $sealed = Wait-Until { ((Get-Sealed $others[0]) -eq 1) -and ((Get-Sealed $others[1]) -eq 1) } 15
    Check 'both running nodes sealed (sentinel_sealed 1)' $sealed
    # A node that has applied the seal entry is at or past its index. The snapshot the victim gets must cover that
    # index, or it would receive the seal by replaying the log instead (failed once in CI on PowerShell 7).
    $sealApplied = Read-AppliedIndex $others[0]
    Log "the seal is applied by index $sealApplied"
    $un = (Unseal-Node $others[0]) -and (Unseal-Node $others[1])
    Check 'the two running nodes were unsealed again' $un
    $script:LeaderHint = 0
    [void](Wait-Until { (Find-Leader) -ne 0 } 20)

    $more = 0
    foreach ($k in 1..40) {
        $key = 'ps-post-{0:D2}' -f $k; $val = 'post-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val; $more++ }
    }
    Check '40 writes acknowledged while the node was paused' ($more -eq 40)
    $trimmed = Wait-Until { Test-LogTrimmedPast ([math]::Max($appliedBefore, $sealApplied)) } 30
    Check 'the running nodes trimmed their log past the paused node and the seal' $trimmed

    Resume-Node $f
    Log "node $f resumed"
    $caught = Wait-Until { Test-CaughtUp $f } 40
    Check 'the resumed node catches up' $caught
    $installedAfter = Get-Metric $f 'sentinel_raft_snapshots_installed_total'
    Check 'it was caught up by a snapshot' (($null -ne $installedAfter) -and ($installedAfter -gt $installedBefore)) "installed $installedBefore -> $installedAfter"
    $selfSealed = Get-Sealed $f
    Check 'it is SEALED after catching up, although it was paused through the seal (sentinel_sealed 1)' ($selfSealed -eq 1) ('sentinel_sealed=' + $selfSealed + '; ' + (Get-ReadyDetail $f))
    # The node drops its key first and appends the audit entry just after (sealing must never wait on the disk), so
    # `sealed` can be seen a moment before the entry is in the file: wait for it rather than read once (failed once in CI).
    # Two explanations are both correct. Usually the snapshot covers the seal. But AppendEntries the leader sent while
    # the node was paused wait unread in its socket buffers, and on resume it handles them first: if one of them
    # carried the seal entry, the node applies the seal from the log before the snapshot arrives (seen in CI on
    # Windows, both PowerShell versions, after phase 41). Accept either, and say which one happened.
    $viaSnapshot = 'covers a cluster-wide seal'
    $viaLog = 'SEALED by a committed cluster-wide seal command'
    $explained = Wait-Until { (Read-SharedText $script:Nodes[$f].Audit) -match "$viaSnapshot|$viaLog" } 10
    $how = 'neither entry found'
    $auditText = Read-SharedText $script:Nodes[$f].Audit
    if ($auditText -match $viaSnapshot) { $how = 'the snapshot covers the seal' }
    elseif ($auditText -match $viaLog) { $how = 'the seal entry was delivered late, from before the pause' }
    Log "the resumed node was sealed because $how"
    Check 'its audit log explains why it is sealed' $explained $how
    Check 'it can be unsealed again' (Unseal-Node $f)
    $t = Test-NodeHasKeys $f $exp
    Check 'the resumed node serves every right value' $t.Ok $t.Sample
}

function Scenario-Chaos {
    Section "chaos: $ChaosSeconds seconds of writes with random kills and pauses, then a cold restart"
    Ensure-ClusterReady
    Log "random seed for the fault schedule: $script:SeedValue"
    $rng = New-Object System.Random $script:SeedValue
    $acked = @{}
    $attempted = 0; $kills = 0; $pauses = 0
    $fault = $null
    $nextFaultAt = 3.0
    $n = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $ChaosSeconds) {
        $t = $sw.Elapsed.TotalSeconds
        if (($null -eq $fault) -and ($t -ge $nextFaultAt)) {
            $victim = 1 + $rng.Next(0, 3)
            if ($rng.Next(0, 3) -lt 2) {
                Stop-NodeHard $victim; $kills++
                $fault = @{ Kind = 'kill'; Node = $victim; EndAt = $t + 1.5 + ($rng.NextDouble() * 2.5) }
            } else {
                Suspend-Node $victim; $pauses++
                $fault = @{ Kind = 'pause'; Node = $victim; EndAt = $t + 3.0 }
            }
            if ($script:LeaderHint -eq $victim) { $script:LeaderHint = 0 }
            Log ('  t={0,5:N1}s  {1} node {2}' -f $t, $fault.Kind, $victim)
        } elseif (($null -ne $fault) -and ($t -ge $fault.EndAt)) {
            if ($fault.Kind -eq 'kill') {
                Start-Node $fault.Node
                if (Wait-Until { $null -ne (Get-NodeStatus $fault.Node) } 30) { [void](Unseal-Node $fault.Node) }
            } else {
                Resume-Node $fault.Node
            }
            Log ('  t={0,5:N1}s  {1} over, node {2} is back' -f $sw.Elapsed.TotalSeconds, $fault.Kind, $fault.Node)
            $fault = $null
            $nextFaultAt = $sw.Elapsed.TotalSeconds + 1.0 + ($rng.NextDouble() * 3.0)
        }
        $n++
        $key = 'chaos-{0:D5}' -f $n
        $val = 'v{0}-{1}' -f $n, ([guid]::NewGuid().ToString('N'))
        $attempted++
        if (Put-Secret $key $val) { $acked[$key] = $val }
    }
    if ($null -ne $fault) {
        if ($fault.Kind -eq 'kill') {
            Start-Node $fault.Node
            if (Wait-Until { $null -ne (Get-NodeStatus $fault.Node) } 30) { [void](Unseal-Node $fault.Node) }
        } else { Resume-Node $fault.Node }
    }
    Log "chaos finished: $attempted attempted, $($acked.Count) acknowledged, $kills kills, $pauses pauses"
    Check 'writes were acknowledged during the chaos' ($acked.Count -gt 0) "$($acked.Count) of $attempted"

    Ensure-ClusterReady
    $term = $null
    $tl = Find-Leader
    if ($tl -ne 0) { $ts = Get-NodeStatus $tl; if (($null -ne $ts) -and ($null -ne $ts.PSObject.Properties['term'])) { $term = $ts.term } }
    Log "leadership term after the chaos: $term"

    Log 'cold restart: killing all three nodes, then starting them from disk'
    foreach ($i in 1..3) { Stop-NodeHard $i }
    foreach ($i in 1..3) { Start-Node $i }
    $back = $true
    foreach ($i in 1..3) { if (-not (Wait-Until { $null -ne (Get-NodeStatus $i) } 40)) { $back = $false } }
    Check 'all three nodes start again from their files' $back
    $unsealed = $true
    foreach ($i in 1..3) { if (-not (Unseal-Node $i)) { $unsealed = $false } }
    Check 'all three can be unsealed again' $unsealed
    $script:LeaderHint = 0
    Check 'a leader is elected after the cold restart' (Wait-Until { (Find-Leader) -ne 0 } 30)

    $marker = 'chaos-marker'; $markerVal = 'm-' + [guid]::NewGuid().ToString('N')
    $markerOk = Put-SecretRetry $marker $markerVal 30
    Check 'the cluster accepts a write after the cold restart' $markerOk
    $acked[$marker] = $markerVal

    $allOk = $true; $detail = ''
    foreach ($i in 1..3) {
        $t = Test-NodeHasKeys $i $acked @() 60
        Log ('  node {0}: {1} acknowledged writes checked, {2} wrong or missing' -f $i, $acked.Count, $t.Bad)
        if (-not $t.Ok) { $allOk = $false; $detail = $t.Sample }
    }
    Check "every acknowledged write ($($acked.Count)) is present with the right value on all three nodes" $allOk $detail

    $sets = @()
    foreach ($i in 1..3) {
        $keys = Get-KeyList $i 15000
        if ($null -eq $keys) { $keys = @() }
        $keys = @($keys | Sort-Object -CaseSensitive)
        $sets += , ($keys -join ',')
        Log ('  node {0}: {1} keys' -f $i, $keys.Count)
    }
    Check 'all three nodes hold exactly the same set of keys' (($sets[0] -ceq $sets[1]) -and ($sets[1] -ceq $sets[2]) -and ($sets[0] -ne ''))
}

function Scenario-Bench {
    Section ('bench: {0} node(s), {1} workers, {2} s per phase' -f $script:N, $BenchWorkers, $BenchSeconds)
    Ensure-ClusterReady
    $leader = Wait-ForLeader
    Log ('leader: node {0}' -f $leader)
    try {
        $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1)
        Log ('machine: {0}, {1} cores / {2} threads' -f $cpu.Name.Trim(), $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors)
    } catch { Log 'machine: not readable' }
    $timeout = 3 * $BenchSeconds + 120
    $r = Invoke-Native $script:Cli @('bench', '--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$leader].Port),
        '--cert', (P $script:PkiDir 'app-writer.crt'), '--key', (P $script:PkiDir 'app-writer.key'),
        '--ca', (P $script:PkiDir 'ca.crt'), '--workers', [string]$BenchWorkers, '--seconds', [string]$BenchSeconds,
        '--json') $null '' $timeout
    Check 'sentinel-cli bench ran to the end' ($r.Code -eq 0) (([string]$r.Err).Trim())
    if ($r.Code -ne 0) { return }
    $json = ([string]$r.Out).Trim()
    Write-Utf8NoBom (P $script:Run 'bench.json') ($json + "`n")
    $res = $json | ConvertFrom-Json
    $errors = 0
    Log ('{0,-16} {1,9} {2,10} {3,10} {4,10} {5,10}' -f 'phase', 'ok', 'ops/s', 'p50 ms', 'p99 ms', 'max ms')
    foreach ($p in $res.phases) {
        Log ('{0,-16} {1,9} {2,10} {3,10:N2} {4,10:N2} {5,10:N2}' -f $p.phase, $p.ok, $p.ops_per_sec, ($p.p50_us / 1000), ($p.p99_us / 1000), ($p.max_us / 1000))
        foreach ($e in $p.errors.PSObject.Properties) { $errors += [int]$e.Value; Log ('  {0}: {1} x {2}' -f $p.phase, $e.Value, $e.Name) 'Yellow' }
    }
    Check 'no benchmark request failed' ($errors -eq 0) ('{0} failed requests' -f $errors)
    Check 'the node did not seal itself during the benchmark' ((Get-Sealed $leader) -eq 0)
    Log ('numbers saved to ' + (P $script:Run 'bench.json'))
}

# The configuration as one node reports it: voter ids (sorted), committed, joint, role; $null when it cannot be read.
function Get-Members([int]$i) {
    $r = Invoke-Sentinel $i 'GET' '/sys/members' 'alice-admin' $null 'application/json' 3000
    if ($r.Status -ne 200) { return $null }
    $b = $r.Body | ConvertFrom-Json
    $ids = @()
    foreach ($m in @($b.voters)) { $ids += [int]$m.id }
    return @{ Ids = (($ids | Sort-Object) -join ','); Committed = [bool]$b.committed; Joint = ($null -ne $b.joint_old); Role = [string]$b.role }
}

function Invoke-Members([int]$Node, [string[]]$More) {
    $a = @('members') + $More[0] + @('--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$Node].Port),
        '--cert', (P $script:PkiDir 'alice-admin.crt'), '--key', (P $script:PkiDir 'alice-admin.key'),
        '--ca', (P $script:PkiDir 'ca.crt')) + @($More | Select-Object -Skip 1)
    $r = Invoke-Native $script:Cli $a $null '' 180
    Log ('sentinel-cli members {0} against node {1}: exit {2}: {3}' -f ($More -join ' '), $Node, $r.Code, (($r.Out + ' ' + $r.Err).Trim()))
    return $r
}

function Invoke-CrlCli([int]$Node, [string[]]$More) {
    # $More[1..0] would count backwards, so a single argument takes nothing after it.
    $rest = @()
    if ($More.Count -gt 1) { $rest = $More[1..($More.Count - 1)] }
    $a = @('crl') + $More[0] + @('--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$Node].Port),
        '--cert', (P $script:PkiDir 'alice-admin.crt'), '--key', (P $script:PkiDir 'alice-admin.key'),
        '--ca', (P $script:PkiDir 'ca.crt')) + $rest
    $r = Invoke-Native $script:Cli $a $null '' 60
    Log ('sentinel-cli crl {0} against node {1}: exit {2}: {3}' -f ($More -join ' '), $Node, $r.Code, (($r.Out + ' ' + $r.Err).Trim()))
    return $r
}

function Invoke-AuditCli([string[]]$ArgList) {
    $r = Invoke-Native $script:Cli $ArgList $null $script:Run 60
    Log ('sentinel-cli {0}: exit {1}: {2}' -f ($ArgList -join ' '), $r.Code, (($r.Out + ' ' + $r.Err).Trim()))
    return $r
}

# Opens $Count TCP connections to node $i that never start a TLS handshake.
function Open-IdleConnections([int]$i, [int]$Count) {
    $socks = @()
    for ($k = 0; $k -lt $Count; $k++) {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.Connect('127.0.0.1', $script:Nodes[$i].Port)
        $socks += $c
    }
    return $socks
}

# How many of these connections the node has closed (readable with nothing to read means the other end closed).
function Get-ClosedCount($Socks) {
    $n = 0
    foreach ($c in $Socks) {
        try {
            $s = $c.Client
            if ($s.Poll(0, [System.Net.Sockets.SelectMode]::SelectRead) -and ($s.Available -eq 0)) { $n++ }
        } catch { $n++ }
    }
    return $n
}

function Scenario-Outside {
    Section 'outside: idle connections, audit checkpoints kept outside the cluster, one merged audit view'
    Ensure-ClusterReady
    $t = 1

    # Phase 54: a connection that never starts its TLS handshake is closed after 10 s, and does not block others.
    $idle = Open-IdleConnections $t 100
    $served = (Invoke-Sentinel $t 'GET' '/secrets' 'app-reader' $null 'application/json' 8000).Status -eq 200
    Check "node $t serves requests while 100 connections sit idle in their TLS handshake" $served
    $early = Get-ClosedCount $idle
    $closed = Wait-Until { (Get-ClosedCount $idle) -eq 100 } 25
    Check 'it closes all 100 within the 10-second handshake limit, and none before' ($closed -and ($early -eq 0)) ('closed at once: {0}; after the wait: {1}' -f $early, (Get-ClosedCount $idle))
    foreach ($c in $idle) { $c.Close() }

    # More than the 512 allowed at once: the extra ones are closed at once, the node stays up and serves again.
    $flood = Open-IdleConnections $t 600
    $over = Wait-Until { (Get-ClosedCount $flood) -ge 88 } 5
    Check 'past 512 idle connections, the extra ones are closed at once' $over ('closed within 5 s: {0} of 600' -f (Get-ClosedCount $flood))
    foreach ($c in $flood) { $c.Close() }
    $back = Wait-Until { (Invoke-Sentinel $t 'GET' '/secrets' 'app-reader' $null 'application/json' 4000).Status -eq 200 } 20
    Check "node $t is still up and serves once they are gone" ($back -and (Test-Alive $t))
    $logText = Get-NodeLogText $t
    Check 'its log says why it closed them' (($logText -match 'no handshake within 10 s') -and ($logText -match 'too many connections are in their TLS handshake'))

    # Audit checkpoints, kept outside the cluster.
    $none = Wait-Until {
        foreach ($i in 1..3) {
            $r = Invoke-Sentinel $i 'GET' '/sys/audit-anchors' 'alice-admin' $null 'application/json' 4000
            if ($r.Status -ne 200) { return $false }
            $j = $r.Body | ConvertFrom-Json
            if ((@($j.anchors).Count -lt 3) -or ($null -ne $j.mismatch)) { return $false }
        }
        return $true
    } 30
    Check 'every node holds an anchor for every node and none reports a mismatch' $none
    $cp = P $script:Run 'checkpoints.jsonl'
    $nodeArgs = @('--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$t].Port), '--cert', (P $script:PkiDir 'alice-admin.crt'),
        '--key', (P $script:PkiDir 'alice-admin.key'), '--ca', (P $script:PkiDir 'ca.crt'))
    $r1 = Invoke-AuditCli (@('audit', 'checkpoint', '--out', $cp) + $nodeArgs)
    foreach ($k in 1..6) { [void](Put-SecretRetry ('outside-' + $k) ('v' + $k)) }
    Start-Sleep -Seconds 5
    $r2 = Invoke-AuditCli (@('audit', 'checkpoint', '--out', $cp) + $nodeArgs)
    $lines = @([IO.File]::ReadAllLines($cp))
    Check 'sentinel-cli audit checkpoint appends every node''s tip to a file, twice' (($r1.Code -eq 0) -and ($r2.Code -eq 0) -and ($lines.Count -eq 2) -and ($r2.Out -match 'node 3: \d+ entries')) ($r2.Out + $r2.Err).Trim()

    # Copies of every node's log, taken after the checkpoints, as an auditor would collect them.
    $copies = @{}
    foreach ($i in 1..3) {
        $copies[$i] = P $script:Run ('audit-copy-{0}.jsonl' -f $i)
        Copy-Item -LiteralPath $script:Nodes[$i].Audit -Destination $copies[$i]
    }
    $agree = $true; $detail = ''
    foreach ($i in 1..3) {
        $v = Invoke-AuditCli @('verify', $copies[$i], '--allow-torn-tail', '--checkpoints', $cp, '--node-id', [string]$i)
        if (($v.Code -ne 0) -or ($v.Out -notmatch 'agrees with 2 checkpoint anchor')) { $agree = $false; $detail += (' node {0}: {1}' -f $i, ($v.Out + $v.Err).Trim()) }
    }
    Check 'every node''s log agrees with both checkpoints (verify --checkpoints)' $agree $detail.Trim()

    $merged = P $script:Run 'audit-merged.jsonl'
    $m = Invoke-AuditCli @('audit', 'merge', '--log', ('1=' + $copies[1]), '--log', ('2=' + $copies[2]), '--log', ('3=' + $copies[3]),
        '--checkpoints', $cp, '--allow-torn-tail', '--out', $merged)
    $total = 0
    foreach ($i in 1..3) { $total += @([IO.File]::ReadAllLines($copies[$i]) | Where-Object { $_.EndsWith('}') }).Count }
    $mlines = @()
    if (Test-Path -LiteralPath $merged) { $mlines = @([IO.File]::ReadAllLines($merged)) }
    $nodesSeen = @($mlines | ForEach-Object { ($_ | ConvertFrom-Json).node } | Sort-Object -Unique)
    $inOrder = $true
    $byNode = @{}
    foreach ($l in $mlines) {
        $e = $l | ConvertFrom-Json
        if ($byNode.ContainsKey($e.node) -and ($e.index -ne ($byNode[$e.node] + 1))) { $inOrder = $false }
        $byNode[$e.node] = [int64]$e.index
    }
    Check ('sentinel-cli audit merge writes one view of all three logs ({0} entries), each log in its own order' -f $total) (($m.Code -eq 0) -and ($mlines.Count -eq $total) -and ($nodesSeen.Count -eq 3) -and $inOrder) ('{0} lines, nodes {1}, in order: {2}' -f $mlines.Count, ($nodesSeen -join ','), $inOrder)

    # A log cut back below what the first checkpoint saw: it still verifies alone, the checkpoints catch it.
    $first = ($lines[0] | ConvertFrom-Json).anchors | Where-Object { $_.node -eq 2 }
    $cut = P $script:Run 'audit-copy-2-cut.jsonl'
    $keep = [math]::Max(1, [int]([int64]$first.length / 2))
    Write-Utf8NoBom $cut (((@([IO.File]::ReadAllLines($copies[2])) | Select-Object -First $keep) -join "`n") + "`n")
    $alone = Invoke-AuditCli @('verify', $cut)
    $with = Invoke-AuditCli @('verify', $cut, '--checkpoints', $cp)
    Check ('node 2''s log cut to {0} entries still verifies alone, but not against the checkpoints ({1} were checkpointed)' -f $keep, $first.length) (($alone.Code -eq 0) -and ($with.Code -ne 0) -and ($with.Out -match 'removed from the end')) ($with.Out + $with.Err).Trim()
    $mc = Invoke-AuditCli @('audit', 'merge', '--log', ('1=' + $copies[1]), '--log', ('2=' + $cut), '--checkpoints', $cp, '--out', (P $script:Run 'audit-merged-cut.jsonl'))
    Check 'audit merge refuses it too, and writes nothing' (($mc.Code -ne 0) -and (-not (Test-Path -LiteralPath (P $script:Run 'audit-merged-cut.jsonl')))) ($mc.Out + $mc.Err).Trim()
    $sw = Invoke-AuditCli @('verify', $copies[2], '--allow-torn-tail', '--checkpoints', $cp, '--node-id', '1')
    Check 'a log passed off as another node''s is refused' (($sw.Code -ne 0) -and ($sw.Out -match 'node 2''s, not node 1''s')) ($sw.Out + $sw.Err).Trim()

    # A checkpoint file with a line removed shows it.
    $edited = P $script:Run 'checkpoints-edited.jsonl'
    Copy-Item -LiteralPath $cp -Destination $edited
    $r3 = Invoke-AuditCli (@('audit', 'checkpoint', '--out', $edited) + $nodeArgs)
    $el = @([IO.File]::ReadAllLines($edited))
    Write-Utf8NoBom $edited ((($el[0], $el[2]) -join "`n") + "`n")
    $ve = Invoke-AuditCli @('verify', $copies[1], '--allow-torn-tail', '--checkpoints', $edited)
    Check 'a checkpoint file with a line taken out is refused' (($r3.Code -eq 0) -and ($ve.Code -ne 0) -and ($ve.Out + $ve.Err -match 'line 2')) ($ve.Out + $ve.Err).Trim()
}

# ---------------------------------------------------------------- phase 55
function Get-Json([int]$i, [string]$Path) {
    $r = Invoke-Sentinel $i 'GET' $Path 'alice-admin' $null 'application/json' 5000
    if ($r.Status -ne 200) { return $null }
    return ($r.Body | ConvertFrom-Json)
}

function Invoke-NodeCli([int]$Node, [string[]]$Words) {
    $a = $Words + @('--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$Node].Port), '--cert', (P $script:PkiDir 'alice-admin.crt'),
        '--key', (P $script:PkiDir 'alice-admin.key'), '--ca', (P $script:PkiDir 'ca.crt'))
    $r = Invoke-Native $script:Cli $a $null $script:Run 60
    Log ('sentinel-cli {0} against node {1}: exit {2}: {3}' -f ($Words -join ' '), $Node, $r.Code, (($r.Out + ' ' + $r.Err).Trim()))
    return $r
}

function Get-CopyLength([int]$Holder, [int]$Of) {
    $j = Get-Json $Holder '/sys/audit-replicas'
    if ($null -eq $j) { return -1 }
    $c = @($j.copies) | Where-Object { $_.node -eq $Of }
    if ($null -eq $c) { return 0 }
    return [int64]$c.entries
}

# The lines of a file a node may have open (Windows refuses ReadAllLines on it then).
function Read-SharedLines([string]$Path) {
    return @((Read-SharedText $Path) -split "`n" | Where-Object { $_.Trim() -ne '' } | ForEach-Object { $_.TrimEnd("`r") })
}

function Scenario-Replicas {
    Section 'replicas: every node keeps a copy of every other node''s audit log; a lost log comes back from a copy'
    Ensure-ClusterReady
    foreach ($k in 1..5) { [void](Put-SecretRetry ('replica-' + $k) ('v' + $k)) }
    $all = Wait-Until {
        foreach ($h in 1..3) { foreach ($o in 1..3) { if (($h -ne $o) -and ((Get-CopyLength $h $o) -lt 3)) { return $false } } }
        return $true
    } 30
    Check 'within seconds every node holds a copy of both other nodes'' audit logs' $all
    $ok = $true; $detail = ''
    foreach ($h in 1..3) {
        $r = Invoke-NodeCli $h @('audit', 'replicas')
        if (($r.Code -ne 0) -or (@([regex]::Matches($r.Out, 'node \d: \d+ entries')).Count -ne 2)) { $ok = $false; $detail += (' node {0}: {1}' -f $h, $r.Out.Trim()) }
    }
    Check 'sentinel-cli audit replicas lists two copies on every node, with no problem' $ok $detail.Trim()

    # A copy is the peer's own log as far as it reaches: same entries, and it verifies like one.
    $leader = Find-Leader
    $f = Pick-Follower $leader
    $o = Pick-Follower $f; if ($o -eq $f) { $o = $leader }
    if ($o -eq $f) { $o = $leader }
    $copy = P ($script:Nodes[$o].Audit + '.replicas') ('node-{0}.jsonl' -f $f)
    $copyLines = @(Read-SharedLines ($copy))
    $ownLines = @(Read-SharedLines ($script:Nodes[$f].Audit))
    $prefix = ($copyLines.Count -le $ownLines.Count)
    for ($k = 0; $prefix -and ($k -lt $copyLines.Count); $k++) { if ($copyLines[$k] -ne $ownLines[$k]) { $prefix = $false } }
    $v = Invoke-Native $script:Cli @('verify', $copy)
    Check ('node {0}''s copy of node {1}''s log is that log, line for line ({2} of {3} lines), and verifies' -f $o, $f, $copyLines.Count, $ownLines.Count) ($prefix -and ($v.Code -eq 0)) $v.Out.Trim()

    # Node f loses its audit log; it is put back from node o's copy. Stopped once the copy has caught up with it,
    # so the copy holds everything the cluster anchored.
    $caught = Wait-Until { (Get-CopyLength $o $f) -eq @(Read-SharedLines ($script:Nodes[$f].Audit)).Count } 20
    Stop-NodeHard $f
    $copyLen = Get-CopyLength $o $f
    $anchor = @((Get-Json $o '/sys/audit-anchors').anchors) | Where-Object { $_.node -eq $f }
    Move-Item -Force $script:Nodes[$f].Audit ($script:Nodes[$f].Audit + '.lost')
    Copy-Item -LiteralPath $copy -Destination $script:Nodes[$f].Audit
    Start-Node $f
    [void](Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
    [void](Unseal-Node $f)
    $script:Mismatch = 'not read'
    $agree = Wait-Until { $j = Get-Json $f '/sys/audit-anchors'; if ($null -eq $j) { return $false }; $script:Mismatch = $j.mismatch; return $null -eq $j.mismatch } 15
    $chain = Test-AuditChain $f
    Check ('node {0} starts on its log put back from node {1}''s copy ({2} entries; the cluster had anchored {3}); it verifies and matches its anchor' -f $f, $o, $copyLen, $anchor.length) ($caught -and $chain.Ok -and $agree -and ($copyLen -ge [int64]$anchor.length)) ('mismatch: {0}' -f $script:Mismatch)
    Ensure-ClusterReady

    # A node whose log is cut back: the copies on the other nodes report it and keep what they had.
    $victim = Pick-Follower (Find-Leader)
    $holder = Pick-Follower $victim; if ($holder -eq $victim) { $holder = Find-Leader }
    [void](Wait-Until { (Get-CopyLength $holder $victim) -ge 4 } 20)
    $held = Get-CopyLength $holder $victim
    $af = $script:Nodes[$victim].Audit
    Stop-NodeHard $victim
    Copy-Item -LiteralPath $af -Destination ($af + '.full')
    $lines = @(Read-SharedLines ($af))
    Write-Utf8NoBom $af ((($lines | Select-Object -First 2) -join "`n") + "`n")
    Start-Node $victim
    [void](Wait-Until { $null -ne (Get-NodeStatus $victim) } 30)
    $script:CopyProblem = ''
    $seen = Wait-Until {
        $j = Get-Json $holder '/sys/audit-replicas'
        if ($null -eq $j) { return $false }
        $c = @($j.copies) | Where-Object { $_.node -eq $victim }
        if ($null -eq $c -or $null -eq $c.problem) { return $false }
        $script:CopyProblem = [string]$c.problem
        return $true
    } 30
    $r = Invoke-NodeCli $holder @('audit', 'replicas')
    $kept = Get-CopyLength $holder $victim
    $metric = Get-Metric $holder 'sentinel_audit_replica_problems'
    Check ('node {0} reports that node {1}''s log was cut, keeps its copy ({2} entries), and says so in the CLI and the metric' -f $holder, $victim, $kept) ($seen -and ($kept -ge $held) -and ($r.Code -ne 0) -and ($r.Out -match 'PROBLEM') -and ($metric -ge 1)) $script:CopyProblem
    $audited = (Read-SharedText $script:Nodes[$holder].Audit) -match ('audit log copy of node {0}' -f $victim)
    Check 'and records it in its own audit log' $audited
    # Put the full log back: the copies are in order again.
    Stop-NodeHard $victim
    Copy-Item -Force -LiteralPath ($af + '.full') -Destination $af
    Ensure-ClusterReady
    $clear = Wait-Until { ((Get-Metric $holder 'sentinel_audit_replica_problems') -eq 0) } 30
    Check 'with the full log back, the problem clears' $clear
}

function Start-KmsStandin {
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($null -eq $py) { $py = Get-Command python3 -ErrorAction SilentlyContinue }
    if ($null -eq $py) { throw 'python is needed for the KMS stand-in (scripts/kms-standin.py)' }
    # The first start of Python on a machine can be slow; one that has exited is tried once more.
    foreach ($attempt in 1, 2) {
        $script:KmsStarts = $script:KmsStarts + 1
        $sp = @{
            FilePath               = $py.Source
            ArgumentList           = @((Quote-Arg (Join-Path $PSScriptRoot 'kms-standin.py')), '--port', [string]$script:KmsPort, '--region', 'eu-west-1',
                '--key', 'alias/sentinel-test', '--access-key-id', 'AKIDSTANDIN', '--secret-access-key', 'standin-secret',
                '--state', (Quote-Arg (P $script:Run 'kms-standin.state')))
            RedirectStandardOutput = (P $script:Run ('kms-standin-{0}.log' -f $script:KmsStarts))
            RedirectStandardError  = (P $script:Run ('kms-standin-err-{0}.log' -f $script:KmsStarts))
            PassThru               = $true
        }
        if ($script:IsWin) { $sp['WindowStyle'] = 'Hidden' }
        $script:Kms = Start-Process @sp
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $up = Wait-Until {
            if ($script:Kms.HasExited) { return $true }
            try { $null = Invoke-RestMethod -Uri ('http://127.0.0.1:{0}/_stats' -f $script:KmsPort) -TimeoutSec 2; return $true } catch { return $false }
        } 60
        if ($up -and (-not $script:Kms.HasExited)) {
            if ($sw.Elapsed.TotalSeconds -gt 5) { Log ('the KMS stand-in took {0:N1} s to start' -f $sw.Elapsed.TotalSeconds) }
            return
        }
        $state = 'was still not answering after 60 s'
        if ($script:Kms.HasExited) { $state = 'exited' }
        Log ("the KMS stand-in {0}; its error output: [{1}]" -f $state, (Read-SharedText $sp.RedirectStandardError).Trim())
        Stop-KmsStandin
    }
    throw 'the KMS stand-in did not start; its error output is above'
}

function Stop-KmsStandin {
    if (($null -ne $script:Kms) -and (-not $script:Kms.HasExited)) { Stop-Process -Id $script:Kms.Id -Force; [void]$script:Kms.WaitForExit(10000) }
}

function Get-KmsStats { return (Invoke-RestMethod -Uri ('http://127.0.0.1:{0}/_stats' -f $script:KmsPort) -TimeoutSec 3) }

function Test-UnsealedOnItsOwn([int]$i, [int]$TimeoutSec = 30) {
    return (Wait-Until { (Get-Sealed $i) -eq 0 } $TimeoutSec)
}

function Scenario-AutoUnseal {
    Section 'autounseal: arm auto-unseal through a KMS stand-in; restarted nodes unseal themselves until a seal disarms it'
    Ensure-ClusterReady
    Start-KmsStandin
    try {
        $r = Invoke-NodeCli 1 @('auto-unseal', 'status')
        Check 'before arming: configured with the key, not armed' (($r.Code -eq 0) -and ($r.Out -match 'configured key alias/sentinel-test') -and ($r.Out -match 'not armed')) $r.Out.Trim()
        $r = Invoke-NodeCli 1 @('auto-unseal', 'arm')
        $armedEverywhere = Wait-Until { foreach ($i in 1..3) { if ((Read-SharedText $script:Nodes[$i].Audit) -notmatch 'auto-unseal ARMED by alice-admin') { return $false } }; return $true } 15
        Check 'sentinel-cli auto-unseal arm arms it, and every node records it' (($r.Code -eq 0) -and ($r.Out -match 'armed with KMS key alias/sentinel-test') -and $armedEverywhere) $r.Out.Trim()

        # A follower killed and started again comes back unsealed, with no share submitted.
        $f = Pick-Follower (Find-Leader)
        if ($f -eq 3) { $f = Pick-Follower 3 }
        $before = (Get-KmsStats).decrypt
        Stop-NodeHard $f
        Start-Node $f
        $own = Test-UnsealedOnItsOwn $f
        $auto = Get-Metric $f 'sentinel_auto_unseals_total'
        Check ("node $f, killed and restarted, unseals itself through KMS (no shares submitted)") ($own -and ($auto -eq 1) -and ((Get-KmsStats).decrypt -gt $before)) ('sealed: {0}, auto unseals: {1}' -f (Get-Sealed $f), $auto)
        Check 'and records it in its audit log' ((Read-SharedText $script:Nodes[$f].Audit) -match 'vault UNSEALED automatically through KMS key alias/sentinel-test')
        $t = Get-KeyList $f
        Check "it serves secrets right away" ($null -ne $t)

        # Node 3 has no keys in its environment: it takes the instance role's credentials from the metadata service.
        $imdsBefore = (Get-KmsStats).imds
        Stop-NodeHard 3
        Start-Node 3
        $own3 = Test-UnsealedOnItsOwn 3
        Check 'node 3, with credentials from the (stand-in) instance metadata service, unseals itself too' ($own3 -and ((Get-KmsStats).imds -gt $imdsBefore)) ('sealed: {0}' -f (Get-Sealed 3))

        # All three at once: a cold restart needs nobody.
        foreach ($i in 1..3) { Stop-NodeHard $i }
        foreach ($i in 1..3) { Start-Node $i }
        $allOwn = Wait-Until { foreach ($i in 1..3) { if ((Get-Sealed $i) -ne 0) { return $false } }; return ((Find-Leader) -ne 0) } 45
        Check 'after a cold restart of all three nodes, every node unseals itself and a leader is elected' $allOwn
        Check 'and every node still holds the secrets' ((Test-NodeHasKeys 1 @{} @() 20) -and ($null -ne (Get-KeyList 2)))

        # A cluster-wide seal disarms it: a restart after it waits for the key holders.
        $leader = Find-Leader
        $s = Invoke-Sentinel $leader 'POST' '/raft/seal-request' 'node1' '{"reason":"cluster-test: seal disarms auto-unseal"}' 'application/json' 6000
        $sealed = Wait-Until { foreach ($i in 1..3) { if ((Get-Sealed $i) -ne 1) { return $false } }; return $true } 20
        $f = Pick-Follower $leader
        Stop-NodeHard $f
        Start-Node $f
        [void](Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
        Start-Sleep -Seconds 12
        $r = Invoke-NodeCli $f @('auto-unseal', 'status')
        Check "after a cluster-wide seal, node $f restarted stays sealed: the seal disarmed auto-unseal" ($sealed -and ((Get-Sealed $f) -eq 1) -and ($r.Out -match 'DISARMED by the seal')) ('seal http {0}; {1}' -f $s.Status, $r.Out.Trim())
        Ensure-ClusterReady
        $r = Invoke-NodeCli 1 @('auto-unseal', 'arm')
        Stop-NodeHard $f
        Start-Node $f
        Check "unsealed with the shares and armed again, node $f restarted unseals itself again" (($r.Code -eq 0) -and (Test-UnsealedOnItsOwn $f))

        # KMS down: the node stays sealed, says why, and unseals once KMS is back.
        Stop-KmsStandin
        Stop-NodeHard $f
        Start-Node $f
        $problem = Wait-Until { (Get-Metric $f 'sentinel_auto_unseal_problem') -eq 1 } 30
        Check "with KMS down, node $f stays sealed and reports the problem" ($problem -and ((Get-Sealed $f) -eq 1) -and ((Read-SharedText $script:Nodes[$f].Audit) -match 'auto-unseal FAILED'))
        Start-KmsStandin
        $back = Test-UnsealedOnItsOwn $f 40
        Check 'once KMS is back, it unseals itself on its next try' ($back -and ((Get-Metric $f 'sentinel_auto_unseal_problem') -eq 0))

        # Disarmed: restarts wait for the key holders again.
        $r = Invoke-NodeCli 1 @('auto-unseal', 'disarm')
        Stop-NodeHard $f
        Start-Node $f
        [void](Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
        Start-Sleep -Seconds 12
        Check "sentinel-cli auto-unseal disarm: node $f restarted stays sealed" (($r.Code -eq 0) -and ($r.Out -match 'disarmed') -and ((Get-Sealed $f) -eq 1))
        Check 'the stand-in refused nothing the nodes sent (every signature checked by its own implementation)' ((Get-KmsStats).refused -eq 0) ('refused: {0}' -f (Get-KmsStats).refused)
        Ensure-ClusterReady
    } finally {
        Stop-KmsStandin
    }
}

function Scenario-Members {
    Section 'members: add a fourth node while the cluster runs, then remove the leader'
    Ensure-ClusterReady
    $leader = Wait-ForLeader
    $exp = @{}
    foreach ($k in 1..25) {
        $key = 'mem-{0}' -f $k; $val = 'mem-value-{0}-{1}' -f $k, ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $exp[$key] = $val }
    }
    Check '25 writes before the change acknowledged' ($exp.Count -eq 25)
    Check 'the log was trimmed, so the new node can only be caught up by a snapshot' (Wait-Until { Test-LogTrimmedPast 1 } 20)

    Start-Node 4
    if (-not (Wait-Until { $null -ne (Get-NodeStatus 4) } 30)) { throw "node 4 does not answer on port $($script:Nodes[4].Port)" }
    Start-Sleep -Seconds 2
    $m4 = Get-Members 4
    $s4 = Get-NodeStatus 4
    Check 'a joining node waits without a vote: no voters known, not a leader, term 0' (($null -ne $m4) -and ($m4.Ids -eq '') -and ($null -ne $s4) -and ($s4.role -ne 'Leader') -and ($s4.term -eq 0)) ('members {0}, status {1}' -f ($m4 | ConvertTo-Json -Compress), ($s4 | ConvertTo-Json -Compress))

    $leader = Wait-ForLeader
    $r = Invoke-Members $leader @('add', '--id', '4', '--addr', ('https://127.0.0.1:{0}' -f $script:Nodes[4].Port))
    Check '`sentinel-cli members add` on the leader succeeds' ($r.Code -eq 0) (($r.Out + $r.Err).Trim())
    $leader = Wait-ForLeader
    $ml = Get-Members $leader
    Check 'the leader reports voters 1,2,3,4, committed, not joint' (($null -ne $ml) -and ($ml.Ids -eq '1,2,3,4') -and $ml.Committed -and (-not $ml.Joint)) ($ml | ConvertTo-Json -Compress)
    $all4 = Wait-Until { $ok = $true; foreach ($i in 1..4) { $m = Get-Members $i; if (($null -eq $m) -or ($m.Ids -ne '1,2,3,4')) { $ok = $false } }; $ok } 15
    Check 'every node, the new one included, has the new configuration' $all4

    if (-not (Unseal-Node 4)) { throw 'could not unseal node 4' }
    $t = Test-NodeHasKeys 4 $exp
    Check 'the new node serves every value written before it joined (from the snapshot)' $t.Ok $t.Sample
    $after = @{}
    foreach ($k in 1..5) {
        $key = 'mem-after-{0}' -f $k; $val = 'after-{0}' -f ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $after[$key] = $val }
    }
    $t = Test-NodeHasKeys 4 $after
    Check 'writes after the change reach the new node' (($after.Count -eq 5) -and $t.Ok) $t.Sample

    $again = Invoke-Members (Wait-ForLeader) @('add', '--id', '4', '--addr', ('https://127.0.0.1:{0}' -f $script:Nodes[4].Port))
    Check 'adding a node that is already a voter is refused' (($again.Code -ne 0) -and (($again.Out + $again.Err) -match 'already a voter'))

    $old = Wait-ForLeader
    $r = Invoke-Members $old @('remove', '--id', [string]$old)
    Check ('`sentinel-cli members remove` of the leader (node {0}) succeeds' -f $old) ($r.Code -eq 0) (($r.Out + $r.Err).Trim())
    $newLeader = 0
    $moved = Wait-Until { $l = Find-Leader; $script:nl = $l; (($l -ne 0) -and ($l -ne $old)) } 30
    if ($moved) { $newLeader = $script:nl }
    Check 'another node takes over as leader' $moved ('new leader: node {0}' -f $newLeader)
    $want = ((@(1, 2, 3, 4) | Where-Object { $_ -ne $old }) -join ',')
    $mn = $null
    if ($newLeader -ne 0) { $mn = Get-Members $newLeader }
    Check ('the new leader reports voters {0}, committed' -f $want) (($null -ne $mn) -and ($mn.Ids -eq $want) -and $mn.Committed) ($mn | ConvertTo-Json -Compress)

    $more = @{}
    foreach ($k in 1..5) {
        $key = 'mem-three-{0}' -f $k; $val = 'three-{0}' -f ([guid]::NewGuid().ToString('N'))
        if (Put-SecretRetry $key $val) { $more[$key] = $val }
    }
    $ok = ($more.Count -eq 5)
    foreach ($i in 1..4) {
        if ($i -eq $old) { continue }
        $t = Test-NodeHasKeys $i $more
        if (-not $t.Ok) { $ok = $false }
    }
    Check 'the three remaining nodes accept and serve writes' $ok
    Start-Sleep -Seconds 5
    $so = Get-NodeStatus $old
    Check 'the removed node is still running but never leads again' (($null -ne $so) -and ($so.role -ne 'Leader') -and ((Find-Leader) -ne $old)) ($so | ConvertTo-Json -Compress)

    $auditText = ''
    foreach ($i in 1..4) { if (Test-Path -LiteralPath $script:Nodes[$i].Audit) { $auditText += Read-SharedText $script:Nodes[$i].Audit } }
    Check 'the audit logs record both changes and who asked for them' (($auditText -match 'membership changed \(add node 4') -and ($auditText -match ('membership changed \(remove node {0}' -f $old)) -and ($auditText -match 'requested by alice-admin'))
}

# A value of $Bytes characters that no other key has.
function New-BigValue([string]$Tag, [int]$Bytes) {
    $unit = $Tag + '-' + [guid]::NewGuid().ToString('N') + '-'
    return ($unit * ([math]::Ceiling($Bytes / $unit.Length))).Substring(0, $Bytes)
}

function Scenario-Large {
    Section 'large: a 1 MiB secret, and a follower far behind on 100 kB values, at the default snapshot threshold'
    Ensure-ClusterReady
    $exp = @{ 'lg-one' = (New-BigValue 'one' 1048576) }
    Check 'a 1 MiB secret is acknowledged' (Put-SecretRetry 'lg-one' $exp['lg-one'] 20)
    $exp['lg-after'] = 'small'
    Check 'a small write after it is acknowledged' (Put-SecretRetry 'lg-after' 'small' 20)
    $ok = $true; $why = ''
    foreach ($i in 1..3) { $t = Test-NodeHasKeys $i $exp; if (-not $t.Ok) { $ok = $false; $why = "node $i " + $t.Sample } }
    Check 'both are on every node' $ok $why

    $f = Pick-Follower (Wait-ForLeader)
    [void](Wait-Until { Test-CaughtUp $f } 20)
    Stop-NodeHard $f
    $n = 0
    foreach ($k in 1..80) {
        $key = 'lg-{0:D3}' -f $k; $val = New-BigValue $key 100000
        if (Put-SecretRetry $key $val) { $exp[$key] = $val; $n++ }
    }
    Check '80 values of 100 kB acknowledged while a follower is down' ($n -eq 80) "$n"
    Start-Node $f
    Check "node $f answers again" (Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
    Check 'it catches up' (Wait-Until { Test-CaughtUp $f } 60)
    Check 'from the log, not a snapshot' ((Get-Metric $f 'sentinel_raft_snapshots_installed_total') -eq 0)
    Check 'it can be unsealed again' (Unseal-Node $f)
    $t = Test-NodeHasKeys $f $exp @() 60
    Check 'and serves every value' $t.Ok $t.Sample
}

function Scenario-Replace {
    Section 'replace: a node whose disk is lost comes back empty, under the same id, at another address'
    Ensure-ClusterReady
    $exp = @{}
    # About 28 MB of state, then enough small writes for the log to be trimmed past all of it.
    foreach ($k in 1..280) {
        $key = 'rp-{0:D3}' -f $k; $val = New-BigValue $key 100000
        if (Put-SecretRetry $key $val) { $exp[$key] = $val }
    }
    Check '280 values of 100 kB acknowledged' ($exp.Count -eq 280) "$($exp.Count)"
    $filled = Get-AppliedIndex (Wait-ForLeader)
    foreach ($round in 1..6) {
        $l = Wait-ForLeader
        $b = Invoke-Native $script:Cli @('bench', '--node', ('https://127.0.0.1:{0}' -f $script:Nodes[$l].Port),
            '--cert', (P $script:PkiDir 'app-writer.crt'), '--key', (P $script:PkiDir 'app-writer.key'),
            '--ca', (P $script:PkiDir 'ca.crt'), '--phases', 'write', '--keys', '50', '--seconds', '10', '--json') $null '' 60
        Log ('filler writes: exit {0}: {1}' -f $b.Code, ($b.Out + $b.Err).Trim())
        if (Test-LogTrimmedPast $filled) { break }
    }
    Check 'the log was trimmed past all of them, at the default threshold' (Test-LogTrimmedPast $filled) "values end at index $filled"

    $v = 3
    # Copies follow a few seconds behind; what a node wrote just before it died may be missing from them.
    [void](Wait-Until {
        (Read-SharedLines (P ($script:Nodes[1].Audit + '.replicas') "node-$v.jsonl")).Count -ge (Read-SharedLines $script:Nodes[$v].Audit).Count
    } 30)
    if ((Wait-ForLeader) -eq $v) { Stop-NodeHard $v; [void](Wait-Until { $l = Find-Leader; ($l -ne 0) -and ($l -ne $v) } 30) }
    else { Stop-NodeHard $v }
    $node = $script:Nodes[$v]
    $oldLines = (Read-SharedLines $node.Audit).Count
    Get-ChildItem -LiteralPath $node.Dir -Force | Where-Object { $_.Name -like 'data*' } | Remove-Item -Recurse -Force
    $r = Invoke-Members (Wait-ForLeader) @('remove', '--id', [string]$v)
    Check 'the dead node is removed' ($r.Code -eq 0) (($r.Out + $r.Err).Trim())

    $oldPort = $node.Port; $node.Port = $BasePort + 40
    $cfg = P $node.Dir '.env.toml'
    $t = [IO.File]::ReadAllText($cfg)
    $t = $t.Replace("127.0.0.1:$oldPort'", "127.0.0.1:$($node.Port)'").Replace('join = false', 'join = true')
    Write-Utf8NoBom $cfg $t
    Start-Node $v
    Check 'it starts empty at its new address' (Wait-Until { $null -ne (Get-NodeStatus $v) } 30)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Members (Wait-ForLeader) @('add', '--id', [string]$v, '--addr', ('https://127.0.0.1:{0}' -f $node.Port))
    Check 'and is added back under the same id' ($r.Code -eq 0) ('{0:N1} s; {1}' -f $sw.Elapsed.TotalSeconds, ($r.Out + $r.Err).Trim())
    $inst = Get-Metric $v 'sentinel_raft_snapshots_installed_total'
    Check 'it got the state as a snapshot' ($inst -ge 1) "installed $inst"
    Check 'it can be unsealed with the same shares' (Unseal-Node $v)
    $t = Test-NodeHasKeys $v $exp @() 90
    Check 'it serves every value' $t.Ok $t.Sample
    $m = Get-Members $v
    Check 'it is a voter again' (($null -ne $m) -and ($m.Ids -eq '1,2,3') -and $m.Committed -and (-not $m.Joint)) ($m | ConvertTo-Json -Compress)

    # The others' configuration still names the old address: after a restart they must use the one from the log.
    foreach ($i in 1, 2) {
        Stop-NodeHard $i; Start-Node $i
        [void](Wait-Until { $null -ne (Get-NodeStatus $i) } 30)
        if (-not (Unseal-Node $i)) { throw "could not unseal node $i" }
        [void](Wait-ForLeader)
    }
    Stop-NodeHard 2
    $val = [guid]::NewGuid().ToString('N')
    Check 'nodes 1 and 3 alone, both restarted since, take a write' (Put-SecretRetry 'rp-two' $val 40)
    $t = Test-NodeHasKeys $v @{ 'rp-two' = $val }
    Check 'and the replaced node holds it' $t.Ok $t.Sample
    Start-Node 2
    [void](Wait-Until { $null -ne (Get-NodeStatus 2) } 30)
    [void](Unseal-Node 2)

    $noted = Wait-Until { (Read-SharedText $script:Nodes[1].Audit) -match "audit log of node $v started over" } 30
    Check "the others record that its audit log started over" $noted
    $kept = @(Get-ChildItem -LiteralPath ($script:Nodes[1].Audit + '.replicas') | Where-Object { $_.Name -like "node-$v*" } |
        Where-Object { (Read-SharedLines $_.FullName).Count -ge ($oldLines - 5) })
    Check 'and still hold a copy of the lost one' ($kept.Count -ge 1) ("lost log: $oldLines lines; copies: " + (($kept | ForEach-Object { $_.Name }) -join ', '))
}

function Clear-NodeData([int]$i) {
    Get-ChildItem -LiteralPath $script:Nodes[$i].Dir -Force | Where-Object { $_.Name -like 'data*' } | Remove-Item -Recurse -Force
}

function Scenario-Wiped {
    Section 'wiped: a voter loses its data and is started again without being removed'
    Ensure-ClusterReady
    $l = Wait-ForLeader
    $others = @(1..3 | Where-Object { $_ -ne $l })
    $behind = $others[0]; $wiped = $others[1]
    $exp = @{}
    foreach ($k in 1..5) { $key = "wiped-$k"; $val = [guid]::NewGuid().ToString('N'); if (Put-SecretRetry $key $val) { $exp[$key] = $val } }
    foreach ($i in 1..3) { [void](Test-NodeHasKeys $i $exp) }

    Suspend-Node $behind
    $val = [guid]::NewGuid().ToString('N')
    Check "a write is acknowledged by nodes $l and $wiped alone" (Put-SecretRetry 'wiped-last' $val)
    $exp['wiped-last'] = $val
    Stop-NodeHard $wiped
    Clear-NodeData $wiped
    # The leader goes first, or it would send the wiped node everything again.
    Stop-NodeHard $l
    Start-Node $wiped
    Check "node $wiped starts again with no data" (Wait-Until { $null -ne (Get-NodeStatus $wiped) } 30)
    Resume-Node $behind
    $elected = Wait-Until { (Find-Leader) -ne 0 } 15
    Check "nodes $behind (without that write) and $wiped (wiped) elect no leader" (-not $elected)

    Start-Node $l
    [void](Wait-Until { $null -ne (Get-NodeStatus $l) } 30)
    if (-not (Unseal-Node $l)) { throw "could not unseal node $l" }
    $now = Wait-ForLeader 40
    foreach ($i in $l, $behind) {
        $t = Test-NodeHasKeys $i $exp
        Check "node $i has every acknowledged write" $t.Ok $t.Sample
    }
    $r = Invoke-Members $now @('list')
    Check '`members list` names the wiped node' ($r.Out -match "NOT COUNTED, lost their data directory: $wiped") ($r.Out.Trim())
    $addr = 'https://127.0.0.1:{0}' -f $script:Nodes[$wiped].Port
    $r = Invoke-Members (Wait-ForLeader) @('add', '--id', [string]$wiped, '--addr', $addr)
    Check 'adding it without removing it first is refused, with what to do' (($r.Code -ne 0) -and (($r.Out + $r.Err) -match 'remove it first'))

    $r = Invoke-Members (Wait-ForLeader) @('remove', '--id', [string]$wiped)
    Check 'it is removed' ($r.Code -eq 0) (($r.Out + $r.Err).Trim())
    Stop-NodeHard $wiped
    Clear-NodeData $wiped
    $cfg = P $script:Nodes[$wiped].Dir '.env.toml'
    Write-Utf8NoBom $cfg ([IO.File]::ReadAllText($cfg).Replace('join = false', 'join = true'))
    Start-Node $wiped
    [void](Wait-Until { $null -ne (Get-NodeStatus $wiped) } 30)
    $r = Invoke-Members (Wait-ForLeader) @('add', '--id', [string]$wiped, '--addr', $addr)
    Check 'and added back' ($r.Code -eq 0) (($r.Out + $r.Err).Trim())
    $r = Invoke-Members (Wait-ForLeader) @('list')
    Check 'it counts again' (($r.Code -eq 0) -and ($r.Out -notmatch 'NOT COUNTED')) ($r.Out.Trim())
    [void](Unseal-Node $wiped)
    $t = Test-NodeHasKeys $wiped $exp
    Check 'and has every acknowledged write' $t.Ok $t.Sample
    Stop-NodeHard $behind
    $val = [guid]::NewGuid().ToString('N')
    Check "nodes $l and $wiped alone take a write" (Put-SecretRetry 'wiped-after' $val 40)
}

# Stops node $i, starts it again as the program in $BinFolder, unseals it and waits until it holds what the others do.
function Switch-NodeVersion([int]$i, [string]$BinFolder, [string]$What, $Load) {
    [void]$Load.TakeLongestGap()
    $was = Get-AppliedIndex $i
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Stop-NodeHard $i
    $script:Nodes[$i].Exe = P $BinFolder ('sentinel-node' + $script:ExeSuffix)
    # Long enough for the others to trim their logs past what this node has.
    Start-Sleep -Seconds 6
    Start-Node $i
    $up = Wait-Until { $null -ne (Get-NodeStatus $i) } 40
    if (-not $up) {
        $tail = (Get-NodeLogText $i).Trim()
        Check "node $i starts as $What" $false $tail.Substring([math]::Max(0, $tail.Length - 400))
        throw "node $i does not start as $What"
    }
    if (-not (Unseal-Node $i)) { throw "could not unseal node $i as $What" }
    # Under load the others are always a little ahead: what counts is that it passes where they are now.
    $goal = Get-ReferenceIndex $i
    $ok = ($null -ne $goal) -and (Wait-Until { $a = Get-AppliedIndex $i; ($null -ne $a) -and ($a -ge $goal) } 60)
    $snap = Get-Metric $i 'sentinel_raft_snapshots_installed_total'
    Check "node $i runs $What and catches up" $ok ('{0:N1} s; from index {1} to {2}; {3} snapshot(s) installed' -f $sw.Elapsed.TotalSeconds, $was, $goal, $snap)
    Start-Sleep -Seconds 3
    return $snap
}

# For nodes started from now on.
function Set-ArchiveEntries([int]$Entries) {
    foreach ($i in 1..3) {
        $cfg = P $script:Nodes[$i].Dir '.env.toml'
        Write-Utf8NoBom $cfg ([IO.File]::ReadAllText($cfg) -replace 'audit_archive_entries = \d+', "audit_archive_entries = $Entries")
    }
}

# Everything in node $i's audit log, the archived part included.
function Get-WholeAuditText([int]$i) {
    $out = P $script:Run ('audit-whole-{0}.jsonl' -f $i)
    $r = Invoke-Native $script:Cli @('audit', 'merge', '--log', ('{0}={1}' -f $i, $script:Nodes[$i].Audit), '--allow-torn-tail', '--out', $out)
    if ($r.Code -ne 0) { throw ("cannot read node $i's audit log: " + ($r.Out + $r.Err).Trim()) }
    return [IO.File]::ReadAllText($out)
}

function Test-Copies {
    $bad = @()
    foreach ($h in 1..3) {
        foreach ($o in 1..3) {
            if ($h -eq $o) { continue }
            $copy = P ($script:Nodes[$h].Audit + '.replicas') ('node-{0}.jsonl' -f $o)
            $v = Invoke-Native $script:Cli @('verify', $copy, '--allow-torn-tail') $null '' 900
            $parts = @(Get-ChildItem -LiteralPath ($copy + '.archive') -Filter '*.jsonl.gz' -ErrorAction SilentlyContinue).Count
            if (($v.Code -ne 0) -or ($parts -lt 1)) { $bad += ('node {0} of {1}: {2} parts, {3}' -f $h, $o, $parts, ($v.Out + $v.Err).Trim()) }
        }
    }
    return $bad
}

function Scenario-Archive {
    Section 'archive: old audit entries are archived while clients write and nodes are killed'
    Ensure-ClusterReady
    $urls = @(1..3 | ForEach-Object { 'https://127.0.0.1:{0}' -f $script:Nodes[$_].Port })
    $load = New-Object SentinelLoad -ArgumentList $urls, (P $script:PkiDir 'app-writer.pfx'), (P $script:PkiDir 'app-reader.pfx'), $script:PfxPass
    $rng = New-Object Random($script:SeedValue)
    Log "seed: $($script:SeedValue)"
    $kills = 0
    $load.Start(16)
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 480) {
            $least = (@(1..3 | ForEach-Object { Get-Metric $_ 'sentinel_audit_archived_entries' }) | Measure-Object -Minimum).Minimum
            if (($least -ge 2000) -and ($kills -ge 6)) { break }
            $v = $rng.Next(1, 4)
            # Most kills come right after a node has closed a part, when it is busy compressing it.
            $before = Get-Metric $v 'sentinel_audit_archived_entries'
            [void](Wait-Until { (Get-Metric $v 'sentinel_audit_archived_entries') -gt $before } 15)
            Stop-NodeHard $v
            $kills++
            Start-Sleep -Milliseconds ($rng.Next(200, 1500))
            Start-Node $v
            if (-not (Wait-Until { $null -ne (Get-NodeStatus $v) } 40)) { throw "node $v does not start again" }
            if (-not (Unseal-Node $v)) { throw "could not unseal node $v" }
        }
    } finally { $load.Stop() }
    $archived = @(1..3 | ForEach-Object { Get-Metric $_ 'sentinel_audit_archived_entries' })
    Check 'every node archived at least 2000 entries, killed or not' (($archived | Measure-Object -Minimum).Minimum -ge 2000) ('{0}; {1} kills, {2} writes' -f ($archived -join ', '), $kills, $load.Acked)
    Check 'every write was acknowledged in the end, and no consistent read missed one' (($load.Unfinished -eq 0) -and ($load.Wrong.Count -eq 0) -and ($load.Reads -gt 0)) "$($load.Unfinished) unfinished, $($load.Wrong.Count) wrong"
    foreach ($i in 1..3) {
        # The node may add an entry in between.
        $n = Get-Metric $i 'sentinel_audit_entries'
        $a = Test-AuditChain $i
        Check "node $i's log is one chain from its first entry to its last" ($a.Ok -and ($a.Note -match '(\d+) entries') -and ([int64]$Matches[1] -ge $n) -and ([int64]$Matches[1] -le ($n + 20))) ('{0}; the node counts {1}' -f $a.Note, $n)
    }
    [void](Wait-Until { foreach ($h in 1..3) { foreach ($o in 1..3) { if (($h -ne $o) -and ((Get-CopyLength $h $o) -lt ((Get-Metric $o 'sentinel_audit_entries') - 5))) { return $false } } }; return $true } 60)
    $bad = @(Test-Copies)
    Check 'every copy of another node''s log is archived too, and verifies' ($bad.Count -eq 0) ($bad -join '; ')
    $problems = @(1..3 | ForEach-Object { Get-Metric $_ 'sentinel_audit_archive_problem'; Get-Metric $_ 'sentinel_audit_replica_problems'; Get-Metric $_ 'sentinel_audit_anchor_mismatch' })
    Check 'no node reports a problem with its log, its archive or a copy' (@($problems | Where-Object { $_ -ne 0 }).Count -eq 0) ($problems -join ' ')

    # A log is lost with its archive, and put back from another node's copy with its archive.
    $f = Pick-Follower (Wait-ForLeader)
    $o = @(1..3 | Where-Object { $_ -ne $f })[0]
    $af = $script:Nodes[$f].Audit
    $caught = Wait-Until { (Get-CopyLength $o $f) -ge (Get-Metric $f 'sentinel_audit_entries') } 20
    Stop-NodeHard $f
    Move-Item -LiteralPath $af -Destination ($af + '.lost')
    Move-Item -LiteralPath ($af + '.archive') -Destination ($af + '.lost.archive')
    $copy = P ($script:Nodes[$o].Audit + '.replicas') ('node-{0}.jsonl' -f $f)
    Copy-Item -LiteralPath $copy -Destination $af
    Copy-Item -LiteralPath ($copy + '.archive') -Destination ($af + '.archive') -Recurse
    Start-Node $f
    [void](Wait-Until { $null -ne (Get-NodeStatus $f) } 30)
    [void](Unseal-Node $f)
    $a = Test-AuditChain $f
    $j = Get-Json $f '/sys/audit-anchors'
    Check "node $f goes on with its log put back from node $o's copy, and it matches its anchor" ($caught -and $a.Ok -and ($null -ne $j) -and ($null -eq $j.mismatch)) $a.Note

    # Something changed in an archived part; then the part is gone.
    $part = @(Get-ChildItem -LiteralPath ($af + '.archive') -Filter '*.jsonl.gz' | Sort-Object Name)[1].FullName
    foreach ($what in 'changed', 'missing') {
        Stop-NodeHard $f
        $bytes = [IO.File]::ReadAllBytes($part)
        if ($what -eq 'changed') {
            $edited = [byte[]]$bytes.Clone(); $k = [int]($edited.Length / 2); $edited[$k] = $edited[$k] -bxor 1
            [IO.File]::WriteAllBytes($part, $edited)
        } else { Remove-Item -LiteralPath $part }
        Start-Node $f
        $up = Wait-Until { $null -ne (Get-NodeStatus $f) } 30
        [void](Unseal-Node $f)
        $seen = Wait-Until { (Get-ReadyDetail $f) -match 'archived part of the audit log does not verify' } 30
        $gauge = Get-Metric $f 'sentinel_audit_archive_problem'
        $v = Invoke-Native $script:Cli @('verify', $af, '--allow-torn-tail')
        Check "with an archived part $what, node $f starts, is not ready and says why; verify fails too" ($up -and $seen -and ($gauge -eq 1) -and ($v.Code -ne 0)) ($v.Out + $v.Err).Trim()
        Stop-NodeHard $f
        [IO.File]::WriteAllBytes($part, $bytes)
    }
    Ensure-ClusterReady
    Check 'with the part back, the node is ready again' ((Wait-Until { (Get-Ready $f) -eq 200 } 20) -and ((Get-Metric $f 'sentinel_audit_archive_problem') -eq 0))
    foreach ($i in 1..3) { Stop-NodeHard $i }
    Ensure-ClusterReady
    foreach ($i in 1..3) {
        $bad = @($load.Check($urls[$i - 1], 60))
        Check "node $i holds the result of every acknowledged write and delete after a cold restart" ($bad.Count -eq 0) (($bad | Select-Object -First 3) -join '; ')
    }
}

# Reads secrets as fast as it can. Returns how many were handed out before the first refusal.
function Read-Burst([int]$i, [string[]]$Keys) {
    $got = 0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    foreach ($k in $Keys) {
        $r = Invoke-Sentinel $i 'GET' "/secrets/$k" 'app-reader' $null 'application/octet-stream' 4000
        if ($r.Status -ne 200) { break }
        $got++
    }
    return @{ Got = $got; Ms = $sw.ElapsedMilliseconds }
}

function Scenario-Burst {
    Section 'burst: a thief reads everything from a node that has only just started'
    foreach ($i in 1..3) {
        Stop-NodeHard $i
        $cfg = P $script:Nodes[$i].Dir '.env.toml'
        Write-Utf8NoBom $cfg ([IO.File]::ReadAllText($cfg).Replace('anomaly_min_burst = 100000', 'anomaly_min_burst = 10'))
    }
    Ensure-ClusterReady
    $keys = @(1..100 | ForEach-Object { "burst-$_" })
    $written = 0
    foreach ($k in $keys) { if (Put-SecretRetry $k "value-$k") { $written++ } }
    Check '100 secrets written; writes never count towards the auto-seal' (($written -eq 100) -and ((Get-Sealed 1) -eq 0)) "$written written"

    # Once on the leader and once on a follower, each time the first reads since the start.
    foreach ($who in 'leader', 'follower') {
        foreach ($i in 1..3) { Stop-NodeHard $i }
        Ensure-ClusterReady
        $l = Wait-ForLeader
        $target = $(if ($who -eq 'leader') { $l } else { Pick-Follower $l })
        $b = Read-Burst $target $keys
        # 10 in one second. A burst that crosses into the next second can get a few more.
        Check "right after a restart, the $who hands out few secrets, not all" ($b.Got -le 25) "$($b.Got) of 100 in $($b.Ms) ms"
        $all = Wait-Until { ((Get-Sealed 1) -eq 1) -and ((Get-Sealed 2) -eq 1) -and ((Get-Sealed 3) -eq 1) } 15
        Check "and every node seals itself" $all
    }

    foreach ($i in 1..3) { Stop-NodeHard $i }
    Ensure-ClusterReady
    $ok = 0
    foreach ($k in $keys[0..19]) {
        $r = Invoke-Sentinel 1 'GET' "/secrets/$k" 'app-reader' $null 'application/octet-stream' 4000
        if (($r.Status -eq 200) -and ([string]$r.Body -eq "value-$k")) { $ok++ }
        Start-Sleep -Milliseconds 250
    }
    Check 'ordinary reads right after a restart are all served' (($ok -eq 20) -and ((Get-Sealed 1) -eq 0)) "$ok of 20, four a second"
}

function Scenario-Upgrade {
    Section 'upgrade: from an earlier release to this one, node by node, while clients write'
    Ensure-ClusterReady
    foreach ($b in $script:Bin, $script:NewBin) {
        $exe = P $b ('sentinel-node' + $script:ExeSuffix)
        Log ('  {0}  sha256 {1}' -f $exe, (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.Substring(0, 12).ToLower())
    }
    $old = $script:Bin; $new = $script:NewBin
    # A node that has archived entries cannot go back to a version from before phase 63, so not until that is over. The old
    # versions ignore the setting.
    Set-ArchiveEntries 0
    $urls = @(1..3 | ForEach-Object { 'https://127.0.0.1:{0}' -f $script:Nodes[$_].Port })
    $load = New-Object SentinelLoad -ArgumentList $urls, (P $script:PkiDir 'app-writer.pfx'), (P $script:PkiDir 'app-reader.pfx'), $script:PfxPass
    $load.Start(6)
    $gaps = @()
    try {
        Start-Sleep -Seconds 5
        $first = Pick-Follower (Wait-ForLeader)
        $snaps = Switch-NodeVersion $first $new 'the new version' $load
        $gaps += $load.TakeLongestGap()
        $l = Wait-ForLeader
        if ($l -eq $first) { Log "node $first became the leader meanwhile; not taking it back to the old version" }
        else {
            $snaps += Switch-NodeVersion $first $old 'the old version again' $load
            $gaps += $load.TakeLongestGap()
            Set-ArchiveEntries 1000
            $snaps += Switch-NodeVersion $first $new 'the new version after that' $load
            $gaps += $load.TakeLongestGap()
        }
        # The leader next, unless the new node leads by now.
        $second = Wait-ForLeader
        if ($second -eq $first) { $second = Pick-Follower $first }
        $last = @(1..3 | Where-Object { ($_ -ne $first) -and ($_ -ne $second) })[0]
        $snaps += Switch-NodeVersion $second $new 'the new version' $load
        $gaps += $load.TakeLongestGap()
        # An old node must also follow a new leader, and take a snapshot from it: freeze it until that leader no longer has
        # the entries it needs. (Not for a fixed time: how fast the log moves depends on the machine, and on how long the
        # clients wait for the frozen node.)
        $before = Get-Metric $last 'sentinel_raft_snapshots_installed_total'
        $has = Read-AppliedIndex $last
        Suspend-Node $last
        $moved = Wait-Until { (Find-Leader) -ne 0 } 30
        $trimmed = $moved -and (Wait-Until { Test-LogTrimmedPast ($has + 50) } 90)
        Resume-Node $last
        if (-not $moved) { throw 'the two new nodes elected no leader' }
        if (-not $trimmed) { throw "the new leader did not trim its log past index $($has + 50) within 90 s" }
        $goal = Get-ReferenceIndex $last
        $ok = Wait-Until { $a = Get-AppliedIndex $last; ($null -ne $a) -and ($a -ge $goal) -and ((Find-Leader) -ne $last) } 60
        $got = (Get-Metric $last 'sentinel_raft_snapshots_installed_total') - $before
        Check "node $last, still the old version, catches up from a leader of the new one by snapshot" ($ok -and ($got -ge 1)) "leader: node $(Find-Leader); $got snapshot(s) installed"
        $gaps += $load.TakeLongestGap()
        $snaps += Switch-NodeVersion $last $new 'the new version' $load
        $gaps += $load.TakeLongestGap()
        $script:Cli = P $new ('sentinel-cli' + $script:ExeSuffix)
        Check 'snapshots were exchanged on the way' ($snaps -ge 1) "$snaps installed"
    } finally { $load.Stop() }
    Log ('load: {0} writes, {1} deletes, {2} consistent reads; failed attempts, all repeated: {3}' -f $load.Acked, $load.Deleted, $load.Reads, $load.Failures())
    Check 'every write was acknowledged in the end' ($load.Unfinished -eq 0) "$($load.Unfinished) were not"
    Check 'no consistent read missed an acknowledged write' (($load.Reads -gt 0) -and ($load.Wrong.Count -eq 0)) (($load.Wrong | Select-Object -First 3) -join '; ')
    $worst = ($gaps | Measure-Object -Maximum).Maximum / 1000
    Check 'the cluster never went more than 10 s without taking a write' ($worst -le 10) ('longest pause at each step, in seconds: ' + (($gaps | ForEach-Object { '{0:N1}' -f ($_ / 1000) }) -join ', '))
    foreach ($i in 1..3) {
        $bad = @($load.Check($urls[$i - 1], 60))
        Check "node $i holds the result of every acknowledged write and delete" ($bad.Count -eq 0) ("$($bad.Count) wrong " + (($bad | Select-Object -First 3) -join '; '))
    }
    $archived = @(1..3 | ForEach-Object { Get-Metric $_ 'sentinel_audit_archived_entries' })
    $problems = @(1..3 | ForEach-Object { Get-Metric $_ 'sentinel_audit_archive_problem'; Get-Metric $_ 'sentinel_audit_replica_problems' })
    Check 'every node has archived old audit entries, also those the old version wrote, and all copies are in order' (($archived -notcontains $null) -and (($archived | Measure-Object -Minimum).Minimum -ge 1000) -and (@($problems | Where-Object { $_ -ne 0 }).Count -eq 0)) ('archived: ' + ($archived -join ', '))
    $odd = @(1..3 | Where-Object { (Get-WholeAuditText $_) -match 'undecodable' })
    Check 'no node met a command it could not decode' ($odd.Count -eq 0) ($odd -join ', ')

    # What phase 60 adds has to work in a cluster that began without it.
    $l = Wait-ForLeader
    $v = Pick-Follower $l
    Stop-NodeHard $v; Clear-NodeData $v; Start-Node $v
    $named = Wait-Until { (Invoke-Members (Wait-ForLeader) @('list')).Out -match "NOT COUNTED, lost their data directory: $v" } 30
    Check 'a node that loses its data after the upgrade is recognized' $named
}

# What one node uses right now: its process and its files. Audit logs (its own and its copies of the others') are counted
# apart, because they are the one thing that is meant to grow.
function Get-NodeUsage([int]$i) {
    $n = $script:Nodes[$i]
    $u = [ordered]@{ PrivateMB = $null; Handles = $null; Threads = $null; StateMB = 0.0; AuditMB = 0.0; LogMB = 0.0 }
    if (Test-Alive $i) {
        $n.Proc.Refresh()
        $u.PrivateMB = [math]::Round($n.Proc.PrivateMemorySize64 / 1MB, 2)
        # On Linux that figure includes address space reserved for thread stacks and never touched.
        if ((-not $script:IsWin) -and ((Read-SharedText "/proc/$($n.Proc.Id)/status") -match 'RssAnon:\s+(\d+) kB')) { $u.PrivateMB = [math]::Round([double]$Matches[1] / 1024, 2) }
        $u.Handles = $n.Proc.HandleCount
        $u.Threads = $n.Proc.Threads.Count
    }
    foreach ($f in (Get-ChildItem -LiteralPath $n.Dir -Recurse -File -ErrorAction SilentlyContinue)) {
        $rel = $f.FullName.Substring($n.Dir.Length)
        # The size a directory lists can be stale for a file that is open; asking the file itself is not.
        try { $len = (New-Object IO.FileInfo $f.FullName).Length } catch { continue }
        if ($f.Name -match '^(out|err)-\d+\.log$') { $u.LogMB += $len / 1MB }
        elseif ($rel -match 'audit') { $u.AuditMB += $len / 1MB }
        else { $u.StateMB += $len / 1MB }
    }
    foreach ($k in 'StateMB', 'AuditMB', 'LogMB') { $u[$k] = [math]::Round($u[$k], 2) }
    return $u
}

function Get-Median($Values) {
    $v = @($Values | Where-Object { $null -ne $_ } | Sort-Object)
    if ($v.Count -eq 0) { return $null }
    return [double]$v[[int][math]::Floor(($v.Count - 1) / 2)]
}

# How much a measurement grew over a run, leaving out its first fifth, which is for caches to fill: the median of the slopes
# between all pairs of samples (Theil-Sen), so that neither a few odd samples nor where the run ends decides it. Growth is a
# failure when it is more than both the given share of where it began and the given amount.
function Check-NoGrowth([string]$What, $Seconds, $Values, [double]$Share, [double]$Amount, [string]$Unit) {
    $x = @($Seconds); $y = @($Values)
    $at = New-Object 'System.Collections.Generic.List[double]'
    $v = New-Object 'System.Collections.Generic.List[double]'
    for ($i = [int][math]::Floor($y.Count / 5); $i -lt $y.Count; $i++) {
        if ($null -ne $y[$i]) { $at.Add([double]$x[$i]); $v.Add([double]$y[$i]) }
    }
    if ($v.Count -lt 5) { Check "no steady growth: $What" $false 'not measured'; return }
    $grew = [SentinelSoak]::Slope($at.ToArray(), $v.ToArray()) * ($at[$at.Count - 1] - $at[0])
    $from = Get-Median $v.GetRange(0, [math]::Max(3, [int][math]::Floor($v.Count / 5)))
    $ok = $grew -le [math]::Max($Amount, $from * $Share)
    Check "no steady growth: $What" $ok ('from {0:N1} {2}, trend over the rest of the run {1:+0.0;-0.0;0.0} {2}' -f $from, $grew, $Unit).Replace('  ', ' ')
}

# What is wrong with a node's own archive or with its copies of the other logs, as it reports it. A copy that cannot be
# written is left out: the soak scenario does that on purpose.
function Get-AuditTrouble([int]$i) {
    $out = @()
    $j = Get-Json $i '/sys/audit-replicas'
    if ($null -ne $j) {
        foreach ($c in @($j.copies)) {
            if (($null -ne $c.problem) -and ($c.problem -notmatch 'cannot write this node''s copy')) { $out += ('node {0}, copy of node {1}: {2}' -f $i, $c.node, $c.problem) }
        }
    }
    if ((Get-Metric $i 'sentinel_audit_archive_problem') -eq 1) { $out += "node ${i}: its own archive" }
    return $out
}

# Files that only two threads compressing the same part leave behind: a part is compressed into a .tmp file, which gets its
# name before the uncompressed part is deleted. So one without that part belongs to a thread that came too late. The archive
# can be whole all the same, which is why this is looked for (v0.2.5 did it).
function Get-StrayParts([string]$Parts) {
    $files = @(Get-ChildItem -LiteralPath $Parts -Filter '*.jsonl.gz.tmp' -ErrorAction SilentlyContinue)
    return @($files | Where-Object { (-not (Test-Path -LiteralPath ($_.FullName -replace '\.gz\.tmp$', ''))) -and (Test-Path -LiteralPath $_.FullName) } | ForEach-Object { $_.FullName })
}

# Node $h loses its copy of node $o's log and has to make it again, which closes one part after another, faster than they are
# compressed. In the middle of that either the copy cannot be written for some seconds, so that the node reads it again every
# round, or the node is killed. Returns whether parts were waiting to be compressed at that moment.
function Start-Remake([int]$h, [int]$o, [bool]$Kill) {
    $copy = P ($script:Nodes[$h].Audit + '.replicas') ('node-{0}.jsonl' -f $o)
    $parts = $copy + '.archive'
    Stop-NodeHard $h
    foreach ($f in $copy, $parts) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Recurse -Force } }
    Start-Node $h
    $r = @{ Back = $false; Waiting = 0; Reread = $false }
    $r.Back = (Wait-Until { $null -ne (Get-NodeStatus $h) } 60) -and (Unseal-Node $h)
    $waiting = { @(Get-ChildItem -LiteralPath $parts -Filter '*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d+\.jsonl$' }).Count }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (($sw.Elapsed.TotalSeconds -lt 30) -and ((& $waiting) -lt 2)) { Start-Sleep -Milliseconds 50 }
    $r.Waiting = & $waiting
    if ($Kill) {
        Stop-NodeHard $h
        Start-Node $h
        $r.Back = $r.Back -and (Wait-Until { $null -ne (Get-NodeStatus $h) } 60) -and (Unseal-Node $h)
        return $r
    }
    $sw.Restart()
    while ($sw.Elapsed.TotalSeconds -lt 7) {
        # Again and again: a file closed meanwhile has a successor that can be written.
        try { (New-Object IO.FileInfo $copy).IsReadOnly = $true } catch { }
        if (-not $r.Reread) {
            $c = @((Get-Json $h '/sys/audit-replicas').copies) | Where-Object { $_.node -eq $o }
            $r.Reread = ($null -ne $c) -and ($c.problem -match 'cannot write this node''s copy')
        }
        Start-Sleep -Milliseconds 100
    }
    # The one that was made read-only may have been closed since.
    foreach ($f in @($copy) + @(Get-ChildItem -LiteralPath $parts -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
        try { (New-Object IO.FileInfo $f).IsReadOnly = $false } catch { }
    }
    return $r
}

function Scenario-Soak {
    Section "soak: $SoakMinutes minutes of steady load with random kills and pauses, watching what every node uses"
    Ensure-ClusterReady
    Log "random seed for the fault schedule: $script:SeedValue"
    $rng = New-Object System.Random $script:SeedValue
    $csv = P $script:Run 'soak.csv'
    $stopFile = P $script:Run 'stop'
    Log "samples: $csv; to end early: create $stopFile"
    # Keep Windows from going to sleep while this runs (undone when this thread ends, or below).
    if ($script:IsWin) { [void][SentinelProc]::SetThreadExecutionState([uint32]2147483649) }
    $urls = @(1..3 | ForEach-Object { 'https://127.0.0.1:{0}' -f $script:Nodes[$_].Port })
    $load = New-Object SentinelSoak -ArgumentList $urls, (P $script:PkiDir 'app-writer.pfx'), (P $script:PkiDir 'app-reader.pfx'), $script:PfxPass
    $rows = New-Object System.Collections.ArrayList
    $down = $null; $kills = 0; $pauses = 0; $failedBack = @(); $worstGap = 0.0
    $remakes = 0; $reread = 0; $midway = 0; $notRemade = @(); $trouble = @(); $stray = @(); $nextRemake = $SoakRemakeMinutes * 60
    $backTimes = New-Object System.Collections.ArrayList
    $first = $script:Nodes[1].Proc.Id
    $sampleSec = 15.0
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $nextFault = 30.0; $nextSample = $sampleSec; $nextNote = 0.0
    $total = $SoakMinutes * 60.0
    $load.Start($SoakWorkers, $SoakPauseMs)
    try {
        while ($sw.Elapsed.TotalSeconds -lt $total) {
            $t = $sw.Elapsed.TotalSeconds
            if (Test-Path -LiteralPath $stopFile) { Log ('  stopped early, after {0:N1} minutes' -f ($t / 60)); break }
            if (($null -eq $down) -and ($t -ge $nextRemake)) {
                $v = $rng.Next(2, 4); $o = @(1..3 | Where-Object { $_ -ne $v })[$rng.Next(0, 2)]
                if ($script:LeaderHint -eq $v) { $script:LeaderHint = 0 }
                $r = Start-Remake $v $o (($remakes % 3) -eq 2)
                $remakes++
                if ($r.Waiting -gt 0) { $midway++ }
                if ($r.Reread) { $reread++ }
                if (-not $r.Back) { $failedBack += ('node {0} at {1:N0} s' -f $v, $t) }
                $down = @{ Kind = 'remake'; Node = $v; Of = $o; End = $t; GiveUp = $sw.Elapsed.TotalSeconds + 900 }
            }
            elseif (($null -ne $down) -and ($down.Kind -eq 'remake')) {
                $v = $down.Node; $o = $down.Of
                $length = Get-Metric $down.Of 'sentinel_audit_entries'
                if (($null -ne $length) -and ((Get-CopyLength $down.Node $down.Of) -ge ($length - 200))) { $down = $null }
                elseif ($t -ge $down.GiveUp) { $notRemade += ('node {0} of node {1} at {2:N0} s' -f $down.Node, $down.Of, $t); $down = $null }
                if ($null -eq $down) {
                    # Now: the next loss of this copy takes the traces with it.
                    $stray += @(Get-StrayParts (P ($script:Nodes[$v].Audit + '.replicas') ('node-{0}.jsonl.archive' -f $o)) | Where-Object { $stray -notcontains $_ })
                    $nextRemake = $sw.Elapsed.TotalSeconds + $SoakRemakeMinutes * 60
                    $nextFault = $sw.Elapsed.TotalSeconds + 15.0
                }
            }
            elseif (($null -eq $down) -and ($t -ge $nextFault)) {
                if ($rng.Next(0, 3) -lt 2) {
                    $v = $rng.Next(2, 4)
                    Stop-NodeHard $v; $kills++
                    # Mostly short, sometimes long enough to need a snapshot afterwards.
                    $for = if ($rng.Next(0, 4) -eq 0) { 60.0 } else { 2.0 + 10.0 * $rng.NextDouble() }
                    $down = @{ Kind = 'kill'; Node = $v; End = $t + $for }
                }
                else {
                    $v = $rng.Next(1, 4)
                    Suspend-Node $v; $pauses++
                    $down = @{ Kind = 'pause'; Node = $v; End = $t + 3.0 + 9.0 * $rng.NextDouble() }
                }
                if ($script:LeaderHint -eq $v) { $script:LeaderHint = 0 }
            }
            elseif (($null -ne $down) -and ($t -ge $down.End)) {
                $v = $down.Node
                if ($down.Kind -eq 'pause') { Resume-Node $v }
                else {
                    $b = [Diagnostics.Stopwatch]::StartNew()
                    Start-Node $v
                    $ok = Wait-Until { $null -ne (Get-NodeStatus $v) } 60
                    if ($ok) { [void]$backTimes.Add($b.Elapsed.TotalSeconds); $ok = Unseal-Node $v }
                    if (-not $ok) { $failedBack += ('node {0} at {1:N0} s' -f $v, $t) }
                }
                $down = $null
                $nextFault = $sw.Elapsed.TotalSeconds + 15.0 + 45.0 * $rng.NextDouble()
            }
            if ($sw.Elapsed.TotalSeconds -ge $nextSample) {
                $nextSample = $sw.Elapsed.TotalSeconds + $sampleSec
                $l = $load.Take()
                $worstGap = [math]::Max($worstGap, $l[5])
                $row = [ordered]@{ Seconds = [int]$sw.Elapsed.TotalSeconds; Fault = $(if ($null -eq $down) { '' } else { '{0} {1}' -f $down.Kind, $down.Node })
                    Writes = [int]$l[0]; Reads = [int]$l[1]; WriteMs = [math]::Round($l[2], 1); WriteMs95 = [math]::Round($l[3], 1); ReadMs = [math]::Round($l[4], 1); GapMs = [int]$l[5] }
                foreach ($i in 1..3) { $u = Get-NodeUsage $i; foreach ($k in $u.Keys) { $row["N$i$k"] = $u[$k] } }
                $row['N1AuditEntries'] = $(if (Test-Reachable 1) { Get-Metric 1 'sentinel_audit_entries' } else { $null })
                # The dashboard checks the audit chain, so its page can become slower as the log grows.
                $dash = $null
                if (Test-Reachable 1) {
                    $b = [Diagnostics.Stopwatch]::StartNew()
                    if ((Invoke-Sentinel 1 'GET' '/api/status').Status -eq 200) { $dash = [math]::Round($b.Elapsed.TotalMilliseconds, 1) }
                }
                $row['N1DashboardMs'] = $dash
                foreach ($i in 1..3) {
                    if (Test-Reachable $i) { foreach ($x in @(Get-AuditTrouble $i)) { if ($trouble -notcontains $x) { $trouble += $x; Log ('  {0:N1} min  {1}' -f $sw.Elapsed.TotalMinutes, $x) 'Red' } } }
                }
                $o = [pscustomobject]$row
                [void]$rows.Add($o)
                $o | Export-Csv -LiteralPath $csv -NoTypeInformation -Append -Encoding ASCII -WarningAction SilentlyContinue
                $free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($script:Run))).AvailableFreeSpace / 1GB
                if ($free -lt 1.0) { Check 'the disk has room for the run' $false ('{0:N1} GB left after {1:N0} minutes' -f $free, ($sw.Elapsed.TotalMinutes)); break }
                if ($sw.Elapsed.TotalSeconds -ge $nextNote) {
                    $nextNote = $sw.Elapsed.TotalSeconds + [math]::Max(60.0, $total / 40)
                    Log ('  {0,6:N1} min  node 1: {1,6:N1} MB, {2} handles, {3} audit entries | state {4:N1} MB, audit {5:N1} MB | write {6:N0} ms, read {7:N0} ms, dashboard {8:N0} ms | {9} kills, {10} pauses, {11} copies made again' -f
                        $sw.Elapsed.TotalMinutes, $o.N1PrivateMB, $o.N1Handles, $o.N1AuditEntries, $o.N1StateMB, $o.N1AuditMB, $o.WriteMs, $o.ReadMs, $o.N1DashboardMs, $kills, $pauses, $remakes)
                }
            }
            Start-Sleep -Milliseconds 500
        }
        if (($null -ne $down) -and ($down.Kind -eq 'pause')) { Resume-Node $down.Node }
        Ensure-ClusterReady
    }
    finally {
        $load.Stop()
        if ($script:IsWin) { [void][SentinelProc]::SetThreadExecutionState([uint32]2147483648) }
    }
    $hours = $sw.Elapsed.TotalHours
    Log ('load: {0} writes and deletes, {1} reads ({2} of them consistent), {3} attempts without a clear answer; {4} kills, {5} pauses' -f $load.Writes, $load.Reads, $load.Consistent, $load.Retries, $kills, $pauses)

    Check 'every write was acknowledged in the end' (($load.Writes -gt 0) -and ($load.Unfinished -eq 0)) "$($load.Unfinished) were not"
    Check 'no consistent read missed an acknowledged write' (($load.Consistent -gt 0) -and ($load.Wrong -eq 0)) (($load.WrongSample) -join '; ')
    Check 'every killed node came back and was unsealed' ($failedBack.Count -eq 0) ($failedBack -join '; ')
    Check 'the cluster never went more than 15 s without taking a write' ($worstGap -le 15000) ('longest: {0:N1} s' -f ($worstGap / 1000))
    Check 'node 1 ran from the beginning to the end' ((Test-Alive 1) -and ($script:Nodes[1].Proc.Id -eq $first))
    foreach ($i in 1..3) {
        $bad = @($load.Check($urls[$i - 1], 60))
        Check "node $i holds the result of every acknowledged write and delete" ($bad.Count -eq 0) ("$($load.KeyCount) keys, $($bad.Count) wrong " + (($bad | Select-Object -First 3) -join '; '))
    }

    [void](Wait-Until { foreach ($h in 1..3) { foreach ($o in 1..3) { if (($h -ne $o) -and ((Get-CopyLength $h $o) -lt ((Get-Metric $o 'sentinel_audit_entries') - 5))) { return $false } } }; return $true } 600)
    foreach ($i in 1..3) { $trouble += @(Get-AuditTrouble $i | Where-Object { $trouble -notcontains $_ }) }
    Check 'no node reported a problem with its archive or a copy' ($trouble.Count -eq 0) (($trouble | Select-Object -First 5) -join '; ')
    foreach ($i in 1..3) {
        $n = Get-Metric $i 'sentinel_audit_entries'
        $a = Test-AuditChain $i
        Check "node $i's log is one chain from its first entry to its last" ($a.Ok -and ($a.Note -match '(\d+) entries') -and ([int64]$Matches[1] -ge $n)) ('{0}; {1} of them archived' -f $a.Note, (Get-Metric $i 'sentinel_audit_archived_entries'))
    }
    $bad = @(Test-Copies)
    Check 'every copy of another node''s log is archived too, and verifies' ($bad.Count -eq 0) ($bad -join '; ')
    foreach ($i in 1..3) {
        $dirs = @($script:Nodes[$i].Audit + '.archive') + @(1..3 | Where-Object { $_ -ne $i } | ForEach-Object { P ($script:Nodes[$i].Audit + '.replicas') ('node-{0}.jsonl.archive' -f $_) })
        foreach ($d in $dirs) { $stray += @(Get-StrayParts $d | Where-Object { $stray -notcontains $_ }) }
    }
    Check 'no part was ever compressed by two threads at once' ($stray.Count -eq 0) ('{0} files left behind {1}' -f $stray.Count, (($stray | Select-Object -First 3) -join '; '))
    # Also one that was in order again a round later. (Windows refuses to delete a file that was made read-only here.)
    $said = @(1..3 | ForEach-Object { Get-ChildItem -LiteralPath $script:Nodes[$_].Dir -Filter 'out-*.log' } | Select-String -SimpleMatch 'copy cannot be used' | Where-Object { $_.Line -notmatch 'os error 5\)' })
    Check 'no node ever found a copy it could not use' ($said.Count -eq 0) ('{0} times {1}' -f $said.Count, $(if ($said.Count -gt 0) { $said[0].Line } else { '' }))
    if ($remakes -gt 0) {
        Check 'every copy that was lost was made again' ($notRemade.Count -eq 0) ('{0} times; not: {1}' -f $remakes, ($notRemade -join '; '))
        # Without this the run says nothing about the fault of v0.2.5.
        Check 'copies were read again, or their node killed, while parts of them were waiting to be compressed' (($midway -gt 0) -and ($reread -gt 0)) ("parts waiting $midway times, copy read again $reread times, of $remakes")
    }

    $calm = @($rows | Where-Object { $_.Fault -eq '' })
    if ($calm.Count -lt 24) { Log "only $($calm.Count) samples without a fault: too few to judge growth, which takes about 10 minutes" 'Yellow' }
    else {
        $t = @($rows | ForEach-Object { $_.Seconds }); $tc = @($calm | ForEach-Object { $_.Seconds })
        # Memory a node has freed but its allocator keeps still counts here, and creeps up for hours before it levels off.
        Check-NoGrowth "node 1's memory" $t @($rows | ForEach-Object { $_.N1PrivateMB }) 0.25 3 'MB'
        # A node that wakes up to a backlog starts more threads for disk work, dozens at once, and keeps them for as long as
        # they get something to do now and then (a handle each). That is not a leak; one that goes on is far more after hours.
        Check-NoGrowth "node 1's open handles" $t @($rows | ForEach-Object { $_.N1Handles }) 0.2 100 ''
        Check-NoGrowth "node 1's threads" $t @($rows | ForEach-Object { $_.N1Threads }) 0.2 80 ''
        foreach ($i in 1..3) { Check-NoGrowth "node $i's database and Raft files" $t @($rows | ForEach-Object { $_."N${i}StateMB" }) 0.25 6 'MB' }
        Check-NoGrowth 'the time a write takes' $tc @($calm | ForEach-Object { $_.WriteMs }) 0.5 15 'ms'
        Check-NoGrowth 'the time a read takes' $tc @($calm | ForEach-Object { $_.ReadMs }) 0.5 15 'ms'
        Check-NoGrowth 'the time the dashboard takes' $tc @($calm | ForEach-Object { $_.N1DashboardMs }) 0.5 25 'ms'
    }
    # Not a check: it depends on how much is in the live audit log, which a node verifies before it answers.
    if ($backTimes.Count -ge 6) {
        $k = [math]::Max(3, [int][math]::Floor($backTimes.Count / 5))
        Log ('a killed node answered again after {0:N1} s at the beginning and {1:N1} s at the end: it verifies the part of its audit log that is not archived first' -f
            (Get-Median $backTimes.GetRange(0, $k)), (Get-Median $backTimes.GetRange($backTimes.Count - $k, $k)))
    }
    if ($rows.Count -gt 1) {
        $a = $rows[0]; $z = $rows[$rows.Count - 1]
        Log ('growing by design, on node 1: audit logs {0:N0} MB a day at this load (its own and its copies of two others), its log file {1:N0} MB a day, nearly all of it lines about this test''s own probes for a listening node' -f
            (($z.N1AuditMB - $a.N1AuditMB) / $hours * 24), (($z.N1LogMB - $a.N1LogMB) / $hours * 24))
    }

    Log 'cold restart: killing all three nodes, then starting them from disk'
    foreach ($i in 1..3) { Stop-NodeHard $i }
    $b = [Diagnostics.Stopwatch]::StartNew()
    Ensure-ClusterReady
    Log ('  back and unsealed after {0:N1} s' -f $b.Elapsed.TotalSeconds)
    foreach ($i in 1..3) {
        $bad = @($load.Check($urls[$i - 1], 60))
        Check "node $i still holds it all after a cold restart" ($bad.Count -eq 0) (($bad | Select-Object -First 3) -join '; ')
    }
}

# ---------------------------------------------------------------- main
$script:SeedValue = $Seed
if (($NodeCount -ne 3) -and ($Scenario -ne 'bench')) { throw '-NodeCount 1 is only for -Scenario bench; the other scenarios need three nodes' }
$script:N = $NodeCount
# Nodes with a config: the members scenario prepares a fourth one that starts with join = true.
$script:AllN = $NodeCount
$script:KmsPort = $BasePort + 50
$script:KmsStarts = 0
$script:Kms = $null
if ($Scenario -eq 'members') { $script:AllN = 4 }
# The other scenarios want snapshots to happen constantly; a benchmark wants the default behaviour of a real node.
$script:SnapshotThreshold = 10
if ($Scenario -eq 'bench') { $script:SnapshotThreshold = 10000 }
if (@('large', 'replace', 'archive', 'soak') -contains $Scenario) { $script:SnapshotThreshold = 1000 }
$script:ArchiveEntries = 100000
if ($Scenario -eq 'archive') { $script:ArchiveEntries = 1000 }
if ($Scenario -eq 'soak') { $script:ArchiveEntries = $SoakArchiveEntries }
if ($script:SeedValue -eq 0) { $script:SeedValue = [Environment]::TickCount }
if ($BinDir -ne '') { $script:Bin = $BinDir }
else { $script:Bin = P (P (Split-Path -Parent $PSScriptRoot) 'target') 'debug' }
# The upgrade scenario sets the cluster up with the old release and moves it to $NewBin.
$script:NewBin = $script:Bin
if ($Scenario -eq 'upgrade') {
    if ($OldBinDir -eq '') { throw '-Scenario upgrade needs -OldBinDir <folder with sentinel-node and sentinel-cli of an earlier release>' }
    $script:Bin = $OldBinDir
}
$base = $WorkDir
if ($base -eq '') { $base = P ([IO.Path]::GetTempPath()) 'sentinel-cluster-test' }
$script:Run = P $base ('run-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:LogFile = $null
$exitCode = 1
try {
    Initialize-Environment
    $script:LogFile = P $script:Run 'harness.log'
    Log ('Sentinel cluster test  ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Log ('PowerShell {0} on {1}' -f $PSVersionTable.PSVersion, [Environment]::OSVersion.VersionString)
    Log ('binaries: ' + $script:Bin)
    foreach ($f in @($script:NodeExe, $script:Cli)) {
        Log ('  {0}  sha256 {1}' -f (Split-Path -Leaf $f), (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.Substring(0, 12).ToLower())
    }
    try {
        Log ('console input encoding: {0} (code page {1}, {2} preamble bytes); output encoding: {3}' -f [Console]::InputEncoding.WebName, [Console]::InputEncoding.CodePage, [Console]::InputEncoding.GetPreamble().Length, [Console]::OutputEncoding.WebName)
    }
    catch { Log ('console encoding: not readable (' + $_.Exception.Message + ')') }
    # First CI run on windows-latest: Windows PowerShell 5.1 reported a UTF-8 console input encoding WITH a 3-byte preamble, and the node rejected
    # the share ("must be the hex encoding"). 5.1 writes a child's redirected stdin through that encoding, so use one without a preamble.
    try {
        [Console]::InputEncoding = (New-Object System.Text.UTF8Encoding($false))
        Log ('console input encoding set to UTF-8 without a byte-order mark: now {0} preamble bytes' -f [Console]::InputEncoding.GetPreamble().Length)
    }
    catch { Log ('could not change the console input encoding (' + $_.Exception.Message + ')') }
    Remove-Item Env:RUST_LOG -ErrorAction SilentlyContinue
    $plan = @($Scenario)
    if ($Scenario -eq 'all') { $plan = @('smoke', 'outside', 'replicas', 'restart', 'pause', 'chaos', 'autounseal') }
    foreach ($s in $plan) {
        try {
            switch ($s) {
                'smoke'   { Scenario-Smoke }
                'outside' { Scenario-Outside }
                'replicas' { Scenario-Replicas }
                'autounseal' { Scenario-AutoUnseal }
                'restart' { Scenario-Restart }
                'pause'   { Scenario-Pause }
                'chaos'   { Scenario-Chaos }
                'bench'   { Scenario-Bench }
                'members' { Scenario-Members }
                'large'   { Scenario-Large }
                'replace' { Scenario-Replace }
                'wiped'   { Scenario-Wiped }
                'upgrade' { Scenario-Upgrade }
                'archive' { Scenario-Archive }
                'burst'   { Scenario-Burst }
                'soak'    { Scenario-Soak }
            }
        } catch {
            Check "scenario $s ran to the end" $false $_.Exception.Message
        }
    }

    Section 'final checks'
    foreach ($i in ($script:Nodes.Keys | Sort-Object)) {
        if (Test-Alive $i) {
            $a = Test-AuditChain $i
            Check "node $i audit hash chain verifies" $a.Ok $a.Note
        }
    }
    $panics = 0
    foreach ($i in ($script:Nodes.Keys | Sort-Object)) { if ((Get-NodeLogText $i) -match 'panicked at') { $panics++ } }
    Check 'no node logged a panic' ($panics -eq 0)
} catch {
    Log ('ABORTED: ' + $_.Exception.Message) 'Red'
    Check 'the harness itself ran' $false $_.Exception.Message
} finally {
    foreach ($i in $script:Nodes.Keys) {
        try { if (Test-Alive $i) { Stop-Process -Id $script:Nodes[$i].Proc.Id -Force } } catch { }
    }
    try { [SentinelHttp]::Cleanup() } catch { }
}

$failed = @($script:Results | Where-Object { -not $_.Ok })
Log ''
Log ('{0} checks, {1} passed, {2} failed' -f $script:Results.Count, ($script:Results.Count - $failed.Count), $failed.Count) $(if ($failed.Count -eq 0) { 'Green' } else { 'Red' })
foreach ($f in $failed) { Log ('  FAILED: ' + $f.Name + '  ' + $f.Detail) 'Red' }
Log ('everything is kept in ' + $script:Run)
if (($script:Results.Count -gt 0) -and ($failed.Count -eq 0)) { exit 0 }
exit 1
