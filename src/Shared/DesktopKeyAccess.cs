using System.Net.Http.Json;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SafeCode.Core;
using Ticket = SafeCode.Core.PublicGatewayTicket;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Hosting;

namespace SafeCode.Desktop;

// Claude receives a device-local bearer. Only SafeCode holds the remote bearer and TLS pin.
internal sealed class DesktopKeyAccess(string dataDirectory, Func<byte[],byte[]> protect,
    Func<byte[],byte[]> unprotect, string? profileDirectory=null,ClientServices? diagnostics=null,
    string? windowsPolicyPath=null, Action<IReadOnlyDictionary<string,DesktopKeyAccess.PolicyChange>,bool>? authorizePolicy=null) : IDisposable
{
    private const string DesktopTurnHeader = "X-SafeCode-Desktop-Turn";
    private const string DesktopStopPath = "/v1/cloudcli/desktop-stop";
    private const int MaxMessagesRequest = 64 * 1024 * 1024;
    private const string DeviceAlreadyBoundMessage="该 Key 已绑定设备。请在原设备停用接入，或联系网关管理员检查绑定状态。";
    private const string UnbindPendingMessage="本机接入已停用，网关尚未确认解绑。请点击「重试解绑」查看结果。";
    private const string GatewayTlsFailure="无法与网关建立 TLS 连接。请核对公网 HTTPS 地址、转发端口和证书。";

    internal sealed record DeviceBinding(string DeviceId,string DeviceProof,string Alias,int Port,string PublicKey);
    internal sealed record DeviceSetup(Ticket Remote,bool Replace,bool UseSaved,DeviceBinding? Existing,SshSession? HostSession=null,bool Switching=false);
    private sealed record Saved(Ticket Remote,string Local,int Port,string Profile,string Previous,JsonNode? Hybrid,bool CreatedMeta=false,
        Dictionary<string,PolicyValue>? WindowsPolicy=null,DeviceBinding? Device=null,bool UnbindPending=false);
    private sealed record Relay(WebApplication App,HttpClient Client,int Port,Func<bool>? HostReady,long StartedAt,RelayConnection Connection) : IAsyncDisposable
    {
        private readonly CancellationTokenSource probeLifetime = new();
        private readonly SemaphoreSlim historyWake = new(0,1);
        private Task? probeTask;
        private Task? historyTask;
        internal volatile bool MissingWebAccount;

        internal void StartProbing(Ticket ticket) => probeTask = MonitorGatewayAsync(ticket, Connection, WakeHistory, probeLifetime.Token);

        internal void StartHistory(Func<CancellationToken,Task> prefetch)
        {
            historyTask = RunHistoryAsync(prefetch,probeLifetime.Token);
            WakeHistory();
        }

        internal void WakeHistory()
        {
            try { historyWake.Release(); }
            catch (Exception error) when (error is SemaphoreFullException or ObjectDisposedException) { }
        }

        private async Task RunHistoryAsync(Func<CancellationToken,Task> prefetch, CancellationToken ct)
        {
            long notBefore = 0;
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    await historyWake.WaitAsync(TimeSpan.FromSeconds(45),ct).ConfigureAwait(false);
                    long wait = notBefore - Environment.TickCount64;
                    if (wait > 0) await Task.Delay(TimeSpan.FromMilliseconds(wait),ct).ConfigureAwait(false);
                    if (!Connection.GatewayConnected) continue;
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(70));
                    try { await prefetch(timeout.Token).ConfigureAwait(false); }
                    catch (Exception error) when (error is HttpRequestException or IOException or UnauthorizedAccessException
                                                   or JsonException or CryptographicException or InvalidOperationException or KeyNotFoundException
                                                   or OperationCanceledException) { }
                    notBefore = Environment.TickCount64 + 10_000;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }

        public async ValueTask DisposeAsync()
        {
            probeLifetime.Cancel();
            try{await App.StopAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);}
            catch(OperationCanceledException){}
            finally
            {
                try{await App.DisposeAsync().ConfigureAwait(false);}
                finally
                {
                    Client.Dispose();
                    if (probeTask != null) await probeTask.ConfigureAwait(false);
                    if (historyTask != null) await historyTask.ConfigureAwait(false);
                    historyWake.Dispose();
                    probeLifetime.Dispose();
                }
            }
        }
    }
    internal sealed record DevicePath(Func<string?> Problem,Func<bool,CancellationToken,Task> Check);
    internal sealed class RelayConnection(DevicePath? device,Func<bool>? hostReady)
    {
        internal string? DeviceProblem=>device?.Problem()??(hostReady?.Invoke()==false?"已授权的本机 SSH 控制通道尚未恢复，请检查 SafeCode 的本机远程控制状态。":null);
        internal async Task CheckDeviceAsync(bool force,CancellationToken ct)
        {
            if(device!=null)await device.Check(force,ct);
            if(DeviceProblem is {} reason)throw new InvalidOperationException(reason);
            if(force)Interlocked.Exchange(ref lastForcedMessageCheck,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        }
        internal bool CanRenewDevice => device != null;
        internal volatile DesktopMenu Menu = new(new Dictionary<string,string>(),null);
        internal volatile bool GatewayConnected;
        private long lastForcedMessageCheck;
        internal Task CheckMessageAsync(CancellationToken ct)
        {
            long age=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()-Interlocked.Read(ref lastForcedMessageCheck);
            return CheckDeviceAsync(age<0 || age>=45000,ct);
        }
    }
    // Publish the picker metadata and hidden routes together, scoped to one authenticated relay.
    internal sealed record DesktopMenu(IReadOnlyDictionary<string,string> UltraRoutes,byte[]? Discovery)
    {
        internal static DesktopMenu Prepare(JsonArray models,bool nativeUltracode)
        {
            var routes=CodexEffortMenu.PrepareNativeModels(models,nativeUltracode);
            if(!models.Any(m=>CodexEffortMenu.IsGptRoute((string)m!["name"]!)))return new(routes,null);

            // Desktop takes labels and effort limits from inferenceModels but looks up the
            // subtitle in discovery by exact Desktop ID. Omit it for Claude's native copy.
            var data=new JsonArray();
            foreach(var model in models)
            {
                var id=(string)model!["name"]!;
                var row=new JsonObject { ["id"]=id,["type"]="model",["display_name"]=(string?)model["labelOverride"]??id };
                if(CodexEffortMenu.IsGptRoute(id))row["description"]="SafecodeAPI";
                data.Add(row);
            }
            return new(routes,JsonSerializer.SerializeToUtf8Bytes(new
            {
                data,has_more=false,first_id=(string)data[0]!["id"]!,last_id=(string)data[^1]!["id"]!
            }));
        }
    }

    internal sealed record ConnectionState(long? StartedAt,bool GatewayConnected,bool MissingWebAccount);
    internal ConnectionState ConnectionStatus
    {
        get
        {
            var active=Volatile.Read(ref relay);
            return new(active?.StartedAt,active?.Connection.GatewayConnected==true,active?.MissingWebAccount==true);
        }
    }
    private readonly SemaphoreSlim gate=new(1);
    private string StatePath=>Path.Combine(dataDirectory,"desktop-key.state");
    private Relay? relay;
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web);
    internal bool Running=>relay!=null;
    internal long? StartedAt=>relay?.StartedAt;
    internal bool ReusesHostControl=>relay?.HostReady!=null;
    internal bool Configured=>File.Exists(StatePath);
    internal const string ManagementLoginRequired = "请通过「服务器模式」登录签发当前 Key 的服务器，再回到 API 接入打开网关管理。";

    internal sealed record ManagementTarget(SshSession Session, Func<bool> IsCurrent);
    internal async Task<ManagementTarget> RequireManagementGatewayAsync(SshSession workspace, WorkspaceSessions sessions, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(28));
        Relay active;
        Ticket ticket;
        await gate.WaitAsync(timeout.Token);
        try
        {
            active = relay ?? throw new InvalidOperationException("请先启用 API Key 接入，再打开网关管理。");
            ticket = Load().Remote;
        }
        finally { gate.Release(); }

        var target = await sessions.FindIssuerAsync(workspace, ticket.Pin, timeout.Token);
        await target.RequirePublicGatewayAsync(timeout.Token);
        await target.RequireIssuedGatewayKeyAsync(ticket, timeout.Token);
        bool IsCurrent() => ReferenceEquals(active, Volatile.Read(ref relay)) && target.IsConnected;
        if (!IsCurrent())
            throw new InvalidOperationException("API Key 接入已变更，请重新打开网关管理。");
        return new(target, IsCurrent);
    }

    internal async Task<KeyBalance> ReadBalanceAsync(CancellationToken ct)
    {
        Ticket remote;
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!Running) throw new InvalidOperationException("API Key 接入尚未启动。");
            remote=Load().Remote;
        }
        finally { gate.Release(); }
        return await FetchBalanceAsync(remote,ct).ConfigureAwait(false);
    }

    private sealed record UsageSnapshot(string Id, string EntryId, IReadOnlyList<KeyModelUsage> Rows);
    private UsageSnapshot? dashboardSnapshot;

    internal async Task<KeyBalance> DashboardBalanceAsync(CancellationToken ct,bool refreshSubscription=false)
    {
        Ticket ticket;
        await gate.WaitAsync(ct);
        try
        {
            if (!Running) throw new InvalidOperationException("API Key 接入尚未启动。");
            ticket = Load().Remote;
        }
        finally { gate.Release(); }

        var balance = await FetchBalanceAsync(ticket,ct,refreshSubscription);
        await gate.WaitAsync(ct);
        try
        {
            if (!Running || Load().Remote != ticket) throw new InvalidOperationException("接入 Key 已切换，请刷新用量。");
            var entries = ReadEntries();
            var index = entries.FindIndex(entry => entry.Remote == ticket);
            var entry = entries[index];
            if (balance.Models == null) { dashboardSnapshot = null; return balance; }
            var hidden = entry.HiddenUsage;
            if (hidden != null && balance.Models.Any(row => hidden.TryGetValue(row.Model, out var old) && !row.SameUsage(old)))
            {
                foreach (var row in balance.Models)
                    if (hidden.TryGetValue(row.Model, out var old) && !row.SameUsage(old)) hidden.Remove(row.Model);
                WriteEntries(entries);
            }
            var visible = balance.Models.Where(row => hidden?.ContainsKey(row.Model) != true).ToArray();
            dashboardSnapshot = new(Guid.NewGuid().ToString("N"), entry.Id, visible);
            return balance with { Models = visible, SnapshotId = dashboardSnapshot.Id };
        }
        finally { gate.Release(); }
    }

    internal async Task<bool> ClearDashboardRowsAsync(string snapshotId, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var snapshot = dashboardSnapshot;
            if (!Running || snapshot == null || snapshot.Id != snapshotId)
                throw new InvalidOperationException("用量已更新，请刷新后重试。");
            var entries = ReadEntries();
            var entry = FindEntry(entries, snapshot.EntryId);
            if (entry.Remote != Load().Remote) throw new InvalidOperationException("接入 Key 已切换，请刷新用量。");
            var hidden = entry.HiddenUsage ?? new Dictionary<string, KeyModelUsage>();
            foreach (var row in snapshot.Rows) hidden[row.Model] = row;
            entries[entries.IndexOf(entry)] = entry with { HiddenUsage = hidden };
            WriteEntries(entries);
            dashboardSnapshot = null;
            return true;
        }
        finally { gate.Release(); }
    }

    private static async Task<KeyBalance> FetchBalanceAsync(Ticket remote,CancellationToken ct,bool refreshSubscription=false)
    {
        using var client=Remote(remote);
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(refreshSubscription ? 22 : 8));
        using var request=new HttpRequestMessage(HttpMethod.Get,"/v1/key/balance");
        if (refreshSubscription) request.Headers.Add("X-SafeCode-Refresh-Subscription","1");
        using var response=await client.SendAsync(request,deadline.Token).ConfigureAwait(false);
        if (response.StatusCode==HttpStatusCode.NotFound)
            throw new InvalidOperationException("请升级 VPS 网关后再查看 Key 余额。");
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new InvalidOperationException("Key 无效或公网网关已停用。");
        response.EnsureSuccessStatusCode();
        using var body=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(deadline.Token).ConfigureAwait(false));
        var value=body.RootElement;
        var remaining=value.GetProperty("remaining_nanos");
        IReadOnlyList<KeyModelUsage>? models=null;
        if(value.TryGetProperty("models",out var rows)&&rows.ValueKind==JsonValueKind.Array)
            models=rows.EnumerateArray().Select(row=>new KeyModelUsage(
                row.GetProperty("model").GetString()??"",
                row.GetProperty("input").GetInt64(),row.GetProperty("output").GetInt64(),
                row.GetProperty("cache_read").GetInt64(),row.GetProperty("cache_write").GetInt64(),
                row.GetProperty("cost_nanos").GetInt64(),row.GetProperty("unpriced_tokens").GetInt64(),
                row.TryGetProperty("generated_images",out var images) && images.ValueKind==JsonValueKind.Number
                    && images.TryGetInt64(out var count) && count>0 ? count : 0)).ToArray();
        var subscription=value.TryGetProperty("subscription",out var plan) && plan.ValueKind==JsonValueKind.Object
            ? plan.Clone() : (JsonElement?)null;
        return new KeyBalance(value.GetProperty("used_nanos").GetInt64(),
                              remaining.ValueKind==JsonValueKind.Null?null:remaining.GetInt64(),models)
            { Subscription=subscription };
    }

    internal sealed record KeyModelUsage(string Model,long Input,long Output,long CacheRead,long CacheWrite,
        long CostNanos,long UnpricedTokens,long GeneratedImages=0)
    {
        internal bool SameUsage(KeyModelUsage other) => Input == other.Input && Output == other.Output &&
            CacheRead == other.CacheRead && CacheWrite == other.CacheWrite && GeneratedImages == other.GeneratedImages;
    }
    internal sealed record KeyBalance(long UsedNanos,long? RemainingNanos,IReadOnlyList<KeyModelUsage>? Models)
    {
        public string? SnapshotId { get; init; }
        public JsonElement? Subscription { get; init; }
        private static string Usd(long nanos)=>"$"+(nanos/1_000_000_000m).ToString("0.00##",System.Globalization.CultureInfo.InvariantCulture);
        public string Used=>"已用 "+Usd(UsedNanos);
        public string Remaining=>RemainingNanos is long amount?"余额 "+Usd(amount):"不限额";
    }
    private string Library(Saved? saved=null)
    {
        if(profileDirectory!=null)return profileDirectory;
        if(OperatingSystem.IsWindows() && saved!=null)
        {
            foreach(var library in WindowsProfileSearchOrder().Select(root=>Path.Combine(root,"configLibrary")))
                if(File.Exists(Path.Combine(library,saved.Profile+".json")))return library;
        }
        return ProfileLibrary();
    }
    internal static string ProfileLibrary()
    {
        if(OperatingSystem.IsMacOS())return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Library/Application Support/Claude-3p/configLibrary");
        return Path.Combine(WindowsProfileSearchOrder().First(),"configLibrary");
    }

    internal static readonly string[] WindowsPackageFamilies =
        ["AnthropicPBC.Claude_fnn82j28hfe8t", "Claude_pzs8sxrjxfjjc"];

    internal static string WindowsUserData(string? family)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(family == null ? local : Path.Combine(local,"Packages",family,"LocalCache","Local"),
            "Claude-3p");
    }

    private static IEnumerable<string> WindowsProfileSearchOrder()
    {
        var installed = WindowsPackageFamilies.Where(IsPackageInstalled).ToArray();
        foreach (var family in installed) yield return WindowsUserData(family);
        yield return WindowsUserData(null);
        // Retain an existing binding when a Store update replaced its package identity.
        foreach (var family in WindowsPackageFamilies.Except(installed)) yield return WindowsUserData(family);
    }

    internal string? WindowsProfileFamily()
    {
        var library = Library(Configured ? Load() : null);
        return WindowsPackageFamilies.FirstOrDefault(family => string.Equals(library,
            Path.Combine(WindowsUserData(family),"configLibrary"),StringComparison.OrdinalIgnoreCase));
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode,ExactSpelling=true)]
    private static extern int GetPackagesByPackageFamily(string packageFamilyName,ref uint count,IntPtr names,
        ref uint bufferLength,IntPtr buffer);

    private static bool IsPackageInstalled(string family)
    {
        uint count=0,length=0;
        int result=GetPackagesByPackageFamily(family,ref count,IntPtr.Zero,ref length,IntPtr.Zero);
        return result==122 && count>0;
    }

    // macOS and Windows MSIX share the native Code switch. On Windows the
    // launcher resolves coexisting installations before refreshing the catalog.
    internal bool UseNativeUltracode { get; set; } = OperatingSystem.IsMacOS() ||
        (OperatingSystem.IsWindows() && WindowsPackageFamilies.Any(IsPackageInstalled));
    // Certificate pinning authenticates the gateway directly; proxy CONNECT tunnels only add a failure point.
    internal static SocketsHttpHandler RemoteHandler(Ticket t)
    {
        var pin=Convert.FromHexString(t.Pin);
        return new SocketsHttpHandler
        {
            AllowAutoRedirect=false, UseCookies=false, UseProxy=false, ConnectTimeout=TimeSpan.FromSeconds(10),
            SslOptions={ RemoteCertificateValidationCallback=(_, cert, _, _) => MatchesPin(pin,cert as X509Certificate2) }
        };
    }
    internal void WakeHistory() => Volatile.Read(ref relay)?.WakeHistory();

    private static async Task MonitorGatewayAsync(Ticket ticket, RelayConnection connection, Action reconnected,CancellationToken ct)
    {
        var endpoint = new Uri(ticket.Url);
        var pin = Convert.FromHexString(ticket.Pin);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            do
            {
                bool wasConnected = connection.GatewayConnected;
                connection.GatewayConnected = await CheckGatewayHandshakeAsync(endpoint, pin, ct).ConfigureAwait(false);
                if (connection.GatewayConnected && !wasConnected) reconnected();
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    internal static async Task<bool> CheckGatewayHandshakeAsync(Uri endpoint, byte[] pin, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(endpoint.DnsSafeHost, endpoint.Port, deadline.Token).ConfigureAwait(false);
            using var tls = new SslStream(tcp.GetStream(), false, (_, certificate, _, _) =>
                MatchesPin(pin, certificate as X509Certificate2));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = endpoint.DnsSafeHost
            }, deadline.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception error) when (error is SocketException or IOException or AuthenticationException ||
                                      error is OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    private static HttpClient Remote(Ticket t)
    {
        var handler=RemoteHandler(t);
        var c=new HttpClient(handler){BaseAddress=new Uri(t.Url),Timeout=TimeSpan.FromMinutes(11),MaxResponseContentBufferSize=1024*1024};
        c.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",t.Key);
        c.DefaultRequestHeaders.Add("X-SafeCode-Platform",OperatingSystem.IsMacOS()?"macos":"windows");
        c.DefaultRequestHeaders.Add("X-SafeCode-Client","safecode-desktop");
        c.DefaultRequestHeaders.AcceptLanguage.ParseAdd("zh-CN");
        return c;
    }

    internal static bool MatchesPin(ReadOnlySpan<byte> pin,System.Security.Cryptography.X509Certificates.X509Certificate2? certificate)
        =>certificate!=null&&DateTime.UtcNow>=certificate.NotBefore.ToUniversalTime()&&
            DateTime.UtcNow<=certificate.NotAfter.ToUniversalTime()&&
            CryptographicOperations.FixedTimeEquals(pin,certificate.GetCertHash(HashAlgorithmName.SHA256));

    internal static async Task<JsonElement> DeviceControlAsync(Ticket ticket,object request,CancellationToken ct)
    {
        using var client=Remote(ticket);
        client.Timeout=TimeSpan.FromSeconds(15);
        return (await RequestDeviceControlAsync(client,request,ct))!.Value;
    }

    private static async Task<JsonElement?> RequestDeviceControlAsync(HttpClient client,object request,CancellationToken ct,bool optional=false)
    {
        using var body=new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(request,Json));
        body.Headers.ContentType=new MediaTypeHeaderValue("application/json");
        using var response=await client.PostAsync("/v1/device-control",body,ct).ConfigureAwait(false);
        if(!response.IsSuccessStatusCode)
        {
            if(response.StatusCode==HttpStatusCode.Unauthorized)
                throw new InvalidOperationException("Key 无效、已过期或已撤销。");
            if(optional&&response.StatusCode==HttpStatusCode.NotFound)return null;
            try
            {
                using var error = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
                if(error.RootElement.ValueKind==JsonValueKind.Object &&
                    error.RootElement.TryGetProperty("error",out var details) && details.ValueKind==JsonValueKind.Object)
                {
                    string? code = details.TryGetProperty("code", out var reason) && reason.ValueKind == JsonValueKind.String
                        ? reason.GetString() : null;
                    if (optional && response.StatusCode == HttpStatusCode.Forbidden &&
                        (code == "device_not_allowed" || (code is null && details.TryGetProperty("message", out var message) &&
                         message.ValueKind == JsonValueKind.String && message.GetString() == "Device control is unavailable for this Key")))
                        return null;
                    if(code != null)
                    {
                        string? explanation = code switch
                        {
                            "device_not_configured" => "此 VPS 尚未安装私有设备服务。请在「网关设置」升级或修复网关。",
                            "device_not_allowed" => "网关未允许这把 Key 配对。请联系签发人更新网关并检查 Key 状态。",
                            "device_already_bound" => DeviceAlreadyBoundMessage,
                            "device_auth_unavailable" => "VPS 的设备鉴权服务未就绪。请在「网关设置」运行故障修复。",
                            "device_frp_unavailable" => "VPS 的私有 FRP 服务未就绪。请在「网关设置」运行故障修复。",
                            "device_ssh_verification_failed" => "网关未能通过 SSH 登录本机。请检查本机远程控制服务及登录权限，SafeCode 会重新验证。",
                            _ => null
                        };
                        if(explanation!=null)throw new InvalidOperationException(explanation);
                    }
                }
            }
            catch(JsonException){}
            if(response.StatusCode==HttpStatusCode.BadRequest && JsonSerializer.SerializeToElement(request,Json).TryGetProperty("action",out var action) && action.GetString()=="renew")
                throw new InvalidOperationException("网关未认可本机保存的设备授权，请检查 Key 的设备绑定并重新授权。");
            if(response.StatusCode==HttpStatusCode.Conflict)
                throw new InvalidOperationException(DeviceAlreadyBoundMessage);
            throw new InvalidOperationException("网关未能完成本机远程控制操作（HTTP "+(int)response.StatusCode+"）。请检查该 Key 的设备授权与 FRP 状态。");
        }
        using var document=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
        return document.RootElement.Clone();
    }

    internal static async Task<HttpResponseMessage> SendWithDeviceRecoveryAsync(HttpClient client,
        HttpRequestMessage request, RelayConnection connection, Stream body, CancellationToken ct)
    {
        var first = await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        // Only this gateway code is returned before dispatch. A timeout or an
        // unconfirmed model response must never cause a second submission.
        if (!connection.CanRenewDevice || request.Content == null || !body.CanSeek ||
            first.StatusCode != HttpStatusCode.ServiceUnavailable ||
            first.Content.Headers.ContentLength is not (>0 and <=4096)) return first;
        try
        {
            if ((await GatewayErrorDetailsAsync(first,ct)).Code != "device_offline") return first;
            try { await connection.CheckDeviceAsync(true,ct); }
            catch (Exception e) when (!ct.IsCancellationRequested &&
                e is InvalidOperationException or HttpRequestException or IOException or OperationCanceledException)
            { return first; }
            body.Position = 0;
            using var retry = new HttpRequestMessage(request.Method,request.RequestUri);
            foreach (var header in request.Headers)
                retry.Headers.TryAddWithoutValidation(header.Key,header.Value);
            retry.Content = new StreamContent(body);
            foreach (var header in request.Content.Headers)
                retry.Content.Headers.TryAddWithoutValidation(header.Key,header.Value);
            var result = await client.SendAsync(retry,HttpCompletionOption.ResponseHeadersRead,ct);
            first.Dispose();
            return result;
        }
        catch { first.Dispose(); throw; }
    }

    private async Task Forward(HttpContext ctx,HttpClient client,string token,RelayConnection connection,DesktopWebHistory.SessionModes sessionModes)
    {
        string path=ctx.Request.Path.Value??"";
        if(!(ctx.Request.Method=="GET"&&path=="/v1/models"||
             ctx.Request.Method=="POST"&&path is ("/v1/messages" or "/v1/messages/count_tokens")))
        {ctx.Response.StatusCode=404;return;}
        string auth=ctx.Request.Headers.Authorization.ToString();
        string key=auth.StartsWith("Bearer ",StringComparison.Ordinal)?auth[7..]:ctx.Request.Headers["x-api-key"].ToString();
        if(!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(key),Encoding.UTF8.GetBytes(token)))
        {
            const string message="本机接入凭据无效，请在 SafeCode 重新启用接入并重开 Claude。";
            await RelayError(ctx,401,"authentication_error","local_auth_invalid",message);
            return;
        }
        // Keep ?catalog=web live for Key checks and refreshes. Native discovery only
        // decorates the list already verified for this Key, without another VPS request.
        if(path=="/v1/models" && !ctx.Request.Query.ContainsKey("catalog") && connection.Menu.Discovery is {} discovery)
        {
            ctx.Response.ContentType="application/json";
            ctx.Response.Headers.CacheControl="no-store";
            await ctx.Response.Body.WriteAsync(discovery,ctx.RequestAborted);
            return;
        }
        Guid? desktopSession = null;
        string? selected = null;
        string? ultraModel = null;
        if (path == "/v1/messages" && Guid.TryParse(ctx.Request.Headers["x-claude-code-session-id"].ToString(),out var session))
        {
            desktopSession=session;
            try
            {
                var selection=await sessionModes.ReadForSendAsync(session,ctx.RequestAborted);
                selected=selection?.Mode;
                ultraModel=selection?.UltracodeModel;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
            {
                await RelayError(ctx,409,"invalid_request_error","session_mode_unavailable",
                    "暂时读不到这条桌面会话的权限模式，请确认当前模式后重试。");
                return;
            }
            if (selected is not (null or "auto" or "default" or "plan" or "acceptEdits" or "dontAsk" or "cowork"))
            {
                await RelayError(ctx,400,"invalid_request_error","unsupported_permission_mode",
                    "网关不支持当前权限模式，请在这条会话中选择受支持的权限模式。");
                return;
            }
        }
        // Older gateways reject the explicit mode path before they can dispatch a turn in Auto.
        var scopedMode = desktopSession.HasValue && selected != "auto";
        var remotePath = "/v1/cloudcli"+path[3..]+(scopedMode ? "/"+(selected ?? "native") : "");
        using var req=new HttpRequestMessage(new HttpMethod(ctx.Request.Method),remotePath+ctx.Request.QueryString.Value);
        var planReview = selected == "plan" && desktopSession is Guid planSession
            ? new DesktopPlanReview(sessionModes,planSession,dataDirectory)
            : null;
        if (planReview != null) req.Headers.Add("X-SafeCode-Plan-Review","1");
        Stream outbound=ctx.Request.Body;
        if(ctx.Request.Method=="POST")
        {
            var length=ctx.Request.ContentLength;
            if(length>MaxMessagesRequest){ctx.Response.StatusCode=413;return;}
            if (ultraModel != null && connection.Menu.UltraRoutes.TryGetValue(ultraModel,out var route))
            {
                outbound=await CodexEffortMenu.RouteAsync(ctx.Request.Body,(int)(length??0),ultraModel,route,ctx.RequestAborted);
                length=outbound.Length;
            }
            else
            {
                if (connection.CanRenewDevice && length != null)
                    ctx.Request.EnableBuffering(bufferThreshold:256*1024, bufferLimit:MaxMessagesRequest);
                if(length==null)
                {
                    // The gateway requires a length. Spill a chunked request to
                    // disk when it includes sizable conversation history.
                    ctx.Request.EnableBuffering(bufferThreshold:64*1024);
                    await ctx.Request.Body.CopyToAsync(Stream.Null,ctx.RequestAborted);
                    length=ctx.Request.Body.Length;
                    ctx.Request.Body.Position=0;
                }
                outbound=ctx.Request.Body;
            }
            req.Content=new StreamContent(outbound);
            req.Content.Headers.ContentLength=length;
            req.Content.Headers.ContentType=new MediaTypeHeaderValue("application/json");
        }
        foreach(var h in new[]{"anthropic-version","anthropic-beta","x-claude-code-session-id"})
            if(ctx.Request.Headers.TryGetValue(h,out var v))req.Headers.TryAddWithoutValidation(h,v.ToArray());
        if (path == "/v1/messages")
            req.Headers.Add("X-SafeCode-Portable-History", "1");
        string? desktopTurn = null;
        var requestStarted = DateTimeOffset.UtcNow;
        if (desktopSession.HasValue)
        {
            desktopTurn = Guid.NewGuid().ToString("N");
            req.Headers.Add(DesktopTurnHeader, desktopTurn);
        }
        var trace=diagnostics?.BeginDiagnostic("desktop_key_request");
        var gateway=trace==null?null:new GatewayDiagnostic(path switch
        {
            "/v1/models"=>"models", "/v1/messages/count_tokens"=>"count_tokens", _=>"messages"
        });
        long bytes=0;
        if(gateway!=null)req.Headers.Add("X-SafeCode-Diagnostics","1");
        Exception? failure=null;
        try
        {
            if(path is "/v1/messages" or "/v1/messages/count_tokens")
            {
                try
                {
                    await connection.CheckMessageAsync(ctx.RequestAborted);
                }
                catch(Exception e) when(!ctx.RequestAborted.IsCancellationRequested &&
                    e is InvalidOperationException or OperationCanceledException or IOException or HttpRequestException)
                {
                    failure=e is OperationCanceledException ? new TimeoutException() : e;
                    gateway?.LocalDeviceRejection();
                    var reason=e is InvalidOperationException?e.Message:"设备回连验证未完成，请检查 SafeCode 的连接状态后重试。";
                    await RelayError(ctx,503,"api_error","device_offline",reason);
                    return;
                }
            }
            // A non-streaming turn sends headers only after the provider finishes.
            using var headerWait=CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
            if(path!="/v1/messages")headerWait.CancelAfter(TimeSpan.FromMinutes(11));
            using var res=await SendWithDeviceRecoveryAsync(client,req,connection,outbound,headerWait.Token);
            if (scopedMode && res.StatusCode == HttpStatusCode.NotFound &&
                (await GatewayErrorDetailsAsync(res,ctx.RequestAborted)) is { Code: "unknown_endpoint" } or { Message: "Unknown endpoint" or "找不到请求的接口。" })
            {
                await RelayError(ctx,409,"invalid_request_error","gateway_permission_mode_unsupported",
                    "此网关版本不支持桌面权限模式，请让管理员在网关设置中更新网关后重试。");
                return;
            }
            if(gateway!=null)
            {
                res.Headers.TryGetValues("X-SafeCode-Gateway-Diagnostic",out var headers);
                gateway.Response((int)res.StatusCode,headers);
                if(await gateway.IsFailureAsync(res,ctx.RequestAborted))
                    failure=new HttpRequestException(null,null,res.StatusCode);
            }
            ctx.Response.StatusCode=(int)res.StatusCode;
            ctx.Response.ContentType=res.Content.Headers.ContentType?.ToString()??"application/json";
            if(res.Content.Headers.ContentType?.MediaType=="text/event-stream")
            {
                var streamStatus=gateway??new GatewayDiagnostic("messages");
                await using var input=await res.Content.ReadAsStreamAsync(ctx.RequestAborted);
                var buffer=new byte[16384];
                int count;
                while((count=await input.ReadAsync(buffer,ctx.RequestAborted))>0)
                {
                    bytes+=count;
                    streamStatus.ObserveSse(buffer.AsSpan(0,count));
                    planReview?.Observe(buffer.AsSpan(0,count));
                    await ctx.Response.Body.WriteAsync(buffer.AsMemory(0,count),ctx.RequestAborted);
                    await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
                }
                if(streamStatus.SawError)failure=new HttpRequestException(null,null,(HttpStatusCode)(streamStatus.FailureStatus??502));
                else if(!streamStatus.Ended)
                {
                    failure=new HttpRequestException(null,null,HttpStatusCode.BadGateway);
                }
            }
            else
            {
                bytes=res.Content.Headers.ContentLength??0;
                if (planReview != null && res.IsSuccessStatusCode && res.Headers.Contains("X-SafeCode-Plan-Review"))
                {
                    var body = await res.Content.ReadFromJsonAsync<JsonObject>(ctx.RequestAborted);
                    if (body == null) throw new IOException("未能读取计划确认。");
                    if (body.Remove("safeCodePlanReview",out var review) && review is JsonValue v && v.TryGetValue<string>(out var plan))
                        planReview.Save(plan);
                    await ctx.Response.WriteAsJsonAsync(body,cancellationToken:ctx.RequestAborted);
                }
                else await res.Content.CopyToAsync(ctx.Response.Body,ctx.RequestAborted);
            }
        }
        catch(Exception e) when(e is HttpRequestException or OperationCanceledException or IOException)
        {
            failure??=e is OperationCanceledException&&!ctx.RequestAborted.IsCancellationRequested?new TimeoutException():e;
            if(ctx.RequestAborted.IsCancellationRequested){ctx.Abort();return;}
            string reason=e switch {
                HttpRequestException {HttpRequestError:HttpRequestError.SecureConnectionError}=>"与网关的 TLS 握手未完成。请先检查网络，若持续失败再核对网关证书。",
                OperationCanceledException=>"等待网关响应超时，请检查网络和网关状态。",
                _=>"SafeCode 无法连接网关，请检查网络和网关地址。"
            };
            if(ctx.Response.HasStarted){ctx.Abort();return;}
            await RelayError(ctx,502,"api_error","gateway_unavailable",reason);
        }
        finally
        {
            if (desktopSession is Guid interruptedSession && desktopTurn is not null &&
                ctx.RequestAborted.IsCancellationRequested)
                await StopInterruptedDesktopTurnAsync(client, interruptedSession, desktopTurn, requestStarted);
            if(trace!=null&&(failure!=null||path=="/v1/messages")&&!ctx.RequestAborted.IsCancellationRequested)
            {
                if(failure!=null)trace.Gateway=gateway?.Finish(bytes);
                _=diagnostics!.SendDiagnosticAsync(trace,failure,CancellationToken.None);
            }
        }
    }

    private static async Task StopInterruptedDesktopTurnAsync(HttpClient client, Guid session, string turn,
                                                               DateTimeOffset requestStarted)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home)) return;
        var projects = Path.Combine(home, ".claude", "projects");
        // The SDK writes its explicit interruption marker just after closing
        // the Messages stream. A transport disconnect alone must keep the run recoverable.
        try
        {
            for (var attempt = 0; attempt < 12; attempt++)
            {
                if (!Directory.Exists(projects)) return;
                var transcript = Directory.EnumerateDirectories(projects)
                    .Select(project => Path.Combine(project, session.ToString("D") + ".jsonl"))
                    .FirstOrDefault(File.Exists);
                if (transcript is not null && TranscriptHasInterrupt(transcript, session, requestStarted))
                {
                    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    using var request = new HttpRequestMessage(HttpMethod.Post, DesktopStopPath);
                    request.Headers.Add(DesktopTurnHeader, turn);
                    using var response = await client.SendAsync(request, deadline.Token);
                    return;
                }
                await Task.Delay(100);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationCanceledException
                                      or HttpRequestException or ObjectDisposedException or SecurityException)
        {
            // Desktop may be closing or using an older gateway.
        }
    }

    internal static bool TranscriptHasInterrupt(string transcript, Guid session, DateTimeOffset requestStarted)
    {
        using var file = new FileStream(transcript, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        file.Position = Math.Max(0, file.Length - 256 * 1024);
        using var reader = new StreamReader(file, Encoding.UTF8);
        if (file.Position > 0) reader.ReadLine();
        while (reader.ReadLine() is { } line)
        {
            const string interrupted = "[Request interrupted by user";
            if (!line.Contains(interrupted, StringComparison.Ordinal)) continue;
            try
            {
                using var row = JsonDocument.Parse(line);
                var value = row.RootElement;
                if (value.ValueKind != JsonValueKind.Object ||
                    !value.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String ||
                    type.GetString() != "user" ||
                    value.TryGetProperty("isSidechain", out var sidechain) && sidechain.ValueKind == JsonValueKind.True ||
                    !value.TryGetProperty("sessionId", out var scope) || scope.ValueKind != JsonValueKind.String ||
                    !scope.TryGetGuid(out var recorded) ||
                    recorded != session ||
                    !value.TryGetProperty("timestamp", out var timestamp) || timestamp.ValueKind != JsonValueKind.String ||
                    !timestamp.TryGetDateTimeOffset(out var written) || written < requestStarted ||
                    !value.TryGetProperty("message", out var message) || message.ValueKind != JsonValueKind.Object ||
                    !message.TryGetProperty("content", out var content) || content.ValueKind != JsonValueKind.Array)
                    continue;
                if (content.EnumerateArray().Any(part => part.ValueKind == JsonValueKind.Object &&
                    part.TryGetProperty("type", out var blockType) && blockType.ValueKind == JsonValueKind.String &&
                    blockType.GetString() == "text" && part.TryGetProperty("text", out var text) &&
                    text.ValueKind == JsonValueKind.String && text.GetString() is
                        "[Request interrupted by user]" or "[Request interrupted by user for tool use]"))
                    return true;
            }
            catch (JsonException)
            {
                // The writer may still be appending the last entry.
            }
        }
        return false;
    }

    private static Task RelayError(HttpContext ctx,int status,string type,string code,string message)
    {
        ctx.Response.StatusCode=status;
        message=UserErrorText.Format(message);
        return ctx.Response.WriteAsJsonAsync(new {type="error",error=new {type,code,message}},ctx.RequestAborted);
    }

    private async Task<Relay> Listen(Ticket t,string local,int port,CancellationToken ct,DeviceBinding? device,Func<bool>? hostReady,DevicePath? devicePath,DesktopWebHistory.SessionModes sessionModes)
    {
        var builder=WebApplication.CreateSlimBuilder(new WebApplicationOptions{Args=[],ContentRootPath=AppContext.BaseDirectory});
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k=>{k.Limits.MaxRequestBodySize=MaxMessagesRequest;k.Limits.MaxConcurrentConnections=32;k.Listen(IPAddress.Loopback,port);});
        var app=builder.Build();var client=Remote(t);
        client.DefaultRequestHeaders.Add("X-SafeCode-Desktop-User",
            Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Environment.UserName)));
        client.Timeout=Timeout.InfiniteTimeSpan; // Messages follows the client cancellation and provider lifecycle.
        if(device!=null)
        {
            client.DefaultRequestHeaders.Add("X-SafeCode-Device",device.DeviceId);
            client.DefaultRequestHeaders.Add("X-SafeCode-Device-Proof",device.DeviceProof);
        }
        var connection=new RelayConnection(devicePath,hostReady);
        app.Run(ctx=>Forward(ctx,client,local,connection,sessionModes));
        try
        {
            await app.StartAsync(ct);
            var addresses=app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
            var listening = new Relay(app,client,new Uri(addresses.Single()).Port,hostReady,DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),connection);
            listening.StartProbing(t);
            return listening;
        }
        catch{client.Dispose();await app.DisposeAsync();throw;}
    }
    internal static void WriteProfileFile(string path,byte[] data,bool overwrite=true) =>
        WriteProfileFile(path,data,temp => File.Move(temp,path,overwrite));

    internal static void WriteProfileFile(string path,byte[] data,Action<string> publish)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try
        {
            var options=new FileStreamOptions{Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None};
            if(!OperatingSystem.IsWindows())options.UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite;
            using(var stream=new FileStream(temp,options)){stream.Write(data);stream.Flush(true);}
            publish(temp);
        }
        finally{DeleteOptionalFile(temp);}
    }
    private static byte[]? ReadOptionalFile(string path)
    {
        try{return File.ReadAllBytes(path);}
        catch(FileNotFoundException){return null;}
        catch(DirectoryNotFoundException){return null;}
    }
    private static void DeleteOptionalFile(string path)
    {
        try{File.Delete(path);}
        catch(DirectoryNotFoundException){}
    }
    private static void RestoreFile(string path,byte[]? original)
    {
        if(original==null)DeleteOptionalFile(path);else WriteProfileFile(path,original);
    }
    internal static JsonObject ReadProfileMeta(string lib)
        =>ParseProfileMeta(ReadOptionalFile(Path.Combine(lib,"_meta.json")));
    private static JsonObject ParseProfileMeta(byte[]? data)
    {
        var meta=data!=null?JsonNode.Parse(data) as JsonObject:new JsonObject{["entries"]=new JsonArray(),["appliedId"]=""};
        if(meta?["entries"] is not JsonArray)throw new IOException("Claude 配置列表无法读取。");
        return meta;
    }
    private sealed record LegacyMacProfile(string Id,string Token,int Port);

    internal void RemoveLegacyMacProfiles(JsonObject meta,string library)
    {
        if(meta["hybridPointer"]!=null)return;
        var entries=meta["entries"]!.AsArray();
        foreach(var entry in entries.OfType<JsonObject>().Where(entry=>ProfileText(entry,"name")=="SafeCode SSH").ToArray())
        {
            var id=ProfileText(entry,"id");
            if(!Guid.TryParseExact(id,"D",out _))continue;
            var path=Path.Combine(library,id+".json");
            var data=ReadOptionalFile(path);
            if(data==null||!OwnsLegacyMacProfile(id!,data))continue;
            entries.Remove(entry);
            if(ProfileText(meta,"appliedId")==id)meta["appliedId"]="";
        }
    }

    private bool OwnsLegacyMacProfile(string id,byte[] data)
    {
        try{return JsonNode.Parse(data) is JsonObject profile&&MatchesLegacyMacProfile(id,profile);}
        catch(Exception error)when(error is JsonException or CryptographicException){return false;}
    }

    private bool MatchesLegacyMacProfile(string id,JsonObject profile)
    {
        var url=ProfileText(profile,"inferenceGatewayBaseUrl");
        if(!Uri.TryCreate(url,UriKind.Absolute,out var endpoint)||endpoint.Port is <1024 or >65535
            ||url!="http://127.0.0.1:"+endpoint.Port)return false;
        var credential=ProfileText(profile,"inferenceGatewayApiKey");
        var encrypted=ReadOptionalFile(Path.Combine(dataDirectory,"desktop-ssh.aes"));
        if(encrypted==null)return false;
        byte[] plain=unprotect(encrypted);
        try
        {
            var state=JsonSerializer.Deserialize<LegacyMacProfile>(plain);
            if(state==null || state.Id!=id || state.Port!=endpoint.Port || string.IsNullOrEmpty(state.Token))return false;
            if(state.Token==credential)return true;
            return credential is {Length:>14}&&credential.StartsWith("__sealed__:v1:",StringComparison.Ordinal)
                &&ProfileText(profile,"inferenceProvider")=="gateway"&&ProfileText(profile,"inferenceGatewayAuthScheme")=="bearer"
                &&ProfileText(profile,"inferenceCredentialKind")=="static"&&ProfileText(profile,"deploymentDisplayName")=="SafeCode";
        }
        finally{CryptographicOperations.ZeroMemory(plain);}
    }

    private static string? ProfileText(JsonObject obj,string name)=>
        obj[name] is JsonValue value&&value.TryGetValue<string>(out var text)?text:null;

    private T ReadEncrypted<T>(string path, string label)
    {
        byte[] plain;
        try { plain = unprotect(File.ReadAllBytes(path)); }
        catch (CryptographicException error)
        {
            var hint = OperatingSystem.IsMacOS() ? "请核对当前 macOS 用户及原登录钥匙串。" : "请使用保存时的 Windows 用户。";
            throw new CryptographicException("无法解密"+label+"。"+hint, error);
        }
        try { return JsonSerializer.Deserialize<T>(plain,Json) ?? throw new IOException("无法读取"+label+"。"); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
    private Saved Load()=>ReadEncrypted<Saved>(StatePath,"本机当前接入配置");
    private void Save(Saved value)
    {
        byte[] data=JsonSerializer.SerializeToUtf8Bytes(value,Json);
        try{WriteProfileFile(StatePath,protect(data));}
        finally{CryptographicOperations.ZeroMemory(data);}
    }

    private sealed record KeyEntry(string Id,string Name,Ticket Remote,bool Authorized,string? HistoryOrganization=null,
        Dictionary<string, KeyModelUsage>? HiddenUsage=null);
    private string KeyListPath=>Path.Combine(dataDirectory,"desktop-key-list.state");
    private List<KeyEntry> ReadEntries(bool includeCurrent=true)
    {
        var entries=File.Exists(KeyListPath)
            ? ReadEncrypted<List<KeyEntry>>(KeyListPath,"已保存的 Key 列表")
            : new List<KeyEntry>();
        if(includeCurrent&&Configured)
        {
            var current=Load();
            if(entries.All(item=>item.Remote!=current.Remote))
            {
                entries.Add(NewEntry(current.Remote,new Uri(current.Remote.Url).Authority,current.Device!=null));
                WriteEntries(entries);
            }
        }
        return entries;
    }
    private static KeyEntry NewEntry(Ticket ticket,string name,bool authorized)=>
        new(Guid.NewGuid().ToString("N"),name,ticket,authorized);
    private void WriteEntries(List<KeyEntry> entries)
    {
        var bytes=JsonSerializer.SerializeToUtf8Bytes(entries,Json);
        try{WriteProfileFile(KeyListPath,protect(bytes));}
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    private static KeyEntry FindEntry(List<KeyEntry> entries,string id)=>
        entries.FirstOrDefault(entry=>entry.Id==id)??throw new InvalidOperationException("找不到该 Key，请重新打开列表。");

    private string BindHistoryOrganization(Ticket ticket,Saved? active,bool authorized=false)
    {
        var entries=ReadEntries();
        var index=entries.FindIndex(entry=>entry.Remote==ticket);
        var entry=index<0?NewEntry(ticket,new Uri(ticket.Url).Authority,authorized):entries[index];
        var organization=entry.HistoryOrganization??entries.FirstOrDefault(other=>
            other.HistoryOrganization!=null&&other.Remote.Key==ticket.Key&&
            new Uri(other.Remote.Url)==new Uri(ticket.Url))?.HistoryOrganization;
        // The Key active when upgrading can keep a namespace based on its owned legacy profile.
        organization??=active?.Remote==ticket?active.Profile:entry.Id;
        if(!Guid.TryParse(organization,out var parsed)||parsed==Guid.Empty)
            throw new IOException("无法读取此 Key 的本机会话标识。");
        string canonical=parsed.ToString("D");
        var updated=entry with {HistoryOrganization=canonical,Authorized=entry.Authorized||authorized};
        if(index<0)entries.Add(updated);
        else if(updated==entry)return canonical;
        else entries[index]=updated;
        WriteEntries(entries);
        return canonical;
    }

    private string DeviceHistoryOrganization(string library,string previous,IEnumerable<string>? sources=null)
    {
        var marker=Path.Combine(dataDirectory,"desktop-history-organization");
        var organization=File.Exists(marker)?File.ReadAllText(marker):previous;
        if(!Guid.TryParse(organization,out var parsed)||parsed==Guid.Empty)
            throw new IOException("无法读取本机会话标识。");
        organization=parsed.ToString("D");
        if(!File.Exists(marker))WriteProfileFile(marker,Encoding.UTF8.GetBytes(organization));
        DesktopWebHistory.MergeLocalHistory(Path.GetDirectoryName(library)!,organization,
            sources??ReadEntries().Select(entry=>entry.HistoryOrganization).OfType<string>());
        return organization;
    }

    internal static bool ApplyHistoryOrganization(JsonObject profile,string organization)
    {
        if(ProfileText(profile,"deploymentOrganizationUuid")==organization&&
            profile["claudeAiImport"] is JsonObject existing&&
            existing["automatic3pImport"] is JsonValue disabled&&disabled.TryGetValue<bool>(out var automatic)&&!automatic)
            return false;
        profile["deploymentOrganizationUuid"]=organization;
        if(profile["claudeAiImport"] is not JsonObject)profile["claudeAiImport"]=new JsonObject();
        profile["claudeAiImport"]!.AsObject()["automatic3pImport"]=false;
        return true;
    }

    internal async Task<object> LegacyHistoryAsync(string? context, string[] ids, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() => ReadOrRestoreLegacyHistory(context, ids, ct), ct).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    private object ReadOrRestoreLegacyHistory(string? context, string[] ids, CancellationToken ct)
    {
        var marker = Path.Combine(dataDirectory, "desktop-history-organization");
        var saved = Configured ? Load() : null;
        string? namespaceId = File.Exists(marker) ? File.ReadAllText(marker) :
            saved != null ? BindHistoryOrganization(saved.Remote, saved) : null;
        if (!Guid.TryParse(namespaceId, out var organization) || organization == Guid.Empty)
        {
            if (context != null) throw new InvalidOperationException("当前接入已更改，请重新打开旧会话列表。");
            return new DesktopLegacyHistory.Listing(null, []);
        }
        string userData = Path.GetDirectoryName(Library(saved))!;
        return context == null
            ? DesktopLegacyHistory.List(userData, organization.ToString("D"), ct)
            : DesktopLegacyHistory.Restore(userData, organization.ToString("D"), context, ids, ct);
    }

    internal async Task<object> ListKeysAsync(CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var current=Configured?Load().Remote:null;
            return ReadEntries().Select(e=>new {e.Id,e.Name,current=e.Remote==current,running=e.Remote==current&&Running}).ToArray();
        }
        finally{gate.Release();}
    }
    private static string KeyName(string name)
    {
        name=name.Trim();
        if(name.Length is 0 or >64)throw new InvalidOperationException("请输入 1 至 64 个字符的 Key 名称。");
        return name;
    }
    internal async Task RenameKeyAsync(string id,string name,CancellationToken ct)
    {
        name=KeyName(name);
        await gate.WaitAsync(ct);
        try
        {
            var entries=ReadEntries();
            var item=FindEntry(entries,id);
            entries[entries.IndexOf(item)]=item with {Name=name};
            WriteEntries(entries);
        }
        finally{gate.Release();}
    }
    internal async Task<string> ImportWebsiteTrialAsync(string code,CancellationToken ct)
    {
        if (code.Length != 43 || !Regex.IsMatch(code, @"\A[A-Za-z0-9_-]{43}\z"))
            throw new InvalidOperationException("启动凭证无效，请回官网重新打开。");
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            { Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 8192 };
        using var body = new StringContent(JsonSerializer.Serialize(new { code }), Encoding.UTF8, "application/json");
        using var response = await http.PostAsync("https://safecode.dpdns.org/trial/v1/redeem",body,ct);
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException("试用凭证已失效或服务暂不可用，请回官网重新打开。");
        using var result = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        var ticket = result.RootElement.GetProperty("ticket").GetString();
        if (string.IsNullOrEmpty(ticket)) throw new InvalidOperationException("试用服务没有返回有效密钥。");
        return await SaveKeyAsync(ticket,"群内试用",ct);
    }

    internal async Task<string> SaveKeyAsync(string code,string name,CancellationToken ct)
    {
        name=KeyName(name);
        var ticket=Ticket.Parse(code.Trim());
        await gate.WaitAsync(ct);
        try
        {
            var entries=ReadEntries();
            var existing=entries.FindIndex(e=>e.Remote==ticket);
            if(existing<0)entries.Add(NewEntry(ticket,name,false));
            else entries[existing]=entries[existing] with {Name=name};
            WriteEntries(entries);
            return existing < 0 ? entries[^1].Id : entries[existing].Id;
        }
        finally{gate.Release();}
    }
    internal async Task ForgetKeyAsync(string id,CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            var entries=ReadEntries();
            var item=FindEntry(entries,id);
            if(Configured&&Load().Remote==item.Remote)
                throw new InvalidOperationException("请先切换到其他 Key 或停用当前接入。");
            entries.Remove(item);
            WriteEntries(entries);
        }
        finally{gate.Release();}
    }
    internal async Task<KeyBalance> SavedBalanceAsync(string id,CancellationToken ct)
    {
        Ticket ticket;
        await gate.WaitAsync(ct);
        try{ticket=FindEntry(ReadEntries(),id).Remote;}
        finally{gate.Release();}
        return await FetchBalanceAsync(ticket,ct);
    }
    internal async Task<bool> HasDeviceConsentAsync(Ticket ticket,CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try{return ReadEntries().Any(e=>e.Remote==ticket&&e.Authorized);}
        finally{gate.Release();}
    }

    internal sealed record PolicyChange(PolicyValue? Before,PolicyValue? After);
    private string WindowsPolicyPath=>windowsPolicyPath??ClaudeDesktopPolicy.RegistryPath;
    private const string WindowsPolicyPermissionMessage="Windows 拒绝读写当前账户的 Claude Desktop 策略。请联系管理员检查这项策略的权限。";
    private const string WindowsPolicyConflictMessage="Claude Desktop 现有管理策略与 Safe Code API 接入冲突，请先停用原管理配置。";

    [SupportedOSPlatform("windows")]
    private (Dictionary<string,PolicyValue> Owned,Dictionary<string,PolicyChange> Changes) PlanWindowsPolicy(
        JsonObject profile,Saved saved,IReadOnlyDictionary<string,PolicyValue>? previousPolicy=null)
    {
        // The Windows app selects its deployment mode before loading the per-user profile.
        // Wire the supported policy only to the device-local relay URL and bearer.
        var desired=new Dictionary<string,PolicyValue>
        {
            ["deploymentMode"]=PolicyValue.FromString("3p"),
            ["disableDeploymentModeChooser"]=PolicyValue.FromDWord(1),
            ["deploymentDisplayName"]=PolicyValue.FromString("SafeCode"),
            ["inferenceProvider"]=PolicyValue.FromString("gateway"),
            ["inferenceGatewayBaseUrl"]=PolicyValue.FromString("http://127.0.0.1:"+saved.Port),
            ["inferenceGatewayApiKey"]=PolicyValue.FromString(saved.Local),
            ["inferenceGatewayAuthScheme"]=PolicyValue.FromString("bearer"),
            ["inferenceCredentialKind"]=PolicyValue.FromString("static"),
            ["inferenceModels"]=PolicyValue.FromString((profile["inferenceModels"] as JsonArray??throw new IOException("Claude 配置缺少模型列表。")).ToJsonString()),
            ["modelDiscoveryEnabled"]=PolicyValue.FromDWord((bool?)profile["modelDiscoveryEnabled"]==true?1:0),
            ["autoModeEnabled"]=PolicyValue.FromDWord(1),
            ["inferenceGatewayAutoModeServerChecks"]=PolicyValue.FromDWord(0),
            ["codeDefaultPermissionMode"]=PolicyValue.FromString("auto"),
            ["chatTabEnabled"]=PolicyValue.FromDWord(1)
        };
        if(ProfileText(profile,"deploymentOrganizationUuid") is {} organization)
            desired["deploymentOrganizationUuid"]=PolicyValue.FromString(organization);
        if(profile["claudeAiImport"] is JsonObject historyImport)
            desired["claudeAiImport"]=PolicyValue.FromString(historyImport.ToJsonString());
        if(profile["claudeCodeSettings"]?["env"]?["CLAUDE_CODE_AUTO_MODE_MODEL"] is JsonValue model&&model.TryGetValue<string>(out var classifier))
            desired["autoModeClassifierModel"]=PolicyValue.FromString(classifier);
        previousPolicy??=saved.WindowsPolicy;
        try
        {
            using var machine=OpenWindowsPolicy(Registry.LocalMachine);
            using var user=OpenWindowsPolicy(Registry.CurrentUser);
            var owned=new Dictionary<string,PolicyValue>(StringComparer.OrdinalIgnoreCase);
            var changes=new Dictionary<string,PolicyChange>(StringComparer.OrdinalIgnoreCase);
            foreach(var (field,value) in desired)
            {
                var machineValue=ReadPolicyValue(machine,field);
                var userValue=ReadPolicyValue(user,field);
                var previous=previousPolicy?.GetValueOrDefault(field);
                bool stillOwned=previous!=null&&MatchesPolicyValue(userValue,previous);
                if((machineValue!=null&&!MatchesPolicyValue(machineValue,value))||
                    (userValue!=null&&!stillOwned&&!MatchesPolicyValue(userValue,value)))
                    throw new InvalidOperationException(WindowsPolicyConflictMessage);
                if(!stillOwned&&(machineValue!=null||userValue!=null))continue;
                owned[field]=value;
                if(!MatchesPolicyValue(userValue,value))changes[field]=new(stillOwned?previous:null,value);
            }
            if(previousPolicy!=null)
                foreach(var (field,value) in previousPolicy)
                    if(!desired.ContainsKey(field)&&MatchesPolicyValue(ReadPolicyValue(user,field),value))
                        changes[field]=new(value,null);
            return (owned,changes);
        }
        catch(Exception error) when(error is SecurityException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(WindowsPolicyPermissionMessage,error);
        }
    }

    private static bool MatchesPolicyValue(object? current,PolicyValue? value)=>value switch
    {
        null=>current==null,
        {Kind:PolicyValueKind.DWord}=>current is int number&&number==value.Number,
        _=>current is string text&&text==value.Text
    };

    [SupportedOSPlatform("windows")]
    private static object? ReadPolicyValue(RegistryKey? key,string field)=>
        key?.GetValue(field,null,RegistryValueOptions.DoNotExpandEnvironmentNames);

    [SupportedOSPlatform("windows")]
    private RegistryKey? OpenWindowsPolicy(RegistryKey hive,bool writable=false)=>hive.OpenSubKey(
        WindowsPolicyPath,writable?RegistryKeyPermissionCheck.ReadWriteSubTree:RegistryKeyPermissionCheck.ReadSubTree,
        writable?RegistryRights.QueryValues|RegistryRights.SetValue:RegistryRights.QueryValues);

    [SupportedOSPlatform("windows")]
    private RegistryKey OpenOrCreateWindowsPolicy()
    {
        if(OpenWindowsPolicy(Registry.CurrentUser,writable:true) is {} key)return key;
        using var created=Registry.CurrentUser.CreateSubKey(WindowsPolicyPath,RegistryKeyPermissionCheck.ReadSubTree);
        return OpenWindowsPolicy(Registry.CurrentUser,writable:true)??throw new IOException("无法打开 Claude Desktop 本机策略。");
    }

    [SupportedOSPlatform("windows")]
    private Action ApplyWindowsPolicy(IReadOnlyDictionary<string,PolicyChange> changes)
    {
        if(changes.Count==0)return static ()=>{};
        var applied=new List<KeyValuePair<string,PolicyChange>>();
        try
        {
            using var key=OpenOrCreateWindowsPolicy();
            try
            {
                foreach(var change in changes)
                {
                    var (field,value)=change;
                    if(!MatchesPolicyValue(ReadPolicyValue(key,field),value.Before))
                        throw new InvalidOperationException("Claude Desktop 策略已变更，请重试。");
                    WritePolicyValue(key,field,value.After);
                    applied.Add(change);
                }
            }
            catch
            {
                RestorePolicyValues(key,applied);
                throw;
            }
            return ()=>UndoWindowsPolicy(applied);
        }
        catch(Exception error) when((error is SecurityException or UnauthorizedAccessException) &&
            authorizePolicy != null && windowsPolicyPath == null && applied.Count == 0)
        {
            authorizePolicy(changes, false);
            return () => authorizePolicy(ReverseChanges(changes), true);
        }
        catch(Exception error) when(error is SecurityException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(WindowsPolicyPermissionMessage,error);
        }
    }

    private sealed record LegacyWindowsPolicy(int Version,Dictionary<string,PolicyValue> Written,Dictionary<string,PolicyValue?> Original);

    [SupportedOSPlatform("windows")]
    private Action? RemoveLegacyWindowsPolicy()
    {
        var directory=Path.Combine(dataDirectory,"ClaudeDesktop");
        var encrypted=ReadOptionalFile(Path.Combine(directory,"backup.dpapi"));
        if(encrypted==null)return null;
        byte[] plain=unprotect(encrypted);
        LegacyWindowsPolicy? backup;
        try{backup=JsonSerializer.Deserialize<LegacyWindowsPolicy>(plain);}
        finally{CryptographicOperations.ZeroMemory(plain);}
        if(backup is not {Version:2})return null;
        using var policy=OpenWindowsPolicy(Registry.CurrentUser);
        var current=backup.Written.Where(pair=>MatchesPolicyValue(ReadPolicyValue(policy,pair.Key),pair.Value))
            .ToDictionary(pair=>pair.Key,pair=>pair.Value);
        // The URL and token together identify the legacy relay, even if other settings changed.
        if(!current.ContainsKey("inferenceGatewayBaseUrl")||!current.ContainsKey("inferenceGatewayApiKey"))
            return null;
        var changes=ClaudeDesktopPolicy.Restore(current,backup.Written,backup.Original)
            .ToDictionary(pair=>pair.Key,pair=>new PolicyChange(current[pair.Key],pair.Value));
        return ApplyWindowsPolicy(changes);
    }

    private void RestoreLegacyWindowsPermissions()
    {
        var settings=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".claude","settings.json");
        var backup=Path.Combine(dataDirectory,"ClaudeDesktop","permissions-backup.json");
        new ClaudePermissionSettings(settings,backup).Restore();
    }

    private ClaudePermissionSettings WindowsLaunchPermissions()
    {
        var settings=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".claude","settings.json");
        var backup=Path.Combine(dataDirectory,"ClaudeDesktop","launch-permissions-backup.json");
        return new ClaudePermissionSettings(settings,backup);
    }

    [SupportedOSPlatform("windows")]
    private Action RemoveWindowsPolicy(IReadOnlyDictionary<string,PolicyValue>? fields)
    {
        if(fields is not {Count:>0})return static ()=>{};
        try
        {
            using var read=OpenWindowsPolicy(Registry.CurrentUser);
            var changes=fields.Where(pair=>MatchesPolicyValue(ReadPolicyValue(read,pair.Key),pair.Value))
                .ToDictionary(pair=>pair.Key,pair=>new PolicyChange(pair.Value,null));
            return ApplyWindowsPolicy(changes);
        }
        catch(Exception error) when(error is SecurityException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(WindowsPolicyPermissionMessage,error);
        }
    }

    private static Dictionary<string,PolicyChange> ReverseChanges(IEnumerable<KeyValuePair<string,PolicyChange>> changes) =>
        changes.Reverse().ToDictionary(pair => pair.Key, pair => new PolicyChange(pair.Value.After, pair.Value.Before));

    [SupportedOSPlatform("windows")]
    private void UndoWindowsPolicy(List<KeyValuePair<string,PolicyChange>> applied)
    {
        try
        {
            using var key=OpenWindowsPolicy(Registry.CurrentUser,writable:true);
            if(key!=null)RestorePolicyValues(key,applied);
        }
        catch(Exception error) when((error is SecurityException or UnauthorizedAccessException) &&
            authorizePolicy != null && windowsPolicyPath == null)
        {
            authorizePolicy(ReverseChanges(applied), true);
        }
        catch(Exception error) when(error is SecurityException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(WindowsPolicyPermissionMessage,error);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RestorePolicyValues(RegistryKey key,List<KeyValuePair<string,PolicyChange>> applied)
    {
        for(int i=applied.Count-1;i>=0;i--)
        {
            var (field,value)=applied[i];
            if(MatchesPolicyValue(ReadPolicyValue(key,field),value.After))WritePolicyValue(key,field,value.Before);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WritePolicyValue(RegistryKey key,string field,PolicyValue? value)
    {
        switch(value)
        {
            case null:
                key.DeleteValue(field,false);
                if(ReadPolicyValue(key,field)!=null)throw new UnauthorizedAccessException("无法删除本机策略字段。");
                break;
            case {Kind:PolicyValueKind.DWord}:
                key.SetValue(field,value.Number!.Value,RegistryValueKind.DWord);
                break;
            default:
                key.SetValue(field,value.Text!,RegistryValueKind.String);
                break;
        }
    }
    private object Status(string? error=null)
    {
        var connection=ConnectionStatus;
        var saved=Configured?Load():null;
        bool unbindPending=saved?.UnbindPending==true;
        return new{configured=saved!=null,running=relay!=null&&!unbindPending,
            deviceAlias=saved?.Device?.Alias,connection.StartedAt,connection.GatewayConnected,connection.MissingWebAccount,unbindPending,
            error=error!=null ? UserErrorText.Format(error) : unbindPending?UnbindPendingMessage:null};
    }
    // The classifier accepts permission checks only. Publishing it as a chat model
    // also makes it compete with the real Sonnet family default in Desktop.
    internal static void SetClassifier(JsonObject profile,string classifier)
    {
        if(profile["claudeCodeSettings"] is null)profile["claudeCodeSettings"]=new JsonObject();
        var settings=profile["claudeCodeSettings"]!.AsObject();
        if(settings["env"] is null)settings["env"]=new JsonObject();
        settings["env"]!.AsObject()["CLAUDE_CODE_AUTO_MODE_MODEL"]=classifier;
    }

    internal bool HasNativeUltraPair { get; private set; }

    internal async Task<long> PrepareLaunchAsync(CancellationToken ct,bool syncHistory=false)
    {
        await gate.WaitAsync(ct);
        try
        {
            if(!Configured||relay==null)throw new InvalidOperationException("请先启用 SafeCode 的 API Key 接入。");
            var saved=Load();
            if(saved.UnbindPending)throw new InvalidOperationException(UnbindPendingMessage);
            if(relay.Port!=saved.Port)
                throw new InvalidOperationException("本机网关连接已中断，请重新启用接入后再打开 Claude Desktop。");
            var library=Library(saved);
            var source=BindHistoryOrganization(saved.Remote,saved);
            var organization=DeviceHistoryOrganization(library,source);
            var profile=PrepareProfile(library,saved.Profile,saved.Port,saved.Local,organization);
            await relay.Connection.CheckDeviceAsync(true,ct);
            var (models,classifier,missingWebAccount,historyFallback)=await ReadLaunchCatalogAsync(saved.Port,saved.Local,ct);
            relay.MissingWebAccount=missingWebAccount;
            saved=UpdateModelCatalog(saved,profile,models,classifier);
            if(syncHistory)
            {
                var userData=Path.GetDirectoryName(library)!;
                using var time=CancellationTokenSource.CreateLinkedTokenSource(ct);
                time.CancelAfter(TimeSpan.FromMinutes(10));
                if(saved.Device!=null)
                    await DesktopWebHistory.SyncFollowupsAsync(relay.Client,userData,
                        organization,time.Token);
                var fallback=historyFallback??ProfileText(profile["inferenceModels"]![0]!.AsObject(),"name")!;
                await DesktopWebHistory.SyncAsync(relay.Client,userData,dataDirectory,organization,fallback,time.Token,unprotect,source);
            }
            if(OperatingSystem.IsWindows())
            {
                if(PlanWindowsPolicy(profile,saved).Changes.Count!=0)
                    throw new InvalidOperationException("Windows 网关策略已变更，请重新启用 SafeCode 接入。");
                WindowsLaunchPermissions().Enable();
            }
            HasNativeUltraPair=relay.Connection.Menu.UltraRoutes.Count > 0 || CodexEffortMenu.Offered(models);
            return relay.StartedAt;
        }
        catch(Exception error)when(IsProfileAccessError(error)){throw ProfileError(error);}
        finally{gate.Release();}
    }

    internal static async Task<JsonArray> CheckLaunchRouteAsync(int port,string bearer,CancellationToken ct)
        =>(await ReadLaunchCatalogAsync(port,bearer,ct)).Models;

    private static async Task<WebCatalog> ReadLaunchCatalogAsync(int port,string bearer,CancellationToken ct)
    {
        using var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=false})
            {Timeout=TimeSpan.FromSeconds(45),MaxResponseContentBufferSize=1024*1024};
        using var request=new HttpRequestMessage(HttpMethod.Get,$"http://127.0.0.1:{port}/v1/models?catalog=web");
        request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",bearer);
        try
        {
            using var response=await client.SendAsync(request,ct);
            if(response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new InvalidOperationException("模型查询被拒绝，请检查 Key 权限并重新启用 SafeCode 接入。");
            if(!response.IsSuccessStatusCode)
                throw new InvalidOperationException($"本机转发器查询网关模型时收到 HTTP {(int)response.StatusCode}。请检查 SafeCode 接入后重试。");
            var body=JsonNode.Parse(await response.Content.ReadAsStringAsync(ct));
            try{return ReadWebCatalog(body);}
            catch(IOException e){throw new InvalidOperationException("网关没有返回可用的聊天模型，请检查 Key 的模型权限。",e);}
            catch(Exception e) when(e is InvalidOperationException or FormatException or InvalidCastException){throw new JsonException("模型配置无效。",e);}
        }
        catch(JsonException){throw new InvalidOperationException("网关返回的模型目录格式无效，请检查网关地址及登录页重定向。");}
        catch(HttpRequestException)
        {throw new InvalidOperationException("无法通过 SafeCode 本机转发器查询网关模型，请检查接入后重试。");}
        catch(OperationCanceledException) when(!ct.IsCancellationRequested)
        {throw new InvalidOperationException("通过 SafeCode 查询网关模型超时，请检查连接后重试。");}
    }

    internal static JsonObject PrepareProfile(string library,string id,int port,string local,string? historyOrganization=null)
    {
        if(ProfileText(ReadProfileMeta(library),"appliedId")!=id)
            throw new InvalidOperationException("Claude Desktop 当前选中了其他配置。请重新启用 SafeCode 接入后再打开。");
        var path=Path.Combine(library,id+".json");
        var profile=JsonNode.Parse(File.ReadAllBytes(path)) as JsonObject;
        var credential=profile==null?null:ProfileText(profile,"inferenceGatewayApiKey");
        // Desktop may seal its local bearer after reading the profile.
        if(profile==null||ProfileText(profile,"inferenceProvider")!="gateway"||
            ProfileText(profile,"inferenceGatewayAuthScheme")!="bearer"||
            ProfileText(profile,"inferenceGatewayBaseUrl")!="http://127.0.0.1:"+port||
            (credential!=local && !(credential?.StartsWith("__sealed__:v1:",StringComparison.Ordinal)==true && credential.Length>14)))
            throw new InvalidOperationException("Claude Desktop 接入配置已变更，请重新启用 SafeCode 接入。");
        bool changed=historyOrganization!=null&&ApplyHistoryOrganization(profile,historyOrganization);
        if(ProfileText(profile,"codeDefaultPermissionMode")!="auto")
        {
            profile["codeDefaultPermissionMode"]="auto";
            changed=true;
        }
        if (!JsonNode.DeepEquals(profile["autoModeEnabled"], JsonValue.Create(true)) ||
            !JsonNode.DeepEquals(profile["inferenceGatewayAutoModeServerChecks"], JsonValue.Create(false)))
        {
            profile["autoModeEnabled"] = true;
            // The CloudCLI bridge doesn't return provider-side classifier verdicts to Desktop.
            // Claude Code's built-in Auto safety review remains active.
            profile["inferenceGatewayAutoModeServerChecks"] = false;
            changed = true;
        }
        if(changed)WriteProfileFile(path,JsonSerializer.SerializeToUtf8Bytes(profile));
        return profile;
    }

    internal async Task<DeviceSetup?> ReadAuthorizedDeviceAsync(CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if(relay!=null||!Configured)return null;
            var saved=Load();
            if(saved.UnbindPending||saved.Device==null||
               !ReadEntries(includeCurrent:false).Any(entry=>entry.Remote==saved.Remote&&entry.Authorized))
                return null;
            // Reuse only the profile that is still selected on this computer.
            if(ProfileText(ReadProfileMeta(Library(saved)),"appliedId")!=saved.Profile)return null;
            return new DeviceSetup(saved.Remote,false,true,saved.Device);
        }
        finally{gate.Release();}
    }

    internal async Task<object> RestoreAsync(CancellationToken ct,bool interactive=false,string? deviceProblem=null)
    {
        await gate.WaitAsync(ct);
        try
        {
            if(relay==null&&Configured)
            {
                Exception? failure=null;
                var trace=diagnostics?.BeginDiagnostic("desktop_key_restore",background:!interactive);
                try
                {
                    var saved=Load();
                    if(saved.UnbindPending)return Status();
                    return Status(saved.Device==null
                        ?"旧接入未绑定本机设备。为防止把 VPS 目录误认为你的电脑，请重新启用并完成本机授权。"
                        :deviceProblem??"请重新启用本机远程控制，验证设备连接后恢复接入。");
                }
                catch(Exception error)
                {
                    failure=error;
                    if(error is OperationCanceledException)throw;
                    return Status(ProfileError(error).Message);
                }
                finally
                {
                    if(trace!=null&&failure!=null)_=diagnostics!.SendDiagnosticAsync(trace,failure,ct);
                }
            }
            return Status();
        }
        finally{gate.Release();}
    }
    internal async Task<object> EnableAsync(string code,CancellationToken ct,bool replace=false,bool useSaved=false,DeviceSetup? verified=null,DeviceBinding? device=null,Func<bool>? hostReady=null,
        bool checkDevice=false,SshSession? deviceSession=null,string savedId="",DevicePath? devicePath=null)
    {
        await gate.WaitAsync(ct);
        var phase=KeyEnablePhase.LocalState;
        try
        {
            var previous=Configured?Load():null;
            if(previous?.UnbindPending==true&&(savedId==""||FindEntry(ReadEntries(),savedId).Remote==previous.Remote))throw new InvalidOperationException(UnbindPendingMessage);
            if(useSaved&&previous==null)throw new InvalidOperationException("没有保存的接入 Key，请输入新的 Key。");
            if(previous!=null&&!replace&&!useSaved)throw new InvalidOperationException("请使用「更换 Key」切换已保存的接入。");
            if(verified==null&&savedId.Length==0&&!useSaved)phase=KeyEnablePhase.Ticket;
            var t=verified?.Remote??(savedId.Length>0?FindEntry(ReadEntries(),savedId).Remote:useSaved?previous!.Remote:Ticket.Parse(code.Trim()));
            bool controlReady=verified?.HostSession==null?device!=null:device!=null&&hostReady?.Invoke()==true;
            if(verified!=null&&(!controlReady||replace!=verified.Replace||useSaved!=verified.UseSaved||
               useSaved&&t!=previous!.Remote))
                throw new InvalidOperationException("接入配置已变更，请重新验证设备。");
            phase=KeyEnablePhase.ModelCatalog;
            using var client=Remote(t);using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(45));
            var (models,classifier,missingWebAccount,_)=await FetchModelCatalogAsync(client,timeout.Token);
            if(checkDevice)
            {
                phase=KeyEnablePhase.DeviceCapability;
                if(previous?.Remote==t&&previous.Device!=null&&relay is {} current)
                {
                    await current.Connection.CheckDeviceAsync(true,timeout.Token);
                    current.MissingWebAccount=missingWebAccount;
                    return Status();
                }
                var priorDevice=previous?.Remote==t?previous.Device:null;
                if(priorDevice?.DeviceId.StartsWith("ssh-",StringComparison.Ordinal)==true)
                {
                    if(deviceSession!=null&&await deviceSession.CanReuseHostControlForKeyAsync(t,timeout.Token))
                        return new DeviceSetup(t,replace,useSaved,null,deviceSession);
                    throw new InvalidOperationException("请连接签发此 Key 的 VPS，恢复已授权的本机远程控制。");
                }
                // The catalog response can close its TLS connection before device validation.
                using var deviceClient=Remote(t);
                var capability=await RequestDeviceControlAsync(deviceClient,new{action="capability"},timeout.Token);
                if(capability is {} available)
                {
                    if(!available.TryGetProperty("httpsTunnel",out var tunnel)||tunnel.ValueKind!=JsonValueKind.True)
                        throw new InvalidOperationException("此网关尚未支持通过 HTTPS 建立本机远程控制。");
                    return new DeviceSetup(t,replace,useSaved,priorDevice,Switching:previous!=null&&previous.Remote!=t);
                }
                if(priorDevice!=null)throw new InvalidOperationException("该 Key 的设备授权已不可用，请联系网关管理员。");
                if(previous?.Device!=null)
                    throw new InvalidOperationException("新网关未提供设备授权。请核对新网关版本后再切换 Key。");
            }
            phase=KeyEnablePhase.Profile;
            string lib=Library(previous),profileId=previous?.Profile??Guid.NewGuid().ToString();
            string metaPath=Path.Combine(lib,"_meta.json"),profilePath=Path.Combine(lib,profileId+".json");
            byte[]? originalMeta=ReadOptionalFile(metaPath),originalProfile=ReadOptionalFile(profilePath);
            var meta=ParseProfileMeta(originalMeta);
            if(OperatingSystem.IsMacOS())RemoveLegacyMacProfiles(meta,lib);
            var entries=meta["entries"]!.AsArray();
            string applied=(string?)meta["appliedId"]??"";
            bool wasApplied=previous!=null&&applied==profileId;
            string local=previous?.Remote==t?previous.Local:Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            if(hostReady?.Invoke()==false)throw new InvalidOperationException("本机远程控制连接已中断，请重新验证。");
            // An already open Claude Code process retains the original loopback
            // URL and bearer after SafeCode exits. Reuse these only for the same Key.
            int resumePort=relay==null&&previous?.Remote==t?previous.Port:0;
            var historySource=BindHistoryOrganization(t,previous,device!=null);
            var historyOrganization=DeviceHistoryOrganization(lib,historySource);
            var sessionModes=new DesktopWebHistory.SessionModes(Path.GetDirectoryName(lib)!,historyOrganization);
            Relay next;
            try{next=await Listen(t,local,resumePort,ct,device,hostReady,devicePath,sessionModes);}
            catch(IOException error)when(resumePort!=0&&error.InnerException is AddressInUseException)
            {
                throw new InvalidOperationException("恢复接入所需的本机端口 "+resumePort+
                    " 已被占用。请先退出占用该端口的程序，再恢复接入。",error);
            }
            Action? undoPolicy=null,undoLegacyPolicy=null;
            bool profileWritten=false,metaWritten=false;
            try
            {
                var s=new Saved(t,local,next.Port,profileId,wasApplied?previous!.Previous:applied,
                    (wasApplied?previous!.Hybrid:meta["hybridPointer"])?.DeepClone(),wasApplied?previous!.CreatedMeta:originalMeta==null,Device:device);
                next.Connection.Menu=DesktopMenu.Prepare(models,UseNativeUltracode);
                var profile=new JsonObject{["inferenceProvider"]="gateway",["inferenceGatewayBaseUrl"]="http://127.0.0.1:"+next.Port,
                    ["inferenceGatewayAuthScheme"]="bearer",["inferenceCredentialKind"]="static",["inferenceGatewayApiKey"]=local,
                    ["deploymentMode"]="3p",["disableDeploymentModeChooser"]=true,["deploymentDisplayName"]="SafeCode",
                    ["inferenceModels"]=models,["modelDiscoveryEnabled"]=next.Connection.Menu.Discovery!=null,["autoModeEnabled"]=true,
                    ["codeDefaultPermissionMode"]="auto",["inferenceGatewayAutoModeServerChecks"]=false,["chatTabEnabled"]=true};
                ApplyHistoryOrganization(profile,historyOrganization);
                if(classifier!=null)SetClassifier(profile,classifier);
                if(OperatingSystem.IsWindows())
                {
                    undoLegacyPolicy=RemoveLegacyWindowsPolicy();
                    var (owned,changes)=PlanWindowsPolicy(profile,s,previous?.WindowsPolicy);
                    undoPolicy=ApplyWindowsPolicy(changes);
                    s=s with{WindowsPolicy=owned};
                }
                WriteProfileFile(profilePath,JsonSerializer.SerializeToUtf8Bytes(profile));
                profileWritten=true;
                if(!entries.Any(entry=>(string?)entry?["id"]==profileId))
                    entries.Add(new JsonObject{["id"]=profileId,["name"]="SafeCode"});
                meta["appliedId"]=profileId;meta.Remove("hybridPointer");
                WriteProfileFile(metaPath,JsonSerializer.SerializeToUtf8Bytes(meta));
                metaWritten=true;
                if(undoLegacyPolicy!=null)RestoreLegacyWindowsPermissions();
                Save(s);
            }
            catch
            {
                try{undoPolicy?.Invoke();}
                finally
                {
                    try{undoLegacyPolicy?.Invoke();}
                    finally
                    {
                        try{if(metaWritten)RestoreFile(metaPath,originalMeta);}
                        finally
                        {
                            try{if(profileWritten)RestoreFile(profilePath,originalProfile);}
                            finally{await next.DisposeAsync();}
                        }
                    }
                }
                throw;
            }
            next.MissingWebAccount=missingWebAccount;
            var oldRelay=relay;relay=next;
            if(oldRelay!=null)await oldRelay.DisposeAsync();
            if(device!=null)
                next.StartHistory(token=>DesktopWebHistory.PrefetchAsync(next.Client,Path.GetDirectoryName(lib)!,
                    dataDirectory,historyOrganization,protect,token,historySource));
            return Status();
        }
        catch(OperationCanceledException error) when(!ct.IsCancellationRequested)
        {
            var timeout=new TimeoutException("等待 Key 验证或设备检查超时，请重试。",error);
            KeyEnableDiagnosis.Mark(timeout,phase);
            throw timeout;
        }
        catch(Exception error)when(IsProfileAccessError(error))
        {
            var failure=ProfileError(error);
            KeyEnableDiagnosis.Mark(failure,phase);
            throw failure;
        }
        catch(Exception error)
        {
            KeyEnableDiagnosis.Mark(error,phase);
            throw;
        }
        finally{gate.Release();}
    }

    internal async Task<object> RefreshModelsAsync(CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if(relay==null||!Configured)throw new InvalidOperationException("请先启用 API Key 接入。");
            var saved=Load();
            using var client=Remote(saved.Remote);
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            var (models,classifier,missingWebAccount,_)=await FetchModelCatalogAsync(client,timeout.Token);
            relay.MissingWebAccount=missingWebAccount;

            var profile=PrepareProfile(Library(saved),saved.Profile,saved.Port,saved.Local);
            UpdateModelCatalog(saved,profile,models,classifier);
            return Status();
        }
        catch(Exception error)when(IsProfileAccessError(error)){throw ProfileError(error);}
        finally{gate.Release();}
    }

    private Saved UpdateModelCatalog(Saved saved,JsonObject profile,JsonArray models,string? classifier)
    {
        var previous=profile.DeepClone();
        var connection=relay!.Connection;
        var menu=DesktopMenu.Prepare(models,UseNativeUltracode);
        profile["inferenceModels"]=models;
        profile["modelDiscoveryEnabled"]=menu.Discovery!=null;
        profile.Remove("autoModeClassifierModel");
        if(classifier!=null)SetClassifier(profile,classifier);
        else if(profile["claudeCodeSettings"]?["env"] is JsonObject env)
            env.Remove("CLAUDE_CODE_AUTO_MODE_MODEL");
        if(JsonNode.DeepEquals(previous,profile))
        {
            // A hidden Ultra route can change even when the visible rows match.
            connection.Menu=menu;
            return saved;
        }
        var path=Path.Combine(Library(saved),saved.Profile+".json");
        var original=File.ReadAllBytes(path);
        if(!JsonNode.DeepEquals(previous,JsonNode.Parse(original)))
            throw new InvalidOperationException("Claude Desktop 配置在刷新期间已变更，请重试。");

        Action? undoPolicy=null;
        bool profileWritten=false;
        try
        {
            if(OperatingSystem.IsWindows())
            {
                var (owned,changes)=PlanWindowsPolicy(profile,saved);
                undoPolicy=ApplyWindowsPolicy(changes);
                saved=saved with{WindowsPolicy=owned};
            }
            WriteProfileFile(path,JsonSerializer.SerializeToUtf8Bytes(profile));
            profileWritten=true;
            if(undoPolicy!=null)Save(saved);
            connection.Menu=menu;
            return saved;
        }
        catch
        {
            try{if(profileWritten)WriteProfileFile(path,original);}
            finally{undoPolicy?.Invoke();}
            throw;
        }
    }

    private static WebCatalog ReadWebCatalog(JsonNode? body)
    {
        if(body is not JsonObject root || root["data"] is not JsonArray rows)throw new JsonException();
        bool missing=root["cloudcliWebAccountConfigured"] is JsonValue value &&
            value.TryGetValue<bool>(out bool configured) && !configured;
        return ReadModelCatalog(rows) with { MissingWebAccount=missing };
    }

    private static async Task<WebCatalog> FetchModelCatalogAsync(HttpClient client,CancellationToken ct)
    {
        using var response=await VerifyRemoteAsync(client,ct);
        if(!response.IsSuccessStatusCode)
            throw await ModelCatalogErrorAsync(response,ct);
        try
        {
            return ReadWebCatalog(JsonNode.Parse(await response.Content.ReadAsStringAsync(ct)));
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException)
        {
            throw new IOException("网关返回了无效的模型列表，请核对网关版本和 CloudCLI 状态。",error);
        }
    }

    internal static async Task<HttpRequestException> ModelCatalogErrorAsync(HttpResponseMessage response,CancellationToken ct)
    {
        var (code,message)=response.StatusCode is HttpStatusCode.ServiceUnavailable or HttpStatusCode.Forbidden
            ? await GatewayErrorDetailsAsync(response,ct) : (null,null);
        string detail=response.StatusCode switch
        {
            HttpStatusCode.Unauthorized=>"Key 无效、已过期或已撤销。",
            HttpStatusCode.Forbidden when code=="public_gateway_disabled"||message=="请先在 Safe Code 中启用公网网关。"
                =>"所连接的 Safe Code 公网网关未启用，请联系该网关的管理员。",
            HttpStatusCode.Forbidden=>"网关拒绝了模型目录请求（HTTP 403）。请核对 Key 权限及签发网关。",
            HttpStatusCode.NotFound=>"网关地址上找不到 CloudCLI 模型目录（HTTP 404）。请核对 Key 的签发地址、HTTPS 转发和网关版本。",
            HttpStatusCode.ServiceUnavailable when code=="cloudcli_not_configured" ||
                message=="请先在当前 VPS 配置 CloudCLI 后端。Safe Code 的 Claude Desktop 接入需要 CloudCLI。"
                =>"该网关尚未配置 CloudCLI 后端，请通过 Safe Code 的公网网关完成配置。",
            HttpStatusCode.ServiceUnavailable when code=="cloudcli_backend_key_rejected"
                =>"CloudCLI 拒绝了网关保存的后端 API Key。请联系网关管理员在故障修复中重新配置 CloudCLI 授权。",
            HttpStatusCode.ServiceUnavailable when code=="cloudcli_web_auth_unavailable"
                =>"网关的 CloudCLI 网页授权不可用。请联系网关管理员检查 CloudCLI 网页登录设置。",
            HttpStatusCode.ServiceUnavailable when code=="cloudcli_model_catalog_unavailable" || message=="CloudCLI model discovery unavailable"
                =>"网关暂时无法读取 CloudCLI 模型目录（HTTP 503）。请检查该 VPS 的 CloudCLI 服务和授权，然后重试。",
            HttpStatusCode.ServiceUnavailable=>"网关或其上游暂不可用（HTTP 503）。请稍后重试，或请管理员检查网关和 CloudCLI 状态。",
            HttpStatusCode.TooManyRequests=>"网关限制了验证请求频率（HTTP 429），请稍后重试。",
            _=>$"网关验证模型目录失败（HTTP {(int)response.StatusCode}），请检查网关状态。"
        };
        return new HttpRequestException(detail,null,response.StatusCode);
    }

    internal static async Task<(string? Code,string? Message)> GatewayErrorDetailsAsync(HttpResponseMessage response,CancellationToken ct)
    {
        try
        {
            await response.Content.LoadIntoBufferAsync(16*1024,ct);
            using var body=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            if(body.RootElement.ValueKind==JsonValueKind.Object &&
               body.RootElement.TryGetProperty("error",out var error) && error.ValueKind==JsonValueKind.Object)
            {
                string? Value(string key) => error.TryGetProperty(key,out var field) && field.ValueKind==JsonValueKind.String
                    ? field.GetString() : null;
                return (Value("code"),Value("message"));
            }
        }
        catch(Exception error) when(!ct.IsCancellationRequested && error is (JsonException or HttpRequestException or HttpIOException)) { }
        return (null,null);
    }

    private static readonly Regex ModelId=new(@"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}(?:\[1m\])?\z");
    private static readonly Regex PinnedClaudeId=new(@"\Aclaude-(fable|sonnet|opus|haiku)-[0-9]+(?:[.-][0-9]+)*(?:\[1m\])?\z");
    private static readonly string[] EffortDescending=["max","xhigh","high","medium","low"];
    internal sealed record WebCatalog(JsonArray Models,string? Classifier,bool MissingWebAccount,string? HistoryFallback);
    internal static WebCatalog ReadModelCatalog(JsonArray catalog)
    {
        // Check this Key's selectable IDs, never the global catalog or translated labels.
        // Alias-only Keys must retain their original choices, including 1M and Opus Plan.
        var pinned=new HashSet<string>(StringComparer.Ordinal);
        foreach(var row in catalog)
            if((string?)row?["id"] is {} id && ModelId.IsMatch(id) &&
               (bool?)row?["auto_mode_classifier"]!=true && PinnedClaudeId.Match(id) is {Success:true} match)
                pinned.Add(match.Groups[1].Value);

        var models=new JsonArray();string? classifier=null,historyFallback=null;
        foreach(var m in catalog)
        {
            string? id=(string?)m?["id"];if(id==null||!ModelId.IsMatch(id))continue;
            if((bool?)m?["auto_mode_classifier"]==true){classifier=id;continue;}
            var family=id switch { "opus[1m]" or "opusplan"=>"opus", "sonnet[1m]"=>"sonnet", _=>id };
            string? alias=(string?)m?["desktop_model_id"];
            var name=alias!=null&&ModelId.IsMatch(alias)?alias:id;
            // Desktop rejects the two CloudCLI automatic selectors as model IDs.
            // Keep the old first route for imports with no recorded model.
            if(pinned.Contains(family) || (pinned.Count>0 && id is ("default" or "best") && name=="safecode-cloudcli-"+id))
            {
                if(models.Count==0)historyFallback??=name;
                continue;
            }
            string label=(string?)m?["display_name"]??id;
            var entry=new JsonObject{["name"]=name,["labelOverride"]=label};
            foreach(var (src,dst) in new[]{("supports_1m","supports1m"),("prefer_1m","prefer1m"),("anthropic_family_tier","anthropicFamilyTier"),("is_family_default","isFamilyDefault"),("behaves_as","behavesAs")})
                if(m?[src] is {} value)entry[dst]=value.DeepClone();
            if(m?["supported_effort_levels"] is JsonArray levels &&
                Array.Find(EffortDescending,effort=>levels.Any(level=>level is JsonValue value&&
                    value.TryGetValue<string>(out var supported)&&supported==effort)) is {} maximum)
                entry["maxEffort"]=maximum;
            models.Add(entry);
            if((string?)m?["desktop_ultracode_model_id"] is {} ultracode&&ModelId.IsMatch(ultracode))
            {
                var workflow=new JsonObject{["name"]=ultracode,["labelOverride"]=label+" · Ultracode",["maxEffort"]="xhigh"};
                if(m?["ultracode_supports_1m"] is {} extended)workflow["supports1m"]=extended.DeepClone();
                if(entry["prefer1m"] is {} preferred)workflow["prefer1m"]=preferred.DeepClone();
                // The gateway routes this workflow preset using a fixed Ultracode effort.
                models.Add(workflow);
            }
        }
        if(models.Count==0)throw new IOException("远端 CLI 未提供可用模型。");
        return new(models,classifier,false,historyFallback);
    }

    private static bool IsProfileAccessError(Exception error)=>error is UnauthorizedAccessException or SecurityException or DirectoryNotFoundException or FileNotFoundException;
    private static Exception ProfileError(Exception error)=>error switch
    {
        UnauthorizedAccessException or SecurityException=>new IOException("无法访问本机 Claude Desktop 或 Safe Code 的配置文件。请使用平时运行 Claude Desktop 的系统账户，并检查该账户的文件权限。",error),
        DirectoryNotFoundException or FileNotFoundException=>new IOException("Claude Desktop 的本机配置位置已变更。请重新打开 Claude Desktop 后再试。",error),
        _=>error
    };

    internal static async Task<HttpResponseMessage> VerifyRemoteAsync(HttpClient client, CancellationToken ct)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(18));
        string endpoint=client.BaseAddress?.Authority??"指定地址";
        try
        {
            using var request=new HttpRequestMessage(HttpMethod.Get,"/v1/cloudcli/models?catalog=web");
            request.Headers.Add("X-SafeCode-Key-Check","1");
            return await client.SendAsync(request,deadline.Token);
        }
        catch (HttpRequestException error) when (error.HttpRequestError is HttpRequestError.SecureConnectionError or
            HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError or HttpRequestError.ResponseEnded or HttpRequestError.InvalidResponse)
        {
            string message=error.HttpRequestError switch
            {
                HttpRequestError.SecureConnectionError=>GatewayTlsFailure+"若证书已更换，请联系签发人更新 Key。",
                HttpRequestError.NameResolutionError=>$"无法解析网关地址 {endpoint}。请核对 Key 的签发域名和当前网络的 DNS。",
                HttpRequestError.ConnectionError when error.GetBaseException() is SocketException {SocketErrorCode:SocketError.ConnectionRefused}
                    =>$"网关的 TCP 端口 {endpoint} 拒绝连接。请检查网关是否已启动并监听该端口，以及防火墙和转发配置。",
                HttpRequestError.ConnectionError when error.GetBaseException() is SocketException {SocketErrorCode:SocketError.TimedOut}
                    =>$"连接网关的 TCP 端口 {endpoint} 超时。请检查公网入站端口和转发配置。",
                HttpRequestError.ConnectionError=>$"无法连接网关的 TCP 端口 {endpoint}。请检查该地址的公网连通性、入站端口和转发配置。",
                _=>$"网关 {endpoint} 未返回完整的 HTTPS 响应。请检查反向代理和网关进程后重试。"
            };
            throw new HttpRequestException(error.HttpRequestError,message,error,error.StatusCode);
        }
        catch (OperationCanceledException error) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"等待网关 {endpoint} 响应超时。请检查公网端口和 HTTPS 转发后重试。",error);
        }
    }
    internal async Task<object> DisableAsync(CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            // Read the active binding before stopping a working relay. An unreadable
            // Key list must not prevent revocation of a readable, already migrated binding.
            var saved = Configured ? Load() : null;
            if (saved != null)
            {
                string library = Library(saved);
                string? listOrganization = null;
                try { listOrganization = BindHistoryOrganization(saved.Remote,saved); }
                catch (Exception error) when (error is CryptographicException or JsonException)
                {
                    // The active binding still owns its profile when the separate list cannot be decoded.
                }
                if (listOrganization != null) DeviceHistoryOrganization(library,listOrganization);
                else
                {
                    // Preserve the unreadable list. The current profile still
                    // identifies its own history when upgrading an older install.
                    string organization = saved.Profile;
                    var profile = ReadOptionalFile(Path.Combine(library,saved.Profile+".json"));
                    if (profile != null && JsonNode.Parse(profile) is JsonObject current &&
                        Guid.TryParse(ProfileText(current,"deploymentOrganizationUuid"),out var id) && id != Guid.Empty)
                        organization = id.ToString("D");
                    DeviceHistoryOrganization(library,organization,[organization]);
                }
            }
            if(relay!=null)
            {
                var current=relay;
                relay=null;
                await current.DisposeAsync();
            }
            if(saved is {} s)
            {
                if(s.Device is {} binding)
                {
                    if(!s.UnbindPending)
                    {
                        s=s with { UnbindPending=true };
                        Save(s);
                    }
                    try
                    {
                        var response=await DeviceControlAsync(s.Remote,
                            new{action="revoke",binding.DeviceId,binding.DeviceProof},ct);
                        if(response.ValueKind!=JsonValueKind.Object||
                           !response.TryGetProperty("revoked",out var revoked)||revoked.ValueKind!=JsonValueKind.True)
                            return Status("网关返回的解绑确认无效，请核对网关版本后重试。");
                    }
                    catch(HttpRequestException error) when(error.HttpRequestError==HttpRequestError.SecureConnectionError)
                    {
                        return Status("解绑未确认："+GatewayTlsFailure+"本机已保留原绑定，若网关证书已更换，请联系签发人核对这把 Key 的设备绑定。");
                    }
                    catch(OperationCanceledException) when(!ct.IsCancellationRequested)
                    {
                        return Status("解绑未确认：等待网关应答超时。请检查网络和网关状态后重试。");
                    }
                    catch(Exception error) when(error is IOException or HttpRequestException or InvalidOperationException
                                                or OperationCanceledException or JsonException)
                    {
                        return Status("解绑未确认："+UserErrorText.Describe(error));
                    }
                }
                var lib=Library(s);
                string metaPath=Path.Combine(lib,"_meta.json"),profilePath=Path.Combine(lib,s.Profile+".json");
                byte[]? originalMeta=ReadOptionalFile(metaPath),originalProfile=ReadOptionalFile(profilePath);
                var meta=ParseProfileMeta(originalMeta);var entries=meta["entries"]!.AsArray();
                string? originalApplied=(string?)meta["appliedId"];
                var ours=entries.FirstOrDefault(n=>(string?)n?["id"]==s.Profile);if(ours!=null)entries.Remove(ours);
                if((string?)meta["appliedId"]==s.Profile)
                {
                    var prior=entries.Any(n=>(string?)n?["id"]==s.Previous)?s.Previous:(string?)entries.FirstOrDefault()?["id"];
                    meta["appliedId"]=prior??"";
                    if(s.Hybrid!=null&&prior==s.Previous)meta["hybridPointer"]=s.Hybrid.DeepClone();
                }
                Action? undoPolicy=null;
                bool metaChanged=false,profileDeleted=false;
                try
                {
                    if(OperatingSystem.IsWindows())undoPolicy=RemoveWindowsPolicy(s.WindowsPolicy);
                    if(ours!=null&&s.CreatedMeta&&entries.Count==0&&meta.Count==2&&originalApplied==s.Profile)
                    {DeleteOptionalFile(metaPath);metaChanged=true;}
                    else if(ours!=null||(string?)meta["appliedId"]!=originalApplied)
                    {WriteProfileFile(metaPath,JsonSerializer.SerializeToUtf8Bytes(meta));metaChanged=true;}
                    DeleteOptionalFile(profilePath);profileDeleted=originalProfile!=null;
                    DeleteOptionalFile(StatePath);
                }
                catch
                {
                    try{if(profileDeleted)RestoreFile(profilePath,originalProfile);}
                    finally
                    {
                        try{if(metaChanged)RestoreFile(metaPath,originalMeta);}
                        finally{undoPolicy?.Invoke();}
                    }
                    throw;
                }
            }
            if(OperatingSystem.IsWindows())WindowsLaunchPermissions().Restore();
            return Status();
        }
        catch(Exception error)when(IsProfileAccessError(error)){throw ProfileError(error);}
        finally{gate.Release();}
    }
    internal async Task StopAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var current=relay;
            relay=null;
            if(current!=null)await current.DisposeAsync().ConfigureAwait(false);
        }
        finally{gate.Release();}
    }
    public void Dispose()=>StopAsync().GetAwaiter().GetResult();
}
