using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Renci.SshNet.Common;

namespace SafeCode.Core;

public sealed partial class SshSession
{
    private readonly SemaphoreSlim bindingRepair = new(1, 1);
    private DateTime nextBindingCheck;
    private string? bindingWarning;

    private async Task<JsonElement> VerifiedBindingAsync(CancellationToken ct)
    {
        var probe = await RequestGatewayAsync(new { action = "binding_probe", hints = await GatewayOriginHintsAsync(ct) }, ct);
        var pin = probe.GetProperty("pin").GetString()!;
        int port = probe.GetProperty("port").GetInt32();
        var candidates = probe.GetProperty("origins").EnumerateArray().Select(value => value.GetString()!).ToArray();
        var origin = await GatewayOrigin.VerifyAsync(candidates, pin, ct);
        return JsonSerializer.SerializeToElement(new { origin, pin, port });
    }

    private async Task<JsonElement> CompleteBindingOriginAsync(JsonElement status, bool force, CancellationToken ct)
    {
        if (!status.TryGetProperty("bindingOriginMissing", out var missing) || missing.ValueKind != JsonValueKind.True)
            return status;

        await bindingRepair.WaitAsync(ct);
        try
        {
            if (force || DateTime.UtcNow >= nextBindingCheck)
            {
                try
                {
                    var binding = await VerifiedBindingAsync(ct);
                    var saved = await RequestGatewayAsync(new { action = "binding_save", binding }, ct);
                    if (saved.GetProperty("origin").GetString() != binding.GetProperty("origin").GetString())
                        throw new InvalidOperationException("未能确认网关地址已保存。");
                    bindingWarning = null;
                }
                catch (Exception error) when (!ct.IsCancellationRequested && error is InvalidOperationException
                    or IOException or SshException or SocketException or TimeoutException or OperationCanceledException
                    or JsonException or KeyNotFoundException)
                {
                    bindingWarning = "未能验证并保存公网地址，暂时无法远程签发 Key。请检查服务器公网连接和防火墙，连接恢复后会自动重试。";
                }
                nextBindingCheck = DateTime.UtcNow.AddMinutes(1);
            }
            var result = JsonObject.Create(status)!;
            result["bindingOriginMissing"] = bindingWarning is not null;
            if (bindingWarning is not null) result["bindingOriginWarning"] = bindingWarning;
            return JsonSerializer.SerializeToElement(result);
        }
        finally { bindingRepair.Release(); }
    }
}

internal static class GatewayOrigin
{
    // Probe from the desktop, outside the VPS. The SSH session supplies the expected
    // certificate. Do not send HTTP requests, credentials or activation data.
    internal static async Task<string> VerifyAsync(string[] candidates, string pin, CancellationToken ct)
    {
        if (candidates.Length == 0)
            throw new InvalidOperationException("未识别到网关公网地址，请检查服务器公网连接后重试。");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(6));
        var probes = candidates.Distinct().Take(28).Select(origin => CheckAsync(origin, pin, budget.Token)).ToList();
        while (probes.Count != 0)
        {
            var finished = await Task.WhenAny(probes);
            probes.Remove(finished);
            ct.ThrowIfCancellationRequested();
            if (await finished is string origin)
            {
                budget.Cancel();
                return origin;
            }
        }
        throw new InvalidOperationException("未能从公网连接并验证本机网关证书，请检查服务器网络和防火墙后重试。");
    }

    private static async Task<string?> CheckAsync(string origin, string pin, CancellationToken ct)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo != "" || uri.PathAndQuery != "/" || uri.Fragment != "" || uri.Port < 1)
            return null;
        try
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync(uri.IdnHost, uri.Port, ct);
            using var tls = new SslStream(socket.GetStream(), false, (_, cert, _, _) =>
                cert is not null && string.Equals(cert.GetCertHashString(HashAlgorithmName.SHA256), pin,
                    StringComparison.OrdinalIgnoreCase));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = uri.IdnHost, AllowTlsResume = false
            }, ct);
            return origin;
        }
        catch (Exception error) when (error is SocketException or IOException or AuthenticationException
            or OperationCanceledException or ArgumentException or CryptographicException)
        {
            return null;
        }
    }
}
