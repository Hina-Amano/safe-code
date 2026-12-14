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
        return await GatewayOrigin.VerifyBindingAsync(probe, (options, token) => RequestGatewayAsync(options, token), ct);
    }

    private async Task<JsonElement> CompleteBindingOriginAsync(JsonElement status, bool force, CancellationToken ct)
    {
        // Revision 124 only reported registered gateways without an origin.
        bool missing = status.TryGetProperty("bindingOriginMissing", out var absent) && absent.ValueKind == JsonValueKind.True;
        if (!missing && !(status.TryGetProperty("bindingRegistered", out var registered) && registered.ValueKind == JsonValueKind.True))
            return status;

        await bindingRepair.WaitAsync(ct);
        try
        {
            if (force || DateTime.UtcNow >= nextBindingCheck || (missing && bindingWarning is null))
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
                    bindingWarning = "公网网关连接核验失败，暂时无法远程签发 Key。将自动重试，若仍失败请联系平台支持核对证书、云安全组和端口映射。";
                }
                nextBindingCheck = bindingWarning is null ? DateTime.MaxValue : DateTime.UtcNow.AddMinutes(1);
            }
            var result = JsonObject.Create(status)!;
            if (missing) result["bindingOriginMissing"] = bindingWarning is not null;
            if (bindingWarning is not null) result["bindingOriginWarning"] = bindingWarning;
            return JsonSerializer.SerializeToElement(result);
        }
        finally { bindingRepair.Release(); }
    }
}

internal static class GatewayOrigin
{
    private sealed class PortUnreachableException(string message) : InvalidOperationException(message);

    internal static async Task<JsonElement> VerifyBindingAsync(JsonElement probe,
        Func<object, CancellationToken, Task<JsonElement>> send, CancellationToken ct)
    {
        var pin = probe.GetProperty("pin").GetString()!;
        int port = probe.GetProperty("port").GetInt32();
        var candidates = probe.GetProperty("origins").EnumerateArray().Select(value => value.GetString()!).ToArray();
        if (pin is not { Length: 64 } || !pin.All(Uri.IsHexDigit))
            throw new InvalidOperationException("无法读取网关证书指纹，请重新连接后重试。");

        async Task<JsonElement> CheckOrigin()
        {
            string origin = await VerifyAsync(candidates, pin, ct);
            return JsonSerializer.SerializeToElement(new { origin, pin, port });
        }

        try { return await CheckOrigin(); }
        catch (PortUnreachableException) { /* Only a failed TCP connection warrants a firewall trial. */ }

        ct.ThrowIfCancellationRequested();
        const string action = "binding_firewall";
        var start = await send(new { action, operation = "begin", expectedPort = port, pin }, ct);
        if (!start.TryGetProperty("trial", out var id) || id.GetString() is not { Length: > 0 } trial)
            throw new InvalidOperationException($"网关端口 TCP {port} 无法连接，未找到可自动调整的规则。请稍后重试或联系平台支持核对云安全组和端口映射。");

        bool confirmed = false;
        try
        {
            var binding = await CheckOrigin();
            ct.ThrowIfCancellationRequested();
            var result = await send(new { action, operation = "commit", trial, binding }, ct);
            confirmed = result.TryGetProperty("confirmed", out var ok) && ok.ValueKind == JsonValueKind.True;
            if (!confirmed) throw new InvalidOperationException("无法确认网关端口已放行，请重新连接后重试。");
            return binding;
        }
        finally
        {
            if (!confirmed)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                try { await send(new { action, operation = "cancel", trial }, cleanup.Token); }
                catch (Exception error) when (error is InvalidOperationException or IOException or SshException
                    or OperationCanceledException or TimeoutException or SocketException or JsonException)
                {
                    // The firewall itself expires a trial even on SSH disconnect.
                }
            }
        }
    }

    // Probe from the desktop, outside the VPS. The SSH session supplies the expected
    // certificate. Do not send HTTP requests, credentials or activation data.
    internal static async Task<string> VerifyAsync(string[] candidates, string pin, CancellationToken ct)
    {
        if (candidates.Length == 0)
            throw new InvalidOperationException("未识别到网关公网地址，请检查服务器公网连接后重试。");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(6));
        var probes = candidates.Distinct().Take(28).Select(origin => CheckAsync(origin, pin, budget.Token)).ToList();
        bool canTryPort = true;
        while (probes.Count != 0)
        {
            var finished = await Task.WhenAny(probes);
            probes.Remove(finished);
            ct.ThrowIfCancellationRequested();
            var result = await finished;
            canTryPort &= result.Unreachable;
            if (result.Origin is string origin)
            {
                budget.Cancel();
                return origin;
            }
        }
        if (canTryPort)
            throw new PortUnreachableException("公网仍无法连接网关，请稍后重试或联系平台支持核对云安全组和端口映射。");
        throw new InvalidOperationException("未能验证网关公网地址或 HTTPS 证书，请重新连接后重试，若仍失败请联系平台支持。");
    }

    private static async Task<(string? Origin, bool Unreachable)> CheckAsync(string origin, string pin, CancellationToken ct)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo != "" || uri.PathAndQuery != "/" || uri.Fragment != "" || uri.Port < 1)
            return default;
        bool connected = false;
        try
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync(uri.IdnHost, uri.Port, ct);
            connected = true;
            using var tls = new SslStream(socket.GetStream(), false, (_, cert, _, _) =>
                cert is not null && string.Equals(cert.GetCertHashString(HashAlgorithmName.SHA256), pin,
                    StringComparison.OrdinalIgnoreCase));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = uri.IdnHost, AllowTlsResume = false
            }, ct);
            return (origin, false);
        }
        catch (Exception error) when (error is SocketException or IOException or AuthenticationException
            or OperationCanceledException or ArgumentException or CryptographicException)
        {
            // A zone's ICMP rejection may surface as HostUnreachable.
            return (null, !connected && (error is OperationCanceledException or
                SocketException { SocketErrorCode: SocketError.ConnectionRefused or SocketError.TimedOut
                    or SocketError.HostUnreachable }));
        }
    }
}
